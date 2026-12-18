// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

const protocolNetDefaultTimeout = 5 * time.Second

// ProtocolNetAdapter is Lysis's built-in zero-external-tool Go baseline adapter for
// probing HTTP/JSON API endpoints and inspecting HAR / wire transcripts to infer
// deterministic response JSON Schemas, status codes, content types, and wire constants.
type ProtocolNetAdapter struct {
	Timeout          time.Duration
	AllowNonLoopback bool
}

// NewProtocolNetAdapter constructs a built-in protocol-net Go baseline adapter.
func NewProtocolNetAdapter() *ProtocolNetAdapter {
	return &ProtocolNetAdapter{
		Timeout: protocolNetDefaultTimeout,
	}
}

// Name returns the canonical adapter identifier.
func (a *ProtocolNetAdapter) Name() string {
	return "protocol-net"
}

// SupportedTargetKinds returns the target kinds supported by protocol-net.
func (a *ProtocolNetAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetFileFormatProtocol, schemas.TargetWebAppAPI}
}

// ProbeCapabilities reports built-in Go protocol-net availability.
func (a *ProtocolNetAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-net-http", "go-har-wire-inspector"},
		Notes:       "Built-in zero-external-tool HTTP/JSON API prober and HAR/wire transcript schema analyzer",
	}, nil
}

type observedHTTPEndpoint struct {
	Method          string
	Path            string
	StatusCode      int
	ContentType     string
	ResponseSchema  map[string]any
	RequestSchema   map[string]any
	ResponseKeys    []string
	Source          string // "live_probe" | "openapi" | "har"
	LiveTestable    bool
	ExpectedHeaders map[string]string
}

// Discover probes HTTP/JSON endpoints (when target.URL is provided) and/or parses HAR/wire
// transcripts (when target.Path or metadata har_paths is provided).
func (a *ProtocolNetAdapter) Discover(ctx context.Context, target TargetRef, workdir string) (SurfaceFragment, error) {
	endpoints, err := a.collectEndpoints(ctx, target, SurfaceInventory{}, workdir)
	if err != nil {
		return SurfaceFragment{}, err
	}

	surfaces := make([]SurfaceEntry, 0, len(endpoints))
	for _, ep := range endpoints {
		surfaces = append(surfaces, SurfaceEntry{
			ID:   fmt.Sprintf("http:%s:%s", strings.ToLower(ep.Method), normalizeRouteID(ep.Path)),
			Kind: "http_endpoint",
			Name: ep.Method + " " + ep.Path,
			Details: map[string]any{
				"method":       ep.Method,
				"path":         ep.Path,
				"status_code":  ep.StatusCode,
				"content_type": ep.ContentType,
				"source":       ep.Source,
			},
		})
	}

	kinds := []TargetKind{schemas.TargetFileFormatProtocol}
	if resolveHTTPTargetString(target) != "" {
		kinds = []TargetKind{schemas.TargetWebAppAPI, schemas.TargetFileFormatProtocol}
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: kinds,
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"endpoints_discovered": len(endpoints),
		},
	}, nil
}

// Analyze inspects observed HTTP/JSON API endpoints and HAR transcripts, emitting clean-room
// features, deterministic response JSON Schemas, justified wire constants, and HTTP conformance tests.
func (a *ProtocolNetAdapter) Analyze(ctx context.Context, target TargetRef, surfaces SurfaceInventory, workdir string) (AnalysisFragment, error) {
	endpoints, err := a.collectEndpoints(ctx, target, surfaces, workdir)
	if err != nil {
		return AnalysisFragment{}, err
	}

	frag := AnalysisFragment{
		Adapter:          a.Name(),
		Features:         make([]schemas.Feature, 0, len(endpoints)),
		DataSchemas:      make(map[string]map[string]any),
		Interfaces:       make([]schemas.InterfaceSpec, 0, len(endpoints)),
		WireConstants:    make([]schemas.WireInteroperabilityConstant, 0),
		ConformanceTests: make([]schemas.ConformanceTest, 0),
		Ambiguities:      make([]string, 0),
		Metadata: map[string]any{
			"endpoints_analyzed": len(endpoints),
		},
	}

	seenWire := make(map[string]bool)
	addWire := func(name, val, just string) {
		val = strings.TrimSpace(val)
		if val == "" || len(val) > 96 || seenWire[val] {
			return
		}
		seenWire[val] = true
		frag.WireConstants = append(frag.WireConstants, schemas.WireInteroperabilityConstant{
			Name:          sanitizeConstantName(name),
			Value:         val,
			Justification: just,
		})
	}

	confSeq := 1
	for idx, ep := range endpoints {
		featID := fmt.Sprintf("FEAT-%04d", idx+1)
		routeSlug := normalizeRouteID(ep.Path)
		methodLower := strings.ToLower(ep.Method)
		featSlug := fmt.Sprintf("http-api-%s-%s", methodLower, routeSlug)

		addWire("api_path_"+routeSlug, ep.Path, "HTTP API route path required for wire interoperability")
		if ep.ContentType != "" {
			addWire("media_type_"+sanitizeConstantName(ep.ContentType), ep.ContentType, "HTTP Content-Type media type required for protocol compatibility")
		}
		for _, key := range ep.ResponseKeys {
			if len(key) > 0 && len(key) <= 48 && !reUnsafeBinarySym.MatchString(key) {
				addWire("json_key_"+key, key, "JSON response field key required for API payload compatibility")
			}
		}

		schemaName := ""
		if ep.ResponseSchema != nil {
			schemaName = toPascalCase(methodLower+"_"+routeSlug) + "Response"
			frag.DataSchemas[schemaName] = ep.ResponseSchema
		}

		invariants := []string{
			fmt.Sprintf("HTTP %s %s responds with status %d", ep.Method, ep.Path, ep.StatusCode),
		}
		if ep.ContentType != "" {
			invariants = append(invariants, "Response media type is "+ep.ContentType)
		}
		if schemaName != "" {
			invariants = append(invariants, "Response JSON payload conforms to schema "+schemaName)
		}

		var confIDs []string
		if ep.LiveTestable && !strings.Contains(ep.Path, "{") {
			confID := fmt.Sprintf("CONF-%04d", confSeq)
			confSeq++
			confIDs = append(confIDs, confID)

			normalizers := []string{"strip_iso_timestamps"}
			if strings.Contains(ep.ContentType, "json") {
				normalizers = []string{"canonical_json", "strip_iso_timestamps"}
			} else if strings.Contains(ep.ContentType, "html") {
				normalizers = []string{"dom_a11y_projection"}
			}

			expected := map[string]any{
				"status_code": ep.StatusCode,
			}
			if ep.ContentType != "" {
				expected["content_type"] = ep.ContentType
			}
			if len(ep.ResponseKeys) > 0 {
				expected["json_keys"] = ep.ResponseKeys
			}

			frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
				ID:         confID,
				FeatureID:  featID,
				Priority:   "required",
				OracleMode: "live_oracle_proxy",
				Runner:     "http",
				Input: map[string]any{
					"method": ep.Method,
					"path":   ep.Path,
				},
				Expected:    expected,
				Normalizers: normalizers,
				TimeoutMS:   5000,
			})
		}

		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               featSlug,
			Title:              fmt.Sprintf("Handle HTTP %s %s endpoint", ep.Method, ep.Path),
			Category:           "protocol-api",
			SurfaceRefs:        []string{fmt.Sprintf("http:%s:%s", methodLower, routeSlug)},
			EvidenceKinds:      []string{"protocol_net_" + ep.Source},
			Confidence:         0.94,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: confIDs,
		})

		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:         fmt.Sprintf("IF-HTTP-%s-%s", strings.ToUpper(methodLower), strings.ToUpper(strings.ReplaceAll(routeSlug, "-", "_"))),
			Kind:       "http_endpoint",
			Endpoint:   ep.Path,
			Method:     ep.Method,
			Invariants: invariants,
		})
	}

	return frag, nil
}

func (a *ProtocolNetAdapter) collectEndpoints(
	ctx context.Context,
	target TargetRef,
	surfaces SurfaceInventory,
	workdir string,
) ([]observedHTTPEndpoint, error) {
	byKey := make(map[string]observedHTTPEndpoint)
	mergeEndpoint := func(ep observedHTTPEndpoint) {
		key := ep.Method + " " + ep.Path
		if existing, ok := byKey[key]; ok {
			if existing.ResponseSchema == nil && ep.ResponseSchema != nil {
				existing.ResponseSchema = ep.ResponseSchema
			} else if existing.ResponseSchema != nil && ep.ResponseSchema != nil {
				existing.ResponseSchema, _ = mergeSchemaObjects(key, existing.ResponseSchema, ep.ResponseSchema)
			}
			if ep.Source == "live_probe" && ep.ContentType != "" {
				existing.ContentType = ep.ContentType
			} else if existing.ContentType == "" {
				existing.ContentType = ep.ContentType
			}
			if ep.Source == "live_probe" && ep.StatusCode != 0 {
				existing.StatusCode = ep.StatusCode
			} else if existing.StatusCode == 0 {
				existing.StatusCode = ep.StatusCode
			}
			if len(existing.ResponseKeys) == 0 {
				existing.ResponseKeys = ep.ResponseKeys
			}
			if ep.LiveTestable {
				existing.LiveTestable = true
			}
			byKey[key] = existing
			return
		}
		byKey[key] = ep
	}

	rawURL := resolveHTTPTargetString(target)
	harFiles := collectHARPaths(target)
	if rawURL == "" && len(harFiles) == 0 {
		return nil, errors.New("protocol-net: target.url or HAR/transcript target.path is required")
	}

	if rawURL != "" {
		allowNonLoop := a.AllowNonLoopback || boolFromMeta(target.Metadata, "allow_non_loopback")
		baseURL, err := validateHTTPTargetURL(rawURL, allowNonLoop)
		if err != nil {
			return nil, fmt.Errorf("protocol-net: %w", err)
		}
		timeout := a.Timeout
		if timeout <= 0 {
			timeout = protocolNetDefaultTimeout
		}
		client := newSafeHTTPClient(baseURL, timeout)

		probePaths := []string{"/api/health", "/healthz"}
		if ops, ok := fetchOpenAPIOperations(ctx, client, baseURL, workdir); ok {
			for _, op := range ops {
				statusCode := 200
				if len(op.Statuses) > 0 {
					if parsed, convErr := strconv.Atoi(op.Statuses[0]); convErr == nil {
						statusCode = parsed
					}
				}
				mergeEndpoint(observedHTTPEndpoint{
					Method:       op.Method,
					Path:         op.Path,
					StatusCode:   statusCode,
					Source:       "openapi",
					LiveTestable: op.Method == http.MethodGet && !strings.Contains(op.Path, "{"),
				})
				if op.Method == http.MethodGet && !strings.Contains(op.Path, "{") && !slices.Contains(probePaths, op.Path) {
					probePaths = append(probePaths, op.Path)
				}
			}
		}

		// Also include any GET http_endpoint surfaces discovered earlier.
		for _, s := range surfaces.Surfaces {
			if s.Kind == "http_endpoint" && s.Details != nil {
				m, _ := s.Details["method"].(string)
				p, _ := s.Details["path"].(string)
				if strings.EqualFold(m, http.MethodGet) && p != "" && !strings.Contains(p, "{") && !slices.Contains(probePaths, p) {
					probePaths = append(probePaths, p)
				}
			}
		}

		sort.Strings(probePaths)
		for _, p := range probePaths {
			targetURL := resolveRelativePath(baseURL, p)
			status, ct, body, err := doSafeHTTPGet(ctx, client, targetURL.String())
			if err != nil || status == http.StatusNotFound {
				continue
			}
			mediaType := normalizeMediaType(ct)
			var respSchema map[string]any
			var keys []string
			if strings.Contains(mediaType, "json") || (len(bytes.TrimSpace(body)) > 0 && (bytes.TrimSpace(body)[0] == '{' || bytes.TrimSpace(body)[0] == '[')) {
				var parsed any
				dec := json.NewDecoder(bytes.NewReader(body))
				dec.UseNumber()
				if decErr := dec.Decode(&parsed); decErr == nil {
					respSchema = inferJSONSchema(parsed)
					if obj, ok := parsed.(map[string]any); ok {
						for k := range obj {
							keys = append(keys, k)
						}
						sort.Strings(keys)
					}
					if mediaType == "" {
						mediaType = "application/json"
					}
				}
			}
			mergeEndpoint(observedHTTPEndpoint{
				Method:         http.MethodGet,
				Path:           p,
				StatusCode:     status,
				ContentType:    mediaType,
				ResponseSchema: respSchema,
				ResponseKeys:   keys,
				Source:         "live_probe",
				LiveTestable:   true,
			})
		}
	}

	for _, harPath := range harFiles {
		harEps, err := parseHARFile(harPath)
		if err != nil {
			return nil, err
		}
		for _, ep := range harEps {
			mergeEndpoint(ep)
		}
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]observedHTTPEndpoint, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out, nil
}

func collectHARPaths(target TargetRef) []string {
	var roots []string
	if p := strings.TrimSpace(target.Path); p != "" && !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") {
		roots = append(roots, p)
	}
	if target.Metadata != nil {
		switch raw := target.Metadata["har_paths"].(type) {
		case []string:
			roots = append(roots, raw...)
		case []any:
			for _, item := range raw {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					roots = append(roots, strings.TrimSpace(s))
				}
			}
		}
	}

	var files []string
	seen := make(map[string]bool)
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if isHAROrTranscriptFile(root) {
				if abs, err := filepath.Abs(root); err == nil && !seen[abs] {
					seen[abs] = true
					files = append(files, abs)
				}
			}
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return nil
			}
			if isHAROrTranscriptFile(p) {
				if abs, err := filepath.Abs(p); err == nil && !seen[abs] {
					seen[abs] = true
					files = append(files, abs)
				}
			}
			return nil
		})
	}
	sort.Strings(files)
	return files
}

func isHAROrTranscriptFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".har" || ext == ".jsonl"
}

type harDocument struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method   string `json:"method"`
				URL      string `json:"url"`
				PostData struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
			Response struct {
				Status  int `json:"status"`
				Content struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

func parseHARFile(path string) ([]observedHTTPEndpoint, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("protocol-net: read %s: %w", filepath.Base(path), err)
	}

	var doc harDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("protocol-net: parse HAR %s: %w", filepath.Base(path), err)
	}

	out := make([]observedHTTPEndpoint, 0, len(doc.Log.Entries))
	for _, entry := range doc.Log.Entries {
		method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
		if method == "" {
			method = http.MethodGet
		}
		reqPath := "/"
		if parsedURL, parseErr := url.Parse(entry.Request.URL); parseErr == nil && parsedURL.Path != "" {
			reqPath = parsedURL.Path
		}
		mediaType := normalizeMediaType(entry.Response.Content.MimeType)
		var respSchema map[string]any
		var keys []string
		if txt := strings.TrimSpace(entry.Response.Content.Text); txt != "" && (strings.Contains(mediaType, "json") || txt[0] == '{' || txt[0] == '[') {
			var parsed any
			dec := json.NewDecoder(strings.NewReader(txt))
			dec.UseNumber()
			if decErr := dec.Decode(&parsed); decErr == nil {
				respSchema = inferJSONSchema(parsed)
				if obj, ok := parsed.(map[string]any); ok {
					for k := range obj {
						keys = append(keys, k)
					}
					sort.Strings(keys)
				}
			}
		}

		out = append(out, observedHTTPEndpoint{
			Method:         method,
			Path:           reqPath,
			StatusCode:     entry.Response.Status,
			ContentType:    mediaType,
			ResponseSchema: respSchema,
			ResponseKeys:   keys,
			Source:         "har",
			LiveTestable:   false,
		})
	}
	return out, nil
}

func toPascalCase(s string) string {
	var b strings.Builder
	upperNext := true
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if upperNext && r >= 'a' && r <= 'z' {
				b.WriteRune(r - 'a' + 'A')
			} else {
				b.WriteRune(r)
			}
			upperNext = false
		} else {
			upperNext = true
		}
	}
	if b.Len() == 0 {
		return "Payload"
	}
	return b.String()
}
