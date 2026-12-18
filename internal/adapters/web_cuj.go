// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/schemas"
)

const (
	webCUJDefaultTimeout  = 5 * time.Second
	webCUJDefaultMaxDepth = 2
	webCUJDefaultMaxPages = 16
	webCUJMaxBodyBytes    = 2 << 20
)

// WebCUJAdapter is Lysis's built-in zero-external-tool Go net/http baseline adapter for
// web applications, OpenAPI discovery, semantic HTML landmarks/forms, and CUJ extraction.
type WebCUJAdapter struct {
	Timeout          time.Duration
	MaxDepth         int
	MaxPages         int
	AllowNonLoopback bool
}

// NewWebCUJAdapter constructs a built-in web-cuj-playwright Go baseline adapter.
func NewWebCUJAdapter() *WebCUJAdapter {
	return &WebCUJAdapter{
		Timeout:  webCUJDefaultTimeout,
		MaxDepth: webCUJDefaultMaxDepth,
		MaxPages: webCUJDefaultMaxPages,
	}
}

// Name returns the canonical adapter identifier.
func (a *WebCUJAdapter) Name() string {
	return "web-cuj-playwright"
}

// SupportedTargetKinds returns the target kinds supported by web-cuj-playwright.
func (a *WebCUJAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetWebAppAPI, schemas.TargetDesktopGUI}
}

// ProbeCapabilities reports built-in Go net/http web-cuj-playwright availability.
func (a *WebCUJAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-net-http", "go-html-a11y-crawler"},
		Notes:       "Built-in zero-external-tool net/http OpenAPI, ARIA landmark, form, and CUJ crawler",
	}, nil
}

type crawledPage struct {
	Path        string
	StatusCode  int
	ContentType string
	A11y        oracle.A11yTree
}

type openAPIOperation struct {
	Method      string
	Path        string
	OperationID string
	Statuses    []string
}

type webCrawlResult struct {
	BaseURL    *url.URL
	Pages      []crawledPage
	OpenAPIOps []openAPIOperation
	HasOpenAPI bool
}

// Discover crawls the target HTTP endpoint (bounded depth, SSRF/loopback protected)
// and emits semantic UI routes, landmarks, forms, and OpenAPI endpoint surfaces.
func (a *WebCUJAdapter) Discover(ctx context.Context, target TargetRef, workdir string) (SurfaceFragment, error) {
	crawl, err := a.crawlTarget(ctx, target, workdir)
	if err != nil {
		return SurfaceFragment{}, err
	}

	surfaces := make([]SurfaceEntry, 0, len(crawl.Pages)*3+len(crawl.OpenAPIOps))
	seenSurface := make(map[string]bool)
	addSurface := func(entry SurfaceEntry) {
		if entry.ID == "" || seenSurface[entry.ID] {
			return
		}
		seenSurface[entry.ID] = true
		surfaces = append(surfaces, entry)
	}

	for _, page := range crawl.Pages {
		landmarkRoles := make([]string, 0, len(page.A11y.Landmarks))
		for _, lm := range page.A11y.Landmarks {
			if !slices.Contains(landmarkRoles, lm.Role) {
				landmarkRoles = append(landmarkRoles, lm.Role)
			}
		}
		sort.Strings(landmarkRoles)

		addSurface(SurfaceEntry{
			ID:   "ui:route:" + normalizeRouteID(page.Path),
			Kind: "ui_route",
			Name: page.Path,
			Details: map[string]any{
				"status_code": page.StatusCode,
				"landmarks":   landmarkRoles,
				"headings":    len(page.A11y.Headings),
				"links":       len(page.A11y.Links),
				"forms":       len(page.A11y.Forms),
				"buttons":     len(page.A11y.Buttons),
			},
		})

		for _, role := range landmarkRoles {
			addSurface(SurfaceEntry{
				ID:   "ui:landmark:" + sanitizeSlug(role),
				Kind: "ui_landmark",
				Name: role,
				Details: map[string]any{
					"route": page.Path,
				},
			})
		}

		for _, fm := range page.A11y.Forms {
			controlNames := make([]string, 0, len(fm.Controls))
			for _, ctrl := range fm.Controls {
				if ctrl.Name != "" {
					controlNames = append(controlNames, ctrl.Name)
				}
			}
			addSurface(SurfaceEntry{
				ID:   fmt.Sprintf("ui:form:%s:%s", strings.ToLower(fm.Method), normalizeRouteID(fm.Action)),
				Kind: "ui_form",
				Name: fm.Method + " " + fm.Action,
				Details: map[string]any{
					"method":        fm.Method,
					"action":        fm.Action,
					"control_count": len(fm.Controls),
					"control_names": controlNames,
				},
			})
		}
	}

	for _, op := range crawl.OpenAPIOps {
		addSurface(SurfaceEntry{
			ID:   fmt.Sprintf("http:%s:%s", strings.ToLower(op.Method), normalizeRouteID(op.Path)),
			Kind: "http_endpoint",
			Name: op.Method + " " + op.Path,
			Details: map[string]any{
				"method":   op.Method,
				"path":     op.Path,
				"statuses": op.Statuses,
			},
		})
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: []TargetKind{schemas.TargetWebAppAPI},
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"pages_crawled":     len(crawl.Pages),
			"openapi_detected":  crawl.HasOpenAPI,
			"openapi_endpoints": len(crawl.OpenAPIOps),
		},
	}, nil
}

// Analyze crawls the target HTTP application and emits clean-room UI/web features,
// ui_view & http_endpoint interfaces, Critical User Journeys (CUJs), and HTTP conformance tests.
func (a *WebCUJAdapter) Analyze(ctx context.Context, target TargetRef, _ SurfaceInventory, workdir string) (AnalysisFragment, error) {
	crawl, err := a.crawlTarget(ctx, target, workdir)
	if err != nil {
		return AnalysisFragment{}, err
	}

	frag := AnalysisFragment{
		Adapter:          a.Name(),
		Features:         make([]schemas.Feature, 0),
		DataSchemas:      make(map[string]map[string]any),
		Interfaces:       make([]schemas.InterfaceSpec, 0),
		WireConstants:    make([]schemas.WireInteroperabilityConstant, 0),
		UserJourneys:     make([]schemas.UserJourney, 0),
		ConformanceTests: make([]schemas.ConformanceTest, 0),
		Ambiguities:      make([]string, 0),
		Metadata: map[string]any{
			"pages_crawled":     len(crawl.Pages),
			"openapi_detected":  crawl.HasOpenAPI,
			"openapi_endpoints": len(crawl.OpenAPIOps),
		},
	}

	featSeq := 1
	confSeq := 1
	cujSeq := 1
	seenRoute := make(map[string]bool)
	seenWire := make(map[string]bool)

	addWire := func(name, val, just string) {
		val = strings.TrimSpace(val)
		if val == "" || seenWire[val] {
			return
		}
		seenWire[val] = true
		frag.WireConstants = append(frag.WireConstants, schemas.WireInteroperabilityConstant{
			Name:          sanitizeConstantName(name),
			Value:         val,
			Justification: just,
		})
	}

	for _, page := range crawl.Pages {
		if seenRoute[page.Path] {
			continue
		}
		seenRoute[page.Path] = true

		featID := fmt.Sprintf("FEAT-%04d", featSeq)
		featSeq++
		confID := fmt.Sprintf("CONF-%04d", confSeq)
		confSeq++

		routeSlug := normalizeRouteID(page.Path)
		landmarkRoles := make([]string, 0, len(page.A11y.Landmarks))
		for _, lm := range page.A11y.Landmarks {
			if !slices.Contains(landmarkRoles, lm.Role) {
				landmarkRoles = append(landmarkRoles, lm.Role)
			}
		}
		sort.Strings(landmarkRoles)

		surfaceRefs := []string{"ui:route:" + routeSlug}
		for _, role := range landmarkRoles {
			surfaceRefs = append(surfaceRefs, "ui:landmark:"+sanitizeSlug(role))
		}

		invariants := []string{
			fmt.Sprintf("HTTP GET %s responds with status %d and semantic HTML document", page.Path, page.StatusCode),
		}
		if len(landmarkRoles) > 0 {
			invariants = append(invariants, "Exposes ARIA landmark roles: "+strings.Join(landmarkRoles, ", "))
		}
		if len(page.A11y.Headings) > 0 {
			invariants = append(invariants, fmt.Sprintf("Provides %d structured heading element(s) for accessible document outline", len(page.A11y.Headings)))
		}
		if len(page.A11y.Forms) > 0 {
			invariants = append(invariants, fmt.Sprintf("Provides %d interactive form workflow(s) with labeled controls", len(page.A11y.Forms)))
		}

		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               "web-view-" + routeSlug,
			Title:              "Render accessible web view at " + page.Path,
			Category:           "web-ui",
			SurfaceRefs:        surfaceRefs,
			EvidenceKinds:      []string{"http_a11y_crawl"},
			Confidence:         0.93,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{confID},
		})

		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:         "IF-UI-" + strings.ToUpper(strings.ReplaceAll(routeSlug, "-", "_")),
			Kind:       "ui_view",
			Endpoint:   page.Path,
			Method:     http.MethodGet,
			Invariants: invariants,
		})

		frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
			ID:         confID,
			FeatureID:  featID,
			Priority:   "required",
			OracleMode: "live_oracle_proxy",
			Runner:     "http",
			Input: map[string]any{
				"method": http.MethodGet,
				"path":   page.Path,
			},
			Expected: map[string]any{
				"status_code":  page.StatusCode,
				"content_type": "text/html",
			},
			Normalizers: []string{"dom_a11y_projection"},
			TimeoutMS:   5000,
		})

		frag.UserJourneys = append(frag.UserJourneys, schemas.UserJourney{
			ID:      fmt.Sprintf("CUJ-%04d", cujSeq),
			Actor:   "End User",
			Trigger: "Navigates to web view " + page.Path,
			Steps: []string{
				fmt.Sprintf("Request %s via browser or HTTP client", page.Path),
				"Verify semantic landmark hierarchy, headings, and navigation links are accessible",
			},
			ExpectedOutcome: fmt.Sprintf("View %s returns status %d with equivalent functional accessibility tree", page.Path, page.StatusCode),
		})
		cujSeq++

		addWire("http_route_"+routeSlug, page.Path, "HTTP route path required for web navigation interoperability")

		for _, fm := range page.A11y.Forms {
			formFeatID := fmt.Sprintf("FEAT-%04d", featSeq)
			featSeq++
			actionSlug := normalizeRouteID(fm.Action)
			methodLower := strings.ToLower(fm.Method)

			controlNames := make([]string, 0, len(fm.Controls))
			for _, ctrl := range fm.Controls {
				if ctrl.Name != "" {
					controlNames = append(controlNames, ctrl.Name)
					addWire("form_field_"+ctrl.Name, ctrl.Name, "Form input field name required for HTTP submission compatibility")
				}
			}

			formInvariants := []string{
				fmt.Sprintf("Form submits via HTTP %s to %s with %d accessible control(s)", fm.Method, fm.Action, len(fm.Controls)),
			}
			if len(controlNames) > 0 {
				formInvariants = append(formInvariants, "Form accepts named input fields: "+strings.Join(controlNames, ", "))
			}

			frag.Features = append(frag.Features, schemas.Feature{
				ID:                 formFeatID,
				Slug:               fmt.Sprintf("web-form-%s-%s", methodLower, actionSlug),
				Title:              fmt.Sprintf("Submit interactive form via %s %s", fm.Method, fm.Action),
				Category:           "web-ui",
				SurfaceRefs:        []string{fmt.Sprintf("ui:form:%s:%s", methodLower, actionSlug)},
				EvidenceKinds:      []string{"http_a11y_crawl"},
				Confidence:         0.92,
				ParityDecision:     "must-have",
				Dependencies:       []string{featID},
				ConformanceTestIDs: []string{},
			})

			frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
				ID:         fmt.Sprintf("IF-FORM-%s-%s", strings.ToUpper(methodLower), strings.ToUpper(strings.ReplaceAll(actionSlug, "-", "_"))),
				Kind:       "http_endpoint",
				Endpoint:   fm.Action,
				Method:     fm.Method,
				Invariants: formInvariants,
			})

			frag.UserJourneys = append(frag.UserJourneys, schemas.UserJourney{
				ID:      fmt.Sprintf("CUJ-%04d", cujSeq),
				Actor:   "End User",
				Trigger: fmt.Sprintf("Completes and submits %s form to %s", fm.Method, fm.Action),
				Steps: []string{
					fmt.Sprintf("Open view %s and locate accessible form targeting %s", page.Path, fm.Action),
					"Populate required labeled form controls and activate submit button",
				},
				ExpectedOutcome: fmt.Sprintf("Application processes %s %s submission and reflects updated state", fm.Method, fm.Action),
			})
			cujSeq++

			addWire("http_form_action_"+actionSlug, fm.Action, "Form action endpoint required for UI submission compatibility")
		}
	}

	if crawl.HasOpenAPI {
		addWire("openapi_spec_path", "/openapi.json", "OpenAPI discovery document path")
	}

	return frag, nil
}

func (a *WebCUJAdapter) crawlTarget(ctx context.Context, target TargetRef, workdir string) (*webCrawlResult, error) {
	rawURL := resolveHTTPTargetString(target)
	if rawURL == "" {
		return nil, errors.New("web-cuj-playwright: target.url (or http(s) target.path) is required")
	}
	allowNonLoop := a.AllowNonLoopback || boolFromMeta(target.Metadata, "allow_non_loopback")
	baseURL, err := validateHTTPTargetURL(rawURL, allowNonLoop)
	if err != nil {
		return nil, fmt.Errorf("web-cuj-playwright: %w", err)
	}

	timeout := a.Timeout
	if timeout <= 0 {
		timeout = webCUJDefaultTimeout
	}
	maxDepth := a.MaxDepth
	if maxDepth < 0 {
		maxDepth = webCUJDefaultMaxDepth
	}
	maxPages := a.MaxPages
	if maxPages <= 0 {
		maxPages = webCUJDefaultMaxPages
	}

	client := newSafeHTTPClient(baseURL, timeout)
	res := &webCrawlResult{
		BaseURL: baseURL,
	}

	// Probe /openapi.json if available.
	if ops, ok := fetchOpenAPIOperations(ctx, client, baseURL, workdir); ok {
		res.HasOpenAPI = true
		res.OpenAPIOps = ops
	}

	type queueItem struct {
		path  string
		depth int
	}
	startPath := baseURL.Path
	if startPath == "" {
		startPath = "/"
	}
	queue := []queueItem{{path: startPath, depth: 0}}
	visited := map[string]bool{startPath: true}

	for len(queue) > 0 && len(res.Pages) < maxPages {
		item := queue[0]
		queue = queue[1:]

		targetURL := resolveRelativePath(baseURL, item.path)
		if !sameOrigin(baseURL, targetURL) {
			continue
		}

		status, ct, body, fetchErr := doSafeHTTPGet(ctx, client, targetURL.String())
		if fetchErr != nil {
			if len(res.Pages) == 0 && item.depth == 0 {
				return nil, fmt.Errorf("web-cuj-playwright: fetch %s: %w", targetURL.String(), fetchErr)
			}
			continue
		}

		mediaType := normalizeMediaType(ct)
		if !strings.Contains(mediaType, "html") {
			continue
		}

		if strings.TrimSpace(workdir) != "" {
			if mkErr := os.MkdirAll(workdir, 0o700); mkErr == nil {
				fname := fmt.Sprintf("web-cuj-page-%s.html", normalizeRouteID(item.path))
				_ = os.WriteFile(filepath.Join(workdir, fname), body, 0o600)
			}
		}

		tree := oracle.ParseHTMLAccessibilityTree(string(body))
		res.Pages = append(res.Pages, crawledPage{
			Path:        item.path,
			StatusCode:  status,
			ContentType: mediaType,
			A11y:        tree,
		})

		if item.depth < maxDepth {
			for _, lnk := range tree.Links {
				href := strings.TrimSpace(lnk.Href)
				if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(strings.ToLower(href), "mailto:") || strings.HasPrefix(strings.ToLower(href), "javascript:") {
					continue
				}
				parsedRef, parseErr := url.Parse(href)
				if parseErr != nil {
					continue
				}
				resolved := targetURL.ResolveReference(parsedRef)
				if !sameOrigin(baseURL, resolved) {
					continue
				}
				nextPath := resolved.Path
				if nextPath == "" {
					nextPath = "/"
				}
				if strings.HasPrefix(nextPath, "/api/") || nextPath == "/openapi.json" {
					continue
				}
				if !visited[nextPath] {
					visited[nextPath] = true
					queue = append(queue, queueItem{path: nextPath, depth: item.depth + 1})
				}
			}
		}
	}

	sort.Slice(res.Pages, func(i, j int) bool {
		return res.Pages[i].Path < res.Pages[j].Path
	})
	return res, nil
}

func fetchOpenAPIOperations(ctx context.Context, client *http.Client, baseURL *url.URL, workdir string) ([]openAPIOperation, bool) {
	specURL := resolveRelativePath(baseURL, "/openapi.json")
	status, ct, body, err := doSafeHTTPGet(ctx, client, specURL.String())
	if err != nil || status < 200 || status >= 300 {
		return nil, false
	}
	if !strings.Contains(normalizeMediaType(ct), "json") && (len(body) == 0 || body[0] != '{') {
		return nil, false
	}

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false
	}
	pathsObj, ok := doc["paths"].(map[string]any)
	if !ok {
		return nil, false
	}

	if strings.TrimSpace(workdir) != "" {
		if mkErr := os.MkdirAll(workdir, 0o700); mkErr == nil {
			_ = os.WriteFile(filepath.Join(workdir, "openapi.json"), body, 0o600)
		}
	}

	httpMethods := []string{"get", "post", "put", "patch", "delete", "head", "options"}
	var ops []openAPIOperation
	for p, rawItem := range pathsObj {
		itemMap, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		for _, m := range httpMethods {
			opObj, ok := itemMap[m].(map[string]any)
			if !ok {
				continue
			}
			opID, _ := opObj["operationId"].(string)
			var statuses []string
			if respMap, ok := opObj["responses"].(map[string]any); ok {
				for code := range respMap {
					statuses = append(statuses, code)
				}
				sort.Strings(statuses)
			}
			ops = append(ops, openAPIOperation{
				Method:      strings.ToUpper(m),
				Path:        p,
				OperationID: strings.TrimSpace(opID),
				Statuses:    statuses,
			})
		}
	}

	sort.Slice(ops, func(i, j int) bool {
		if ops[i].Path != ops[j].Path {
			return ops[i].Path < ops[j].Path
		}
		return ops[i].Method < ops[j].Method
	})
	return ops, true
}

// --- Shared HTTP / SSRF Safety Helpers ---

func resolveHTTPTargetString(target TargetRef) string {
	if u := strings.TrimSpace(target.URL); u != "" {
		return u
	}
	p := strings.TrimSpace(target.Path)
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return p
	}
	return ""
}

func boolFromMeta(meta map[string]any, key string) bool {
	if meta == nil {
		return false
	}
	v, _ := meta[key].(bool)
	return v
}

func validateHTTPTargetURL(raw string, allowNonLoopback bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http and https are allowed)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("target URL host is required")
	}
	if u.User != nil {
		return nil, errors.New("credentials in target URL are not permitted")
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, errors.New("target URL hostname is required")
	}
	if isBlockedMetadataHost(host) {
		return nil, fmt.Errorf("refusing SSRF-unsafe target host %q", host)
	}

	if !allowNonLoopback {
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("SSRF safety: refusing non-loopback target host %q (only localhost/127.0.0.1/::1 allowed by default)", host)
			}
		}
	}

	return u, nil
}

func isBlockedMetadataHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return host == "metadata.google.internal"
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	return false
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func newSafeHTTPClient(baseURL *url.URL, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if !sameOrigin(baseURL, req.URL) {
				return errors.New("SSRF safety: blocked cross-origin redirect")
			}
			return nil
		},
	}
}

func resolveRelativePath(base *url.URL, reqPath string) *url.URL {
	out := *base
	if reqPath == "" {
		reqPath = "/"
	}
	if parsed, err := url.Parse(reqPath); err == nil {
		return base.ResolveReference(parsed)
	}
	out.Path = reqPath
	out.RawQuery = ""
	out.Fragment = ""
	return &out
}

func doSafeHTTPGet(ctx context.Context, client *http.Client, targetURL string) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Accept", "text/html, application/json;q=0.9, */*;q=0.1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, webCUJMaxBodyBytes))
	if err != nil {
		return resp.StatusCode, resp.Header.Get("Content-Type"), nil, err
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), body, nil
}

func normalizeMediaType(ct string) string {
	trimmed := strings.TrimSpace(strings.ToLower(ct))
	if semi := strings.IndexByte(trimmed, ';'); semi >= 0 {
		trimmed = strings.TrimSpace(trimmed[:semi])
	}
	return trimmed
}

func normalizeRouteID(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "root"
	}
	return sanitizeSlug(p)
}
