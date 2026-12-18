// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	reSafeExportName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	reJSSourceMapRef = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s]+)`)
)

// BytecodeBundleAdapter is Lysis's built-in zero-external-tool Go baseline adapter for
// WebAssembly (.wasm) modules, ZIP-packaged bytecode bundles (JAR, Python wheel, ZIP),
// and JavaScript bundles with source-map detection.
type BytecodeBundleAdapter struct{}

// NewBytecodeBundleAdapter constructs a built-in bytecode-bundle adapter.
func NewBytecodeBundleAdapter() *BytecodeBundleAdapter {
	return &BytecodeBundleAdapter{}
}

// Name returns the canonical adapter identifier.
func (a *BytecodeBundleAdapter) Name() string {
	return "bytecode-bundle"
}

// SupportedTargetKinds returns the target kinds supported by bytecode-bundle.
func (a *BytecodeBundleAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetBytecodeVM}
}

// ProbeCapabilities reports built-in bytecode-bundle availability (always available in pure Go).
func (a *BytecodeBundleAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-archive-zip", "go-pure-wasm-parser"},
		Notes:       "Built-in zero-external-tool WebAssembly section parser, ZIP/JAR/wheel scanner, and JS source-map detector",
	}, nil
}

// WasmSummary captures sanitized structural metadata extracted from a WebAssembly binary module.
type WasmSummary struct {
	Version         uint32            `json:"version"`
	TypeCount       int               `json:"type_count"`
	ImportCount     int               `json:"import_count"`
	ImportModules   []string          `json:"import_modules,omitempty"`
	FunctionCount   int               `json:"function_count"`
	MemoryCount     int               `json:"memory_count"`
	ExportCount     int               `json:"export_count"`
	Exports         []WasmExportEntry `json:"exports,omitempty"`
	CustomSections  []string          `json:"custom_sections,omitempty"`
	HasSourceMap    bool              `json:"has_source_map"`
	SectionsPresent []string          `json:"sections_present"`
}

// WasmExportEntry represents one sanitized export entry from a WebAssembly Export section.
type WasmExportEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type detectedBundle struct {
	Slug          string
	Kind          string
	Title         string
	SchemaName    string
	MagicHex      string
	MagicName     string
	Wasm          *WasmSummary
	EntryCount    int
	ClassCount    int
	PythonCount   int
	JSCount       int
	WasmCount     int
	SourceMaps    int
	Inferred      map[string]any
	Invariants    []string
	WireConstants []schemas.WireInteroperabilityConstant
}

// Discover scans target files/archives for WebAssembly modules, JAR/wheel/ZIP archives,
// and JavaScript bundles with source-map indicators.
func (a *BytecodeBundleAdapter) Discover(_ context.Context, target TargetRef, _ string) (SurfaceFragment, error) {
	files, err := collectBundleTargetFiles(target)
	if err != nil {
		return SurfaceFragment{}, err
	}

	bundles, err := inspectBytecodeFiles(files)
	if err != nil {
		return SurfaceFragment{}, err
	}

	surfaces := make([]SurfaceEntry, 0, len(bundles)*2)
	for _, b := range bundles {
		details := map[string]any{
			"bundle_kind": b.Kind,
			"entry_count": b.EntryCount,
			"source_maps": b.SourceMaps,
		}
		if b.Wasm != nil {
			details["wasm_version"] = b.Wasm.Version
			details["type_count"] = b.Wasm.TypeCount
			details["import_count"] = b.Wasm.ImportCount
			details["function_count"] = b.Wasm.FunctionCount
			details["memory_count"] = b.Wasm.MemoryCount
			details["export_count"] = b.Wasm.ExportCount
			details["custom_sections"] = b.Wasm.CustomSections
			details["sections_present"] = b.Wasm.SectionsPresent
		}
		if b.ClassCount > 0 {
			details["class_count"] = b.ClassCount
		}
		if b.PythonCount > 0 {
			details["python_count"] = b.PythonCount
		}
		if b.JSCount > 0 {
			details["js_count"] = b.JSCount
		}
		surfaces = append(surfaces, SurfaceEntry{
			ID:      "bytecode:" + b.Slug,
			Kind:    "bytecode_bundle",
			Name:    b.Slug,
			Details: details,
		})

		if b.Wasm != nil {
			for _, exp := range b.Wasm.Exports {
				surfaces = append(surfaces, SurfaceEntry{
					ID:   "wasm:export:" + sanitizeSlug(exp.Name),
					Kind: "wasm_export",
					Name: exp.Name,
					Details: map[string]any{
						"export_kind": exp.Kind,
					},
				})
			}
		}
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: []TargetKind{schemas.TargetBytecodeVM},
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"files_inspected":  len(files),
			"bundles_detected": len(bundles),
		},
	}, nil
}

// Analyze inspects bytecode artifacts and emits clean-room features, inferred module schemas,
// wire constants, interfaces, and conformance metadata without copying raw JS or Wasm instructions.
func (a *BytecodeBundleAdapter) Analyze(_ context.Context, target TargetRef, _ SurfaceInventory, _ string) (AnalysisFragment, error) {
	files, err := collectBundleTargetFiles(target)
	if err != nil {
		return AnalysisFragment{}, err
	}

	bundles, err := inspectBytecodeFiles(files)
	if err != nil {
		return AnalysisFragment{}, err
	}

	frag := AnalysisFragment{
		Adapter:          a.Name(),
		Features:         make([]schemas.Feature, 0, len(bundles)),
		DataSchemas:      make(map[string]map[string]any, len(bundles)),
		Interfaces:       make([]schemas.InterfaceSpec, 0, len(bundles)),
		WireConstants:    make([]schemas.WireInteroperabilityConstant, 0),
		ConformanceTests: make([]schemas.ConformanceTest, 0, len(bundles)),
		Ambiguities:      make([]string, 0),
		Metadata: map[string]any{
			"files_inspected":  len(files),
			"bundles_detected": len(bundles),
		},
	}

	seenWire := make(map[string]bool)
	for idx, b := range bundles {
		featID := fmt.Sprintf("FEAT-%04d", idx+1)
		confID := fmt.Sprintf("CONF-%04d", idx+1)

		surfaceRefs := []string{"bytecode:" + b.Slug}
		if b.Wasm != nil {
			for _, exp := range b.Wasm.Exports {
				surfaceRefs = append(surfaceRefs, "wasm:export:"+sanitizeSlug(exp.Name))
			}
		}

		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               "bytecode-" + sanitizeSlug(b.Slug),
			Title:              b.Title,
			Category:           "bytecode-vm",
			SurfaceRefs:        surfaceRefs,
			EvidenceKinds:      []string{"bytecode_bundle_scan"},
			Confidence:         0.94,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{confID},
		})

		if b.Inferred != nil {
			frag.DataSchemas[b.SchemaName] = b.Inferred
		}

		for _, wc := range b.WireConstants {
			key := wc.Name + "=" + wc.Value
			if !seenWire[key] {
				seenWire[key] = true
				frag.WireConstants = append(frag.WireConstants, wc)
			}
		}

		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:         "IF-BC-" + strings.ToUpper(strings.ReplaceAll(sanitizeSlug(b.Slug), "-", "_")),
			Kind:       "library_api",
			Invariants: b.Invariants,
		})

		expected := map[string]any{
			"bundle_kind": b.Kind,
			"schema_name": b.SchemaName,
		}
		if b.MagicHex != "" {
			expected["magic_hex"] = b.MagicHex
		}
		if b.Wasm != nil {
			expected["export_count"] = b.Wasm.ExportCount
			expected["memory_count"] = b.Wasm.MemoryCount
		}

		frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
			ID:         confID,
			FeatureID:  featID,
			Priority:   "required",
			OracleMode: "golden_fixture",
			Runner:     "library",
			Input: map[string]any{
				"bundle_kind": b.Kind,
				"schema_name": b.SchemaName,
			},
			Expected:    expected,
			Normalizers: []string{"canonical_json"},
			TimeoutMS:   5000,
		})
	}

	return frag, nil
}

// ParseWasmModule parses a pure WebAssembly binary module (\x00asm) and returns sanitized
// structural counts for Type, Import, Function, Memory, Export, and Custom sections.
func ParseWasmModule(data []byte) (*WasmSummary, error) {
	if len(data) < 8 || !bytes.Equal(data[:4], []byte{0x00, 'a', 's', 'm'}) {
		return nil, errors.New("bytecode-bundle: invalid WebAssembly magic header")
	}

	version := binary.LittleEndian.Uint32(data[4:8])
	summary := &WasmSummary{
		Version:         version,
		SectionsPresent: make([]string, 0),
	}

	pos := 8
	for pos < len(data) {
		secID := data[pos]
		pos++

		secSize, nextPos, err := readULEB128(data, pos)
		if err != nil {
			return nil, fmt.Errorf("bytecode-bundle: read wasm section %d length: %w", secID, err)
		}
		pos = nextPos
		if secSize > uint64(len(data)-pos) {
			return nil, fmt.Errorf("bytecode-bundle: truncated wasm section %d", secID)
		}
		payload := data[pos : pos+int(secSize)]
		pos += int(secSize)

		secName := wasmSectionName(secID)
		if !slices.Contains(summary.SectionsPresent, secName) {
			summary.SectionsPresent = append(summary.SectionsPresent, secName)
		}

		switch secID {
		case 0: // Custom section
			name, _, nameErr := readWasmName(payload, 0)
			if nameErr == nil {
				cleanName := sanitizeWasmName(name)
				if cleanName != "" && !slices.Contains(summary.CustomSections, cleanName) {
					summary.CustomSections = append(summary.CustomSections, cleanName)
				}
				if strings.EqualFold(name, "sourceMappingURL") {
					summary.HasSourceMap = true
				}
			}
		case 1: // Type section
			if count, _, countErr := readULEB128(payload, 0); countErr == nil {
				summary.TypeCount = int(count)
			}
		case 2: // Import section
			parseWasmImportSection(payload, summary)
		case 3: // Function section
			if count, _, countErr := readULEB128(payload, 0); countErr == nil {
				summary.FunctionCount = int(count)
			}
		case 5: // Memory section
			if count, _, countErr := readULEB128(payload, 0); countErr == nil {
				summary.MemoryCount = int(count)
			}
		case 7: // Export section
			parseWasmExportSection(payload, summary)
		}
	}

	sort.Strings(summary.CustomSections)
	sort.Strings(summary.ImportModules)
	sort.Slice(summary.Exports, func(i, j int) bool {
		if summary.Exports[i].Name != summary.Exports[j].Name {
			return summary.Exports[i].Name < summary.Exports[j].Name
		}
		return summary.Exports[i].Kind < summary.Exports[j].Kind
	})
	return summary, nil
}

func parseWasmImportSection(payload []byte, summary *WasmSummary) {
	count, p, err := readULEB128(payload, 0)
	if err != nil {
		return
	}
	summary.ImportCount = int(count)
	for range count {
		modName, nextP, err := readWasmName(payload, p)
		if err != nil {
			return
		}
		p = nextP
		_, nextP, err = readWasmName(payload, p)
		if err != nil {
			return
		}
		p = nextP
		if p >= len(payload) {
			return
		}
		kind := payload[p]
		p++
		// Advance past import descriptor payload.
		switch kind {
		case 0x00: // func typeidx
			_, p, err = readULEB128(payload, p)
		case 0x01: // table: reftype + limits
			if p < len(payload) {
				p++
				p, err = skipWasmLimits(payload, p)
			}
		case 0x02: // memory: limits
			p, err = skipWasmLimits(payload, p)
		case 0x03: // global: valtype + mut
			if p+2 <= len(payload) {
				p += 2
			} else {
				return
			}
		default:
			return
		}
		if err != nil {
			return
		}
		if cleanMod := sanitizeWasmName(modName); cleanMod != "" && !slices.Contains(summary.ImportModules, cleanMod) {
			summary.ImportModules = append(summary.ImportModules, cleanMod)
		}
	}
}

func parseWasmExportSection(payload []byte, summary *WasmSummary) {
	count, p, err := readULEB128(payload, 0)
	if err != nil {
		return
	}
	summary.ExportCount = int(count)
	for range count {
		name, nextP, err := readWasmName(payload, p)
		if err != nil {
			return
		}
		p = nextP
		if p >= len(payload) {
			return
		}
		kindByte := payload[p]
		p++
		_, nextP, err = readULEB128(payload, p)
		if err != nil {
			return
		}
		p = nextP

		if clean := sanitizeWasmName(name); clean != "" {
			summary.Exports = append(summary.Exports, WasmExportEntry{
				Name: clean,
				Kind: wasmExportKindName(kindByte),
			})
		}
	}
}

func skipWasmLimits(data []byte, p int) (int, error) {
	if p >= len(data) {
		return p, errors.New("truncated limits")
	}
	flags := data[p]
	p++
	var err error
	_, p, err = readULEB128(data, p)
	if err != nil {
		return p, err
	}
	if flags&0x01 != 0 {
		_, p, err = readULEB128(data, p)
		if err != nil {
			return p, err
		}
	}
	return p, nil
}

func readWasmName(data []byte, pos int) (string, int, error) {
	n, p, err := readULEB128(data, pos)
	if err != nil {
		return "", pos, err
	}
	if n > uint64(len(data)-p) {
		return "", pos, errors.New("truncated wasm string")
	}
	return string(data[p : p+int(n)]), p + int(n), nil
}

func readULEB128(data []byte, pos int) (uint64, int, error) {
	var result uint64
	var shift uint
	for {
		if pos >= len(data) {
			return 0, pos, errors.New("unexpected EOF in LEB128")
		}
		b := data[pos]
		pos++
		result |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, pos, nil
		}
		shift += 7
		if shift >= 64 {
			return 0, pos, errors.New("LEB128 overflow")
		}
	}
}

func wasmSectionName(id byte) string {
	switch id {
	case 0:
		return "custom"
	case 1:
		return "type"
	case 2:
		return "import"
	case 3:
		return "function"
	case 4:
		return "table"
	case 5:
		return "memory"
	case 6:
		return "global"
	case 7:
		return "export"
	case 8:
		return "start"
	case 9:
		return "element"
	case 10:
		return "code"
	case 11:
		return "data"
	case 12:
		return "datacount"
	default:
		return fmt.Sprintf("section_%d", id)
	}
}

func wasmExportKindName(k byte) string {
	switch k {
	case 0x00:
		return "func"
	case 0x01:
		return "table"
	case 0x02:
		return "memory"
	case 0x03:
		return "global"
	default:
		return "unknown"
	}
}

func sanitizeWasmName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || !reSafeExportName.MatchString(trimmed) || reUnsafeBinarySym.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

func collectBundleTargetFiles(target TargetRef) ([]string, error) {
	var roots []string
	if p := strings.TrimSpace(target.Path); p != "" {
		roots = append(roots, p)
	}
	if target.Metadata != nil {
		for _, key := range []string{"bundle_paths", "corpus_paths"} {
			switch raw := target.Metadata[key].(type) {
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
	}
	if len(roots) == 0 {
		return nil, errors.New("bytecode-bundle: target.path or bundle_paths metadata is required")
	}

	var files []string
	seen := make(map[string]bool)
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("bytecode-bundle: stat %s: %w", root, err)
		}
		if !info.IsDir() {
			abs, err := filepath.Abs(root)
			if err != nil {
				return nil, err
			}
			if !seen[abs] {
				seen[abs] = true
				files = append(files, abs)
			}
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && p != root {
					return filepath.SkipDir
				}
				return nil
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				return err
			}
			if !seen[abs] {
				seen[abs] = true
				files = append(files, abs)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("bytecode-bundle: walk %s: %w", root, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

func inspectBytecodeFiles(files []string) ([]detectedBundle, error) {
	bySlug := make(map[string]*detectedBundle)
	jsCount := 0
	jsSourceMaps := 0

	for _, fpath := range files {
		ext := strings.ToLower(filepath.Ext(fpath))
		data, err := os.ReadFile(fpath)
		if err != nil {
			return nil, fmt.Errorf("bytecode-bundle: read %s: %w", filepath.Base(fpath), err)
		}

		// 1. WebAssembly binary module (\0asm).
		if len(data) >= 8 && bytes.Equal(data[:4], []byte{0x00, 'a', 's', 'm'}) {
			summary, err := ParseWasmModule(data)
			if err != nil {
				return nil, err
			}
			b := buildWasmDetectedBundle(summary)
			bySlug[b.Slug] = b
			continue
		}

		// 2. ZIP-based archives (.jar, .whl, .zip).
		if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04 {
			b, err := inspectZipBundle(fpath, ext, data)
			if err == nil && b != nil {
				if existing, ok := bySlug[b.Slug]; ok {
					existing.EntryCount += b.EntryCount
					existing.ClassCount += b.ClassCount
					existing.PythonCount += b.PythonCount
					existing.JSCount += b.JSCount
					existing.WasmCount += b.WasmCount
					existing.SourceMaps += b.SourceMaps
				} else {
					bySlug[b.Slug] = b
				}
			}
			continue
		}

		// 3. JavaScript bundles and source maps.
		switch ext {
		case ".js", ".mjs", ".cjs":
			jsCount++
			if reJSSourceMapRef.Match(data) {
				jsSourceMaps++
			}
		case ".map":
			jsSourceMaps++
		}
	}

	if jsCount > 0 {
		invariants := []string{
			fmt.Sprintf("Detected %d JavaScript bundle file(s) with %d source-map indicator(s)", jsCount, jsSourceMaps),
			"Clean-room specification captures observable behavior only without copying bundled script source",
		}
		bySlug["js-bundle"] = &detectedBundle{
			Slug:       "js-bundle",
			Kind:       "js_bundle",
			Title:      "Implement client-side JavaScript bundle functional behavior",
			SchemaName: "JSBundleProfile",
			EntryCount: jsCount,
			JSCount:    jsCount,
			SourceMaps: jsSourceMaps,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"bundle_kind", "js_file_count", "source_map_count"},
				"properties": map[string]any{
					"bundle_kind":      map[string]any{"type": "string", "const": "js_bundle"},
					"js_file_count":    map[string]any{"type": "integer", "minimum": 1},
					"source_map_count": map[string]any{"type": "integer", "minimum": 0},
				},
			},
			Invariants: invariants,
		}
	}

	slugs := make([]string, 0, len(bySlug))
	for k := range bySlug {
		slugs = append(slugs, k)
	}
	sort.Strings(slugs)
	out := make([]detectedBundle, 0, len(slugs))
	for _, k := range slugs {
		out = append(out, *bySlug[k])
	}
	return out, nil
}

func buildWasmDetectedBundle(summary *WasmSummary) *detectedBundle {
	exportNames := make([]string, 0, len(summary.Exports))
	for _, e := range summary.Exports {
		exportNames = append(exportNames, fmt.Sprintf("%s (%s)", e.Name, e.Kind))
	}
	invariants := []string{
		fmt.Sprintf("WebAssembly binary version %d with %d type(s), %d import(s), %d function(s), %d memory(ies), and %d export(s)",
			summary.Version, summary.TypeCount, summary.ImportCount, summary.FunctionCount, summary.MemoryCount, summary.ExportCount),
	}
	if len(exportNames) > 0 {
		invariants = append(invariants, "Observed module exports: "+strings.Join(exportNames, ", "))
	}
	if summary.HasSourceMap {
		invariants = append(invariants, "Module declares a sourceMappingURL custom section")
	}

	sourceMaps := 0
	if summary.HasSourceMap {
		sourceMaps = 1
	}

	return &detectedBundle{
		Slug:       "wasm-module",
		Kind:       "wasm_module",
		Title:      "Implement WebAssembly module exported interface behavior",
		SchemaName: "WasmModuleProfile",
		MagicHex:   "hex:0061736d",
		MagicName:  "wasm_magic_hex",
		Wasm:       summary,
		EntryCount: len(summary.SectionsPresent),
		WasmCount:  1,
		SourceMaps: sourceMaps,
		Inferred: map[string]any{
			"type":     "object",
			"required": []any{"magic", "version", "type_count", "import_count", "function_count", "memory_count", "export_count"},
			"properties": map[string]any{
				"magic":          map[string]any{"type": "string", "const": "hex:0061736d"},
				"version":        map[string]any{"type": "integer", "const": int(summary.Version)},
				"type_count":     map[string]any{"type": "integer", "minimum": 0},
				"import_count":   map[string]any{"type": "integer", "minimum": 0},
				"function_count": map[string]any{"type": "integer", "minimum": 0},
				"memory_count":   map[string]any{"type": "integer", "minimum": 0},
				"export_count":   map[string]any{"type": "integer", "minimum": 0},
			},
		},
		Invariants: invariants,
		WireConstants: []schemas.WireInteroperabilityConstant{
			{
				Name:          "wasm_magic_hex",
				Value:         "hex:0061736d",
				Justification: "WebAssembly binary format 4-byte header magic sequence",
			},
		},
	}
}

func inspectZipBundle(_ string, ext string, data []byte) (*detectedBundle, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}

	var (
		hasManifest bool
		hasDistInfo bool
		classCount  int
		pyCount     int
		jsCount     int
		wasmCount   int
		sourceMaps  int
	)

	for _, f := range zr.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		lower := strings.ToLower(name)
		if strings.EqualFold(name, "META-INF/MANIFEST.MF") {
			hasManifest = true
		}
		if strings.Contains(lower, ".dist-info/metadata") {
			hasDistInfo = true
		}
		switch {
		case strings.HasSuffix(lower, ".class"):
			classCount++
		case strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pyc"):
			pyCount++
		case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs"):
			jsCount++
		case strings.HasSuffix(lower, ".wasm"):
			wasmCount++
		case strings.HasSuffix(lower, ".map"):
			sourceMaps++
		}
	}

	kind := "zip_bundle"
	slug := "zip-bytecode-bundle"
	title := "Inspect and re-implement packaged ZIP bytecode bundle behavior"
	schemaName := "ZipBytecodeBundle"
	switch {
	case ext == ".jar" || hasManifest || classCount > 0:
		kind = "jvm_jar"
		slug = "jvm-jar-archive"
		title = "Re-implement packaged JVM JAR bytecode behavior"
		schemaName = "JVMJarBundle"
	case ext == ".whl" || hasDistInfo:
		kind = "python_wheel"
		slug = "python-wheel-package"
		title = "Re-implement packaged Python wheel module behavior"
		schemaName = "PythonWheelBundle"
	}

	invariants := []string{
		fmt.Sprintf("ZIP container (%s) holds %d archived member(s)", kind, len(zr.File)),
		fmt.Sprintf("Member inventory: %d class, %d python, %d js, %d wasm, %d source-map file(s)", classCount, pyCount, jsCount, wasmCount, sourceMaps),
	}

	return &detectedBundle{
		Slug:        slug,
		Kind:        kind,
		Title:       title,
		SchemaName:  schemaName,
		MagicHex:    "hex:504b0304",
		MagicName:   "zip_bundle_magic_hex",
		EntryCount:  len(zr.File),
		ClassCount:  classCount,
		PythonCount: pyCount,
		JSCount:     jsCount,
		WasmCount:   wasmCount,
		SourceMaps:  sourceMaps,
		Inferred: map[string]any{
			"type":     "object",
			"required": []any{"bundle_kind", "entry_count", "source_map_count"},
			"properties": map[string]any{
				"bundle_kind":      map[string]any{"type": "string", "const": kind},
				"entry_count":      map[string]any{"type": "integer", "minimum": 0},
				"class_count":      map[string]any{"type": "integer", "minimum": 0},
				"python_count":     map[string]any{"type": "integer", "minimum": 0},
				"js_count":         map[string]any{"type": "integer", "minimum": 0},
				"wasm_count":       map[string]any{"type": "integer", "minimum": 0},
				"source_map_count": map[string]any{"type": "integer", "minimum": 0},
			},
		},
		Invariants: invariants,
		WireConstants: []schemas.WireInteroperabilityConstant{
			{
				Name:          "zip_bundle_magic_hex",
				Value:         "hex:504b0304",
				Justification: "ZIP archive local file header magic bytes for bytecode packaging",
			},
		},
	}, nil
}

// isBytecodeBundleFile checks if a single file is a .wasm, .jar, .whl, .zip, or .js bundle.
func isBytecodeBundleFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".wasm", ".jar", ".whl", ".zip", ".js", ".mjs", ".cjs":
		return true
	}
	hdr, err := readMagicPrefix(path, 4)
	if err != nil || len(hdr) < 4 {
		return false
	}
	return bytes.Equal(hdr, []byte{0x00, 'a', 's', 'm'})
}
