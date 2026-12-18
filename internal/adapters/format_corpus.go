package adapters

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"github.com/exokomodo/lysis/internal/schemas"
)

// FormatCorpusAdapter is Lysis's built-in zero-external-tool Go baseline adapter for
// inspecting file formats, magic headers, binary framing, and structured text corpora.
type FormatCorpusAdapter struct{}

// NewFormatCorpusAdapter constructs a built-in format-corpus adapter.
func NewFormatCorpusAdapter() *FormatCorpusAdapter {
	return &FormatCorpusAdapter{}
}

// Name returns the canonical adapter identifier.
func (a *FormatCorpusAdapter) Name() string {
	return "format-corpus"
}

// SupportedTargetKinds returns the target kinds supported by format-corpus.
func (a *FormatCorpusAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetFileFormatProtocol}
}

// ProbeCapabilities reports built-in format-corpus availability (always available in pure Go).
func (a *FormatCorpusAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-format-inspector"},
		Notes:       "Built-in zero-external-tool magic byte, binary framing, and JSON/TOML/YAML/CSV schema inspector",
	}, nil
}

type detectedFormat struct {
	Slug          string
	Title         string
	SchemaName    string
	MagicASCII    string
	MagicHex      string
	Extension     string
	Inferred      map[string]any
	Invariants    []string
	WireConstants []schemas.WireInteroperabilityConstant
	SampleCount   int
}

// Discover inspects corpus files under target.Path (and any target.Metadata["corpus_paths"])
// to identify file formats and magic signatures without leaking Room A internals.
func (a *FormatCorpusAdapter) Discover(_ context.Context, target TargetRef, _ string) (SurfaceFragment, error) {
	files, err := collectCorpusFiles(target)
	if err != nil {
		return SurfaceFragment{}, err
	}

	detected, err := inspectCorpusFiles(files)
	if err != nil {
		return SurfaceFragment{}, err
	}

	surfaces := make([]SurfaceEntry, 0, len(detected))
	for _, df := range detected {
		details := map[string]any{
			"sample_count": df.SampleCount,
			"schema_name":  df.SchemaName,
		}
		if df.MagicHex != "" {
			details["magic_hex"] = df.MagicHex
		}
		if df.Extension != "" {
			details["extension"] = df.Extension
		}
		surfaces = append(surfaces, SurfaceEntry{
			ID:      "format:" + df.Slug,
			Kind:    "file_format",
			Name:    df.Slug,
			Details: details,
		})
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: []TargetKind{schemas.TargetFileFormatProtocol},
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"files_inspected":  len(files),
			"formats_detected": len(detected),
		},
	}, nil
}

// Analyze inspects corpus files and emits clean-room format features, inferred JSON Schemas,
// justified wire interoperability constants, file_format interfaces, and format conformance cases.
func (a *FormatCorpusAdapter) Analyze(_ context.Context, target TargetRef, _ SurfaceInventory, _ string) (AnalysisFragment, error) {
	files, err := collectCorpusFiles(target)
	if err != nil {
		return AnalysisFragment{}, err
	}

	detected, err := inspectCorpusFiles(files)
	if err != nil {
		return AnalysisFragment{}, err
	}

	frag := AnalysisFragment{
		Adapter:          a.Name(),
		Features:         make([]schemas.Feature, 0, len(detected)),
		DataSchemas:      make(map[string]map[string]any, len(detected)),
		Interfaces:       make([]schemas.InterfaceSpec, 0, len(detected)),
		WireConstants:    make([]schemas.WireInteroperabilityConstant, 0),
		ConformanceTests: make([]schemas.ConformanceTest, 0, len(detected)),
		Ambiguities:      make([]string, 0),
		Metadata: map[string]any{
			"files_inspected":  len(files),
			"formats_detected": len(detected),
		},
	}

	seenWire := make(map[string]bool)
	for idx, df := range detected {
		featID := fmt.Sprintf("FEAT-%04d", idx+1)
		confID := fmt.Sprintf("CONF-%04d", idx+1)

		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               "format-" + sanitizeSlug(df.Slug),
			Title:              df.Title,
			Category:           "data-format",
			SurfaceRefs:        []string{"format:" + df.Slug},
			EvidenceKinds:      []string{"format_corpus"},
			Confidence:         0.95,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{confID},
		})

		if df.Inferred != nil {
			frag.DataSchemas[df.SchemaName] = df.Inferred
		}

		for _, wc := range df.WireConstants {
			key := wc.Name + "=" + wc.Value
			if !seenWire[key] {
				seenWire[key] = true
				frag.WireConstants = append(frag.WireConstants, wc)
			}
		}

		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:         "IF-FMT-" + strings.ToUpper(strings.ReplaceAll(sanitizeSlug(df.Slug), "-", "_")),
			Kind:       "file_format",
			Invariants: df.Invariants,
		})

		expected := map[string]any{
			"format":      df.Slug,
			"schema_name": df.SchemaName,
		}
		if df.MagicHex != "" {
			expected["magic_hex"] = df.MagicHex
		}
		frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
			ID:         confID,
			FeatureID:  featID,
			Priority:   "required",
			OracleMode: "golden_fixture",
			Runner:     "format",
			Input: map[string]any{
				"format":      df.Slug,
				"schema_name": df.SchemaName,
			},
			Expected:    expected,
			Normalizers: []string{"canonical_json"},
			TimeoutMS:   5000,
		})
	}

	return frag, nil
}

func collectCorpusFiles(target TargetRef) ([]string, error) {
	var roots []string
	if p := strings.TrimSpace(target.Path); p != "" {
		roots = append(roots, p)
	}
	if target.Metadata != nil {
		switch raw := target.Metadata["corpus_paths"].(type) {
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
	if len(roots) == 0 {
		return nil, errors.New("format-corpus: at least one target path or corpus_paths entry is required")
	}

	var files []string
	seen := make(map[string]bool)
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("format-corpus: stat %s: %w", root, err)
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
			return nil, fmt.Errorf("format-corpus: walk %s: %w", root, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

func inspectCorpusFiles(files []string) ([]detectedFormat, error) {
	bySlug := make(map[string]*detectedFormat)
	for _, fpath := range files {
		data, err := os.ReadFile(fpath)
		if err != nil {
			return nil, fmt.Errorf("format-corpus: read %s: %w", filepath.Base(fpath), err)
		}
		if len(data) == 0 {
			continue
		}
		ext := strings.ToLower(filepath.Ext(fpath))
		df := classifyFormatBytes(data, ext)
		if df == nil {
			continue
		}
		if existing, ok := bySlug[df.Slug]; ok {
			existing.SampleCount++
			if existing.Inferred != nil && df.Inferred != nil {
				existing.Inferred, _ = mergeSchemaObjects(existing.SchemaName, existing.Inferred, df.Inferred)
			}
		} else {
			df.SampleCount = 1
			bySlug[df.Slug] = df
		}
	}

	slugs := make([]string, 0, len(bySlug))
	for k := range bySlug {
		slugs = append(slugs, k)
	}
	sort.Strings(slugs)

	out := make([]detectedFormat, 0, len(slugs))
	for _, k := range slugs {
		out = append(out, *bySlug[k])
	}
	return out, nil
}

func classifyFormatBytes(data []byte, ext string) *detectedFormat {
	// 1. Known binary magic signatures first.
	switch {
	case len(data) >= 8 && string(data[:4]) == "LKV1":
		return classifyLKV1(data, ext)
	case len(data) >= 16 && string(data[:16]) == "SQLite format 3\x00":
		return &detectedFormat{
			Slug:       "sqlite3",
			Title:      "Read and write SQLite 3 database container files",
			SchemaName: "SQLite3Container",
			MagicHex:   "hex:53514c69746520666f726d6174203300",
			Extension:  ext,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"magic", "page_size"},
				"properties": map[string]any{
					"magic":     map[string]any{"type": "string", "const": "hex:53514c69746520666f726d6174203300"},
					"page_size": map[string]any{"type": "integer", "minimum": 512},
				},
			},
			Invariants: []string{"Container header starts with the 16-byte SQLite format 3 magic sequence"},
			WireConstants: []schemas.WireInteroperabilityConstant{
				{Name: "sqlite3_magic_hex", Value: "hex:53514c69746520666f726d6174203300", Justification: "SQLite 3 file header magic bytes"},
			},
		}
	case len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04:
		return &detectedFormat{
			Slug:       "zip-archive",
			Title:      "Read and write ZIP archive containers",
			SchemaName: "ZipArchiveContainer",
			MagicHex:   "hex:504b0304",
			Extension:  ext,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"local_file_header_magic"},
				"properties": map[string]any{
					"local_file_header_magic": map[string]any{"type": "string", "const": "hex:504b0304"},
				},
			},
			Invariants: []string{"Archive entries begin with local file header signature 0x504b0304"},
			WireConstants: []schemas.WireInteroperabilityConstant{
				{Name: "zip_magic_hex", Value: "hex:504b0304", Justification: "ZIP local file header magic bytes"},
			},
		}
	case len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F':
		return &detectedFormat{
			Slug:       "elf-binary",
			Title:      "Inspect ELF executable container headers",
			SchemaName: "ELFContainer",
			MagicHex:   "hex:7f454c46",
			Extension:  ext,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"magic"},
				"properties": map[string]any{
					"magic": map[string]any{"type": "string", "const": "hex:7f454c46"},
				},
			},
			Invariants: []string{"Binary header starts with 4-byte ELF magic 0x7f454c46"},
			WireConstants: []schemas.WireInteroperabilityConstant{
				{Name: "elf_magic_hex", Value: "hex:7f454c46", Justification: "ELF binary header magic bytes"},
			},
		}
	case isMachOMagic(data):
		magicHex := "hex:" + hex.EncodeToString(data[:4])
		return &detectedFormat{
			Slug:       "macho-binary",
			Title:      "Inspect Mach-O executable container headers",
			SchemaName: "MachOContainer",
			MagicHex:   magicHex,
			Extension:  ext,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"magic"},
				"properties": map[string]any{
					"magic": map[string]any{"type": "string", "const": magicHex},
				},
			},
			Invariants: []string{"Binary header starts with 4-byte Mach-O magic identifier"},
			WireConstants: []schemas.WireInteroperabilityConstant{
				{Name: "macho_magic_hex", Value: magicHex, Justification: "Mach-O binary header magic bytes"},
			},
		}
	}

	// 2. Structured text formats (JSON, TOML, CSV/TSV, YAML).
	if utf8.Valid(data) {
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && (ext == ".json" || trimmed[0] == '{' || trimmed[0] == '[') {
			var parsed any
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&parsed); err == nil {
				return &detectedFormat{
					Slug:       "json-document",
					Title:      "Parse and serialize structured JSON documents",
					SchemaName: "JSONDocument",
					Extension:  ".json",
					Inferred:   inferJSONSchema(parsed),
					Invariants: []string{"Valid UTF-8 JSON conforming to inferred structural schema"},
				}
			}
		}

		if ext == ".toml" {
			var parsed map[string]any
			if err := toml.Unmarshal(trimmed, &parsed); err == nil && len(parsed) > 0 {
				return &detectedFormat{
					Slug:       "toml-document",
					Title:      "Parse and serialize structured TOML configuration files",
					SchemaName: "TOMLDocument",
					Extension:  ".toml",
					Inferred:   inferJSONSchema(parsed),
					Invariants: []string{"Valid UTF-8 TOML conforming to inferred configuration schema"},
				}
			}
		}

		if ext == ".csv" || ext == ".tsv" {
			delim := ','
			slug := "csv-table"
			schemaName := "CSVTable"
			if ext == ".tsv" {
				delim = '\t'
				slug = "tsv-table"
				schemaName = "TSVTable"
			}
			if schema := inferDelimitedSchema(trimmed, delim); schema != nil {
				return &detectedFormat{
					Slug:       slug,
					Title:      fmt.Sprintf("Parse and serialize delimited %s tabular records", strings.ToUpper(strings.TrimPrefix(ext, "."))),
					SchemaName: schemaName,
					Extension:  ext,
					Inferred:   schema,
					Invariants: []string{"Header-prefixed delimited rows conforming to inferred column schema"},
				}
			}
		}

		if ext == ".yaml" || ext == ".yml" {
			if schema := inferSimpleYAMLSchema(string(trimmed)); schema != nil {
				return &detectedFormat{
					Slug:       "yaml-document",
					Title:      "Parse and serialize structured YAML documents",
					SchemaName: "YAMLDocument",
					Extension:  ext,
					Inferred:   schema,
					Invariants: []string{"Valid UTF-8 YAML mapping conforming to inferred key schema"},
				}
			}
		}

		if ext == ".ini" || ext == ".cfg" || ext == ".conf" {
			if schema := inferINISchema(string(trimmed)); schema != nil {
				return &detectedFormat{
					Slug:       "ini-document",
					Title:      "Parse and query structured INI configuration files",
					SchemaName: "INIDocument",
					Extension:  ext,
					Inferred:   schema,
					Invariants: []string{"Valid UTF-8 INI document supporting [section] headers, # and ; comments, and key=value pairs"},
				}
			}
		}

		// Plain UTF-8 text files (e.g. help captures or logs) are not a structured wire format unless binary.
		return nil
	}

	// 3. Generic binary framing fallback (>= 4 bytes magic prefix).
	if len(data) >= 4 {
		magicHex := "hex:" + hex.EncodeToString(data[:4])
		return &detectedFormat{
			Slug:       "binary-framed-file",
			Title:      "Encode and decode custom binary framed container files",
			SchemaName: "BinaryFramedContainer",
			MagicHex:   magicHex,
			Extension:  ext,
			Inferred: map[string]any{
				"type":     "object",
				"required": []any{"magic_prefix", "min_length_bytes"},
				"properties": map[string]any{
					"magic_prefix":     map[string]any{"type": "string", "const": magicHex},
					"min_length_bytes": map[string]any{"type": "integer", "minimum": 4},
				},
			},
			Invariants: []string{"Binary files begin with the observed 4-byte framing header"},
			WireConstants: []schemas.WireInteroperabilityConstant{
				{Name: "binary_header_magic", Value: magicHex, Justification: "Observed 4-byte binary file header magic"},
			},
		}
	}
	return nil
}

func classifyLKV1(data []byte, ext string) *detectedFormat {
	version := int(data[4])
	flags := int(data[5])
	count := int(binary.BigEndian.Uint16(data[6:8]))
	_ = count

	return &detectedFormat{
		Slug:       "lkv1",
		Title:      "Serialize and validate checksummed LKV1 binary storage files",
		SchemaName: "LKV1BinaryFrame",
		MagicASCII: "LKV1",
		MagicHex:   "hex:4c4b5631",
		Extension:  ext,
		Inferred: map[string]any{
			"type":     "object",
			"required": []any{"magic", "version", "flags", "count", "entries", "crc32_ieee"},
			"properties": map[string]any{
				"magic":   map[string]any{"type": "string", "const": "LKV1"},
				"version": map[string]any{"type": "integer", "const": version},
				"flags":   map[string]any{"type": "integer", "const": flags},
				"count":   map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
				"entries": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":     "object",
						"required": []any{"key", "value"},
						"properties": map[string]any{
							"key":   map[string]any{"type": "string"},
							"value": map[string]any{"type": "string"},
						},
					},
				},
				"crc32_ieee": map[string]any{"type": "integer", "minimum": 0},
			},
		},
		Invariants: []string{
			"Starts with 4-byte ASCII magic LKV1 followed by 1-byte version, 1-byte flags, and big-endian uint16 entry count",
			"Terminates with a 4-byte big-endian IEEE CRC32 checksum over all preceding bytes",
		},
		WireConstants: []schemas.WireInteroperabilityConstant{
			{Name: "lkv1_magic_ascii", Value: "LKV1", Justification: "Binary container header magic bytes required for format interoperability"},
			{Name: "lkv1_magic_hex", Value: "hex:4c4b5631", Justification: "Hexadecimal encoding of the 4-byte binary header magic"},
		},
	}
}

func isMachOMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	magic := binary.BigEndian.Uint32(data[:4])
	switch magic {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe:
		return true
	default:
		return false
	}
}

func inferJSONSchema(v any) map[string]any {
	switch x := v.(type) {
	case nil:
		return map[string]any{"type": "null"}
	case bool:
		return map[string]any{"type": "boolean"}
	case string:
		return map[string]any{"type": "string"}
	case int, int64, uint64:
		return map[string]any{"type": "integer"}
	case float64:
		return map[string]any{"type": "number"}
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return map[string]any{"type": "integer"}
		}
		return map[string]any{"type": "number"}
	case []any:
		if len(x) == 0 {
			return map[string]any{"type": "array"}
		}
		return map[string]any{
			"type":  "array",
			"items": inferJSONSchema(x[0]),
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		props := make(map[string]any, len(keys))
		req := make([]any, 0, len(keys))
		for _, k := range keys {
			props[k] = inferJSONSchema(x[k])
			req = append(req, k)
		}
		return map[string]any{
			"type":       "object",
			"required":   req,
			"properties": props,
		}
	default:
		return map[string]any{"type": "string"}
	}
}

func inferDelimitedSchema(data []byte, delim rune) map[string]any {
	r := csv.NewReader(bytes.NewReader(data))
	r.Comma = delim
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 || len(rows[0]) == 0 {
		return nil
	}
	header := rows[0]
	props := make(map[string]any, len(header))
	req := make([]any, 0, len(header))
	for _, col := range header {
		colName := strings.TrimSpace(col)
		if colName == "" {
			continue
		}
		props[colName] = map[string]any{"type": "string"}
		req = append(req, colName)
	}
	if len(props) == 0 {
		return nil
	}
	return map[string]any{
		"type": "array",
		"items": map[string]any{
			"type":       "object",
			"required":   req,
			"properties": props,
		},
	}
}

func inferSimpleYAMLSchema(text string) map[string]any {
	props := make(map[string]any)
	var req []any
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}
		typ := "string"
		switch val {
		case "true", "false":
			typ = "boolean"
		case "":
			typ = "object"
		}
		if _, exists := props[key]; !exists {
			props[key] = map[string]any{"type": typ}
			req = append(req, key)
		}
	}
	if len(props) == 0 {
		return nil
	}
	return map[string]any{
		"type":       "object",
		"required":   req,
		"properties": props,
	}
}

func inferINISchema(text string) map[string]any {
	rootProps := make(map[string]any)
	sections := make(map[string]map[string]any)
	curSection := ""

	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			sec := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if sec != "" {
				curSection = sec
				if _, exists := sections[curSection]; !exists {
					sections[curSection] = make(map[string]any)
				}
			}
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}
		typ := inferINIScalarType(val)
		if curSection == "" {
			rootProps[key] = map[string]any{"type": typ}
		} else {
			sections[curSection][key] = map[string]any{"type": typ}
		}
	}

	for sec, props := range sections {
		secKeys := make([]string, 0, len(props))
		for k := range props {
			secKeys = append(secKeys, k)
		}
		sort.Strings(secKeys)
		req := make([]any, 0, len(secKeys))
		for _, k := range secKeys {
			req = append(req, k)
		}
		rootProps[sec] = map[string]any{
			"type":       "object",
			"required":   req,
			"properties": props,
		}
	}

	if len(rootProps) == 0 {
		return nil
	}
	topKeys := make([]string, 0, len(rootProps))
	for k := range rootProps {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	req := make([]any, 0, len(topKeys))
	for _, k := range topKeys {
		req = append(req, k)
	}
	return map[string]any{
		"type":       "object",
		"required":   req,
		"properties": rootProps,
	}
}

func inferINIScalarType(val string) string {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "true" || lower == "false" {
		return "boolean"
	}
	if len(lower) > 0 {
		allDigits := true
		start := 0
		if lower[0] == '-' || lower[0] == '+' {
			start = 1
		}
		if start < len(lower) {
			for i := start; i < len(lower); i++ {
				if lower[i] < '0' || lower[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return "integer"
			}
		}
	}
	return "string"
}
