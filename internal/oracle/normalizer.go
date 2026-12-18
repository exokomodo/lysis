// Package oracle implements Lysis's isolated Black-Box Oracle Proxy server,
// canonical differential normalizers, and strict Room A response scrubbing.
package oracle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	reISOTimestamp = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reUUID         = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reTempPath     = regexp.MustCompile(`(?:/private)?(?:/tmp|/var/folders/[^/\s"']+/[^/\s"']+/T|/var/tmp)/[^\s"':,;\)\]]+`)
	reFloatNumber  = regexp.MustCompile(`-?\d+\.\d+`)
)

// ApplyNormalizers applies the ordered list of normalizer names (resolved against manifest
// definitions first, then built-in canonical normalizers) to input.
func ApplyNormalizers(input string, names []string, defs map[string]schemas.Normalizer, extraPaths []string) (string, error) {
	out := normalizeLineEndings(input)
	for _, name := range names {
		if def, ok := defs[name]; ok {
			var err error
			out, err = applySchemaNormalizer(out, def, extraPaths)
			if err != nil {
				return "", fmt.Errorf("apply normalizer %q: %w", name, err)
			}
			continue
		}
		out = applyBuiltinNormalizer(out, name, extraPaths)
	}
	return out, nil
}

func applySchemaNormalizer(s string, n schemas.Normalizer, extraPaths []string) (string, error) {
	switch n.Kind {
	case "regex_replace":
		if n.Pattern == "" {
			return s, nil
		}
		re, err := regexp.Compile(n.Pattern)
		if err != nil {
			return "", fmt.Errorf("compile regex %q: %w", n.Pattern, err)
		}
		return re.ReplaceAllString(s, n.Replacement), nil
	case "path_placeholder":
		placeholder := n.Placeholder
		if placeholder == "" {
			placeholder = "<TMP>"
		}
		return normalizePaths(s, placeholder, extraPaths), nil
	case "json_canonicalize":
		return canonicalizeJSONIfValid(s), nil
	case "float_tolerance":
		return normalizeFloats(s, n.Tolerance), nil
	case "dom_a11y_projection":
		return ProjectDOMAccessibilityTree(s), nil
	default:
		return s, nil
	}
}

func applyBuiltinNormalizer(s, name string, extraPaths []string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "strip_iso_timestamps", "timestamps":
		return reISOTimestamp.ReplaceAllString(s, "<TS>")
	case "normalize_temp_paths", "temp_paths":
		return normalizePaths(s, "<TMP>", extraPaths)
	case "strip_uuids", "uuids":
		return reUUID.ReplaceAllString(s, "<UUID>")
	case "normalize_line_endings", "line_endings":
		return normalizeLineEndings(s)
	case "normalize_whitespace", "whitespace":
		return normalizeWhitespace(s)
	case "json_canonicalize", "json", "canonical_json":
		return canonicalizeJSONIfValid(s)
	case "dom_a11y_projection", "a11y":
		return ProjectDOMAccessibilityTree(s)
	default:
		return s
	}
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func normalizeWhitespace(s string) string {
	lines := strings.Split(normalizeLineEndings(s), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRight(line, " \t")
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func normalizePaths(s, placeholder string, extraPaths []string) string {
	out := s
	// Replace longest explicit extraPaths first to avoid partial prefix replacement.
	paths := make([]string, 0, len(extraPaths))
	for _, p := range extraPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		return len(paths[i]) > len(paths[j])
	})
	for _, p := range paths {
		out = strings.ReplaceAll(out, p, placeholder)
	}

	// Match full temporary paths before replacing bare os.TempDir() prefixes so Linux
	// runners (where os.TempDir() == "/tmp") normalize "/tmp/run-42/store.lkv" to "<TMP>"
	// instead of "<TMP>/run-42/store.lkv".
	out = reTempPath.ReplaceAllString(out, placeholder)
	if tmpDir := strings.TrimRight(os.TempDir(), string(os.PathSeparator)); tmpDir != "" && tmpDir != "/" {
		if reTmpChild, err := regexp.Compile(regexp.QuoteMeta(tmpDir) + `/[^\s"':,;\)\]]+`); err == nil {
			out = reTmpChild.ReplaceAllString(out, placeholder)
		}
		out = strings.ReplaceAll(out, tmpDir, placeholder)
	}
	return out
}

func normalizeFloats(s string, tolerance float64) string {
	if tolerance <= 0 {
		return s
	}
	precision := max(int(math.Ceil(-math.Log10(tolerance))), 0)
	return reFloatNumber.ReplaceAllStringFunc(s, func(tok string) string {
		f, err := strconv.ParseFloat(tok, 64)
		if err != nil {
			return tok
		}
		scale := math.Pow(10, float64(precision))
		rounded := math.Round(f*scale) / scale
		return strconv.FormatFloat(rounded, 'f', precision, 64)
	})
}

func canonicalizeJSONIfValid(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return s
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return s
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(parsed); err != nil {
		return s
	}
	return buf.String()
}
