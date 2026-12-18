// Command lysis-bench-ini is ExoKomodo's Tier 1 zero-dependency INI-to-JSON & key-query
// CLI and file-format parser benchmark target.
// Dedicated to the public domain under MIT-0 (Copyright 2026 ExoKomodo).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const (
	exitOK       = 0
	exitSyntax   = 2
	exitNotFound = 3
)

type parseError struct {
	line int
	msg  string
}

func (e *parseError) Error() string {
	return fmt.Sprintf("ERR_INI_SYNTAX line %d: %s", e.line, e.msg)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return exitSyntax
	}

	switch args[0] {
	case "help", "-h", "--help":
		printHelp(stdout)
		return exitOK
	case "convert":
		return runConvert(args[1:], stdout, stderr)
	case "query":
		return runQuery(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(args[0], "-") || fileExists(args[0]) {
			return runDirect(args, stdout, stderr)
		}
		_, _ = fmt.Fprintf(stderr, "ERR_UNKNOWN_COMMAND: %s\n", args[0])
		return exitSyntax
	}
}

func runDirect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lysis-bench-ini", flag.ContinueOnError)
	fs.SetOutput(stderr)
	strict := fs.Bool("strict", false, "reject malformed INI syntax, unclosed headers, and duplicate keys")
	getKey := fs.String("get", "", "query a single key using section.key or key notation")
	format := fs.String("format", "", "output format: json (default for document conversion) or raw")
	if err := fs.Parse(args); err != nil {
		return exitSyntax
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitSyntax
	}
	return executeINI(fs.Arg(0), *strict, *getKey, *format, stdout, stderr)
}

func runConvert(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	strict := fs.Bool("strict", false, "reject malformed INI syntax, unclosed headers, and duplicate keys")
	format := fs.String("format", "json", "output format (json)")
	if err := fs.Parse(args); err != nil {
		return exitSyntax
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitSyntax
	}
	if strings.ToLower(strings.TrimSpace(*format)) != "json" {
		_, _ = fmt.Fprintf(stderr, "ERR_UNSUPPORTED_FORMAT: %s\n", *format)
		return exitSyntax
	}
	return executeINI(fs.Arg(0), *strict, "", "json", stdout, stderr)
}

func runQuery(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	fs.SetOutput(stderr)
	strict := fs.Bool("strict", false, "reject malformed INI syntax, unclosed headers, and duplicate keys")
	getKey := fs.String("get", "", "section.key or key to query")
	format := fs.String("format", "raw", "output format: raw or json")
	if err := fs.Parse(args); err != nil {
		return exitSyntax
	}
	if strings.TrimSpace(*getKey) == "" || fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitSyntax
	}
	return executeINI(fs.Arg(0), *strict, *getKey, *format, stdout, stderr)
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	strict := fs.Bool("strict", true, "enforce strict INI syntax validation")
	if err := fs.Parse(args); err != nil {
		return exitSyntax
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "ERR_INVALID_ARGS")
		return exitSyntax
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ERR_IO: %v\n", err)
		return exitNotFound
	}
	if _, err := parseINI(string(data), *strict); err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return exitSyntax
	}
	_, _ = fmt.Fprintln(stdout, "VALID")
	return exitOK
}

func executeINI(path string, strict bool, getKey, format string, stdout, stderr io.Writer) int {
	data, err := os.ReadFile(path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "ERR_IO: %v\n", err)
		return exitNotFound
	}
	doc, err := parseINI(string(data), strict)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return exitSyntax
	}

	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	if strings.TrimSpace(getKey) != "" {
		val, ok := lookupKey(doc, strings.TrimSpace(getKey))
		if !ok {
			_, _ = fmt.Fprintln(stderr, "ERR_KEY_NOT_FOUND")
			return exitNotFound
		}
		if fmtNorm == "json" {
			return writeJSON(stdout, stderr, val)
		}
		if fmtNorm != "" && fmtNorm != "raw" {
			_, _ = fmt.Fprintf(stderr, "ERR_UNSUPPORTED_FORMAT: %s\n", format)
			return exitSyntax
		}
		_, _ = fmt.Fprintf(stdout, "%v\n", val)
		return exitOK
	}

	if fmtNorm != "" && fmtNorm != "json" {
		_, _ = fmt.Fprintf(stderr, "ERR_UNSUPPORTED_FORMAT: %s\n", format)
		return exitSyntax
	}
	return writeJSON(stdout, stderr, doc)
}

func parseINI(input string, strict bool) (map[string]any, error) {
	doc := make(map[string]any)
	curSection := ""
	seenKeys := make(map[string]bool)

	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		if strings.HasPrefix(trimmed, "[") {
			closeIdx := strings.IndexByte(trimmed, ']')
			if closeIdx < 0 {
				if strict {
					return nil, &parseError{line: lineNum, msg: "unclosed section header"}
				}
				continue
			}
			secName := strings.TrimSpace(trimmed[1:closeIdx])
			trailing := strings.TrimSpace(trimmed[closeIdx+1:])
			if trailing != "" && !strings.HasPrefix(trailing, "#") && !strings.HasPrefix(trailing, ";") {
				if strict {
					return nil, &parseError{line: lineNum, msg: "unexpected trailing tokens after section header"}
				}
			}
			if secName == "" {
				if strict {
					return nil, &parseError{line: lineNum, msg: "empty section name"}
				}
				continue
			}
			curSection = secName
			if _, exists := doc[curSection]; !exists {
				doc[curSection] = make(map[string]any)
			}
			continue
		}

		key, rawVal, ok := strings.Cut(trimmed, "=")
		if !ok {
			if strict {
				return nil, &parseError{line: lineNum, msg: "expected key=value assignment"}
			}
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			if strict {
				return nil, &parseError{line: lineNum, msg: "empty key name"}
			}
			continue
		}

		fqKey := curSection + "\x00" + key
		if strict && seenKeys[fqKey] {
			return nil, &parseError{line: lineNum, msg: fmt.Sprintf("duplicate key %q", key)}
		}
		seenKeys[fqKey] = true

		val, err := parseScalarValue(rawVal, strict, lineNum)
		if err != nil {
			return nil, err
		}

		if curSection == "" {
			doc[key] = val
		} else {
			secMap, ok := doc[curSection].(map[string]any)
			if !ok {
				secMap = make(map[string]any)
				doc[curSection] = secMap
			}
			secMap[key] = val
		}
	}

	return doc, nil
}

func parseScalarValue(raw string, strict bool, lineNum int) (any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}

	if trimmed[0] == '"' || trimmed[0] == '\'' {
		quote := trimmed[0]
		end := -1
		for i := 1; i < len(trimmed); i++ {
			if trimmed[i] == quote && trimmed[i-1] != '\\' {
				end = i
				break
			}
		}
		if end < 0 {
			if strict {
				return nil, &parseError{line: lineNum, msg: "unclosed quoted string"}
			}
			return trimmed[1:], nil
		}
		trailing := strings.TrimSpace(trimmed[end+1:])
		if trailing != "" && !strings.HasPrefix(trailing, "#") && !strings.HasPrefix(trailing, ";") {
			if strict {
				return nil, &parseError{line: lineNum, msg: "unexpected trailing tokens after quoted string"}
			}
		}
		inner := trimmed[1:end]
		if quote == '"' {
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			inner = strings.ReplaceAll(inner, `\\`, `\`)
		}
		return inner, nil
	}

	// Strip inline comment preceded by whitespace for unquoted values.
	cleaned := stripInlineComment(trimmed)
	lower := strings.ToLower(cleaned)
	if lower == "true" {
		return true, nil
	}
	if lower == "false" {
		return false, nil
	}
	if n, err := strconv.ParseInt(cleaned, 10, 64); err == nil {
		return n, nil
	}
	return cleaned, nil
}

func stripInlineComment(s string) string {
	for i := 1; i < len(s); i++ {
		if (s[i] == '#' || s[i] == ';') && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func lookupKey(doc map[string]any, query string) (any, bool) {
	if sec, key, ok := strings.Cut(query, "."); ok {
		secRaw, exists := doc[sec]
		if !exists {
			return nil, false
		}
		secMap, ok := secRaw.(map[string]any)
		if !ok {
			return nil, false
		}
		val, found := secMap[key]
		return val, found
	}
	val, found := doc[query]
	return val, found
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintf(stderr, "ERR_ENCODE: %v\n", err)
		return exitSyntax
	}
	return exitOK
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func printHelp(w io.Writer) {
	_, _ = fmt.Fprintln(w, "lysis-bench-ini — Tier 1 Zero-Dependency INI-to-JSON & Key-Query CLI")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  lysis-bench-ini [--strict] [--get <section.key>] [--format <json|raw>] <file>")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Commands:")
	_, _ = fmt.Fprintln(w, "  convert [--strict] [--format <json>] <file>")
	_, _ = fmt.Fprintln(w, "  query [--strict] --get <section.key> [--format <raw|json>] <file>")
	_, _ = fmt.Fprintln(w, "  validate [--strict] <file>")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Options:")
	_, _ = fmt.Fprintln(w, "  --strict             Reject malformed INI syntax and duplicate keys (exit 2)")
	_, _ = fmt.Fprintln(w, "  --get <section.key>  Query a single section.key or global key (exit 3 if missing)")
	_, _ = fmt.Fprintln(w, "  --format <fmt>       Output format: json or raw")
}
