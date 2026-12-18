package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleINI = `# Global application configuration
app_name = "demo-service"
debug = false

[server]
; Network settings
host = 127.0.0.1
port = 8080 # default port
tls = true
retries = -1
`

func TestINIParseConvertQueryAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.ini")
	if err := os.WriteFile(validPath, []byte(sampleINI), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Direct --format json conversion.
	var stdout, stderr bytes.Buffer
	code := run([]string{"--strict", "--format", "json", validPath}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("convert exit=%d stderr=%s", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if parsed["app_name"] != "demo-service" || parsed["debug"] != false {
		t.Fatalf("unexpected top-level keys: %+v", parsed)
	}
	srv, ok := parsed["server"].(map[string]any)
	if !ok || srv["host"] != "127.0.0.1" || srv["port"] != float64(8080) || srv["tls"] != true || srv["retries"] != float64(-1) {
		t.Fatalf("unexpected server section: %+v", parsed["server"])
	}

	// 2. --get section.key (raw & json).
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--get", "server.port", validPath}, &stdout, &stderr); code != exitOK || strings.TrimSpace(stdout.String()) != "8080" {
		t.Fatalf("--get server.port code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"query", "--strict", "--get", "server.tls", "--format", "json", validPath}, &stdout, &stderr); code != exitOK || strings.TrimSpace(stdout.String()) != "true" {
		t.Fatalf("query server.tls code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 3. Missing key -> exit 3.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--get", "server.nonexistent", validPath}, &stdout, &stderr); code != exitNotFound {
		t.Fatalf("missing key exit=%d, want %d", code, exitNotFound)
	}

	// 4. Missing file -> exit 3.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"convert", filepath.Join(dir, "missing.ini")}, &stdout, &stderr); code != exitNotFound {
		t.Fatalf("missing file exit=%d, want %d", code, exitNotFound)
	}

	// 5. Malformed INI under --strict -> exit 2.
	badPath := filepath.Join(dir, "bad.ini")
	if err := os.WriteFile(badPath, []byte("[unclosed\nkey = val\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--strict", "--format", "json", badPath}, &stdout, &stderr); code != exitSyntax {
		t.Fatalf("strict malformed exit=%d, want %d", code, exitSyntax)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", "--strict", validPath}, &stdout, &stderr); code != exitOK || strings.TrimSpace(stdout.String()) != "VALID" {
		t.Fatalf("validate valid exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
}
