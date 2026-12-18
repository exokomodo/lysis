package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/schemas"
)

func TestRunVersionJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}

	var got versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if got.Version != "0.1.0-dev" || got.Commit == "" || got.GoVersion == "" {
		t.Fatalf("unexpected versionInfo: %+v", got)
	}
}

func TestRunVersionText(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "lysis 0.1.0-dev") {
		t.Fatalf("unexpected text output: %q", stdout.String())
	}
}

func TestRunDoctorJSON(t *testing.T) {
	fakeLookup := func(file string) (string, error) {
		switch file {
		case "organon":
			return "/usr/local/bin/organon", nil
		case "python3":
			return "/usr/bin/python3", nil
		default:
			return "", errors.New("not found")
		}
	}

	var stdout, stderr bytes.Buffer
	code := runWithLookup([]string{"doctor", "--json"}, &stdout, &stderr, fakeLookup)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}

	var got doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if got.Status != "ok" {
		t.Fatalf("status = %q, want ok", got.Status)
	}
	if got.EmbeddedSchemas != schemas.Count() || got.EmbeddedSchemas != 5 {
		t.Fatalf("embedded_schemas = %d, want 5", got.EmbeddedSchemas)
	}
	if got.AdapterProtocol != adapters.ProtocolVersion {
		t.Fatalf("adapter_protocol = %q, want %q", got.AdapterProtocol, adapters.ProtocolVersion)
	}
	if !got.Organon.Available || got.Organon.Path != "/usr/local/bin/organon" {
		t.Fatalf("unexpected organon probe: %+v", got.Organon)
	}
	if len(got.ExternalTools) != 6 {
		t.Fatalf("len(external_tools) = %d, want 6", len(got.ExternalTools))
	}
}

func TestRunDoctorText(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWithLookup([]string{"doctor"}, &stdout, &stderr, func(string) (string, error) {
		return "", errors.New("not found")
	})
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"status:", "embedded_schemas: 5", "organon:", "external_tools:"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor text output missing %q:\n%s", want, out)
		}
	}
}

func TestRunHelp(t *testing.T) {
	for _, args := range [][]string{{}, {"help"}, {"--help"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("args=%v exit code = %d, stderr = %s", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "lysis <command>") {
			t.Fatalf("args=%v missing usage header: %s", args, stdout.String())
		}
	}
}

func TestRunPlannedStubCommands(t *testing.T) {
	stubs := []string{
		"init",
		"run",
		"analyze",
		"audit",
		"scaffold",
		"compile-issues",
		"verify",
		"oracle-serve",
		"mcp",
	}
	for _, cmd := range stubs {
		var stdout, stderr bytes.Buffer
		code := run([]string{cmd}, &stdout, &stderr)
		if code != 2 {
			t.Errorf("command %q exit code = %d, want 2", cmd, code)
		}
		if !strings.Contains(stderr.String(), "Design 0003") {
			t.Errorf("command %q stderr = %q, want Design 0003 reference", cmd, stderr.String())
		}
	}
}

func TestRunUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"nonexistent"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), `unknown command "nonexistent"`) {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}
