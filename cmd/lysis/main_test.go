package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/firewall"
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

func TestRunInitAuditAndVerifyAuditCLI(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "bench-ws")

	// 1. lysis init --synthetic-benchmark
	var stdout, stderr bytes.Buffer
	code := run([]string{"init", "--dir", wsDir, "--run-id", "lysis-cli-test", "--synthetic-benchmark", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, stderr.String())
	}
	var initRes initOutput
	if err := json.Unmarshal(stdout.Bytes(), &initRes); err != nil {
		t.Fatalf("unmarshal init output: %v", err)
	}
	if initRes.Mode != schemas.ModeCleanRoom || !initRes.IsSyntheticBenchmark {
		t.Fatalf("unexpected init output: %+v", initRes)
	}

	// Refuse mode mutation via init.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"init", "--dir", wsDir, "--mode", "standard"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when attempting to mutate mode after init")
	}

	// Seed a minimal clean behavioral-spec.v1.json into firewall/sanitized-bundle/.
	spec := schemas.BehavioralSpec{
		SchemaVersion:                 schemas.VersionBehavioralSpec,
		RunID:                         "lysis-cli-test",
		CleanRoomSanitized:            true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{{Name: "flag", Value: "--db", Justification: "CLI flag"}},
		DataSchemas:                   map[string]map[string]any{},
		StateMachines:                 []schemas.StateMachine{},
		Interfaces:                    []schemas.InterfaceSpec{},
		UserJourneys:                  []schemas.UserJourney{},
	}
	rawSpec, _ := json.MarshalIndent(spec, "", "  ")
	bundleSpecPath := filepath.Join(wsDir, firewall.FirewallDirName, firewall.SanitizedBundleDirName, schemas.BehavioralSpecSchema)
	if err := os.WriteFile(bundleSpecPath, rawSpec, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. lysis audit --auto-approve-clean-audit --json
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"audit", "--dir", wsDir, "--auto-approve-clean-audit", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("audit code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	var auditRes auditOutput
	if err := json.Unmarshal(stdout.Bytes(), &auditRes); err != nil {
		t.Fatalf("unmarshal audit output: %v\n%s", err, stdout.String())
	}
	if !auditRes.Report.Passed || !auditRes.Promoted {
		t.Fatalf("expected clean audit + promotion, got %+v", auditRes)
	}

	// 3. lysis verify-audit --json
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify-audit", "--dir", wsDir, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verify-audit code=%d stderr=%s", code, stderr.String())
	}
	var verifyRes verifyAuditOutput
	if err := json.Unmarshal(stdout.Bytes(), &verifyRes); err != nil {
		t.Fatalf("unmarshal verify-audit output: %v", err)
	}
	if verifyRes.Status != "ok" || verifyRes.Entries != 3 {
		t.Fatalf("unexpected verify-audit output: %+v", verifyRes)
	}

	// 4. Tamper 1 byte in provenance ledger -> verify-audit fails.
	ledgerPath := filepath.Join(wsDir, firewall.FirewallDirName, firewall.ProvenanceLedgerFilename)
	rawLedger, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(rawLedger, []byte("lysis-cli-test"), []byte("lysis-cli-tesX"), 1)
	if err := os.WriteFile(ledgerPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"verify-audit", "--file", ledgerPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected verify-audit to fail after 1-byte tamper")
	}
}

func TestRunOracleServeLifecycle(t *testing.T) {
	dir := t.TempDir()
	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                "lysis-oracle-cli",
		OracleModesSupported: []string{"golden_fixture"},
		Normalizers:          map[string]schemas.Normalizer{},
		Tests:                []schemas.ConformanceTest{},
	}
	mPath := filepath.Join(dir, schemas.ConformanceManifestSchema)
	b, _ := json.Marshal(manifest)
	if err := os.WriteFile(mPath, b, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()

	var stdout, stderr bytes.Buffer
	code := runOracleServe(ctx, []string{"--manifest", mPath, "--listen", "127.0.0.1:0"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("oracle-serve exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "oracle proxy listening on") {
		t.Fatalf("expected listen banner, got stdout=%q", stdout.String())
	}
}

func TestRunVerifyUsageAndComplianceCLI(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "verify-ws")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "--dir", wsDir, "--run-id", "lysis-verify-cli", "--synthetic-benchmark"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, stderr.String())
	}

	// Omitting both --candidate and --compliance returns usage error (exit 2).
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", "--dir", wsDir}, &stdout, &stderr); code != 2 {
		t.Fatalf("verify without flags code = %d, want 2 (stderr=%s)", code, stderr.String())
	}

	// Compliance audit on uninitialized target-repo reports failure cleanly.
	stdout.Reset()
	stderr.Reset()
	code := run([]string{"verify", "--dir", wsDir, "--compliance", "--json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected verify --compliance to fail on empty target-repo, got code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
}

func TestRunMCPHTTPLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()

	var stdout, stderr bytes.Buffer
	code := runMCP(ctx, []string{"--http", "127.0.0.1:0"}, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("mcp --http exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "lysis mcp listening on http://") {
		t.Fatalf("expected listen banner, got stdout=%q", stdout.String())
	}
}

func TestRunDryRunBlueprintCLI(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "bp-ws")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "--dir", wsDir, "--run-id", "lysis-bp-cli", "--synthetic-benchmark"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code := run([]string{"run", "--dir", wsDir, "--target-kinds", "cli_tui,file_format_protocol", "--dry-run"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run --dry-run code=%d stderr=%s", code, stderr.String())
	}

	var raw map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
		t.Fatalf("invalid dry-run JSON: %v\n%s", err, stdout.String())
	}
	if raw["graph_id"] != "lysis-bp-cli" {
		t.Fatalf("graph_id = %v, want lysis-bp-cli", raw["graph_id"])
	}
	if _, ok := raw["isolation_policy"]; !ok {
		t.Fatalf("expected isolation_policy in clean-room blueprint")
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

func TestRunCompileIssuesSyncGitHubRequiresRepo(t *testing.T) {
	specsDir := filepath.Join("..", "..", "benchmarks", "lysis-bench-notes", "clean-spec")
	outDir := filepath.Join(t.TempDir(), "issues")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"compile-issues",
		"--specs-dir", specsDir,
		"--out-dir", outDir,
		"--lang", "typescript",
		"--sync-github",
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --sync-github is set without --github-repo")
	}
	if !strings.Contains(stderr.String(), "github_repo") {
		t.Fatalf("expected github_repo error message, got stderr=%q", stderr.String())
	}
}
