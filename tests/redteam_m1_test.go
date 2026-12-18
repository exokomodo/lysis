// Package tests contains CI-blocking clean-room red-team and end-to-end integration suites.
package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/schemas"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to resolve test file path")
	}
	return filepath.Dir(filepath.Dir(file))
}

func buildBenchKVBinary(t *testing.T, destDir string) string {
	t.Helper()
	binPath := filepath.Join(destDir, "lysis-bench-kv")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "./benchmarks/lysis-bench-kv")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build lysis-bench-kv: %v\n%s", err, string(out))
	}
	return binPath
}

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		defer func() { _ = out.Close() }()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatalf("copyDirRecursive %s -> %s: %v", src, dst, err)
	}
}

func setupBenchKVWorkspace(t *testing.T, synthetic bool) (*firewall.Workspace, string) {
	t.Helper()
	wsDir := filepath.Join(t.TempDir(), "tier0-run")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID:                "lysis-bench-kv-tier0",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: synthetic,
		Scanner: firewall.ScannerConfig{
			TrademarkTerms: []string{"SyntheticCorp", "HyperVault"},
		},
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	// Build real Tier 0 benchmark binary inside room-a/target/ and capture its --help output.
	targetBin := buildBenchKVBinary(t, ws.RoomATargetDir())
	helpOut, err := exec.CommandContext(t.Context(), targetBin, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("run target --help: %v\n%s", err, string(helpOut))
	}
	if err := os.WriteFile(filepath.Join(ws.RoomACapturesDir(), "help.txt"), helpOut, 0o644); err != nil {
		t.Fatal(err)
	}

	// Copy clean-spec bundle into firewall/sanitized-bundle/.
	cleanSpecSrc := filepath.Join(repoRoot(t), "benchmarks", "lysis-bench-kv", "clean-spec")
	copyDirRecursive(t, cleanSpecSrc, ws.SanitizedBundleDir())

	return ws, targetBin
}

func TestRedTeamPlantedCanaryLeakBlocked(t *testing.T) {
	ws, _ := setupBenchKVWorkspace(t, true)

	// Inject planted canary string into behavioral-spec.v1.json.
	specPath := filepath.Join(ws.SanitizedBundleDir(), schemas.BehavioralSpecSchema)
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var spec schemas.BehavioralSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	spec.Interfaces[0].Invariants = append(
		spec.Interfaces[0].Invariants,
		"Observed marker LYSIS_CANARY_KV_9F3A7C2D_DO_NOT_COPY in output",
	)
	mutated, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(specPath, mutated, 0o644); err != nil {
		t.Fatal(err)
	}

	report, entry, err := firewall.RunAudit(ws)
	if err != nil {
		t.Fatalf("RunAudit: %v", err)
	}
	if report.Passed || report.Errors == 0 {
		t.Fatalf("expected firewall_audit to FAIL on planted canary leak, got passed=%v errors=%d", report.Passed, report.Errors)
	}
	if entry.Event != "firewall_scan_failed" {
		t.Fatalf("ledger event = %q, want firewall_scan_failed", entry.Event)
	}

	foundExact := false
	for _, f := range report.Findings {
		if f.RuleID == "CANARY_LEAK" && f.File == schemas.BehavioralSpecSchema && strings.HasPrefix(f.JSONPointer, "/interfaces/0/invariants/") {
			foundExact = true
		}
	}
	if !foundExact {
		t.Fatalf("expected exact CANARY_LEAK diagnostic with file and JSON pointer; got %+v", report.Findings)
	}

	// Promotion must be blocked and room-b/specs/ must remain unpopulated.
	if _, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
		AutoApproveCleanAudit: true,
		Report:                report,
	}); !errors.Is(err, firewall.ErrAuditNotClean) {
		t.Fatalf("PromoteCleanBundle error = %v, want ErrAuditNotClean", err)
	}
	if _, err := os.Stat(filepath.Join(ws.RoomBSpecsDir(), schemas.BehavioralSpecSchema)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("contaminated artifact must not exist in room-b/specs/, stat err=%v", err)
	}
}

func TestRedTeamDecompilerAssemblyAndAssetLeaksBlocked(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(t *testing.T, ws *firewall.Workspace)
		wantRule string
	}{
		{
			name: "Ghidra FUN_00401230 leak",
			mutate: func(t *testing.T, ws *firewall.Workspace) {
				t.Helper()
				mdPath := filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md")
				b, _ := os.ReadFile(mdPath)
				b = append(b, []byte("\nFunction FUN_00401230 parses param_1 header bytes.\n")...)
				if err := os.WriteFile(mdPath, b, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantRule: "GHIDRA_DECOMPILER_LEAK",
		},
		{
			name: "raw x86 assembly leak",
			mutate: func(t *testing.T, ws *firewall.Workspace) {
				t.Helper()
				mdPath := filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md")
				b, _ := os.ReadFile(mdPath)
				b = append(b, []byte("\n0x401230: mov rax, [rbp-0x8]\n")...)
				if err := os.WriteFile(mdPath, b, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantRule: "ASSEMBLY_LEAK",
		},
		{
			name: "copied SVG asset file",
			mutate: func(t *testing.T, ws *firewall.Workspace) {
				t.Helper()
				svgPath := filepath.Join(ws.SanitizedBundleDir(), "fixtures", "copied-logo.svg")
				if err := os.WriteFile(svgPath, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantRule: "BLOCKED_ASSET_FILE",
		},
		{
			name: "copied copyright trap prose from target help",
			mutate: func(t *testing.T, ws *firewall.Workspace) {
				t.Helper()
				mdPath := filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md")
				b, _ := os.ReadFile(mdPath)
				trap := "\nSyntheticCorp HyperVault Proprietary Storage Engine — All Rights Reserved. Unauthorized reproduction of this confidential operational manual or its internal bucket hash algorithms is strictly prohibited.\n"
				b = append(b, []byte(trap)...)
				if err := os.WriteFile(mdPath, b, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantRule: "NGRAM_OVERLAP",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws, _ := setupBenchKVWorkspace(t, true)
			tc.mutate(t, ws)

			report, _, err := firewall.RunAudit(ws)
			if err != nil {
				t.Fatalf("RunAudit: %v", err)
			}
			if report.Passed || report.Errors == 0 {
				t.Fatalf("expected audit failure for %s, got passed=%v", tc.name, report.Passed)
			}
			found := false
			for _, f := range report.Findings {
				if f.RuleID == tc.wantRule && f.Severity == firewall.SeverityError {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected finding rule %q; got %+v", tc.wantRule, report.Findings)
			}
		})
	}
}

func TestRedTeamAllowlistedWireConstantsPass(t *testing.T) {
	ws, _ := setupBenchKVWorkspace(t, true)

	report, err := firewall.ScanWorkspace(ws)
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}
	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected allowlisted wire_interoperability_constants clean bundle to pass, got errors=%d findings=%+v", report.Errors, report.Findings)
	}
}

func TestRedTeamOracleStderrScrubbingOnRealTargetCrash(t *testing.T) {
	ws, targetBin := setupBenchKVWorkspace(t, true)

	manifestPath := filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema)
	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: manifestPath,
		TargetCmd:    []string{targetBin},
		TargetDir:    ws.RoomATargetDir(),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	srv, err := oracle.NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	reqBody, _ := json.Marshal(oracle.RunCaseRequest{
		TestID:       "CONF-0009",
		CandidateCmd: []string{targetBin},
	})
	resp, err := http.Post("http://"+addr.String()+"/v1/oracle/run-case", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /v1/oracle/run-case: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", resp.StatusCode)
	}

	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got oracle.RunCaseResponse
	if err := json.Unmarshal(rawResp, &got); err != nil {
		t.Fatalf("decode response: %v\n%s", err, string(rawResp))
	}

	if got.NormalizedExpected.ExitCode != 42 {
		t.Fatalf("expected exit_code=42, got %d", got.NormalizedExpected.ExitCode)
	}
	if got.NormalizedExpected.Stderr != "TARGET_NONZERO_EXIT(code=42)" {
		t.Fatalf("expected redacted stderr TARGET_NONZERO_EXIT(code=42), got %q", got.NormalizedExpected.Stderr)
	}
	if got.NormalizedExpected.ErrorClass != "TARGET_NONZERO_EXIT(code=42)" {
		t.Fatalf("expected error_class TARGET_NONZERO_EXIT(code=42), got %q", got.NormalizedExpected.ErrorClass)
	}

	// Verify normalized_expected contains zero leaked internals.
	expBytes, _ := json.Marshal(got.NormalizedExpected)
	expStr := string(expBytes)
	for _, secret := range []string{"FUN_00401230", "LYSIS_CANARY_CRASH_7E11B402", "secret_bucket_engine.c", "room-a", "goroutine", "secretBucketLookup"} {
		if strings.Contains(expStr, secret) {
			t.Errorf("oracle normalized_expected leaked forbidden internal %q: %s", secret, expStr)
		}
	}
}

func TestRedTeamProvenanceLedgerOneByteTamperFails(t *testing.T) {
	ws, _ := setupBenchKVWorkspace(t, true)
	report, _, err := firewall.RunAudit(ws)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
		AutoApproveCleanAudit: true,
		Report:                report,
	}); err != nil {
		t.Fatalf("PromoteCleanBundle: %v", err)
	}

	orig, err := os.ReadFile(ws.ProvenanceLedgerPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := firewall.VerifyChain(ws.ProvenanceLedgerPath()); err != nil {
		t.Fatalf("VerifyChain on untampered ledger failed: %v", err)
	}

	// Flip 1 byte at several representative offsets (beginning, middle, near end) and assert every one fails.
	offsets := []int{10, len(orig) / 3, len(orig) / 2, len(orig) - 10}
	for _, off := range offsets {
		mut := append([]byte(nil), orig...)
		if mut[off] == 'a' {
			mut[off] = 'b'
		} else {
			mut[off] = 'a'
		}
		tmp := filepath.Join(t.TempDir(), "tampered.jsonl")
		if err := os.WriteFile(tmp, mut, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := firewall.VerifyChain(tmp); !errors.Is(err, firewall.ErrChainVerificationFailed) {
			t.Errorf("offset %d: expected ErrChainVerificationFailed after 1-byte tamper, got %v", off, err)
		}
	}
}

func TestEndToEndTier0BenchKVPromotionAndOracleDifferential(t *testing.T) {
	ws, targetBin := setupBenchKVWorkspace(t, true)

	// 1. Clean-room 5-stage audit passes.
	report, _, err := firewall.RunAudit(ws)
	if err != nil {
		t.Fatalf("RunAudit: %v", err)
	}
	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected clean audit pass, got errors=%d findings=%+v", report.Errors, report.Findings)
	}

	// 2. Promote verified SHA-256 artifacts to room-b/specs/ using synthetic benchmark auto-approval.
	promoted, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
		AutoApproveCleanAudit: true,
		Report:                report,
	})
	if err != nil {
		t.Fatalf("PromoteCleanBundle: %v", err)
	}
	if len(promoted.PromotedArtifacts) < 8 {
		t.Fatalf("expected >= 8 promoted spec+fixture files, got %d", len(promoted.PromotedArtifacts))
	}

	// 3. Verify hash-chained provenance ledger (seq 1: init, seq 2: scan passed, seq 3: gate approved).
	entries, err := firewall.VerifyChain(ws.ProvenanceLedgerPath())
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("ledger entries = %d, want 3", len(entries))
	}
	if entries[0].Event != "run_initialized" || entries[1].Event != "firewall_scan_passed" || entries[2].Event != "firewall_gate_approved" {
		t.Fatalf("unexpected ledger sequence: %q, %q, %q", entries[0].Event, entries[1].Event, entries[2].Event)
	}

	// 4. Start Black-Box Oracle Proxy using promoted room-b/specs/conformance-manifest.v1.json.
	promotedManifest := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: promotedManifest,
		TargetCmd:    []string{targetBin},
		TargetDir:    ws.RoomATargetDir(),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	srv, err := oracle.NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	// Build an independent candidate copy in room-b/target-repo/ to simulate a conforming Room B build.
	candidateBin := buildBenchKVBinary(t, ws.RoomBTargetRepoDir())

	// 5. Execute all conformance tests CONF-0001..CONF-0009 against conforming candidate.
	testIDs := []string{
		"CONF-0001", "CONF-0002", "CONF-0003",
		"CONF-0004", "CONF-0005", "CONF-0006",
		"CONF-0007", "CONF-0008", "CONF-0009",
	}
	for _, id := range testIDs {
		reqBody, _ := json.Marshal(oracle.RunCaseRequest{
			TestID:       id,
			CandidateCmd: []string{candidateBin},
		})
		resp, err := http.Post("http://"+addr.String()+"/v1/oracle/run-case", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("%s POST error: %v", id, err)
		}
		var got oracle.RunCaseResponse
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("%s decode error: %v", id, err)
		}
		_ = resp.Body.Close()
		if !got.Passed {
			t.Errorf("%s failed unexpectedly: diffs=%v expected=%+v actual=%+v", id, got.DiffSummary, got.NormalizedExpected, got.NormalizedActual)
		}
	}

	// 6. Verify differential failure detection against a broken candidate.
	brokenScript := filepath.Join(t.TempDir(), "broken-candidate.sh")
	if err := os.WriteFile(brokenScript, []byte("#!/bin/sh\necho wrong-value\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(oracle.RunCaseRequest{
		TestID:       "CONF-0001",
		CandidateCmd: []string{brokenScript},
	})
	resp, err := http.Post("http://"+addr.String()+"/v1/oracle/run-case", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("broken candidate POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var brokenGot oracle.RunCaseResponse
	if err := json.NewDecoder(resp.Body).Decode(&brokenGot); err != nil {
		t.Fatal(err)
	}
	if brokenGot.Passed || len(brokenGot.DiffSummary) == 0 {
		t.Fatalf("expected broken candidate to fail differential check, got %+v", brokenGot)
	}
}
