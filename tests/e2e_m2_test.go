package tests

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/blueprints"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
)

func buildLysisBinary(t *testing.T, destDir string) string {
	t.Helper()
	binPath := filepath.Join(destDir, "lysis")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "./cmd/lysis")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build lysis CLI: %v\n%s", err, string(out))
	}
	return binPath
}

func runLysisCLI(t *testing.T, lysisBin string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), lysisBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("lysis %s failed: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func ensureTemplatesDirForE2E(t *testing.T) string {
	t.Helper()
	if dir, err := scaffolder.ResolveTemplatesDir(""); err == nil {
		return dir
	}

	// Self-contained fallback fixture for CI environments without a sibling exokomodo/templates checkout.
	dir := t.TempDir()
	makefile := `.PHONY: new
new:
	@if [ -e "$(DEST)" ]; then echo "DEST exists" >&2; exit 1; fi
	@mkdir -p "$(DEST)"
	@cp -a "$(LANG)/." "$(DEST)/"
`
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o644); err != nil {
		t.Fatal(err)
	}
	goDir := filepath.Join(dir, "golang")
	if err := os.MkdirAll(filepath.Join(goDir, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goDir, "Makefile"), []byte("SHELL := /usr/bin/env\n.SHELLFLAGS = bash -e -o pipefail -c\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module github.com/exokomodo/clean-kv\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEndToEndM2Tier0PipelineAndLiveOrganon(t *testing.T) {
	binDir := t.TempDir()
	lysisBin := buildLysisBinary(t, binDir)
	benchKVBin := buildBenchKVBinary(t, binDir)

	// Generate a real LKV1 corpus sample using lysis-bench-kv so format-corpus inspects authentic magic bytes.
	corpusDir := filepath.Join(t.TempDir(), "corpus")
	if err := os.MkdirAll(corpusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sampleLKV := filepath.Join(corpusDir, "sample.lkv")
	if out, err := exec.CommandContext(t.Context(), benchKVBin, "set", "--db", sampleLKV, "alpha", "one").CombinedOutput(); err != nil {
		t.Fatalf("seed sample.lkv: %v\n%s", err, string(out))
	}

	wsDir := filepath.Join(t.TempDir(), "m2-tier0-ws")

	// 1. lysis init
	runLysisCLI(
		t, lysisBin,
		"init",
		"--dir", wsDir,
		"--run-id", "lysis-m2-tier0",
		"--target", benchKVBin,
		"--synthetic-benchmark",
		"--trademarks", "SyntheticCorp,HyperVault",
		"--json",
	)

	// 2. lysis analyze (cli-probe + format-corpus -> Stage 2 reducers -> sanitized-bundle)
	analyzeRaw := runLysisCLI(
		t, lysisBin,
		"analyze",
		"--dir", wsDir,
		"--target", benchKVBin,
		"--corpus", corpusDir,
		"--adapters", "cli-probe,format-corpus",
		"--json",
	)
	var analyzeRes struct {
		AdaptersRun      []string `json:"adapters_run"`
		Features         int      `json:"features"`
		Interfaces       int      `json:"interfaces"`
		ConformanceTests int      `json:"conformance_tests"`
		WrittenFiles     []string `json:"written_files"`
	}
	if err := json.Unmarshal([]byte(analyzeRaw), &analyzeRes); err != nil {
		t.Fatalf("decode analyze output: %v\n%s", err, analyzeRaw)
	}
	if len(analyzeRes.AdaptersRun) != 2 {
		t.Fatalf("expected 2 adapters run, got %v", analyzeRes.AdaptersRun)
	}
	if analyzeRes.Features < 7 {
		t.Fatalf("expected >= 7 features (6 CLI commands + LKV1 format), got %d", analyzeRes.Features)
	}
	if analyzeRes.ConformanceTests < 7 {
		t.Fatalf("expected >= 7 conformance tests, got %d", analyzeRes.ConformanceTests)
	}

	// 3. lysis audit --promote --auto-approve-clean-audit
	auditRaw := runLysisCLI(
		t, lysisBin,
		"audit",
		"--dir", wsDir,
		"--promote",
		"--auto-approve-clean-audit",
		"--json",
	)
	var auditRes struct {
		Report   firewall.ContaminationReport `json:"report"`
		Promoted bool                         `json:"promoted"`
	}
	if err := json.Unmarshal([]byte(auditRaw), &auditRes); err != nil {
		t.Fatalf("decode audit output: %v\n%s", err, auditRaw)
	}
	if !auditRes.Report.Passed || auditRes.Report.Errors != 0 || !auditRes.Promoted {
		t.Fatalf("expected clean audit & promotion, got passed=%v errors=%d promoted=%v findings=%+v",
			auditRes.Report.Passed, auditRes.Report.Errors, auditRes.Promoted, auditRes.Report.Findings)
	}

	// Verify provenance hash chain.
	runLysisCLI(t, lysisBin, "verify-audit", "--dir", wsDir, "--json")

	// 4. lysis scaffold (Stage 3)
	templatesDir := ensureTemplatesDirForE2E(t)
	scaffoldRaw := runLysisCLI(
		t, lysisBin,
		"scaffold",
		"--dir", wsDir,
		"--lang", "golang",
		"--name", "clean-kv",
		"--templates-dir", templatesDir,
		"--with-cuj",
		"--json",
	)
	var scaffoldRes scaffolder.Result
	if err := json.Unmarshal([]byte(scaffoldRaw), &scaffoldRes); err != nil {
		t.Fatalf("decode scaffold output: %v\n%s", err, scaffoldRaw)
	}
	if scaffoldRes.CommitSHA == "" || len(scaffoldRes.CopiedSpecs) < 4 || len(scaffoldRes.GeneratedCUJs) == 0 {
		t.Fatalf("unexpected scaffold result: %+v", scaffoldRes)
	}
	if _, err := os.Stat(filepath.Join(scaffoldRes.DestDir, ".gitmodules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("scaffolded repo must not contain .gitmodules")
	}

	// 5. lysis compile-issues (Stage 4 -> room-b/issues/{ISS-XXXX.json, index.json, stage5-expand.json})
	compileRaw := runLysisCLI(
		t, lysisBin,
		"compile-issues",
		"--dir", wsDir,
		"--lang", "golang",
		"--json",
	)
	var compileRes struct {
		Result struct {
			Issues           []schemas.Issue `json:"issues"`
			Stage5ExpandPath string          `json:"stage5_expand_path"`
			IndexPath        string          `json:"index_path"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(compileRaw), &compileRes); err != nil {
		t.Fatalf("decode compile-issues output: %v\n%s", err, compileRaw)
	}
	if len(compileRes.Result.Issues) < 7 {
		t.Fatalf("expected >= 7 compiled issues, got %d", len(compileRes.Result.Issues))
	}
	if _, err := os.Stat(compileRes.Result.Stage5ExpandPath); err != nil {
		t.Fatalf("missing stage5-expand.json: %v", err)
	}

	// 6. Live Organon integration: submit Stages 1-4 blueprint, walk through firewall_signoff,
	// prove tainted room_a session is rejected with ERR_CLEAN_ROOM_TAINT_VIOLATION on room_b,
	// walk to expand_execution_graph, execute live graph_expand, and verify Stage 5 nodes become ready!
	organonBin, err := blueprints.ResolveOrganonBinary("")
	if errors.Is(err, blueprints.ErrOrganonNotFound) {
		t.Log("organon binary not available; skipping live Organon execution phase")
		return
	}
	if err != nil {
		t.Fatalf("ResolveOrganonBinary: %v", err)
	}

	orgDB := filepath.Join(t.TempDir(), "organon-m2.db")
	runRaw := runLysisCLI(
		t, lysisBin,
		"run",
		"--dir", wsDir,
		"--target-kinds", "cli_tui,file_format_protocol",
		"--organon-bin", organonBin,
		"--organon-db", orgDB,
		"--json",
	)
	var runRes struct {
		Submitted *blueprints.GraphSubmitResponse `json:"submitted"`
	}
	if err := json.Unmarshal([]byte(runRaw), &runRes); err != nil {
		t.Fatalf("decode lysis run output: %v\n%s", err, runRaw)
	}
	if runRes.Submitted == nil || runRes.Submitted.RunID == "" {
		t.Fatalf("expected submitted Organon run_id, got %s", runRaw)
	}
	runID := runRes.Submitted.RunID

	client := &blueprints.OrganonClient{
		BinaryPath: organonBin,
		DBPath:     orgDB,
	}

	claimAndComplete := func(nodeID, agentID, sessionID string, updates map[string]any) *blueprints.NodeClaimResponse {
		t.Helper()
		cl, claimErr := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
			RunID:     runID,
			NodeID:    nodeID,
			AgentID:   agentID,
			SessionID: sessionID,
		})
		if claimErr != nil {
			t.Fatalf("node_claim(%s, session=%s): %v", nodeID, sessionID, claimErr)
		}
		if _, compErr := client.NodeComplete(t.Context(), blueprints.NodeCompleteRequest{
			RunID:        runID,
			NodeID:       nodeID,
			LeaseID:      cl.LeaseID,
			StateUpdates: updates,
		}); compErr != nil {
			t.Fatalf("node_complete(%s): %v", nodeID, compErr)
		}
		return cl
	}

	// Stage 1-2 Room A work using session "sess-room-a-tainted" (permanently taints this session).
	const taintedSession = "sess-room-a-tainted"
	const firewallSession = "sess-firewall"
	const cleanRoomBSession = "sess-room-b-clean"

	claimAndComplete("ingest_target", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomASurfaceInventory: map[string]any{
			"target_kinds": []string{"cli_tui", "file_format_protocol"},
			"surfaces":     []string{"cli:set", "format:lkv1"},
		},
	})
	claimAndComplete("discover_surfaces", "ext-1", taintedSession, nil)
	claimAndComplete("ingestion_verify", "ext-1", taintedSession, nil)
	claimAndComplete("analysis_fanout", "ext-1", taintedSession, nil)
	claimAndComplete("analyze_dynamic", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomAFeatureFragments: []any{"cli-probe"},
	})
	claimAndComplete("analyze_data_protocol", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomASchemaFragments: map[string]any{"LKV1BinaryFrame": map[string]any{"type": "object"}},
	})
	claimAndComplete("analysis_join", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomAAmbiguities: []any{},
	})

	// Firewall cut-set.
	claimAndComplete("firewall_sanitize", "fw-1", firewallSession, nil)
	claimAndComplete("firewall_audit", "fw-1", firewallSession, nil)

	// Resolve firewall_signoff gate to unlock Room B (propose_architecture).
	status, err := client.GraphStatus(t.Context(), runID)
	if err != nil {
		t.Fatalf("graph_status before firewall_signoff: %v", err)
	}
	fwGateID := findOpenGateID(t, status, "firewall_signoff")
	if _, err := client.GateResolve(t.Context(), blueprints.GateResolveRequest{
		RunID:      runID,
		GateID:     fwGateID,
		Decision:   "approved",
		ResolvedBy: "auto:synthetic-benchmark",
		StateUpdates: map[string]any{
			blueprints.StateRoomBPromotedSpecDigests: map[string]any{"behavioral-spec.v1.json": "sha256:clean"},
		},
	}); err != nil {
		t.Fatalf("gate_resolve(firewall_signoff): %v", err)
	}

	// CRITICAL CLEAN-ROOM ENFORCEMENT CHECK:
	// Attempting to claim Room B node "propose_architecture" with the tainted Room A session
	// MUST be hard-rejected with ERR_CLEAN_ROOM_TAINT_VIOLATION!
	_, taintErr := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
		RunID:     runID,
		NodeID:    "propose_architecture",
		AgentID:   "ext-1",
		SessionID: taintedSession,
	})
	if taintErr == nil {
		t.Fatalf("expected ERR_CLEAN_ROOM_TAINT_VIOLATION when tainted room_a session claims room_b node")
	}
	var orgErr *blueprints.OrganonError
	if !errors.As(taintErr, &orgErr) || orgErr.Code != "ERR_CLEAN_ROOM_TAINT_VIOLATION" {
		t.Fatalf("expected ERR_CLEAN_ROOM_TAINT_VIOLATION, got %v", taintErr)
	}

	// Fresh Room B session succeeds and sees zero room_a_* keys in its hydrated state slice!
	archClaim := claimAndComplete("propose_architecture", "arch-1", cleanRoomBSession, map[string]any{
		blueprints.StateRoomBParityDecisions: map[string]any{"target_language": "golang", "sync_github_issues": false},
	})
	if sliceMap, ok := archClaim.Context["state_slice"].(map[string]any); ok {
		for k := range sliceMap {
			if strings.HasPrefix(k, "room_a_") {
				t.Fatalf("Room B worker received leaked Room A state key %q", k)
			}
		}
	}

	// Resolve architecture_gate and complete Stages 3-4 up to expand_execution_graph.
	status, err = client.GraphStatus(t.Context(), runID)
	if err != nil {
		t.Fatalf("graph_status before architecture_gate: %v", err)
	}
	archGateID := findOpenGateID(t, status, "architecture_gate")
	if _, err := client.GateResolve(t.Context(), blueprints.GateResolveRequest{
		RunID:      runID,
		GateID:     archGateID,
		Decision:   "approved",
		ResolvedBy: "@exokomodo/admins",
	}); err != nil {
		t.Fatalf("gate_resolve(architecture_gate): %v", err)
	}

	claimAndComplete("scaffold_project", "scaf-1", cleanRoomBSession, map[string]any{
		blueprints.StateRoomBTargetRepo: map[string]any{"path": scaffoldRes.DestDir, "language": "golang"},
	})
	claimAndComplete("scaffold_verify", "ver-1", cleanRoomBSession, nil)
	claimAndComplete("compile_issues", "comp-1", cleanRoomBSession, map[string]any{
		blueprints.StateRoomBCompiledIssues: []any{"ISS-0001"},
	})
	claimAndComplete("validate_issue_plan", "ver-1", cleanRoomBSession, nil)
	claimAndComplete("sync_github_issues", "comp-1", cleanRoomBSession, nil)

	// Execute live graph_expand via `lysis compile-issues --expand` targeting the live Organon run!
	expandOut := runLysisCLI(
		t, lysisBin,
		"compile-issues",
		"--dir", wsDir,
		"--lang", "golang",
		"--organon-run-id", runID,
		"--expand",
		"--organon-bin", organonBin,
		"--organon-db", orgDB,
		"--json",
	)
	var expRes struct {
		Expanded *blueprints.GraphMutationResponse `json:"expanded"`
	}
	if err := json.Unmarshal([]byte(expandOut), &expRes); err != nil {
		t.Fatalf("decode compile-issues --expand output: %v\n%s", err, expandOut)
	}
	if expRes.Expanded == nil || len(expRes.Expanded.AddedNodes) < 40 {
		t.Fatalf("expected >= 40 Stage 5 nodes materialized via graph_expand, got %+v", expRes.Expanded)
	}

	// Complete expand_execution_graph and verify sg_iss_0001.implement becomes ready for Room B workers!
	claimAndComplete(blueprints.DefaultStage4ExpandAnchor, "comp-1", cleanRoomBSession, nil)
	clImpl, err := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
		RunID:     runID,
		NodeID:    "sg_iss_0001.implement",
		AgentID:   "impl-1",
		SessionID: cleanRoomBSession,
	})
	if err != nil {
		t.Fatalf("expected sg_iss_0001.implement to be claimable after Stage 4 expansion: %v", err)
	}
	if clImpl.Status != "in_progress" || clImpl.LeaseID == "" {
		t.Fatalf("unexpected claim response for sg_iss_0001.implement: %+v", clImpl)
	}
}

func findOpenGateID(t *testing.T, status map[string]any, nodeID string) string {
	t.Helper()
	rawGates, ok := status["open_gates"].([]any)
	if !ok {
		t.Fatalf("graph_status missing open_gates for %s: %+v", nodeID, status)
	}
	for _, g := range rawGates {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		if gm["node_id"] == nodeID {
			if id, ok := gm["gate_id"].(string); ok && id != "" {
				return id
			}
		}
	}
	t.Fatalf("no open gate found for node %q in %+v", nodeID, rawGates)
	return ""
}
