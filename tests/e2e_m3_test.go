package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/blueprints"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/exokomodo/lysis/internal/verify"
)

func buildBenchINIBinary(t *testing.T, destDir string) string {
	t.Helper()
	binPath := filepath.Join(destDir, "lysis-bench-ini")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "./benchmarks/lysis-bench-ini")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build lysis-bench-ini: %v\n%s", err, string(out))
	}
	return binPath
}

func buildFailingCandidateBinary(t *testing.T, destDir string) string {
	t.Helper()
	srcDir := filepath.Join(destDir, "failing-candidate-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/failingcandidate\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main
import ("fmt"; "os")
func main() {
	fmt.Fprintln(os.Stderr, "DELIBERATE_CANDIDATE_FAILURE")
	os.Exit(99)
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(destDir, "failing-candidate")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build failing candidate: %v\n%s", err, string(out))
	}
	return binPath
}

// buildCleanRoomINICandidate compiles a fresh clean-room INI-to-JSON CLI from scratch
// strictly implementing the promoted behavioral specification (zero Room A references).
func buildCleanRoomINICandidate(t *testing.T, destDir string) string {
	t.Helper()
	srcDir := filepath.Join(destDir, "clean-ini-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/cleanini\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

func dispatch(args []string) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "convert":
		fs := flag.NewFlagSet("convert", flag.ContinueOnError)
		strict := fs.Bool("strict", false, "")
		format := fs.String("format", "json", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 || *format != "json" {
			return 2
		}
		return handleFile(fs.Arg(0), *strict, "", "json")
	case "query":
		fs := flag.NewFlagSet("query", flag.ContinueOnError)
		strict := fs.Bool("strict", false, "")
		getKey := fs.String("get", "", "")
		format := fs.String("format", "raw", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 || *getKey == "" {
			return 2
		}
		return handleFile(fs.Arg(0), *strict, *getKey, *format)
	case "validate":
		fs := flag.NewFlagSet("validate", flag.ContinueOnError)
		strict := fs.Bool("strict", true, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return 2
		}
		raw, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return 3
		}
		if _, err := decodeINI(string(raw), *strict); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 2
		}
		fmt.Println("VALID")
		return 0
	default:
		fs := flag.NewFlagSet("clean-ini", flag.ContinueOnError)
		strict := fs.Bool("strict", false, "")
		getKey := fs.String("get", "", "")
		format := fs.String("format", "", "")
		if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
			return 2
		}
		return handleFile(fs.Arg(0), *strict, *getKey, *format)
	}
}

func handleFile(path string, strict bool, getKey, format string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR_IO: %v\n", err)
		return 3
	}
	doc, err := decodeINI(string(raw), strict)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 2
	}
	if getKey != "" {
		var val any
		var ok bool
		if sec, key, hasDot := strings.Cut(getKey, "."); hasDot {
			if m, isMap := doc[sec].(map[string]any); isMap {
				val, ok = m[key]
			}
		} else {
			val, ok = doc[getKey]
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "ERR_KEY_NOT_FOUND")
			return 3
		}
		if format == "json" {
			b, _ := json.Marshal(val)
			fmt.Println(string(b))
			return 0
		}
		fmt.Println(val)
		return 0
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return 2
	}
	return 0
}

func decodeINI(text string, strict bool) (map[string]any, error) {
	out := map[string]any{}
	section := ""
	seen := map[string]bool{}
	for idx, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				if strict {
					return nil, fmt.Errorf("ERR_INI_SYNTAX line %d: unclosed section", idx+1)
				}
				continue
			}
			section = strings.TrimSpace(line[1:end])
			if _, ok := out[section]; !ok {
				out[section] = map[string]any{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			if strict {
				return nil, fmt.Errorf("ERR_INI_SYNTAX line %d: missing '='", idx+1)
			}
			continue
		}
		k = strings.TrimSpace(k)
		if strict && seen[section+"\x00"+k] {
			return nil, fmt.Errorf("ERR_INI_SYNTAX line %d: duplicate key %s", idx+1, k)
		}
		seen[section+"\x00"+k] = true
		val := parseCleanScalar(strings.TrimSpace(v))
		if section == "" {
			out[k] = val
		} else {
			out[section].(map[string]any)[k] = val
		}
	}
	return out, nil
}

func parseCleanScalar(s string) any {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	for i := 1; i < len(s); i++ {
		if (s[i] == '#' || s[i] == ';') && (s[i-1] == ' ' || s[i-1] == '\t') {
			s = strings.TrimSpace(s[:i])
			break
		}
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return s
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(destDir, "clean-ini-candidate")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build clean-room ini candidate: %v\n%s", err, string(out))
	}
	return binPath
}

// walkOrganonStages1To4 submits the master blueprint, walks Stages 1-4 in live Organon
// with Room A -> Firewall -> fresh Room B sessions, expands Stage 5 via `lysis compile-issues --expand`,
// and completes expand_execution_graph so Stage 5 sg_iss_* nodes become ready.
func walkOrganonStages1To4(
	t *testing.T,
	lysisBin, organonBin, orgDB, wsDir, targetKinds, targetRepoDir, roomBSession string,
) (*blueprints.OrganonClient, string) {
	t.Helper()

	runRaw := runLysisCLI(
		t, lysisBin,
		"run",
		"--dir", wsDir,
		"--target-kinds", targetKinds,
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

	claimAndComplete := func(nodeID, agentID, sessionID string, updates map[string]any) {
		t.Helper()
		cl, err := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
			RunID:     runID,
			NodeID:    nodeID,
			AgentID:   agentID,
			SessionID: sessionID,
		})
		if err != nil {
			t.Fatalf("node_claim(%s, session=%s): %v", nodeID, sessionID, err)
		}
		if _, err := client.NodeComplete(t.Context(), blueprints.NodeCompleteRequest{
			RunID:        runID,
			NodeID:       nodeID,
			LeaseID:      cl.LeaseID,
			StateUpdates: updates,
		}); err != nil {
			t.Fatalf("node_complete(%s): %v", nodeID, err)
		}
	}

	const taintedSession = "sess-room-a-tainted"
	const firewallSession = "sess-firewall"

	kindsSlice := strings.Split(targetKinds, ",")
	claimAndComplete("ingest_target", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomASurfaceInventory: map[string]any{
			"target_kinds": kindsSlice,
			"surfaces":     []string{"cli:root"},
		},
	})
	claimAndComplete("discover_surfaces", "ext-1", taintedSession, nil)
	claimAndComplete("ingestion_verify", "ext-1", taintedSession, nil)
	claimAndComplete("analysis_fanout", "ext-1", taintedSession, nil)
	claimAndComplete("analyze_dynamic", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomAFeatureFragments: []any{"cli-probe"},
	})
	claimAndComplete("analyze_data_protocol", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomASchemaFragments: map[string]any{"Doc": map[string]any{"type": "object"}},
	})
	claimAndComplete("analysis_join", "ext-1", taintedSession, map[string]any{
		blueprints.StateRoomAAmbiguities: []any{},
	})

	claimAndComplete("firewall_sanitize", "fw-1", firewallSession, nil)
	claimAndComplete("firewall_audit", "fw-1", firewallSession, nil)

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

	claimAndComplete("propose_architecture", "arch-1", roomBSession, map[string]any{
		blueprints.StateRoomBParityDecisions: map[string]any{"target_language": "golang", "sync_github_issues": false},
	})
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

	claimAndComplete("scaffold_project", "scaf-1", roomBSession, map[string]any{
		blueprints.StateRoomBTargetRepo: map[string]any{"path": targetRepoDir, "language": "golang"},
	})
	claimAndComplete("scaffold_verify", "ver-1", roomBSession, nil)
	claimAndComplete("compile_issues", "comp-1", roomBSession, map[string]any{
		blueprints.StateRoomBCompiledIssues: []any{"ISS-0001"},
	})
	claimAndComplete("validate_issue_plan", "ver-1", roomBSession, nil)
	claimAndComplete("sync_github_issues", "comp-1", roomBSession, nil)

	runLysisCLI(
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
	claimAndComplete(blueprints.DefaultStage4ExpandAnchor, "comp-1", roomBSession, nil)

	return client, runID
}

// writeScopedModuleFile creates an MIT-0 clean-room Go file matching the first owned_paths glob of iss.
func writeScopedModuleFile(t *testing.T, wtPath string, iss schemas.Issue, attempt int) string {
	t.Helper()
	relDir := "internal/mod"
	if len(iss.OwnedPaths) > 0 {
		first := strings.TrimSuffix(iss.OwnedPaths[0], "/**")
		if first != "" && !strings.Contains(first, "*") {
			relDir = first
		}
	}
	pkgName := filepath.Base(relDir)
	fullPath := filepath.Join(wtPath, filepath.FromSlash(relDir), "impl.go")
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf(
		"// Package %s provides a clean-room MIT-0 implementation for %s.\n"+
			"// Copyright 2026 ExoKomodo.\n"+
			"package %s\n\n"+
			"// Attempt records the clean-room iteration for %s.\n"+
			"const Attempt = %d\n",
		pkgName, iss.ID, pkgName, iss.ID, attempt,
	)
	if err := os.WriteFile(fullPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return fullPath
}

func TestEndToEndM3Tier0BenchKVStage5LiveOrganon(t *testing.T) {
	organonBin, err := blueprints.ResolveOrganonBinary("")
	if errors.Is(err, blueprints.ErrOrganonNotFound) {
		t.Skip("organon binary not available; skipping live Organon M3 Tier 0 E2E test")
	}
	if err != nil {
		t.Fatalf("ResolveOrganonBinary: %v", err)
	}

	binDir := t.TempDir()
	lysisBin := buildLysisBinary(t, binDir)
	benchKVBin := buildBenchKVBinary(t, binDir)
	failingBin := buildFailingCandidateBinary(t, binDir)

	// Seed a real LKV1 sample for format-corpus analysis.
	corpusDir := filepath.Join(t.TempDir(), "kv-corpus")
	if err := os.MkdirAll(corpusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sampleLKV := filepath.Join(corpusDir, "sample.lkv")
	if out, err := exec.CommandContext(t.Context(), benchKVBin, "set", "--db", sampleLKV, "alpha", "one").CombinedOutput(); err != nil {
		t.Fatalf("seed sample.lkv: %v\n%s", err, string(out))
	}

	wsDir := filepath.Join(t.TempDir(), "m3-tier0-ws")
	templatesDir := ensureTemplatesDirForE2E(t)

	// 1-5: init -> analyze -> audit --promote --auto-approve-clean-audit -> scaffold -> compile-issues
	runLysisCLI(t, lysisBin,
		"init", "--dir", wsDir, "--run-id", "lysis-m3-tier0",
		"--target", benchKVBin, "--synthetic-benchmark",
		"--trademarks", "SyntheticCorp,HyperVault", "--json",
	)
	runLysisCLI(t, lysisBin,
		"analyze", "--dir", wsDir, "--target", benchKVBin,
		"--corpus", corpusDir, "--adapters", "cli-probe,format-corpus", "--json",
	)
	runLysisCLI(t, lysisBin,
		"audit", "--dir", wsDir, "--promote", "--auto-approve-clean-audit", "--json",
	)
	scaffoldRaw := runLysisCLI(t, lysisBin,
		"scaffold", "--dir", wsDir, "--lang", "golang", "--name", "clean-kv",
		"--templates-dir", templatesDir, "--with-cuj", "--json",
	)
	var scaffoldRes scaffolder.Result
	if err := json.Unmarshal([]byte(scaffoldRaw), &scaffoldRes); err != nil {
		t.Fatalf("decode scaffold result: %v", err)
	}

	compileRaw := runLysisCLI(t, lysisBin,
		"compile-issues", "--dir", wsDir, "--lang", "golang", "--json",
	)
	var compileOut struct {
		Result struct {
			Issues []schemas.Issue `json:"issues"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(compileRaw), &compileOut); err != nil {
		t.Fatalf("decode compile-issues result: %v", err)
	}
	if len(compileOut.Result.Issues) < 7 {
		t.Fatalf("expected >= 7 compiled Tier 0 issues, got %d", len(compileOut.Result.Issues))
	}

	ws, err := firewall.LoadWorkspace(wsDir)
	if err != nil {
		t.Fatal(err)
	}

	// Start live Black-Box Oracle Proxy over loopback HTTP.
	mPath := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: mPath,
		TargetCmd:    []string{benchKVBin},
		TargetDir:    ws.RoomATargetDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	oracleSrv, err := oracle.NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	oracleAddr, err := oracleSrv.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = oracleSrv.Serve() }()
	t.Cleanup(func() { _ = oracleSrv.Shutdown(t.Context()) })
	oracleURL := "http://" + oracleAddr.String()

	// 6. Live Organon Stages 1-4 + Stage 4 graph_expand.
	orgDB := filepath.Join(t.TempDir(), "organon-m3-tier0.db")
	const roomBSession = "sess-room-b-m3-tier0"
	client, runID := walkOrganonStages1To4(
		t, lysisBin, organonBin, orgDB, wsDir,
		"cli_tui,file_format_protocol", scaffoldRes.DestDir, roomBSession,
	)

	// 7. Stage 5 isolated Git worktree worker loop on ISS-0001:
	// - Attempt 1: deliberate failing candidate fails behavioral_verify -> triggers on_fail retry (traversal_count = 1).
	// - Attempt 2: repaired candidate passes behavioral_verify, but an out-of-scope file violates owned_paths[] in review_and_merge -> triggers on_fail retry.
	// - Attempt 3: out-of-scope file removed, only owned_paths modified -> merges cleanly to lysis/integration!
	wtm, err := verify.NewWorktreeManager(ws)
	if err != nil {
		t.Fatal(err)
	}

	firstIssue := compileOut.Result.Issues[0]
	var sawBVRetry, sawOwnedPathsRetry bool

	worker, err := verify.NewStage5Worker(verify.Stage5WorkerConfig{
		Workspace: ws,
		Organon:   client,
		RunID:     runID,
		AgentID:   "room-b-worker-1",
		SessionID: roomBSession,
		OracleURL: oracleURL,
		Worktrees: wtm,
		Handlers: verify.WorkerHandlers{
			Implement: func(_ context.Context, wctx verify.IssueWorkContext) (verify.ImplementResult, error) {
				writeScopedModuleFile(t, wctx.Worktree.Path, wctx.Issue, wctx.Attempt)
				outOfScope := filepath.Join(wctx.Worktree.Path, "cmd", "rogue_out_of_scope.go")
				if wctx.Issue.ID == firstIssue.ID && wctx.Attempt == 2 {
					if err := os.MkdirAll(filepath.Dir(outOfScope), 0o755); err != nil {
						return verify.ImplementResult{}, err
					}
					if err := os.WriteFile(outOfScope, []byte("package main\n"), 0o644); err != nil {
						return verify.ImplementResult{}, err
					}
					sawOwnedPathsRetry = true
				} else {
					_ = os.Remove(outOfScope)
				}
				return verify.ImplementResult{
					Summary: fmt.Sprintf("implemented %s attempt %d", wctx.Issue.ID, wctx.Attempt),
				}, nil
			},
			UnitTest: func(_ context.Context, wctx verify.IssueWorkContext) (verify.UnitTestResult, error) {
				if wctx.Issue.ID == firstIssue.ID && wctx.Attempt == 1 {
					sawBVRetry = true
					return verify.UnitTestResult{
						Passed:       true,
						CandidateCmd: []string{failingBin},
						Summary:      "unit tests passed with deliberate failing candidate",
					}, nil
				}
				return verify.UnitTestResult{
					Passed:       true,
					CandidateCmd: []string{benchKVBin},
					Summary:      "unit tests passed with clean-room candidate",
				}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Execute all compiled Stage 5 issue subgraphs in topological order.
	for idx, iss := range compileOut.Result.Issues {
		res, runErr := worker.RunIssueSubgraph(t.Context(), iss.ID)
		if runErr != nil {
			t.Fatalf("RunIssueSubgraph(%s): %v", iss.ID, runErr)
		}
		if !res.Completed || res.Escalated || res.Merge == nil || !res.Merge.WorktreeRemoved {
			t.Fatalf("expected %s to complete and merge cleanly, got %+v", iss.ID, res)
		}
		if idx == 0 {
			if !sawBVRetry || !sawOwnedPathsRetry || res.RetriesTriggered < 2 {
				t.Fatalf("expected behavioral_verify retry + owned_paths retry on %s, got sawBV=%v sawOwned=%v retries=%d",
					iss.ID, sawBVRetry, sawOwnedPathsRetry, res.RetriesTriggered)
			}
		}
	}

	// Verify behavioral_verify back-edge traversal_count == 1 in live Organon status.
	statusAfterSG, err := client.GraphStatus(t.Context(), runID)
	if err != nil {
		t.Fatalf("graph_status after subgraphs: %v", err)
	}
	assertEdgeTraversalCount(t, statusAfterSG, "e_sg_iss_0001_bv_fail", 1)
	assertEdgeTraversalCount(t, statusAfterSG, "e_sg_iss_0001_rev_fail", 1)

	// 8. Complete full_conformance_verify via `lysis verify` CLI against live Oracle Proxy.
	clFull, err := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
		RunID:     runID,
		NodeID:    "full_conformance_verify",
		AgentID:   "ver-tail",
		SessionID: roomBSession,
	})
	if err != nil {
		t.Fatalf("claim full_conformance_verify (integration_join should have auto-completed): %v", err)
	}
	verifyRaw := runLysisCLI(t, lysisBin,
		"verify", "--dir", wsDir,
		"--candidate", benchKVBin,
		"--oracle-url", oracleURL,
		"--json",
	)
	var verifyOut struct {
		Passed       bool                       `json:"passed"`
		Verification *verify.VerificationReport `json:"verification"`
	}
	if err := json.Unmarshal([]byte(verifyRaw), &verifyOut); err != nil {
		t.Fatalf("decode lysis verify output: %v\n%s", err, verifyRaw)
	}
	if !verifyOut.Passed || verifyOut.Verification == nil || verifyOut.Verification.Failed != 0 {
		t.Fatalf("expected 100%% full conformance pass, got %+v", verifyOut)
	}
	if _, err := client.NodeComplete(t.Context(), blueprints.NodeCompleteRequest{
		RunID:   runID,
		NodeID:  "full_conformance_verify",
		LeaseID: clFull.LeaseID,
		Summary: fmt.Sprintf("passed %d/%d conformance tests", verifyOut.Verification.PassedCount, verifyOut.Verification.Total),
	}); err != nil {
		t.Fatalf("complete full_conformance_verify: %v", err)
	}

	// 9. Complete clean_room_and_license_audit via `lysis verify --compliance --json`.
	clAudit, err := client.NodeClaim(t.Context(), blueprints.NodeClaimRequest{
		RunID:     runID,
		NodeID:    "clean_room_and_license_audit",
		AgentID:   "aud-tail",
		SessionID: roomBSession,
	})
	if err != nil {
		t.Fatalf("claim clean_room_and_license_audit: %v", err)
	}
	compRaw := runLysisCLI(t, lysisBin,
		"verify", "--dir", wsDir,
		"--compliance", "--json",
	)
	var compOut struct {
		Passed     bool                     `json:"passed"`
		Compliance *verify.ComplianceReport `json:"compliance"`
	}
	if err := json.Unmarshal([]byte(compRaw), &compOut); err != nil {
		t.Fatalf("decode compliance output: %v\n%s", err, compRaw)
	}
	if !compOut.Passed || compOut.Compliance == nil || compOut.Compliance.Contamination.Errors != 0 {
		t.Fatalf("expected clean Stage 5 compliance pass with 0 contamination findings, got %+v", compOut)
	}
	if _, err := client.NodeComplete(t.Context(), blueprints.NodeCompleteRequest{
		RunID:   runID,
		NodeID:  "clean_room_and_license_audit",
		LeaseID: clAudit.LeaseID,
		Summary: "0 contamination findings; MIT-0, CODEOWNERS, DCO, and provenance chain verified",
	}); err != nil {
		t.Fatalf("complete clean_room_and_license_audit: %v", err)
	}

	// 10. Resolve release_gate -> Organon run reaches terminal completed state!
	finalStatus, err := client.GraphStatus(t.Context(), runID)
	if err != nil {
		t.Fatalf("graph_status before release_gate: %v", err)
	}
	relGateID := findOpenGateID(t, finalStatus, "release_gate")
	if _, err := client.GateResolve(t.Context(), blueprints.GateResolveRequest{
		RunID:      runID,
		GateID:     relGateID,
		Decision:   "approved",
		ResolvedBy: "@exokomodo/admins",
	}); err != nil {
		t.Fatalf("gate_resolve(release_gate): %v", err)
	}

	doneStatus, err := client.GraphStatus(t.Context(), runID)
	if err != nil {
		t.Fatalf("final graph_status: %v", err)
	}
	if doneStatus["status"] != "completed" {
		t.Fatalf("expected Organon run status=completed, got %v", doneStatus["status"])
	}

	// Final provenance chain integrity verification via CLI.
	runLysisCLI(t, lysisBin, "verify-audit", "--dir", wsDir, "--json")
}

func TestEndToEndM3Tier1BenchINIStage5AndEscalationGate(t *testing.T) {
	organonBin, err := blueprints.ResolveOrganonBinary("")
	if errors.Is(err, blueprints.ErrOrganonNotFound) {
		t.Skip("organon binary not available; skipping live Organon M3 Tier 1 E2E test")
	}
	if err != nil {
		t.Fatalf("ResolveOrganonBinary: %v", err)
	}

	binDir := t.TempDir()
	lysisBin := buildLysisBinary(t, binDir)
	benchINIBin := buildBenchINIBinary(t, binDir)
	cleanINIBin := buildCleanRoomINICandidate(t, binDir)
	failingBin := buildFailingCandidateBinary(t, binDir)
	templatesDir := ensureTemplatesDirForE2E(t)

	// Part A: Full Tier 1 clean-room pipeline on lysis-bench-ini (including analyze on .ini corpus
	// AND full clean-spec golden_fixture + live_oracle_proxy differential verification over Unix socket).
	wsDir := filepath.Join(t.TempDir(), "m3-tier1-ws")
	iniFixturesDir := filepath.Join(repoRoot(t), "benchmarks", "lysis-bench-ini", "clean-spec", "fixtures", "in")

	runLysisCLI(t, lysisBin,
		"init", "--dir", wsDir, "--run-id", "lysis-m3-tier1",
		"--target", benchINIBin, "--synthetic-benchmark", "--json",
	)
	analyzeRaw := runLysisCLI(t, lysisBin,
		"analyze", "--dir", wsDir, "--target", benchINIBin,
		"--corpus", iniFixturesDir, "--adapters", "cli-probe,format-corpus", "--json",
	)
	var analyzeOut struct {
		Features int `json:"features"`
	}
	if err := json.Unmarshal([]byte(analyzeRaw), &analyzeOut); err != nil {
		t.Fatalf("decode Tier 1 analyze output: %v\n%s", err, analyzeRaw)
	}
	if analyzeOut.Features < 4 {
		t.Fatalf("expected >= 4 discovered Tier 1 features (3 CLI commands + ini-document), got %d", analyzeOut.Features)
	}

	// Overwrite sanitized-bundle with the rich Tier 1 clean-spec (golden fixtures + live_oracle_proxy)
	// and verify it passes the 5-stage Contamination Scanner and promotes cleanly!
	cleanSpecSrc := filepath.Join(repoRoot(t), "benchmarks", "lysis-bench-ini", "clean-spec")
	ws, err := firewall.LoadWorkspace(wsDir)
	if err != nil {
		t.Fatal(err)
	}
	copyDirRecursive(t, cleanSpecSrc, ws.SanitizedBundleDir())

	runLysisCLI(t, lysisBin,
		"audit", "--dir", wsDir, "--promote", "--auto-approve-clean-audit", "--json",
	)
	scaffoldRaw := runLysisCLI(t, lysisBin,
		"scaffold", "--dir", wsDir, "--lang", "golang", "--name", "clean-ini",
		"--templates-dir", templatesDir, "--json",
	)
	var scaffoldRes scaffolder.Result
	if err := json.Unmarshal([]byte(scaffoldRaw), &scaffoldRes); err != nil {
		t.Fatalf("decode Tier 1 scaffold output: %v", err)
	}

	compileRaw := runLysisCLI(t, lysisBin,
		"compile-issues", "--dir", wsDir, "--lang", "golang", "--json",
	)
	var compileOut struct {
		Result struct {
			Issues []schemas.Issue `json:"issues"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(compileRaw), &compileOut); err != nil {
		t.Fatalf("decode Tier 1 compile-issues output: %v", err)
	}
	if len(compileOut.Result.Issues) != 3 {
		t.Fatalf("expected 3 Tier 1 compiled issues, got %d", len(compileOut.Result.Issues))
	}

	// Start live Black-Box Oracle Proxy over Unix socket (or loopback HTTP on Windows).
	mPath := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: mPath,
		TargetCmd:    []string{benchINIBin},
		TargetDir:    ws.RoomATargetDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	oracleSrv, err := oracle.NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	var oracleURL, oracleSocket string
	if runtime.GOOS != "windows" {
		oracleSocket = filepath.Join(os.TempDir(), fmt.Sprintf("lysis-m3-tier1-%d.sock", os.Getpid()))
		if _, err := oracleSrv.Listen("unix://" + oracleSocket); err != nil {
			t.Fatal(err)
		}
	} else {
		addr, err := oracleSrv.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		oracleURL = "http://" + addr.String()
	}
	go func() { _ = oracleSrv.Serve() }()
	t.Cleanup(func() { _ = oracleSrv.Shutdown(t.Context()) })

	orgDB := filepath.Join(t.TempDir(), "organon-m3-tier1.db")
	const roomBSession = "sess-room-b-m3-tier1"
	client, runID := walkOrganonStages1To4(
		t, lysisBin, organonBin, orgDB, wsDir,
		"cli_tui,file_format_protocol", scaffoldRes.DestDir, roomBSession,
	)

	worker, err := verify.NewStage5Worker(verify.Stage5WorkerConfig{
		Workspace:    ws,
		Organon:      client,
		RunID:        runID,
		AgentID:      "tier1-worker",
		SessionID:    roomBSession,
		OracleURL:    oracleURL,
		OracleSocket: oracleSocket,
		Handlers: verify.WorkerHandlers{
			Implement: func(_ context.Context, wctx verify.IssueWorkContext) (verify.ImplementResult, error) {
				writeScopedModuleFile(t, wctx.Worktree.Path, wctx.Issue, wctx.Attempt)
				return verify.ImplementResult{Summary: "implemented " + wctx.Issue.ID}, nil
			},
			UnitTest: func(_ context.Context, wctx verify.IssueWorkContext) (verify.UnitTestResult, error) {
				// Deliberate failure on ISS-0001 attempt 1 -> on_fail retry -> repaired clean-room INI binary on attempt 2.
				if wctx.Issue.ID == "ISS-0001" && wctx.Attempt == 1 {
					return verify.UnitTestResult{Passed: true, CandidateCmd: []string{failingBin}}, nil
				}
				return verify.UnitTestResult{Passed: true, CandidateCmd: []string{cleanINIBin}}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, iss := range compileOut.Result.Issues {
		res, runErr := worker.RunIssueSubgraph(t.Context(), iss.ID)
		if runErr != nil {
			t.Fatalf("Tier 1 RunIssueSubgraph(%s): %v", iss.ID, runErr)
		}
		if !res.Completed || res.Escalated {
			t.Fatalf("expected Tier 1 %s completed without escalation, got %+v", iss.ID, res)
		}
		if iss.ID == "ISS-0001" && res.LastTraversalCount != 1 {
			t.Fatalf("expected ISS-0001 traversal_count=1 after retry, got %d", res.LastTraversalCount)
		}
	}

	// Verify 100% conformance of our clean-room INI re-implementation across all 5 CONF-* tests.
	verifyArgs := []string{"verify", "--dir", wsDir, "--candidate", cleanINIBin, "--compliance", "--json"}
	if oracleSocket != "" {
		verifyArgs = append(verifyArgs, "--oracle-socket", oracleSocket)
	} else {
		verifyArgs = append(verifyArgs, "--oracle-url", oracleURL)
	}
	finalVerifyRaw := runLysisCLI(t, lysisBin, verifyArgs...)
	var finalVerifyOut struct {
		Passed       bool                       `json:"passed"`
		Verification *verify.VerificationReport `json:"verification"`
		Compliance   *verify.ComplianceReport   `json:"compliance"`
	}
	if err := json.Unmarshal([]byte(finalVerifyRaw), &finalVerifyOut); err != nil {
		t.Fatalf("decode Tier 1 verify output: %v\n%s", err, finalVerifyRaw)
	}
	if !finalVerifyOut.Passed || finalVerifyOut.Verification == nil || finalVerifyOut.Verification.PassedCount != 5 ||
		finalVerifyOut.Compliance == nil || finalVerifyOut.Compliance.Contamination.Errors != 0 {
		t.Fatalf("expected 5/5 conformance and 0 contamination errors on Tier 1, got %+v", finalVerifyOut)
	}

	// Part B: Verify max_traversals exhaustion escalates to escalation_gate in live Organon!
	escDB := filepath.Join(t.TempDir(), "organon-m3-escalation.db")
	const escSession = "sess-room-b-escalation"
	escClient, escRunID := walkOrganonStages1To4(
		t, lysisBin, organonBin, escDB, wsDir,
		"cli_tui,file_format_protocol", scaffoldRes.DestDir, escSession,
	)

	escWorker, err := verify.NewStage5Worker(verify.Stage5WorkerConfig{
		Workspace:    ws,
		Organon:      escClient,
		RunID:        escRunID,
		AgentID:      "esc-worker",
		SessionID:    escSession,
		OracleURL:    oracleURL,
		OracleSocket: oracleSocket,
		Handlers: verify.WorkerHandlers{
			Implement: func(_ context.Context, wctx verify.IssueWorkContext) (verify.ImplementResult, error) {
				writeScopedModuleFile(t, wctx.Worktree.Path, wctx.Issue, wctx.Attempt)
				return verify.ImplementResult{Summary: fmt.Sprintf("attempt %d", wctx.Attempt)}, nil
			},
			UnitTest: func(_ context.Context, _ verify.IssueWorkContext) (verify.UnitTestResult, error) {
				// Always return failing candidate so behavioral_verify exhausts max_traversals (4).
				return verify.UnitTestResult{Passed: true, CandidateCmd: []string{failingBin}}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	escRes, err := escWorker.RunIssueSubgraph(t.Context(), "ISS-0001")
	if err != nil {
		t.Fatalf("escalation RunIssueSubgraph(ISS-0001): %v", err)
	}
	if escRes.Completed || !escRes.Escalated || len(escRes.EscalationGateIDs) == 0 {
		t.Fatalf("expected max_traversals exhaustion to escalate to escalation_gate, got %+v", escRes)
	}
	if escRes.LastTraversalCount != 4 {
		t.Fatalf("expected LastTraversalCount=4 before exhaustion, got %d", escRes.LastTraversalCount)
	}

	escStatus, err := escClient.GraphStatus(t.Context(), escRunID)
	if err != nil {
		t.Fatalf("graph_status after escalation: %v", err)
	}
	escGateID := findOpenGateID(t, escStatus, "sg_iss_0001.escalation_gate")
	if escGateID == "" {
		t.Fatalf("expected open gate for sg_iss_0001.escalation_gate")
	}

	// Clean up temporary worktree left by escalated run.
	wtm, _ := verify.NewWorktreeManager(ws)
	if wtm != nil {
		_ = wtm.RemoveWorktree(t.Context(), &verify.Worktree{Path: filepath.Join(ws.RoomBWorktreesDir(), "iss-0001")})
	}
}

func assertEdgeTraversalCount(t *testing.T, status map[string]any, edgeID string, want int) {
	t.Helper()
	// Check active_cycles or edges in Organon graph_status.
	if cycles, ok := status["active_cycles"].([]any); ok {
		for _, item := range cycles {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if m["edge_id"] == edgeID {
				got := intFromStatus(m["traversal_count"])
				if got != want {
					t.Fatalf("edge %s traversal_count = %d, want %d", edgeID, got, want)
				}
				return
			}
		}
	}
	if edges, ok := status["edges"].([]any); ok {
		for _, item := range edges {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if m["id"] == edgeID {
				got := intFromStatus(m["traversal_count"])
				if got != want {
					t.Fatalf("edge %s traversal_count = %d, want %d", edgeID, got, want)
				}
				return
			}
		}
	}
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(status["active_cycles"])
	t.Fatalf("edge %q not found in active_cycles/edges: %s", edgeID, buf.String())
}

func intFromStatus(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return -1
	}
}
