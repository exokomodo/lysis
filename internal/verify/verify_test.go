package verify

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/schemas"
)

func initTestTargetRepo(t *testing.T, ws *firewall.Workspace) string {
	t.Helper()
	repoDir := ws.RoomBTargetRepoDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "LICENSE"), []byte("MIT No Attribution\n\nCopyright 2026 ExoKomodo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".github", "CODEOWNERS"), []byte("* @exokomodo/admins\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# Clean Target\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), repoDir, "init", "-b", "main"); err != nil {
		t.Fatal(err)
	}
	if err := ensureGitIdentity(t.Context(), repoDir); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), repoDir, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), repoDir, "commit", "-s", "-m", "chore: initial scaffold"); err != nil {
		t.Fatal(err)
	}
	return repoDir
}

func TestMatchPathGlob(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"internal/parser/**", "internal/parser/lexer.go", true},
		{"internal/parser/**", "internal/parser/sub/ast.go", true},
		{"internal/parser/**", "internal/other/file.go", false},
		{"tests/parser_test.go", "tests/parser_test.go", true},
		{"tests/test_*.*", "tests/test_parser.py", true},
		{"src/**/*.rs", "src/a/b/mod.rs", true},
		{"src/**/*.rs", "src/mod.rs", true},
		{"src/**/*.rs", "src/mod.go", false},
	}
	for _, tc := range cases {
		if got := MatchPathGlob(tc.pattern, tc.path); got != tc.want {
			t.Errorf("MatchPathGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestWorktreeOwnedPathsDCOAndMerge(t *testing.T) {
	ws, err := firewall.InitWorkspace(filepath.Join(t.TempDir(), "ws"), firewall.InitOptions{
		RunID:                "lysis-wt-test",
		IsSyntheticBenchmark: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	repoDir := initTestTargetRepo(t, ws)

	wtm, err := NewWorktreeManager(ws)
	if err != nil {
		t.Fatal(err)
	}

	wt, err := wtm.CreateWorktree(t.Context(), "ISS-0001")
	if err != nil {
		t.Fatalf("CreateWorktree: %v", err)
	}
	if !strings.HasSuffix(wt.Path, filepath.Join("room-b", "worktrees", "iss-0001")) {
		t.Fatalf("unexpected worktree path: %s", wt.Path)
	}

	owned := []string{"internal/kv/**", "tests/kv_test.go"}

	// 1. Out-of-scope untracked file must be rejected cleanly.
	outOfScope := filepath.Join(wt.Path, "cmd", "rogue.go")
	if err := os.MkdirAll(filepath.Dir(outOfScope), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outOfScope, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	checkRes, checkErr := wtm.CheckOwnedPaths(t.Context(), wt.Path, owned)
	if !errors.Is(checkErr, ErrOutOfScopeEdit) || checkRes.Passed {
		t.Fatalf("expected ErrOutOfScopeEdit, got res=%+v err=%v", checkRes, checkErr)
	}
	if err := os.RemoveAll(filepath.Join(wt.Path, "cmd")); err != nil {
		t.Fatal(err)
	}

	// 2. In-scope edit committed WITHOUT DCO must be rejected by MergeAndCleanup.
	inScope := filepath.Join(wt.Path, "internal", "kv", "store.go")
	if err := os.MkdirAll(filepath.Dir(inScope), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inScope, []byte("package kv\n\nconst OK = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), wt.Path, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), wt.Path, "commit", "--no-verify", "-m", "feat: unsigned commit"); err != nil {
		t.Fatal(err)
	}
	if _, mergeErr := wtm.MergeAndCleanup(t.Context(), wt, owned); !errors.Is(mergeErr, ErrMissingDCO) {
		t.Fatalf("expected ErrMissingDCO on unsigned commit, got %v", mergeErr)
	}

	// 3. Amend with DCO trailer -> MergeAndCleanup succeeds and removes temporary worktree.
	if err := runGit(t.Context(), wt.Path, "commit", "--amend", "-s", "-m", "feat: signed kv store"); err != nil {
		t.Fatal(err)
	}
	mergeRes, err := wtm.MergeAndCleanup(t.Context(), wt, owned)
	if err != nil {
		t.Fatalf("MergeAndCleanup: %v", err)
	}
	if !mergeRes.WorktreeRemoved || len(mergeRes.VerifiedCommits) != 1 {
		t.Fatalf("unexpected merge result: %+v", mergeRes)
	}
	if _, statErr := os.Stat(wt.Path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected worktree %s to be removed", wt.Path)
	}

	// Verify integrated file exists on lysis/integration in target-repo.
	if _, err := os.Stat(filepath.Join(repoDir, "internal", "kv", "store.go")); err != nil {
		t.Fatalf("expected merged file in target-repo: %v", err)
	}
}

func buildTinyTestCLI(t *testing.T, dir, name, src string) string {
	t.Helper()
	srcDir := filepath.Join(dir, name+"-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/"+name+"\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, string(out))
	}
	return binPath
}

func TestVerifyGoldenAndLiveOracleHTTPAndUnix(t *testing.T) {
	ws, err := firewall.InitWorkspace(filepath.Join(t.TempDir(), "ws"), firewall.InitOptions{
		RunID:                "lysis-verify-test",
		IsSyntheticBenchmark: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	goodBin := buildTinyTestCLI(t, binDir, "good-cli", `package main
import ("fmt"; "os")
func main() {
	if len(os.Args) > 1 && os.Args[1] == "ts" {
		fmt.Println("status=ok at=2026-12-17T12:34:56Z")
		return
	}
	fmt.Println("hello")
}
`)
	badBin := buildTinyTestCLI(t, binDir, "bad-cli", `package main
import ("fmt"; "os")
func main() {
	fmt.Println("wrong-output")
	os.Exit(2)
}
`)

	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                ws.Config.RunID,
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]schemas.Normalizer{
			"strip_iso_timestamps": {
				Kind:        "regex_replace",
				Pattern:     `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`,
				Replacement: "<TS>",
			},
		},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"ts"}, "env": map[string]any{}},
				Expected:    map[string]any{"exit_code": 0, "stdout": "status=ok at=<TS>\n", "stderr_empty": true},
				Normalizers: []string{"strip_iso_timestamps"},
				TimeoutMS:   5000,
			},
			{
				ID:          "CONF-0002",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "live_oracle_proxy",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"hello"}, "env": map[string]any{}},
				Expected:    map[string]any{},
				Normalizers: []string{},
				TimeoutMS:   5000,
			},
		},
	}
	mPath := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
	rawM, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(mPath, rawM, 0o644); err != nil {
		t.Fatal(err)
	}

	// Write an issue filtering only CONF-0001.
	iss := schemas.Issue{
		SchemaVersion:        schemas.VersionIssue,
		ID:                   "ISS-0001",
		Title:                "Implement timestamp command",
		Status:               "ready",
		Priority:             "p0",
		FeatureIDs:           []string{"FEAT-0001"},
		DependsOn:            []string{},
		OwnedPaths:           []string{"cmd/**"},
		AcceptanceCriteria:   []string{"passes CONF-0001"},
		ConformanceTestIDs:   []string{"CONF-0001"},
		CleanRoomSpecDigests: map[string]string{},
	}
	rawIss, _ := json.MarshalIndent(iss, "", "  ")
	if err := os.WriteFile(filepath.Join(ws.RoomBIssuesDir(), "ISS-0001.json"), rawIss, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Local golden_fixture mode filtered by issue_id.
	rep, err := Verify(t.Context(), VerifyOptions{
		Workspace: ws,
		Candidate: goodBin,
		IssueID:   "ISS-0001",
	})
	if err != nil {
		t.Fatalf("Verify golden: %v", err)
	}
	if !rep.Passed || rep.Total != 1 || rep.Failed != 0 {
		t.Fatalf("expected 1/1 pass, got %+v", rep)
	}

	// 2. Failing candidate produces structured Organon node_fail diagnostics.
	badRep, err := Verify(t.Context(), VerifyOptions{
		Workspace: ws,
		Candidate: badBin,
		IssueID:   "ISS-0001",
	})
	if err != nil {
		t.Fatalf("Verify bad candidate: %v", err)
	}
	if badRep.Passed || badRep.Failed != 1 {
		t.Fatalf("expected failure, got %+v", badRep)
	}
	if badRep.ErrorSummary() == "" || len(badRep.FailingCriteria()) == 0 {
		t.Fatalf("expected non-empty error summary and failing criteria")
	}
	diagMap := badRep.FormatOrganonFailDiagnostics()
	if diagMap["failed_count"] != 1 {
		t.Fatalf("unexpected Organon fail diagnostics: %+v", diagMap)
	}

	// 3. Live Black-Box Oracle Proxy over loopback HTTP.
	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: mPath,
		TargetCmd:    []string{goodBin},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv, err := oracle.NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	httpAddr, err := httpSrv.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = httpSrv.Serve() }()
	t.Cleanup(func() { _ = httpSrv.Shutdown(t.Context()) })

	httpRep, err := Verify(t.Context(), VerifyOptions{
		Workspace: ws,
		Candidate: goodBin,
		OracleURL: "http://" + httpAddr.String(),
	})
	if err != nil {
		t.Fatalf("Verify HTTP oracle: %v", err)
	}
	if !httpRep.Passed || httpRep.Total != 2 || httpRep.Transport != "oracle_http" {
		t.Fatalf("expected 2/2 pass over HTTP oracle, got %+v", httpRep)
	}

	// 4. Live Black-Box Oracle Proxy over Unix socket (non-Windows).
	if runtime.GOOS != "windows" {
		sockPath := filepath.Join(os.TempDir(), "lysis-verify-test.sock")
		unixSrv, err := oracle.NewServer(proxy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unixSrv.Listen("unix://" + sockPath); err != nil {
			t.Fatal(err)
		}
		go func() { _ = unixSrv.Serve() }()
		t.Cleanup(func() { _ = unixSrv.Shutdown(t.Context()) })

		unixRep, err := Verify(t.Context(), VerifyOptions{
			Workspace:    ws,
			Candidate:    goodBin,
			OracleSocket: sockPath,
		})
		if err != nil {
			t.Fatalf("Verify Unix oracle: %v", err)
		}
		if !unixRep.Passed || unixRep.Total != 2 || unixRep.Transport != "oracle_unix" {
			t.Fatalf("expected 2/2 pass over Unix oracle, got %+v", unixRep)
		}
	}
}

func TestRunComplianceAuditCleanAndContaminated(t *testing.T) {
	ws, err := firewall.InitWorkspace(filepath.Join(t.TempDir(), "ws"), firewall.InitOptions{
		RunID:                "lysis-compliance-test",
		IsSyntheticBenchmark: true,
		Scanner: firewall.ScannerConfig{
			CanaryStrings: []string{"LYSIS_CANARY_TEST_12345"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	repoDir := initTestTargetRepo(t, ws)
	if err := os.WriteFile(filepath.Join(repoDir, "package.json"), []byte(`{"name":"clean-app","license":"MIT-0"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), repoDir, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if err := runGit(t.Context(), repoDir, "commit", "-s", "-m", "chore: add package.json"); err != nil {
		t.Fatal(err)
	}

	// Clean repo passes all compliance checks and appends a valid Stage 5 provenance entry.
	rep, err := RunComplianceAudit(t.Context(), ComplianceOptions{
		Workspace:        ws,
		AppendAuditEntry: true,
		WorkerSessionID:  "sess-room-b-compliance",
	})
	if err != nil {
		t.Fatalf("RunComplianceAudit clean: %v", err)
	}
	if !rep.Passed || rep.Contamination.Errors != 0 || rep.AppendedLedgerSeq < 2 {
		t.Fatalf("expected clean compliance pass, got %+v", rep)
	}

	// Plant a canary string in Room B source code -> compliance audit must FAIL with contamination finding.
	if err := os.WriteFile(filepath.Join(repoDir, "leaked.go"), []byte("package main\nconst bad = \"LYSIS_CANARY_TEST_12345\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	badRep, err := RunComplianceAudit(t.Context(), ComplianceOptions{
		Workspace:        ws,
		AppendAuditEntry: true,
	})
	if err != nil {
		t.Fatalf("RunComplianceAudit contaminated: %v", err)
	}
	if badRep.Passed || badRep.Contamination.Errors == 0 {
		t.Fatalf("expected compliance failure on planted canary, got %+v", badRep)
	}
	// Provenance chain must remain intact even after recording a failed audit.
	if _, chainErr := firewall.VerifyChain(ws.ProvenanceLedgerPath()); chainErr != nil {
		t.Fatalf("provenance chain broken: %v", chainErr)
	}
}
