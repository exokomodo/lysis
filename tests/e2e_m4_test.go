// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package tests

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/compiler"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/exokomodo/lysis/internal/verify"
)

func ensureTypeScriptTemplatesDirForE2E(t *testing.T) string {
	t.Helper()
	if dir, err := scaffolder.ResolveTemplatesDir(""); err == nil {
		if info, statErr := os.Stat(filepath.Join(dir, "typescript")); statErr == nil && info.IsDir() {
			return dir
		}
	}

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
	tsDir := filepath.Join(dir, "typescript")
	if err := os.MkdirAll(filepath.Join(tsDir, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tsDir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	pkgJSON := `{
  "name": "clean-notes",
  "version": "0.1.0",
  "license": "MIT-0",
  "type": "module"
}
`
	if err := os.WriteFile(filepath.Join(tsDir, "package.json"), []byte(pkgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tsDir, "src", "index.ts"), []byte("export const ready = true;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func startBenchNotesServer(t *testing.T, binDir string) (string, func()) {
	t.Helper()
	binPath := filepath.Join(binDir, "lysis-bench-notes")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "./benchmarks/lysis-bench-notes")
	buildCmd.Dir = repoRoot(t)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build lysis-bench-notes: %v\n%s", err, string(out))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, binPath, "--listen", "127.0.0.1:0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start lysis-bench-notes: %v", err)
	}

	urlCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if after, ok := strings.CutPrefix(line, "listening on "); ok {
				urlCh <- strings.TrimSpace(after)
				return
			}
		}
	}()

	var baseURL string
	select {
	case baseURL = <-urlCh:
	case <-time.After(10 * time.Second):
		cancel()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for lysis-bench-notes startup (stderr=%s)", stderr.String())
	}

	cleanup := func() {
		cancel()
		_ = cmd.Wait()
	}
	return baseURL, cleanup
}

type e2eMockGHClient struct {
	nextNum int
	issues  map[int]compiler.RemoteGitHubIssue
	creates int
	updates int
}

func (m *e2eMockGHClient) ListIssues(_ context.Context, _ string) ([]compiler.RemoteGitHubIssue, error) {
	out := make([]compiler.RemoteGitHubIssue, 0, len(m.issues))
	for _, iss := range m.issues {
		out = append(out, iss)
	}
	return out, nil
}

func (m *e2eMockGHClient) CreateIssue(_ context.Context, repo, title, body string, _ []string) (compiler.RemoteGitHubIssue, error) {
	m.creates++
	n := m.nextNum
	m.nextNum++
	iss := compiler.RemoteGitHubIssue{
		Number: n,
		Title:  title,
		Body:   body,
		URL:    fmt.Sprintf("https://github.com/%s/issues/%d", repo, n),
		State:  "OPEN",
	}
	m.issues[n] = iss
	return iss, nil
}

func (m *e2eMockGHClient) UpdateIssue(_ context.Context, repo string, number int, title, body string) (compiler.RemoteGitHubIssue, error) {
	m.updates++
	iss := compiler.RemoteGitHubIssue{
		Number: number,
		Title:  title,
		Body:   body,
		URL:    fmt.Sprintf("https://github.com/%s/issues/%d", repo, number),
		State:  "OPEN",
	}
	m.issues[number] = iss
	return iss, nil
}

func TestM4Tier2WebCUJEndToEnd(t *testing.T) {
	binDir := t.TempDir()
	lysisBin := buildLysisBinary(t, binDir)
	targetURL, stopTarget := startBenchNotesServer(t, binDir)
	defer stopTarget()

	wsDir := filepath.Join(t.TempDir(), "m4-tier2-ws")

	// 1. Initialize clean-room synthetic benchmark workspace.
	runLysisCLI(
		t, lysisBin,
		"init",
		"--dir", wsDir,
		"--run-id", "lysis-m4-tier2-notes",
		"--target", targetURL,
		"--synthetic-benchmark",
	)

	ws, err := firewall.LoadWorkspace(wsDir)
	if err != nil {
		t.Fatalf("LoadWorkspace: %v", err)
	}

	// Copy Room A benchmark source (with planted canary LYSIS_CANARY_NOTES_BENCH_SECRET_M4_9921)
	// into room-a/target/ so the 5-stage Contamination Scanner indexes it actively.
	benchSrc, err := os.ReadFile(filepath.Join(repoRoot(t), "benchmarks", "lysis-bench-notes", "main.go"))
	if err != nil {
		t.Fatalf("read bench-notes main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws.RoomATargetDir(), "main.go"), benchSrc, 0o600); err != nil {
		t.Fatalf("write room-a/target/main.go: %v", err)
	}

	// 2. Run Stage 1-2 analysis via web-cuj-playwright + protocol-net.
	analyzeOut := runLysisCLI(
		t, lysisBin,
		"analyze",
		"--dir", wsDir,
		"--url", targetURL,
		"--adapters", "web-cuj-playwright,protocol-net",
		"--json",
	)
	var analyzeSummary struct {
		AdaptersRun      []string `json:"adapters_run"`
		Surfaces         int      `json:"surfaces"`
		Features         int      `json:"features"`
		Interfaces       int      `json:"interfaces"`
		ConformanceTests int      `json:"conformance_tests"`
	}
	if err := json.Unmarshal([]byte(analyzeOut), &analyzeSummary); err != nil {
		t.Fatalf("parse analyze output: %v\n%s", err, analyzeOut)
	}
	if len(analyzeSummary.AdaptersRun) != 2 || analyzeSummary.Features < 3 || analyzeSummary.ConformanceTests < 2 {
		t.Fatalf("unexpected Tier 2 analyze summary: %+v", analyzeSummary)
	}

	// 3. Run 5-stage Contamination Scanner + clean promotion (--auto-approve-clean-audit).
	auditOut := runLysisCLI(
		t, lysisBin,
		"audit",
		"--dir", wsDir,
		"--promote",
		"--auto-approve-clean-audit",
		"--json",
	)
	var auditSummary struct {
		Report   firewall.ContaminationReport `json:"report"`
		Promoted bool                         `json:"promoted"`
	}
	if err := json.Unmarshal([]byte(auditOut), &auditSummary); err != nil {
		t.Fatalf("parse audit output: %v\n%s", err, auditOut)
	}
	if !auditSummary.Report.Passed || auditSummary.Report.Errors != 0 || !auditSummary.Promoted {
		t.Fatalf("expected clean Tier 2 audit (0 errors) & promotion, got errors=%d promoted=%v findings=%+v",
			auditSummary.Report.Errors, auditSummary.Promoted, auditSummary.Report.Findings)
	}

	// Assert zero HTML tags, CSS classes, or planted canaries leaked into promoted Room B specs.
	promotedSpecBytes, err := os.ReadFile(filepath.Join(ws.RoomBSpecsDir(), schemas.BehavioralSpecSchema))
	if err != nil {
		t.Fatalf("read promoted behavioral-spec: %v", err)
	}
	specStr := string(promotedSpecBytes)
	for _, forbidden := range []string{"LYSIS_CANARY_NOTES_BENCH_SECRET_M4_9921", "bench-notes-body", "bench-shell", "<form", "<header", "#10141c"} {
		if strings.Contains(specStr, forbidden) {
			t.Fatalf("promoted behavioral-spec leaked forbidden string %q", forbidden)
		}
	}

	// 4. Scaffold TypeScript target repo and verify cuj-design layout without .gitmodules.
	templatesDir := ensureTypeScriptTemplatesDirForE2E(t)
	scaffoldOut := runLysisCLI(
		t, lysisBin,
		"scaffold",
		"--dir", wsDir,
		"--lang", "typescript",
		"--name", "clean-notes-app",
		"--templates-dir", templatesDir,
		"--json",
	)
	var scafRes scaffolder.Result
	if err := json.Unmarshal([]byte(scaffoldOut), &scafRes); err != nil {
		t.Fatalf("parse scaffold output: %v\n%s", err, scaffoldOut)
	}
	if scafRes.Language != "typescript" || len(scafRes.GeneratedCUJs) == 0 {
		t.Fatalf("expected typescript scaffold with generated CUJs, got %+v", scafRes)
	}
	if _, err := os.Stat(filepath.Join(scafRes.DestDir, ".gitmodules")); !os.IsNotExist(err) {
		t.Fatalf("scaffolded repo must not contain .gitmodules")
	}
	foundCUJSpec := false
	for _, rel := range scafRes.GeneratedCUJs {
		cujDir := filepath.Join(scafRes.DestDir, filepath.FromSlash(rel))
		if _, err1 := os.Stat(filepath.Join(cujDir, "cuj.md")); err1 == nil {
			specMatches, _ := filepath.Glob(filepath.Join(cujDir, "specs", "*", "spec.md"))
			if len(specMatches) > 0 {
				foundCUJSpec = true
			}
		}
	}
	if !foundCUJSpec {
		t.Fatalf("expected cuj/<slug>/cuj.md + spec.md in scaffolded repo, got %v", scafRes.GeneratedCUJs)
	}

	// 5. Compile Stage 4 issues and run opt-in GitHub sync against mocked GitHubIssueClient.
	compRes, err := compiler.Compile(ws, compiler.Options{Language: "typescript"})
	if err != nil {
		t.Fatalf("compiler.Compile: %v", err)
	}
	if !compRes.Validation.Passed || len(compRes.Issues) < 3 {
		t.Fatalf("unexpected compiled issues: %+v", compRes)
	}

	mockGH := &e2eMockGHClient{nextNum: 100, issues: make(map[int]compiler.RemoteGitHubIssue)}
	sync1, err := compiler.SyncGitHubIssues(t.Context(), compRes.OutputDir, compiler.GitHubSyncOptions{
		Repo:   "exokomodo/clean-notes-app",
		Client: mockGH,
	})
	if err != nil {
		t.Fatalf("SyncGitHubIssues (create): %v", err)
	}
	if sync1.Created != len(compRes.Issues) || sync1.Updated != 0 {
		t.Fatalf("unexpected 1st GitHub sync: %+v", sync1)
	}
	sync2, err := compiler.SyncGitHubIssues(t.Context(), compRes.OutputDir, compiler.GitHubSyncOptions{
		Repo:   "exokomodo/clean-notes-app",
		Client: mockGH,
	})
	if err != nil {
		t.Fatalf("SyncGitHubIssues (idempotent update): %v", err)
	}
	if sync2.Created != 0 || sync2.Updated != len(compRes.Issues) {
		t.Fatalf("expected idempotent update on 2nd GitHub sync, got %+v", sync2)
	}

	// 6. Differential HTTP + dom_a11y_projection verification:
	//    (a) Differently styled clean-room UI candidate -> MUST PASS!
	cleanRestyledMux := http.NewServeMux()
	cleanRestyledMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="en"><head><title>Notes and Bookmarks Hub</title>
<style>body{background:#fefefe;color:#111;font-family:Georgia,serif}.clean-card{border:2px solid #090}</style></head>
<body class="clean-light-theme" style="padding:32px">
  <header class="top-nav-card">
    <h1>Notes and Bookmarks Hub</h1>
    <nav aria-label="Primary Navigation">
      <div class="nav-pill"><a href="/">Home</a></div>
      <div class="nav-pill"><a href="/api/health">Health</a></div>
      <div class="nav-pill"><a href="/api/notes">Notes JSON</a></div>
      <div class="nav-pill"><a href="/openapi.json">OpenAPI</a></div>
    </nav>
  </header>
  <main class="clean-grid">
    <section aria-label="Create Note" class="clean-card">
      <h2>Create Note</h2>
      <form method="post" action="/api/notes" aria-label="Create Note">
        <label>Title<input name="title" type="text" required></label>
        <label>Bookmark URL<input name="url" type="url"></label>
        <label>Tags<input name="tags" type="text"></label>
        <label>Body<textarea name="body"></textarea></label>
        <button type="submit">Save Note</button>
      </form>
    </section>
    <section aria-label="Saved Notes" class="clean-card">
      <h2>Saved Notes</h2>
      <ul aria-label="Notes List"></ul>
    </section>
  </main>
  <footer class="clean-foot"><p>Different clean-room footer text.</p></footer>
</body></html>`))
	})
	cleanRestyledMux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count": 0, "service": "notes-hub", "status": "ok"}`))
	})
	cleanRestyledMux.HandleFunc("/api/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"notes": []}`))
	})
	cleanCandSrv := httptest.NewServer(cleanRestyledMux)
	defer cleanCandSrv.Close()

	passRep, err := verify.Verify(t.Context(), verify.VerifyOptions{
		Workspace: ws,
		Candidate: cleanCandSrv.URL,
		TargetURL: targetURL,
	})
	if err != nil {
		t.Fatalf("verify.Verify (clean restyled candidate): %v", err)
	}
	if !passRep.Passed || passRep.Total < 2 {
		t.Fatalf("expected clean differently-styled candidate to PASS differential http+a11y parity, got passed=%v total=%d diags=%+v",
			passRep.Passed, passRep.Total, passRep.Diagnostics)
	}

	//    (b) Broken candidate missing the required <form> -> MUST FAIL!
	brokenMux := http.NewServeMux()
	brokenMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Notes and Bookmarks Hub</title></head><body>
  <header><h1>Notes and Bookmarks Hub</h1><nav aria-label="Primary Navigation"><a href="/">Home</a></nav></header>
  <main><h2>Create Note</h2><p>Form intentionally omitted.</p></main>
  <footer><p>Footer</p></footer>
</body></html>`))
	})
	brokenMux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count": 0, "service": "notes-hub", "status": "ok"}`))
	})
	brokenMux.HandleFunc("/api/notes", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"notes": []}`))
	})
	brokenSrv := httptest.NewServer(brokenMux)
	defer brokenSrv.Close()

	failRep, err := verify.Verify(t.Context(), verify.VerifyOptions{
		Workspace: ws,
		Candidate: brokenSrv.URL,
		TargetURL: targetURL,
	})
	if err != nil {
		t.Fatalf("verify.Verify (broken candidate): %v", err)
	}
	if failRep.Passed || failRep.Failed == 0 {
		t.Fatalf("expected broken candidate missing required form/role to FAIL differential verification, got %+v", failRep)
	}
}

func TestM4Tier3StrippedBinaryAndBytecodeEndToEnd(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "m4-tier3-ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID:                "lysis-m4-tier3-stripped",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: true,
		Scanner: firewall.ScannerConfig{
			TrademarkTerms: []string{"SyntheticCorp", "HyperVault"},
		},
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	// 1. Compile a stripped native Go binary (-ldflags="-s -w") into room-a/target/.
	strippedBin := filepath.Join(ws.RoomATargetDir(), "bench-kv-stripped")
	if runtime.GOOS == "windows" {
		strippedBin += ".exe"
	}
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-ldflags=-s -w", "-o", strippedBin, "./benchmarks/lysis-bench-kv")
	buildCmd.Dir = repoRoot(t)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build stripped bench-kv binary: %v\n%s", err, string(out))
	}

	// 2. Create synthetic .wasm module + .zip bytecode bundle under room-a/target/bundles/.
	bundleDir := filepath.Join(ws.RoomATargetDir(), "bundles")
	if err := os.MkdirAll(bundleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wasmPath := filepath.Join(bundleDir, "engine.wasm")
	if err := os.WriteFile(wasmPath, buildE2EWasmModule(), 0o600); err != nil {
		t.Fatal(err)
	}

	zipPath := filepath.Join(bundleDir, "plugin.zip")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for name, content := range map[string]string{
		"dist/app.js":     "export function run() { return 1; }\n//# sourceMappingURL=app.js.map\n",
		"dist/app.js.map": `{"version":3,"sources":[]}`,
		"pkg/mod.py":      "def run(): return 1\n",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, zipBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Run binary-static + cli-probe + bytecode-bundle through AdapterRegistry.
	reg := adapters.NewDefaultRegistry()
	binAdapter, _ := reg.Get("binary-static")
	cliAdapter, _ := reg.Get("cli-probe")
	bcAdapter, _ := reg.Get("bytecode-bundle")

	binRef := adapters.TargetRef{Kind: schemas.TargetNativeBinary, Path: strippedBin}
	cliRef := adapters.TargetRef{Kind: schemas.TargetCLITUI, Path: strippedBin}
	bcRef := adapters.TargetRef{Kind: schemas.TargetBytecodeVM, Path: bundleDir}

	var inv adapters.SurfaceInventory
	mergeSurf := func(sf adapters.SurfaceFragment) {
		inv.TargetKinds = append(inv.TargetKinds, sf.TargetKinds...)
		inv.Surfaces = append(inv.Surfaces, sf.Surfaces...)
	}

	binSurf, err := binAdapter.Discover(t.Context(), binRef, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("binary-static Discover: %v", err)
	}
	mergeSurf(binSurf)

	cliSurf, err := cliAdapter.Discover(t.Context(), cliRef, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("cli-probe Discover: %v", err)
	}
	mergeSurf(cliSurf)

	bcSurf, err := bcAdapter.Discover(t.Context(), bcRef, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("bytecode-bundle Discover: %v", err)
	}
	mergeSurf(bcSurf)

	binFrag, err := binAdapter.Analyze(t.Context(), binRef, inv, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("binary-static Analyze: %v", err)
	}
	cliFrag, err := cliAdapter.Analyze(t.Context(), cliRef, inv, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("cli-probe Analyze: %v", err)
	}
	bcFrag, err := bcAdapter.Analyze(t.Context(), bcRef, inv, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("bytecode-bundle Analyze: %v", err)
	}

	bundle, err := adapters.AssembleSanitizedBundle(ws, inv, []adapters.AnalysisFragment{binFrag, cliFrag, bcFrag})
	if err != nil {
		t.Fatalf("AssembleSanitizedBundle: %v", err)
	}
	if len(bundle.FeatureInventory.Features) < 8 {
		t.Fatalf("expected combined binary+cli+bytecode features >= 8, got %d", len(bundle.FeatureInventory.Features))
	}

	// 4. Verify 5-stage Contamination Scanner passes with 0 errors and clean promotion succeeds.
	report, _, err := firewall.RunAudit(ws)
	if err != nil {
		t.Fatalf("RunAudit: %v", err)
	}
	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected 0 contamination findings on Tier 3 bundle, got errors=%d findings=%+v", report.Errors, report.Findings)
	}
	prom, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
		AutoApproveCleanAudit: true,
		Report:                report,
	})
	if err != nil {
		t.Fatalf("PromoteCleanBundle: %v", err)
	}
	if len(prom.PromotedArtifacts) < 4 {
		t.Fatalf("expected >= 4 promoted artifacts, got %+v", prom.PromotedArtifacts)
	}

	// 5. Verify Stage 4 issue plan compiles and passes ValidateIssuePlan.
	compRes, err := compiler.Compile(ws, compiler.Options{Language: "rust"})
	if err != nil {
		t.Fatalf("compiler.Compile: %v", err)
	}
	if !compRes.Validation.Passed || len(compRes.Issues) < 8 {
		t.Fatalf("expected valid Stage 4 issue plan for Tier 3, got %+v", compRes.Validation)
	}
}

func TestM4SubprocessAdapterBridges(t *testing.T) {
	adaptersDir := filepath.Join(repoRoot(t), "adapters")
	scripts := []struct {
		file       string
		name       string
		targetKind schemas.TargetKind
	}{
		{"lysis-adapter-binary-re.py", "binary-re-external", schemas.TargetNativeBinary},
		{"lysis-adapter-bytecode.py", "bytecode-external", schemas.TargetBytecodeVM},
		{"lysis-adapter-web-playwright.py", "web-playwright-external", schemas.TargetWebAppAPI},
		{"lysis-adapter-protocol.py", "protocol-external", schemas.TargetFileFormatProtocol},
	}

	for _, sc := range scripts {
		scriptPath := filepath.Join(adaptersDir, sc.file)

		// 1. Test normal probe/discover/analyze invocation.
		normal := adapters.NewSubprocessAdapter(sc.name, "python3", []string{scriptPath}, []adapters.TargetKind{sc.targetKind})
		caps, err := normal.ProbeCapabilities(t.Context())
		if err != nil {
			t.Fatalf("%s ProbeCapabilities failed: %v", sc.file, err)
		}
		if caps.Protocol != adapters.ProtocolVersion || caps.Name != sc.name || caps.Notes == "" {
			t.Fatalf("%s unexpected capabilities: %+v", sc.file, caps)
		}

		// 2. Test explicit graceful degradation when external tools are absent.
		degraded := adapters.NewSubprocessAdapter(
			sc.name,
			"python3",
			[]string{scriptPath},
			[]adapters.TargetKind{sc.targetKind},
			"LYSIS_ADAPTER_FORCE_UNAVAILABLE=1",
		)
		degCaps, err := degraded.ProbeCapabilities(t.Context())
		if err != nil {
			t.Fatalf("%s degraded ProbeCapabilities failed: %v", sc.file, err)
		}
		if degCaps.Available {
			t.Fatalf("%s degraded probe returned available=true, want false", sc.file)
		}
		if degCaps.Notes == "" {
			t.Fatalf("%s degraded probe missing clear notes", sc.file)
		}

		ref := adapters.TargetRef{Kind: sc.targetKind, Path: t.TempDir(), URL: "http://127.0.0.1:8090"}
		surf, err := degraded.Discover(t.Context(), ref, t.TempDir())
		if err != nil {
			t.Fatalf("%s degraded Discover failed: %v", sc.file, err)
		}
		if surf.Adapter != sc.name {
			t.Fatalf("%s degraded Discover adapter = %q, want %q", sc.file, surf.Adapter, sc.name)
		}

		frag, err := degraded.Analyze(t.Context(), ref, adapters.SurfaceInventory{TargetKinds: surf.TargetKinds, Surfaces: surf.Surfaces}, t.TempDir())
		if err != nil {
			t.Fatalf("%s degraded Analyze failed: %v", sc.file, err)
		}
		if frag.Adapter != sc.name || len(frag.Ambiguities) == 0 {
			t.Fatalf("%s degraded Analyze unexpected fragment: %+v", sc.file, frag)
		}
	}
}

func buildE2EWasmModule() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})
	// Type section: 1 func type () -> ()
	buf.Write([]byte{1, 4, 1, 0x60, 0, 0})
	// Function section: 1 func of type 0
	buf.Write([]byte{3, 2, 1, 0})
	// Memory section: 1 memory min=1 page
	buf.Write([]byte{5, 3, 1, 0x00, 1})
	// Export section: 1 export "run" (func 0)
	buf.Write([]byte{7, 7, 1, 3, 'r', 'u', 'n', 0x00, 0})
	// Code section: 1 body (empty end)
	buf.Write([]byte{10, 4, 1, 2, 0, 0x0b})
	// Custom section: "name"
	buf.Write([]byte{0, 5, 4, 'n', 'a', 'm', 'e'})
	return buf.Bytes()
}
