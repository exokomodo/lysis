// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package oracle

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/exokomodo/lysis/internal/schemas"
)

func TestDOMA11yProjectionStripsStylingAndDetectsMissingControls(t *testing.T) {
	origHTML := `<!DOCTYPE html>
<html>
<head>
  <title>Workspace App</title>
  <style>.dark { background: #000; color: #fff; }</style>
</head>
<body class="dark" style="margin:0">
  <div class="wrapper-a"><div class="inner-a">
    <header role="banner" class="top-bar" style="padding:12px">
      <h1 class="brand-title">Workspace App</h1>
      <nav role="navigation" aria-label="Main Menu"><a href="/" class="lnk">Home</a><a href="/api/health" class="lnk">Health</a></nav>
    </header>
    <main role="main">
      <h2>Create Item</h2>
      <form method="POST" action="/api/items" aria-label="Create Item" class="orig-form">
        <label for="item-title">Title</label>
        <input id="item-title" name="title" type="text" required class="inp">
        <button type="submit" class="btn-primary">Save</button>
      </form>
    </main>
    <footer role="contentinfo"><p>Footer</p></footer>
  </div></div>
  <script>console.log("ignored");</script>
</body>
</html>`

	// Completely re-styled clean-room candidate with different CSS classes, styles, and wrapper layout.
	restyledHTML := `<!DOCTYPE html>
<html lang="en">
<head>
  <title>Workspace App</title>
  <style>.light-card { background: #fafafa; border-radius: 10px; }</style>
</head>
<body class="light-card">
  <header class="clean-hdr">
    <h1>Workspace App</h1>
    <nav aria-label="Main Menu"><span class="pill"><a href="/">Home</a></span><span class="pill"><a href="/api/health">Health</a></span></nav>
  </header>
  <main class="clean-main">
    <div class="grid-box">
      <h2>Create Item</h2>
      <form method="post" action="/api/items" aria-label="Create Item">
        <label>Title <input name="title" required style="border:2px solid green"></label>
        <button type="submit" style="font-weight:700">Save</button>
      </form>
    </div>
  </main>
  <footer class="clean-ftr"><small>Footer</small></footer>
</body>
</html>`

	// Broken candidate missing the required form.
	missingFormHTML := `<!DOCTYPE html>
<html><head><title>Workspace App</title></head><body>
  <header><h1>Workspace App</h1><nav aria-label="Main Menu"><a href="/">Home</a><a href="/api/health">Health</a></nav></header>
  <main><h2>Create Item</h2></main>
  <footer><p>Footer</p></footer>
</body></html>`

	projOrig := ProjectDOMAccessibilityTree(origHTML)
	projRestyled := ProjectDOMAccessibilityTree(restyledHTML)
	projBroken := ProjectDOMAccessibilityTree(missingFormHTML)

	if projOrig != projRestyled {
		t.Fatalf("expected identical a11y projection for differently styled UI:\nORIG:\n%s\nRESTYLED:\n%s", projOrig, projRestyled)
	}
	if projOrig == projBroken {
		t.Fatalf("expected broken UI missing form to produce different a11y projection")
	}

	// Verify idempotency (applying dom_a11y_projection twice produces identical JSON).
	if second := ProjectDOMAccessibilityTree(projOrig); second != projOrig {
		t.Fatalf("dom_a11y_projection is not idempotent:\nFIRST:\n%s\nSECOND:\n%s", projOrig, second)
	}
}

func TestHTTPRunnerGoldenAndLiveOracleProxy(t *testing.T) {
	targetMux := http.NewServeMux()
	targetMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>App</title></head><body><main role="main"><h1>App</h1><form method="POST" action="/api/items"><label for="t">Title</label><input id="t" name="title" required><button type="submit">Add</button></form></main></body></html>`))
	})
	targetMux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":1}`))
	})
	targetSrv := httptest.NewServer(targetMux)
	defer targetSrv.Close()

	// Clean-room candidate with completely different HTML CSS styling & JSON key order.
	candMux := http.NewServeMux()
	candMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>App</title><style>body{color:blue}</style></head><body class="fresh"><div class="card"><main><h1>App</h1><form method="POST" action="/api/items"><label>Title<input name="title" required></label><button type="submit">Add</button></form></main></div></body></html>`))
	})
	candMux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"version": 1, "status": "ok"}`))
	})
	candSrv := httptest.NewServer(candMux)
	defer candSrv.Close()

	// Broken candidate missing form.
	brokenMux := http.NewServeMux()
	brokenMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>App</title></head><body><main><h1>App</h1></main></body></html>`))
	})
	brokenSrv := httptest.NewServer(brokenMux)
	defer brokenSrv.Close()

	dir := t.TempDir()
	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                "http-oracle-test",
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]schemas.Normalizer{
			"canonical_json":      {Kind: "json_canonicalize"},
			"dom_a11y_projection": {Kind: "dom_a11y_projection"},
		},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "live_oracle_proxy",
				Runner:      "http",
				Input:       map[string]any{"method": "GET", "path": "/"},
				Expected:    map[string]any{"status_code": 200},
				Normalizers: []string{"dom_a11y_projection"},
				TimeoutMS:   5000,
			},
			{
				ID:         "CONF-0002",
				FeatureID:  "FEAT-0002",
				Priority:   "required",
				OracleMode: "golden_fixture",
				Runner:     "http",
				Input:      map[string]any{"method": "GET", "path": "/api/health"},
				Expected: map[string]any{
					"status_code":  200,
					"content_type": "application/json",
					"body":         map[string]any{"status": "ok", "version": 1},
				},
				Normalizers: []string{"canonical_json"},
				TimeoutMS:   5000,
			},
		},
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	manifestPath := filepath.Join(dir, schemas.ConformanceManifestSchema)
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		ManifestPath: manifestPath,
		TargetURL:    targetSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	// 1. Live oracle proxy + dom_a11y_projection passes on differently styled candidate.
	resUI, err := proxy.RunCase(t.Context(), RunCaseRequest{
		TestID:                 "CONF-0001",
		CandidateEndpointOrCmd: candSrv.URL,
	})
	if err != nil || !resUI.Passed {
		t.Fatalf("CONF-0001 live a11y parity failed: passed=%v diffs=%v err=%v", resUI.Passed, resUI.DiffSummary, err)
	}

	// 2. Golden fixture + JSON canonicalization passes despite key order differences.
	resAPI, err := proxy.RunCase(t.Context(), RunCaseRequest{
		TestID:                 "CONF-0002",
		CandidateEndpointOrCmd: candSrv.URL,
	})
	if err != nil || !resAPI.Passed {
		t.Fatalf("CONF-0002 golden JSON parity failed: passed=%v diffs=%v err=%v", resAPI.Passed, resAPI.DiffSummary, err)
	}

	// 3. Live oracle proxy fails when candidate omits required form.
	resBroken, err := proxy.RunCase(t.Context(), RunCaseRequest{
		TestID:                 "CONF-0001",
		CandidateEndpointOrCmd: brokenSrv.URL,
	})
	if err != nil {
		t.Fatalf("CONF-0001 broken run error: %v", err)
	}
	if resBroken.Passed {
		t.Fatalf("expected CONF-0001 to FAIL when candidate omits required form")
	}
}
