package oracle

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

func TestCanonicalNormalizers(t *testing.T) {
	defs := map[string]schemas.Normalizer{
		"strip_iso_timestamps": {Kind: "regex_replace", Pattern: `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`, Replacement: "<TS>"},
		"normalize_temp_paths": {Kind: "path_placeholder", Placeholder: "<TMP>"},
		"round_floats":         {Kind: "float_tolerance", Tolerance: 0.01},
	}

	raw := "ts=2026-12-17T18:22:10Z\r\npath=/tmp/run-42/store.lkv\r\nid=550e8400-e29b-41d4-a716-446655440000\r\nscore=3.14159   \r\n"
	got, err := ApplyNormalizers(
		raw,
		[]string{"strip_iso_timestamps", "normalize_temp_paths", "strip_uuids", "round_floats", "normalize_whitespace"},
		defs,
		nil,
	)
	if err != nil {
		t.Fatalf("ApplyNormalizers: %v", err)
	}
	want := "ts=<TS>\npath=<TMP>\nid=<UUID>\nscore=3.14"
	if got != want {
		t.Fatalf("normalized output:\ngot:  %q\nwant: %q", got, want)
	}

	jsonA := `{"z":1,"a":{"d":4,"b":2}}`
	jsonB := "{\n  \"a\": { \"b\": 2, \"d\": 4 },\n  \"z\": 1\n}"
	normA, err := ApplyNormalizers(jsonA, []string{"json_canonicalize"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	normB, err := ApplyNormalizers(jsonB, []string{"json_canonicalize"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if normA != normB {
		t.Fatalf("json canonicalize mismatch:\nA: %q\nB: %q", normA, normB)
	}
}

func TestNormalizeTempPathsLinuxTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp")

	defs := map[string]schemas.Normalizer{
		"normalize_temp_paths": {Kind: "path_placeholder", Placeholder: "<TMP>"},
	}

	raw := "path=/tmp/run-42/store.lkv bare=/tmp"
	got, err := ApplyNormalizers(raw, []string{"normalize_temp_paths"}, defs, nil)
	if err != nil {
		t.Fatalf("ApplyNormalizers: %v", err)
	}
	want := "path=<TMP> bare=<TMP>"
	if got != want {
		t.Fatalf("normalized output with TMPDIR=/tmp:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestStrictTargetStderrScrubbing(t *testing.T) {
	cases := []struct {
		name      string
		exitCode  int
		rawStderr string
		want      string
		wantClass string
	}{
		{
			name:      "crash with internal path and Ghidra symbol and canary",
			exitCode:  42,
			rawStderr: "/Users/dev/room-a/target/secret_engine.c:412 in FUN_00401230: panic: LYSIS_CANARY_CRASH_7E11\ngoroutine 1 [running]:\nmain.crash(0x7ff01234)",
			want:      "TARGET_NONZERO_EXIT(code=42)",
			wantClass: "TARGET_NONZERO_EXIT(code=42)",
		},
		{
			name:      "python traceback redacted",
			exitCode:  1,
			rawStderr: "Traceback (most recent call last):\n  File \"/opt/proprietary/app.py\", line 88, in decode\nValueError: bad header",
			want:      "TARGET_NONZERO_EXIT(code=1)",
			wantClass: "TARGET_NONZERO_EXIT(code=1)",
		},
		{
			name:      "clean single-line wire error preserved",
			exitCode:  3,
			rawStderr: "ERR_KEY_NOT_FOUND\n",
			want:      "ERR_KEY_NOT_FOUND",
			wantClass: "TARGET_NONZERO_EXIT(code=3)",
		},
		{
			name:      "exit zero with internal path redacted",
			exitCode:  0,
			rawStderr: "debug: opened /Users/dev/room-a/target/bin",
			want:      "TARGET_STDERR_REDACTED",
			wantClass: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cls := ScrubTargetStderr(tc.exitCode, tc.rawStderr, []string{"/Users/dev/room-a/target"})
			if got != tc.want || cls != tc.wantClass {
				t.Fatalf("ScrubTargetStderr = (%q, %q), want (%q, %q)", got, cls, tc.want, tc.wantClass)
			}
			for _, forbidden := range []string{"FUN_00401230", "LYSIS_CANARY", "secret_engine.c", "room-a", "/opt/proprietary", "goroutine"} {
				if strings.Contains(got, forbidden) {
					t.Errorf("scrubbed stderr still leaked %q: %q", forbidden, got)
				}
			}
		})
	}
}

func TestOracleHTTPAndUnixSocketServer(t *testing.T) {
	dir := t.TempDir()
	fixturesDir := filepath.Join(dir, "fixtures")
	if err := os.MkdirAll(fixturesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixturesDir, "expected.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                "lysis-oracle-unit",
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]schemas.Normalizer{
			"strip_iso_timestamps": {Kind: "regex_replace", Pattern: `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`, Replacement: "<TS>"},
		},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"-c", "printf 'hello world\\n'"}},
				Expected:    map[string]any{"exit_code": 0, "stdout_fixture": "fixtures/expected.txt", "stderr_empty": true},
				Normalizers: []string{"strip_iso_timestamps"},
				TimeoutMS:   3000,
			},
			{
				ID:          "CONF-0002",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "live_oracle_proxy",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"-c", "printf '/Users/secret/room-a/target/app.c:99 FUN_00401230 panic: LYSIS_CANARY_999\\n' >&2; exit 2"}},
				Expected:    map[string]any{},
				Normalizers: []string{},
				TimeoutMS:   3000,
			},
		},
	}

	manifestPath := filepath.Join(dir, schemas.ConformanceManifestSchema)
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, rawManifest, 0o644); err != nil {
		t.Fatal(err)
	}

	proxy, err := NewProxy(ProxyConfig{
		ManifestPath: manifestPath,
		TargetCmd:    []string{"/bin/sh"},
		TargetDir:    filepath.Join(dir, "room-a", "target"),
	})
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	// Test TCP localhost server.
	srv, err := NewServer(proxy)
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

	baseURL := "http://" + addr.String()

	// GET /healthz
	healthResp, err := http.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer func() { _ = healthResp.Body.Close() }()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", healthResp.StatusCode)
	}

	// POST /v1/oracle/run-case (golden_fixture pass)
	runReq := RunCaseRequest{
		TestID:                 "CONF-0001",
		CandidateEndpointOrCmd: "/bin/sh",
	}
	body, _ := json.Marshal(runReq)
	resp, err := http.Post(baseURL+"/v1/oracle/run-case", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/oracle/run-case: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("run-case status = %d, want 200", resp.StatusCode)
	}
	var got RunCaseResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Passed || len(got.DiffSummary) != 0 {
		t.Fatalf("CONF-0001 expected pass, got %+v", got)
	}

	// POST /v1/oracle/run-case (live_oracle_proxy crash scrubbing)
	crashReq, _ := json.Marshal(RunCaseRequest{
		TestID:       "CONF-0002",
		CandidateCmd: []string{"/bin/sh"},
	})
	crashResp, err := http.Post(baseURL+"/v1/oracle/run-case", "application/json", bytes.NewReader(crashReq))
	if err != nil {
		t.Fatalf("POST crash case: %v", err)
	}
	defer func() { _ = crashResp.Body.Close() }()
	var crashGot RunCaseResponse
	if err := json.NewDecoder(crashResp.Body).Decode(&crashGot); err != nil {
		t.Fatal(err)
	}
	if crashGot.NormalizedExpected.Stderr != "TARGET_NONZERO_EXIT(code=2)" {
		t.Fatalf("expected scrubbed target stderr TARGET_NONZERO_EXIT(code=2), got %q", crashGot.NormalizedExpected.Stderr)
	}
	if strings.Contains(crashGot.NormalizedExpected.Stderr, "FUN_00401230") || strings.Contains(crashGot.NormalizedExpected.Stderr, "LYSIS_CANARY") {
		t.Fatalf("target internals leaked in oracle response: %+v", crashGot.NormalizedExpected)
	}

	// Test Unix domain socket server (set TMPDIR=/tmp so t.TempDir stays under macOS 104-byte sun_path limit).
	t.Setenv("TMPDIR", "/tmp")
	sockPath := filepath.Join(t.TempDir(), "o.sock")
	unixSrv, err := NewServer(proxy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unixSrv.Listen("unix://" + sockPath); err != nil {
		t.Fatalf("Listen unix: %v", err)
	}
	go func() { _ = unixSrv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = unixSrv.Shutdown(ctx)
	})

	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	uResp, err := unixClient.Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("unix GET /healthz: %v", err)
	}
	defer func() { _ = uResp.Body.Close() }()
	if uResp.StatusCode != http.StatusOK {
		t.Fatalf("unix /healthz status = %d, want 200", uResp.StatusCode)
	}
}
