// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/schemas"
)

// buildSyntheticWasmModule creates a valid binary WebAssembly module containing
// Type, Import, Function, Memory, Export, Code, and Custom (sourceMappingURL) sections.
func buildSyntheticWasmModule() []byte {
	var buf bytes.Buffer
	// Magic \0asm + version 1
	buf.Write([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00})

	writeSection := func(id byte, payload []byte) {
		buf.WriteByte(id)
		buf.Write(encodeULEB128(uint64(len(payload))))
		buf.Write(payload)
	}
	writeName := func(dst *bytes.Buffer, s string) {
		dst.Write(encodeULEB128(uint64(len(s))))
		dst.WriteString(s)
	}

	// 1. Type section: 1 func type () -> ()
	var typeSec bytes.Buffer
	typeSec.WriteByte(1)    // 1 type
	typeSec.WriteByte(0x60) // func
	typeSec.WriteByte(0)    // 0 params
	typeSec.WriteByte(0)    // 0 results
	writeSection(1, typeSec.Bytes())

	// 2. Import section: 1 func import env.log
	var impSec bytes.Buffer
	impSec.WriteByte(1)
	writeName(&impSec, "env")
	writeName(&impSec, "log")
	impSec.WriteByte(0x00) // func
	impSec.WriteByte(0x00) // type idx 0
	writeSection(2, impSec.Bytes())

	// 3. Function section: 1 defined func using type 0
	writeSection(3, []byte{1, 0})

	// 5. Memory section: 1 memory min=1 page
	writeSection(5, []byte{1, 0x00, 1})

	// 7. Export section: 2 exports (memory "memory", func "compute")
	var expSec bytes.Buffer
	expSec.WriteByte(2)
	writeName(&expSec, "memory")
	expSec.WriteByte(0x02) // memory
	expSec.WriteByte(0x00)
	writeName(&expSec, "compute")
	expSec.WriteByte(0x00) // func
	expSec.WriteByte(0x01)
	writeSection(7, expSec.Bytes())

	// 10. Code section: 1 empty body (nop; end)
	writeSection(10, []byte{1, 2, 0, 0x0b})

	// 0. Custom section: sourceMappingURL
	var custSec bytes.Buffer
	writeName(&custSec, "sourceMappingURL")
	writeName(&custSec, "module.wasm.map")
	writeSection(0, custSec.Bytes())

	return buf.Bytes()
}

func encodeULEB128(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out = append(out, b)
		if v == 0 {
			return out
		}
	}
}

func TestBinaryStaticAdapterStrippedBinary(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test path")
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(file)))

	binPath := filepath.Join(t.TempDir(), "bench-kv-stripped")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-ldflags=-s -w", "-o", binPath, "./benchmarks/lysis-bench-kv")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build stripped binary: %v\n%s", err, string(out))
	}

	adapter := NewBinaryStaticAdapter()
	caps, err := adapter.ProbeCapabilities(t.Context())
	if err != nil || !caps.Available {
		t.Fatalf("ProbeCapabilities: %+v (%v)", caps, err)
	}

	ref := TargetRef{Kind: schemas.TargetNativeBinary, Path: binPath}
	surf, err := adapter.Discover(t.Context(), ref, "")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(surf.Surfaces) == 0 {
		t.Fatalf("expected discovered binary surfaces, got none")
	}
	if surf.Metadata["format"] == "" || surf.Metadata["arch"] == "" {
		t.Fatalf("expected format and arch metadata, got %+v", surf.Metadata)
	}

	frag, err := adapter.Analyze(t.Context(), ref, SurfaceInventory{TargetKinds: surf.TargetKinds, Surfaces: surf.Surfaces}, "")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(frag.Features) == 0 || len(frag.WireConstants) == 0 {
		t.Fatalf("expected features and wire constants, got %+v", frag)
	}

	rawJSON, _ := json.Marshal(frag)
	serialized := string(rawJSON)
	for _, banned := range []string{"FUN_", "fcn.", "LYSIS_CANARY_"} {
		if strings.Contains(serialized, banned) {
			t.Fatalf("binary-static leaked forbidden token %q: %s", banned, serialized)
		}
	}
}

func TestBytecodeBundleAdapterWasmZipAndJS(t *testing.T) {
	dir := t.TempDir()

	// 1. Write synthetic Wasm module.
	wasmBytes := buildSyntheticWasmModule()
	wasmPath := filepath.Join(dir, "sample.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Write synthetic JAR-like ZIP archive containing .class and .map entries.
	jarPath := filepath.Join(dir, "app.jar")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for name, content := range map[string]string{
		"META-INF/MANIFEST.MF":  "Manifest-Version: 1.0\n",
		"org/example/App.class": "CAFEBABE",
		"assets/app.js.map":     `{"version":3}`,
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
	if err := os.WriteFile(jarPath, zipBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Write synthetic JS bundle with sourceMappingURL.
	jsPath := filepath.Join(dir, "bundle.js")
	if err := os.WriteFile(jsPath, []byte("export const ready = true;\n//# sourceMappingURL=bundle.js.map\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify pure-Go Wasm parser directly.
	wasmSummary, err := ParseWasmModule(wasmBytes)
	if err != nil {
		t.Fatalf("ParseWasmModule: %v", err)
	}
	if wasmSummary.Version != 1 || wasmSummary.TypeCount != 1 || wasmSummary.ImportCount != 1 || wasmSummary.FunctionCount != 1 || wasmSummary.MemoryCount != 1 || wasmSummary.ExportCount != 2 || !wasmSummary.HasSourceMap {
		t.Fatalf("unexpected WasmSummary: %+v", wasmSummary)
	}

	// Run BytecodeBundleAdapter across the directory.
	adapter := NewBytecodeBundleAdapter()
	ref := TargetRef{Kind: schemas.TargetBytecodeVM, Path: dir}
	surf, err := adapter.Discover(t.Context(), ref, "")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(surf.Surfaces) < 4 {
		t.Fatalf("expected >= 4 bytecode surfaces, got %d: %+v", len(surf.Surfaces), surf.Surfaces)
	}

	frag, err := adapter.Analyze(t.Context(), ref, SurfaceInventory{TargetKinds: surf.TargetKinds, Surfaces: surf.Surfaces}, "")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(frag.Features) != 3 {
		t.Fatalf("expected 3 bytecode bundle features (wasm, jar, js), got %d: %+v", len(frag.Features), frag.Features)
	}
	if _, ok := frag.DataSchemas["WasmModuleProfile"]; !ok {
		t.Fatalf("missing WasmModuleProfile schema")
	}
	if _, ok := frag.DataSchemas["JVMJarBundle"]; !ok {
		t.Fatalf("missing JVMJarBundle schema")
	}
	if _, ok := frag.DataSchemas["JSBundleProfile"]; !ok {
		t.Fatalf("missing JSBundleProfile schema")
	}
}

func TestWebCUJAndProtocolNetAdaptersWithSSRFSafety(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Demo App</title></head><body>
		<header role="banner"><h1>Demo App</h1><nav role="navigation"><a href="/">Home</a><a href="/about">About</a></nav></header>
		<main role="main"><form method="POST" action="/api/items"><label for="n">Name</label><input id="n" name="name" required><button type="submit">Create</button></form></main>
		<footer role="contentinfo"><p>Demo</p></footer></body></html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>About</title></head><body><main role="main"><h1>About</h1></main></body></html>`))
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","uptime":42}`))
	})
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.1.0","paths":{"/api/health":{"get":{"responses":{"200":{}}}},"/api/items":{"post":{"responses":{"201":{}}}}}}`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. SSRF safety: non-loopback and metadata hosts must be rejected by default.
	webAdapter := NewWebCUJAdapter()
	for _, unsafeURL := range []string{"http://169.254.169.254/latest/meta-data/", "http://example.com/", "file:///etc/passwd"} {
		if _, err := webAdapter.Discover(t.Context(), TargetRef{Kind: schemas.TargetWebAppAPI, URL: unsafeURL}, ""); err == nil {
			t.Fatalf("expected SSRF rejection for %q", unsafeURL)
		}
	}

	// 2. Crawl loopback server with web-cuj-playwright.
	ref := TargetRef{Kind: schemas.TargetWebAppAPI, URL: ts.URL}
	webSurf, err := webAdapter.Discover(t.Context(), ref, t.TempDir())
	if err != nil {
		t.Fatalf("WebCUJ Discover: %v", err)
	}
	if webSurf.Metadata["pages_crawled"] != 2 {
		t.Fatalf("expected 2 crawled pages (/ and /about), got %+v", webSurf.Metadata)
	}

	webFrag, err := webAdapter.Analyze(t.Context(), ref, SurfaceInventory{TargetKinds: webSurf.TargetKinds, Surfaces: webSurf.Surfaces}, "")
	if err != nil {
		t.Fatalf("WebCUJ Analyze: %v", err)
	}
	if len(webFrag.UserJourneys) < 2 || len(webFrag.ConformanceTests) < 2 {
		t.Fatalf("expected CUJs and HTTP conformance tests, got journeys=%d tests=%d", len(webFrag.UserJourneys), len(webFrag.ConformanceTests))
	}

	// 3. Probe API + parse HAR with protocol-net.
	harPath := filepath.Join(t.TempDir(), "capture.har")
	harPayload := `{"log":{"entries":[{"request":{"method":"GET","url":"http://127.0.0.1/api/items"},"response":{"status":200,"content":{"mimeType":"application/json","text":"{\"items\":[]}"}}}]}}`
	if err := os.WriteFile(harPath, []byte(harPayload), 0o644); err != nil {
		t.Fatal(err)
	}

	protoAdapter := NewProtocolNetAdapter()
	protoRef := TargetRef{
		Kind:     schemas.TargetWebAppAPI,
		URL:      ts.URL,
		Metadata: map[string]any{"har_paths": []string{harPath}},
	}
	protoFrag, err := protoAdapter.Analyze(t.Context(), protoRef, SurfaceInventory{Surfaces: webSurf.Surfaces}, "")
	if err != nil {
		t.Fatalf("ProtocolNet Analyze: %v", err)
	}
	if len(protoFrag.DataSchemas) < 2 {
		t.Fatalf("expected inferred schemas for /api/health and HAR /api/items, got %+v", protoFrag.DataSchemas)
	}
	if len(protoFrag.WireConstants) == 0 {
		t.Fatalf("expected justified wire_interoperability_constants")
	}
}

func TestAdapterRegistryRoutingAndExternalDiscovery(t *testing.T) {
	reg := NewDefaultRegistry()
	if got := len(reg.All()); got != 6 {
		t.Fatalf("default registry count = %d, want 6 (%v)", got, reg.Names())
	}

	// Route HTTP URL -> web-cuj-playwright + protocol-net.
	webChosen := reg.ForTarget(TargetRef{URL: "http://127.0.0.1:8080"})
	if len(webChosen) != 2 || webChosen[0].Name() != "web-cuj-playwright" || webChosen[1].Name() != "protocol-net" {
		t.Fatalf("unexpected web routing: %+v", webChosen)
	}

	// Route .wasm file -> bytecode-bundle.
	wasmFile := filepath.Join(t.TempDir(), "mod.wasm")
	if err := os.WriteFile(wasmFile, buildSyntheticWasmModule(), 0o644); err != nil {
		t.Fatal(err)
	}
	bcChosen := reg.ForTarget(TargetRef{Path: wasmFile})
	if len(bcChosen) != 1 || bcChosen[0].Name() != "bytecode-bundle" {
		t.Fatalf("unexpected wasm routing: %+v", bcChosen)
	}

	// Route ELF header file -> binary-static + cli-probe.
	elfStub := filepath.Join(t.TempDir(), "stub.elf")
	var hdr [16]byte
	copy(hdr[:4], []byte{0x7f, 'E', 'L', 'F'})
	binary.LittleEndian.PutUint16(hdr[4:6], 1)
	if err := os.WriteFile(elfStub, hdr[:], 0o755); err != nil {
		t.Fatal(err)
	}
	binChosen := reg.ForTarget(TargetRef{Path: elfStub})
	if len(binChosen) != 2 || binChosen[0].Name() != "binary-static" || binChosen[1].Name() != "cli-probe" {
		t.Fatalf("unexpected native binary routing: %+v", binChosen)
	}

	// Discover external Python adapter bridges under repo adapters/.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test path")
	}
	adaptersDir := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(file))), "adapters")
	discovered, err := reg.DiscoverExternal(t.Context(), adaptersDir)
	if err != nil {
		t.Fatalf("DiscoverExternal: %v", err)
	}
	if len(discovered) != 4 {
		t.Fatalf("discovered external adapters = %d, want 4 (%+v)", len(discovered), discovered)
	}
}
