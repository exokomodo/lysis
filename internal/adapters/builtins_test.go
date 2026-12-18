package adapters

import (
	"encoding/binary"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

func buildBenchKVForAdapterTest(t *testing.T, destDir string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test file path")
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(file)))
	binPath := filepath.Join(destDir, "lysis-bench-kv")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binPath, "./benchmarks/lysis-bench-kv")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build lysis-bench-kv: %v\n%s", err, string(out))
	}
	return binPath
}

func makeSampleLKV1Bytes() []byte {
	buf := make([]byte, 0, 32)
	buf = append(buf, "LKV1"...)
	buf = append(buf, 1, 0) // version=1, flags=0
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], 1)
	buf = append(buf, count[:]...)
	var kLen [2]byte
	binary.BigEndian.PutUint16(kLen[:], 5)
	buf = append(buf, kLen[:]...)
	buf = append(buf, "alpha"...)
	var vLen [4]byte
	binary.BigEndian.PutUint32(vLen[:], 3)
	buf = append(buf, vLen[:]...)
	buf = append(buf, "one"...)
	sum := crc32.ChecksumIEEE(buf)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], sum)
	buf = append(buf, crcBuf[:]...)
	return buf
}

func TestCLIProbeAdapterOnBenchKV(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID:                "lysis-cli-probe-test",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: true,
		Scanner: firewall.ScannerConfig{
			TrademarkTerms: []string{"SyntheticCorp", "HyperVault"},
		},
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	binPath := buildBenchKVForAdapterTest(t, ws.RoomATargetDir())
	adapter := NewCLIProbeAdapter()

	caps, err := adapter.ProbeCapabilities(t.Context())
	if err != nil || !caps.Available {
		t.Fatalf("ProbeCapabilities: %+v (%v)", caps, err)
	}

	ref := TargetRef{Kind: schemas.TargetCLITUI, Path: binPath}
	surf, err := adapter.Discover(t.Context(), ref, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(surf.Surfaces) < 6 {
		t.Fatalf("expected >= 6 discovered surfaces, got %d: %+v", len(surf.Surfaces), surf.Surfaces)
	}

	inv := SurfaceInventory{
		TargetKinds: surf.TargetKinds,
		Surfaces:    surf.Surfaces,
	}
	frag, err := adapter.Analyze(t.Context(), ref, inv, ws.RoomACapturesDir())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(frag.Features) != 6 {
		t.Fatalf("len(features) = %d, want 6 (%+v)", len(frag.Features), frag.Features)
	}
	if len(frag.Interfaces) != 6 {
		t.Fatalf("len(interfaces) = %d, want 6", len(frag.Interfaces))
	}
	if len(frag.ConformanceTests) != 6 {
		t.Fatalf("len(conformance_tests) = %d, want 6", len(frag.ConformanceTests))
	}

	// Assemble sanitized bundle and verify it passes the 5-stage Contamination Scanner with 0 errors!
	bundle, err := AssembleSanitizedBundle(ws, inv, []AnalysisFragment{frag})
	if err != nil {
		t.Fatalf("AssembleSanitizedBundle: %v", err)
	}
	if len(bundle.FeatureInventory.Features) != 6 {
		t.Fatalf("reduced features = %d, want 6", len(bundle.FeatureInventory.Features))
	}

	report, err := firewall.ScanWorkspace(ws)
	if err != nil {
		t.Fatalf("ScanWorkspace: %v", err)
	}
	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected clean-room audit to pass with 0 errors, got errors=%d findings=%+v", report.Errors, report.Findings)
	}
}

func TestFormatCorpusAdapterMultiFormat(t *testing.T) {
	corpusDir := t.TempDir()
	files := map[string][]byte{
		"sample.lkv":   makeSampleLKV1Bytes(),
		"sample.db":    append([]byte("SQLite format 3\x00"), make([]byte, 32)...),
		"archive.zip":  {'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00},
		"config.json":  []byte(`{"host":"localhost","port":8080,"tls":true}`),
		"config.toml":  []byte("name = \"demo\"\nretries = 3\n"),
		"records.csv":  []byte("id,name,role\n1,alice,admin\n"),
		"settings.yml": []byte("enabled: true\nmode: clean-room\n"),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(corpusDir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	adapter := NewFormatCorpusAdapter()
	ref := TargetRef{Kind: schemas.TargetFileFormatProtocol, Path: corpusDir}

	surf, err := adapter.Discover(t.Context(), ref, "")
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(surf.Surfaces) != 7 {
		t.Fatalf("discovered formats = %d, want 7 (%+v)", len(surf.Surfaces), surf.Surfaces)
	}

	frag, err := adapter.Analyze(t.Context(), ref, SurfaceInventory{TargetKinds: surf.TargetKinds, Surfaces: surf.Surfaces}, "")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if _, ok := frag.DataSchemas["LKV1BinaryFrame"]; !ok {
		t.Errorf("missing LKV1BinaryFrame schema")
	}
	if _, ok := frag.DataSchemas["JSONDocument"]; !ok {
		t.Errorf("missing JSONDocument schema")
	}
	if _, ok := frag.DataSchemas["TOMLDocument"]; !ok {
		t.Errorf("missing TOMLDocument schema")
	}
	if _, ok := frag.DataSchemas["CSVTable"]; !ok {
		t.Errorf("missing CSVTable schema")
	}
	if _, ok := frag.DataSchemas["YAMLDocument"]; !ok {
		t.Errorf("missing YAMLDocument schema")
	}

	foundLKVWire := false
	for _, wc := range frag.WireConstants {
		if wc.Value == "LKV1" || wc.Value == "hex:4c4b5631" {
			foundLKVWire = true
		}
	}
	if !foundLKVWire {
		t.Errorf("expected LKV1 wire_interoperability_constant, got %+v", frag.WireConstants)
	}
}

func TestStage2ReducersDeterminismAndConflictDetection(t *testing.T) {
	fragA := AnalysisFragment{
		Adapter: "adapter-a",
		Features: []schemas.Feature{
			{
				ID:             "FEAT-0001",
				Slug:           "kv-storage",
				Title:          "Key value storage v1",
				Category:       "storage",
				SurfaceRefs:    []string{"cli:set"},
				EvidenceKinds:  []string{"dynamic_cli_probe"},
				Confidence:     0.80,
				ParityDecision: "undecided",
			},
		},
		DataSchemas: map[string]map[string]any{
			"Record": {
				"type": "object",
				"properties": map[string]any{
					"version": map[string]any{"type": "integer"},
				},
			},
		},
		ConformanceTests: []schemas.ConformanceTest{
			{
				ID:         "CONF-0099",
				FeatureID:  "FEAT-0001",
				Priority:   "required",
				OracleMode: "golden_fixture",
				Runner:     "cli",
				Input:      map[string]any{"args": []string{"set", "k", "v"}},
				Expected:   map[string]any{"exit_code": 0},
			},
		},
		Ambiguities: []string{"Undocumented flag -x seen statically"},
	}

	fragB := AnalysisFragment{
		Adapter: "adapter-b",
		Features: []schemas.Feature{
			{
				ID:             "FEAT-0007",
				Slug:           "kv-storage",
				Title:          "Key value storage high confidence",
				Category:       "storage",
				SurfaceRefs:    []string{"cli:get", "cli:set"},
				EvidenceKinds:  []string{"format_corpus"},
				Confidence:     0.97,
				ParityDecision: "must-have",
			},
		},
		DataSchemas: map[string]map[string]any{
			"Record": {
				"type": "object",
				"properties": map[string]any{
					"version": map[string]any{"type": "string"},
				},
			},
		},
		ConformanceTests: []schemas.ConformanceTest{
			// Exact duplicate input of fragA's test -> must deduplicate!
			{
				ID:         "CONF-0100",
				FeatureID:  "FEAT-0007",
				Priority:   "required",
				OracleMode: "golden_fixture",
				Runner:     "cli",
				Input:      map[string]any{"args": []string{"set", "k", "v"}},
				Expected:   map[string]any{"exit_code": 0},
			},
		},
	}

	inv, oldMap := ReduceFeatureInventory("run-1", SurfaceInventory{TargetKinds: []TargetKind{schemas.TargetCLITUI}}, []AnalysisFragment{fragA, fragB})
	if len(inv.Features) != 1 {
		t.Fatalf("expected 1 merged feature, got %d", len(inv.Features))
	}
	f := inv.Features[0]
	if f.ID != "FEAT-0001" || f.Confidence != 0.97 || f.ParityDecision != "must-have" || len(f.SurfaceRefs) != 2 {
		t.Fatalf("unexpected merged feature: %+v", f)
	}

	_, conflicts := ReduceSchemas([]AnalysisFragment{fragA, fragB})
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "type conflict") {
		t.Fatalf("expected schema type conflict ambiguity, got %v", conflicts)
	}

	manifest := ReduceConformanceCases("run-1", &inv, oldMap, []AnalysisFragment{fragA, fragB})
	if len(manifest.Tests) != 1 {
		t.Fatalf("expected 1 deduplicated conformance test, got %d", len(manifest.Tests))
	}
	if manifest.Tests[0].ID != "CONF-0001" || manifest.Tests[0].FeatureID != "FEAT-0001" {
		t.Fatalf("unexpected canonical test: %+v", manifest.Tests[0])
	}
	if len(inv.Features[0].ConformanceTestIDs) != 1 || inv.Features[0].ConformanceTestIDs[0] != "CONF-0001" {
		t.Fatalf("expected feature linked to CONF-0001, got %v", inv.Features[0].ConformanceTestIDs)
	}

	ambs := ReduceAmbiguities([]AnalysisFragment{fragA, fragB}, conflicts)
	if len(ambs) != 2 {
		t.Fatalf("expected 2 ambiguities, got %v", ambs)
	}
}
