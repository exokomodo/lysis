// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package firewall

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

const largeCorpusPlantedCanary = "LYSIS_CANARY_LARGE_CORPUS_M5_7741"

const largeCorpusTrapPhrase = "deterministic storage compaction pipeline validates checksum frames before committing snapshot segments to durable disk"

func buildLargeCorpusWorkspace(tb testing.TB, targetTextBytes int) *Workspace {
	tb.Helper()

	ws, err := InitWorkspace(filepath.Join(tb.TempDir(), "large-corpus-ws"), InitOptions{
		RunID:                "lysis-m5-large-corpus",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: true,
		Scanner: ScannerConfig{
			TrademarkTerms: []string{"MegaProprietarySuite"},
		},
	})
	if err != nil {
		tb.Fatalf("InitWorkspace: %v", err)
	}

	// Build a multi-MB Room A text capture spanning many distinct lines and paragraphs
	// plus repeated log lines (exercising deduplication and inverted k-gram indexing).
	vocab := []string{
		"archive", "buffer", "channel", "daemon", "encoder", "framing", "gateway", "handler",
		"indexer", "journal", "kernel", "limiter", "manifest", "network", "opcode", "payload",
		"quorum", "router", "session", "tracker", "unifier", "validator", "worker", "yielding",
	}

	var textBuf bytes.Buffer
	textBuf.Grow(targetTextBytes + 4096)
	lineIdx := 0
	for textBuf.Len() < targetTextBytes {
		if lineIdx%16 == 0 {
			// Repeated boilerplate log line to test corpus deduplication under realistic captures.
			textBuf.WriteString("heartbeat telemetry probe status healthy latency nominal cycle check\n")
		} else {
			a := vocab[lineIdx%len(vocab)]
			b := vocab[(lineIdx*3+1)%len(vocab)]
			c := vocab[(lineIdx*7+2)%len(vocab)]
			d := vocab[(lineIdx*11+5)%len(vocab)]
			fmt.Fprintf(&textBuf, "capture record %d observed %s %s %s %s transition seq%d\n", lineIdx, a, b, c, d, lineIdx)
			if lineIdx%9 == 0 {
				textBuf.WriteByte('\n')
			}
		}
		lineIdx++
	}
	// Plant a unique trap phrase and canary deep at the tail of the multi-MB text capture.
	textBuf.WriteString("\n")
	textBuf.WriteString(largeCorpusTrapPhrase)
	textBuf.WriteString("\n")
	textBuf.WriteString("marker=" + largeCorpusPlantedCanary + "\n")

	if err := os.WriteFile(filepath.Join(ws.RoomACapturesDir(), "large-capture.txt"), textBuf.Bytes(), 0o600); err != nil {
		tb.Fatalf("write large-capture.txt: %v", err)
	}

	// Also add a ~512 KiB binary-like target file with embedded NUL bytes and printable strings.
	var binBuf bytes.Buffer
	binBuf.Grow(512 * 1024)
	for i := range 2048 {
		binBuf.Write([]byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00})
		fmt.Fprintf(&binBuf, "native_symbol_table_entry_%04d_dispatch_table_frame_handler", i)
		binBuf.Write([]byte{0x00, 0x00, 0x7f, 0x80, 0x00})
	}
	if err := os.WriteFile(filepath.Join(ws.RoomATargetDir(), "target.bin"), binBuf.Bytes(), 0o600); err != nil {
		tb.Fatalf("write target.bin: %v", err)
	}

	// Build a realistic multi-feature clean sanitized bundle (~40 features & tests).
	const numFeatures = 40
	features := make([]schemas.Feature, 0, numFeatures)
	interfaces := make([]schemas.InterfaceSpec, 0, numFeatures)
	tests := make([]schemas.ConformanceTest, 0, numFeatures)
	var mdBuf strings.Builder
	mdBuf.WriteString("# Clean-Room Behavioral Specification\n\n")

	for i := range numFeatures {
		fid := fmt.Sprintf("FEAT-%04d", i+1)
		cid := fmt.Sprintf("CONF-%04d", i+1)
		slug := fmt.Sprintf("capability-%02d", i+1)
		features = append(features, schemas.Feature{
			ID:                 fid,
			Slug:               slug,
			Title:              fmt.Sprintf("Provide clean-room capability %02d for user workflows", i+1),
			Category:           "cli",
			SurfaceRefs:        []string{fmt.Sprintf("cli:cmd-%02d", i+1)},
			EvidenceKinds:      []string{"dynamic_cli_probe"},
			Confidence:         0.95,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{cid},
		})
		interfaces = append(interfaces, schemas.InterfaceSpec{
			ID:        fmt.Sprintf("IF-CLI-%03d", i+1),
			Kind:      "cli_subcommand",
			Command:   fmt.Sprintf("cmd-%02d", i+1),
			Flags:     []schemas.InterfaceFlag{{Name: "--output", Type: "string", Description: "Output path"}},
			ExitCodes: map[string]string{"0": "success", "2": "invalid usage"},
			Invariants: []string{
				fmt.Sprintf("Command cmd-%02d writes deterministic UTF-8 output and exits zero on valid inputs", i+1),
			},
		})
		tests = append(tests, schemas.ConformanceTest{
			ID:          cid,
			FeatureID:   fid,
			Priority:    "required",
			OracleMode:  "golden_fixture",
			Runner:      "cli",
			Input:       map[string]any{"args": []string{fmt.Sprintf("cmd-%02d", i+1), "--output", "{WORKDIR}/out.txt"}},
			Expected:    map[string]any{"exit_code": 0, "stdout": "ok\n"},
			Normalizers: []string{"normalize_temp_paths"},
			TimeoutMS:   5000,
		})
		fmt.Fprintf(&mdBuf, "## %s\n\nProvides clean-room command `cmd-%02d` with strict exit code semantics and deterministic formatting.\n\n", fid, i+1)
	}

	inv := schemas.FeatureInventory{
		SchemaVersion: schemas.VersionFeatureInventory,
		RunID:         ws.Config.RunID,
		TargetClassification: schemas.TargetClassification{
			PrimaryKind:      schemas.TargetCLITUI,
			SecondaryKinds:   []schemas.TargetKind{schemas.TargetNativeBinary},
			ObservedSurfaces: map[string]int{"cli_commands": numFeatures},
		},
		Features: features,
	}
	spec := schemas.BehavioralSpec{
		SchemaVersion:      schemas.VersionBehavioralSpec,
		RunID:              ws.Config.RunID,
		CleanRoomSanitized: true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{
			{Name: "output_flag", Value: "--output", Justification: "CLI output path flag"},
		},
		DataSchemas:   map[string]map[string]any{"Summary": {"type": "object"}},
		StateMachines: []schemas.StateMachine{},
		Interfaces:    interfaces,
		UserJourneys: []schemas.UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "Operator",
				Trigger:         "Executes clean-room command workflow",
				ExpectedOutcome: "Produces deterministic output without errors",
			},
		},
	}
	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                ws.Config.RunID,
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]schemas.Normalizer{
			"normalize_temp_paths": {Kind: "path_placeholder", Placeholder: "<TMP>"},
		},
		Tests: tests,
	}

	writeBenchJSON(tb, filepath.Join(ws.SanitizedBundleDir(), schemas.FeatureInventorySchema), inv)
	writeBenchJSON(tb, filepath.Join(ws.SanitizedBundleDir(), schemas.BehavioralSpecSchema), spec)
	writeBenchJSON(tb, filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema), manifest)
	if err := os.WriteFile(filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md"), []byte(mdBuf.String()), 0o644); err != nil {
		tb.Fatalf("write behavioral-spec.md: %v", err)
	}

	return ws
}

func writeBenchJSON(tb testing.TB, path string, v any) {
	tb.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		tb.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		tb.Fatalf("write %s: %v", path, err)
	}
}

func BenchmarkContaminationScannerLargeCorpus(b *testing.B) {
	ws := buildLargeCorpusWorkspace(b, 2*1024*1024)
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		report, err := ScanWorkspace(ws)
		if err != nil {
			b.Fatalf("ScanWorkspace: %v", err)
		}
		if !report.Passed || report.Errors != 0 {
			b.Fatalf("expected clean scan, got errors=%d findings=%+v", report.Errors, report.Findings)
		}
	}
}

func TestContaminationScannerLargeCorpusStress(t *testing.T) {
	// ~2.5 MiB Room A corpus (2 MiB text + ~512 KiB binary).
	ws := buildLargeCorpusWorkspace(t, 2*1024*1024)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	start := time.Now()
	report, err := ScanWorkspace(ws)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ScanWorkspace on large corpus: %v", err)
	}

	runtime.ReadMemStats(&after)
	allocDelta := after.TotalAlloc - before.TotalAlloc

	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected clean large-corpus scan to pass, got errors=%d findings=%+v", report.Errors, report.Findings)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("large-corpus scan took too long: %s (limit 10s)", elapsed)
	}
	// Total cumulative allocations for scanning a ~2.5 MiB corpus must stay well below 256 MiB.
	const maxAllocBytes = 256 * 1024 * 1024
	if allocDelta > maxAllocBytes {
		t.Fatalf("large-corpus scan allocated %d bytes, exceeding budget %d", allocDelta, maxAllocBytes)
	}

	// Now inject a copied phrase and planted canary from deep in the 2+ MiB corpus
	// and verify 100% recall is preserved.
	mdPath := filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md")
	origMD, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	leakedMD := string(origMD) + "\n" + largeCorpusTrapPhrase + "\n\nCanary: " + largeCorpusPlantedCanary + "\n"
	if err := os.WriteFile(mdPath, []byte(leakedMD), 0o644); err != nil {
		t.Fatal(err)
	}

	leakReport, err := ScanWorkspace(ws)
	if err != nil {
		t.Fatalf("ScanWorkspace on leaked large corpus: %v", err)
	}
	if leakReport.Passed || leakReport.Errors < 2 {
		t.Fatalf("expected scanner to catch leaked phrase & canary in large corpus, got passed=%v errors=%d findings=%+v",
			leakReport.Passed, leakReport.Errors, leakReport.Findings)
	}

	var sawNgram, sawCanary bool
	for _, f := range leakReport.Findings {
		switch f.RuleID {
		case "NGRAM_OVERLAP":
			sawNgram = true
		case "CANARY_LEAK":
			sawCanary = true
		}
	}
	if !sawNgram || !sawCanary {
		t.Fatalf("expected both NGRAM_OVERLAP and CANARY_LEAK on large corpus, got sawNgram=%v sawCanary=%v findings=%+v",
			sawNgram, sawCanary, leakReport.Findings)
	}
}
