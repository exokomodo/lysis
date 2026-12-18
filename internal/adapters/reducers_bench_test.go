// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

func buildLargeFragmentsFixture(numFragments, uniqueFeatures, testsPerFragment, ambiguitiesPerFragment int) (SurfaceInventory, []AnalysisFragment) {
	surfaces := make([]SurfaceEntry, 0, uniqueFeatures)
	for i := range uniqueFeatures {
		surfaces = append(surfaces, SurfaceEntry{
			ID:   fmt.Sprintf("cli:subcmd-%03d", i),
			Kind: "cli_subcommand",
			Name: fmt.Sprintf("subcmd-%03d", i),
		})
	}
	inv := SurfaceInventory{
		TargetKinds: []TargetKind{schemas.TargetCLITUI, schemas.TargetFileFormatProtocol},
		Surfaces:    surfaces,
	}

	fragments := make([]AnalysisFragment, 0, numFragments)
	for fIdx := range numFragments {
		adapterName := fmt.Sprintf("adapter-%03d", fIdx)
		feats := make([]schemas.Feature, 0, uniqueFeatures)
		for i := range uniqueFeatures {
			feats = append(feats, schemas.Feature{
				ID:             fmt.Sprintf("LOCAL-%03d-%03d", fIdx, i),
				Slug:           fmt.Sprintf("feature-slug-%03d", i),
				Title:          fmt.Sprintf("Capability %03d (pass %d)", i, fIdx),
				Category:       "cli",
				SurfaceRefs:    []string{fmt.Sprintf("cli:subcmd-%03d", i), fmt.Sprintf("flag:--opt-%02d", fIdx%10)},
				EvidenceKinds:  []string{"dynamic_cli_probe", fmt.Sprintf("probe-pass-%02d", fIdx%5)},
				Confidence:     0.70 + float64(fIdx%25)/100.0,
				ParityDecision: "must-have",
				Dependencies:   []string{},
			})
		}

		tests := make([]schemas.ConformanceTest, 0, testsPerFragment)
		for tIdx := range testsPerFragment {
			featIdx := tIdx % uniqueFeatures
			// Half of the tests intentionally collide across fragments to exercise deduplication.
			argBucket := tIdx
			if tIdx%2 == 0 {
				argBucket = tIdx % 40
			}
			tests = append(tests, schemas.ConformanceTest{
				ID:         fmt.Sprintf("LOCAL-CONF-%04d", tIdx),
				FeatureID:  fmt.Sprintf("LOCAL-%03d-%03d", fIdx, featIdx),
				Priority:   "required",
				OracleMode: "golden_fixture",
				Runner:     "cli",
				Input: map[string]any{
					"args": []string{fmt.Sprintf("subcmd-%03d", featIdx), fmt.Sprintf("--case=%d", argBucket)},
					"env":  map[string]any{"PASS": fIdx % 3},
				},
				Expected:    map[string]any{"exit_code": 0},
				Normalizers: []string{"normalize_temp_paths"},
				TimeoutMS:   5000,
			})
		}

		ambs := make([]string, 0, ambiguitiesPerFragment)
		for aIdx := range ambiguitiesPerFragment {
			ambs = append(ambs, fmt.Sprintf("ambiguity-cluster-%04d", (fIdx*7+aIdx)%300))
		}

		props := make(map[string]any, 16)
		req := make([]any, 0, 8)
		for pIdx := range 16 {
			pName := fmt.Sprintf("field_%02d", (fIdx+pIdx)%32)
			props[pName] = map[string]any{"type": "string"}
			if pIdx < 8 {
				req = append(req, pName)
			}
		}

		fragments = append(fragments, AnalysisFragment{
			Adapter:  adapterName,
			Features: feats,
			DataSchemas: map[string]map[string]any{
				"SharedDocument": {
					"type":       "object",
					"properties": props,
					"required":   req,
				},
			},
			ConformanceTests: tests,
			Ambiguities:      ambs,
		})
	}

	return inv, fragments
}

func BenchmarkStage2ReducersLargeFragments(b *testing.B) {
	inv, fragments := buildLargeFragmentsFixture(40, 50, 100, 100)
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		featInv, oldMap := ReduceFeatureInventory("lysis-bench-reducers", inv, fragments)
		schemasMap, conflicts := ReduceSchemas(fragments)
		confManifest := ReduceConformanceCases("lysis-bench-reducers", &featInv, oldMap, fragments)
		ambs := ReduceAmbiguities(fragments, conflicts)

		if len(featInv.Features) != 50 || len(schemasMap) != 1 || len(confManifest.Tests) == 0 || len(ambs) == 0 {
			b.Fatalf("unexpected reducer output: feats=%d schemas=%d tests=%d ambs=%d",
				len(featInv.Features), len(schemasMap), len(confManifest.Tests), len(ambs))
		}
	}
}

func TestStage2ReducersLargeFragmentsStress(t *testing.T) {
	inv, fragments := buildLargeFragmentsFixture(50, 60, 120, 120)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	start := time.Now()
	featInv1, oldMap1 := ReduceFeatureInventory("lysis-stress", inv, fragments)
	schemas1, conflicts1 := ReduceSchemas(fragments)
	conf1 := ReduceConformanceCases("lysis-stress", &featInv1, oldMap1, fragments)
	ambs1 := ReduceAmbiguities(fragments, conflicts1)
	elapsed := time.Since(start)

	runtime.ReadMemStats(&after)
	allocDelta := after.TotalAlloc - before.TotalAlloc

	if elapsed > 5*time.Second {
		t.Fatalf("large fragment reduction took too long: %s (limit 5s)", elapsed)
	}
	const maxAllocBytes = 128 * 1024 * 1024
	if allocDelta > maxAllocBytes {
		t.Fatalf("large fragment reduction allocated %d bytes, exceeding budget %d", allocDelta, maxAllocBytes)
	}

	if len(featInv1.Features) != 60 {
		t.Fatalf("reduced features = %d, want 60", len(featInv1.Features))
	}
	if len(schemas1) != 1 {
		t.Fatalf("reduced schemas = %d, want 1", len(schemas1))
	}
	if len(conf1.Tests) == 0 || len(conf1.Tests) >= 50*120 {
		t.Fatalf("expected deduplicated conformance tests between 1 and %d, got %d", 50*120, len(conf1.Tests))
	}
	if len(ambs1) != 300 {
		t.Fatalf("reduced ambiguities = %d, want 300", len(ambs1))
	}

	// Verify strict determinism on a second independent pass.
	featInv2, oldMap2 := ReduceFeatureInventory("lysis-stress", inv, fragments)
	_, conflicts2 := ReduceSchemas(fragments)
	conf2 := ReduceConformanceCases("lysis-stress", &featInv2, oldMap2, fragments)
	ambs2 := ReduceAmbiguities(fragments, conflicts2)

	if len(featInv1.Features) != len(featInv2.Features) || len(conf1.Tests) != len(conf2.Tests) || len(ambs1) != len(ambs2) {
		t.Fatalf("non-deterministic reducer counts")
	}
	for i := range conf1.Tests {
		if conf1.Tests[i].ID != conf2.Tests[i].ID || conf1.Tests[i].FeatureID != conf2.Tests[i].FeatureID {
			t.Fatalf("non-deterministic conformance test at index %d: %+v vs %+v", i, conf1.Tests[i], conf2.Tests[i])
		}
	}
}
