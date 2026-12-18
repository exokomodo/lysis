package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

func copyBenchCleanSpecsToWorkspace(t *testing.T, ws *firewall.Workspace) {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test path")
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(file)))
	srcDir := filepath.Join(repoRoot, "benchmarks", "lysis-bench-kv", "clean-spec")
	for _, name := range []string{
		schemas.FeatureInventorySchema,
		schemas.BehavioralSpecSchema,
		schemas.ConformanceManifestSchema,
	} {
		data, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(ws.RoomBSpecsDir(), name), data, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func TestCompileValidBenchKVSpecs(t *testing.T) {
	wsDir := filepath.Join(t.TempDir(), "ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID: "lysis-compile-test",
		Mode:  schemas.ModeCleanRoom,
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}
	copyBenchCleanSpecsToWorkspace(t, ws)

	res, err := Compile(ws, Options{
		Language: "golang",
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if len(res.Issues) != 3 {
		t.Fatalf("len(issues) = %d, want 3", len(res.Issues))
	}
	if !res.Validation.Passed {
		t.Fatalf("expected valid issue plan, got violations: %+v", res.Validation.Violations)
	}

	// Verify ISS-0001 has no deps and ISS-0002 / ISS-0003 depend on ISS-0001.
	if len(res.Issues[0].DependsOn) != 0 {
		t.Errorf("ISS-0001 depends_on = %v, want empty", res.Issues[0].DependsOn)
	}
	if len(res.Issues[1].DependsOn) != 1 || res.Issues[1].DependsOn[0] != "ISS-0001" {
		t.Errorf("ISS-0002 depends_on = %v, want [ISS-0001]", res.Issues[1].DependsOn)
	}
	if len(res.Issues[2].DependsOn) != 1 || res.Issues[2].DependsOn[0] != "ISS-0001" {
		t.Errorf("ISS-0003 depends_on = %v, want [ISS-0001]", res.Issues[2].DependsOn)
	}

	// Verify every written issue file validates against embedded issue.v1.json schema.
	for _, fname := range res.WrittenIssueFiles {
		raw, err := os.ReadFile(filepath.Join(res.OutputDir, fname))
		if err != nil {
			t.Fatalf("read written issue %s: %v", fname, err)
		}
		schemaIssues, err := firewall.ValidateAgainstSchema(schemas.IssueSchema, raw)
		if err != nil || len(schemaIssues) > 0 {
			t.Fatalf("%s failed issue.v1.json validation: err=%v issues=%+v", fname, err, schemaIssues)
		}
	}

	// Verify index.json and stage5-expand.json exist and decode cleanly.
	var idx IssueIndex
	idxRaw, err := os.ReadFile(res.IndexPath)
	if err != nil {
		t.Fatalf("read index.json: %v", err)
	}
	if err := json.Unmarshal(idxRaw, &idx); err != nil {
		t.Fatalf("parse index.json: %v", err)
	}
	if idx.IssueCount != 3 || !idx.ValidationPassed {
		t.Fatalf("unexpected index.json: %+v", idx)
	}
	if _, err := os.Stat(res.Stage5ExpandPath); err != nil {
		t.Fatalf("stage5-expand.json missing: %v", err)
	}
}

func TestValidateIssuePlanDetectsCyclesUncoveredAndOverlaps(t *testing.T) {
	inv := schemas.FeatureInventory{
		Features: []schemas.Feature{
			{ID: "FEAT-0001", Slug: "core", ParityDecision: "must-have"},
			{ID: "FEAT-0002", Slug: "extra", ParityDecision: "must-have"},
		},
	}
	conf := schemas.ConformanceManifest{
		Tests: []schemas.ConformanceTest{
			{ID: "CONF-0001", FeatureID: "FEAT-0001", Priority: "required"},
			{ID: "CONF-0002", FeatureID: "FEAT-0002", Priority: "required"},
		},
	}

	t.Run("cycle detection", func(t *testing.T) {
		issues := []schemas.Issue{
			{ID: "ISS-0001", FeatureIDs: []string{"FEAT-0001"}, DependsOn: []string{"ISS-0002"}, OwnedPaths: []string{"src/a/**"}, ConformanceTestIDs: []string{"CONF-0001"}},
			{ID: "ISS-0002", FeatureIDs: []string{"FEAT-0002"}, DependsOn: []string{"ISS-0001"}, OwnedPaths: []string{"src/b/**"}, ConformanceTestIDs: []string{"CONF-0002"}},
		}
		res := ValidateIssuePlan(issues, inv, conf)
		if res.Passed || !hasViolationCode(res, "DEPENDENCY_CYCLE") {
			t.Fatalf("expected DEPENDENCY_CYCLE, got %+v", res)
		}
	})

	t.Run("uncovered must-have feature and required test", func(t *testing.T) {
		issues := []schemas.Issue{
			{ID: "ISS-0001", FeatureIDs: []string{"FEAT-0001"}, DependsOn: []string{}, OwnedPaths: []string{"src/a/**"}, ConformanceTestIDs: []string{"CONF-0001"}},
		}
		res := ValidateIssuePlan(issues, inv, conf)
		if res.Passed {
			t.Fatalf("expected validation failure for uncovered feature/test")
		}
		if !hasViolationCode(res, "UNCOVERED_MUST_HAVE_FEATURE") {
			t.Errorf("missing UNCOVERED_MUST_HAVE_FEATURE in %+v", res.Violations)
		}
		if !hasViolationCode(res, "UNCOVERED_REQUIRED_CONFORMANCE_TEST") {
			t.Errorf("missing UNCOVERED_REQUIRED_CONFORMANCE_TEST in %+v", res.Violations)
		}
	})

	t.Run("overlapping parallel owned_paths rejected", func(t *testing.T) {
		issues := []schemas.Issue{
			{ID: "ISS-0001", FeatureIDs: []string{"FEAT-0001"}, DependsOn: []string{}, OwnedPaths: []string{"src/storage/**"}, ConformanceTestIDs: []string{"CONF-0001"}},
			{ID: "ISS-0002", FeatureIDs: []string{"FEAT-0002"}, DependsOn: []string{}, OwnedPaths: []string{"src/storage/index.go"}, ConformanceTestIDs: []string{"CONF-0002"}},
		}
		res := ValidateIssuePlan(issues, inv, conf)
		if res.Passed || !hasViolationCode(res, "OVERLAPPING_PARALLEL_OWNED_PATHS") {
			t.Fatalf("expected OVERLAPPING_PARALLEL_OWNED_PATHS, got %+v", res)
		}
	})

	t.Run("overlapping owned_paths allowed when serialized via depends_on", func(t *testing.T) {
		issues := []schemas.Issue{
			{ID: "ISS-0001", FeatureIDs: []string{"FEAT-0001"}, DependsOn: []string{}, OwnedPaths: []string{"src/storage/**"}, ConformanceTestIDs: []string{"CONF-0001"}},
			{ID: "ISS-0002", FeatureIDs: []string{"FEAT-0002"}, DependsOn: []string{"ISS-0001"}, OwnedPaths: []string{"src/storage/index.go"}, ConformanceTestIDs: []string{"CONF-0002"}},
		}
		res := ValidateIssuePlan(issues, inv, conf)
		if !res.Passed {
			t.Fatalf("expected serialized overlapping paths to pass, got %+v", res.Violations)
		}
	})
}

func TestGlobsOverlap(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"src/parser/**", "src/parser/lexer.go", true},
		{"src/**", "src/parser/**", true},
		{"src/*.go", "src/main.go", true},
		{"src/a_*.go", "src/*_test.go", true},
		{"internal/kv/**", "internal/report/**", false},
		{"tests/kv_test.go", "tests/report_test.go", false},
	}
	for _, tc := range cases {
		if got := GlobsOverlap(tc.a, tc.b); got != tc.want {
			t.Errorf("GlobsOverlap(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func hasViolationCode(res *PlanValidationResult, code string) bool {
	for _, v := range res.Violations {
		if v.Code == code {
			return true
		}
	}
	return false
}
