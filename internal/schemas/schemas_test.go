package schemas

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEmbeddedSchemasLoadAndParse(t *testing.T) {
	all, err := LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("LoadAll returned %d schemas, want 5", len(all))
	}
	if Count() != len(all) {
		t.Fatalf("Count() = %d, want %d", Count(), len(all))
	}

	for _, name := range Names() {
		raw, ok := all[name]
		if !ok {
			t.Fatalf("missing schema %q in LoadAll", name)
		}

		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("schema %q is not valid JSON: %v", name, err)
		}

		info, err := Metadata(name)
		if err != nil {
			t.Fatalf("Metadata(%q) failed: %v", name, err)
		}
		if info.Schema != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("schema %q has $schema = %q", name, info.Schema)
		}
		if !strings.HasSuffix(info.ID, "/"+name) {
			t.Errorf("schema %q has unexpected $id = %q", name, info.ID)
		}
		if info.Title == "" {
			t.Errorf("schema %q has empty title", name)
		}
		if !strings.Contains(info.Comment, "CC0-1.0") {
			t.Errorf("schema %q comment %q missing CC0-1.0 dedication", name, info.Comment)
		}
		if addl, exists := doc["additionalProperties"]; !exists || addl != false {
			t.Errorf("schema %q must set additionalProperties=false, got %v", name, addl)
		}
	}
}

func TestLoadUnknownSchema(t *testing.T) {
	if _, err := Load("nonexistent.v1.json"); !errors.Is(err, ErrUnknownSchema) {
		t.Fatalf("Load unknown schema error = %v, want ErrUnknownSchema", err)
	}
}

func TestArtifactRoundTripTypes(t *testing.T) {
	inv := FeatureInventory{
		SchemaVersion: VersionFeatureInventory,
		RunID:         "lysis-20261217-example-cli",
		TargetClassification: TargetClassification{
			PrimaryKind:      TargetCLITUI,
			SecondaryKinds:   []TargetKind{TargetFileFormatProtocol},
			ObservedSurfaces: map[string]int{"cli_commands": 2},
		},
		Features: []Feature{
			{
				ID:                 "FEAT-0001",
				Slug:               "config-file-parsing",
				Title:              "Parse configuration files",
				Category:           "data-format",
				SurfaceRefs:        []string{"cli:--config"},
				EvidenceKinds:      []string{"dynamic_cli_probe"},
				Confidence:         0.96,
				ParityDecision:     "must-have",
				Dependencies:       []string{},
				ConformanceTestIDs: []string{"CONF-0001"},
			},
		},
	}

	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal FeatureInventory: %v", err)
	}
	var got FeatureInventory
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal FeatureInventory: %v", err)
	}
	if got.SchemaVersion != VersionFeatureInventory || len(got.Features) != 1 || got.Features[0].ID != "FEAT-0001" {
		t.Fatalf("unexpected round-trip FeatureInventory: %+v", got)
	}

	spec := BehavioralSpec{
		SchemaVersion:      VersionBehavioralSpec,
		RunID:              inv.RunID,
		CleanRoomSanitized: true,
		WireInteroperabilityConstants: []WireInteroperabilityConstant{
			{Name: "cli_flag_config", Value: "--config", Justification: "CLI compatibility"},
		},
		DataSchemas: map[string]map[string]any{
			"ConfigDocument": {"type": "object"},
		},
		StateMachines: []StateMachine{
			{
				ID:           "SM-0001",
				FeatureID:    "FEAT-0001",
				InitialState: "IDLE",
				Transitions: []StateTransition{
					{From: "IDLE", Event: "LOAD", To: "READY", Outputs: []string{"status:0"}},
				},
			},
		},
		Interfaces: []InterfaceSpec{
			{
				ID:         "IF-CLI-001",
				Kind:       "cli_subcommand",
				Command:    "convert",
				Flags:      []InterfaceFlag{{Name: "--strict", Type: "bool", Default: false}},
				ExitCodes:  map[string]string{"0": "success", "2": "invalid_input"},
				Invariants: []string{"Writes UTF-8 to stdout"},
			},
		},
		UserJourneys: []UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "Developer",
				Trigger:         "Runs convert with --strict",
				ExpectedOutcome: "Exits 0 on valid input",
			},
		},
	}

	sb, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal BehavioralSpec: %v", err)
	}
	var gotSpec BehavioralSpec
	if err := json.Unmarshal(sb, &gotSpec); err != nil {
		t.Fatalf("unmarshal BehavioralSpec: %v", err)
	}
	if !gotSpec.CleanRoomSanitized || len(gotSpec.Interfaces) != 1 {
		t.Fatalf("unexpected round-trip BehavioralSpec: %+v", gotSpec)
	}

	manifest := ConformanceManifest{
		SchemaVersion:        VersionConformanceManifest,
		RunID:                inv.RunID,
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]Normalizer{
			"normalize_temp_paths": {Kind: "path_placeholder", Placeholder: "<TMP>"},
		},
		Tests: []ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"convert"}},
				Expected:    map[string]any{"exit_code": 0},
				Normalizers: []string{"normalize_temp_paths"},
				TimeoutMS:   5000,
			},
		},
	}

	mb, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal ConformanceManifest: %v", err)
	}
	var gotManifest ConformanceManifest
	if err := json.Unmarshal(mb, &gotManifest); err != nil {
		t.Fatalf("unmarshal ConformanceManifest: %v", err)
	}
	if len(gotManifest.Tests) != 1 || gotManifest.Tests[0].ID != "CONF-0001" {
		t.Fatalf("unexpected round-trip ConformanceManifest: %+v", gotManifest)
	}

	issue := Issue{
		SchemaVersion:        VersionIssue,
		ID:                   "ISS-0001",
		Title:                "Implement parser",
		Status:               "ready",
		Priority:             "p0",
		FeatureIDs:           []string{"FEAT-0001"},
		CUJRefs:              []string{"CUJ-0001"},
		DependsOn:            []string{},
		OwnedPaths:           []string{"internal/parser/**"},
		AcceptanceCriteria:   []string{"Passes CONF-0001"},
		ConformanceTestIDs:   []string{"CONF-0001"},
		CleanRoomSpecDigests: map[string]string{"behavioral-spec.v1.json": "sha256:" + strings.Repeat("a", 64)},
		EstimatedComplexity:  "medium",
		WorkGraphSubgraphID:  "sg_iss_0001",
		GitHubSync:           &GitHubSync{},
	}

	ib, err := json.Marshal(issue)
	if err != nil {
		t.Fatalf("marshal Issue: %v", err)
	}
	var gotIssue Issue
	if err := json.Unmarshal(ib, &gotIssue); err != nil {
		t.Fatalf("unmarshal Issue: %v", err)
	}
	if gotIssue.ID != "ISS-0001" || gotIssue.GitHubSync == nil {
		t.Fatalf("unexpected round-trip Issue: %+v", gotIssue)
	}

	zeroErrs := 0
	audit := ProvenanceAuditEntry{
		Seq:         1,
		Timestamp:   "2026-12-17T10:00:00Z",
		Event:       "firewall_scan_passed",
		Mode:        ModeCleanRoom,
		Compartment: CompartmentFirewall,
		Errors:      &zeroErrs,
		PrevSHA256:  strings.Repeat("0", 64),
		EntrySHA256: strings.Repeat("f", 64),
	}

	ab, err := json.Marshal(audit)
	if err != nil {
		t.Fatalf("marshal ProvenanceAuditEntry: %v", err)
	}
	var gotAudit ProvenanceAuditEntry
	if err := json.Unmarshal(ab, &gotAudit); err != nil {
		t.Fatalf("unmarshal ProvenanceAuditEntry: %v", err)
	}
	if gotAudit.Event != "firewall_scan_passed" || gotAudit.Errors == nil || *gotAudit.Errors != 0 {
		t.Fatalf("unexpected round-trip ProvenanceAuditEntry: %+v", gotAudit)
	}
}
