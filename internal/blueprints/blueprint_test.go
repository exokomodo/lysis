package blueprints

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

func TestBuildMasterBlueprintCleanRoomAndStandard(t *testing.T) {
	cleanDir := filepath.Join(t.TempDir(), "clean-ws")
	cleanWS, err := firewall.InitWorkspace(cleanDir, firewall.InitOptions{
		RunID:                "lysis-bp-clean",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: true,
	})
	if err != nil {
		t.Fatalf("InitWorkspace clean: %v", err)
	}

	bp, err := BuildMasterBlueprint(cleanWS, BlueprintOptions{
		TargetKinds:           []schemas.TargetKind{schemas.TargetCLITUI, schemas.TargetFileFormatProtocol},
		TargetLanguage:        "golang",
		AutoApproveCleanAudit: true,
	})
	if err != nil {
		t.Fatalf("BuildMasterBlueprint clean: %v", err)
	}

	// Verify isolation_policy in clean-room mode.
	if bp.IsolationPolicy == nil {
		t.Fatalf("expected non-nil isolation_policy in clean-room mode")
	}
	if len(bp.IsolationPolicy.DisjointSessionCompartments) != 1 ||
		bp.IsolationPolicy.DisjointSessionCompartments[0][0] != "room_a" ||
		bp.IsolationPolicy.DisjointSessionCompartments[0][1] != "room_b" {
		t.Fatalf("unexpected disjoint_session_compartments: %+v", bp.IsolationPolicy.DisjointSessionCompartments)
	}
	if len(bp.IsolationPolicy.RequiredCutSets) != 1 ||
		bp.IsolationPolicy.RequiredCutSets[0].From != "room_a" ||
		bp.IsolationPolicy.RequiredCutSets[0].To != "room_b" ||
		bp.IsolationPolicy.RequiredCutSets[0].Via[0] != "firewall" {
		t.Fatalf("unexpected required_cut_sets: %+v", bp.IsolationPolicy.RequiredCutSets)
	}

	// Verify flat top-level state_schema keys and valid Organon reducers.
	validReducers := map[string]bool{
		"replace": true, "last_write_versioned": true, "append": true,
		"set_union": true, "merge_map": true, "counter_add": true, "max": true, "min": true,
	}
	for key, spec := range bp.StateSchema {
		if strings.Contains(key, ".") || strings.Contains(key, "*") {
			t.Errorf("state_schema key %q must be flat without dots/wildcards", key)
		}
		if !validReducers[spec.Reducer] {
			t.Errorf("state_schema key %q has unsupported Organon reducer %q", key, spec.Reducer)
		}
	}

	// Verify exact reads_state/writes_state (no '*' globs), valid max_retries >= 1, and compartment isolation.
	for _, n := range bp.Nodes {
		if n.MaxRetries == nil || *n.MaxRetries < 1 {
			t.Errorf("node %q must specify max_retries >= 1", n.ID)
		}
		for _, k := range append(append([]string{}, n.ReadsState...), n.WritesState...) {
			if strings.Contains(k, "*") {
				t.Errorf("node %q uses wildcard state projection %q", n.ID, k)
			}
			if _, ok := bp.StateSchema[k]; !ok {
				t.Errorf("node %q references undeclared state key %q", n.ID, k)
			}
		}
	}

	// Verify JSON uses "condition", never "when".
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(bp); err != nil {
		t.Fatalf("marshal blueprint: %v", err)
	}
	rawJSON := rawBuf.String()
	if strings.Contains(rawJSON, `"when"`) {
		t.Fatalf("blueprint JSON must use \"condition\", not \"when\"")
	}
	if !strings.Contains(rawJSON, `"len(state.room_a_ambiguities) > 0"`) {
		t.Fatalf("expected ambiguity condition in blueprint JSON")
	}

	// Verify standard mode omits isolation_policy.
	stdDir := filepath.Join(t.TempDir(), "std-ws")
	stdWS, err := firewall.InitWorkspace(stdDir, firewall.InitOptions{
		RunID: "lysis-bp-std",
		Mode:  schemas.ModeStandard,
	})
	if err != nil {
		t.Fatalf("InitWorkspace standard: %v", err)
	}
	stdBP, err := BuildMasterBlueprint(stdWS, BlueprintOptions{})
	if err != nil {
		t.Fatalf("BuildMasterBlueprint standard: %v", err)
	}
	if stdBP.IsolationPolicy != nil {
		t.Fatalf("expected nil isolation_policy in standard mode, got %+v", stdBP.IsolationPolicy)
	}
}

func TestBuildStage5Expansion(t *testing.T) {
	issues := []schemas.Issue{
		{
			SchemaVersion:      schemas.VersionIssue,
			ID:                 "ISS-0001",
			Title:              "Core storage",
			Status:             "ready",
			Priority:           "p0",
			FeatureIDs:         []string{"FEAT-0001"},
			DependsOn:          []string{},
			OwnedPaths:         []string{"internal/storage/**"},
			AcceptanceCriteria: []string{"Passes CONF-0001"},
			ConformanceTestIDs: []string{"CONF-0001"},
		},
		{
			SchemaVersion:      schemas.VersionIssue,
			ID:                 "ISS-0002",
			Title:              "Listing and stats",
			Status:             "ready",
			Priority:           "p1",
			FeatureIDs:         []string{"FEAT-0002"},
			DependsOn:          []string{"ISS-0001"},
			OwnedPaths:         []string{"internal/report/**"},
			AcceptanceCriteria: []string{"Passes CONF-0002"},
			ConformanceTestIDs: []string{"CONF-0002"},
		},
	}

	rev := 1
	exp, err := BuildStage5Expansion("run_123", DefaultStage4ExpandAnchor, &rev, issues)
	if err != nil {
		t.Fatalf("BuildStage5Expansion: %v", err)
	}

	// 2 issues * 6 nodes (subgraph + 5 children) + 4 tail nodes = 16 nodes.
	if len(exp.Nodes) != 16 {
		t.Fatalf("len(exp.Nodes) = %d, want 16", len(exp.Nodes))
	}

	nodeMap := make(map[string]NodeSpec, len(exp.Nodes))
	for _, n := range exp.Nodes {
		nodeMap[n.ID] = n
		if n.Compartment != "room_b" {
			t.Errorf("Stage 5 node %q compartment = %q, want room_b", n.ID, n.Compartment)
		}
		if n.MaxRetries == nil || *n.MaxRetries < 1 {
			t.Errorf("Stage 5 node %q must have max_retries >= 1", n.ID)
		}
	}

	if got := nodeMap["sg_iss_0001.implement"].ParentNodeID; got != "sg_iss_0001" {
		t.Errorf("sg_iss_0001.implement parent_node_id = %q, want sg_iss_0001", got)
	}
	if _, ok := nodeMap["integration_join"]; !ok {
		t.Errorf("missing integration_join node")
	}
	if _, ok := nodeMap["full_conformance_verify"]; !ok {
		t.Errorf("missing full_conformance_verify node")
	}
	if _, ok := nodeMap["clean_room_and_license_audit"]; !ok {
		t.Errorf("missing clean_room_and_license_audit node")
	}
	if _, ok := nodeMap["release_gate"]; !ok {
		t.Errorf("missing release_gate node")
	}

	// Verify dependency edge sg_iss_0001 -> sg_iss_0002 and terminal edge sg_iss_0002 -> integration_join.
	hasDep := false
	hasJoin := false
	for _, e := range exp.Edges {
		if e.From == "sg_iss_0001" && e.To == "sg_iss_0002" && e.Kind == "depends_on" {
			hasDep = true
		}
		if e.From == "sg_iss_0002" && e.To == "integration_join" && e.Kind == "depends_on" {
			hasJoin = true
		}
	}
	if !hasDep {
		t.Errorf("missing inter-issue dependency edge sg_iss_0001 -> sg_iss_0002")
	}
	if !hasJoin {
		t.Errorf("missing leaf edge sg_iss_0002 -> integration_join")
	}
}

func TestBuildMasterBlueprintAndExpandLiveOrganon(t *testing.T) {
	bin, err := ResolveOrganonBinary("")
	if errors.Is(err, ErrOrganonNotFound) {
		t.Skip("organon binary not available; skipping live Organon blueprint validation")
	}
	if err != nil {
		t.Fatalf("ResolveOrganonBinary: %v", err)
	}

	wsDir := filepath.Join(t.TempDir(), "ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID:                "lysis-live-organon",
		Mode:                 schemas.ModeCleanRoom,
		IsSyntheticBenchmark: true,
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	bp, err := BuildMasterBlueprint(ws, BlueprintOptions{
		TargetKinds: []schemas.TargetKind{schemas.TargetCLITUI, schemas.TargetFileFormatProtocol},
	})
	if err != nil {
		t.Fatalf("BuildMasterBlueprint: %v", err)
	}

	client := &OrganonClient{
		BinaryPath: bin,
		DBPath:     filepath.Join(t.TempDir(), "organon.db"),
	}

	sub, err := client.GraphSubmit(t.Context(), bp)
	if err != nil {
		t.Fatalf("live organon graph_submit failed: %v", err)
	}
	if sub.RunID == "" || sub.Revision != 1 {
		t.Fatalf("unexpected graph_submit response: %+v", sub)
	}
	if len(sub.CyclesDetected) == 0 {
		t.Fatalf("expected bounded cycles detected in master blueprint")
	}

	exp, err := BuildStage5Expansion(sub.RunID, DefaultStage4ExpandAnchor, &sub.Revision, []schemas.Issue{
		{
			SchemaVersion:      schemas.VersionIssue,
			ID:                 "ISS-0001",
			Title:              "Core KV store",
			Status:             "ready",
			Priority:           "p0",
			FeatureIDs:         []string{"FEAT-0001"},
			DependsOn:          []string{},
			OwnedPaths:         []string{"internal/kv/**"},
			AcceptanceCriteria: []string{"Passes CONF-0001"},
			ConformanceTestIDs: []string{"CONF-0001"},
		},
		{
			SchemaVersion:      schemas.VersionIssue,
			ID:                 "ISS-0002",
			Title:              "CLI reporting",
			Status:             "ready",
			Priority:           "p1",
			FeatureIDs:         []string{"FEAT-0002"},
			DependsOn:          []string{"ISS-0001"},
			OwnedPaths:         []string{"internal/report/**"},
			AcceptanceCriteria: []string{"Passes CONF-0002"},
			ConformanceTestIDs: []string{"CONF-0002"},
		},
	})
	if err != nil {
		t.Fatalf("BuildStage5Expansion: %v", err)
	}

	mut, err := client.GraphExpand(t.Context(), exp)
	if err != nil {
		t.Fatalf("live organon graph_expand failed: %v", err)
	}
	if len(mut.AddedNodes) != 16 {
		t.Fatalf("added_nodes = %d, want 16", len(mut.AddedNodes))
	}
}
