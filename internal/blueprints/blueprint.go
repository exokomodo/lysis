package blueprints

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

// Flat top-level Organon state keys used by Lysis Stages 1-5 (exact keys; no wildcards).
const (
	StateRoomASurfaceInventory     = "room_a_surface_inventory"
	StateRoomAFeatureFragments     = "room_a_feature_fragments"
	StateRoomASchemaFragments      = "room_a_schema_fragments"
	StateRoomAConformanceFragments = "room_a_conformance_fragments"
	StateRoomAAmbiguities          = "room_a_ambiguities"

	StateRoomBPromotedSpecDigests = "room_b_promoted_spec_digests"
	StateRoomBParityDecisions     = "room_b_parity_decisions"
	StateRoomBTargetRepo          = "room_b_target_repo"
	StateRoomBCompiledIssues      = "room_b_compiled_issues"
	StateRoomBCompletedIssueIDs   = "room_b_completed_issue_ids"
)

// DefaultStage4ExpandAnchor is the Stage 4 node that invokes graph_expand to materialize Stage 5.
const DefaultStage4ExpandAnchor = "expand_execution_graph"

// BlueprintOptions configures compilation of the Stages 1-4 Organon master blueprint.
type BlueprintOptions struct {
	GraphID               string
	Title                 string
	TargetKinds           []schemas.TargetKind
	TargetLanguage        string
	SyncGitHubIssues      bool
	AutoApproveCleanAudit bool
	DefaultCycleBudget    int
	MaxTotalSteps         int
	IdempotencyKey        string
}

func intPtr(v int) *int {
	return &v
}

func boolPtr(v bool) *bool {
	return &v
}

// BuildMasterBlueprint compiles Lysis's Stages 1-4 REA work-graph skeleton into a validated
// Organon v1 GraphSubmitRequest.
func BuildMasterBlueprint(ws *firewall.Workspace, opts BlueprintOptions) (*GraphSubmitRequest, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}

	graphID := strings.TrimSpace(opts.GraphID)
	if graphID == "" {
		graphID = strings.TrimSpace(ws.Config.GraphID)
	}
	if graphID == "" {
		graphID = strings.TrimSpace(ws.Config.RunID)
	}
	if graphID == "" {
		return nil, errors.New("graph_id or run_id is required")
	}

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		if ws.Config.Mode == schemas.ModeStandard {
			title = "REA Standard Re-Implementation: " + graphID
		} else {
			title = "REA Clean-Room Re-Implementation: " + graphID
		}
	}

	cycleBudget := opts.DefaultCycleBudget
	if cycleBudget <= 0 {
		cycleBudget = 3
	}
	maxSteps := opts.MaxTotalSteps
	if maxSteps <= 0 {
		maxSteps = 500
	}

	var isolationPolicy *IsolationPolicy
	if ws.Config.Mode == schemas.ModeCleanRoom {
		isolationPolicy = &IsolationPolicy{
			DisjointSessionCompartments: [][]string{
				{string(schemas.CompartmentRoomA), string(schemas.CompartmentRoomB)},
			},
			RequiredCutSets: []CutSetRule{
				{
					From: string(schemas.CompartmentRoomA),
					To:   string(schemas.CompartmentRoomB),
					Via:  []string{string(schemas.CompartmentFirewall)},
				},
			},
		}
	}

	targetKinds := make([]any, 0, len(opts.TargetKinds))
	for _, k := range opts.TargetKinds {
		if k != "" {
			targetKinds = append(targetKinds, string(k))
		}
	}

	stateSchema := StateSchema{
		StateRoomASurfaceInventory: {
			Type:    "object",
			Reducer: "last_write_versioned",
			Default: map[string]any{"target_kinds": []any{}, "surfaces": []any{}},
		},
		StateRoomAFeatureFragments: {
			Type:    "array",
			Reducer: "append",
			Default: []any{},
		},
		StateRoomASchemaFragments: {
			Type:     "object",
			Reducer:  "merge_map",
			Conflict: "lww",
			Default:  map[string]any{},
		},
		StateRoomAConformanceFragments: {
			Type:    "array",
			Reducer: "append",
			Default: []any{},
		},
		StateRoomAAmbiguities: {
			Type:    "array",
			Reducer: "last_write_versioned",
			Default: []any{},
		},
		StateRoomBPromotedSpecDigests: {
			Type:    "object",
			Reducer: "replace",
			Default: map[string]any{},
		},
		StateRoomBParityDecisions: {
			Type:    "object",
			Reducer: "last_write_versioned",
			Default: map[string]any{},
		},
		StateRoomBTargetRepo: {
			Type:    "object",
			Reducer: "last_write_versioned",
			Default: map[string]any{},
		},
		StateRoomBCompiledIssues: {
			Type:    "array",
			Reducer: "last_write_versioned",
			Default: []any{},
		},
		StateRoomBCompletedIssueIDs: {
			Type:    "array",
			Reducer: "set_union",
			Default: []any{},
		},
	}

	initialState := map[string]any{
		StateRoomASurfaceInventory: map[string]any{
			"target_kinds": targetKinds,
			"surfaces":     []any{},
		},
		StateRoomAFeatureFragments:     []any{},
		StateRoomASchemaFragments:      map[string]any{},
		StateRoomAConformanceFragments: []any{},
		StateRoomAAmbiguities:          []any{},
		StateRoomBPromotedSpecDigests:  map[string]any{},
		StateRoomBParityDecisions: map[string]any{
			"sync_github_issues": opts.SyncGitHubIssues,
			"target_language":    opts.TargetLanguage,
		},
		StateRoomBTargetRepo:        map[string]any{},
		StateRoomBCompiledIssues:    []any{},
		StateRoomBCompletedIssueIDs: []any{},
	}

	roomA := string(schemas.CompartmentRoomA)
	fw := string(schemas.CompartmentFirewall)
	roomB := string(schemas.CompartmentRoomB)

	roomAAllKeys := []string{
		StateRoomASurfaceInventory,
		StateRoomAFeatureFragments,
		StateRoomASchemaFragments,
		StateRoomAConformanceFragments,
		StateRoomAAmbiguities,
	}

	nodes := []NodeSpec{
		// Stage 1: Ingestion & Surface Discovery (room_a)
		{
			ID:           "ingest_target",
			Kind:         "task",
			Title:        "Ingest Target Artifact",
			Description:  "Hash target software, classify primary/secondary kinds, and capture seed fixtures inside room-a/.",
			Priority:     100,
			Capabilities: []string{"extractor"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState:  []string{StateRoomASurfaceInventory},
			Inputs: map[string]any{
				"run_id":     ws.Config.RunID,
				"target_ref": ws.Config.TargetRef,
				"mode":       string(ws.Config.Mode),
			},
			AcceptanceCriteria: []string{
				"Target artifact SHA-256 recorded",
				"Initial target_kinds written to room_a_surface_inventory",
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "discover_surfaces",
			Kind:         "task",
			Title:        "Discover Observable Surfaces",
			Description:  "Enumerate CLI commands, flags, endpoints, UI views, and file formats using Stage 1 adapters.",
			Priority:     95,
			Capabilities: []string{"extractor"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState:  []string{StateRoomASurfaceInventory},
			AcceptanceCriteria: []string{
				"All observable surfaces recorded in room_a_surface_inventory",
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "ingestion_verify",
			Kind:         "verification",
			Title:        "Verify Ingestion & Seed Reproducibility",
			Description:  "Verify target launches cleanly in isolated harness and produces repeatable output on seed inputs.",
			Priority:     90,
			Capabilities: []string{"extractor"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState:  []string{},
			AcceptanceCriteria: []string{
				"Target launches cleanly in oracle harness",
				"Surface inventory contains at least one discovered surface",
			},
			MaxRetries: intPtr(3),
		},

		// Stage 2: Parallel Deep Analysis & Clean-Room Firewall (room_a -> firewall)
		{
			ID:          "analysis_fanout",
			Kind:        "fanout",
			Title:       "Dispatch Deep Analysis Branches",
			Description: "Activate applicable Stage 2 analysis branches based on discovered target_kinds.",
			Priority:    85,
			Compartment: roomA,
			ReadsState:  []string{StateRoomASurfaceInventory},
			WritesState: []string{},
			MaxRetries:  intPtr(2),
		},
		{
			ID:           "analyze_static",
			Kind:         "task",
			Title:        "Static Binary & Bytecode Analysis",
			Description:  "Extract structural surfaces, imports/exports, and behavioral invariants from binary/bytecode artifacts.",
			Priority:     80,
			Capabilities: []string{"extractor", "static_analysis"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState: []string{
				StateRoomAFeatureFragments,
				StateRoomASchemaFragments,
				StateRoomAConformanceFragments,
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "analyze_dynamic",
			Kind:         "task",
			Title:        "Dynamic CLI & Runtime Probing",
			Description:  "Probe CLI help, flag matrices, exit codes, and runtime behaviors to emit feature and conformance fragments.",
			Priority:     80,
			Capabilities: []string{"extractor", "dynamic_analysis"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState: []string{
				StateRoomAFeatureFragments,
				StateRoomAConformanceFragments,
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "analyze_ui_cuj",
			Kind:         "task",
			Title:        "UI & Critical User Journey Analysis",
			Description:  "Crawl UI views, interactive flows, and accessibility contracts to extract CUJ fragments.",
			Priority:     80,
			Capabilities: []string{"extractor", "ui_cuj"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState: []string{
				StateRoomAFeatureFragments,
				StateRoomAConformanceFragments,
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "analyze_data_protocol",
			Kind:         "task",
			Title:        "File Format & Protocol Corpus Analysis",
			Description:  "Inspect file magic headers, framing, schemas, and wire interoperability constants.",
			Priority:     80,
			Capabilities: []string{"extractor", "format_protocol"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory},
			WritesState: []string{
				StateRoomAFeatureFragments,
				StateRoomASchemaFragments,
				StateRoomAConformanceFragments,
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:          "analysis_join",
			Kind:        "join",
			Title:       "Reduce Analysis Fragments",
			Description: "Run deterministic Stage 2 state reducers over all completed analysis fragments and collect open ambiguities.",
			Priority:    75,
			Compartment: roomA,
			ReadsState:  roomAAllKeys,
			WritesState: []string{StateRoomAAmbiguities},
			MaxRetries:  intPtr(3),
		},
		{
			ID:           "resolve_ambiguities",
			Kind:         "task",
			Title:        "Resolve Open Behavioral Ambiguities",
			Description:  "Execute targeted black-box experiments to resolve contradictions or undocumented flags before firewall sanitization.",
			Priority:     74,
			Capabilities: []string{"extractor"},
			Compartment:  roomA,
			ReadsState:   []string{StateRoomASurfaceInventory, StateRoomAAmbiguities},
			WritesState: []string{
				StateRoomAFeatureFragments,
				StateRoomASchemaFragments,
				StateRoomAConformanceFragments,
				StateRoomAAmbiguities,
			},
			MaxRetries: intPtr(3),
		},
		{
			ID:           "firewall_sanitize",
			Kind:         "task",
			Title:        "Sanitize Candidate Clean-Room Spec Bundle",
			Description:  "Strip Room A paths, decompiler output, and proprietary prose to assemble firewall/sanitized-bundle/.",
			Priority:     70,
			Capabilities: []string{"sanitizer"},
			Compartment:  fw,
			ReadsState:   roomAAllKeys,
			WritesState:  []string{},
			MaxRetries:   intPtr(4),
		},
		{
			ID:           "firewall_audit",
			Kind:         "verification",
			Title:        "Run 5-Stage Contamination Scanner",
			Description:  "Execute schema, code-leak, n-gram/MinHash similarity, wire constant allowlist, and asset/trademark hygiene checks.",
			Priority:     65,
			Capabilities: []string{"sanitizer"},
			Compartment:  fw,
			ReadsState: []string{
				StateRoomASurfaceInventory,
				StateRoomAFeatureFragments,
				StateRoomASchemaFragments,
				StateRoomAConformanceFragments,
			},
			WritesState: []string{},
			AcceptanceCriteria: []string{
				"Contamination scanner reports 0 ERROR findings across all 5 stages",
			},
			MaxRetries: intPtr(4),
		},
		{
			ID:          "firewall_signoff",
			Kind:        "gate",
			Title:       "Clean-Room Legal Hygiene Sign-Off",
			Description: "Human approval gate promoting verified SHA-256 specs from firewall/sanitized-bundle/ to room-b/specs/.",
			Priority:    60,
			Compartment: fw,
			ReadsState:  []string{StateRoomBPromotedSpecDigests},
			WritesState: []string{StateRoomBPromotedSpecDigests},
			Inputs: map[string]any{
				"auto_approve_clean_audit": opts.AutoApproveCleanAudit && ws.Config.IsSyntheticBenchmark,
				"artifacts": []string{
					"firewall/contamination-report.json",
					"firewall/sanitized-bundle/behavioral-spec.md",
				},
			},
			MaxRetries: intPtr(2),
		},

		// Stage 3: Architecture Gate & Scaffolding (room_b)
		{
			ID:           "propose_architecture",
			Kind:         "task",
			Title:        "Propose Clean-Room Architecture & Parity Plan",
			Description:  "Fresh Room B architect reads only room-b/specs/ and drafts parity decisions, approved language choice, and module plan.",
			Priority:     55,
			Capabilities: []string{"architect"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBParityDecisions},
			WritesState:  []string{StateRoomBParityDecisions},
			MaxRetries:   intPtr(4),
		},
		{
			ID:          "architecture_gate",
			Kind:        "gate",
			Title:       "Architecture & Feature Parity Gate",
			Description: "Human approval of parity decisions, target repository name, approved template language, and GitHub issue sync option.",
			Priority:    50,
			Compartment: roomB,
			ReadsState:  []string{StateRoomBPromotedSpecDigests, StateRoomBParityDecisions},
			WritesState: []string{StateRoomBParityDecisions},
			MaxRetries:  intPtr(4),
		},
		{
			ID:           "scaffold_project",
			Kind:         "task",
			Title:        "Scaffold Clean-Room Target Repository",
			Description:  "Scaffold room-b/target-repo from exokomodo/templates, enforce MIT-0/CC0-1.0/CODEOWNERS, copy specs & CUJ docs, and create DCO commit.",
			Priority:     45,
			Capabilities: []string{"architect", "scaffolder"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBParityDecisions},
			WritesState:  []string{StateRoomBTargetRepo},
			MaxRetries:   intPtr(3),
		},
		{
			ID:           "scaffold_verify",
			Kind:         "verification",
			Title:        "Verify Target Repository Scaffold & Compliance",
			Description:  "Verify MIT-0 license, CODEOWNERS, clean Git DCO commit, and template native build/lint smoke checks.",
			Priority:     40,
			Capabilities: []string{"verifier"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBTargetRepo},
			WritesState:  []string{},
			MaxRetries:   intPtr(3),
		},

		// Stage 4: Spec-to-Issue Compiler & Dynamic Expansion (room_b)
		{
			ID:           "compile_issues",
			Kind:         "task",
			Title:        "Compile Promoted Specs into Local Issues",
			Description:  "Compile room-b/specs/ into atomic dependency-ordered issue.v1.json files with disjoint owned_paths globs.",
			Priority:     35,
			Capabilities: []string{"architect", "compiler"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBParityDecisions, StateRoomBTargetRepo},
			WritesState:  []string{StateRoomBCompiledIssues},
			MaxRetries:   intPtr(3),
		},
		{
			ID:           "validate_issue_plan",
			Kind:         "verification",
			Title:        "Validate Issue DAG, Coverage & Path Ownership",
			Description:  "Verify issue depends_on DAG is acyclic, 100% of must-have features and required conformance tests are covered, and parallel owned_paths do not overlap.",
			Priority:     30,
			Capabilities: []string{"verifier"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBCompiledIssues, StateRoomBParityDecisions},
			WritesState:  []string{},
			MaxRetries:   intPtr(3),
		},
		{
			ID:           "sync_github_issues",
			Kind:         "task",
			Title:        "Optional GitHub Issues Sync",
			Description:  "When sync_github_issues is enabled at the architecture gate, mirror compiled room-b/issues/ to the target repository board.",
			Priority:     25,
			Capabilities: []string{"compiler"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBCompiledIssues, StateRoomBTargetRepo, StateRoomBParityDecisions},
			WritesState:  []string{StateRoomBCompiledIssues},
			MaxRetries:   intPtr(2),
		},
		{
			ID:           DefaultStage4ExpandAnchor,
			Kind:         "task",
			Title:        "Expand Stage 5 Execution Graph",
			Description:  "Invoke Organon graph_expand to materialize per-issue subgraphs, integration_join, full_conformance_verify, clean_room_and_license_audit, and release_gate.",
			Priority:     20,
			Capabilities: []string{"compiler"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBCompiledIssues, StateRoomBTargetRepo},
			WritesState:  []string{},
			MaxRetries:   intPtr(2),
		},
	}

	edges := []EdgeSpec{
		// Stage 1
		{ID: "e_s1_ingest_discover", From: "ingest_target", To: "discover_surfaces", Kind: "depends_on"},
		{ID: "e_s1_discover_verify", From: "discover_surfaces", To: "ingestion_verify", Kind: "depends_on"},
		{ID: "e_s1_verify_retry", From: "ingestion_verify", To: "ingest_target", Kind: "on_fail", MaxTraversals: intPtr(2)},
		{ID: "e_s1_to_s2_fanout", From: "ingestion_verify", To: "analysis_fanout", Kind: "on_pass"},

		// Stage 2 fanout & join
		{
			ID:        "e_s2_fanout_static",
			From:      "analysis_fanout",
			To:        "analyze_static",
			Kind:      "conditional",
			Condition: `contains(state.room_a_surface_inventory.target_kinds, "native_binary") || contains(state.room_a_surface_inventory.target_kinds, "bytecode_vm")`,
		},
		{
			ID:        "e_s2_fanout_dynamic",
			From:      "analysis_fanout",
			To:        "analyze_dynamic",
			Kind:      "conditional",
			Condition: `contains(state.room_a_surface_inventory.target_kinds, "cli_tui") || contains(state.room_a_surface_inventory.target_kinds, "native_binary") || contains(state.room_a_surface_inventory.target_kinds, "web_app_api")`,
		},
		{
			ID:        "e_s2_fanout_ui",
			From:      "analysis_fanout",
			To:        "analyze_ui_cuj",
			Kind:      "conditional",
			Condition: `contains(state.room_a_surface_inventory.target_kinds, "web_app_api") || contains(state.room_a_surface_inventory.target_kinds, "desktop_gui")`,
		},
		{
			ID:        "e_s2_fanout_data",
			From:      "analysis_fanout",
			To:        "analyze_data_protocol",
			Kind:      "conditional",
			Condition: `contains(state.room_a_surface_inventory.target_kinds, "file_format_protocol") || contains(state.room_a_surface_inventory.target_kinds, "cli_tui") || contains(state.room_a_surface_inventory.target_kinds, "web_app_api")`,
		},
		{ID: "e_s2_static_join", From: "analyze_static", To: "analysis_join", Kind: "depends_on"},
		{ID: "e_s2_dynamic_join", From: "analyze_dynamic", To: "analysis_join", Kind: "depends_on"},
		{ID: "e_s2_ui_join", From: "analyze_ui_cuj", To: "analysis_join", Kind: "depends_on"},
		{ID: "e_s2_data_join", From: "analyze_data_protocol", To: "analysis_join", Kind: "depends_on"},

		// Bounded ambiguity resolution loop + firewall cut-set
		{
			ID:            "e_s2_join_ambiguities",
			From:          "analysis_join",
			To:            "resolve_ambiguities",
			Kind:          "conditional",
			Condition:     "len(state.room_a_ambiguities) > 0",
			MaxTraversals: intPtr(2),
		},
		{
			ID:            "e_s2_ambiguities_rejoin",
			From:          "resolve_ambiguities",
			To:            "analysis_join",
			Kind:          "depends_on",
			MaxTraversals: intPtr(2),
		},
		{
			ID:        "e_s2_join_firewall",
			From:      "analysis_join",
			To:        "firewall_sanitize",
			Kind:      "conditional",
			Condition: "len(state.room_a_ambiguities) == 0",
		},
		{ID: "e_s2_sanitize_audit", From: "firewall_sanitize", To: "firewall_audit", Kind: "depends_on"},
		{ID: "e_s2_audit_retry", From: "firewall_audit", To: "firewall_sanitize", Kind: "on_fail", MaxTraversals: intPtr(3)},
		{ID: "e_s2_audit_signoff", From: "firewall_audit", To: "firewall_signoff", Kind: "on_pass"},

		// Stage 3
		{ID: "e_s2_to_s3_arch", From: "firewall_signoff", To: "propose_architecture", Kind: "on_pass"},
		{ID: "e_s3_arch_gate", From: "propose_architecture", To: "architecture_gate", Kind: "depends_on"},
		{ID: "e_s3_gate_revise", From: "architecture_gate", To: "propose_architecture", Kind: "on_fail", MaxTraversals: intPtr(3)},
		{ID: "e_s3_gate_scaffold", From: "architecture_gate", To: "scaffold_project", Kind: "on_pass"},
		{ID: "e_s3_scaffold_verify", From: "scaffold_project", To: "scaffold_verify", Kind: "depends_on"},
		{ID: "e_s3_verify_retry", From: "scaffold_verify", To: "scaffold_project", Kind: "on_fail", MaxTraversals: intPtr(2)},

		// Stage 4
		{ID: "e_s3_to_s4_compile", From: "scaffold_verify", To: "compile_issues", Kind: "on_pass"},
		{ID: "e_s4_compile_validate", From: "compile_issues", To: "validate_issue_plan", Kind: "depends_on"},
		{ID: "e_s4_validate_retry", From: "validate_issue_plan", To: "compile_issues", Kind: "on_fail", MaxTraversals: intPtr(2)},
		{ID: "e_s4_validate_ghsync", From: "validate_issue_plan", To: "sync_github_issues", Kind: "on_pass"},
		{ID: "e_s4_ghsync_expand", From: "sync_github_issues", To: DefaultStage4ExpandAnchor, Kind: "depends_on"},
	}

	return &GraphSubmitRequest{
		GraphID: graphID,
		Title:   title,
		Metadata: map[string]any{
			"toolkit":                "lysis",
			"mode":                   string(ws.Config.Mode),
			"run_id":                 ws.Config.RunID,
			"is_synthetic_benchmark": ws.Config.IsSyntheticBenchmark,
			"target_language":        opts.TargetLanguage,
		},
		StateSchema:        stateSchema,
		InitialState:       initialState,
		StrictState:        boolPtr(true),
		IsolationPolicy:    isolationPolicy,
		DefaultCycleBudget: cycleBudget,
		MaxTotalSteps:      maxSteps,
		Nodes:              nodes,
		Edges:              edges,
		IdempotencyKey:     opts.IdempotencyKey,
	}, nil
}

// SubgraphIDForIssue returns the canonical Organon subgraph node ID for an internal issue.
func SubgraphIDForIssue(iss schemas.Issue) string {
	if s := strings.TrimSpace(iss.WorkGraphSubgraphID); s != "" {
		return s
	}
	return "sg_" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(iss.ID), "-", "_"))
}

// BuildStage5Expansion emits an Organon v1 GraphExpandRequest materializing flat NodeSpecs
// for every compiled issue subgraph, its bounded on_fail cycles and escalation_gate,
// inter-issue depends_on edges, integration_join, full_conformance_verify,
// clean_room_and_license_audit, and release_gate.
func BuildStage5Expansion(runID, parentNodeID string, expectedRevision *int, issues []schemas.Issue) (*GraphExpandRequest, error) {
	if strings.TrimSpace(runID) == "" {
		return nil, errors.New("run_id is required")
	}
	if strings.TrimSpace(parentNodeID) == "" {
		parentNodeID = DefaultStage4ExpandAnchor
	}
	if len(issues) == 0 {
		return nil, errors.New("at least one issue is required to build Stage 5 expansion")
	}

	sortedIssues := make([]schemas.Issue, len(issues))
	copy(sortedIssues, issues)
	sort.Slice(sortedIssues, func(i, j int) bool {
		return sortedIssues[i].ID < sortedIssues[j].ID
	})

	issueToSG := make(map[string]string, len(sortedIssues))
	dependedUpon := make(map[string]bool, len(sortedIssues))
	for _, iss := range sortedIssues {
		if strings.TrimSpace(iss.ID) == "" {
			return nil, errors.New("issue id must not be empty")
		}
		sgID := SubgraphIDForIssue(iss)
		if _, dup := issueToSG[iss.ID]; dup {
			return nil, fmt.Errorf("duplicate issue id %q", iss.ID)
		}
		issueToSG[iss.ID] = sgID
	}
	for _, iss := range sortedIssues {
		for _, dep := range iss.DependsOn {
			if _, ok := issueToSG[dep]; !ok {
				return nil, fmt.Errorf("issue %q depends on unknown issue %q", iss.ID, dep)
			}
			dependedUpon[dep] = true
		}
	}

	roomB := string(schemas.CompartmentRoomB)
	nodes := make([]NodeSpec, 0, len(sortedIssues)*6+4)
	edges := make([]EdgeSpec, 0, len(sortedIssues)*12+6)

	for _, iss := range sortedIssues {
		sgID := issueToSG[iss.ID]
		implID := sgID + ".implement"
		utID := sgID + ".unit_test"
		bvID := sgID + ".behavioral_verify"
		revID := sgID + ".review_and_merge"
		escID := sgID + ".escalation_gate"

		priority := issuePriorityScore(iss.Priority)

		nodes = append(nodes,
			NodeSpec{
				ID:           sgID,
				ParentNodeID: parentNodeID,
				Kind:         "subgraph",
				Title:        fmt.Sprintf("%s: %s", iss.ID, iss.Title),
				Description:  fmt.Sprintf("Autonomous Room B execution subgraph for %s.", iss.ID),
				Priority:     priority,
				Compartment:  roomB,
				ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompiledIssues},
				WritesState:  []string{},
				Inputs: map[string]any{
					"issue_id":             iss.ID,
					"owned_paths":          iss.OwnedPaths,
					"feature_ids":          iss.FeatureIDs,
					"conformance_test_ids": iss.ConformanceTestIDs,
				},
				MaxRetries: intPtr(2),
			},
			NodeSpec{
				ID:                 implID,
				ParentNodeID:       sgID,
				Kind:               "task",
				Title:              "Implement " + iss.ID,
				Description:        fmt.Sprintf("Implement %s (%s) inside isolated Git worktree lysis/%s.", iss.ID, iss.Title, strings.ToLower(iss.ID)),
				Priority:           priority,
				Capabilities:       []string{"implementer"},
				Compartment:        roomB,
				ReadsState:         []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompiledIssues},
				WritesState:        []string{},
				AcceptanceCriteria: slices.Clone(iss.AcceptanceCriteria),
				Inputs: map[string]any{
					"issue_id":    iss.ID,
					"owned_paths": iss.OwnedPaths,
					"worktree":    "lysis/" + strings.ToLower(iss.ID),
				},
				MaxRetries: intPtr(5),
			},
			NodeSpec{
				ID:           utID,
				ParentNodeID: sgID,
				Kind:         "verification",
				Title:        "Unit Test & Lint " + iss.ID,
				Description:  fmt.Sprintf("Run native build, lint, and unit test suite for %s.", iss.ID),
				Priority:     priority,
				Capabilities: []string{"verifier"},
				Compartment:  roomB,
				ReadsState:   []string{StateRoomBTargetRepo},
				WritesState:  []string{},
				Inputs: map[string]any{
					"issue_id": iss.ID,
				},
				MaxRetries: intPtr(5),
			},
			NodeSpec{
				ID:           bvID,
				ParentNodeID: sgID,
				Kind:         "verification",
				Title:        "Behavioral Verify " + iss.ID,
				Description:  fmt.Sprintf("Run Black-Box Oracle Proxy conformance tests for %s.", iss.ID),
				Priority:     priority,
				Capabilities: []string{"verifier"},
				Compartment:  roomB,
				ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo},
				WritesState:  []string{},
				Inputs: map[string]any{
					"issue_id":             iss.ID,
					"conformance_test_ids": iss.ConformanceTestIDs,
				},
				MaxRetries: intPtr(5),
			},
			NodeSpec{
				ID:           revID,
				ParentNodeID: sgID,
				Kind:         "task",
				Title:        "Review & Merge " + iss.ID,
				Description:  fmt.Sprintf("Audit diff, verify MIT-0/DCO hygiene, merge branch for %s, and record completion.", iss.ID),
				Priority:     priority,
				Capabilities: []string{"reviewer"},
				Compartment:  roomB,
				ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompletedIssueIDs},
				WritesState:  []string{StateRoomBCompletedIssueIDs},
				Inputs: map[string]any{
					"issue_id":    iss.ID,
					"owned_paths": iss.OwnedPaths,
				},
				MaxRetries: intPtr(3),
			},
			NodeSpec{
				ID:           escID,
				ParentNodeID: sgID,
				Kind:         "gate",
				Title:        "Escalation Gate for " + iss.ID,
				Description:  fmt.Sprintf("Human intervention gate triggered when %s exhausts cycle retry budgets.", iss.ID),
				Priority:     priority,
				Compartment:  roomB,
				ReadsState:   []string{StateRoomBTargetRepo, StateRoomBCompiledIssues},
				WritesState:  []string{},
				Inputs: map[string]any{
					"issue_id": iss.ID,
				},
				MaxRetries: intPtr(2),
			},
		)

		// Entry edges into sgID and sgID.implement from either parentNodeID or upstream depends_on subgraphs.
		if len(iss.DependsOn) == 0 {
			edges = append(edges,
				EdgeSpec{ID: "e_s5_anchor_" + sgID, From: parentNodeID, To: sgID, Kind: "depends_on"},
				EdgeSpec{ID: fmt.Sprintf("e_s5_anchor_%s_impl", sgID), From: parentNodeID, To: implID, Kind: "depends_on"},
			)
		} else {
			deps := slices.Clone(iss.DependsOn)
			sort.Strings(deps)
			for _, depID := range deps {
				depSG := issueToSG[depID]
				edges = append(edges,
					EdgeSpec{ID: fmt.Sprintf("e_s5_dep_%s_to_%s", depSG, sgID), From: depSG, To: sgID, Kind: "depends_on"},
					EdgeSpec{ID: fmt.Sprintf("e_s5_dep_%s_to_%s_impl", depSG, sgID), From: depSG, To: implID, Kind: "depends_on"},
				)
			}
		}

		// Intra-subgraph bounded verification cycles and escalation triggers.
		edges = append(edges,
			EdgeSpec{ID: fmt.Sprintf("e_%s_impl_ut", sgID), From: implID, To: utID, Kind: "depends_on"},
			EdgeSpec{ID: fmt.Sprintf("e_%s_ut_fail", sgID), From: utID, To: implID, Kind: "on_fail", MaxTraversals: intPtr(4)},
			EdgeSpec{ID: fmt.Sprintf("e_%s_ut_pass", sgID), From: utID, To: bvID, Kind: "on_pass"},
			EdgeSpec{ID: fmt.Sprintf("e_%s_bv_fail", sgID), From: bvID, To: implID, Kind: "on_fail", MaxTraversals: intPtr(4)},
			EdgeSpec{ID: fmt.Sprintf("e_%s_bv_pass", sgID), From: bvID, To: revID, Kind: "on_pass"},
			EdgeSpec{ID: fmt.Sprintf("e_%s_rev_fail", sgID), From: revID, To: implID, Kind: "on_fail", MaxTraversals: intPtr(2)},
			EdgeSpec{ID: fmt.Sprintf("e_%s_ut_escalate", sgID), From: utID, To: escID, Kind: "conditional", Condition: "edge.budget_exhausted == true"},
			EdgeSpec{ID: fmt.Sprintf("e_%s_bv_escalate", sgID), From: bvID, To: escID, Kind: "conditional", Condition: "edge.budget_exhausted == true"},
			EdgeSpec{ID: fmt.Sprintf("e_%s_rev_escalate", sgID), From: revID, To: escID, Kind: "conditional", Condition: "edge.budget_exhausted == true"},
		)
	}

	// Stage 5 integration & release tail nodes.
	nodes = append(nodes,
		NodeSpec{
			ID:           "integration_join",
			ParentNodeID: parentNodeID,
			Kind:         "join",
			Title:        "Join Completed Issue Subgraphs",
			Description:  "Synchronize all Stage 5 issue branches onto the integration branch before full conformance testing.",
			Priority:     15,
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBTargetRepo, StateRoomBCompletedIssueIDs},
			WritesState:  []string{},
			Inputs:       map[string]any{"auto_complete": true},
			MaxRetries:   intPtr(3),
		},
		NodeSpec{
			ID:           "full_conformance_verify",
			ParentNodeID: parentNodeID,
			Kind:         "verification",
			Title:        "Full Conformance & Differential Verification",
			Description:  "Run the complete conformance manifest against the integrated Room B build via the Black-Box Oracle Proxy.",
			Priority:     12,
			Capabilities: []string{"verifier"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompletedIssueIDs},
			WritesState:  []string{},
			MaxRetries:   intPtr(3),
		},
		NodeSpec{
			ID:           "clean_room_and_license_audit",
			ParentNodeID: parentNodeID,
			Kind:         "verification",
			Title:        "Clean-Room, License & Provenance Audit",
			Description:  "Verify zero contamination in Room B code, MIT-0/CC0-1.0 compliance, CODEOWNERS, DCO trailers, and hash-chained provenance ledger.",
			Priority:     10,
			Capabilities: []string{"verifier", "reviewer"},
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompletedIssueIDs},
			WritesState:  []string{},
			MaxRetries:   intPtr(2),
		},
		NodeSpec{
			ID:           "release_gate",
			ParentNodeID: parentNodeID,
			Kind:         "gate",
			Title:        "Release Sign-Off Gate",
			Description:  "Final human approval before publishing or opening a release PR on the clean-room target repository.",
			Priority:     5,
			Compartment:  roomB,
			ReadsState:   []string{StateRoomBPromotedSpecDigests, StateRoomBTargetRepo, StateRoomBCompletedIssueIDs},
			WritesState:  []string{},
			MaxRetries:   intPtr(2),
		},
	)

	// Connect every terminal (leaf) issue subgraph into integration_join.
	for _, iss := range sortedIssues {
		if !dependedUpon[iss.ID] {
			sgID := issueToSG[iss.ID]
			edges = append(edges, EdgeSpec{
				ID:   fmt.Sprintf("e_s5_%s_to_integration", sgID),
				From: sgID,
				To:   "integration_join",
				Kind: "depends_on",
			})
		}
	}

	// Stage 5 verification tail edges (bounded retry loop on full_conformance_verify).
	edges = append(edges,
		EdgeSpec{ID: "e_s5_join_full_conf", From: "integration_join", To: "full_conformance_verify", Kind: "depends_on"},
		EdgeSpec{ID: "e_s5_full_conf_retry", From: "full_conformance_verify", To: "integration_join", Kind: "on_fail", MaxTraversals: intPtr(2)},
		EdgeSpec{ID: "e_s5_full_conf_audit", From: "full_conformance_verify", To: "clean_room_and_license_audit", Kind: "on_pass"},
		EdgeSpec{ID: "e_s5_audit_release", From: "clean_room_and_license_audit", To: "release_gate", Kind: "on_pass"},
	)

	return &GraphExpandRequest{
		RunID:            runID,
		ParentNodeID:     parentNodeID,
		ExpectedRevision: expectedRevision,
		Nodes:            nodes,
		Edges:            edges,
	}, nil
}

func issuePriorityScore(priority string) int {
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "p0":
		return 100
	case "p1":
		return 75
	case "p2":
		return 50
	case "p3":
		return 25
	default:
		return 50
	}
}
