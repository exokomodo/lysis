// Package blueprints compiles Lysis 5-stage REA work-graph blueprints and Stage 5
// graph_expand payloads matching Organon's live v1 schema, and invokes Organon CLI tools.
package blueprints

// CutSetRule mandates that every directed path from From to To traverses at least one Via compartment.
type CutSetRule struct {
	From string   `json:"from"`
	To   string   `json:"to"`
	Via  []string `json:"via"`
}

// IsolationPolicy defines Organon clean-room compartment taint and cut-set enforcement rules.
type IsolationPolicy struct {
	DisjointSessionCompartments [][]string   `json:"disjoint_session_compartments,omitempty"`
	RequiredCutSets             []CutSetRule `json:"required_cut_sets,omitempty"`
}

// StateKeySchema declares the type, reducer, conflict mode, and default value for a top-level Organon state key.
type StateKeySchema struct {
	Type         string          `json:"type,omitempty"`
	Reducer      string          `json:"reducer"`
	Conflict     string          `json:"conflict,omitempty"`
	Default      any             `json:"default,omitempty"`
	ValueReducer *StateKeySchema `json:"value_reducer,omitempty"`
}

// StateSchema maps flat top-level Organon state keys to their reducer definitions.
type StateSchema map[string]StateKeySchema

// ValidatorSpec declares an optional local Organon verification check.
type ValidatorSpec struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Command        string   `json:"command,omitempty"`
	Args           []string `json:"args,omitempty"`
	Path           string   `json:"path,omitempty"`
	Contains       string   `json:"contains,omitempty"`
	WorkDir        string   `json:"work_dir,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// NodeSpec declares a node in Organon graph_submit or graph_expand payloads.
type NodeSpec struct {
	ID                 string          `json:"id"`
	ParentNodeID       string          `json:"parent_node_id,omitempty"`
	Kind               string          `json:"kind"`
	Title              string          `json:"title"`
	Description        string          `json:"description,omitempty"`
	Priority           int             `json:"priority,omitempty"`
	Capabilities       []string        `json:"capabilities,omitempty"`
	Compartment        string          `json:"compartment,omitempty"`
	ReadsState         []string        `json:"reads_state,omitempty"`
	WritesState        []string        `json:"writes_state,omitempty"`
	Inputs             map[string]any  `json:"inputs,omitempty"`
	Outputs            map[string]any  `json:"outputs,omitempty"`
	AcceptanceCriteria []string        `json:"acceptance_criteria,omitempty"`
	Validators         []ValidatorSpec `json:"validators,omitempty"`
	MaxRetries         *int            `json:"max_retries,omitempty"`
}

// EdgeSpec declares a directed edge in Organon graph_submit or graph_expand payloads.
type EdgeSpec struct {
	ID            string `json:"id,omitempty"`
	From          string `json:"from"`
	To            string `json:"to"`
	Kind          string `json:"kind"`
	Condition     string `json:"condition,omitempty"`
	MaxTraversals *int   `json:"max_traversals,omitempty"`
}

// DetectedCycle summarizes a bounded cycle detected by Organon during graph validation.
type DetectedCycle struct {
	Edges         []string `json:"edges"`
	MaxTraversals int      `json:"max_traversals"`
}

// GraphSubmitRequest matches Organon's live v1 graph_submit payload.
type GraphSubmitRequest struct {
	GraphID            string           `json:"graph_id"`
	Title              string           `json:"title"`
	Metadata           map[string]any   `json:"metadata,omitempty"`
	StateSchema        StateSchema      `json:"state_schema,omitempty"`
	InitialState       map[string]any   `json:"initial_state,omitempty"`
	StrictState        *bool            `json:"strict_state,omitempty"`
	IsolationPolicy    *IsolationPolicy `json:"isolation_policy,omitempty"`
	DefaultCycleBudget int              `json:"default_cycle_budget,omitempty"`
	MaxTotalSteps      int              `json:"max_total_steps,omitempty"`
	Nodes              []NodeSpec       `json:"nodes"`
	Edges              []EdgeSpec       `json:"edges"`
	IdempotencyKey     string           `json:"idempotency_key,omitempty"`
}

// GraphSubmitResponse matches Organon's live v1 graph_submit response.
type GraphSubmitResponse struct {
	RunID          string          `json:"run_id"`
	GraphID        string          `json:"graph_id"`
	Revision       int             `json:"revision"`
	Status         string          `json:"status"`
	ReadyNodes     []string        `json:"ready_nodes"`
	OpenedGates    []string        `json:"opened_gates,omitempty"`
	CyclesDetected []DetectedCycle `json:"cycles_detected"`
	VisualizerURL  string          `json:"visualizer_url,omitempty"`
}

// GraphExpandRequest matches Organon's live v1 graph_expand payload.
type GraphExpandRequest struct {
	RunID                string      `json:"run_id"`
	ParentNodeID         string      `json:"parent_node_id"`
	ExpectedRevision     *int        `json:"expected_revision,omitempty"`
	Nodes                []NodeSpec  `json:"nodes"`
	Edges                []EdgeSpec  `json:"edges"`
	WireExitTo           []EdgeSpec  `json:"wire_exit_to,omitempty"`
	StateSchemaAdditions StateSchema `json:"state_schema_additions,omitempty"`
	IdempotencyKey       string      `json:"idempotency_key,omitempty"`
}

// GraphMutationResponse matches Organon's live v1 graph_expand / graph_patch response.
type GraphMutationResponse struct {
	RunID        string   `json:"run_id"`
	Revision     int      `json:"revision"`
	CheckpointID string   `json:"checkpoint_id"`
	AddedNodes   []string `json:"added_nodes"`
	ReadyNodes   []string `json:"ready_nodes"`
}

// NodeClaimRequest matches Organon's node_claim input payload.
type NodeClaimRequest struct {
	RunID           string `json:"run_id"`
	NodeID          string `json:"node_id"`
	AgentID         string `json:"agent_id"`
	SessionID       string `json:"session_id,omitempty"`
	LeaseTTLSeconds int    `json:"lease_ttl_seconds,omitempty"`
	IdempotencyKey  string `json:"idempotency_key,omitempty"`
}

// NodeClaimResponse matches Organon's node_claim response payload.
type NodeClaimResponse struct {
	RunID          string         `json:"run_id"`
	NodeID         string         `json:"node_id"`
	Status         string         `json:"status"`
	Attempt        int            `json:"attempt"`
	LeaseID        string         `json:"lease_id"`
	LeaseExpiresAt string         `json:"lease_expires_at"`
	Context        map[string]any `json:"context"`
}

// NodeCompleteRequest matches Organon's node_complete input payload.
type NodeCompleteRequest struct {
	RunID          string         `json:"run_id"`
	NodeID         string         `json:"node_id"`
	LeaseID        string         `json:"lease_id"`
	Summary        string         `json:"summary,omitempty"`
	Outputs        map[string]any `json:"outputs,omitempty"`
	StateUpdates   map[string]any `json:"state_updates,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
}

// GateResolveRequest matches Organon's gate_resolve input payload.
type GateResolveRequest struct {
	RunID        string         `json:"run_id"`
	GateID       string         `json:"gate_id"`
	Decision     string         `json:"decision"`
	ResolvedBy   string         `json:"resolved_by"`
	Comment      string         `json:"comment,omitempty"`
	StateUpdates map[string]any `json:"state_updates,omitempty"`
}

// ArtifactInput attaches an artifact reference to node_progress, node_complete, or node_fail.
type ArtifactInput struct {
	ArtifactID string         `json:"artifact_id,omitempty"`
	Kind       string         `json:"kind"`
	URIOrPath  string         `json:"uri_or_path"`
	SHA256     string         `json:"sha256,omitempty"`
	MIMEType   string         `json:"mime_type,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// GraphNextWorkRequest matches Organon's graph_next_work input payload.
type GraphNextWorkRequest struct {
	RunID        string   `json:"run_id"`
	AgentID      string   `json:"agent_id,omitempty"`
	SessionID    string   `json:"session_id,omitempty"`
	Compartment  string   `json:"compartment,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	Limit        int      `json:"limit,omitempty"`
}

// WorkItem describes a single ready node returned by graph_next_work.
type WorkItem struct {
	NodeID             string           `json:"node_id"`
	Kind               string           `json:"kind"`
	Title              string           `json:"title"`
	Description        string           `json:"description,omitempty"`
	Priority           int              `json:"priority"`
	Compartment        string           `json:"compartment,omitempty"`
	Attempt            int              `json:"attempt"`
	MaxRetries         int              `json:"max_retries"`
	AcceptanceCriteria []string         `json:"acceptance_criteria,omitempty"`
	Inputs             map[string]any   `json:"inputs,omitempty"`
	FailureContext     map[string]any   `json:"failure_context,omitempty"`
	StateSlice         map[string]any   `json:"state_slice"`
	UpstreamArtifacts  []map[string]any `json:"upstream_artifacts,omitempty"`
}

// GateView summarizes an open Organon gate returned by graph_next_work or graph_status.
type GateView struct {
	GateID     string         `json:"gate_id"`
	NodeID     string         `json:"node_id"`
	Status     string         `json:"status"`
	Prompt     string         `json:"prompt"`
	Context    map[string]any `json:"context,omitempty"`
	ResolvedBy string         `json:"resolved_by,omitempty"`
	CreatedAt  string         `json:"created_at"`
	ResolvedAt string         `json:"resolved_at,omitempty"`
}

// GraphNextWorkResponse matches Organon's graph_next_work response payload.
type GraphNextWorkResponse struct {
	RunID          string         `json:"run_id"`
	RunStatus      string         `json:"run_status"`
	ReadyWork      []WorkItem     `json:"ready_work"`
	WaitingGates   []GateView     `json:"waiting_gates"`
	BlockedSummary map[string]int `json:"blocked_summary"`
}

// NodeHeartbeatRequest matches Organon's node_heartbeat input payload.
type NodeHeartbeatRequest struct {
	RunID         string `json:"run_id"`
	NodeID        string `json:"node_id"`
	LeaseID       string `json:"lease_id"`
	ExtendSeconds int    `json:"extend_seconds,omitempty"`
}

// NodeHeartbeatResponse matches Organon's node_heartbeat response payload.
type NodeHeartbeatResponse struct {
	NodeID         string `json:"node_id"`
	LeaseID        string `json:"lease_id"`
	LeaseExpiresAt string `json:"lease_expires_at"`
}

// NodeProgressRequest matches Organon's node_progress input payload.
type NodeProgressRequest struct {
	RunID     string          `json:"run_id"`
	NodeID    string          `json:"node_id"`
	LeaseID   string          `json:"lease_id"`
	Percent   *int            `json:"percent,omitempty"`
	Summary   string          `json:"summary,omitempty"`
	Artifacts []ArtifactInput `json:"artifacts,omitempty"`
}

// NodeProgressResponse matches Organon's node_progress response payload.
type NodeProgressResponse struct {
	NodeID          string `json:"node_id"`
	ProgressPercent int    `json:"progress_percent"`
	LeaseExpiresAt  string `json:"lease_expires_at"`
	EventSeq        int64  `json:"event_seq"`
}

// NodeFailRequest matches Organon's node_fail input payload.
type NodeFailRequest struct {
	RunID            string          `json:"run_id"`
	NodeID           string          `json:"node_id"`
	LeaseID          string          `json:"lease_id"`
	ExpectedRevision *int            `json:"expected_revision,omitempty"`
	ErrorSummary     string          `json:"error_summary"`
	FailureClass     string          `json:"failure_class,omitempty"`
	Diagnostics      map[string]any  `json:"diagnostics,omitempty"`
	FailingCriteria  []string        `json:"failing_criteria,omitempty"`
	Artifacts        []ArtifactInput `json:"artifacts,omitempty"`
	StateUpdates     map[string]any  `json:"state_updates,omitempty"`
	IdempotencyKey   string          `json:"idempotency_key,omitempty"`
}

// CycleTriggerView describes a back-edge traversal triggered by node_fail.
type CycleTriggerView struct {
	EdgeID         string   `json:"edge_id"`
	TargetNode     string   `json:"target_node"`
	TraversalCount int      `json:"traversal_count"`
	MaxTraversals  int      `json:"max_traversals"`
	ResetNodes     []string `json:"reset_nodes"`
}

// NodeFailResponse matches Organon's node_fail response payload.
type NodeFailResponse struct {
	RunID            string            `json:"run_id"`
	NodeID           string            `json:"node_id"`
	Status           string            `json:"status"`
	CycleTriggered   *CycleTriggerView `json:"cycle_triggered,omitempty"`
	BudgetExhausted  bool              `json:"budget_exhausted"`
	NewlyReadyNodes  []string          `json:"newly_ready_nodes,omitempty"`
	NewlyOpenedGates []string          `json:"newly_opened_gates,omitempty"`
	RunStatus        string            `json:"run_status"`
	EventSeq         int64             `json:"event_seq"`
}
