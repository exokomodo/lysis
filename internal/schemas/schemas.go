// Package schemas embeds and loads Lysis v1 CC0-1.0 JSON Schemas and Go artifact types.
package schemas

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
)

//go:embed v1/*.json
var v1FS embed.FS

// Canonical embedded v1 schema filenames.
const (
	FeatureInventorySchema    = "feature-inventory.v1.json"
	BehavioralSpecSchema      = "behavioral-spec.v1.json"
	ConformanceManifestSchema = "conformance-manifest.v1.json"
	IssueSchema               = "issue.v1.json"
	ProvenanceAuditSchema     = "provenance-audit.v1.json"
)

// Canonical artifact schema_version identifiers.
const (
	VersionFeatureInventory    = "lysis.feature-inventory.v1"
	VersionBehavioralSpec      = "lysis.behavioral-spec.v1"
	VersionConformanceManifest = "lysis.conformance-manifest.v1"
	VersionIssue               = "lysis.issue.v1"
)

// ErrUnknownSchema is returned when requesting an unregistered schema filename.
var ErrUnknownSchema = errors.New("unknown schema")

var canonicalNames = []string{
	BehavioralSpecSchema,
	ConformanceManifestSchema,
	FeatureInventorySchema,
	IssueSchema,
	ProvenanceAuditSchema,
}

// TargetKind classifies the software artifact targeted by Lysis.
type TargetKind string

// Supported Lysis target kinds.
const (
	TargetNativeBinary       TargetKind = "native_binary"
	TargetBytecodeVM         TargetKind = "bytecode_vm"
	TargetWebAppAPI          TargetKind = "web_app_api"
	TargetCLITUI             TargetKind = "cli_tui"
	TargetDesktopGUI         TargetKind = "desktop_gui"
	TargetFileFormatProtocol TargetKind = "file_format_protocol"
)

// OperatingMode defines the clean-room enforcement level of a Lysis run.
type OperatingMode string

// Supported Lysis operating modes.
const (
	ModeCleanRoom OperatingMode = "clean-room"
	ModeStandard  OperatingMode = "standard"
)

// Compartment identifies an Organon isolation compartment in a Lysis graph.
type Compartment string

// Supported Lysis isolation compartments.
const (
	CompartmentRoomA    Compartment = "room_a"
	CompartmentFirewall Compartment = "firewall"
	CompartmentRoomB    Compartment = "room_b"
)

// SchemaInfo describes metadata extracted from an embedded JSON Schema document.
type SchemaInfo struct {
	Name    string `json:"name"`
	ID      string `json:"$id"`
	Title   string `json:"title"`
	Schema  string `json:"$schema"`
	Comment string `json:"$comment"`
}

// Names returns a sorted copy of all canonical embedded v1 schema filenames.
func Names() []string {
	out := make([]string, len(canonicalNames))
	copy(out, canonicalNames)
	return out
}

// Count returns the number of canonical embedded v1 schemas.
func Count() int {
	return len(canonicalNames)
}

// Load returns the raw JSON Schema bytes for the given canonical schema filename.
func Load(name string) ([]byte, error) {
	if !slices.Contains(canonicalNames, name) {
		return nil, fmt.Errorf("%w: %s", ErrUnknownSchema, name)
	}
	data, err := v1FS.ReadFile(path.Join("v1", name))
	if err != nil {
		return nil, fmt.Errorf("read embedded schema %s: %w", name, err)
	}
	return data, nil
}

// LoadAll returns a map of every canonical v1 schema filename to its raw JSON bytes.
func LoadAll() (map[string][]byte, error) {
	out := make(map[string][]byte, len(canonicalNames))
	for _, name := range canonicalNames {
		data, err := Load(name)
		if err != nil {
			return nil, err
		}
		out[name] = data
	}
	return out, nil
}

// Metadata parses and returns top-level metadata from an embedded schema document.
func Metadata(name string) (SchemaInfo, error) {
	data, err := Load(name)
	if err != nil {
		return SchemaInfo{}, err
	}
	var info SchemaInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return SchemaInfo{}, fmt.Errorf("parse schema metadata %s: %w", name, err)
	}
	info.Name = name
	return info, nil
}

// TargetClassification summarizes the inferred target kinds and surface counts.
type TargetClassification struct {
	PrimaryKind      TargetKind     `json:"primary_kind"`
	SecondaryKinds   []TargetKind   `json:"secondary_kinds"`
	ObservedSurfaces map[string]int `json:"observed_surfaces"`
}

// Feature describes one discovered target capability in feature-inventory.v1.json.
type Feature struct {
	ID                 string   `json:"id"`
	Slug               string   `json:"slug"`
	Title              string   `json:"title"`
	Category           string   `json:"category"`
	SurfaceRefs        []string `json:"surface_refs"`
	EvidenceKinds      []string `json:"evidence_kinds"`
	Confidence         float64  `json:"confidence"`
	ParityDecision     string   `json:"parity_decision"`
	Dependencies       []string `json:"dependencies"`
	ConformanceTestIDs []string `json:"conformance_test_ids"`
}

// FeatureInventory models feature-inventory.v1.json.
type FeatureInventory struct {
	SchemaVersion        string               `json:"schema_version"`
	RunID                string               `json:"run_id"`
	TargetClassification TargetClassification `json:"target_classification"`
	Features             []Feature            `json:"features"`
}

// WireInteroperabilityConstant documents an explicitly allowlisted wire constant.
type WireInteroperabilityConstant struct {
	Name          string `json:"name"`
	Value         string `json:"value"`
	Justification string `json:"justification"`
}

// StateTransition models one edge in a behavioral state machine.
type StateTransition struct {
	From    string   `json:"from"`
	Event   string   `json:"event"`
	Guard   string   `json:"guard,omitempty"`
	To      string   `json:"to"`
	Outputs []string `json:"outputs,omitempty"`
}

// StateMachine models a feature's observable state transitions.
type StateMachine struct {
	ID           string            `json:"id"`
	FeatureID    string            `json:"feature_id"`
	InitialState string            `json:"initial_state"`
	Transitions  []StateTransition `json:"transitions"`
}

// InterfaceFlag describes a CLI flag or typed interface option.
type InterfaceFlag struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Default     any    `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
}

// InterfaceSpec describes an observable CLI, HTTP, WebSocket, file, or UI contract.
type InterfaceSpec struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Command    string            `json:"command,omitempty"`
	Endpoint   string            `json:"endpoint,omitempty"`
	Method     string            `json:"method,omitempty"`
	Flags      []InterfaceFlag   `json:"flags,omitempty"`
	ExitCodes  map[string]string `json:"exit_codes,omitempty"`
	Invariants []string          `json:"invariants"`
}

// UserJourney describes a Critical User Journey (CUJ) in behavioral-spec.v1.json.
type UserJourney struct {
	ID              string   `json:"id"`
	Actor           string   `json:"actor"`
	Trigger         string   `json:"trigger"`
	Steps           []string `json:"steps,omitempty"`
	ExpectedOutcome string   `json:"expected_outcome"`
}

// BehavioralSpec models behavioral-spec.v1.json.
type BehavioralSpec struct {
	SchemaVersion                 string                         `json:"schema_version"`
	RunID                         string                         `json:"run_id"`
	CleanRoomSanitized            bool                           `json:"clean_room_sanitized"`
	WireInteroperabilityConstants []WireInteroperabilityConstant `json:"wire_interoperability_constants"`
	DataSchemas                   map[string]map[string]any      `json:"data_schemas"`
	StateMachines                 []StateMachine                 `json:"state_machines"`
	Interfaces                    []InterfaceSpec                `json:"interfaces"`
	UserJourneys                  []UserJourney                  `json:"user_journeys"`
}

// Normalizer defines a canonical output transformation for differential verification.
type Normalizer struct {
	Kind        string  `json:"kind"`
	Pattern     string  `json:"pattern,omitempty"`
	Replacement string  `json:"replacement,omitempty"`
	Placeholder string  `json:"placeholder,omitempty"`
	Tolerance   float64 `json:"tolerance,omitempty"`
}

// ConformanceTest models one executable verification vector in conformance-manifest.v1.json.
type ConformanceTest struct {
	ID          string         `json:"id"`
	FeatureID   string         `json:"feature_id"`
	Priority    string         `json:"priority"`
	OracleMode  string         `json:"oracle_mode"`
	Runner      string         `json:"runner"`
	Input       map[string]any `json:"input"`
	Expected    map[string]any `json:"expected"`
	Normalizers []string       `json:"normalizers"`
	TimeoutMS   int            `json:"timeout_ms"`
}

// ConformanceManifest models conformance-manifest.v1.json.
type ConformanceManifest struct {
	SchemaVersion        string                `json:"schema_version"`
	RunID                string                `json:"run_id"`
	OracleModesSupported []string              `json:"oracle_modes_supported"`
	Normalizers          map[string]Normalizer `json:"normalizers"`
	Tests                []ConformanceTest     `json:"tests"`
}

// GitHubSync tracks optional Stage 4 GitHub issue synchronization metadata.
type GitHubSync struct {
	Repo        *string `json:"repo"`
	IssueNumber *int    `json:"issue_number"`
	URL         *string `json:"url"`
}

// Issue models a compiled Stage 4 internal issue (issue.v1.json).
type Issue struct {
	SchemaVersion        string            `json:"schema_version"`
	ID                   string            `json:"id"`
	Title                string            `json:"title"`
	Status               string            `json:"status"`
	Priority             string            `json:"priority"`
	FeatureIDs           []string          `json:"feature_ids"`
	CUJRefs              []string          `json:"cuj_refs,omitempty"`
	DependsOn            []string          `json:"depends_on"`
	OwnedPaths           []string          `json:"owned_paths"`
	AcceptanceCriteria   []string          `json:"acceptance_criteria"`
	ConformanceTestIDs   []string          `json:"conformance_test_ids"`
	CleanRoomSpecDigests map[string]string `json:"clean_room_spec_digests"`
	EstimatedComplexity  string            `json:"estimated_complexity,omitempty"`
	WorkGraphSubgraphID  string            `json:"work_graph_subgraph_id,omitempty"`
	GitHubSync           *GitHubSync       `json:"github_sync,omitempty"`
}

// ProvenanceAuditEntry models a single hash-chained record in provenance-audit.v1.jsonl.
type ProvenanceAuditEntry struct {
	Seq               int               `json:"seq"`
	Timestamp         string            `json:"ts"`
	Event             string            `json:"event"`
	Mode              OperatingMode     `json:"mode,omitempty"`
	TargetSHA256      string            `json:"target_sha256,omitempty"`
	WorkerSessionID   string            `json:"worker_session_id,omitempty"`
	Compartment       Compartment       `json:"compartment,omitempty"`
	NodeID            string            `json:"node_id,omitempty"`
	ScannerVersion    string            `json:"scanner_version,omitempty"`
	Errors            *int              `json:"errors,omitempty"`
	Warnings          *int              `json:"warnings,omitempty"`
	MaxNgramOverlap   *int              `json:"max_ngram_overlap,omitempty"`
	Approver          string            `json:"approver,omitempty"`
	PromotedArtifacts map[string]string `json:"promoted_artifacts,omitempty"`
	Metadata          map[string]any    `json:"metadata,omitempty"`
	PrevSHA256        string            `json:"prev_sha256"`
	EntrySHA256       string            `json:"entry_sha256"`
}
