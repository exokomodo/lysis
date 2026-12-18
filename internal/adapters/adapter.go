// Package adapters defines Lysis's AnalyzerAdapter interface, lysis-adapter.v1 subprocess
// protocol runner, and external RE tool capability probing.
package adapters

import (
	"context"

	"github.com/exokomodo/lysis/internal/schemas"
)

// ProtocolVersion identifies the canonical JSON-over-stdio subprocess adapter wire contract.
const ProtocolVersion = "lysis-adapter.v1"

// TargetKind aliases schemas.TargetKind for adapter contracts.
type TargetKind = schemas.TargetKind

// TargetRef identifies a target artifact or endpoint for Room A inspection.
type TargetRef struct {
	Kind     TargetKind     `json:"kind"`
	Path     string         `json:"path,omitempty"`
	URL      string         `json:"url,omitempty"`
	SHA256   string         `json:"sha256,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// AdapterCapabilities reports what target kinds and underlying tools an adapter supports.
type AdapterCapabilities struct {
	Name        string       `json:"name"`
	Protocol    string       `json:"protocol"`
	Available   bool         `json:"available"`
	TargetKinds []TargetKind `json:"target_kinds"`
	Tools       []string     `json:"tools,omitempty"`
	Notes       string       `json:"notes,omitempty"`
}

// SurfaceEntry represents one externally observable target entrypoint or interface surface.
type SurfaceEntry struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Name    string         `json:"name"`
	Details map[string]any `json:"details,omitempty"`
}

// SurfaceFragment holds Stage 1 discovery output from a single adapter.
type SurfaceFragment struct {
	Adapter     string         `json:"adapter"`
	TargetKinds []TargetKind   `json:"target_kinds,omitempty"`
	Surfaces    []SurfaceEntry `json:"surfaces"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// SurfaceInventory aggregates discovered surfaces passed into Stage 2 deep analysis.
type SurfaceInventory struct {
	TargetKinds []TargetKind   `json:"target_kinds"`
	Surfaces    []SurfaceEntry `json:"surfaces"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// AnalysisFragment holds Stage 2 deep analysis output from a single adapter.
type AnalysisFragment struct {
	Adapter          string                                 `json:"adapter"`
	Features         []schemas.Feature                      `json:"features,omitempty"`
	DataSchemas      map[string]map[string]any              `json:"data_schemas,omitempty"`
	Interfaces       []schemas.InterfaceSpec                `json:"interfaces,omitempty"`
	WireConstants    []schemas.WireInteroperabilityConstant `json:"wire_interoperability_constants,omitempty"`
	UserJourneys     []schemas.UserJourney                  `json:"user_journeys,omitempty"`
	ConformanceTests []schemas.ConformanceTest              `json:"conformance_tests,omitempty"`
	Ambiguities      []string                               `json:"ambiguities,omitempty"`
	Metadata         map[string]any                         `json:"metadata,omitempty"`
}

// AnalyzerAdapter executes Stage 1 surface discovery and Stage 2 deep analysis
// in-process (Go native baseline) or over lysis-adapter.v1 JSON-over-stdio subprocesses.
type AnalyzerAdapter interface {
	Name() string
	SupportedTargetKinds() []TargetKind
	ProbeCapabilities(ctx context.Context) (AdapterCapabilities, error)
	Discover(ctx context.Context, target TargetRef, workdir string) (SurfaceFragment, error)
	Analyze(ctx context.Context, target TargetRef, surfaces SurfaceInventory, workdir string) (AnalysisFragment, error)
}
