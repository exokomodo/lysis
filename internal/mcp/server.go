package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/compiler"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/exokomodo/lysis/internal/verify"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Options configures the thin Lysis helper MCP server.
type Options struct {
	Version          string
	DefaultWorkspace string
	TemplatesDir     string
	Lookup           adapters.LookupFunc
}

// Server exposes the 5 Design 0003 §4.3 Lysis helper tools over MCP.
type Server struct {
	version string
	opts    Options
	sdk     *sdkmcp.Server
}

type toolErrorEnvelope struct {
	Error toolErrorBody `json:"error"`
}

type toolErrorBody struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

type toolDef struct {
	name        string
	description string
	inputSchema map[string]any
	handler     func(ctx context.Context, rawArgs json.RawMessage) (any, *toolErrorBody)
}

// New constructs a Lysis helper MCP server registering all 5 §4.3 helper tools.
func New(opts Options) *Server {
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = "0.1.0-dev"
	}

	s := &Server{
		version: ver,
		opts:    opts,
		sdk: sdkmcp.NewServer(&sdkmcp.Implementation{
			Name:    "lysis",
			Version: ver,
		}, nil),
	}

	s.registerTools()
	return s
}

func (s *Server) registerTools() {
	defs := []toolDef{
		{
			name:        "lysis_adapter_probe",
			description: "List available built-in Go analyzers, Organon CLI status, and external RE tools/subprocess adapters (lysis-adapter.v1).",
			inputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"adapters_dir": map[string]any{
						"type":        "string",
						"description": "Optional directory containing external lysis-adapter.v1 executables to probe.",
					},
				},
			},
			handler: s.handleAdapterProbe,
		},
		{
			name:        "lysis_contamination_scan",
			description: "Run the deterministic 5-stage Contamination Scanner on a Lysis workspace sanitized bundle or Room B target repository.",
			inputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace": map[string]any{
						"type":        "string",
						"description": "Workspace root directory containing lysis.toml (defaults to server --workspace).",
					},
					"scope": map[string]any{
						"type":        "string",
						"enum":        []string{"sanitized_bundle", "target_repo"},
						"description": "Target scope to scan: sanitized_bundle (default) or target_repo.",
					},
					"target_dir": map[string]any{
						"type":        "string",
						"description": "Optional explicit directory when scope is target_repo.",
					},
					"record_ledger": map[string]any{
						"type":        "boolean",
						"description": "When true with scope=sanitized_bundle, appends firewall_scan_passed/failed to provenance-audit.v1.jsonl.",
					},
				},
			},
			handler: s.handleContaminationScan,
		},
		{
			name:        "lysis_oracle_diff",
			description: "Execute conformance-manifest.v1.json differential verification cases against a candidate binary via golden fixtures or Black-Box Oracle Proxy.",
			inputSchema: map[string]any{
				"type":     "object",
				"required": []string{"candidate_cmd"},
				"properties": map[string]any{
					"workspace": map[string]any{
						"type":        "string",
						"description": "Workspace root directory containing lysis.toml (defaults to server --workspace).",
					},
					"manifest_path": map[string]any{
						"type":        "string",
						"description": "Optional explicit path to conformance-manifest.v1.json.",
					},
					"candidate_cmd": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Candidate executable command and base arguments.",
					},
					"issue_id": map[string]any{
						"type":        "string",
						"description": "Optional ISS-XXXX filter running that issue's conformance_test_ids.",
					},
					"test_ids": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional explicit CONF-XXXX test IDs to execute.",
					},
					"oracle_url": map[string]any{
						"type":        "string",
						"description": "Loopback HTTP URL of running lysis oracle-serve (e.g. http://127.0.0.1:8787).",
					},
					"oracle_socket": map[string]any{
						"type":        "string",
						"description": "Unix domain socket path of running lysis oracle-serve.",
					},
					"target_cmd": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional local target command for in-process live_oracle_proxy mode.",
					},
				},
			},
			handler: s.handleOracleDiff,
		},
		{
			name:        "lysis_scaffold_target",
			description: "Scaffold a clean-room target repository via exokomodo/templates, enforce MIT-0/CC0-1.0/CODEOWNERS/DCO hygiene, and optionally generate cuj-design specs.",
			inputSchema: map[string]any{
				"type":     "object",
				"required": []string{"language"},
				"properties": map[string]any{
					"workspace": map[string]any{
						"type":        "string",
						"description": "Workspace root directory (defaults to server --workspace).",
					},
					"language": map[string]any{
						"type":        "string",
						"enum":        []string{"c", "golang", "python", "rust", "typescript"},
						"description": "ADR 0002 approved template language.",
					},
					"name": map[string]any{
						"type":        "string",
						"description": "Target repository name (defaults to workspace run_id).",
					},
					"dest_dir": map[string]any{
						"type":        "string",
						"description": "Destination directory (defaults to <workspace>/room-b/target-repo).",
					},
					"templates_dir": map[string]any{
						"type":        "string",
						"description": "Path to exokomodo/templates checkout.",
					},
					"specs_dir": map[string]any{
						"type":        "string",
						"description": "Path to promoted clean-room specs (defaults to <workspace>/room-b/specs).",
					},
					"with_cuj": map[string]any{
						"type":        "boolean",
						"description": "Emit cuj-design-compatible cuj/<slug>/ specs without Git submodules.",
					},
					"force": map[string]any{
						"type":        "boolean",
						"description": "Overwrite non-empty destination directory.",
					},
					"run_smoke_check": map[string]any{
						"type":        "boolean",
						"description": "Run native build/test smoke check after scaffolding.",
					},
				},
			},
			handler: s.handleScaffoldTarget,
		},
		{
			name:        "lysis_issue_query",
			description: "List, fetch, or schema-validated update local Room B issues in room-b/issues/ISS-*.json and index.json (status and optional github_sync fields).",
			inputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workspace": map[string]any{
						"type":        "string",
						"description": "Workspace root directory (defaults to server --workspace).",
					},
					"issues_dir": map[string]any{
						"type":        "string",
						"description": "Optional explicit directory containing ISS-*.json and index.json.",
					},
					"action": map[string]any{
						"type":        "string",
						"enum":        []string{"list", "get", "update"},
						"description": "Operation to perform: list (default), get, or update.",
					},
					"issue_id": map[string]any{
						"type":        "string",
						"description": "Issue identifier (e.g. ISS-0001), required for get and update.",
					},
					"status": map[string]any{
						"type":        "string",
						"description": "Status filter for list, or new status value (ready|in_progress|blocked|done) for update.",
					},
					"github_sync": map[string]any{
						"type":        "object",
						"description": "Optional github_sync fields to update on the issue.",
						"properties": map[string]any{
							"repo":         map[string]any{"type": []string{"string", "null"}},
							"issue_number": map[string]any{"type": []string{"integer", "null"}},
							"url":          map[string]any{"type": []string{"string", "null"}},
						},
					},
				},
			},
			handler: s.handleIssueQuery,
		},
	}

	for _, def := range defs {
		d := def
		s.sdk.AddTool(&sdkmcp.Tool{
			Name:        d.name,
			Description: d.description,
			InputSchema: d.inputSchema,
		}, func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
			var rawArgs json.RawMessage
			if req != nil && req.Params != nil {
				rawArgs = req.Params.Arguments
			}
			result, toolErr := d.handler(ctx, rawArgs)
			if toolErr != nil {
				return errorToolResult(toolErr), nil
			}
			raw, err := json.Marshal(result)
			if err != nil {
				return errorToolResult(&toolErrorBody{
					Code:    "ENCODE_ERROR",
					Message: fmt.Sprintf("encode %s result: %v", d.name, err),
				}), nil
			}
			return &sdkmcp.CallToolResult{
				Content: []sdkmcp.Content{
					&sdkmcp.TextContent{Text: string(raw)},
				},
			}, nil
		})
	}
}

func errorToolResult(body *toolErrorBody) *sdkmcp.CallToolResult {
	raw, _ := json.Marshal(toolErrorEnvelope{Error: *body})
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: string(raw)},
		},
		IsError: true,
	}
}

func decodeArgs(raw json.RawMessage, dst any) *toolErrorBody {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return &toolErrorBody{
			Code:    "INVALID_ARGUMENTS",
			Message: fmt.Sprintf("decode tool arguments: %v", err),
		}
	}
	return nil
}

func (s *Server) resolveWorkspacePath(explicit string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	return strings.TrimSpace(s.opts.DefaultWorkspace)
}

func (s *Server) loadWorkspace(explicit string) (*firewall.Workspace, *toolErrorBody) {
	wsPath := s.resolveWorkspacePath(explicit)
	if wsPath == "" {
		return nil, &toolErrorBody{
			Code:    "WORKSPACE_REQUIRED",
			Message: "workspace path is required (pass workspace argument or configure server --workspace)",
		}
	}
	ws, err := firewall.LoadWorkspace(wsPath)
	if err != nil {
		return nil, &toolErrorBody{
			Code:    "WORKSPACE_LOAD_ERROR",
			Message: err.Error(),
			Details: map[string]any{"workspace": wsPath},
		}
	}
	return ws, nil
}

// --- Tool 1: lysis_adapter_probe ---

func (s *Server) handleAdapterProbe(ctx context.Context, rawArgs json.RawMessage) (any, *toolErrorBody) {
	var in struct {
		AdaptersDir string `json:"adapters_dir"`
	}
	if errBody := decodeArgs(rawArgs, &in); errBody != nil {
		return nil, errBody
	}

	env := adapters.ProbeEnvironmentWith(s.opts.Lookup)
	builtins := []adapters.AnalyzerAdapter{
		adapters.NewCLIProbeAdapter(),
		adapters.NewFormatCorpusAdapter(),
	}
	builtinCaps := make([]adapters.AdapterCapabilities, 0, len(builtins))
	for _, a := range builtins {
		capInfo, err := a.ProbeCapabilities(ctx)
		if err == nil {
			builtinCaps = append(builtinCaps, capInfo)
		}
	}

	externalAdapters := make([]adapters.AdapterCapabilities, 0)
	if dir := strings.TrimSpace(in.AdaptersDir); dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, &toolErrorBody{
				Code:    "ADAPTERS_DIR_ERROR",
				Message: fmt.Sprintf("read adapters_dir %s: %v", dir, err),
			}
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			info, statErr := entry.Info()
			if statErr != nil || info.Mode()&0o111 == 0 {
				continue
			}
			sub := adapters.NewSubprocessAdapter(entry.Name(), fullPath, nil, nil)
			if capInfo, probeErr := sub.ProbeCapabilities(ctx); probeErr == nil {
				externalAdapters = append(externalAdapters, capInfo)
			}
		}
	}

	return map[string]any{
		"protocol_version":  adapters.ProtocolVersion,
		"organon":           env.Organon,
		"builtin_adapters":  builtinCaps,
		"external_tools":    env.ExternalTools,
		"external_adapters": externalAdapters,
	}, nil
}

// --- Tool 2: lysis_contamination_scan ---

func (s *Server) handleContaminationScan(_ context.Context, rawArgs json.RawMessage) (any, *toolErrorBody) {
	var in struct {
		Workspace    string `json:"workspace"`
		Scope        string `json:"scope"`
		TargetDir    string `json:"target_dir"`
		RecordLedger bool   `json:"record_ledger"`
	}
	if errBody := decodeArgs(rawArgs, &in); errBody != nil {
		return nil, errBody
	}

	ws, errBody := s.loadWorkspace(in.Workspace)
	if errBody != nil {
		return nil, errBody
	}

	scope := strings.ToLower(strings.TrimSpace(in.Scope))
	if scope == "" {
		if strings.TrimSpace(in.TargetDir) != "" {
			scope = "target_repo"
		} else {
			scope = "sanitized_bundle"
		}
	}

	switch scope {
	case "sanitized_bundle":
		if in.RecordLedger {
			report, entry, err := firewall.RunAudit(ws)
			if err != nil {
				return nil, &toolErrorBody{
					Code:    "SCAN_ERROR",
					Message: err.Error(),
				}
			}
			return map[string]any{
				"scope":       scope,
				"report":      report,
				"ledger_seq":  entry.Seq,
				"head_sha256": entry.EntrySHA256,
			}, nil
		}
		report, err := firewall.ScanWorkspace(ws)
		if err != nil {
			return nil, &toolErrorBody{
				Code:    "SCAN_ERROR",
				Message: err.Error(),
			}
		}
		return map[string]any{
			"scope":  scope,
			"report": report,
		}, nil

	case "target_repo":
		report, err := firewall.ScanSourceTree(ws, in.TargetDir)
		if err != nil {
			return nil, &toolErrorBody{
				Code:    "SCAN_ERROR",
				Message: err.Error(),
			}
		}
		return map[string]any{
			"scope":  scope,
			"report": report,
		}, nil

	default:
		return nil, &toolErrorBody{
			Code:    "INVALID_SCOPE",
			Message: fmt.Sprintf("unsupported contamination scan scope %q (expected sanitized_bundle or target_repo)", scope),
		}
	}
}

// --- Tool 3: lysis_oracle_diff ---

func (s *Server) handleOracleDiff(ctx context.Context, rawArgs json.RawMessage) (any, *toolErrorBody) {
	var in struct {
		Workspace    string            `json:"workspace"`
		ManifestPath string            `json:"manifest_path"`
		CandidateCmd []string          `json:"candidate_cmd"`
		CandidateEnv map[string]string `json:"candidate_env"`
		IssueID      string            `json:"issue_id"`
		TestIDs      []string          `json:"test_ids"`
		OracleURL    string            `json:"oracle_url"`
		OracleSocket string            `json:"oracle_socket"`
		TargetCmd    []string          `json:"target_cmd"`
	}
	if errBody := decodeArgs(rawArgs, &in); errBody != nil {
		return nil, errBody
	}
	if len(in.CandidateCmd) == 0 {
		return nil, &toolErrorBody{
			Code:    "INVALID_ARGUMENTS",
			Message: "candidate_cmd is required and must be non-empty",
		}
	}

	var ws *firewall.Workspace
	if wsPath := s.resolveWorkspacePath(in.Workspace); wsPath != "" {
		loaded, err := firewall.LoadWorkspace(wsPath)
		if err == nil {
			ws = loaded
		} else if strings.TrimSpace(in.ManifestPath) == "" {
			return nil, &toolErrorBody{
				Code:    "WORKSPACE_LOAD_ERROR",
				Message: err.Error(),
			}
		}
	}

	report, err := verify.Verify(ctx, verify.VerifyOptions{
		Workspace:    ws,
		ManifestPath: in.ManifestPath,
		CandidateCmd: in.CandidateCmd,
		CandidateEnv: in.CandidateEnv,
		IssueID:      in.IssueID,
		TestIDs:      in.TestIDs,
		OracleURL:    in.OracleURL,
		OracleSocket: in.OracleSocket,
		TargetCmd:    in.TargetCmd,
	})
	if err != nil {
		return nil, &toolErrorBody{
			Code:    "ORACLE_DIFF_ERROR",
			Message: err.Error(),
		}
	}
	return report, nil
}

// --- Tool 4: lysis_scaffold_target ---

func (s *Server) handleScaffoldTarget(ctx context.Context, rawArgs json.RawMessage) (any, *toolErrorBody) {
	var in struct {
		Workspace     string `json:"workspace"`
		Language      string `json:"language"`
		Name          string `json:"name"`
		DestDir       string `json:"dest_dir"`
		TemplatesDir  string `json:"templates_dir"`
		SpecsDir      string `json:"specs_dir"`
		WithCUJ       bool   `json:"with_cuj"`
		Force         bool   `json:"force"`
		RunSmokeCheck bool   `json:"run_smoke_check"`
	}
	if errBody := decodeArgs(rawArgs, &in); errBody != nil {
		return nil, errBody
	}

	var ws *firewall.Workspace
	if wsPath := s.resolveWorkspacePath(in.Workspace); wsPath != "" {
		loaded, err := firewall.LoadWorkspace(wsPath)
		if err == nil {
			ws = loaded
		} else if strings.TrimSpace(in.DestDir) == "" {
			return nil, &toolErrorBody{
				Code:    "WORKSPACE_LOAD_ERROR",
				Message: err.Error(),
			}
		}
	}

	tplDir := strings.TrimSpace(in.TemplatesDir)
	if tplDir == "" {
		tplDir = strings.TrimSpace(s.opts.TemplatesDir)
	}

	res, err := scaffolder.Scaffold(ctx, ws, scaffolder.Options{
		Language:      in.Language,
		Name:          in.Name,
		DestDir:       in.DestDir,
		TemplatesDir:  tplDir,
		SpecsDir:      in.SpecsDir,
		WithCUJ:       in.WithCUJ,
		Force:         in.Force,
		RunSmokeCheck: in.RunSmokeCheck,
	})
	if err != nil {
		code := "SCAFFOLD_ERROR"
		switch {
		case errors.Is(err, scaffolder.ErrUnsupportedLanguage):
			code = "UNSUPPORTED_LANGUAGE"
		case errors.Is(err, scaffolder.ErrInvalidProjectName):
			code = "INVALID_PROJECT_NAME"
		case errors.Is(err, scaffolder.ErrDestinationNotEmpty):
			code = "DESTINATION_NOT_EMPTY"
		case errors.Is(err, scaffolder.ErrTemplatesNotFound):
			code = "TEMPLATES_NOT_FOUND"
		}
		return nil, &toolErrorBody{
			Code:    code,
			Message: err.Error(),
		}
	}
	return res, nil
}

// --- Tool 5: lysis_issue_query ---

func (s *Server) handleIssueQuery(_ context.Context, rawArgs json.RawMessage) (any, *toolErrorBody) {
	var in struct {
		Workspace  string              `json:"workspace"`
		IssuesDir  string              `json:"issues_dir"`
		Action     string              `json:"action"`
		IssueID    string              `json:"issue_id"`
		Status     string              `json:"status"`
		GitHubSync *schemas.GitHubSync `json:"github_sync"`
	}
	if errBody := decodeArgs(rawArgs, &in); errBody != nil {
		return nil, errBody
	}

	issuesDir := strings.TrimSpace(in.IssuesDir)
	if issuesDir == "" {
		ws, errBody := s.loadWorkspace(in.Workspace)
		if errBody != nil {
			return nil, errBody
		}
		issuesDir = ws.RoomBIssuesDir()
	}

	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		if strings.TrimSpace(in.IssueID) != "" {
			action = "get"
		} else {
			action = "list"
		}
	}

	switch action {
	case "list":
		issues, err := loadAllIssues(issuesDir)
		if err != nil {
			return nil, &toolErrorBody{
				Code:    "ISSUE_READ_ERROR",
				Message: err.Error(),
			}
		}
		filterStatus := strings.TrimSpace(in.Status)
		filtered := make([]schemas.Issue, 0, len(issues))
		for _, iss := range issues {
			if filterStatus != "" && iss.Status != filterStatus {
				continue
			}
			filtered = append(filtered, iss)
		}
		var idx *compiler.IssueIndex
		if rawIdx, err := os.ReadFile(filepath.Join(issuesDir, "index.json")); err == nil {
			var parsed compiler.IssueIndex
			if json.Unmarshal(rawIdx, &parsed) == nil {
				idx = &parsed
			}
		}
		return map[string]any{
			"issues_dir": issuesDir,
			"count":      len(filtered),
			"issues":     filtered,
			"index":      idx,
		}, nil

	case "get":
		issueID := strings.TrimSpace(in.IssueID)
		if issueID == "" {
			return nil, &toolErrorBody{
				Code:    "INVALID_ARGUMENTS",
				Message: "issue_id is required for action=get",
			}
		}
		iss, err := loadSingleIssue(issuesDir, issueID)
		if err != nil {
			code := "ISSUE_READ_ERROR"
			if errors.Is(err, os.ErrNotExist) {
				code = "ISSUE_NOT_FOUND"
			}
			return nil, &toolErrorBody{
				Code:    code,
				Message: err.Error(),
			}
		}
		return map[string]any{
			"issue": iss,
		}, nil

	case "update":
		issueID := strings.TrimSpace(in.IssueID)
		if issueID == "" {
			return nil, &toolErrorBody{
				Code:    "INVALID_ARGUMENTS",
				Message: "issue_id is required for action=update",
			}
		}
		if strings.TrimSpace(in.Status) == "" && in.GitHubSync == nil {
			return nil, &toolErrorBody{
				Code:    "INVALID_ARGUMENTS",
				Message: "action=update requires status and/or github_sync",
			}
		}
		iss, err := loadSingleIssue(issuesDir, issueID)
		if err != nil {
			code := "ISSUE_READ_ERROR"
			if errors.Is(err, os.ErrNotExist) {
				code = "ISSUE_NOT_FOUND"
			}
			return nil, &toolErrorBody{
				Code:    code,
				Message: err.Error(),
			}
		}
		if st := strings.TrimSpace(in.Status); st != "" {
			iss.Status = st
		}
		if in.GitHubSync != nil {
			if iss.GitHubSync == nil {
				iss.GitHubSync = &schemas.GitHubSync{}
			}
			if in.GitHubSync.Repo != nil {
				iss.GitHubSync.Repo = in.GitHubSync.Repo
			}
			if in.GitHubSync.IssueNumber != nil {
				iss.GitHubSync.IssueNumber = in.GitHubSync.IssueNumber
			}
			if in.GitHubSync.URL != nil {
				iss.GitHubSync.URL = in.GitHubSync.URL
			}
		}

		encoded, err := encodePrettyJSON(iss)
		if err != nil {
			return nil, &toolErrorBody{
				Code:    "ENCODE_ERROR",
				Message: err.Error(),
			}
		}
		schemaIssues, valErr := firewall.ValidateAgainstSchema(schemas.IssueSchema, encoded)
		if valErr != nil {
			return nil, &toolErrorBody{
				Code:    "SCHEMA_ENGINE_ERROR",
				Message: valErr.Error(),
			}
		}
		if len(schemaIssues) > 0 {
			return nil, &toolErrorBody{
				Code:    "SCHEMA_VALIDATION_FAILED",
				Message: fmt.Sprintf("updated %s violated %s: %s (%s)", iss.ID, schemas.IssueSchema, schemaIssues[0].Message, schemaIssues[0].JSONPointer),
				Details: map[string]any{"violations": schemaIssues},
			}
		}

		issPath := filepath.Join(issuesDir, iss.ID+".json")
		if err := os.WriteFile(issPath, encoded, 0o644); err != nil {
			return nil, &toolErrorBody{
				Code:    "ISSUE_WRITE_ERROR",
				Message: err.Error(),
			}
		}
		if err := syncIssueIndex(issuesDir); err != nil {
			return nil, &toolErrorBody{
				Code:    "INDEX_UPDATE_ERROR",
				Message: err.Error(),
			}
		}

		return map[string]any{
			"updated": true,
			"issue":   iss,
		}, nil

	default:
		return nil, &toolErrorBody{
			Code:    "INVALID_ACTION",
			Message: fmt.Sprintf("unsupported issue_query action %q (expected list, get, or update)", action),
		}
	}
}

func loadSingleIssue(issuesDir, issueID string) (schemas.Issue, error) {
	cleanID := filepath.Base(strings.TrimSpace(issueID))
	if cleanID == "" || cleanID == "." || cleanID == ".." {
		return schemas.Issue{}, errors.New("invalid issue_id")
	}
	path := filepath.Join(issuesDir, cleanID+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return schemas.Issue{}, fmt.Errorf("read issue %s: %w", cleanID, err)
	}
	var iss schemas.Issue
	if err := json.Unmarshal(raw, &iss); err != nil {
		return schemas.Issue{}, fmt.Errorf("parse issue %s: %w", cleanID, err)
	}
	return iss, nil
}

func loadAllIssues(issuesDir string) ([]schemas.Issue, error) {
	matches, err := filepath.Glob(filepath.Join(issuesDir, "ISS-*.json"))
	if err != nil {
		return nil, fmt.Errorf("glob issues in %s: %w", issuesDir, err)
	}
	sort.Strings(matches)
	out := make([]schemas.Issue, 0, len(matches))
	for _, m := range matches {
		raw, readErr := os.ReadFile(m)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", filepath.Base(m), readErr)
		}
		var iss schemas.Issue
		if decErr := json.Unmarshal(raw, &iss); decErr != nil {
			return nil, fmt.Errorf("parse %s: %w", filepath.Base(m), decErr)
		}
		out = append(out, iss)
	}
	return out, nil
}

func syncIssueIndex(issuesDir string) error {
	issues, err := loadAllIssues(issuesDir)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(issues))
	for _, iss := range issues {
		ids = append(ids, iss.ID)
	}
	slices.Sort(ids)

	indexPath := filepath.Join(issuesDir, "index.json")
	var idx compiler.IssueIndex
	if raw, err := os.ReadFile(indexPath); err == nil {
		_ = json.Unmarshal(raw, &idx)
	}
	idx.IssueCount = len(ids)
	idx.IssueIDs = ids
	if idx.Stage5ExpandFile == "" {
		idx.Stage5ExpandFile = "stage5-expand.json"
	}

	encoded, err := encodePrettyJSON(idx)
	if err != nil {
		return err
	}
	return os.WriteFile(indexPath, encoded, 0o644)
}

func encodePrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
