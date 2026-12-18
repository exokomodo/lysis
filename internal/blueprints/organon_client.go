package blueprints

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrOrganonNotFound is returned when the organon CLI binary cannot be located.
var ErrOrganonNotFound = errors.New("organon binary not found")

// OrganonError represents a structured error envelope returned by the organon CLI.
type OrganonError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
	Stderr  string         `json:"-"`
}

// Error implements the error interface.
func (e *OrganonError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("organon %s: %s", e.Code, e.Message)
	}
	if e.Message != "" {
		return "organon error: " + e.Message
	}
	return "organon error: " + e.Stderr
}

type organonErrorEnvelope struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details,omitempty"`
	} `json:"error"`
}

// OrganonClient invokes Organon's 1:1 CLI tools (`organon cli <tool> --db <path> --json <payload>`).
type OrganonClient struct {
	BinaryPath           string
	DBPath               string
	AllowLocalValidators bool
}

// ResolveOrganonBinary locates the organon binary via explicit path, ORGANON_BIN, PATH,
// or sibling repository checkout (../organon/build/organon).
func ResolveOrganonBinary(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return filepath.Abs(p)
		}
		if resolved, err := exec.LookPath(p); err == nil {
			return resolved, nil
		}
		return "", fmt.Errorf("%w: %s", ErrOrganonNotFound, p)
	}

	if envBin := strings.TrimSpace(os.Getenv("ORGANON_BIN")); envBin != "" {
		if info, err := os.Stat(envBin); err == nil && !info.IsDir() {
			return filepath.Abs(envBin)
		}
	}

	if resolved, err := exec.LookPath("organon"); err == nil && resolved != "" {
		return resolved, nil
	}

	cwd, err := os.Getwd()
	if err == nil {
		candidates := []string{
			filepath.Join(cwd, "..", "organon", "build", "organon"),
			filepath.Join(cwd, "..", "..", "organon", "build", "organon"),
			filepath.Join(cwd, "..", "..", "..", "organon", "build", "organon"),
		}
		for _, cand := range candidates {
			if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
				return filepath.Abs(cand)
			}
		}
	}

	return "", ErrOrganonNotFound
}

// NewOrganonClient resolves the organon binary and constructs a client targeting dbPath.
func NewOrganonClient(explicitBin, dbPath string) (*OrganonClient, error) {
	bin, err := ResolveOrganonBinary(explicitBin)
	if err != nil {
		return nil, err
	}
	return &OrganonClient{
		BinaryPath: bin,
		DBPath:     dbPath,
	}, nil
}

// Invoke runs `organon cli <tool>` with payload encoded as --json and decodes stdout into out.
func (c *OrganonClient) Invoke(ctx context.Context, tool string, payload, out any) error {
	if c == nil || strings.TrimSpace(c.BinaryPath) == "" {
		return ErrOrganonNotFound
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal organon %s request: %w", tool, err)
	}

	args := []string{"cli", tool}
	if strings.TrimSpace(c.DBPath) != "" {
		args = append(args, "--db", c.DBPath)
	}
	if c.AllowLocalValidators {
		args = append(args, "--allow-local-validators")
	}
	args = append(args, "--json", string(rawPayload))

	cmd := exec.CommandContext(ctx, c.BinaryPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if runErr != nil {
		if orgErr := parseOrganonError(stderr.Bytes(), stdout.Bytes()); orgErr != nil {
			return orgErr
		}
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = strings.TrimSpace(stdout.String())
		}
		return fmt.Errorf("organon cli %s failed: %w: %s", tool, runErr, errText)
	}

	if out != nil {
		if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
			return fmt.Errorf("decode organon %s response: %w\nraw: %s", tool, err, stdout.String())
		}
	}
	return nil
}

// GraphSubmit submits a Stages 1-4 master blueprint to Organon.
func (c *OrganonClient) GraphSubmit(ctx context.Context, req *GraphSubmitRequest) (*GraphSubmitResponse, error) {
	var resp GraphSubmitResponse
	if err := c.Invoke(ctx, "graph_submit", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// GraphExpand expands Stage 5 issue subgraphs into an active Organon run.
func (c *OrganonClient) GraphExpand(ctx context.Context, req *GraphExpandRequest) (*GraphMutationResponse, error) {
	var resp GraphMutationResponse
	if err := c.Invoke(ctx, "graph_expand", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// NodeClaim claims a ready node in Organon with compartment taint checking.
func (c *OrganonClient) NodeClaim(ctx context.Context, req NodeClaimRequest) (*NodeClaimResponse, error) {
	var resp NodeClaimResponse
	if err := c.Invoke(ctx, "node_claim", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// NodeComplete completes a claimed node in Organon.
func (c *OrganonClient) NodeComplete(ctx context.Context, req NodeCompleteRequest) (map[string]any, error) {
	var resp map[string]any
	if err := c.Invoke(ctx, "node_complete", req, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// GateResolve resolves an open Organon approval gate.
func (c *OrganonClient) GateResolve(ctx context.Context, req GateResolveRequest) (map[string]any, error) {
	var resp map[string]any
	if err := c.Invoke(ctx, "gate_resolve", req, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// GraphStatus fetches the current Organon run snapshot.
func (c *OrganonClient) GraphStatus(ctx context.Context, runID string) (map[string]any, error) {
	var resp map[string]any
	if err := c.Invoke(ctx, "graph_status", map[string]any{"run_id": runID}, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// GraphNextWork queries ranked runnable nodes filtered by compartment, session, and capabilities.
func (c *OrganonClient) GraphNextWork(ctx context.Context, req GraphNextWorkRequest) (*GraphNextWorkResponse, error) {
	var resp GraphNextWorkResponse
	if err := c.Invoke(ctx, "graph_next_work", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// NodeHeartbeat extends an active lease on an in_progress node.
func (c *OrganonClient) NodeHeartbeat(ctx context.Context, req NodeHeartbeatRequest) (*NodeHeartbeatResponse, error) {
	var resp NodeHeartbeatResponse
	if err := c.Invoke(ctx, "node_heartbeat", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// NodeProgress reports incremental progress and artifacts for a leased node.
func (c *OrganonClient) NodeProgress(ctx context.Context, req NodeProgressRequest) (*NodeProgressResponse, error) {
	var resp NodeProgressResponse
	if err := c.Invoke(ctx, "node_progress", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// NodeFail marks a leased node failed with structured diagnostics, triggering bounded on_fail cycles or escalation gates.
func (c *OrganonClient) NodeFail(ctx context.Context, req NodeFailRequest) (*NodeFailResponse, error) {
	var resp NodeFailResponse
	if err := c.Invoke(ctx, "node_fail", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func parseOrganonError(stderr, stdout []byte) *OrganonError {
	for _, candidate := range [][]byte{stdout, stderr} {
		trimmed := bytes.TrimSpace(candidate)
		if len(trimmed) == 0 {
			continue
		}
		var env organonErrorEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil && (env.Error.Code != "" || env.Error.Message != "") {
			return &OrganonError{
				Code:    env.Error.Code,
				Message: env.Error.Message,
				Details: env.Error.Details,
				Stderr:  string(trimmed),
			}
		}
	}
	return nil
}
