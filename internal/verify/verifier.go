package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/schemas"
)

// VerifyOptions configures Stage 5 differential conformance verification.
type VerifyOptions struct {
	Workspace      *firewall.Workspace
	ManifestPath   string
	IssuesDir      string
	CandidateCmd   []string
	Candidate      string
	CandidateEnv   map[string]string
	IssueID        string
	TestIDs        []string
	OracleURL      string
	OracleSocket   string
	TargetCmd      []string
	TargetURL      string
	DefaultTimeout time.Duration
}

// CaseDiagnostic holds structured per-case verification output formatted for CLI, MCP, and Organon node_fail.
type CaseDiagnostic struct {
	TestID             string         `json:"test_id"`
	FeatureID          string         `json:"feature_id,omitempty"`
	OracleMode         string         `json:"oracle_mode"`
	Passed             bool           `json:"passed"`
	DiffSummary        []string       `json:"diff_summary"`
	ExpectedExitCode   int            `json:"expected_exit_code"`
	ActualExitCode     int            `json:"actual_exit_code"`
	NormalizedExpected string         `json:"normalized_expected,omitempty"`
	NormalizedActual   string         `json:"normalized_actual,omitempty"`
	Error              string         `json:"error,omitempty"`
	DurationMS         int64          `json:"duration_ms"`
	Metrics            map[string]any `json:"metrics,omitempty"`
}

// VerificationReport summarizes a differential conformance verification run.
type VerificationReport struct {
	RunID        string           `json:"run_id"`
	IssueID      string           `json:"issue_id,omitempty"`
	ManifestPath string           `json:"manifest_path"`
	Transport    string           `json:"transport"`
	Passed       bool             `json:"passed"`
	Total        int              `json:"total"`
	PassedCount  int              `json:"passed_count"`
	Failed       int              `json:"failed"`
	Diagnostics  []CaseDiagnostic `json:"diagnostics"`
}

// ErrorSummary returns a concise human- and machine-readable summary suitable for Organon node_fail.
func (r *VerificationReport) ErrorSummary() string {
	if r == nil || r.Passed {
		return ""
	}
	var parts []string
	for _, d := range r.Diagnostics {
		if d.Passed {
			continue
		}
		switch {
		case d.Error != "":
			parts = append(parts, fmt.Sprintf("%s: %s", d.TestID, d.Error))
		case len(d.DiffSummary) > 0:
			parts = append(parts, strings.Join(d.DiffSummary, "; "))
		default:
			parts = append(parts, fmt.Sprintf("%s: failed (exit %d != %d)", d.TestID, d.ActualExitCode, d.ExpectedExitCode))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("conformance verification failed (%d/%d passed)", r.PassedCount, r.Total)
	}
	return fmt.Sprintf("conformance verification failed (%d/%d passed): %s", r.PassedCount, r.Total, strings.Join(parts, " | "))
}

// FailingCriteria returns a list of failing conformance test IDs and summaries for Organon node_fail.
func (r *VerificationReport) FailingCriteria() []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, d := range r.Diagnostics {
		if d.Passed {
			continue
		}
		switch {
		case d.Error != "":
			out = append(out, fmt.Sprintf("%s: %s", d.TestID, d.Error))
		case len(d.DiffSummary) > 0:
			out = append(out, d.DiffSummary[0])
		default:
			out = append(out, d.TestID+" failed")
		}
	}
	return out
}

// FormatOrganonFailDiagnostics returns a structured diagnostics map formatted for Organon node_fail.
func (r *VerificationReport) FormatOrganonFailDiagnostics() map[string]any {
	if r == nil {
		return map[string]any{}
	}
	failedCases := make([]map[string]any, 0, r.Failed)
	for _, d := range r.Diagnostics {
		if d.Passed {
			continue
		}
		entry := map[string]any{
			"test_id":            d.TestID,
			"feature_id":         d.FeatureID,
			"oracle_mode":        d.OracleMode,
			"diff_summary":       d.DiffSummary,
			"expected_exit_code": d.ExpectedExitCode,
			"actual_exit_code":   d.ActualExitCode,
		}
		if d.Error != "" {
			entry["error"] = d.Error
		}
		if d.NormalizedExpected != "" {
			entry["normalized_expected"] = d.NormalizedExpected
		}
		if d.NormalizedActual != "" {
			entry["normalized_actual"] = d.NormalizedActual
		}
		failedCases = append(failedCases, entry)
	}
	return map[string]any{
		"run_id":       r.RunID,
		"issue_id":     r.IssueID,
		"transport":    r.Transport,
		"passed_count": r.PassedCount,
		"failed_count": r.Failed,
		"total":        r.Total,
		"failed_cases": failedCases,
	}
}

// Verify runs conformance-manifest.v1.json test cases against a candidate binary in either
// local golden_fixture/in-process proxy mode or via a live Black-Box Oracle Proxy over
// loopback HTTP (--oracle-url) or a Unix domain socket (--oracle-socket).
func Verify(ctx context.Context, opts VerifyOptions) (*VerificationReport, error) {
	candidateCmd := resolveCandidateCommand(opts.CandidateCmd, opts.Candidate)
	if len(candidateCmd) == 0 {
		return nil, oracle.ErrCandidateRequired
	}

	manifestPath, err := resolveManifestPath(opts.Workspace, opts.ManifestPath)
	if err != nil {
		return nil, err
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read conformance manifest %s: %w", manifestPath, err)
	}
	var manifest schemas.ConformanceManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, fmt.Errorf("parse conformance manifest %s: %w", manifestPath, err)
	}

	selectedTests, err := selectConformanceTests(manifest, opts)
	if err != nil {
		return nil, err
	}

	transportName := "local_in_process"
	var oracleClient *oracleHTTPClient
	var localProxy *oracle.Proxy

	switch {
	case strings.TrimSpace(opts.OracleSocket) != "":
		transportName = "oracle_unix"
		oracleClient = newOracleUnixClient(opts.OracleSocket, opts.DefaultTimeout)
	case strings.TrimSpace(opts.OracleURL) != "":
		transportName = "oracle_http"
		oracleClient = newOracleHTTPClient(opts.OracleURL, opts.DefaultTimeout)
	default:
		var targetDir string
		if opts.Workspace != nil {
			targetDir = opts.Workspace.RoomATargetDir()
		}
		localProxy, err = oracle.NewProxy(oracle.ProxyConfig{
			ManifestPath:   manifestPath,
			TargetCmd:      opts.TargetCmd,
			TargetURL:      opts.TargetURL,
			TargetDir:      targetDir,
			DefaultTimeout: opts.DefaultTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize local oracle proxy: %w", err)
		}
	}

	report := &VerificationReport{
		RunID:        manifest.RunID,
		IssueID:      strings.TrimSpace(opts.IssueID),
		ManifestPath: manifestPath,
		Transport:    transportName,
		Passed:       true,
		Total:        len(selectedTests),
		Diagnostics:  make([]CaseDiagnostic, 0, len(selectedTests)),
	}

	for _, tc := range selectedTests {
		req := oracle.RunCaseRequest{
			TestID:       tc.ID,
			CandidateCmd: candidateCmd,
			CandidateEnv: opts.CandidateEnv,
		}
		if len(candidateCmd) == 1 && (strings.HasPrefix(candidateCmd[0], "http://") || strings.HasPrefix(candidateCmd[0], "https://")) {
			req.CandidateEndpointOrCmd = candidateCmd[0]
		}

		var resp oracle.RunCaseResponse
		var runErr error
		if oracleClient != nil {
			resp, runErr = oracleClient.RunCase(ctx, req)
		} else {
			resp, runErr = localProxy.RunCase(ctx, req)
		}

		if runErr != nil {
			diag := CaseDiagnostic{
				TestID:      tc.ID,
				FeatureID:   tc.FeatureID,
				OracleMode:  tc.OracleMode,
				Passed:      false,
				DiffSummary: []string{fmt.Sprintf("%s: %v", tc.ID, runErr)},
				Error:       runErr.Error(),
			}
			report.Diagnostics = append(report.Diagnostics, diag)
			report.Failed++
			report.Passed = false
			continue
		}

		// Ensure candidate and expected stdout pass through canonical normalizers consistently.
		normActual, normErr := oracle.ApplyNormalizers(resp.NormalizedActual.Stdout, tc.Normalizers, manifest.Normalizers, nil)
		if normErr == nil {
			resp.NormalizedActual.Stdout = normActual
		}
		normExpected, normErr := oracle.ApplyNormalizers(resp.NormalizedExpected.Stdout, tc.Normalizers, manifest.Normalizers, nil)
		if normErr == nil {
			resp.NormalizedExpected.Stdout = normExpected
		}

		diag := CaseDiagnostic{
			TestID:             tc.ID,
			FeatureID:          tc.FeatureID,
			OracleMode:         resp.OracleMode,
			Passed:             resp.Passed,
			DiffSummary:        nonNilStrings(resp.DiffSummary),
			ExpectedExitCode:   resp.NormalizedExpected.ExitCode,
			ActualExitCode:     resp.NormalizedActual.ExitCode,
			NormalizedExpected: resp.NormalizedExpected.Stdout,
			NormalizedActual:   resp.NormalizedActual.Stdout,
			DurationMS:         resp.NormalizedActual.DurationMS,
			Metrics:            resp.Metrics,
		}
		report.Diagnostics = append(report.Diagnostics, diag)
		if resp.Passed {
			report.PassedCount++
		} else {
			report.Failed++
			report.Passed = false
		}
	}

	return report, nil
}

func resolveCandidateCommand(cmdSlice []string, raw string) []string {
	if len(cmdSlice) > 0 {
		out := make([]string, 0, len(cmdSlice))
		for _, tok := range cmdSlice {
			if t := strings.TrimSpace(tok); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	// If raw points directly to an existing executable file (even with spaces in path), keep it intact.
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		return []string{trimmed}
	}
	return strings.Fields(trimmed)
}

func resolveManifestPath(ws *firewall.Workspace, explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		return filepath.Abs(p)
	}
	if ws == nil {
		return "", errors.New("manifest_path or initialized workspace is required")
	}
	promoted := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
	if _, err := os.Stat(promoted); err == nil {
		return promoted, nil
	}
	sanitized := filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema)
	if _, err := os.Stat(sanitized); err == nil {
		return sanitized, nil
	}
	return "", fmt.Errorf("conformance-manifest.v1.json not found in %s or %s", ws.RoomBSpecsDir(), ws.SanitizedBundleDir())
}

func selectConformanceTests(manifest schemas.ConformanceManifest, opts VerifyOptions) ([]schemas.ConformanceTest, error) {
	byID := make(map[string]schemas.ConformanceTest, len(manifest.Tests))
	for _, tc := range manifest.Tests {
		byID[tc.ID] = tc
	}

	var issueTestIDs []string
	if issueID := strings.TrimSpace(opts.IssueID); issueID != "" {
		issuesDir := strings.TrimSpace(opts.IssuesDir)
		if issuesDir == "" {
			if opts.Workspace == nil {
				return nil, errors.New("workspace or issues_dir is required when filtering by issue_id")
			}
			issuesDir = opts.Workspace.RoomBIssuesDir()
		}
		issPath := filepath.Join(issuesDir, issueID+".json")
		raw, err := os.ReadFile(issPath)
		if err != nil {
			return nil, fmt.Errorf("read issue %s: %w", issueID, err)
		}
		var iss schemas.Issue
		if err := json.Unmarshal(raw, &iss); err != nil {
			return nil, fmt.Errorf("parse issue %s: %w", issueID, err)
		}
		issueTestIDs = iss.ConformanceTestIDs
	}

	var explicitIDs []string
	for _, id := range opts.TestIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" && !slices.Contains(explicitIDs, trimmed) {
			explicitIDs = append(explicitIDs, trimmed)
		}
	}

	var wantedIDs []string
	switch {
	case len(issueTestIDs) > 0 && len(explicitIDs) > 0:
		for _, id := range explicitIDs {
			if slices.Contains(issueTestIDs, id) {
				wantedIDs = append(wantedIDs, id)
			}
		}
	case len(explicitIDs) > 0:
		wantedIDs = explicitIDs
	case strings.TrimSpace(opts.IssueID) != "":
		wantedIDs = issueTestIDs
	default:
		out := make([]schemas.ConformanceTest, 0, len(manifest.Tests))
		for _, tc := range manifest.Tests {
			// Skip non-executable metadata-only format/library records that lack CLI args or HTTP paths.
			if tc.Runner == "format" || tc.Runner == "library" {
				if _, hasArgs := tc.Input["args"]; !hasArgs {
					continue
				}
			}
			out = append(out, tc)
		}
		return out, nil
	}

	selected := make([]schemas.ConformanceTest, 0, len(wantedIDs))
	for _, id := range wantedIDs {
		tc, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("%w: %q", oracle.ErrUnknownTestCase, id)
		}
		if tc.Runner == "format" || tc.Runner == "library" {
			if _, hasArgs := tc.Input["args"]; !hasArgs {
				continue
			}
		}
		selected = append(selected, tc)
	}
	return selected, nil
}

type oracleHTTPClient struct {
	endpoint string
	client   *http.Client
}

func newOracleHTTPClient(baseURL string, timeout time.Duration) *oracleHTTPClient {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "http://" + u
	}
	if !strings.HasSuffix(u, "/v1/oracle/run-case") {
		u += "/v1/oracle/run-case"
	}
	return &oracleHTTPClient{
		endpoint: u,
		client:   &http.Client{Timeout: timeout},
	}
}

func newOracleUnixClient(socketPath string, timeout time.Duration) *oracleHTTPClient {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	sock := strings.TrimPrefix(strings.TrimSpace(socketPath), "unix://")
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sock)
		},
	}
	return &oracleHTTPClient{
		endpoint: "http://oracle/v1/oracle/run-case",
		client:   &http.Client{Transport: tr, Timeout: timeout},
	}
}

func (c *oracleHTTPClient) RunCase(ctx context.Context, req oracle.RunCaseRequest) (oracle.RunCaseResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return oracle.RunCaseResponse{}, fmt.Errorf("marshal oracle request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return oracle.RunCaseResponse{}, fmt.Errorf("build oracle request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	httpResp, err := c.client.Do(httpReq)
	if err != nil {
		return oracle.RunCaseResponse{}, fmt.Errorf("oracle proxy request failed: %w", err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(httpResp.Body, 4<<20))
	if err != nil {
		return oracle.RunCaseResponse{}, fmt.Errorf("read oracle proxy response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		var errPayload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(respBytes, &errPayload) == nil && errPayload.Error != "" {
			return oracle.RunCaseResponse{}, fmt.Errorf("oracle proxy (%d): %s", httpResp.StatusCode, errPayload.Error)
		}
		return oracle.RunCaseResponse{}, fmt.Errorf("oracle proxy returned HTTP %d: %s", httpResp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var out oracle.RunCaseResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return oracle.RunCaseResponse{}, fmt.Errorf("decode oracle proxy response: %w", err)
	}
	return out, nil
}
