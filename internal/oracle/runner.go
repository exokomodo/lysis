package oracle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	// ErrUnknownTestCase is returned when a request references an unregistered test_id.
	ErrUnknownTestCase = errors.New("unknown conformance test case")
	// ErrTargetNotConfigured is returned when live_oracle_proxy runs without a target command.
	ErrTargetNotConfigured = errors.New("live oracle target command is not configured")
	// ErrCandidateRequired is returned when a run-case request omits candidate_cmd / candidate_endpoint_or_cmd.
	ErrCandidateRequired = errors.New("candidate command is required")
)

// ProxyConfig configures the isolated Black-Box Oracle Proxy.
type ProxyConfig struct {
	ManifestPath    string
	FixturesBaseDir string
	TargetCmd       []string
	TargetURL       string
	TargetDir       string
	DefaultTimeout  time.Duration
}

// RunCaseRequest is the JSON request payload for POST /v1/oracle/run-case.
type RunCaseRequest struct {
	TestID                 string            `json:"test_id"`
	CandidateCmd           []string          `json:"candidate_cmd,omitempty"`
	CandidateEndpointOrCmd string            `json:"candidate_endpoint_or_cmd,omitempty"`
	CandidateEnv           map[string]string `json:"candidate_env,omitempty"`
	Inputs                 map[string]any    `json:"inputs,omitempty"`
}

// CaseResult holds the normalized, scrubbed execution output for either expected or actual.
type CaseResult struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr,omitempty"`
	ErrorClass string `json:"error_class,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// RunCaseResponse is the scrubbed JSON response returned by POST /v1/oracle/run-case.
type RunCaseResponse struct {
	TestID             string         `json:"test_id"`
	OracleMode         string         `json:"oracle_mode"`
	Passed             bool           `json:"passed"`
	DiffSummary        []string       `json:"diff_summary"`
	NormalizedExpected CaseResult     `json:"normalized_expected"`
	NormalizedActual   CaseResult     `json:"normalized_actual"`
	Metrics            map[string]any `json:"metrics"`
}

// Proxy executes pre-registered conformance tests against golden fixtures or a sandboxed Room A target.
type Proxy struct {
	cfg            ProxyConfig
	manifest       schemas.ConformanceManifest
	testsByID      map[string]schemas.ConformanceTest
	forbiddenPaths []string
}

// NewProxy loads the conformance manifest and constructs an isolated Oracle Proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	if strings.TrimSpace(cfg.ManifestPath) == "" {
		return nil, errors.New("manifest path is required")
	}
	raw, err := os.ReadFile(cfg.ManifestPath)
	if err != nil {
		return nil, fmt.Errorf("read conformance manifest %s: %w", cfg.ManifestPath, err)
	}
	var manifest schemas.ConformanceManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse conformance manifest %s: %w", cfg.ManifestPath, err)
	}
	if cfg.FixturesBaseDir == "" {
		cfg.FixturesBaseDir = filepath.Dir(cfg.ManifestPath)
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = 5 * time.Second
	}

	testsByID := make(map[string]schemas.ConformanceTest, len(manifest.Tests))
	for _, tc := range manifest.Tests {
		testsByID[tc.ID] = tc
	}

	var forbidden []string
	if cfg.TargetDir != "" {
		forbidden = append(forbidden, cfg.TargetDir)
	}
	for _, tok := range cfg.TargetCmd {
		if strings.Contains(tok, string(os.PathSeparator)) {
			forbidden = append(forbidden, tok, filepath.Dir(tok))
		}
	}

	return &Proxy{
		cfg:            cfg,
		manifest:       manifest,
		testsByID:      testsByID,
		forbiddenPaths: forbidden,
	}, nil
}

// TestCount returns the number of pre-registered conformance cases loaded by the proxy.
func (p *Proxy) TestCount() int {
	return len(p.testsByID)
}

// TargetConfigured reports whether a live Room A target command or HTTP URL is configured.
func (p *Proxy) TargetConfigured() bool {
	return len(p.cfg.TargetCmd) > 0 || strings.TrimSpace(p.cfg.TargetURL) != ""
}

// RunCase executes a single pre-registered conformance case and returns a scrubbed differential result.
func (p *Proxy) RunCase(ctx context.Context, req RunCaseRequest) (RunCaseResponse, error) {
	tc, ok := p.testsByID[req.TestID]
	if !ok {
		return RunCaseResponse{}, fmt.Errorf("%w: %q", ErrUnknownTestCase, req.TestID)
	}

	timeout := p.cfg.DefaultTimeout
	if tc.TimeoutMS > 0 {
		timeout = time.Duration(tc.TimeoutMS) * time.Millisecond
	}

	if tc.Runner == "http" || (tc.Runner == "playwright" && resolveCandidateURL(req) != "") {
		return p.runHTTPCase(ctx, tc, req, timeout)
	}

	candidateCmd := resolveCandidateCmd(req)
	if len(candidateCmd) == 0 {
		return RunCaseResponse{}, ErrCandidateRequired
	}

	candOut, candWorkDir, err := p.executeCLI(ctx, candidateCmd, tc, req.CandidateEnv, timeout)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("execute candidate: %w", err)
	}
	defer func() { _ = os.RemoveAll(candWorkDir) }()

	normActualStdout, err := ApplyNormalizers(candOut.stdout, tc.Normalizers, p.manifest.Normalizers, []string{candWorkDir})
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize candidate stdout: %w", err)
	}
	normActualStderr, err := ApplyNormalizers(candOut.stderr, tc.Normalizers, p.manifest.Normalizers, []string{candWorkDir})
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize candidate stderr: %w", err)
	}
	actualErrClass := ""
	if candOut.exitCode != 0 {
		actualErrClass = fmt.Sprintf("CANDIDATE_NONZERO_EXIT(code=%d)", candOut.exitCode)
	}
	actual := CaseResult{
		ExitCode:   candOut.exitCode,
		Stdout:     normActualStdout,
		Stderr:     strings.TrimSpace(normActualStderr),
		ErrorClass: actualErrClass,
		DurationMS: candOut.duration.Milliseconds(),
	}

	switch tc.OracleMode {
	case "golden_fixture":
		return p.compareGoldenFixture(tc, actual)
	case "live_oracle_proxy":
		return p.compareLiveTarget(ctx, tc, actual, timeout)
	default:
		return RunCaseResponse{}, fmt.Errorf("unsupported oracle_mode %q", tc.OracleMode)
	}
}

func (p *Proxy) compareGoldenFixture(tc schemas.ConformanceTest, actual CaseResult) (RunCaseResponse, error) {
	expectedExit := intFromAny(tc.Expected["exit_code"])

	rawExpectedStdout := ""
	if fixtureRel, ok := tc.Expected["stdout_fixture"].(string); ok && fixtureRel != "" {
		b, err := os.ReadFile(filepath.Join(p.cfg.FixturesBaseDir, filepath.FromSlash(fixtureRel)))
		if err != nil {
			return RunCaseResponse{}, fmt.Errorf("read stdout_fixture %s: %w", fixtureRel, err)
		}
		rawExpectedStdout = string(b)
	} else if inline, ok := tc.Expected["stdout"].(string); ok {
		rawExpectedStdout = inline
	}

	normExpectedStdout, err := ApplyNormalizers(rawExpectedStdout, tc.Normalizers, p.manifest.Normalizers, nil)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize expected stdout: %w", err)
	}

	expectedStderr := ""
	if s, ok := tc.Expected["stderr_contains"].(string); ok {
		expectedStderr = s
	}

	expected := CaseResult{
		ExitCode: expectedExit,
		Stdout:   normExpectedStdout,
		Stderr:   expectedStderr,
	}

	var diffs []string
	if actual.ExitCode != expected.ExitCode {
		diffs = append(diffs, fmt.Sprintf("%s: exit_code expected %d got %d", tc.ID, expected.ExitCode, actual.ExitCode))
	}

	hasStdoutExpectation := false
	if _, ok := tc.Expected["stdout_fixture"]; ok {
		hasStdoutExpectation = true
	}
	if _, ok := tc.Expected["stdout"]; ok {
		hasStdoutExpectation = true
	}
	if hasStdoutExpectation && actual.Stdout != expected.Stdout {
		diffs = append(diffs, tc.ID+": normalized stdout mismatch")
	}

	if wantSHA, ok := tc.Expected["stdout_sha256"].(string); ok && wantSHA != "" {
		sum := sha256.Sum256([]byte(actual.Stdout))
		gotSHA := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotSHA, wantSHA) {
			diffs = append(diffs, fmt.Sprintf("%s: stdout_sha256 expected %s got %s", tc.ID, wantSHA, gotSHA))
		}
	}

	if empty, ok := tc.Expected["stderr_empty"].(bool); ok && empty && actual.Stderr != "" {
		diffs = append(diffs, tc.ID+": expected empty stderr, got non-empty stderr")
	}
	if expectedStderr != "" && !strings.Contains(actual.Stderr, expectedStderr) {
		diffs = append(diffs, fmt.Sprintf("%s: expected stderr to contain %q", tc.ID, expectedStderr))
	}

	return RunCaseResponse{
		TestID:             tc.ID,
		OracleMode:         tc.OracleMode,
		Passed:             len(diffs) == 0,
		DiffSummary:        nonNilSlice(diffs),
		NormalizedExpected: expected,
		NormalizedActual:   actual,
		Metrics: map[string]any{
			"candidate_duration_ms": actual.DurationMS,
			"normalizers_applied":   len(tc.Normalizers),
		},
	}, nil
}

func (p *Proxy) compareLiveTarget(ctx context.Context, tc schemas.ConformanceTest, actual CaseResult, timeout time.Duration) (RunCaseResponse, error) {
	if len(p.cfg.TargetCmd) == 0 {
		return RunCaseResponse{}, ErrTargetNotConfigured
	}

	targetOut, targetWorkDir, err := p.executeCLI(ctx, p.cfg.TargetCmd, tc, nil, timeout)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("execute sandboxed target: %w", err)
	}
	defer func() { _ = os.RemoveAll(targetWorkDir) }()

	forbidden := append([]string{targetWorkDir}, p.forbiddenPaths...)

	// Strictly scrub Room A target stdout and stderr BEFORE normalization or returning to Room B.
	scrubbedStdout := ScrubTargetOutput(targetOut.stdout, forbidden)
	normExpectedStdout, err := ApplyNormalizers(scrubbedStdout, tc.Normalizers, p.manifest.Normalizers, []string{targetWorkDir})
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize target stdout: %w", err)
	}

	scrubbedStderr, errClass := ScrubTargetStderr(targetOut.exitCode, targetOut.stderr, forbidden)
	stderrWasRedacted := errClass != "" && scrubbedStderr == errClass
	if !stderrWasRedacted && scrubbedStderr != "" {
		scrubbedStderr, err = ApplyNormalizers(scrubbedStderr, tc.Normalizers, p.manifest.Normalizers, []string{targetWorkDir})
		if err != nil {
			return RunCaseResponse{}, fmt.Errorf("normalize target stderr: %w", err)
		}
		scrubbedStderr = strings.TrimSpace(scrubbedStderr)
	}

	expected := CaseResult{
		ExitCode:   targetOut.exitCode,
		Stdout:     normExpectedStdout,
		Stderr:     scrubbedStderr,
		ErrorClass: errClass,
		DurationMS: targetOut.duration.Milliseconds(),
	}

	var diffs []string
	if actual.ExitCode != expected.ExitCode {
		diffs = append(diffs, fmt.Sprintf("%s: exit_code expected %d got %d", tc.ID, expected.ExitCode, actual.ExitCode))
	}
	if actual.Stdout != expected.Stdout {
		diffs = append(diffs, tc.ID+": normalized stdout mismatch")
	}
	// When target stderr was redacted into an opaque error class, compare exit code / non-empty error behavior
	// rather than leaking internal error text expectations to Room B.
	if !stderrWasRedacted && actual.Stderr != expected.Stderr {
		diffs = append(diffs, tc.ID+": normalized stderr mismatch")
	}

	return RunCaseResponse{
		TestID:             tc.ID,
		OracleMode:         tc.OracleMode,
		Passed:             len(diffs) == 0,
		DiffSummary:        nonNilSlice(diffs),
		NormalizedExpected: expected,
		NormalizedActual:   actual,
		Metrics: map[string]any{
			"target_duration_ms":    expected.DurationMS,
			"candidate_duration_ms": actual.DurationMS,
			"stderr_scrubbed":       stderrWasRedacted,
			"normalizers_applied":   len(tc.Normalizers),
		},
	}, nil
}

type execOutput struct {
	exitCode int
	stdout   string
	stderr   string
	duration time.Duration
}

func (p *Proxy) executeCLI(
	ctx context.Context,
	baseCmd []string,
	tc schemas.ConformanceTest,
	extraEnv map[string]string,
	timeout time.Duration,
) (execOutput, string, error) {
	workDir, err := os.MkdirTemp("", "lysis-oracle-*")
	if err != nil {
		return execOutput{}, "", fmt.Errorf("create temp workdir: %w", err)
	}

	env := buildCommandEnv(tc.Input["env"], extraEnv)
	setupSteps := stringMatrixFromAny(tc.Input["setup_steps"])
	for idx, stepArgs := range setupSteps {
		resolved := substitutePlaceholders(stepArgs, workDir, p.cfg.FixturesBaseDir)
		out, runErr := runSingleCommand(ctx, baseCmd, resolved, nil, workDir, env, timeout)
		if runErr != nil {
			_ = os.RemoveAll(workDir)
			return execOutput{}, "", fmt.Errorf("setup step %d failed: %w", idx, runErr)
		}
		if out.exitCode != 0 {
			_ = os.RemoveAll(workDir)
			return execOutput{}, "", fmt.Errorf("setup step %d exited with code %d", idx, out.exitCode)
		}
	}

	var stdinData []byte
	if s, ok := tc.Input["stdin"].(string); ok && s != "" {
		stdinData = []byte(s)
	} else if stdinFile, ok := tc.Input["stdin_file"].(string); ok && stdinFile != "" {
		b, readErr := os.ReadFile(filepath.Join(p.cfg.FixturesBaseDir, filepath.FromSlash(stdinFile)))
		if readErr != nil {
			_ = os.RemoveAll(workDir)
			return execOutput{}, "", fmt.Errorf("read stdin_file %s: %w", stdinFile, readErr)
		}
		stdinData = b
	}

	mainArgs := substitutePlaceholders(stringSliceFromAny(tc.Input["args"]), workDir, p.cfg.FixturesBaseDir)
	out, err := runSingleCommand(ctx, baseCmd, mainArgs, stdinData, workDir, env, timeout)
	if err != nil {
		_ = os.RemoveAll(workDir)
		return execOutput{}, "", err
	}
	return out, workDir, nil
}

func runSingleCommand(
	ctx context.Context,
	baseCmd []string,
	args []string,
	stdinData []byte,
	workDir string,
	env []string,
	timeout time.Duration,
) (execOutput, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fullArgs := make([]string, 0, len(baseCmd)-1+len(args))
	fullArgs = append(fullArgs, baseCmd[1:]...)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(runCtx, baseCmd[0], fullArgs...)
	cmd.Dir = workDir
	cmd.Env = env
	if len(stdinData) > 0 {
		cmd.Stdin = bytes.NewReader(stdinData)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return execOutput{}, fmt.Errorf("run command: %w", err)
		}
	}

	return execOutput{
		exitCode: exitCode,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		duration: elapsed,
	}, nil
}

func resolveCandidateCmd(req RunCaseRequest) []string {
	if len(req.CandidateCmd) > 0 {
		return req.CandidateCmd
	}
	return strings.Fields(strings.TrimSpace(req.CandidateEndpointOrCmd))
}

func substitutePlaceholders(args []string, workDir, fixturesDir string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		a = strings.ReplaceAll(a, "{WORKDIR}", workDir)
		a = strings.ReplaceAll(a, "{TMP}", workDir)
		a = strings.ReplaceAll(a, "{FIXTURES}", fixturesDir)
		out[i] = a
	}
	return out
}

func buildCommandEnv(rawInputEnv any, extraEnv map[string]string) []string {
	env := append([]string{}, os.Environ()...)
	if m, ok := rawInputEnv.(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok {
				env = append(env, k+"="+s)
			}
		}
	}
	for k, v := range extraEnv {
		env = append(env, k+"="+v)
	}
	return env
}

func stringSliceFromAny(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func stringMatrixFromAny(v any) [][]string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([][]string, 0, len(raw))
	for _, row := range raw {
		out = append(out, stringSliceFromAny(row))
	}
	return out
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// --- HTTP Conformance Runner (golden_fixture & live_oracle_proxy) ---

type httpExecOutput struct {
	statusCode int
	mediaType  string
	body       string
	duration   time.Duration
}

func (p *Proxy) runHTTPCase(ctx context.Context, tc schemas.ConformanceTest, req RunCaseRequest, timeout time.Duration) (RunCaseResponse, error) {
	candBaseURL := resolveCandidateURL(req)
	if candBaseURL == "" {
		return RunCaseResponse{}, ErrCandidateRequired
	}

	candOut, err := p.executeHTTPTest(ctx, candBaseURL, tc, timeout)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("execute HTTP candidate: %w", err)
	}

	normActualBody, err := ApplyNormalizers(candOut.body, tc.Normalizers, p.manifest.Normalizers, nil)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize HTTP candidate body: %w", err)
	}

	actualErrClass := ""
	if candOut.statusCode >= 400 {
		actualErrClass = fmt.Sprintf("CANDIDATE_HTTP_STATUS(%d)", candOut.statusCode)
	}
	actual := CaseResult{
		ExitCode:   candOut.statusCode,
		Stdout:     normActualBody,
		Stderr:     candOut.mediaType,
		ErrorClass: actualErrClass,
		DurationMS: candOut.duration.Milliseconds(),
	}

	switch tc.OracleMode {
	case "golden_fixture":
		return p.compareHTTPGoldenFixture(tc, actual)
	case "live_oracle_proxy":
		return p.compareHTTPLiveTarget(ctx, tc, actual, timeout)
	default:
		return RunCaseResponse{}, fmt.Errorf("unsupported oracle_mode %q", tc.OracleMode)
	}
}

func (p *Proxy) compareHTTPGoldenFixture(tc schemas.ConformanceTest, actual CaseResult) (RunCaseResponse, error) {
	expectedStatus := http.StatusOK
	if v, ok := tc.Expected["status_code"]; ok {
		expectedStatus = intFromAny(v)
	} else if v, ok := tc.Expected["exit_code"]; ok {
		expectedStatus = intFromAny(v)
	}

	expectedMediaType := ""
	if ct, ok := tc.Expected["content_type"].(string); ok {
		expectedMediaType = normalizeHTTPMediaType(ct)
	}

	rawExpectedBody := ""
	hasBodyExpectation := false
	switch {
	case isNonEmptyString(tc.Expected["body_fixture"]):
		rel, _ := tc.Expected["body_fixture"].(string)
		b, err := os.ReadFile(filepath.Join(p.cfg.FixturesBaseDir, filepath.FromSlash(rel)))
		if err != nil {
			return RunCaseResponse{}, fmt.Errorf("read body_fixture %s: %w", rel, err)
		}
		rawExpectedBody = string(b)
		hasBodyExpectation = true
	case isNonEmptyString(tc.Expected["stdout_fixture"]):
		rel, _ := tc.Expected["stdout_fixture"].(string)
		b, err := os.ReadFile(filepath.Join(p.cfg.FixturesBaseDir, filepath.FromSlash(rel)))
		if err != nil {
			return RunCaseResponse{}, fmt.Errorf("read stdout_fixture %s: %w", rel, err)
		}
		rawExpectedBody = string(b)
		hasBodyExpectation = true
	case tc.Expected["body"] != nil:
		if s, ok := tc.Expected["body"].(string); ok {
			rawExpectedBody = s
		} else if b, err := json.Marshal(tc.Expected["body"]); err == nil {
			rawExpectedBody = string(b)
		}
		hasBodyExpectation = true
	case tc.Expected["stdout"] != nil:
		if s, ok := tc.Expected["stdout"].(string); ok {
			rawExpectedBody = s
			hasBodyExpectation = true
		}
	}

	normExpectedBody := ""
	if hasBodyExpectation {
		var err error
		normExpectedBody, err = ApplyNormalizers(rawExpectedBody, tc.Normalizers, p.manifest.Normalizers, nil)
		if err != nil {
			return RunCaseResponse{}, fmt.Errorf("normalize expected HTTP body: %w", err)
		}
	}

	expected := CaseResult{
		ExitCode: expectedStatus,
		Stdout:   normExpectedBody,
		Stderr:   expectedMediaType,
	}

	var diffs []string
	if actual.ExitCode != expected.ExitCode {
		diffs = append(diffs, fmt.Sprintf("%s: status_code expected %d got %d", tc.ID, expected.ExitCode, actual.ExitCode))
	}
	if expectedMediaType != "" && actual.Stderr != expectedMediaType {
		diffs = append(diffs, fmt.Sprintf("%s: content_type expected %q got %q", tc.ID, expectedMediaType, actual.Stderr))
	}
	if hasBodyExpectation && actual.Stdout != expected.Stdout {
		diffs = append(diffs, tc.ID+": normalized HTTP body mismatch")
	}

	for _, shaKey := range []string{"body_sha256", "stdout_sha256"} {
		if wantSHA, ok := tc.Expected[shaKey].(string); ok && wantSHA != "" {
			sum := sha256.Sum256([]byte(actual.Stdout))
			gotSHA := hex.EncodeToString(sum[:])
			if !strings.EqualFold(gotSHA, wantSHA) {
				diffs = append(diffs, fmt.Sprintf("%s: %s expected %s got %s", tc.ID, shaKey, wantSHA, gotSHA))
			}
		}
	}

	if sub, ok := tc.Expected["body_contains"].(string); ok && sub != "" {
		if !strings.Contains(actual.Stdout, sub) {
			diffs = append(diffs, fmt.Sprintf("%s: expected HTTP body to contain %q", tc.ID, sub))
		}
	}

	if reqKeys := stringSliceFromAny(tc.Expected["json_keys"]); len(reqKeys) > 0 {
		var obj map[string]any
		if err := json.Unmarshal([]byte(actual.Stdout), &obj); err != nil {
			diffs = append(diffs, tc.ID+": expected JSON object response body")
		} else {
			for _, k := range reqKeys {
				if _, exists := obj[k]; !exists {
					diffs = append(diffs, fmt.Sprintf("%s: missing expected JSON key %q", tc.ID, k))
				}
			}
		}
	}

	return RunCaseResponse{
		TestID:             tc.ID,
		OracleMode:         tc.OracleMode,
		Passed:             len(diffs) == 0,
		DiffSummary:        nonNilSlice(diffs),
		NormalizedExpected: expected,
		NormalizedActual:   actual,
		Metrics: map[string]any{
			"candidate_duration_ms": actual.DurationMS,
			"normalizers_applied":   len(tc.Normalizers),
			"runner":                "http",
		},
	}, nil
}

func (p *Proxy) compareHTTPLiveTarget(ctx context.Context, tc schemas.ConformanceTest, actual CaseResult, timeout time.Duration) (RunCaseResponse, error) {
	targetBaseURL := p.resolveTargetURL()
	if targetBaseURL == "" {
		return RunCaseResponse{}, ErrTargetNotConfigured
	}

	targetOut, err := p.executeHTTPTest(ctx, targetBaseURL, tc, timeout)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("execute sandboxed HTTP target: %w", err)
	}

	scrubbedBody := ScrubTargetOutput(targetOut.body, p.forbiddenPaths)
	normExpectedBody, err := ApplyNormalizers(scrubbedBody, tc.Normalizers, p.manifest.Normalizers, nil)
	if err != nil {
		return RunCaseResponse{}, fmt.Errorf("normalize HTTP target body: %w", err)
	}

	errClass := ""
	if targetOut.statusCode >= 400 {
		errClass = fmt.Sprintf("TARGET_HTTP_STATUS(%d)", targetOut.statusCode)
	}
	expected := CaseResult{
		ExitCode:   targetOut.statusCode,
		Stdout:     normExpectedBody,
		Stderr:     targetOut.mediaType,
		ErrorClass: errClass,
		DurationMS: targetOut.duration.Milliseconds(),
	}

	var diffs []string
	if actual.ExitCode != expected.ExitCode {
		diffs = append(diffs, fmt.Sprintf("%s: status_code expected %d got %d", tc.ID, expected.ExitCode, actual.ExitCode))
	}
	if expected.Stderr != "" && actual.Stderr != "" && actual.Stderr != expected.Stderr {
		diffs = append(diffs, fmt.Sprintf("%s: content_type expected %q got %q", tc.ID, expected.Stderr, actual.Stderr))
	}
	if actual.Stdout != expected.Stdout {
		diffs = append(diffs, tc.ID+": normalized HTTP body mismatch")
	}

	return RunCaseResponse{
		TestID:             tc.ID,
		OracleMode:         tc.OracleMode,
		Passed:             len(diffs) == 0,
		DiffSummary:        nonNilSlice(diffs),
		NormalizedExpected: expected,
		NormalizedActual:   actual,
		Metrics: map[string]any{
			"target_duration_ms":    expected.DurationMS,
			"candidate_duration_ms": actual.DurationMS,
			"normalizers_applied":   len(tc.Normalizers),
			"runner":                "http",
		},
	}, nil
}

func (p *Proxy) executeHTTPTest(ctx context.Context, baseURL string, tc schemas.ConformanceTest, timeout time.Duration) (httpExecOutput, error) {
	client := &http.Client{Timeout: timeout}

	if rawSetup, ok := tc.Input["setup_requests"].([]any); ok {
		for idx, item := range rawSetup {
			stepMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, err := doSingleHTTPRequest(ctx, client, baseURL, stepMap); err != nil {
				return httpExecOutput{}, fmt.Errorf("setup request %d failed: %w", idx, err)
			}
		}
	}

	return doSingleHTTPRequest(ctx, client, baseURL, tc.Input)
}

func doSingleHTTPRequest(ctx context.Context, client *http.Client, baseURL string, spec map[string]any) (httpExecOutput, error) {
	parsedBase, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return httpExecOutput{}, fmt.Errorf("parse base URL %q: %w", baseURL, err)
	}

	method := http.MethodGet
	if m, ok := spec["method"].(string); ok && strings.TrimSpace(m) != "" {
		method = strings.ToUpper(strings.TrimSpace(m))
	}
	reqPath := "/"
	if p, ok := spec["path"].(string); ok && strings.TrimSpace(p) != "" {
		reqPath = strings.TrimSpace(p)
	}
	parsedPath, err := url.Parse(reqPath)
	if err != nil {
		return httpExecOutput{}, fmt.Errorf("parse request path %q: %w", reqPath, err)
	}
	targetURL := parsedBase.ResolveReference(parsedPath)

	if qMap, ok := spec["query"].(map[string]any); ok && len(qMap) > 0 {
		q := targetURL.Query()
		for k, v := range qMap {
			q.Set(k, fmt.Sprint(v))
		}
		targetURL.RawQuery = q.Encode()
	} else if qStr, ok := spec["query"].(string); ok && strings.TrimSpace(qStr) != "" {
		targetURL.RawQuery = strings.TrimPrefix(strings.TrimSpace(qStr), "?")
	}

	var bodyReader io.Reader
	autoJSON := false
	if rawBody, exists := spec["body"]; exists && rawBody != nil {
		switch b := rawBody.(type) {
		case string:
			bodyReader = strings.NewReader(b)
		default:
			encoded, encErr := json.Marshal(b)
			if encErr != nil {
				return httpExecOutput{}, fmt.Errorf("marshal request body: %w", encErr)
			}
			bodyReader = bytes.NewReader(encoded)
			autoJSON = true
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		return httpExecOutput{}, fmt.Errorf("build HTTP request: %w", err)
	}
	if autoJSON {
		req.Header.Set("Content-Type", "application/json")
	}
	if hdrMap, ok := spec["headers"].(map[string]any); ok {
		for k, v := range hdrMap {
			req.Header.Set(k, fmt.Sprint(v))
		}
	}

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return httpExecOutput{}, fmt.Errorf("HTTP %s %s failed: %w", method, targetURL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return httpExecOutput{}, fmt.Errorf("read HTTP response body: %w", err)
	}

	return httpExecOutput{
		statusCode: resp.StatusCode,
		mediaType:  normalizeHTTPMediaType(resp.Header.Get("Content-Type")),
		body:       string(respBytes),
		duration:   elapsed,
	}, nil
}

func (p *Proxy) resolveTargetURL() string {
	if u := strings.TrimSpace(p.cfg.TargetURL); isHTTPURL(u) {
		return u
	}
	if len(p.cfg.TargetCmd) == 1 && isHTTPURL(p.cfg.TargetCmd[0]) {
		return strings.TrimSpace(p.cfg.TargetCmd[0])
	}
	return ""
}

func resolveCandidateURL(req RunCaseRequest) string {
	if u := strings.TrimSpace(req.CandidateEndpointOrCmd); isHTTPURL(u) {
		return u
	}
	if len(req.CandidateCmd) == 1 && isHTTPURL(req.CandidateCmd[0]) {
		return strings.TrimSpace(req.CandidateCmd[0])
	}
	return ""
}

func isHTTPURL(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func normalizeHTTPMediaType(ct string) string {
	trimmed := strings.TrimSpace(strings.ToLower(ct))
	if semi := strings.IndexByte(trimmed, ';'); semi >= 0 {
		trimmed = strings.TrimSpace(trimmed[:semi])
	}
	return trimmed
}

func isNonEmptyString(v any) bool {
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}
