package adapters

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Sentinel errors returned by the lysis-adapter.v1 subprocess runner.
var (
	ErrProtocolMismatch = errors.New("adapter protocol mismatch")
	ErrAdapterFailed    = errors.New("adapter returned error")
	ErrEmptyResponse    = errors.New("adapter produced empty stdout response")
)

// ProtocolRequest is the single-line JSON request written to a subprocess adapter's stdin.
type ProtocolRequest struct {
	Protocol string            `json:"protocol"`
	Op       string            `json:"op"`
	Target   *TargetRef        `json:"target,omitempty"`
	Surfaces *SurfaceInventory `json:"surfaces,omitempty"`
	Workdir  string            `json:"workdir,omitempty"`
}

// ProtocolResponse is the single-line JSON response read from a subprocess adapter's stdout.
type ProtocolResponse struct {
	Protocol         string               `json:"protocol"`
	OK               bool                 `json:"ok"`
	Error            string               `json:"error,omitempty"`
	Capabilities     *AdapterCapabilities `json:"capabilities,omitempty"`
	SurfaceFragment  *SurfaceFragment     `json:"surface_fragment,omitempty"`
	AnalysisFragment *AnalysisFragment    `json:"analysis_fragment,omitempty"`
}

// SubprocessAdapter invokes an external RE adapter over the lysis-adapter.v1 JSON-over-stdio protocol.
type SubprocessAdapter struct {
	name        string
	command     string
	args        []string
	targetKinds []TargetKind
	env         []string
}

// NewSubprocessAdapter constructs a SubprocessAdapter for an external executable or script.
func NewSubprocessAdapter(name, command string, args []string, targetKinds []TargetKind, env ...string) *SubprocessAdapter {
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	kindsCopy := make([]TargetKind, len(targetKinds))
	copy(kindsCopy, targetKinds)
	envCopy := make([]string, len(env))
	copy(envCopy, env)

	return &SubprocessAdapter{
		name:        name,
		command:     command,
		args:        argsCopy,
		targetKinds: kindsCopy,
		env:         envCopy,
	}
}

// Name returns the adapter identifier.
func (a *SubprocessAdapter) Name() string {
	return a.name
}

// SupportedTargetKinds returns a copy of the target kinds handled by this adapter.
func (a *SubprocessAdapter) SupportedTargetKinds() []TargetKind {
	out := make([]TargetKind, len(a.targetKinds))
	copy(out, a.targetKinds)
	return out
}

// ProbeCapabilities sends a "probe" request over stdio to query adapter capabilities.
func (a *SubprocessAdapter) ProbeCapabilities(ctx context.Context) (AdapterCapabilities, error) {
	resp, err := a.invoke(ctx, ProtocolRequest{
		Protocol: ProtocolVersion,
		Op:       "probe",
	})
	if err != nil {
		return AdapterCapabilities{}, err
	}
	if resp.Capabilities == nil {
		return AdapterCapabilities{}, fmt.Errorf("%w: probe response missing capabilities payload", ErrAdapterFailed)
	}
	caps := *resp.Capabilities
	if caps.Name == "" {
		caps.Name = a.name
	}
	if caps.Protocol == "" {
		caps.Protocol = resp.Protocol
	}
	return caps, nil
}

// Discover sends a "discover" request over stdio to enumerate target surfaces.
func (a *SubprocessAdapter) Discover(ctx context.Context, target TargetRef, workdir string) (SurfaceFragment, error) {
	resp, err := a.invoke(ctx, ProtocolRequest{
		Protocol: ProtocolVersion,
		Op:       "discover",
		Target:   &target,
		Workdir:  workdir,
	})
	if err != nil {
		return SurfaceFragment{}, err
	}
	if resp.SurfaceFragment == nil {
		return SurfaceFragment{}, fmt.Errorf("%w: discover response missing surface_fragment payload", ErrAdapterFailed)
	}
	frag := *resp.SurfaceFragment
	if frag.Adapter == "" {
		frag.Adapter = a.name
	}
	return frag, nil
}

// Analyze sends an "analyze" request over stdio to perform Stage 2 deep analysis.
func (a *SubprocessAdapter) Analyze(ctx context.Context, target TargetRef, surfaces SurfaceInventory, workdir string) (AnalysisFragment, error) {
	resp, err := a.invoke(ctx, ProtocolRequest{
		Protocol: ProtocolVersion,
		Op:       "analyze",
		Target:   &target,
		Surfaces: &surfaces,
		Workdir:  workdir,
	})
	if err != nil {
		return AnalysisFragment{}, err
	}
	if resp.AnalysisFragment == nil {
		return AnalysisFragment{}, fmt.Errorf("%w: analyze response missing analysis_fragment payload", ErrAdapterFailed)
	}
	frag := *resp.AnalysisFragment
	if frag.Adapter == "" {
		frag.Adapter = a.name
	}
	return frag, nil
}

func (a *SubprocessAdapter) invoke(ctx context.Context, req ProtocolRequest) (ProtocolResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return ProtocolResponse{}, fmt.Errorf("encode adapter request: %w", err)
	}
	payload = append(payload, '\n')

	cmd := exec.CommandContext(ctx, a.command, a.args...)
	if len(a.env) > 0 {
		cmd.Env = append(os.Environ(), a.env...)
	}
	cmd.Stdin = bytes.NewReader(payload)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return ProtocolResponse{}, fmt.Errorf("run adapter %q (%s): %w: %s", a.name, req.Op, err, errMsg)
		}
		return ProtocolResponse{}, fmt.Errorf("run adapter %q (%s): %w", a.name, req.Op, err)
	}

	line, ok := firstNonEmptyLine(&stdout)
	if !ok {
		return ProtocolResponse{}, fmt.Errorf("adapter %q (%s): %w", a.name, req.Op, ErrEmptyResponse)
	}

	var resp ProtocolResponse
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		return ProtocolResponse{}, fmt.Errorf("decode adapter %q (%s) response: %w", a.name, req.Op, err)
	}
	if resp.Protocol != ProtocolVersion {
		return ProtocolResponse{}, fmt.Errorf("%w: got %q, want %q", ErrProtocolMismatch, resp.Protocol, ProtocolVersion)
	}
	if !resp.OK {
		if resp.Error != "" {
			return ProtocolResponse{}, fmt.Errorf("%w: %s", ErrAdapterFailed, resp.Error)
		}
		return ProtocolResponse{}, fmt.Errorf("%w: ok=false", ErrAdapterFailed)
	}
	return resp, nil
}

func firstNonEmptyLine(buf *bytes.Buffer) (string, bool) {
	scanner := bufio.NewScanner(buf)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed != "" {
			return trimmed, true
		}
	}
	return "", false
}
