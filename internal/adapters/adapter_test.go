package adapters

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/exokomodo/lysis/internal/schemas"
)

const helperEnvKey = "GO_WANT_LYSIS_ADAPTER_HELPER"

func TestHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnvKey)
	if mode == "" {
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		os.Exit(2)
	}

	var req ProtocolRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		os.Exit(3)
	}

	var resp ProtocolResponse
	switch mode {
	case "ok":
		resp = handleHelperOK(req)
	case "bad-protocol":
		resp = ProtocolResponse{
			Protocol: "lysis-adapter.v0",
			OK:       true,
		}
	case "error":
		resp = ProtocolResponse{
			Protocol: ProtocolVersion,
			OK:       false,
			Error:    "simulated adapter failure",
		}
	default:
		os.Exit(4)
	}

	out, err := json.Marshal(resp)
	if err != nil {
		os.Exit(5)
	}
	_, _ = fmt.Fprintln(os.Stdout, string(out))
	os.Exit(0)
}

func handleHelperOK(req ProtocolRequest) ProtocolResponse {
	resp := ProtocolResponse{
		Protocol: ProtocolVersion,
		OK:       true,
	}
	switch req.Op {
	case "probe":
		resp.Capabilities = &AdapterCapabilities{
			Name:        "mock-cli-adapter",
			Protocol:    ProtocolVersion,
			Available:   true,
			TargetKinds: []TargetKind{schemas.TargetCLITUI},
			Tools:       []string{"mock-cli"},
		}
	case "discover":
		targetPath := ""
		if req.Target != nil {
			targetPath = req.Target.Path
		}
		resp.SurfaceFragment = &SurfaceFragment{
			Adapter:     "mock-cli-adapter",
			TargetKinds: []TargetKind{schemas.TargetCLITUI},
			Surfaces: []SurfaceEntry{
				{
					ID:      "cli:--help",
					Kind:    "cli_flag",
					Name:    "--help",
					Details: map[string]any{"target": targetPath, "workdir": req.Workdir},
				},
			},
		}
	case "analyze":
		surfaceCount := 0
		if req.Surfaces != nil {
			surfaceCount = len(req.Surfaces.Surfaces)
		}
		resp.AnalysisFragment = &AnalysisFragment{
			Adapter: "mock-cli-adapter",
			Features: []schemas.Feature{
				{
					ID:                 "FEAT-0001",
					Slug:               "help-output",
					Title:              "Prints CLI usage text",
					Category:           "cli",
					SurfaceRefs:        []string{"cli:--help"},
					EvidenceKinds:      []string{"dynamic_cli_probe"},
					Confidence:         0.99,
					ParityDecision:     "must-have",
					Dependencies:       []string{},
					ConformanceTestIDs: []string{"CONF-0001"},
				},
			},
			Metadata: map[string]any{"surface_count": surfaceCount},
		}
	default:
		resp.OK = false
		resp.Error = "unsupported op: " + req.Op
	}
	return resp
}

func newHelperAdapter(t *testing.T, mode string) *SubprocessAdapter {
	t.Helper()
	return NewSubprocessAdapter(
		"mock-cli-adapter",
		os.Args[0],
		[]string{"-test.run=^TestHelperProcess$"},
		[]TargetKind{schemas.TargetCLITUI},
		helperEnvKey+"="+mode,
	)
}

func TestSubprocessAdapterRoundTrip(t *testing.T) {
	ctx := context.Background()
	var adapter AnalyzerAdapter = newHelperAdapter(t, "ok")

	if adapter.Name() != "mock-cli-adapter" {
		t.Fatalf("Name() = %q, want mock-cli-adapter", adapter.Name())
	}
	if kinds := adapter.SupportedTargetKinds(); len(kinds) != 1 || kinds[0] != schemas.TargetCLITUI {
		t.Fatalf("SupportedTargetKinds() = %v, want [%s]", kinds, schemas.TargetCLITUI)
	}

	caps, err := adapter.ProbeCapabilities(ctx)
	if err != nil {
		t.Fatalf("ProbeCapabilities failed: %v", err)
	}
	if !caps.Available || caps.Protocol != ProtocolVersion || len(caps.Tools) != 1 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	workdir := t.TempDir()
	target := TargetRef{Kind: schemas.TargetCLITUI, Path: "/bin/example"}
	discovered, err := adapter.Discover(ctx, target, workdir)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(discovered.Surfaces) != 1 || discovered.Surfaces[0].ID != "cli:--help" {
		t.Fatalf("unexpected SurfaceFragment: %+v", discovered)
	}

	inventory := SurfaceInventory{
		TargetKinds: discovered.TargetKinds,
		Surfaces:    discovered.Surfaces,
	}
	analysis, err := adapter.Analyze(ctx, target, inventory, workdir)
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if len(analysis.Features) != 1 || analysis.Features[0].ID != "FEAT-0001" {
		t.Fatalf("unexpected AnalysisFragment: %+v", analysis)
	}
}

func TestSubprocessAdapterErrorCases(t *testing.T) {
	ctx := context.Background()

	badProto := newHelperAdapter(t, "bad-protocol")
	if _, err := badProto.ProbeCapabilities(ctx); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("bad-protocol error = %v, want ErrProtocolMismatch", err)
	}

	failing := newHelperAdapter(t, "error")
	if _, err := failing.ProbeCapabilities(ctx); !errors.Is(err, ErrAdapterFailed) {
		t.Fatalf("error mode error = %v, want ErrAdapterFailed", err)
	}
}

func TestProbeEnvironmentWith(t *testing.T) {
	found := map[string]string{
		"organon":         "/usr/local/bin/organon",
		"analyzeHeadless": "/opt/ghidra/support/analyzeHeadless",
		"rizin":           "/usr/local/bin/rizin",
		"python3":         "/usr/bin/python3",
	}

	caps := ProbeEnvironmentWith(func(file string) (string, error) {
		if p, ok := found[file]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	})

	if !caps.Organon.Available || caps.Organon.Path != "/usr/local/bin/organon" {
		t.Fatalf("unexpected Organon probe result: %+v", caps.Organon)
	}
	if len(caps.ExternalTools) != 6 {
		t.Fatalf("len(ExternalTools) = %d, want 6", len(caps.ExternalTools))
	}

	byName := make(map[string]ToolProbeResult, len(caps.ExternalTools))
	for _, tool := range caps.ExternalTools {
		byName[tool.Name] = tool
	}

	if !byName["ghidra"].Available || byName["ghidra"].MatchedBinary != "analyzeHeadless" {
		t.Errorf("unexpected ghidra probe: %+v", byName["ghidra"])
	}
	if !byName["radare2"].Available || byName["radare2"].MatchedBinary != "rizin" {
		t.Errorf("unexpected radare2 probe: %+v", byName["radare2"])
	}
	if !byName["python3"].Available {
		t.Errorf("expected python3 to be available: %+v", byName["python3"])
	}
	for _, missing := range []string{"playwright", "mitmproxy", "wasm-tools"} {
		if byName[missing].Available {
			t.Errorf("expected %s to be unavailable, got %+v", missing, byName[missing])
		}
	}
}
