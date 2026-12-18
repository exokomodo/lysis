package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/exokomodo/lysis/internal/compiler"
	"github.com/exokomodo/lysis/internal/firewall"
	lysismcp "github.com/exokomodo/lysis/internal/mcp"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/exokomodo/lysis/internal/verify"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpErrorEnvelope struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details,omitempty"`
	} `json:"error"`
}

func connectStdioClient(t *testing.T, srv *lysismcp.Server) *sdkmcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.ServeStdio(ctx, c2sR, s2cW)
	}()

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "lysis-test-stdio", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &sdkmcp.IOTransport{
		Reader: s2cR,
		Writer: c2sW,
	}, nil)
	if err != nil {
		cancel()
		t.Fatalf("connect stdio MCP client: %v", err)
	}

	t.Cleanup(func() {
		_ = session.Close()
		_ = c2sW.Close()
		_ = s2cR.Close()
		cancel()
		<-srvErrCh
	})
	return session
}

func connectStreamableHTTPClient(t *testing.T, srv *lysismcp.Server) *sdkmcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(srv.HTTPHandler())
	t.Cleanup(ts.Close)

	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "lysis-test-http", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &sdkmcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp",
	}, nil)
	if err != nil {
		t.Fatalf("connect streamable HTTP MCP client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func extractText(t *testing.T, res *sdkmcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		t.Fatalf("empty CallToolResult.Content")
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected *TextContent, got %T", res.Content[0])
	}
	return tc.Text
}

func callToolJSON[T any](t *testing.T, session *sdkmcp.ClientSession, name string, args map[string]any) T {
	t.Helper()
	res, err := session.CallTool(t.Context(), &sdkmcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) protocol error: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("CallTool(%s) returned IsError=true: %s", name, extractText(t, res))
	}
	raw := extractText(t, res)
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("CallTool(%s) decode %q: %v", name, raw, err)
	}
	return out
}

func callToolExpectError(t *testing.T, session *sdkmcp.ClientSession, name string, args map[string]any, wantCode string) mcpErrorEnvelope {
	t.Helper()
	res, err := session.CallTool(t.Context(), &sdkmcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) protocol error (expected IsError=true): %v", name, err)
	}
	if !res.IsError {
		t.Fatalf("CallTool(%s) expected IsError=true, got success: %s", name, extractText(t, res))
	}
	raw := extractText(t, res)
	var env mcpErrorEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("CallTool(%s) decode error JSON %q: %v", name, raw, err)
	}
	if wantCode != "" && env.Error.Code != wantCode {
		t.Fatalf("CallTool(%s) error code = %q, want %q (message=%q)", name, env.Error.Code, wantCode, env.Error.Message)
	}
	return env
}

func ensureTemplatesFixture(t *testing.T) string {
	t.Helper()
	if dir, err := scaffolder.ResolveTemplatesDir(""); err == nil {
		return dir
	}
	dir := t.TempDir()
	makefile := `.PHONY: new
new:
	@if [ -e "$(DEST)" ]; then echo "DEST exists" >&2; exit 1; fi
	@mkdir -p "$(DEST)"
	@cp -a "$(LANG)/." "$(DEST)/"
`
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o644); err != nil {
		t.Fatal(err)
	}
	goDir := filepath.Join(dir, "golang")
	if err := os.MkdirAll(filepath.Join(goDir, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module github.com/exokomodo/sample\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func buildTinyEchoBinary(t *testing.T, dir string) string {
	t.Helper()
	srcDir := filepath.Join(dir, "echo-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/tinyecho\n\ngo 1.25.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main
import ("fmt"; "os"; "strings")
func main() {
	fmt.Println(strings.Join(os.Args[1:], " "))
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "tinyecho")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	cmd.Dir = srcDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build tinyecho: %v\n%s", err, string(out))
	}
	return bin
}

func setupMCPTestWorkspace(t *testing.T) (*firewall.Workspace, string) {
	t.Helper()
	wsDir := filepath.Join(t.TempDir(), "mcp-ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID:                "lysis-mcp-test",
		IsSyntheticBenchmark: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	inv := schemas.FeatureInventory{
		SchemaVersion: schemas.VersionFeatureInventory,
		RunID:         ws.Config.RunID,
		TargetClassification: schemas.TargetClassification{
			PrimaryKind:      schemas.TargetCLITUI,
			SecondaryKinds:   []schemas.TargetKind{},
			ObservedSurfaces: map[string]int{"cli_commands": 1},
		},
		Features: []schemas.Feature{
			{
				ID:                 "FEAT-0001",
				Slug:               "echo-message",
				Title:              "Echo CLI arguments cleanly",
				Category:           "cli",
				SurfaceRefs:        []string{"cli:echo"},
				EvidenceKinds:      []string{"dynamic_cli_probe"},
				Confidence:         0.99,
				ParityDecision:     "must-have",
				Dependencies:       []string{},
				ConformanceTestIDs: []string{"CONF-0001"},
			},
		},
	}
	spec := schemas.BehavioralSpec{
		SchemaVersion:      schemas.VersionBehavioralSpec,
		RunID:              ws.Config.RunID,
		CleanRoomSanitized: true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{
			{Name: "cmd_echo", Value: "echo", Justification: "CLI subcommand"},
		},
		DataSchemas:   map[string]map[string]any{},
		StateMachines: []schemas.StateMachine{},
		Interfaces: []schemas.InterfaceSpec{
			{
				ID:         "IF-CLI-ECHO",
				Kind:       "cli_subcommand",
				Command:    "echo",
				ExitCodes:  map[string]string{"0": "success"},
				Invariants: []string{"Writes space-joined arguments to stdout"},
			},
		},
		UserJourneys: []schemas.UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "Operator",
				Trigger:         "Runs echo with greeting",
				ExpectedOutcome: "Prints greeting to stdout and exits 0",
			},
		},
	}
	conf := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                ws.Config.RunID,
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers:          map[string]schemas.Normalizer{},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"hello", "world"}, "env": map[string]any{}},
				Expected:    map[string]any{"exit_code": 0, "stdout": "hello world\n", "stderr_empty": true},
				Normalizers: []string{},
				TimeoutMS:   5000,
			},
			{
				ID:          "CONF-0002",
				FeatureID:   "FEAT-0001",
				Priority:    "optional",
				OracleMode:  "live_oracle_proxy",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"live", "check"}, "env": map[string]any{}},
				Expected:    map[string]any{},
				Normalizers: []string{},
				TimeoutMS:   5000,
			},
		},
	}

	writeJSON := func(path string, v any) {
		b, mErr := json.MarshalIndent(v, "", "  ")
		if mErr != nil {
			t.Fatal(mErr)
		}
		if wErr := os.WriteFile(path, append(b, '\n'), 0o644); wErr != nil {
			t.Fatal(wErr)
		}
	}
	writeJSON(filepath.Join(ws.SanitizedBundleDir(), schemas.FeatureInventorySchema), inv)
	writeJSON(filepath.Join(ws.SanitizedBundleDir(), schemas.BehavioralSpecSchema), spec)
	writeJSON(filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema), conf)

	report, _, err := firewall.RunAudit(ws)
	if err != nil || !report.Passed {
		t.Fatalf("seed audit failed: err=%v report=%+v", err, report)
	}
	if _, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
		AutoApproveCleanAudit: true,
		Report:                report,
	}); err != nil {
		t.Fatalf("promote seed bundle: %v", err)
	}
	if _, err := compiler.Compile(ws, compiler.Options{Language: "golang"}); err != nil {
		t.Fatalf("compile seed issues: %v", err)
	}

	bin := buildTinyEchoBinary(t, t.TempDir())
	return ws, bin
}

func TestMCPGoldenJSONRPCStdioAndStreamableHTTPAll5Tools(t *testing.T) {
	templatesDir := ensureTemplatesFixture(t)

	for _, transportName := range []string{"stdio", "streamable_http"} {
		t.Run(transportName, func(t *testing.T) {
			ws, echoBin := setupMCPTestWorkspace(t)

			// Start a live Black-Box Oracle Proxy to test lysis_oracle_diff over HTTP too.
			mPath := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
			proxy, err := oracle.NewProxy(oracle.ProxyConfig{
				ManifestPath: mPath,
				TargetCmd:    []string{echoBin},
			})
			if err != nil {
				t.Fatal(err)
			}
			oracleSrv, err := oracle.NewServer(proxy)
			if err != nil {
				t.Fatal(err)
			}
			oracleAddr, err := oracleSrv.Listen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = oracleSrv.Serve() }()
			t.Cleanup(func() { _ = oracleSrv.Shutdown(t.Context()) })

			fakeLookup := func(file string) (string, error) {
				if file == "organon" {
					return "/usr/local/bin/organon", nil
				}
				return "", errors.New("not found")
			}

			srv := lysismcp.New(lysismcp.Options{
				Version:          "0.1.0-test",
				DefaultWorkspace: ws.Root,
				TemplatesDir:     templatesDir,
				Lookup:           fakeLookup,
			})

			var session *sdkmcp.ClientSession
			if transportName == "stdio" {
				session = connectStdioClient(t, srv)
			} else {
				session = connectStreamableHTTPClient(t, srv)
			}

			// 1. tools/list must advertise exact 5 Design 0003 §4.3 helper tools.
			listResp, err := session.ListTools(t.Context(), &sdkmcp.ListToolsParams{})
			if err != nil {
				t.Fatalf("ListTools: %v", err)
			}
			gotTools := make([]string, 0, len(listResp.Tools))
			for _, tool := range listResp.Tools {
				gotTools = append(gotTools, tool.Name)
			}
			slices.Sort(gotTools)
			wantTools := []string{
				"lysis_adapter_probe",
				"lysis_contamination_scan",
				"lysis_issue_query",
				"lysis_oracle_diff",
				"lysis_scaffold_target",
			}
			if !slices.Equal(gotTools, wantTools) {
				t.Fatalf("tools/list = %v, want %v", gotTools, wantTools)
			}

			// 2. Tool 1: lysis_adapter_probe
			probeOut := callToolJSON[map[string]any](t, session, "lysis_adapter_probe", map[string]any{})
			if probeOut["protocol_version"] != "lysis-adapter.v1" {
				t.Fatalf("unexpected protocol_version: %+v", probeOut)
			}
			builtins, ok := probeOut["builtin_adapters"].([]any)
			if !ok || len(builtins) < 2 {
				t.Fatalf("expected >= 2 builtin_adapters, got %+v", probeOut["builtin_adapters"])
			}

			// 3. Tool 2: lysis_contamination_scan
			scanOut := callToolJSON[struct {
				Scope  string                       `json:"scope"`
				Report firewall.ContaminationReport `json:"report"`
			}](t, session, "lysis_contamination_scan", map[string]any{
				"workspace":     ws.Root,
				"record_ledger": true,
			})
			if scanOut.Scope != "sanitized_bundle" || !scanOut.Report.Passed || scanOut.Report.Errors != 0 {
				t.Fatalf("unexpected contamination scan result: %+v", scanOut)
			}

			// 4. Tool 3: lysis_oracle_diff (via live Black-Box Oracle Proxy over HTTP)
			diffOut := callToolJSON[verify.VerificationReport](t, session, "lysis_oracle_diff", map[string]any{
				"workspace":     ws.Root,
				"candidate_cmd": []string{echoBin},
				"oracle_url":    "http://" + oracleAddr.String(),
				"test_ids":      []string{"CONF-0001", "CONF-0002"},
			})
			if !diffOut.Passed || diffOut.Total != 2 || diffOut.Failed != 0 {
				t.Fatalf("unexpected oracle diff result: %+v", diffOut)
			}

			// 5. Tool 4: lysis_scaffold_target
			scaffoldOut := callToolJSON[scaffolder.Result](t, session, "lysis_scaffold_target", map[string]any{
				"workspace": ws.Root,
				"language":  "golang",
				"name":      "clean-echo",
				"with_cuj":  true,
			})
			if scaffoldOut.Language != "golang" || scaffoldOut.CommitSHA == "" || len(scaffoldOut.GeneratedCUJs) == 0 {
				t.Fatalf("unexpected scaffold result: %+v", scaffoldOut)
			}

			// 6. Tool 5: lysis_issue_query (list, get, update status + github_sync)
			listIssuesOut := callToolJSON[struct {
				Count  int             `json:"count"`
				Issues []schemas.Issue `json:"issues"`
			}](t, session, "lysis_issue_query", map[string]any{
				"action": "list",
			})
			if listIssuesOut.Count != 1 || listIssuesOut.Issues[0].ID != "ISS-0001" {
				t.Fatalf("unexpected issue list: %+v", listIssuesOut)
			}

			updateOut := callToolJSON[struct {
				Updated bool          `json:"updated"`
				Issue   schemas.Issue `json:"issue"`
			}](t, session, "lysis_issue_query", map[string]any{
				"action":   "update",
				"issue_id": "ISS-0001",
				"status":   "in_progress",
				"github_sync": map[string]any{
					"repo":         "exokomodo/clean-echo",
					"issue_number": 7,
					"url":          "https://github.com/exokomodo/clean-echo/issues/7",
				},
			})
			if !updateOut.Updated || updateOut.Issue.Status != "in_progress" ||
				updateOut.Issue.GitHubSync == nil || updateOut.Issue.GitHubSync.IssueNumber == nil ||
				*updateOut.Issue.GitHubSync.IssueNumber != 7 {
				t.Fatalf("unexpected issue update result: %+v", updateOut)
			}

			getOut := callToolJSON[struct {
				Issue schemas.Issue `json:"issue"`
			}](t, session, "lysis_issue_query", map[string]any{
				"action":   "get",
				"issue_id": "ISS-0001",
			})
			if getOut.Issue.Status != "in_progress" {
				t.Fatalf("expected persisted status=in_progress, got %+v", getOut.Issue)
			}

			// 7. Domain & schema validation failure cases MUST return IsError: true with diagnostic JSON.
			callToolExpectError(t, session, "lysis_issue_query", map[string]any{
				"action":   "update",
				"issue_id": "ISS-0001",
				"status":   "not_a_valid_status",
			}, "SCHEMA_VALIDATION_FAILED")

			callToolExpectError(t, session, "lysis_scaffold_target", map[string]any{
				"language": "cobol",
				"name":     "bad-lang",
			}, "UNSUPPORTED_LANGUAGE")

			callToolExpectError(t, session, "lysis_oracle_diff", map[string]any{
				"candidate_cmd": []string{echoBin},
				"test_ids":      []string{"CONF-9999"},
			}, "ORACLE_DIFF_ERROR")

			callToolExpectError(t, session, "lysis_contamination_scan", map[string]any{
				"workspace": filepath.Join(t.TempDir(), "uninitialized"),
			}, "WORKSPACE_LOAD_ERROR")
		})
	}
}
