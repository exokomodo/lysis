// Command lysis provides the CLI, clean-room firewall, oracle proxy, and MCP helpers for Lysis.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	version = "0.1.0-dev"
	commit  = "none"
)

type versionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	GoVersion string `json:"go_version"`
}

type doctorReport struct {
	Status          string                     `json:"status"`
	Version         string                     `json:"version"`
	GoVersion       string                     `json:"go_version"`
	AdapterProtocol string                     `json:"adapter_protocol"`
	EmbeddedSchemas int                        `json:"embedded_schemas"`
	SchemaNames     []string                   `json:"schema_names"`
	Organon         adapters.ToolProbeResult   `json:"organon"`
	ExternalTools   []adapters.ToolProbeResult `json:"external_tools"`
}

type initOutput struct {
	Root                 string                `json:"root"`
	RunID                string                `json:"run_id"`
	Mode                 schemas.OperatingMode `json:"mode"`
	IsSyntheticBenchmark bool                  `json:"is_synthetic_benchmark"`
	ManifestPath         string                `json:"manifest_path"`
	LedgerPath           string                `json:"ledger_path"`
}

type auditOutput struct {
	Report     *firewall.ContaminationReport `json:"report"`
	Promoted   bool                          `json:"promoted"`
	Promotion  *firewall.PromoteResult       `json:"promotion,omitempty"`
	LedgerSeq  int                           `json:"ledger_seq"`
	HeadSHA256 string                        `json:"head_sha256"`
}

type verifyAuditOutput struct {
	Status     string `json:"status"`
	File       string `json:"file"`
	Entries    int    `json:"entries"`
	HeadSHA256 string `json:"head_sha256"`
}

var plannedCommandMilestones = map[string]string{
	"run":            "M2",
	"analyze":        "M2-M4",
	"scaffold":       "M2",
	"compile-issues": "M2-M4",
	"verify":         "M3",
	"mcp":            "M3",
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithLookup(args, stdout, stderr, nil)
}

func runWithLookup(args []string, stdout, stderr io.Writer, lookup adapters.LookupFunc) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr, lookup)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "oracle-serve":
		return runOracleServe(context.Background(), args[1:], stdout, stderr)
	case "verify-audit":
		return runVerifyAudit(args[1:], stdout, stderr)
	default:
		if milestone, planned := plannedCommandMilestones[args[0]]; planned {
			_, _ = fmt.Fprintf(
				stderr,
				"lysis %q is scheduled for %s (see exokomodo/workspace Design 0003)\n",
				args[0],
				milestone,
			)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	info := versionInfo{
		Version:   version,
		Commit:    commit,
		GoVersion: runtime.Version(),
	}
	if *asJSON {
		return writeJSON(stdout, stderr, info)
	}

	_, _ = fmt.Fprintf(stdout, "lysis %s (%s, %s)\n", info.Version, info.Commit, info.GoVersion)
	return 0
}

func runDoctor(args []string, stdout, stderr io.Writer, lookup adapters.LookupFunc) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit diagnostics as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	loaded, err := schemas.LoadAll()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "doctor error: load embedded schemas: %v\n", err)
		return 1
	}

	env := adapters.ProbeEnvironmentWith(lookup)
	report := doctorReport{
		Status:          "ok",
		Version:         version,
		GoVersion:       runtime.Version(),
		AdapterProtocol: adapters.ProtocolVersion,
		EmbeddedSchemas: len(loaded),
		SchemaNames:     schemas.Names(),
		Organon:         env.Organon,
		ExternalTools:   env.ExternalTools,
	}
	if *asJSON {
		return writeJSON(stdout, stderr, report)
	}

	_, _ = fmt.Fprintf(stdout, "status:           %s\n", report.Status)
	_, _ = fmt.Fprintf(stdout, "version:          %s (%s)\n", report.Version, report.GoVersion)
	_, _ = fmt.Fprintf(stdout, "adapter_protocol: %s\n", report.AdapterProtocol)
	_, _ = fmt.Fprintf(stdout, "embedded_schemas: %d\n", report.EmbeddedSchemas)
	_, _ = fmt.Fprintf(stdout, "organon:          %s\n", formatToolStatus(report.Organon))
	_, _ = fmt.Fprintln(stdout, "external_tools:")
	for _, tool := range report.ExternalTools {
		_, _ = fmt.Fprintf(stdout, "  %-12s %s\n", tool.Name+":", formatToolStatus(tool))
	}
	return 0
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "workspace root directory (defaults to positional arg or current directory)")
	mode := fs.String("mode", string(schemas.ModeCleanRoom), "operating mode: clean-room (default) or standard")
	runID := fs.String("run-id", "", "explicit run identifier")
	target := fs.String("target", "", "target path or reference")
	synthetic := fs.Bool("synthetic-benchmark", false, "mark workspace as a synthetic benchmark (required for --auto-approve-clean-audit)")
	trademarks := fs.String("trademarks", "", "comma-separated proprietary trademark terms to flag")
	asJSON := fs.Bool("json", false, "emit initialization metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if root == "" {
		if fs.NArg() > 0 {
			root = fs.Arg(0)
		} else {
			root = "."
		}
	}

	scannerCfg := firewall.DefaultScannerConfig()
	if strings.TrimSpace(*trademarks) != "" {
		for _, term := range strings.Split(*trademarks, ",") {
			if trimmed := strings.TrimSpace(term); trimmed != "" {
				scannerCfg.TrademarkTerms = append(scannerCfg.TrademarkTerms, trimmed)
			}
		}
	}

	ws, err := firewall.InitWorkspace(root, firewall.InitOptions{
		RunID:                *runID,
		Mode:                 schemas.OperatingMode(*mode),
		TargetRef:            *target,
		IsSyntheticBenchmark: *synthetic,
		Scanner:              scannerCfg,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}

	out := initOutput{
		Root:                 ws.Root,
		RunID:                ws.Config.RunID,
		Mode:                 ws.Config.Mode,
		IsSyntheticBenchmark: ws.Config.IsSyntheticBenchmark,
		ManifestPath:         ws.ConfigPath(),
		LedgerPath:           ws.ProvenanceLedgerPath(),
	}
	if *asJSON {
		return writeJSON(stdout, stderr, out)
	}

	_, _ = fmt.Fprintf(stdout, "initialized lysis workspace at %s\n", out.Root)
	_, _ = fmt.Fprintf(stdout, "  run_id:                 %s\n", out.RunID)
	_, _ = fmt.Fprintf(stdout, "  mode:                   %s\n", out.Mode)
	_, _ = fmt.Fprintf(stdout, "  is_synthetic_benchmark: %v\n", out.IsSyntheticBenchmark)
	_, _ = fmt.Fprintf(stdout, "  ledger:                 %s\n", out.LedgerPath)
	return 0
}

func runAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	promote := fs.Bool("promote", false, "promote clean artifacts to room-b/specs/ when audit passes")
	approver := fs.String("approver", "", "explicit human approver recorded for clean promotion")
	autoApprove := fs.Bool("auto-approve-clean-audit", false, "auto-approve promotion strictly for synthetic benchmarks (is_synthetic_benchmark: true) with 0 errors")
	asJSON := fs.Bool("json", false, "emit contamination report and audit result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if fs.NArg() > 0 && root == "." {
		root = fs.Arg(0)
	}

	ws, err := firewall.LoadWorkspace(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit error: %v\n", err)
		return 1
	}

	report, auditEntry, err := firewall.RunAudit(ws)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit error: %v\n", err)
		return 1
	}

	out := auditOutput{
		Report:     report,
		LedgerSeq:  auditEntry.Seq,
		HeadSHA256: auditEntry.EntrySHA256,
	}

	wantPromote := *promote || *autoApprove || strings.TrimSpace(*approver) != ""
	var promoteErr error
	if wantPromote {
		res, err := firewall.PromoteCleanBundle(ws, firewall.PromoteOptions{
			Approver:              *approver,
			AutoApproveCleanAudit: *autoApprove,
			Report:                report,
		})
		if err != nil {
			promoteErr = err
		} else {
			out.Promoted = true
			out.Promotion = res
			out.LedgerSeq = res.AuditEntry.Seq
			out.HeadSHA256 = res.AuditEntry.EntrySHA256
		}
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, out); code != 0 {
			return code
		}
	} else {
		printAuditText(stdout, out)
	}

	if !report.Passed {
		_, _ = fmt.Fprintf(stderr, "audit failed: %d error(s), %d warning(s)\n", report.Errors, report.Warnings)
		return 1
	}
	if promoteErr != nil {
		_, _ = fmt.Fprintf(stderr, "promotion error: %v\n", promoteErr)
		return 1
	}
	return 0
}

func printAuditText(w io.Writer, out auditOutput) {
	status := "PASSED"
	if !out.Report.Passed {
		status = "FAILED"
	}
	_, _ = fmt.Fprintf(
		w,
		"firewall_audit: %s (errors=%d warnings=%d max_ngram=%d max_jaccard=%.2f files=%d)\n",
		status,
		out.Report.Errors,
		out.Report.Warnings,
		out.Report.MaxNgramOverlap,
		out.Report.MaxJaccard,
		len(out.Report.FilesScanned),
	)
	for _, f := range out.Report.Findings {
		loc := f.File
		if f.JSONPointer != "" {
			loc += "#" + f.JSONPointer
		} else if f.Line > 0 {
			loc += fmt.Sprintf(":%d", f.Line)
		}
		_, _ = fmt.Fprintf(w, "  [%s] stage=%d (%s) %s %s: %s\n", f.Severity, f.Stage, f.StageName, f.RuleID, loc, f.Message)
	}
	if out.Promoted && out.Promotion != nil {
		_, _ = fmt.Fprintf(w, "promoted %d artifact(s) to room-b/specs/ (approver=%s)\n", len(out.Promotion.PromotedArtifacts), out.Promotion.Approver)
	}
}

func runVerifyAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	file := fs.String("file", "", "explicit path to provenance-audit.v1.jsonl")
	asJSON := fs.Bool("json", false, "emit verification result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ledgerPath := strings.TrimSpace(*file)
	if ledgerPath == "" {
		root := strings.TrimSpace(*dir)
		if fs.NArg() > 0 && root == "." {
			root = fs.Arg(0)
		}
		ledgerPath = filepath.Join(root, firewall.FirewallDirName, firewall.ProvenanceLedgerFilename)
	}

	entries, err := firewall.VerifyChain(ledgerPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "verify-audit failed: %v\n", err)
		return 1
	}

	head := entries[len(entries)-1].EntrySHA256
	out := verifyAuditOutput{
		Status:     "ok",
		File:       ledgerPath,
		Entries:    len(entries),
		HeadSHA256: head,
	}
	if *asJSON {
		return writeJSON(stdout, stderr, out)
	}
	_, _ = fmt.Fprintf(stdout, "provenance chain verified: %d entries (head=%s)\n", out.Entries, out.HeadSHA256)
	return 0
}

func runOracleServe(parentCtx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("oracle-serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	manifestPath := fs.String("manifest", "", "explicit path to conformance-manifest.v1.json")
	targetCmd := fs.String("target-cmd", "", "target command executed in live_oracle_proxy mode")
	listenAddr := fs.String("listen", "127.0.0.1:8787", "listen address (host:port or unix:///path/to/oracle.sock)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mPath := strings.TrimSpace(*manifestPath)
	var targetDir string
	if mPath == "" {
		ws, err := firewall.LoadWorkspace(*dir)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "oracle-serve error: %v\n", err)
			return 1
		}
		targetDir = ws.RoomATargetDir()
		candidate := filepath.Join(ws.RoomBSpecsDir(), schemas.ConformanceManifestSchema)
		if _, err := os.Stat(candidate); err == nil {
			mPath = candidate
		} else {
			mPath = filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema)
		}
	}

	proxy, err := oracle.NewProxy(oracle.ProxyConfig{
		ManifestPath: mPath,
		TargetCmd:    strings.Fields(strings.TrimSpace(*targetCmd)),
		TargetDir:    targetDir,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "oracle-serve error: %v\n", err)
		return 1
	}

	srv, err := oracle.NewServer(proxy)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "oracle-serve error: %v\n", err)
		return 1
	}

	boundAddr, err := srv.Listen(*listenAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "oracle-serve listen error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "oracle proxy listening on %s (tests=%d target_configured=%v)\n", boundAddr.String(), proxy.TestCount(), proxy.TargetConfigured())

	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve()
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			_, _ = fmt.Fprintf(stderr, "oracle-serve shutdown error: %v\n", err)
			return 1
		}
		return 0
	case err := <-errCh:
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "oracle-serve error: %v\n", err)
			return 1
		}
		return 0
	}
}

func formatToolStatus(t adapters.ToolProbeResult) string {
	if !t.Available {
		return "not found"
	}
	return fmt.Sprintf("available (%s -> %s)", t.MatchedBinary, t.Path)
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintf(stderr, "encode json: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Lysis — AI reverse-engineering, clean-room analysis, and re-implementation toolkit built on Organon.")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  lysis <command> [flags]")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Commands (M0-M1):")
	_, _ = fmt.Fprintln(w, "  version         Print binary version and Go runtime metadata (--json)")
	_, _ = fmt.Fprintln(w, "  doctor          Probe Organon, external RE tools, and embedded v1 schemas (--json)")
	_, _ = fmt.Fprintln(w, "  init            Initialize an isolated Room A / Firewall / Room B workspace")
	_, _ = fmt.Fprintln(w, "  audit           Run the 5-stage Contamination Scanner and promote clean artifacts")
	_, _ = fmt.Fprintln(w, "  verify-audit    Verify the SHA-256 hash chain of provenance-audit.v1.jsonl")
	_, _ = fmt.Fprintln(w, "  oracle-serve    Start the isolated Black-Box Oracle Proxy server (HTTP or Unix socket)")
	_, _ = fmt.Fprintln(w, "  help            Show this help message")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Planned Commands (M2-M4):")
	_, _ = fmt.Fprintln(w, "  run             Compile and submit a 5-stage Organon REA work graph (M2)")
	_, _ = fmt.Fprintln(w, "  analyze         Execute Stage 1-2 surface discovery and analyzer adapters (M2-M4)")
	_, _ = fmt.Fprintln(w, "  scaffold        Scaffold a clean-room target repo via exokomodo/templates (M2)")
	_, _ = fmt.Fprintln(w, "  compile-issues  Compile promoted specs into local Room B issues and graph_expand payloads (M2-M4)")
	_, _ = fmt.Fprintln(w, "  verify          Run differential conformance verification against golden fixtures or Oracle Proxy (M3)")
	_, _ = fmt.Fprintln(w, "  mcp             Start the thin Lysis MCP helper server (M3)")
}
