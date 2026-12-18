// Command lysis provides the CLI, clean-room firewall, oracle proxy, Organon blueprints,
// adapters, scaffolder, and spec-to-issue compiler for Lysis.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/exokomodo/lysis/internal/adapters"
	"github.com/exokomodo/lysis/internal/blueprints"
	"github.com/exokomodo/lysis/internal/compiler"
	"github.com/exokomodo/lysis/internal/firewall"
	lysismcp "github.com/exokomodo/lysis/internal/mcp"
	"github.com/exokomodo/lysis/internal/oracle"
	"github.com/exokomodo/lysis/internal/scaffolder"
	"github.com/exokomodo/lysis/internal/schemas"
	"github.com/exokomodo/lysis/internal/verify"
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

type analyzeOutput struct {
	RunID            string   `json:"run_id"`
	AdaptersRun      []string `json:"adapters_run"`
	Surfaces         int      `json:"surfaces"`
	Features         int      `json:"features"`
	Interfaces       int      `json:"interfaces"`
	ConformanceTests int      `json:"conformance_tests"`
	Ambiguities      []string `json:"ambiguities"`
	WrittenFiles     []string `json:"written_files"`
}

type runCommandOutput struct {
	DryRun        bool                            `json:"dry_run"`
	BlueprintPath string                          `json:"blueprint_path,omitempty"`
	Submitted     *blueprints.GraphSubmitResponse `json:"submitted,omitempty"`
	Blueprint     *blueprints.GraphSubmitRequest  `json:"blueprint,omitempty"`
}

type compileIssuesOutput struct {
	Result     *compiler.Result                  `json:"result"`
	GitHubSync *compiler.GitHubSyncResult        `json:"github_sync,omitempty"`
	Expanded   *blueprints.GraphMutationResponse `json:"expanded,omitempty"`
}

type verifyCommandOutput struct {
	Passed       bool                       `json:"passed"`
	Verification *verify.VerificationReport `json:"verification,omitempty"`
	Compliance   *verify.ComplianceReport   `json:"compliance,omitempty"`
}

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	for _, tok := range strings.Split(val, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			*m = append(*m, trimmed)
		}
	}
	return nil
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
	case "run":
		return runBlueprint(context.Background(), args[1:], stdout, stderr)
	case "analyze":
		return runAnalyze(context.Background(), args[1:], stdout, stderr)
	case "audit":
		return runAudit(args[1:], stdout, stderr)
	case "scaffold":
		return runScaffold(context.Background(), args[1:], stdout, stderr)
	case "compile-issues":
		return runCompileIssues(context.Background(), args[1:], stdout, stderr)
	case "verify":
		return runVerify(context.Background(), args[1:], stdout, stderr)
	case "oracle-serve":
		return runOracleServe(context.Background(), args[1:], stdout, stderr)
	case "mcp":
		return runMCP(context.Background(), args[1:], stdout, stderr, lookup)
	case "verify-audit":
		return runVerifyAudit(args[1:], stdout, stderr)
	default:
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

func runBlueprint(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	graphID := fs.String("graph-id", "", "explicit Organon graph_id")
	title := fs.String("title", "", "explicit Organon graph title")
	targetKindsRaw := fs.String("target-kinds", "", "comma-separated target kinds (e.g. cli_tui,file_format_protocol)")
	lang := fs.String("lang", "", "optional target implementation language hint")
	syncGH := fs.Bool("sync-github-issues", false, "enable optional Stage 4 GitHub issue sync")
	autoApprove := fs.Bool("auto-approve-clean-audit", false, "allow clean audit auto-approval for synthetic benchmark runs")
	organonBin := fs.String("organon-bin", "", "explicit path to organon binary")
	organonDB := fs.String("organon-db", "", "path to Organon SQLite database (defaults to <workspace>/organon.db)")
	dryRun := fs.Bool("dry-run", false, "emit compiled Organon graph_submit JSON without submitting")
	outPath := fs.String("out", "", "optional file path to write compiled blueprint JSON")
	asJSON := fs.Bool("json", false, "emit structured JSON result")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if fs.NArg() > 0 && root == "." {
		root = fs.Arg(0)
	}

	ws, err := firewall.LoadWorkspace(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run error: %v\n", err)
		return 1
	}

	var kinds []schemas.TargetKind
	for _, tok := range strings.Split(*targetKindsRaw, ",") {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			kinds = append(kinds, schemas.TargetKind(trimmed))
		}
	}

	bp, err := blueprints.BuildMasterBlueprint(ws, blueprints.BlueprintOptions{
		GraphID:               *graphID,
		Title:                 *title,
		TargetKinds:           kinds,
		TargetLanguage:        *lang,
		SyncGitHubIssues:      *syncGH,
		AutoApproveCleanAudit: *autoApprove,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run error: compile blueprint: %v\n", err)
		return 1
	}

	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrettyJSONFile(p, bp); err != nil {
			_, _ = fmt.Fprintf(stderr, "run error: write blueprint: %v\n", err)
			return 1
		}
	}

	if *dryRun {
		return writeJSON(stdout, stderr, bp)
	}

	dbPath := strings.TrimSpace(*organonDB)
	if dbPath == "" {
		dbPath = filepath.Join(ws.Root, "organon.db")
	}

	client, err := blueprints.NewOrganonClient(*organonBin, dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run error: locate organon binary (use --dry-run to emit JSON without Organon): %v\n", err)
		return 1
	}

	sub, err := client.GraphSubmit(ctx, bp)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run error: organon graph_submit: %v\n", err)
		return 1
	}

	if ws.Config.GraphID == "" {
		nextCfg := ws.Config
		nextCfg.GraphID = sub.GraphID
		_ = ws.UpdateConfig(nextCfg)
	}

	if *asJSON {
		return writeJSON(stdout, stderr, runCommandOutput{
			DryRun:        false,
			BlueprintPath: strings.TrimSpace(*outPath),
			Submitted:     sub,
		})
	}

	_, _ = fmt.Fprintf(stdout, "submitted Organon work graph %s\n", sub.GraphID)
	_, _ = fmt.Fprintf(stdout, "  run_id:      %s\n", sub.RunID)
	_, _ = fmt.Fprintf(stdout, "  revision:    %d\n", sub.Revision)
	_, _ = fmt.Fprintf(stdout, "  ready_nodes: %s\n", strings.Join(sub.ReadyNodes, ", "))
	_, _ = fmt.Fprintf(stdout, "  cycles:      %d\n", len(sub.CyclesDetected))
	if sub.VisualizerURL != "" {
		_, _ = fmt.Fprintf(stdout, "  visualizer:  %s\n", sub.VisualizerURL)
	}
	return 0
}

func runAnalyze(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	targetPath := fs.String("target", "", "target executable, artifact path, or HTTP URL (defaults to lysis.toml target_ref)")
	targetURL := fs.String("url", "", "live HTTP(S) target URL for web-cuj-playwright and protocol-net")
	targetKind := fs.String("target-kind", "", "optional explicit target kind override")
	corpusRaw := fs.String("corpus", "", "comma-separated file/directory paths for format-corpus or bytecode-bundle inspection")
	adaptersRaw := fs.String("adapters", "auto", "comma-separated adapters: auto, cli-probe, format-corpus, binary-static, bytecode-bundle, web-cuj-playwright, protocol-net")
	adaptersDir := fs.String("adapters-dir", "", "optional directory containing external lysis-adapter.v1 subprocess scripts/binaries")
	asJSON := fs.Bool("json", false, "emit analysis summary as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if fs.NArg() > 0 && root == "." {
		root = fs.Arg(0)
	}

	ws, err := firewall.LoadWorkspace(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "analyze error: %v\n", err)
		return 1
	}

	resolvedTarget := strings.TrimSpace(*targetPath)
	if resolvedTarget == "" {
		resolvedTarget = strings.TrimSpace(ws.Config.TargetRef)
	}
	resolvedURL := strings.TrimSpace(*targetURL)
	if resolvedURL == "" && (strings.HasPrefix(resolvedTarget, "http://") || strings.HasPrefix(resolvedTarget, "https://")) {
		resolvedURL = resolvedTarget
		resolvedTarget = ""
	}

	var corpusPaths []string
	for _, p := range strings.Split(*corpusRaw, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			corpusPaths = append(corpusPaths, trimmed)
		}
	}

	reg := adapters.NewDefaultRegistry()
	if strings.TrimSpace(*adaptersDir) != "" {
		if _, discErr := reg.DiscoverExternal(ctx, *adaptersDir); discErr != nil {
			_, _ = fmt.Fprintf(stderr, "analyze error: discover external adapters: %v\n", discErr)
			return 1
		}
	}

	baseRef := adapters.TargetRef{
		Kind: schemas.TargetKind(strings.TrimSpace(*targetKind)),
		Path: resolvedTarget,
		URL:  resolvedURL,
		Metadata: map[string]any{
			"corpus_paths": corpusPaths,
			"bundle_paths": corpusPaths,
			"har_paths":    corpusPaths,
		},
	}

	selectedNames := parseCSVLower(*adaptersRaw)
	autoMode := len(selectedNames) == 0 || slices.Contains(selectedNames, "auto")

	var chosen []adapters.AnalyzerAdapter
	if autoMode {
		chosen = reg.ForTarget(baseRef)
	} else {
		for _, name := range selectedNames {
			a, ok := reg.Get(name)
			if !ok {
				_, _ = fmt.Fprintf(stderr, "analyze error: unknown adapter %q (available: %s)\n", name, strings.Join(reg.Names(), ", "))
				return 1
			}
			chosen = append(chosen, a)
		}
	}

	if len(chosen) == 0 {
		_, _ = fmt.Fprintf(stderr, "analyze error: no applicable adapters selected (pass --target, --url, and/or --corpus)\n")
		return 1
	}

	var (
		inv         adapters.SurfaceInventory
		fragments   []adapters.AnalysisFragment
		adaptersRun []string
	)

	// Stage 1: Surface Discovery across selected adapters.
	for _, adapter := range chosen {
		ref := targetRefForAdapter(adapter.Name(), baseRef, corpusPaths)
		surf, discErr := adapter.Discover(ctx, ref, ws.RoomACapturesDir())
		if discErr != nil {
			_, _ = fmt.Fprintf(stderr, "analyze error (%s discover): %v\n", adapter.Name(), discErr)
			return 1
		}
		mergeSurfaceFragment(&inv, surf)
		_ = writePrettyJSONFile(filepath.Join(ws.RoomAFragmentsDir(), adapter.Name()+".surface.json"), surf)
	}

	// Stage 2: Deep Analysis across selected adapters using the merged SurfaceInventory.
	for _, adapter := range chosen {
		ref := targetRefForAdapter(adapter.Name(), baseRef, corpusPaths)
		frag, anErr := adapter.Analyze(ctx, ref, inv, ws.RoomACapturesDir())
		if anErr != nil {
			_, _ = fmt.Fprintf(stderr, "analyze error (%s analyze): %v\n", adapter.Name(), anErr)
			return 1
		}
		fragments = append(fragments, frag)
		adaptersRun = append(adaptersRun, adapter.Name())
		_ = writePrettyJSONFile(filepath.Join(ws.RoomAFragmentsDir(), adapter.Name()+".analysis.json"), frag)
	}

	bundle, err := adapters.AssembleSanitizedBundle(ws, inv, fragments)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "analyze error: assemble sanitized bundle: %v\n", err)
		return 1
	}

	out := analyzeOutput{
		RunID:            ws.Config.RunID,
		AdaptersRun:      adaptersRun,
		Surfaces:         len(inv.Surfaces),
		Features:         len(bundle.FeatureInventory.Features),
		Interfaces:       len(bundle.BehavioralSpec.Interfaces),
		ConformanceTests: len(bundle.ConformanceManifest.Tests),
		Ambiguities:      bundle.Ambiguities,
		WrittenFiles:     bundle.WrittenFiles,
	}
	if *asJSON {
		return writeJSON(stdout, stderr, out)
	}

	_, _ = fmt.Fprintf(stdout, "stage 1-2 analysis complete for %s\n", out.RunID)
	_, _ = fmt.Fprintf(stdout, "  adapters:          %s\n", strings.Join(out.AdaptersRun, ", "))
	_, _ = fmt.Fprintf(stdout, "  surfaces:          %d\n", out.Surfaces)
	_, _ = fmt.Fprintf(stdout, "  features:          %d\n", out.Features)
	_, _ = fmt.Fprintf(stdout, "  interfaces:        %d\n", out.Interfaces)
	_, _ = fmt.Fprintf(stdout, "  conformance_tests: %d\n", out.ConformanceTests)
	_, _ = fmt.Fprintf(stdout, "  ambiguities:       %d\n", len(out.Ambiguities))
	return 0
}

func targetRefForAdapter(adapterName string, base adapters.TargetRef, corpusPaths []string) adapters.TargetRef {
	ref := base
	switch adapterName {
	case "cli-probe":
		if ref.Kind == "" {
			ref.Kind = schemas.TargetCLITUI
		}
	case "binary-static":
		if ref.Kind == "" {
			ref.Kind = schemas.TargetNativeBinary
		}
	case "format-corpus":
		ref.Kind = schemas.TargetFileFormatProtocol
		if len(corpusPaths) > 0 {
			ref.Path = ""
		}
	case "bytecode-bundle":
		ref.Kind = schemas.TargetBytecodeVM
		if len(corpusPaths) > 0 && ref.Path == "" {
			ref.Metadata = map[string]any{"bundle_paths": corpusPaths}
		}
	case "web-cuj-playwright":
		if ref.Kind == "" {
			ref.Kind = schemas.TargetWebAppAPI
		}
	case "protocol-net":
		if ref.Kind == "" {
			if ref.URL != "" {
				ref.Kind = schemas.TargetWebAppAPI
			} else {
				ref.Kind = schemas.TargetFileFormatProtocol
			}
		}
	}
	return ref
}

func runScaffold(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	lang := fs.String("lang", "", "approved target template language: c, golang, python, rust, typescript")
	name := fs.String("name", "", "target repository name (defaults to workspace run_id)")
	dest := fs.String("dest", "", "destination target repository directory (defaults to <workspace>/room-b/target-repo)")
	templatesDir := fs.String("templates-dir", "", "path to exokomodo/templates checkout")
	specsDir := fs.String("specs-dir", "", "path to promoted clean-room specs (defaults to <workspace>/room-b/specs)")
	withCUJ := fs.Bool("with-cuj", false, "emit cuj-design-compatible cuj/<slug>/ layout without Git submodules")
	force := fs.Bool("force", false, "overwrite non-empty destination directory")
	smokeCheck := fs.Bool("smoke-check", false, "run optional native build/test smoke check")
	asJSON := fs.Bool("json", false, "emit scaffold metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var ws *firewall.Workspace
	loaded, err := firewall.LoadWorkspace(strings.TrimSpace(*dir))
	if err == nil {
		ws = loaded
	} else if !errors.Is(err, firewall.ErrWorkspaceNotInitialized) || strings.TrimSpace(*dest) == "" {
		_, _ = fmt.Fprintf(stderr, "scaffold error: %v\n", err)
		return 1
	}

	res, err := scaffolder.Scaffold(ctx, ws, scaffolder.Options{
		Language:      *lang,
		Name:          *name,
		DestDir:       *dest,
		TemplatesDir:  *templatesDir,
		SpecsDir:      *specsDir,
		WithCUJ:       *withCUJ,
		Force:         *force,
		RunSmokeCheck: *smokeCheck,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "scaffold error: %v\n", err)
		return 1
	}

	if *asJSON {
		return writeJSON(stdout, stderr, res)
	}

	_, _ = fmt.Fprintf(stdout, "scaffolded %s repository %q at %s\n", res.Language, res.Name, res.DestDir)
	_, _ = fmt.Fprintf(stdout, "  commit_sha:     %s\n", res.CommitSHA)
	_, _ = fmt.Fprintf(stdout, "  copied_specs:   %d\n", len(res.CopiedSpecs))
	_, _ = fmt.Fprintf(stdout, "  generated_cujs: %d\n", len(res.GeneratedCUJs))
	_, _ = fmt.Fprintf(stdout, "  makefile_fixed: %v\n", res.MakefileFixed)
	return 0
}

func runCompileIssues(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compile-issues", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	specsDir := fs.String("specs-dir", "", "path to promoted Room B specs (defaults to <workspace>/room-b/specs)")
	outDir := fs.String("out-dir", "", "output directory for compiled issues (defaults to <workspace>/room-b/issues)")
	lang := fs.String("lang", "", "target language hint for owned_paths globs")
	organonRunID := fs.String("organon-run-id", "", "Organon run_id embedded in stage5-expand.json")
	parentNodeID := fs.String("parent-node-id", blueprints.DefaultStage4ExpandAnchor, "Organon parent_node_id anchor for stage5-expand.json")
	expectedRev := fs.Int("expected-revision", 0, "optional Organon expected_revision for stage5-expand.json")
	parityRaw := fs.String("parity", "", "comma-separated parity overrides (e.g. FEAT-0001=must-have,slug=drop)")
	syncGitHub := fs.Bool("sync-github", false, "opt-in: synchronize compiled local issues to target GitHub repository")
	githubRepo := fs.String("github-repo", "", "target GitHub repository (owner/repo) used when --sync-github is enabled")
	expand := fs.Bool("expand", false, "also submit stage5-expand.json to Organon via graph_expand")
	organonBin := fs.String("organon-bin", "", "explicit path to organon binary (for --expand)")
	organonDB := fs.String("organon-db", "", "path to Organon SQLite database (for --expand)")
	asJSON := fs.Bool("json", false, "emit compilation output as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if fs.NArg() > 0 && root == "." {
		root = fs.Arg(0)
	}

	var ws *firewall.Workspace
	loaded, err := firewall.LoadWorkspace(root)
	if err == nil {
		ws = loaded
	} else if !errors.Is(err, firewall.ErrWorkspaceNotInitialized) || strings.TrimSpace(*specsDir) == "" {
		_, _ = fmt.Fprintf(stderr, "compile-issues error: %v\n", err)
		return 1
	}

	overrides := make(map[string]string)
	for _, pair := range strings.Split(*parityRaw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			_, _ = fmt.Fprintf(stderr, "compile-issues error: invalid --parity entry %q (expected key=decision)\n", pair)
			return 2
		}
		overrides[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	var revPtr *int
	if *expectedRev > 0 {
		v := *expectedRev
		revPtr = &v
	}

	res, err := compiler.Compile(ws, compiler.Options{
		SpecsDir:         *specsDir,
		OutputDir:        *outDir,
		Language:         *lang,
		ParityOverrides:  overrides,
		OrganonRunID:     *organonRunID,
		ParentNodeID:     *parentNodeID,
		ExpectedRevision: revPtr,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "compile-issues error: %v\n", err)
		return 1
	}

	var ghSync *compiler.GitHubSyncResult
	if *syncGitHub {
		synced, syncErr := compiler.SyncGitHubIssues(ctx, res.OutputDir, compiler.GitHubSyncOptions{
			Repo: *githubRepo,
		})
		if syncErr != nil {
			_, _ = fmt.Fprintf(stderr, "compile-issues error: github sync: %v\n", syncErr)
			return 1
		}
		ghSync = synced
	}

	var expanded *blueprints.GraphMutationResponse
	if *expand {
		dbPath := strings.TrimSpace(*organonDB)
		if dbPath == "" && ws != nil {
			dbPath = filepath.Join(ws.Root, "organon.db")
		}
		client, err := blueprints.NewOrganonClient(*organonBin, dbPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "compile-issues error: locate organon binary: %v\n", err)
			return 1
		}
		mut, err := client.GraphExpand(ctx, res.Stage5Expand)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "compile-issues error: organon graph_expand: %v\n", err)
			return 1
		}
		expanded = mut
	}

	if *asJSON {
		return writeJSON(stdout, stderr, compileIssuesOutput{
			Result:     res,
			GitHubSync: ghSync,
			Expanded:   expanded,
		})
	}

	_, _ = fmt.Fprintf(stdout, "compiled %d validated issue(s) into %s\n", len(res.Issues), res.OutputDir)
	_, _ = fmt.Fprintf(stdout, "  index:         %s\n", res.IndexPath)
	_, _ = fmt.Fprintf(stdout, "  stage5_expand: %s\n", res.Stage5ExpandPath)
	if ghSync != nil {
		_, _ = fmt.Fprintf(stdout, "  github_sync:   repo=%s created=%d updated=%d\n", ghSync.Repo, ghSync.Created, ghSync.Updated)
	}
	if expanded != nil {
		_, _ = fmt.Fprintf(stdout, "  organon_expand: revision=%d added_nodes=%d\n", expanded.Revision, len(expanded.AddedNodes))
	}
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

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	candidate := fs.String("candidate", "", "candidate binary or command to verify against conformance-manifest.v1.json")
	issueID := fs.String("issue", "", "filter conformance tests by compiled issue ID (e.g. ISS-0001)")
	var testIDs multiStringFlag
	fs.Var(&testIDs, "test", "conformance test ID(s) to execute (comma-separated or repeatable)")
	oracleURL := fs.String("oracle-url", "", "Black-Box Oracle Proxy loopback HTTP URL (e.g. http://127.0.0.1:8787)")
	oracleSocket := fs.String("oracle-socket", "", "Black-Box Oracle Proxy Unix socket path")
	compliance := fs.Bool("compliance", false, "run final Stage 5 clean-room, MIT-0, CODEOWNERS, DCO, and provenance compliance audit")
	asJSON := fs.Bool("json", false, "emit structured JSON verification report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	root := strings.TrimSpace(*dir)
	if fs.NArg() > 0 && root == "." {
		root = fs.Arg(0)
	}

	ws, err := firewall.LoadWorkspace(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "verify error: %v\n", err)
		return 1
	}

	wantDiff := strings.TrimSpace(*candidate) != ""
	if !wantDiff && !*compliance {
		_, _ = fmt.Fprintln(stderr, "verify error: pass --candidate <cmd> and/or --compliance")
		return 2
	}

	out := verifyCommandOutput{Passed: true}

	if wantDiff {
		rep, vErr := verify.Verify(ctx, verify.VerifyOptions{
			Workspace:    ws,
			Candidate:    *candidate,
			IssueID:      *issueID,
			TestIDs:      testIDs,
			OracleURL:    *oracleURL,
			OracleSocket: *oracleSocket,
		})
		if vErr != nil {
			_, _ = fmt.Fprintf(stderr, "verify error: %v\n", vErr)
			return 1
		}
		out.Verification = rep
		if !rep.Passed {
			out.Passed = false
		}
	}

	if *compliance {
		compRep, cErr := verify.RunComplianceAudit(ctx, verify.ComplianceOptions{
			Workspace:        ws,
			AppendAuditEntry: true,
		})
		if cErr != nil {
			_, _ = fmt.Fprintf(stderr, "verify compliance error: %v\n", cErr)
			return 1
		}
		out.Compliance = compRep
		if !compRep.Passed {
			out.Passed = false
		}
	}

	if *asJSON {
		if code := writeJSON(stdout, stderr, out); code != 0 {
			return code
		}
	} else {
		printVerifyText(stdout, out)
	}

	if !out.Passed {
		return 1
	}
	return 0
}

func printVerifyText(w io.Writer, out verifyCommandOutput) {
	if out.Verification != nil {
		status := "PASSED"
		if !out.Verification.Passed {
			status = "FAILED"
		}
		_, _ = fmt.Fprintf(
			w,
			"conformance_verify: %s (%d/%d passed, transport=%s)\n",
			status,
			out.Verification.PassedCount,
			out.Verification.Total,
			out.Verification.Transport,
		)
		for _, d := range out.Verification.Diagnostics {
			tag := "PASS"
			if !d.Passed {
				tag = "FAIL"
			}
			_, _ = fmt.Fprintf(w, "  [%s] %s (%s, exit=%d)\n", tag, d.TestID, d.OracleMode, d.ActualExitCode)
			for _, diff := range d.DiffSummary {
				_, _ = fmt.Fprintf(w, "    - %s\n", diff)
			}
		}
	}
	if out.Compliance != nil {
		status := "PASSED"
		if !out.Compliance.Passed {
			status = "FAILED"
		}
		_, _ = fmt.Fprintf(w, "compliance_audit: %s (branch=%s, provenance_entries=%d)\n", status, out.Compliance.Branch, out.Compliance.ProvenanceEntries)
		for _, c := range out.Compliance.Checks {
			tag := "PASS"
			if !c.Passed {
				tag = "FAIL"
			}
			_, _ = fmt.Fprintf(w, "  [%s] %s: %s\n", tag, c.Name, c.Message)
		}
	}
}

func runMCP(parentCtx context.Context, args []string, stdout, stderr io.Writer, lookup adapters.LookupFunc) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	workspaceDir := fs.String("workspace", "", "default Lysis workspace root directory")
	httpAddr := fs.String("http", "", "serve MCP over Streamable HTTP at <addr>/mcp instead of stdio")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	srv := lysismcp.New(lysismcp.Options{
		Version:          version,
		DefaultWorkspace: strings.TrimSpace(*workspaceDir),
		Lookup:           lookup,
	})

	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if addr := strings.TrimSpace(*httpAddr); addr != "" {
		err := srv.ListenAndServeHTTP(ctx, addr, func(bound net.Addr) {
			_, _ = fmt.Fprintf(stdout, "lysis mcp listening on http://%s/mcp\n", bound.String())
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			_, _ = fmt.Fprintf(stderr, "mcp http error: %v\n", err)
			return 1
		}
		return 0
	}

	if err := srv.RunStdio(ctx); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "mcp stdio error: %v\n", err)
		return 1
	}
	return 0
}

func runOracleServe(parentCtx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("oracle-serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "workspace root directory")
	manifestPath := fs.String("manifest", "", "explicit path to conformance-manifest.v1.json")
	targetCmd := fs.String("target-cmd", "", "target command executed in live_oracle_proxy mode")
	targetURL := fs.String("target-url", "", "target HTTP(S) base URL for live_oracle_proxy HTTP conformance cases")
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
		TargetURL:    strings.TrimSpace(*targetURL),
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

func mergeSurfaceFragment(inv *adapters.SurfaceInventory, frag adapters.SurfaceFragment) {
	for _, k := range frag.TargetKinds {
		if k != "" && !slices.Contains(inv.TargetKinds, k) {
			inv.TargetKinds = append(inv.TargetKinds, k)
		}
	}
	inv.Surfaces = append(inv.Surfaces, frag.Surfaces...)
}

func parseCSVLower(raw string) []string {
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func writePrettyJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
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
	_, _ = fmt.Fprintln(w, "Commands:")
	_, _ = fmt.Fprintln(w, "  version         Print binary version and Go runtime metadata (--json)")
	_, _ = fmt.Fprintln(w, "  doctor          Probe Organon, external RE tools, and embedded v1 schemas (--json)")
	_, _ = fmt.Fprintln(w, "  init            Initialize an isolated Room A / Firewall / Room B workspace")
	_, _ = fmt.Fprintln(w, "  run             Compile and submit (or --dry-run emit) a Stages 1-4 Organon work graph")
	_, _ = fmt.Fprintln(w, "  analyze         Execute Stage 1-2 built-in adapters and reducers into a sanitized spec bundle")
	_, _ = fmt.Fprintln(w, "  audit           Run the 5-stage Contamination Scanner and promote clean artifacts")
	_, _ = fmt.Fprintln(w, "  verify-audit    Verify the SHA-256 hash chain of provenance-audit.v1.jsonl")
	_, _ = fmt.Fprintln(w, "  scaffold        Scaffold a clean-room target repo via exokomodo/templates")
	_, _ = fmt.Fprintln(w, "  compile-issues  Compile promoted specs into local Room B issues and stage5-expand.json")
	_, _ = fmt.Fprintln(w, "  verify          Run differential conformance verification and/or Stage 5 compliance audit")
	_, _ = fmt.Fprintln(w, "  oracle-serve    Start the isolated Black-Box Oracle Proxy server (HTTP or Unix socket)")
	_, _ = fmt.Fprintln(w, "  mcp             Start the thin Lysis MCP helper server (stdio or --http Streamable HTTP)")
	_, _ = fmt.Fprintln(w, "  help            Show this help message")
}
