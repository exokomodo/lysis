package adapters

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

const cliProbeDefaultTimeout = 5 * time.Second

var (
	reCLISubcommandLine = regexp.MustCompile(`^\s{1,8}([a-zA-Z][a-zA-Z0-9_-]*)(?:\s+(.*))?$`)
	reCLILongFlag       = regexp.MustCompile(`--[a-zA-Z][a-zA-Z0-9_-]*`)
	reCLIShortFlag      = regexp.MustCompile(`(?:^|[\s\[,|])(-[a-zA-Z])(?:[\s\]=,|]|$)`)
	reCLIFlagWithVal    = regexp.MustCompile(`(--[a-zA-Z][a-zA-Z0-9_-]*)(?:=|\s+)(<[^>]+>|[A-Z][A-Z0-9_-]+)`)
	reCLIPlaceholderArg = regexp.MustCompile(`<[^>]+>`)
)

// CLIProbeAdapter is Lysis's built-in zero-external-tool Go baseline adapter for CLI/TUI binaries.
type CLIProbeAdapter struct {
	Timeout time.Duration
}

// NewCLIProbeAdapter constructs a built-in cli-probe adapter.
func NewCLIProbeAdapter() *CLIProbeAdapter {
	return &CLIProbeAdapter{Timeout: cliProbeDefaultTimeout}
}

// Name returns the canonical adapter identifier.
func (a *CLIProbeAdapter) Name() string {
	return "cli-probe"
}

// SupportedTargetKinds returns the target kinds supported by cli-probe.
func (a *CLIProbeAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetCLITUI, schemas.TargetNativeBinary}
}

// ProbeCapabilities reports built-in cli-probe availability (always available in pure Go).
func (a *CLIProbeAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-exec"},
		Notes:       "Built-in zero-external-tool CLI help/flag/exit-code prober",
	}, nil
}

type probedCommand struct {
	Name            string
	Flags           []schemas.InterfaceFlag
	PositionalCount int
	HelpExitCode    int
	InvalidExitCode int
}

type cliProbeRunResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// Discover invokes --help / -h / help on the target binary to enumerate CLI subcommands and flags
// without copying raw help prose into clean-room descriptions.
func (a *CLIProbeAdapter) Discover(ctx context.Context, target TargetRef, workdir string) (SurfaceFragment, error) {
	binPath, err := resolveCLIBinary(target)
	if err != nil {
		return SurfaceFragment{}, err
	}

	helpText, helpFlag, helpExit, err := a.captureHelp(ctx, binPath, workdir)
	if err != nil {
		return SurfaceFragment{}, err
	}

	commands, topFlags := parseHelpOutput(helpText)

	surfaces := make([]SurfaceEntry, 0, len(commands)+len(topFlags)+1)
	surfaces = append(surfaces, SurfaceEntry{
		ID:   "cli:root",
		Kind: "cli_entrypoint",
		Name: filepath.Base(binPath),
		Details: map[string]any{
			"help_flag":      helpFlag,
			"help_exit_code": helpExit,
			"subcommands":    len(commands),
		},
	})

	for _, cmd := range commands {
		flagNames := make([]string, 0, len(cmd.Flags))
		for _, fl := range cmd.Flags {
			flagNames = append(flagNames, fl.Name)
		}
		surfaces = append(surfaces, SurfaceEntry{
			ID:   "cli:" + cmd.Name,
			Kind: "cli_subcommand",
			Name: cmd.Name,
			Details: map[string]any{
				"flags":            flagNames,
				"positional_count": cmd.PositionalCount,
			},
		})
	}

	for _, fl := range topFlags {
		surfaces = append(surfaces, SurfaceEntry{
			ID:   "cli:" + fl.Name,
			Kind: "cli_flag",
			Name: fl.Name,
			Details: map[string]any{
				"type": fl.Type,
			},
		})
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: []TargetKind{schemas.TargetCLITUI},
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"help_flag":         helpFlag,
			"help_exit_code":    helpExit,
			"subcommand_count":  len(commands),
			"global_flag_count": len(topFlags),
		},
	}, nil
}

// Analyze probes discovered CLI subcommands for safe help and invalid-argument exit codes,
// producing clean-room features, interfaces, wire constants, and executable conformance cases.
func (a *CLIProbeAdapter) Analyze(ctx context.Context, target TargetRef, surfaces SurfaceInventory, workdir string) (AnalysisFragment, error) {
	binPath, err := resolveCLIBinary(target)
	if err != nil {
		return AnalysisFragment{}, err
	}

	helpText, helpFlag, helpExit, err := a.captureHelp(ctx, binPath, workdir)
	if err != nil {
		return AnalysisFragment{}, err
	}

	commands, topFlags := parseHelpOutput(helpText)

	// Merge any additional subcommand surfaces discovered by prior adapters.
	knownCmds := make(map[string]int, len(commands))
	for idx, cmd := range commands {
		knownCmds[cmd.Name] = idx
	}
	for _, s := range surfaces.Surfaces {
		if s.Kind == "cli_subcommand" && s.Name != "" {
			if _, exists := knownCmds[s.Name]; !exists {
				knownCmds[s.Name] = len(commands)
				commands = append(commands, probedCommand{Name: s.Name})
			}
		}
	}
	sort.Slice(commands, func(i, j int) bool {
		return commands[i].Name < commands[j].Name
	})

	frag := AnalysisFragment{
		Adapter:          a.Name(),
		Features:         make([]schemas.Feature, 0, len(commands)+1),
		Interfaces:       make([]schemas.InterfaceSpec, 0, len(commands)+1),
		WireConstants:    make([]schemas.WireInteroperabilityConstant, 0),
		ConformanceTests: make([]schemas.ConformanceTest, 0),
		Ambiguities:      make([]string, 0),
		Metadata: map[string]any{
			"help_flag":      helpFlag,
			"help_exit_code": helpExit,
		},
	}

	seenWire := make(map[string]bool)
	addWireFlag := func(flagName string) {
		if flagName == "" || seenWire[flagName] {
			return
		}
		seenWire[flagName] = true
		slug := sanitizeConstantName("flag_" + strings.TrimLeft(flagName, "-"))
		frag.WireConstants = append(frag.WireConstants, schemas.WireInteroperabilityConstant{
			Name:          slug,
			Value:         flagName,
			Justification: "CLI flag required for command-line compatibility",
		})
	}

	for _, fl := range topFlags {
		addWireFlag(fl.Name)
	}

	// Probe invalid unknown command at root for deterministic error exit-code behavior.
	unknownCmdRes, _ := a.runSafeProbe(ctx, binPath, []string{"__lysis_unknown_subcommand__"})

	// Emit root help/usage interface + conformance vector when help exited cleanly.
	if len(commands) == 0 {
		featID := "FEAT-0001"
		confID := "CONF-0001"
		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               "cli-invocation-interface",
			Title:              "Provide deterministic CLI help and invalid-argument handling",
			Category:           "cli",
			SurfaceRefs:        []string{"cli:root"},
			EvidenceKinds:      []string{"dynamic_cli_probe"},
			Confidence:         0.85,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{confID},
		})
		exitCodes := map[string]string{
			strconv.Itoa(helpExit): "help output printed",
		}
		if unknownCmdRes.ExitCode != 0 {
			exitCodes[strconv.Itoa(unknownCmdRes.ExitCode)] = "invalid command or argument"
		}
		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:        "IF-CLI-ROOT",
			Kind:      "cli_subcommand",
			Command:   "help",
			Flags:     topFlags,
			ExitCodes: exitCodes,
			Invariants: []string{
				fmt.Sprintf("Invoking %s exits with code %d", helpFlag, helpExit),
			},
		})
		frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
			ID:          confID,
			FeatureID:   featID,
			Priority:    "required",
			OracleMode:  "live_oracle_proxy",
			Runner:      "cli",
			Input:       map[string]any{"args": []string{helpFlag}, "env": map[string]any{}},
			Expected:    map[string]any{"exit_code": helpExit},
			Normalizers: []string{"normalize_temp_paths", "strip_iso_timestamps"},
			TimeoutMS:   5000,
		})
		frag.Ambiguities = append(frag.Ambiguities, "CLI help did not list explicit subcommands; manual argument matrix probing may be required")
		return frag, nil
	}

	// Probe each discovered subcommand safely with an unknown flag to learn error exit codes
	// and refine its flag list from subcommand -h output.
	confSeq := 1
	for idx := range commands {
		cmd := &commands[idx]
		subHelpRes, subHelpErr := a.runSafeProbe(ctx, binPath, []string{cmd.Name, "-h"})
		if subHelpErr == nil {
			cmd.HelpExitCode = subHelpRes.ExitCode
			subFlags := extractFlagsFromText(subHelpRes.Stdout + "\n" + subHelpRes.Stderr)
			cmd.Flags = mergeInterfaceFlags(cmd.Flags, subFlags)
		}

		badFlagRes, badFlagErr := a.runSafeProbe(ctx, binPath, []string{cmd.Name, "--lysis-invalid-probe-flag"})
		if badFlagErr == nil {
			cmd.InvalidExitCode = badFlagRes.ExitCode
		}

		for _, fl := range cmd.Flags {
			addWireFlag(fl.Name)
		}

		featID := fmt.Sprintf("FEAT-%04d", idx+1)
		confID := fmt.Sprintf("CONF-%04d", confSeq)
		confSeq++

		surfaceRefs := []string{"cli:" + cmd.Name}
		for _, fl := range cmd.Flags {
			surfaceRefs = append(surfaceRefs, "cli:"+fl.Name)
		}

		exitCodes := map[string]string{
			"0": "command completed successfully",
		}
		if cmd.InvalidExitCode != 0 {
			exitCodes[strconv.Itoa(cmd.InvalidExitCode)] = "invalid flag or argument usage"
		} else if unknownCmdRes.ExitCode != 0 {
			exitCodes[strconv.Itoa(unknownCmdRes.ExitCode)] = "invalid flag or argument usage"
		}

		invariants := []string{
			fmt.Sprintf("Subcommand %s accepts %d positional argument(s) and declared flags", cmd.Name, cmd.PositionalCount),
		}
		if cmd.InvalidExitCode != 0 {
			invariants = append(invariants, fmt.Sprintf("Rejects unrecognized flags with exit code %d", cmd.InvalidExitCode))
		} else {
			frag.Ambiguities = append(frag.Ambiguities, fmt.Sprintf("Subcommand %q exited with code 0 on invalid flag probe; verify error exit semantics", cmd.Name))
		}

		frag.Features = append(frag.Features, schemas.Feature{
			ID:                 featID,
			Slug:               "cli-subcommand-" + sanitizeSlug(cmd.Name),
			Title:              "Support CLI subcommand " + cmd.Name,
			Category:           "cli",
			SurfaceRefs:        surfaceRefs,
			EvidenceKinds:      []string{"dynamic_cli_probe"},
			Confidence:         0.92,
			ParityDecision:     "must-have",
			Dependencies:       []string{},
			ConformanceTestIDs: []string{confID},
		})

		frag.Interfaces = append(frag.Interfaces, schemas.InterfaceSpec{
			ID:         "IF-CLI-" + strings.ToUpper(strings.ReplaceAll(sanitizeSlug(cmd.Name), "-", "_")),
			Kind:       "cli_subcommand",
			Command:    cmd.Name,
			Flags:      cmd.Flags,
			ExitCodes:  exitCodes,
			Invariants: invariants,
		})

		expectedMap := map[string]any{}
		if cmd.InvalidExitCode != 0 {
			expectedMap["exit_code"] = cmd.InvalidExitCode
		}
		frag.ConformanceTests = append(frag.ConformanceTests, schemas.ConformanceTest{
			ID:          confID,
			FeatureID:   featID,
			Priority:    "required",
			OracleMode:  "live_oracle_proxy",
			Runner:      "cli",
			Input:       map[string]any{"args": []string{cmd.Name, "--lysis-invalid-probe-flag"}, "env": map[string]any{}},
			Expected:    expectedMap,
			Normalizers: []string{"normalize_temp_paths", "strip_iso_timestamps"},
			TimeoutMS:   5000,
		})
	}

	return frag, nil
}

func (a *CLIProbeAdapter) captureHelp(ctx context.Context, binPath, workdir string) (string, string, int, error) {
	candidates := []string{"--help", "-h", "help"}
	var bestText string
	bestFlag := "--help"
	bestExit := -1

	for _, flagArg := range candidates {
		res, err := a.runSafeProbe(ctx, binPath, []string{flagArg})
		if err != nil {
			continue
		}
		combined := strings.TrimSpace(res.Stdout)
		if combined == "" {
			combined = strings.TrimSpace(res.Stderr)
		}
		if combined == "" {
			continue
		}
		if bestText == "" || (res.ExitCode == 0 && bestExit != 0) || (res.ExitCode == bestExit && len(combined) > len(bestText)) {
			bestText = combined
			bestFlag = flagArg
			bestExit = res.ExitCode
		}
		if res.ExitCode == 0 && strings.Contains(strings.ToLower(combined), "command") {
			break
		}
	}

	if bestText == "" {
		return "", "", 0, fmt.Errorf("cli-probe: target %s produced no help output", filepath.Base(binPath))
	}

	// Persist raw help capture inside Room A captures dir (workdir) for Contamination Scanner corpus indexing.
	if strings.TrimSpace(workdir) != "" {
		if err := os.MkdirAll(workdir, 0o700); err == nil {
			_ = os.WriteFile(filepath.Join(workdir, "cli-probe-help.txt"), []byte(bestText+"\n"), 0o600)
		}
	}
	return bestText, bestFlag, bestExit, nil
}

func (a *CLIProbeAdapter) runSafeProbe(ctx context.Context, binPath string, args []string) (cliProbeRunResult, error) {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = cliProbeDefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sandboxDir, err := os.MkdirTemp("", "lysis-cli-probe-*")
	if err != nil {
		return cliProbeRunResult{}, err
	}
	defer func() { _ = os.RemoveAll(sandboxDir) }()

	cmd := exec.CommandContext(runCtx, binPath, args...)
	cmd.Dir = sandboxDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return cliProbeRunResult{}, err
		}
	}
	return cliProbeRunResult{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}, nil
}

func resolveCLIBinary(target TargetRef) (string, error) {
	p := strings.TrimSpace(target.Path)
	if p == "" {
		return "", errors.New("cli-probe: target.path is required")
	}
	info, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("cli-probe: stat target %s: %w", p, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("cli-probe: target %s is a directory, expected executable binary", p)
	}
	return filepath.Abs(p)
}

func parseHelpOutput(helpText string) ([]probedCommand, []schemas.InterfaceFlag) {
	lines := strings.Split(strings.ReplaceAll(helpText, "\r\n", "\n"), "\n")

	inCommands := false
	inOptions := false
	cmdMap := make(map[string]probedCommand)
	var cmdOrder []string
	var globalFlags []schemas.InterfaceFlag

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		lower := strings.ToLower(trimmed)

		if trimmed == "" {
			inCommands = false
			inOptions = false
			continue
		}

		if strings.HasSuffix(lower, ":") && !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") {
			inCommands = strings.Contains(lower, "command")
			inOptions = strings.Contains(lower, "option") || strings.Contains(lower, "flag")
			continue
		}

		if inCommands {
			matches := reCLISubcommandLine.FindStringSubmatch(rawLine)
			if len(matches) == 0 {
				continue
			}
			cmdName := matches[1]
			if isHelpNoiseWord(cmdName) {
				continue
			}
			rest := ""
			if len(matches) > 2 {
				rest = matches[2]
			}

			// Extract flags and positional placeholders ONLY (never copy descriptive prose).
			flags := extractFlagsFromText(rest)
			posCount := countPositionalArgs(rest)

			if existing, ok := cmdMap[cmdName]; ok {
				existing.Flags = mergeInterfaceFlags(existing.Flags, flags)
				if posCount > existing.PositionalCount {
					existing.PositionalCount = posCount
				}
				cmdMap[cmdName] = existing
			} else {
				cmdMap[cmdName] = probedCommand{
					Name:            cmdName,
					Flags:           flags,
					PositionalCount: posCount,
				}
				cmdOrder = append(cmdOrder, cmdName)
			}
			continue
		}

		if inOptions {
			globalFlags = mergeInterfaceFlags(globalFlags, extractFlagsFromText(rawLine))
		}
	}

	sort.Strings(cmdOrder)
	out := make([]probedCommand, 0, len(cmdOrder))
	for _, name := range cmdOrder {
		out = append(out, cmdMap[name])
	}
	return out, globalFlags
}

func isHelpNoiseWord(word string) bool {
	switch strings.ToLower(word) {
	case "usage", "commands", "subcommands", "options", "flags", "examples", "canary", "help":
		return true
	default:
		return false
	}
}

func extractFlagsFromText(text string) []schemas.InterfaceFlag {
	typed := make(map[string]string)
	for _, m := range reCLIFlagWithVal.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 {
			typed[m[1]] = "string"
		}
	}

	flagSet := make(map[string]schemas.InterfaceFlag)
	for _, fl := range reCLILongFlag.FindAllString(text, -1) {
		if fl == "--help" {
			continue
		}
		typ := "bool"
		if t, ok := typed[fl]; ok {
			typ = t
		}
		flagSet[fl] = schemas.InterfaceFlag{Name: fl, Type: typ}
	}
	for _, m := range reCLIShortFlag.FindAllStringSubmatch(text, -1) {
		if len(m) >= 2 && m[1] != "-h" {
			if _, exists := flagSet[m[1]]; !exists {
				flagSet[m[1]] = schemas.InterfaceFlag{Name: m[1], Type: "bool"}
			}
		}
	}

	names := make([]string, 0, len(flagSet))
	for k := range flagSet {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]schemas.InterfaceFlag, 0, len(names))
	for _, name := range names {
		out = append(out, flagSet[name])
	}
	return out
}

func mergeInterfaceFlags(a, b []schemas.InterfaceFlag) []schemas.InterfaceFlag {
	byName := make(map[string]schemas.InterfaceFlag, len(a)+len(b))
	for _, fl := range a {
		byName[fl.Name] = fl
	}
	for _, fl := range b {
		if cur, ok := byName[fl.Name]; ok {
			if cur.Type == "bool" && fl.Type != "bool" && fl.Type != "" {
				cur.Type = fl.Type
				byName[fl.Name] = cur
			}
		} else {
			byName[fl.Name] = fl
		}
	}
	names := make([]string, 0, len(byName))
	for k := range byName {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]schemas.InterfaceFlag, 0, len(names))
	for _, k := range names {
		out = append(out, byName[k])
	}
	return out
}

func countPositionalArgs(usageTail string) int {
	// Remove flag-value pairs like "--db <path>" before counting remaining <arg> placeholders.
	stripped := reCLIFlagWithVal.ReplaceAllString(usageTail, "")
	return len(reCLIPlaceholderArg.FindAllString(stripped, -1))
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "item"
	}
	return out
}

func sanitizeConstantName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "constant"
	}
	return out
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}
