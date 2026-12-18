// Command lysis provides the CLI, clean-room firewall, oracle proxy, and MCP helpers for Lysis.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/exokomodo/lysis/internal/adapters"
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

var plannedCommandMilestones = map[string]string{
	"init":           "M1",
	"audit":          "M1",
	"oracle-serve":   "M1",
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

func formatToolStatus(t adapters.ToolProbeResult) string {
	if !t.Available {
		return "not found"
	}
	return fmt.Sprintf("available (%s -> %s)", t.MatchedBinary, t.Path)
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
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
	_, _ = fmt.Fprintln(w, "Commands (M0 Foundation):")
	_, _ = fmt.Fprintln(w, "  version         Print binary version and Go runtime metadata (--json)")
	_, _ = fmt.Fprintln(w, "  doctor          Probe Organon, external RE tools, and embedded v1 schemas (--json)")
	_, _ = fmt.Fprintln(w, "  help            Show this help message")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Planned Commands (M1-M4):")
	_, _ = fmt.Fprintln(w, "  init            Initialize an isolated Room A / Firewall / Room B workspace (M1)")
	_, _ = fmt.Fprintln(w, "  audit           Run the 5-stage Contamination Scanner and verify provenance logs (M1)")
	_, _ = fmt.Fprintln(w, "  oracle-serve    Start the isolated Black-Box Oracle Proxy server (M1)")
	_, _ = fmt.Fprintln(w, "  run             Compile and submit a 5-stage Organon REA work graph (M2)")
	_, _ = fmt.Fprintln(w, "  analyze         Execute Stage 1-2 surface discovery and analyzer adapters (M2-M4)")
	_, _ = fmt.Fprintln(w, "  scaffold        Scaffold a clean-room target repo via exokomodo/templates (M2)")
	_, _ = fmt.Fprintln(w, "  compile-issues  Compile promoted specs into local Room B issues and graph_expand payloads (M2-M4)")
	_, _ = fmt.Fprintln(w, "  verify          Run differential conformance verification against golden fixtures or Oracle Proxy (M3)")
	_, _ = fmt.Fprintln(w, "  mcp             Start the thin Lysis MCP helper server (M3)")
}
