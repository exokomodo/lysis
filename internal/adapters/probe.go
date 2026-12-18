package adapters

import "os/exec"

// LookupFunc resolves an executable name to an absolute path (matching exec.LookPath).
type LookupFunc func(file string) (string, error)

// ToolProbeResult reports availability of a single runtime dependency or optional RE tool.
type ToolProbeResult struct {
	Name          string   `json:"name"`
	Candidates    []string `json:"candidates"`
	Available     bool     `json:"available"`
	MatchedBinary string   `json:"matched_binary,omitempty"`
	Path          string   `json:"path,omitempty"`
}

// EnvironmentCapabilities summarizes Organon availability and optional external RE tools on PATH.
type EnvironmentCapabilities struct {
	Organon       ToolProbeResult   `json:"organon"`
	ExternalTools []ToolProbeResult `json:"external_tools"`
}

type toolSpec struct {
	name       string
	candidates []string
}

var (
	organonSpec = toolSpec{
		name:       "organon",
		candidates: []string{"organon"},
	}
	externalToolSpecs = []toolSpec{
		{name: "ghidra", candidates: []string{"analyzeHeadless", "ghidra"}},
		{name: "radare2", candidates: []string{"radare2", "rizin"}},
		{name: "playwright", candidates: []string{"playwright"}},
		{name: "mitmproxy", candidates: []string{"mitmproxy"}},
		{name: "wasm-tools", candidates: []string{"wasm-tools"}},
		{name: "python3", candidates: []string{"python3"}},
	}
)

// ProbeEnvironment inspects PATH for Organon and optional external RE tools.
func ProbeEnvironment() EnvironmentCapabilities {
	return ProbeEnvironmentWith(exec.LookPath)
}

// ProbeEnvironmentWith inspects tool availability using a custom LookupFunc.
func ProbeEnvironmentWith(lookup LookupFunc) EnvironmentCapabilities {
	if lookup == nil {
		lookup = exec.LookPath
	}

	tools := make([]ToolProbeResult, 0, len(externalToolSpecs))
	for _, spec := range externalToolSpecs {
		tools = append(tools, probeTool(spec, lookup))
	}

	return EnvironmentCapabilities{
		Organon:       probeTool(organonSpec, lookup),
		ExternalTools: tools,
	}
}

func probeTool(spec toolSpec, lookup LookupFunc) ToolProbeResult {
	candidates := make([]string, len(spec.candidates))
	copy(candidates, spec.candidates)

	res := ToolProbeResult{
		Name:       spec.name,
		Candidates: candidates,
	}
	for _, bin := range spec.candidates {
		resolved, err := lookup(bin)
		if err == nil && resolved != "" {
			res.Available = true
			res.MatchedBinary = bin
			res.Path = resolved
			return res
		}
	}
	return res
}
