// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/schemas"
)

// AdapterRegistry manages all built-in Go baseline adapters and optional discovered
// external lysis-adapter.v1 subprocess adapters, providing automatic target-kind routing.
type AdapterRegistry struct {
	order    []string
	adapters map[string]AnalyzerAdapter
	external map[string]AdapterCapabilities
}

// NewDefaultRegistry constructs an AdapterRegistry pre-populated with all 6 built-in
// zero-external-tool Go baseline adapters.
func NewDefaultRegistry() *AdapterRegistry {
	reg := &AdapterRegistry{
		adapters: make(map[string]AnalyzerAdapter),
		external: make(map[string]AdapterCapabilities),
	}
	reg.Register(NewCLIProbeAdapter())
	reg.Register(NewFormatCorpusAdapter())
	reg.Register(NewBinaryStaticAdapter())
	reg.Register(NewBytecodeBundleAdapter())
	reg.Register(NewWebCUJAdapter())
	reg.Register(NewProtocolNetAdapter())
	return reg
}

// Register adds or replaces an AnalyzerAdapter in the registry.
func (r *AdapterRegistry) Register(a AnalyzerAdapter) {
	if a == nil {
		return
	}
	name := strings.TrimSpace(a.Name())
	if name == "" {
		return
	}
	if _, exists := r.adapters[name]; !exists {
		r.order = append(r.order, name)
	}
	r.adapters[name] = a
}

// Get retrieves a registered adapter by canonical name.
func (r *AdapterRegistry) Get(name string) (AnalyzerAdapter, bool) {
	a, ok := r.adapters[strings.ToLower(strings.TrimSpace(name))]
	return a, ok
}

// All returns all registered adapters in deterministic registration order.
func (r *AdapterRegistry) All() []AnalyzerAdapter {
	out := make([]AnalyzerAdapter, 0, len(r.order))
	for _, name := range r.order {
		if a, ok := r.adapters[name]; ok {
			out = append(out, a)
		}
	}
	return out
}

// Names returns all registered adapter names in deterministic order.
func (r *AdapterRegistry) Names() []string {
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// ForTargetKind returns all registered adapters supporting kind (excluding unavailable external adapters).
func (r *AdapterRegistry) ForTargetKind(kind TargetKind) []AnalyzerAdapter {
	out := make([]AnalyzerAdapter, 0)
	for _, name := range r.order {
		a := r.adapters[name]
		if extCap, isExt := r.external[name]; isExt && !extCap.Available {
			continue
		}
		if slices.Contains(a.SupportedTargetKinds(), kind) {
			out = append(out, a)
		}
	}
	return out
}

// InferTargetKinds classifies a TargetRef into one or more canonical Lysis target kinds.
func InferTargetKinds(target TargetRef) []TargetKind {
	var kinds []TargetKind
	addKind := func(k TargetKind) {
		if k != "" && !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}

	if target.Kind != "" {
		addKind(target.Kind)
	}

	if resolveHTTPTargetString(target) != "" {
		addKind(schemas.TargetWebAppAPI)
	}

	if p := strings.TrimSpace(target.Path); p != "" && !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() {
				inferKindsFromDir(p, addKind)
			} else {
				inferKindsFromFile(p, addKind)
			}
		}
	}

	if target.Metadata != nil {
		if hasNonEmptySlice(target.Metadata["corpus_paths"]) {
			addKind(schemas.TargetFileFormatProtocol)
		}
		if hasNonEmptySlice(target.Metadata["bundle_paths"]) {
			addKind(schemas.TargetBytecodeVM)
		}
		if hasNonEmptySlice(target.Metadata["har_paths"]) {
			addKind(schemas.TargetFileFormatProtocol)
		}
	}

	return kinds
}

// ForTarget automatically selects the applicable adapters for target based on inferred target kinds.
func (r *AdapterRegistry) ForTarget(target TargetRef) []AnalyzerAdapter {
	kinds := InferTargetKinds(target)
	selected := make([]AnalyzerAdapter, 0)
	seen := make(map[string]bool)

	addByName := func(name string) {
		if seen[name] {
			return
		}
		if a, ok := r.adapters[name]; ok {
			if extCap, isExt := r.external[name]; isExt && !extCap.Available {
				return
			}
			seen[name] = true
			selected = append(selected, a)
		}
	}

	for _, kind := range kinds {
		switch kind {
		case schemas.TargetWebAppAPI, schemas.TargetDesktopGUI:
			if resolveHTTPTargetString(target) != "" {
				addByName("web-cuj-playwright")
				addByName("protocol-net")
			}
		case schemas.TargetNativeBinary:
			addByName("binary-static")
			addByName("cli-probe")
		case schemas.TargetCLITUI:
			addByName("cli-probe")
			if target.Path != "" && isNativeExecutableFile(target.Path) {
				addByName("binary-static")
			}
		case schemas.TargetBytecodeVM:
			addByName("bytecode-bundle")
		case schemas.TargetFileFormatProtocol:
			if len(collectHARPaths(target)) > 0 {
				addByName("protocol-net")
			}
			if strings.TrimSpace(target.Path) != "" || (target.Metadata != nil && hasNonEmptySlice(target.Metadata["corpus_paths"])) {
				addByName("format-corpus")
			}
		}

		// Include any available external subprocess adapters supporting this kind.
		for name, extCap := range r.external {
			if extCap.Available && slices.Contains(extCap.TargetKinds, kind) {
				addByName(name)
			}
		}
	}

	return selected
}

// DiscoverExternal scans dir for lysis-adapter.v1 executables or Python scripts, probes
// their capabilities, and registers valid adapters in the registry.
func (r *AdapterRegistry) DiscoverExternal(ctx context.Context, dir string) ([]AdapterCapabilities, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(trimmed)
	if err != nil {
		return nil, fmt.Errorf("read adapters directory %s: %w", trimmed, err)
	}

	var discovered []AdapterCapabilities
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		fullPath := filepath.Join(trimmed, entry.Name())
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}

		var cmd string
		var args []string
		isPy := strings.HasSuffix(strings.ToLower(entry.Name()), ".py")
		isExec := info.Mode()&0o111 != 0
		switch {
		case isPy:
			cmd = "python3"
			args = []string{fullPath}
		case isExec:
			cmd = fullPath
		default:
			continue
		}

		adapterName := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		sub := NewSubprocessAdapter(adapterName, cmd, args, nil)
		caps, probeErr := sub.ProbeCapabilities(ctx)
		if probeErr != nil {
			continue
		}
		if caps.Name != "" {
			sub.name = caps.Name
		}
		if len(caps.TargetKinds) > 0 {
			sub.targetKinds = slices.Clone(caps.TargetKinds)
		}

		r.external[sub.Name()] = caps
		if _, exists := r.adapters[sub.Name()]; !exists {
			r.Register(sub)
		}
		discovered = append(discovered, caps)
	}

	sort.Slice(discovered, func(i, j int) bool {
		return discovered[i].Name < discovered[j].Name
	})
	return discovered, nil
}

// ProbeAll runs ProbeCapabilities on every registered adapter in deterministic order.
func (r *AdapterRegistry) ProbeAll(ctx context.Context) []AdapterCapabilities {
	out := make([]AdapterCapabilities, 0, len(r.order))
	for _, name := range r.order {
		if a, ok := r.adapters[name]; ok {
			if caps, err := a.ProbeCapabilities(ctx); err == nil {
				out = append(out, caps)
			}
		}
	}
	return out
}

func inferKindsFromFile(path string, addKind func(TargetKind)) {
	switch {
	case isBytecodeBundleFile(path):
		addKind(schemas.TargetBytecodeVM)
	case isHAROrTranscriptFile(path):
		addKind(schemas.TargetFileFormatProtocol)
	case isNativeExecutableFile(path):
		addKind(schemas.TargetNativeBinary)
		addKind(schemas.TargetCLITUI)
	default:
		if info, err := os.Stat(path); err == nil && info.Mode()&0o111 != 0 {
			addKind(schemas.TargetCLITUI)
		} else {
			addKind(schemas.TargetFileFormatProtocol)
		}
	}
}

func inferKindsFromDir(dir string, addKind func(TargetKind)) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	hasBytecode := false
	hasFormat := false
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if isBytecodeBundleFile(p) {
			hasBytecode = true
		} else {
			hasFormat = true
		}
	}
	if hasBytecode {
		addKind(schemas.TargetBytecodeVM)
	}
	if hasFormat || !hasBytecode {
		addKind(schemas.TargetFileFormatProtocol)
	}
}

func hasNonEmptySlice(v any) bool {
	switch s := v.(type) {
	case []string:
		return len(s) > 0
	case []any:
		return len(s) > 0
	default:
		return false
	}
}
