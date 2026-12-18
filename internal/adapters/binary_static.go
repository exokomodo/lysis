// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package adapters

import (
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	reUnsafeBinarySym     = regexp.MustCompile(`(?i)\b(?:FUN_[0-9a-f]+|DAT_[0-9a-f]+|(?:fcn|sym|sub|loc|reloc)\.[A-Za-z0-9_.$]+|sub_[0-9a-f]+|LYSIS_CANARY_[A-Za-z0-9_-]+|CANARY_[A-Za-z0-9_-]+)\b`)
	reSafeSectionName     = regexp.MustCompile(`^[._a-zA-Z0-9-]{1,32}$`)
	reSafeLibraryBasename = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
)

// BinaryStaticAdapter is Lysis's built-in zero-external-tool Go baseline adapter for
// inspecting native ELF, PE, and Mach-O executables via Go stdlib debug/* packages.
type BinaryStaticAdapter struct{}

// NewBinaryStaticAdapter constructs a built-in binary-static adapter.
func NewBinaryStaticAdapter() *BinaryStaticAdapter {
	return &BinaryStaticAdapter{}
}

// Name returns the canonical adapter identifier.
func (a *BinaryStaticAdapter) Name() string {
	return "binary-static"
}

// SupportedTargetKinds returns the target kinds supported by binary-static.
func (a *BinaryStaticAdapter) SupportedTargetKinds() []TargetKind {
	return []TargetKind{schemas.TargetNativeBinary}
}

// ProbeCapabilities reports built-in binary-static availability (always available in pure Go).
func (a *BinaryStaticAdapter) ProbeCapabilities(_ context.Context) (AdapterCapabilities, error) {
	return AdapterCapabilities{
		Name:        a.Name(),
		Protocol:    ProtocolVersion,
		Available:   true,
		TargetKinds: a.SupportedTargetKinds(),
		Tools:       []string{"go-stdlib-debug-elf", "go-stdlib-debug-pe", "go-stdlib-debug-macho"},
		Notes:       "Built-in zero-external-tool ELF/PE/Mach-O header, section, and import inspector",
	}, nil
}

type binaryProfile struct {
	Format              string
	MagicHex            string
	MagicName           string
	Arch                string
	BitWidth            int
	SectionCount        int
	StandardSections    []string
	ImportedLibraries   []string
	ExportedSymbolCount int
	SymbolCount         int
	Stripped            bool
	CapabilityHints     []string
	ArchSlices          []string
}

// Discover inspects a native ELF, PE, or Mach-O executable and emits sanitized container,
// section, and dynamic import surfaces without leaking disassembly, internal symbols, or canaries.
func (a *BinaryStaticAdapter) Discover(_ context.Context, target TargetRef, _ string) (SurfaceFragment, error) {
	binPath, err := resolveBinaryTarget(target)
	if err != nil {
		return SurfaceFragment{}, err
	}

	prof, err := inspectNativeBinary(binPath)
	if err != nil {
		return SurfaceFragment{}, err
	}

	surfaces := make([]SurfaceEntry, 0, len(prof.ImportedLibraries)+2)
	surfaces = append(surfaces, SurfaceEntry{
		ID:   "binary:" + prof.Format + ":" + sanitizeSlug(prof.Arch),
		Kind: "binary_container",
		Name: prof.Format + "-" + sanitizeSlug(prof.Arch),
		Details: map[string]any{
			"format":                prof.Format,
			"arch":                  prof.Arch,
			"bit_width":             prof.BitWidth,
			"section_count":         prof.SectionCount,
			"exported_symbol_count": prof.ExportedSymbolCount,
			"symbol_count":          prof.SymbolCount,
			"stripped":              prof.Stripped,
			"capability_hints":      prof.CapabilityHints,
		},
	})

	if len(prof.StandardSections) > 0 {
		surfaces = append(surfaces, SurfaceEntry{
			ID:   "binary:sections",
			Kind: "binary_sections",
			Name: "sections",
			Details: map[string]any{
				"count":    prof.SectionCount,
				"standard": prof.StandardSections,
			},
		})
	}

	for _, lib := range prof.ImportedLibraries {
		surfaces = append(surfaces, SurfaceEntry{
			ID:   "binary:import:" + sanitizeSlug(lib),
			Kind: "binary_import",
			Name: lib,
			Details: map[string]any{
				"library": lib,
			},
		})
	}

	return SurfaceFragment{
		Adapter:     a.Name(),
		TargetKinds: []TargetKind{schemas.TargetNativeBinary},
		Surfaces:    surfaces,
		Metadata: map[string]any{
			"format":                prof.Format,
			"arch":                  prof.Arch,
			"bit_width":             prof.BitWidth,
			"section_count":         prof.SectionCount,
			"imported_libraries":    len(prof.ImportedLibraries),
			"exported_symbol_count": prof.ExportedSymbolCount,
			"stripped":              prof.Stripped,
		},
	}, nil
}

// Analyze produces clean-room binary runtime features, schemas, wire constants, and sanitized
// capability hints for native ELF, PE, and Mach-O executables.
func (a *BinaryStaticAdapter) Analyze(_ context.Context, target TargetRef, _ SurfaceInventory, _ string) (AnalysisFragment, error) {
	binPath, err := resolveBinaryTarget(target)
	if err != nil {
		return AnalysisFragment{}, err
	}

	prof, err := inspectNativeBinary(binPath)
	if err != nil {
		return AnalysisFragment{}, err
	}

	surfaceRefs := []string{"binary:" + prof.Format + ":" + sanitizeSlug(prof.Arch)}
	for _, lib := range prof.ImportedLibraries {
		surfaceRefs = append(surfaceRefs, "binary:import:"+sanitizeSlug(lib))
	}

	invariants := []string{
		fmt.Sprintf("Executable container uses %s format targeting %s (%d-bit)", strings.ToUpper(prof.Format), prof.Arch, prof.BitWidth),
		fmt.Sprintf("Container exposes %d section(s), %d imported dynamic library reference(s), and %d exported symbol(s)", prof.SectionCount, len(prof.ImportedLibraries), prof.ExportedSymbolCount),
	}
	if prof.Stripped {
		invariants = append(invariants, "Executable is stripped of debug symbols and must be verified via black-box behavioral tests")
	}
	if len(prof.CapabilityHints) > 0 {
		invariants = append(invariants, "Inferred OS capability classes: "+strings.Join(prof.CapabilityHints, ", "))
	}

	frag := AnalysisFragment{
		Adapter: a.Name(),
		Features: []schemas.Feature{
			{
				ID:                 "FEAT-0001",
				Slug:               "native-executable-runtime",
				Title:              fmt.Sprintf("Deliver standalone %s native executable behavior (%s)", strings.ToUpper(prof.Format), prof.Arch),
				Category:           "native-runtime",
				SurfaceRefs:        surfaceRefs,
				EvidenceKinds:      []string{"static_binary_header"},
				Confidence:         0.94,
				ParityDecision:     "must-have",
				Dependencies:       []string{},
				ConformanceTestIDs: []string{"CONF-0001"},
			},
		},
		DataSchemas: map[string]map[string]any{
			"NativeBinaryProfile": {
				"type":     "object",
				"required": []any{"format", "arch", "bit_width", "section_count", "stripped"},
				"properties": map[string]any{
					"format":                 map[string]any{"type": "string", "const": prof.Format},
					"arch":                   map[string]any{"type": "string"},
					"bit_width":              map[string]any{"type": "integer", "enum": []any{32, 64}},
					"section_count":          map[string]any{"type": "integer", "minimum": 0},
					"imported_library_count": map[string]any{"type": "integer", "minimum": 0},
					"exported_symbol_count":  map[string]any{"type": "integer", "minimum": 0},
					"stripped":               map[string]any{"type": "boolean"},
					"capability_hints": map[string]any{
						"type":  "array",
						"items": map[string]any{"type": "string"},
					},
				},
			},
		},
		Interfaces: []schemas.InterfaceSpec{
			{
				ID:         "IF-BIN-RUNTIME",
				Kind:       "library_api",
				Invariants: invariants,
			},
		},
		WireConstants: []schemas.WireInteroperabilityConstant{},
		ConformanceTests: []schemas.ConformanceTest{
			{
				ID:         "CONF-0001",
				FeatureID:  "FEAT-0001",
				Priority:   "required",
				OracleMode: "golden_fixture",
				Runner:     "library",
				Input: map[string]any{
					"format": prof.Format,
					"arch":   prof.Arch,
				},
				Expected: map[string]any{
					"format":           prof.Format,
					"capability_hints": prof.CapabilityHints,
				},
				Normalizers: []string{"canonical_json"},
				TimeoutMS:   5000,
			},
		},
		Ambiguities: []string{},
		Metadata: map[string]any{
			"format":                prof.Format,
			"arch":                  prof.Arch,
			"bit_width":             prof.BitWidth,
			"section_count":         prof.SectionCount,
			"imported_libraries":    prof.ImportedLibraries,
			"exported_symbol_count": prof.ExportedSymbolCount,
			"symbol_count":          prof.SymbolCount,
			"stripped":              prof.Stripped,
			"capability_hints":      prof.CapabilityHints,
		},
	}

	if prof.MagicHex != "" && prof.MagicName != "" {
		frag.WireConstants = append(frag.WireConstants, schemas.WireInteroperabilityConstant{
			Name:          prof.MagicName,
			Value:         prof.MagicHex,
			Justification: "Native executable container format header magic bytes",
		})
	}

	if prof.Stripped {
		frag.Ambiguities = append(frag.Ambiguities, "Target binary has stripped symbol tables; pair static profile with dynamic black-box probing")
	}

	return frag, nil
}

func resolveBinaryTarget(target TargetRef) (string, error) {
	p := strings.TrimSpace(target.Path)
	if p == "" {
		return "", errors.New("binary-static: target.path is required")
	}
	info, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("binary-static: stat target %s: %w", p, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("binary-static: target %s is a directory, expected native executable", p)
	}
	return filepath.Abs(p)
}

func inspectNativeBinary(path string) (binaryProfile, error) {
	hdr, err := readMagicPrefix(path, 8)
	if err != nil {
		return binaryProfile{}, fmt.Errorf("binary-static: read header: %w", err)
	}

	if len(hdr) >= 4 && hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return inspectELF(path)
	}
	if len(hdr) >= 2 && hdr[0] == 'M' && hdr[1] == 'Z' {
		return inspectPE(path)
	}
	if isMachOMagic(hdr) {
		return inspectMachO(path, hdr[:4])
	}

	// Fallback probe order in case magic detection needs stdlib verification.
	if prof, err := inspectELF(path); err == nil {
		return prof, nil
	}
	if prof, err := inspectMachO(path, hdr); err == nil {
		return prof, nil
	}
	if prof, err := inspectPE(path); err == nil {
		return prof, nil
	}
	return binaryProfile{}, fmt.Errorf("binary-static: %s is not a supported ELF, PE, or Mach-O executable", filepath.Base(path))
}

func inspectELF(path string) (binaryProfile, error) {
	f, err := elf.Open(path)
	if err != nil {
		return binaryProfile{}, fmt.Errorf("binary-static: open ELF: %w", err)
	}
	defer func() { _ = f.Close() }()

	bitWidth := 64
	if f.Class == elf.ELFCLASS32 {
		bitWidth = 32
	}

	sections := make([]string, 0)
	for _, sec := range f.Sections {
		if sec == nil {
			continue
		}
		if name := sanitizeSectionName(sec.Name); name != "" && isStandardSectionName(name) {
			sections = append(sections, name)
		}
	}

	rawLibs, _ := f.ImportedLibraries()
	libs := sanitizeLibraryList(rawLibs)

	symCount := 0
	stripped := false
	syms, symErr := f.Symbols()
	if errors.Is(symErr, elf.ErrNoSymbols) {
		stripped = true
	} else if symErr == nil {
		symCount = len(syms)
		if symCount == 0 {
			stripped = true
		}
	}

	exported := 0
	if dynSyms, dynErr := f.DynamicSymbols(); dynErr == nil {
		for _, s := range dynSyms {
			if s.Section != elf.SHN_UNDEF && elf.ST_BIND(s.Info) != elf.STB_LOCAL {
				exported++
			}
		}
	}

	return binaryProfile{
		Format:              "elf",
		MagicHex:            "hex:7f454c46",
		MagicName:           "elf_magic_hex",
		Arch:                normalizeELFArch(f.Machine),
		BitWidth:            bitWidth,
		SectionCount:        len(f.Sections),
		StandardSections:    dedupeStrings(sections),
		ImportedLibraries:   libs,
		ExportedSymbolCount: exported,
		SymbolCount:         symCount,
		Stripped:            stripped,
		CapabilityHints:     inferBinaryCapabilities(libs, sections),
	}, nil
}

func inspectPE(path string) (binaryProfile, error) {
	f, err := pe.Open(path)
	if err != nil {
		return binaryProfile{}, fmt.Errorf("binary-static: open PE: %w", err)
	}
	defer func() { _ = f.Close() }()

	bitWidth := 32
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); ok {
		bitWidth = 64
	}

	sections := make([]string, 0)
	for _, sec := range f.Sections {
		if sec == nil {
			continue
		}
		if name := sanitizeSectionName(sec.Name); name != "" && isStandardSectionName(name) {
			sections = append(sections, name)
		}
	}

	rawLibs, _ := f.ImportedLibraries()
	libs := sanitizeLibraryList(rawLibs)

	symCount := len(f.Symbols)
	stripped := symCount == 0

	return binaryProfile{
		Format:              "pe",
		MagicHex:            "hex:4d5a",
		MagicName:           "pe_magic_hex",
		Arch:                normalizePEArch(f.Machine),
		BitWidth:            bitWidth,
		SectionCount:        len(f.Sections),
		StandardSections:    dedupeStrings(sections),
		ImportedLibraries:   libs,
		ExportedSymbolCount: 0,
		SymbolCount:         symCount,
		Stripped:            stripped,
		CapabilityHints:     inferBinaryCapabilities(libs, sections),
	}, nil
}

func inspectMachO(path string, magicPrefix []byte) (binaryProfile, error) {
	if fat, err := macho.OpenFat(path); err == nil {
		defer func() { _ = fat.Close() }()
		if len(fat.Arches) == 0 {
			return binaryProfile{}, errors.New("binary-static: fat Mach-O contains no architectures")
		}
		primary := fat.Arches[0].File
		prof := profileMachOFile(primary, magicPrefix)
		prof.Format = "macho-fat"
		arches := make([]string, 0, len(fat.Arches))
		for _, a := range fat.Arches {
			arches = append(arches, normalizeMachOArch(a.Cpu))
		}
		prof.ArchSlices = dedupeStrings(arches)
		prof.Arch = strings.Join(prof.ArchSlices, "+")
		return prof, nil
	}

	f, err := macho.Open(path)
	if err != nil {
		return binaryProfile{}, fmt.Errorf("binary-static: open Mach-O: %w", err)
	}
	defer func() { _ = f.Close() }()
	return profileMachOFile(f, magicPrefix), nil
}

func profileMachOFile(f *macho.File, magicPrefix []byte) binaryProfile {
	bitWidth := 32
	if f.Magic == macho.Magic64 {
		bitWidth = 64
	}

	sections := make([]string, 0)
	for _, sec := range f.Sections {
		if sec == nil {
			continue
		}
		if name := sanitizeSectionName(sec.Name); name != "" && isStandardSectionName(name) {
			sections = append(sections, name)
		}
	}

	rawLibs, _ := f.ImportedLibraries()
	libs := sanitizeLibraryList(rawLibs)

	symCount := 0
	exported := 0
	stripped := true
	if f.Symtab != nil && len(f.Symtab.Syms) > 0 {
		symCount = len(f.Symtab.Syms)
		// Go -s -w on Mach-O may leave only a few dynamic external stubs or zero local debug syms.
		nonDebug := 0
		for _, s := range f.Symtab.Syms {
			const nExt = 0x01
			const nType = 0x0e
			const nSect = 0x0e
			if s.Type&nExt != 0 && s.Type&nType == nSect {
				exported++
			}
			if s.Type&0xe0 == 0 { // not STAB debug entry
				nonDebug++
			}
		}
		// Treat as stripped when no DWARF segment/sections exist and symbol table is absent or minimal.
		hasDwarf := false
		for _, sec := range f.Sections {
			if sec != nil && strings.Contains(strings.ToLower(sec.Seg), "dwarf") {
				hasDwarf = true
				break
			}
		}
		stripped = !hasDwarf && nonDebug <= 16
	}

	magicHex := ""
	if len(magicPrefix) >= 4 {
		magicHex = "hex:" + hex.EncodeToString(magicPrefix[:4])
	}

	return binaryProfile{
		Format:              "macho",
		MagicHex:            magicHex,
		MagicName:           "macho_magic_hex",
		Arch:                normalizeMachOArch(f.Cpu),
		BitWidth:            bitWidth,
		SectionCount:        len(f.Sections),
		StandardSections:    dedupeStrings(sections),
		ImportedLibraries:   libs,
		ExportedSymbolCount: exported,
		SymbolCount:         symCount,
		Stripped:            stripped,
		CapabilityHints:     inferBinaryCapabilities(libs, sections),
	}
}

func readMagicPrefix(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, n)
	readN, err := f.Read(buf)
	if err != nil && readN == 0 {
		return nil, err
	}
	return buf[:readN], nil
}

func sanitizeSectionName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || !reSafeSectionName.MatchString(trimmed) || reUnsafeBinarySym.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

func isStandardSectionName(name string) bool {
	switch strings.ToLower(name) {
	case ".text", ".rodata", ".data", ".bss", ".rdata", ".idata", ".edata", ".pdata", ".reloc",
		".init", ".fini", ".plt", ".got", ".dynamic", ".dynsym", ".dynstr",
		"__text", "__const", "__cstring", "__data", "__bss", "__rodata", "__gopclntab":
		return true
	default:
		return false
	}
}

func sanitizeLibraryList(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		base := filepath.Base(strings.TrimSpace(entry))
		if base == "" || base == "." || base == "/" {
			continue
		}
		if !reSafeLibraryBasename.MatchString(base) || reUnsafeBinarySym.MatchString(base) {
			continue
		}
		if !slices.Contains(out, base) {
			out = append(out, base)
		}
	}
	sort.Strings(out)
	return out
}

func inferBinaryCapabilities(libs, sections []string) []string {
	hints := map[string]bool{
		"native-process-execution": true,
	}
	for _, lib := range libs {
		lower := strings.ToLower(lib)
		switch {
		case strings.Contains(lower, "ssl") || strings.Contains(lower, "crypto") || strings.Contains(lower, "security") || strings.Contains(lower, "bcrypt"):
			hints["tls-cryptography"] = true
		case strings.Contains(lower, "pthread") || strings.Contains(lower, "thread"):
			hints["concurrency-threading"] = true
		case strings.Contains(lower, "sqlite"):
			hints["embedded-sql-storage"] = true
		case strings.Contains(lower, "curl") || strings.Contains(lower, "ws2_32") || strings.Contains(lower, "cfnetwork") || strings.Contains(lower, "resolv"):
			hints["network-sockets"] = true
		case strings.Contains(lower, "libz") || strings.Contains(lower, "zlib") || strings.Contains(lower, "zstd"):
			hints["stream-compression"] = true
		case strings.Contains(lower, "libc") || strings.Contains(lower, "libsystem") || strings.Contains(lower, "kernel32") || strings.Contains(lower, "msvcrt"):
			hints["os-runtime-io"] = true
		}
	}
	for _, sec := range sections {
		if strings.EqualFold(sec, ".rodata") || strings.EqualFold(sec, "__rodata") || strings.EqualFold(sec, ".rdata") {
			hints["embedded-readonly-data"] = true
		}
	}
	out := make([]string, 0, len(hints))
	for k := range hints {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func normalizeELFArch(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_AARCH64:
		return "arm64"
	case elf.EM_386:
		return "386"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv64"
	default:
		return sanitizeSlug(m.String())
	}
}

func normalizePEArch(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "386"
	case pe.IMAGE_FILE_MACHINE_ARM, pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm"
	default:
		return fmt.Sprintf("pe-arch-%x", m)
	}
}

func normalizeMachOArch(c macho.Cpu) string {
	switch c {
	case macho.CpuAmd64:
		return "amd64"
	case macho.CpuArm64:
		return "arm64"
	case macho.Cpu386:
		return "386"
	case macho.CpuArm:
		return "arm"
	default:
		return sanitizeSlug(c.String())
	}
}

// isNativeExecutableFile performs a fast header check for ELF, PE, or Mach-O binaries.
func isNativeExecutableFile(path string) bool {
	hdr, err := readMagicPrefix(path, 8)
	if err != nil || len(hdr) < 4 {
		return false
	}
	if hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' {
		return true
	}
	if hdr[0] == 'M' && hdr[1] == 'Z' {
		return true
	}
	return isMachOMagic(hdr)
}
