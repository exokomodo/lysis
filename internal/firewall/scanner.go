package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/exokomodo/lysis/internal/schemas"
)

// Severity classifies a Contamination Scanner finding.
type Severity string

// Contamination finding severities.
const (
	SeverityError   Severity = "ERROR"
	SeverityWarning Severity = "WARNING"
)

// Finding describes a single diagnostic emitted by the 5-stage Contamination Scanner.
type Finding struct {
	Stage       int      `json:"stage"`
	StageName   string   `json:"stage_name"`
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	JSONPointer string   `json:"json_pointer,omitempty"`
	Line        int      `json:"line,omitempty"`
	Message     string   `json:"message"`
	Snippet     string   `json:"snippet,omitempty"`
}

// StageSummary aggregates pass/error/warning counts for one scanner stage.
type StageSummary struct {
	Stage    int    `json:"stage"`
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Errors   int    `json:"errors"`
	Warnings int    `json:"warnings"`
}

// ContaminationReport is the structured output written to firewall/contamination-report.json.
type ContaminationReport struct {
	ScannerVersion  string                `json:"scanner_version"`
	RunID           string                `json:"run_id"`
	Mode            schemas.OperatingMode `json:"mode"`
	ScannedAt       string                `json:"scanned_at"`
	Passed          bool                  `json:"passed"`
	Errors          int                   `json:"errors"`
	Warnings        int                   `json:"warnings"`
	MaxNgramOverlap int                   `json:"max_ngram_overlap"`
	MaxJaccard      float64               `json:"max_jaccard"`
	FilesScanned    []string              `json:"files_scanned"`
	Stages          []StageSummary        `json:"stages"`
	Findings        []Finding             `json:"findings"`
}

var stageNames = map[int]string{
	1: "schema_validation",
	2: "code_leak_detection",
	3: "ngram_similarity_scan",
	4: "wire_constant_allowlist",
	5: "asset_and_trademark_hygiene",
}

var bannedSourceFieldNames = map[string]bool{
	"source_code":     true,
	"raw_source":      true,
	"decompiled_code": true,
	"decompiled":      true,
	"disassembly":     true,
	"assembly":        true,
	"asm":             true,
	"pseudocode":      true,
	"ast_dump":        true,
	"bytecode_dump":   true,
	"raw_code":        true,
	"original_source": true,
	"c_code":          true,
	"js_code":         true,
	"python_code":     true,
	"source_snippet":  true,
}

var blockedAssetExtensions = map[string]bool{
	".svg":   true,
	".css":   true,
	".png":   true,
	".jpg":   true,
	".jpeg":  true,
	".gif":   true,
	".webp":  true,
	".ico":   true,
	".bmp":   true,
	".tiff":  true,
	".tif":   true,
	".ttf":   true,
	".otf":   true,
	".woff":  true,
	".woff2": true,
	".eot":   true,
	".mp3":   true,
	".wav":   true,
	".ogg":   true,
	".flac":  true,
	".aac":   true,
	".mp4":   true,
	".webm":  true,
	".mov":   true,
	".avi":   true,
	".pdf":   true,
	".exe":   true,
	".dll":   true,
	".so":    true,
	".dylib": true,
	".a":     true,
	".o":     true,
	".obj":   true,
	".class": true,
	".jar":   true,
	".pyc":   true,
	".wasm":  true,
}

var (
	reGhidraIdiom    = regexp.MustCompile(`\b(?:FUN_[0-9a-fA-F]{4,}|DAT_[0-9a-fA-F]{4,}|(?:param|local)_[0-9a-fA-F]+|(?:uVar|iVar|pcVar|puVar|pvVar|bVar|lVar)[0-9]+|undefined[1248]|CONCAT[0-9]+|ZEXT[0-9]+|SEXT[0-9]+)\b`)
	reRadareIdiom    = regexp.MustCompile(`\b(?:(?:fcn|sym|sub|loc|reloc)\.[A-Za-z0-9_.$]{2,}|sub_[0-9a-fA-F]{4,})\b`)
	reAsmInstruction = regexp.MustCompile(`(?i)(?:^|[\n;])\s*(?:0x[0-9a-fA-F]+:\s*)?(?:mov[qlwb]?|lea[ql]?|push[ql]?|pop[ql]?|call[ql]?|jmp|jne|je|jz|jnz|cmp[qlwb]?|sub[qlwb]?|add[qlwb]?|xor[qlwb]?|ret[ql]?|ldr|str|stp|ldp|adrp|bl|bx|i32\.const|i64\.load|local\.get|call_indirect)\s+(?:%[a-z0-9]+|[er]?[abcd]x|[er]?[sd]i|[er]?[bs]p|r(?:1[0-5]|[89])[dwb]?|[xw](?:[12]?[0-9]|30)|\[[^\]]+\]|0x[0-9a-fA-F]+)`)
	reCodeFence      = regexp.MustCompile("(?i)```\\s*(c|cc|cpp|cxx|h|asm|x86|arm|arm64|ghidra|python|py|js|javascript|ts|typescript|go|golang|rust|rs|java|csharp|cs|wat|wasm|decompiled)\\b")
	reDecompiledC    = regexp.MustCompile(`(?:\bint\s+[A-Za-z_]\w*\s*\([^)]*\)\s*\{|#include\s*[<"][^>"]+[>"]|\bvoid\s*\*\s*[A-Za-z_]\w*|\bfprintf\s*\(\s*stderr\b|\breturn\s+0x[0-9a-fA-F]+\s*;)`)
	rePythonAST      = regexp.MustCompile(`\b(?:Module\(body=\[|FunctionDef\(name=|Call\(func=Name\(|Assign\(targets=\[)`)
	reMinifiedJS     = regexp.MustCompile(`(?:var\s+[a-zA-Z_$]\w*=function\(|Object\.defineProperty\(exports|!function\([a-zA-Z0-9_,$]+\)\{)`)
	reSourceFileRef  = regexp.MustCompile(`\b[A-Za-z0-9_./-]+\.(?:c|cc|cpp|cxx|h|hpp|go|py|rs|js|ts|jsx|tsx|java|cs|rb|php|swift|kt|m|mm|s|asm):\d+(?::\d+)?\b|File\s+"[^"]+\.py",\s+line\s+\d+`)
	reRoomAPathLeak  = regexp.MustCompile(`(?i)(?:^|[\s"'(/\\])(?:room-a|room_a)[/\\](?:target|captures|fragments|candidate-spec)`)
	reEmbeddedSVG    = regexp.MustCompile(`(?is)<svg\b[^>]*>.*?</svg>`)
	reDataURIAsset   = regexp.MustCompile(`(?i)data:(?:image|font|audio|video)/[a-z0-9.+-]+;base64,`)
	reProprietary    = regexp.MustCompile(`(?i)\b(?:all\s+rights\s+reserved|proprietary\s+and\s+confidential|unauthorized\s+reproduction\s+of\s+this)\b`)
	reCopyrightLine  = regexp.MustCompile(`(?i)\bcopyright\s*(?:\(c\)|©)?\s*\d{4}[^\n"]*`)
	reAutoCanary     = regexp.MustCompile(`\b(?:LYSIS_CANARY_[A-Za-z0-9_-]+|CANARY_[A-Za-z0-9_-]{4,})\b`)
	reTokenWord      = regexp.MustCompile(`[a-z0-9]+`)
)

// ScanWorkspace executes the deterministic 5-stage Contamination Scanner over
// ws.SanitizedBundleDir() against Room A's corpus in ws.RoomATargetDir() and ws.RoomACapturesDir(),
// and writes the structured report to ws.ContaminationReportPath().
func ScanWorkspace(ws *Workspace) (*ContaminationReport, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}
	cfg := ws.Config.Scanner.WithDefaults()
	bundleDir := ws.SanitizedBundleDir()

	files, err := collectBundleFiles(bundleDir)
	if err != nil {
		return nil, fmt.Errorf("collect sanitized bundle files: %w", err)
	}

	report := &ContaminationReport{
		ScannerVersion: ScannerVersion,
		RunID:          ws.Config.RunID,
		Mode:           ws.Config.Mode,
		ScannedAt:      time.Now().UTC().Format(time.RFC3339),
		FilesScanned:   make([]string, 0, len(files)),
		Findings:       []Finding{},
	}

	if len(files) == 0 {
		report.Findings = append(report.Findings, Finding{
			Stage:     1,
			StageName: stageNames[1],
			RuleID:    "EMPTY_BUNDLE",
			Severity:  SeverityError,
			File:      SanitizedBundleDirName,
			Message:   "sanitized-bundle directory contains no artifacts to audit",
		})
	}

	loadedFiles := make([]bundleFile, 0, len(files))
	for _, rel := range files {
		report.FilesScanned = append(report.FilesScanned, rel)
		abs := filepath.Join(bundleDir, filepath.FromSlash(rel))
		data, readErr := os.ReadFile(abs)
		if readErr != nil {
			return nil, fmt.Errorf("read sanitized artifact %s: %w", rel, readErr)
		}
		bf := bundleFile{
			RelPath: rel,
			AbsPath: abs,
			Data:    data,
		}
		if strings.HasSuffix(strings.ToLower(rel), ".json") {
			var parsed any
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if err := dec.Decode(&parsed); err == nil {
				bf.IsJSON = true
				bf.ParsedJSON = parsed
			}
		}
		loadedFiles = append(loadedFiles, bf)
	}

	// Stage 4 runs first to build the validated wire-interoperability constant allowlist
	// used by Stages 2 and 3; findings keep stage=4 and are sorted deterministically at the end.
	allowlist, stage4Findings := runStage4WireConstants(loadedFiles, cfg)

	stage1Findings := runStage1SchemaValidation(loadedFiles, ws.Config.Mode)
	stage2Findings := runStage2CodeLeakDetection(loadedFiles, allowlist)
	corpus, err := buildRoomACorpus(ws, cfg)
	if err != nil {
		return nil, fmt.Errorf("build room-a similarity corpus: %w", err)
	}
	stage3Findings, maxOverlap, maxJaccard := runStage3SimilarityScan(loadedFiles, corpus, allowlist, cfg)
	stage5Findings := runStage5AssetAndTrademarkCheck(loadedFiles, cfg)

	report.MaxNgramOverlap = maxOverlap
	report.MaxJaccard = math.Round(maxJaccard*10000) / 10000

	report.Findings = append(report.Findings, stage1Findings...)
	report.Findings = append(report.Findings, stage2Findings...)
	report.Findings = append(report.Findings, stage3Findings...)
	report.Findings = append(report.Findings, stage4Findings...)
	report.Findings = append(report.Findings, stage5Findings...)

	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Stage != report.Findings[j].Stage {
			return report.Findings[i].Stage < report.Findings[j].Stage
		}
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		if report.Findings[i].JSONPointer != report.Findings[j].JSONPointer {
			return report.Findings[i].JSONPointer < report.Findings[j].JSONPointer
		}
		return report.Findings[i].Line < report.Findings[j].Line
	})

	stageErrs := make(map[int]int, 5)
	stageWarns := make(map[int]int, 5)
	for _, f := range report.Findings {
		switch f.Severity {
		case SeverityError:
			report.Errors++
			stageErrs[f.Stage]++
		case SeverityWarning:
			report.Warnings++
			stageWarns[f.Stage]++
		}
	}

	report.Stages = make([]StageSummary, 0, 5)
	for s := 1; s <= 5; s++ {
		report.Stages = append(report.Stages, StageSummary{
			Stage:    s,
			Name:     stageNames[s],
			Passed:   stageErrs[s] == 0,
			Errors:   stageErrs[s],
			Warnings: stageWarns[s],
		})
	}
	report.Passed = report.Errors == 0

	if err := WriteContaminationReport(ws.ContaminationReportPath(), report); err != nil {
		return nil, err
	}
	return report, nil
}

var sourceTreeSkippedDirs = map[string]bool{
	".git":         true,
	"build":        true,
	"dist":         true,
	"node_modules": true,
	"target":       true,
	".venv":        true,
	"__pycache__":  true,
}

// ScanSourceTree executes the deterministic 5-stage Contamination Scanner over a Room B
// target repository source tree against Room A's corpus without overwriting the Stage 2
// firewall contamination report.
func ScanSourceTree(ws *Workspace, targetDir string) (*ContaminationReport, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}
	if strings.TrimSpace(targetDir) == "" {
		targetDir = ws.RoomBTargetRepoDir()
	}
	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve source tree dir: %w", err)
	}
	info, err := os.Stat(absDir)
	if err != nil {
		return nil, fmt.Errorf("stat source tree %s: %w", absDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("source tree %s is not a directory", absDir)
	}

	cfg := ws.Config.Scanner.WithDefaults()
	files, err := collectSourceTreeFiles(absDir)
	if err != nil {
		return nil, fmt.Errorf("collect source tree files: %w", err)
	}

	report := &ContaminationReport{
		ScannerVersion: ScannerVersion,
		RunID:          ws.Config.RunID,
		Mode:           ws.Config.Mode,
		ScannedAt:      time.Now().UTC().Format(time.RFC3339),
		FilesScanned:   make([]string, 0, len(files)),
		Findings:       []Finding{},
	}

	loadedFiles := make([]bundleFile, 0, len(files))
	for _, rel := range files {
		report.FilesScanned = append(report.FilesScanned, rel)
		abs := filepath.Join(absDir, filepath.FromSlash(rel))
		data, readErr := os.ReadFile(abs)
		if readErr != nil {
			return nil, fmt.Errorf("read source tree file %s: %w", rel, readErr)
		}
		bf := bundleFile{
			RelPath: rel,
			AbsPath: abs,
			Data:    data,
		}
		if strings.HasSuffix(strings.ToLower(rel), ".json") {
			var parsed any
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if decErr := dec.Decode(&parsed); decErr == nil {
				bf.IsJSON = true
				bf.ParsedJSON = parsed
			}
		}
		loadedFiles = append(loadedFiles, bf)
	}

	// Stage 4: Build wire constant allowlist from promoted specs (or target repo specs/).
	allowSourceFiles := loadedFiles
	if specBytes, readErr := os.ReadFile(filepath.Join(ws.RoomBSpecsDir(), schemas.BehavioralSpecSchema)); readErr == nil {
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(specBytes))
		dec.UseNumber()
		if decErr := dec.Decode(&parsed); decErr == nil {
			allowSourceFiles = append([]bundleFile{{
				RelPath:    schemas.BehavioralSpecSchema,
				Data:       specBytes,
				IsJSON:     true,
				ParsedJSON: parsed,
			}}, loadedFiles...)
		}
	}
	allowlist, stage4Findings := runStage4WireConstants(allowSourceFiles, cfg)

	// Stage 1: Validate any canonical Lysis specs under specs/ and ban raw source fields in JSON.
	stage1Findings := runStage1SourceTreeValidation(loadedFiles, ws.Config.Mode)

	// Stage 2: Scan all Room B source & doc files for decompiler symbols, raw assembly, and Room A path leaks.
	stage2Findings := runStage2SourceTreeLeakDetection(loadedFiles, allowlist)

	// Stage 3: Build Room A corpus and detect canary strings, consecutive token overlap, and Jaccard similarity.
	corpus, err := buildRoomACorpus(ws, cfg)
	if err != nil {
		return nil, fmt.Errorf("build room-a similarity corpus: %w", err)
	}
	stage3Findings, maxOverlap, maxJaccard := runStage3SimilarityScan(loadedFiles, corpus, allowlist, cfg)

	// Stage 5: Asset, copyright, and trademark hygiene check.
	stage5Findings := runStage5AssetAndTrademarkCheck(loadedFiles, cfg)

	report.MaxNgramOverlap = maxOverlap
	report.MaxJaccard = math.Round(maxJaccard*10000) / 10000

	report.Findings = append(report.Findings, stage1Findings...)
	report.Findings = append(report.Findings, stage2Findings...)
	report.Findings = append(report.Findings, stage3Findings...)
	report.Findings = append(report.Findings, stage4Findings...)
	report.Findings = append(report.Findings, stage5Findings...)

	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].Stage != report.Findings[j].Stage {
			return report.Findings[i].Stage < report.Findings[j].Stage
		}
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		if report.Findings[i].JSONPointer != report.Findings[j].JSONPointer {
			return report.Findings[i].JSONPointer < report.Findings[j].JSONPointer
		}
		return report.Findings[i].Line < report.Findings[j].Line
	})

	stageErrs := make(map[int]int, 5)
	stageWarns := make(map[int]int, 5)
	for _, f := range report.Findings {
		switch f.Severity {
		case SeverityError:
			report.Errors++
			stageErrs[f.Stage]++
		case SeverityWarning:
			report.Warnings++
			stageWarns[f.Stage]++
		}
	}

	report.Stages = make([]StageSummary, 0, 5)
	for s := 1; s <= 5; s++ {
		report.Stages = append(report.Stages, StageSummary{
			Stage:    s,
			Name:     stageNames[s],
			Passed:   stageErrs[s] == 0,
			Errors:   stageErrs[s],
			Warnings: stageWarns[s],
		})
	}
	report.Passed = report.Errors == 0
	return report, nil
}

func collectSourceTreeFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != dir && sourceTreeSkippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func runStage1SourceTreeValidation(files []bundleFile, mode schemas.OperatingMode) []Finding {
	var findings []Finding
	for _, bf := range files {
		if !strings.HasSuffix(strings.ToLower(bf.RelPath), ".json") || !bf.IsJSON {
			continue
		}
		if strings.HasPrefix(bf.RelPath, "specs/") && !strings.HasPrefix(bf.RelPath, "specs/fixtures/") {
			if schemaName := resolveSchemaForFile(bf); schemaName != "" {
				issues, err := ValidateAgainstSchema(schemaName, bf.Data)
				if err != nil {
					findings = append(findings, Finding{
						Stage:       1,
						StageName:   stageNames[1],
						RuleID:      "SCHEMA_ENGINE_ERROR",
						Severity:    SeverityError,
						File:        bf.RelPath,
						JSONPointer: "/",
						Message:     err.Error(),
					})
				}
				for _, issue := range issues {
					findings = append(findings, Finding{
						Stage:       1,
						StageName:   stageNames[1],
						RuleID:      "SCHEMA_VIOLATION",
						Severity:    SeverityError,
						File:        bf.RelPath,
						JSONPointer: issue.JSONPointer,
						Message:     issue.Message,
					})
				}
				if schemaName == schemas.BehavioralSpecSchema && mode == schemas.ModeCleanRoom {
					if obj, ok := bf.ParsedJSON.(map[string]any); ok {
						if sanitized, ok := obj["clean_room_sanitized"].(bool); ok && !sanitized {
							findings = append(findings, Finding{
								Stage:       1,
								StageName:   stageNames[1],
								RuleID:      "UNSANITIZED_SPEC_FLAG",
								Severity:    SeverityError,
								File:        bf.RelPath,
								JSONPointer: "/clean_room_sanitized",
								Message:     "behavioral-spec.v1.json must set clean_room_sanitized=true in clean-room mode",
							})
						}
					}
				}
			}
		}

		walkJSONObjects(bf.ParsedJSON, nil, func(ptr string, key string, _ any) {
			if bannedSourceFieldNames[strings.ToLower(key)] {
				findings = append(findings, Finding{
					Stage:       1,
					StageName:   stageNames[1],
					RuleID:      "BANNED_SOURCE_FIELD",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: ptr,
					Message:     fmt.Sprintf("banned raw source-code field %q is prohibited in clean-room artifacts", key),
				})
			}
		})
	}
	return findings
}

func runStage2SourceTreeLeakDetection(files []bundleFile, allow wireAllowlist) []Finding {
	var findings []Finding
	for _, bf := range files {
		if bf.IsJSON {
			walkJSONStrings(bf.ParsedJSON, nil, func(ptr, s string) {
				if strings.HasPrefix(ptr, "/wire_interoperability_constants/") && allow.contains(s) {
					return
				}
				findings = append(findings, scanSourceTreeTextForLeaks(bf.RelPath, ptr, 0, s)...)
			})
			continue
		}
		if !isLikelyText(bf.Data) {
			continue
		}
		lines := strings.Split(string(bf.Data), "\n")
		for idx, line := range lines {
			findings = append(findings, scanSourceTreeTextForLeaks(bf.RelPath, "", idx+1, line)...)
		}
	}
	return findings
}

func scanSourceTreeTextForLeaks(file, ptr string, line int, text string) []Finding {
	var findings []Finding
	add := func(ruleID, msg, match string) {
		findings = append(findings, Finding{
			Stage:       2,
			StageName:   stageNames[2],
			RuleID:      ruleID,
			Severity:    SeverityError,
			File:        file,
			JSONPointer: ptr,
			Line:        line,
			Message:     msg,
			Snippet:     truncateSnippet(match, 96),
		})
	}

	if m := reGhidraIdiom.FindString(text); m != "" {
		add("GHIDRA_DECOMPILER_LEAK", fmt.Sprintf("Ghidra decompiler symbol/idiom %q detected", m), m)
	}
	if m := reRadareIdiom.FindString(text); m != "" {
		add("RADARE2_SYMBOL_LEAK", fmt.Sprintf("radare2/disassembler symbol %q detected", m), m)
	}
	if m := reAsmInstruction.FindString(text); m != "" {
		add("ASSEMBLY_LEAK", "raw assembly instruction sequence detected", strings.TrimSpace(m))
	}
	if m := rePythonAST.FindString(text); m != "" {
		add("PYTHON_AST_LEAK", "raw Python AST dump detected", m)
	}
	if m := reMinifiedJS.FindString(text); m != "" || isMinifiedJSLine(text) {
		snippet := m
		if snippet == "" {
			snippet = text
		}
		add("MINIFIED_JS_LEAK", "minified JavaScript payload detected", snippet)
	}
	if m := reRoomAPathLeak.FindString(text); m != "" {
		add("ROOM_A_PATH_LEAK", "Room A internal directory path leaked into Room B source tree", strings.TrimSpace(m))
	}
	return findings
}

// RunAudit executes ScanWorkspace and records firewall_scan_passed or firewall_scan_failed
// in the workspace's hash-chained provenance ledger.
func RunAudit(ws *Workspace) (*ContaminationReport, schemas.ProvenanceAuditEntry, error) {
	report, err := ScanWorkspace(ws)
	if err != nil {
		return nil, schemas.ProvenanceAuditEntry{}, err
	}

	event := "firewall_scan_passed"
	if !report.Passed {
		event = "firewall_scan_failed"
	}
	errs := report.Errors
	warns := report.Warnings
	overlap := report.MaxNgramOverlap

	entry, err := AppendLedgerEntry(ws.ProvenanceLedgerPath(), schemas.ProvenanceAuditEntry{
		Timestamp:       report.ScannedAt,
		Event:           event,
		Mode:            ws.Config.Mode,
		Compartment:     schemas.CompartmentFirewall,
		NodeID:          "firewall_audit",
		ScannerVersion:  report.ScannerVersion,
		Errors:          &errs,
		Warnings:        &warns,
		MaxNgramOverlap: &overlap,
		Metadata: map[string]any{
			"run_id":        report.RunID,
			"files_scanned": len(report.FilesScanned),
			"max_jaccard":   report.MaxJaccard,
		},
	})
	if err != nil {
		return report, schemas.ProvenanceAuditEntry{}, fmt.Errorf("record audit ledger entry: %w", err)
	}
	return report, entry, nil
}

// WriteContaminationReport writes report as indented JSON to path.
func WriteContaminationReport(path string, report *ContaminationReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create report directory: %w", err)
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal contamination report: %w", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("write contamination report %s: %w", path, err)
	}
	return nil
}

// ReadContaminationReport loads a previously written contamination-report.json file.
func ReadContaminationReport(path string) (*ContaminationReport, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read contamination report %s: %w", path, err)
	}
	var report ContaminationReport
	if err := json.Unmarshal(b, &report); err != nil {
		return nil, fmt.Errorf("parse contamination report %s: %w", path, err)
	}
	return &report, nil
}

type bundleFile struct {
	RelPath    string
	AbsPath    string
	Data       []byte
	IsJSON     bool
	ParsedJSON any
}

func collectBundleFiles(dir string) ([]string, error) {
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// --- Stage 1: Structural Schema Validation ---

func runStage1SchemaValidation(files []bundleFile, mode schemas.OperatingMode) []Finding {
	var findings []Finding
	for _, bf := range files {
		if !strings.HasSuffix(strings.ToLower(bf.RelPath), ".json") {
			continue
		}

		// Fixtures under fixtures/ are black-box data files, not top-level spec manifests,
		// but we still enforce valid JSON and ban raw source-code fields in them.
		isFixture := strings.HasPrefix(bf.RelPath, "fixtures/")

		if !bf.IsJSON {
			findings = append(findings, Finding{
				Stage:       1,
				StageName:   stageNames[1],
				RuleID:      "INVALID_JSON",
				Severity:    SeverityError,
				File:        bf.RelPath,
				JSONPointer: "/",
				Message:     "file has .json extension but is not valid JSON",
			})
			continue
		}

		if !isFixture {
			schemaName := resolveSchemaForFile(bf)
			if schemaName == "" {
				findings = append(findings, Finding{
					Stage:       1,
					StageName:   stageNames[1],
					RuleID:      "UNRECOGNIZED_SCHEMA_ARTIFACT",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: "/",
					Message:     "JSON file outside fixtures/ does not match any canonical Lysis v1 schema",
				})
			} else {
				issues, err := ValidateAgainstSchema(schemaName, bf.Data)
				if err != nil {
					findings = append(findings, Finding{
						Stage:       1,
						StageName:   stageNames[1],
						RuleID:      "SCHEMA_ENGINE_ERROR",
						Severity:    SeverityError,
						File:        bf.RelPath,
						JSONPointer: "/",
						Message:     err.Error(),
					})
				}
				for _, issue := range issues {
					findings = append(findings, Finding{
						Stage:       1,
						StageName:   stageNames[1],
						RuleID:      "SCHEMA_VIOLATION",
						Severity:    SeverityError,
						File:        bf.RelPath,
						JSONPointer: issue.JSONPointer,
						Message:     issue.Message,
					})
				}

				if schemaName == schemas.BehavioralSpecSchema && mode == schemas.ModeCleanRoom {
					if obj, ok := bf.ParsedJSON.(map[string]any); ok {
						if sanitized, ok := obj["clean_room_sanitized"].(bool); ok && !sanitized {
							findings = append(findings, Finding{
								Stage:       1,
								StageName:   stageNames[1],
								RuleID:      "UNSANITIZED_SPEC_FLAG",
								Severity:    SeverityError,
								File:        bf.RelPath,
								JSONPointer: "/clean_room_sanitized",
								Message:     "behavioral-spec.v1.json must set clean_room_sanitized=true in clean-room mode",
							})
						}
					}
				}
			}
		}

		// Recursively reject banned raw source-code / disassembly field names anywhere in JSON.
		walkJSONObjects(bf.ParsedJSON, nil, func(ptr string, key string, _ any) {
			if bannedSourceFieldNames[strings.ToLower(key)] {
				findings = append(findings, Finding{
					Stage:       1,
					StageName:   stageNames[1],
					RuleID:      "BANNED_SOURCE_FIELD",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: ptr,
					Message:     fmt.Sprintf("banned raw source-code field %q is prohibited in clean-room artifacts", key),
				})
			}
		})
	}
	return findings
}

func resolveSchemaForFile(bf bundleFile) string {
	base := filepath.Base(bf.RelPath)
	switch base {
	case schemas.FeatureInventorySchema:
		return schemas.FeatureInventorySchema
	case schemas.BehavioralSpecSchema:
		return schemas.BehavioralSpecSchema
	case schemas.ConformanceManifestSchema:
		return schemas.ConformanceManifestSchema
	case schemas.IssueSchema:
		return schemas.IssueSchema
	case schemas.ProvenanceAuditSchema:
		return schemas.ProvenanceAuditSchema
	}
	if obj, ok := bf.ParsedJSON.(map[string]any); ok {
		if sv, ok := obj["schema_version"].(string); ok {
			switch sv {
			case schemas.VersionFeatureInventory:
				return schemas.FeatureInventorySchema
			case schemas.VersionBehavioralSpec:
				return schemas.BehavioralSpecSchema
			case schemas.VersionConformanceManifest:
				return schemas.ConformanceManifestSchema
			case schemas.VersionIssue:
				return schemas.IssueSchema
			}
		}
	}
	return ""
}

// --- Stage 4: Wire-Interoperability Constant Allowlist ---

type wireAllowlist struct {
	exact map[string]bool
	lower map[string]bool
}

func (a wireAllowlist) contains(s string) bool {
	if len(a.exact) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(s)
	return a.exact[trimmed] || a.lower[strings.ToLower(trimmed)]
}

func runStage4WireConstants(files []bundleFile, cfg ScannerConfig) (wireAllowlist, []Finding) {
	allow := wireAllowlist{
		exact: make(map[string]bool),
		lower: make(map[string]bool),
	}
	var findings []Finding

	for _, bf := range files {
		if !bf.IsJSON || resolveSchemaForFile(bf) != schemas.BehavioralSpecSchema {
			continue
		}
		obj, ok := bf.ParsedJSON.(map[string]any)
		if !ok {
			continue
		}
		rawList, ok := obj["wire_interoperability_constants"].([]any)
		if !ok {
			continue
		}

		for i, item := range rawList {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			val, _ := entry["value"].(string)
			just, _ := entry["justification"].(string)
			valPtr := fmt.Sprintf("/wire_interoperability_constants/%d/value", i)
			justPtr := fmt.Sprintf("/wire_interoperability_constants/%d/justification", i)

			valid := true
			if len(val) > cfg.MaxWireConstantBytes {
				valid = false
				findings = append(findings, Finding{
					Stage:       4,
					StageName:   stageNames[4],
					RuleID:      "WIRE_CONSTANT_TOO_LONG",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: valPtr,
					Message:     fmt.Sprintf("wire_interoperability_constant exceeds max byte cap (%d > %d)", len(val), cfg.MaxWireConstantBytes),
					Snippet:     truncateSnippet(val, 80),
				})
			}

			tokCount := len(tokenize(val))
			if tokCount > cfg.MaxWireConstantTokens {
				valid = false
				findings = append(findings, Finding{
					Stage:       4,
					StageName:   stageNames[4],
					RuleID:      "WIRE_CONSTANT_TOO_MANY_TOKENS",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: valPtr,
					Message:     fmt.Sprintf("wire_interoperability_constant exceeds max token cap (%d > %d)", tokCount, cfg.MaxWireConstantTokens),
					Snippet:     truncateSnippet(val, 80),
				})
			}

			if strings.ContainsAny(val, "\r\n") || reProprietary.MatchString(val) || reGhidraIdiom.MatchString(val) || reRadareIdiom.MatchString(val) {
				valid = false
				findings = append(findings, Finding{
					Stage:       4,
					StageName:   stageNames[4],
					RuleID:      "WIRE_CONSTANT_PROSE_ABUSE",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: valPtr,
					Message:     "wire_interoperability_constant cannot contain multi-line prose, proprietary notices, or decompiler symbols",
					Snippet:     truncateSnippet(val, 80),
				})
			}

			if strings.TrimSpace(just) == "" {
				valid = false
				findings = append(findings, Finding{
					Stage:       4,
					StageName:   stageNames[4],
					RuleID:      "WIRE_CONSTANT_MISSING_JUSTIFICATION",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: justPtr,
					Message:     "wire_interoperability_constant requires a non-empty justification",
				})
			}

			if valid && strings.TrimSpace(val) != "" {
				trimmed := strings.TrimSpace(val)
				allow.exact[trimmed] = true
				allow.lower[strings.ToLower(trimmed)] = true
				if after, hasHex := strings.CutPrefix(trimmed, "hex:"); hasHex {
					if decoded, err := decodeHexString(after); err == nil && utf8.Valid(decoded) {
						decStr := string(decoded)
						allow.exact[decStr] = true
						allow.lower[strings.ToLower(decStr)] = true
					}
				}
			}
		}
	}
	return allow, findings
}

func decodeHexString(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s)%2 != 0 {
		return nil, errors.New("odd hex length")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		hi, ok1 := fromHexNibble(s[2*i])
		lo, ok2 := fromHexNibble(s[2*i+1])
		if !ok1 || !ok2 {
			return nil, errors.New("invalid hex char")
		}
		out[i] = (hi << 4) | lo
	}
	return out, nil
}

func fromHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// --- Stage 2: Code, Pseudocode & Disassembly Leak Detection ---

func runStage2CodeLeakDetection(files []bundleFile, allow wireAllowlist) []Finding {
	var findings []Finding
	for _, bf := range files {
		if bf.IsJSON {
			walkJSONStrings(bf.ParsedJSON, nil, func(ptr, s string) {
				if strings.HasPrefix(ptr, "/wire_interoperability_constants/") && allow.contains(s) {
					return
				}
				findings = append(findings, scanTextForCodeLeaks(bf.RelPath, ptr, 0, s)...)
			})
			continue
		}

		if !isLikelyText(bf.Data) {
			continue
		}
		text := string(bf.Data)
		lines := strings.Split(text, "\n")
		for idx, line := range lines {
			findings = append(findings, scanTextForCodeLeaks(bf.RelPath, "", idx+1, line)...)
		}
	}
	return findings
}

func scanTextForCodeLeaks(file, ptr string, line int, text string) []Finding {
	var findings []Finding
	add := func(ruleID, msg, match string) {
		findings = append(findings, Finding{
			Stage:       2,
			StageName:   stageNames[2],
			RuleID:      ruleID,
			Severity:    SeverityError,
			File:        file,
			JSONPointer: ptr,
			Line:        line,
			Message:     msg,
			Snippet:     truncateSnippet(match, 96),
		})
	}

	if m := reGhidraIdiom.FindString(text); m != "" {
		add("GHIDRA_DECOMPILER_LEAK", fmt.Sprintf("Ghidra decompiler symbol/idiom %q detected", m), m)
	}
	if m := reRadareIdiom.FindString(text); m != "" {
		add("RADARE2_SYMBOL_LEAK", fmt.Sprintf("radare2/disassembler symbol %q detected", m), m)
	}
	if m := reAsmInstruction.FindString(text); m != "" {
		add("ASSEMBLY_LEAK", "raw assembly instruction sequence detected", strings.TrimSpace(m))
	}
	if m := reCodeFence.FindString(text); m != "" {
		add("CODE_FENCE_LEAK", fmt.Sprintf("prohibited source/assembly fenced code block (%s) detected", strings.TrimSpace(m)), m)
	}
	if m := reDecompiledC.FindString(text); m != "" {
		add("DECOMPILED_CODE_LEAK", "C/decompiled source code construct detected", m)
	}
	if m := rePythonAST.FindString(text); m != "" {
		add("PYTHON_AST_LEAK", "raw Python AST dump detected", m)
	}
	if m := reMinifiedJS.FindString(text); m != "" || isMinifiedJSLine(text) {
		snippet := m
		if snippet == "" {
			snippet = text
		}
		add("MINIFIED_JS_LEAK", "minified JavaScript payload detected", snippet)
	}
	if m := reSourceFileRef.FindString(text); m != "" {
		add("SOURCE_FILE_LINE_LEAK", fmt.Sprintf("source file:line reference %q detected", m), m)
	}
	if m := reRoomAPathLeak.FindString(text); m != "" {
		add("ROOM_A_PATH_LEAK", "Room A internal directory path leaked into sanitized bundle", strings.TrimSpace(m))
	}
	return findings
}

func isMinifiedJSLine(s string) bool {
	if len(s) < 300 {
		return false
	}
	if !strings.Contains(s, ";") {
		return false
	}
	if !strings.Contains(s, "function(") && !strings.Contains(s, "=>{") {
		return false
	}
	spaces := strings.Count(s, " ")
	return float64(spaces)/float64(len(s)) < 0.05
}

// --- Stage 3: Rolling K-gram / Winnowing + MinHash Similarity Scan ---

type corpusDoc struct {
	Source   string
	Tokens   []string
	KGrams3  map[uint64]struct{}
	KGramsK  map[uint64]struct{}
	MinHash3 []uint64
	MinHashK []uint64
}

type kgramPos struct {
	DocIdx int
	Pos    int
}

type roomACorpus struct {
	Docs        []corpusDoc
	WinnowIndex map[uint64][]kgramPos
	KGramIndex  map[uint64][]kgramPos
	Canaries    []string
	K           int
	Window      int
	NumPerms    int
}

func buildRoomACorpus(ws *Workspace, cfg ScannerConfig) (*roomACorpus, error) {
	corpus := &roomACorpus{
		WinnowIndex: make(map[uint64][]kgramPos),
		KGramIndex:  make(map[uint64][]kgramPos),
		K:           cfg.WinnowingK,
		Window:      cfg.WinnowingWindow,
		NumPerms:    cfg.MinHashPermutations,
	}

	canarySet := make(map[string]bool)
	for _, c := range cfg.CanaryStrings {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			canarySet[trimmed] = true
		}
	}

	sourceDirs := []string{ws.RoomATargetDir(), ws.RoomACapturesDir()}
	for _, dir := range sourceDirs {
		if _, err := os.Stat(dir); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(ws.RoomADir(), p)
			rel = filepath.ToSlash(rel)

			var segments []string
			if isLikelyText(data) {
				text := string(data)
				for _, m := range reAutoCanary.FindAllString(text, -1) {
					canarySet[m] = true
				}
				segments = splitTextSegments(text)
			} else {
				printable := extractPrintableStrings(data, 4)
				joined := strings.Join(printable, "\n")
				for _, m := range reAutoCanary.FindAllString(joined, -1) {
					canarySet[m] = true
				}
				segments = printable
			}

			for _, seg := range segments {
				toks := tokenize(seg)
				if len(toks) < 3 {
					continue
				}
				corpus.addDoc(rel, toks)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	for c := range canarySet {
		corpus.Canaries = append(corpus.Canaries, c)
	}
	sort.Strings(corpus.Canaries)
	return corpus, nil
}

func (c *roomACorpus) addDoc(source string, toks []string) {
	docIdx := len(c.Docs)
	doc := corpusDoc{
		Source:  source,
		Tokens:  toks,
		KGrams3: buildKGramSet(toks, 3),
		KGramsK: buildKGramSet(toks, c.K),
	}
	if len(doc.KGrams3) > 0 {
		doc.MinHash3 = computeMinHash(doc.KGrams3, c.NumPerms)
	}
	if len(doc.KGramsK) > 0 {
		doc.MinHashK = computeMinHash(doc.KGramsK, c.NumPerms)
	}
	c.Docs = append(c.Docs, doc)

	if len(toks) >= c.K {
		hashes := rollingKGramHashes(toks, c.K)
		for pos, h := range hashes {
			c.KGramIndex[h] = append(c.KGramIndex[h], kgramPos{DocIdx: docIdx, Pos: pos})
		}
		for _, fp := range winnowFingerprints(hashes, c.Window) {
			c.WinnowIndex[fp.Hash] = append(c.WinnowIndex[fp.Hash], kgramPos{DocIdx: docIdx, Pos: fp.Pos})
		}
	}
}

func runStage3SimilarityScan(files []bundleFile, corpus *roomACorpus, allow wireAllowlist, cfg ScannerConfig) ([]Finding, int, float64) {
	var findings []Finding
	maxOverlap := 0
	maxJaccard := 0.0

	checkSegment := func(file, ptr string, line int, raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}

		// 1. Canary string check (always active, never bypassed by allowlist).
		for _, canary := range corpus.Canaries {
			if strings.Contains(raw, canary) {
				findings = append(findings, Finding{
					Stage:       3,
					StageName:   stageNames[3],
					RuleID:      "CANARY_LEAK",
					Severity:    SeverityError,
					File:        file,
					JSONPointer: ptr,
					Line:        line,
					Message:     fmt.Sprintf("planted Room A canary string %q leaked into sanitized bundle", canary),
					Snippet:     truncateSnippet(raw, 96),
				})
			}
		}

		// Allowlisted wire interoperability constants are exempted from n-gram/Jaccard overlap checks.
		if allow.contains(trimmed) {
			return
		}

		toks := tokenize(raw)
		if len(toks) == 0 {
			return
		}

		// 2. Rolling k-gram / Winnowing exact consecutive token overlap detection.
		overlap, matchedSrc, matchedSpan := longestConsecutiveOverlap(toks, corpus)
		if overlap > maxOverlap {
			maxOverlap = overlap
		}
		if overlap >= cfg.MaxConsecutiveTokens {
			findings = append(findings, Finding{
				Stage:       3,
				StageName:   stageNames[3],
				RuleID:      "NGRAM_OVERLAP",
				Severity:    SeverityError,
				File:        file,
				JSONPointer: ptr,
				Line:        line,
				Message:     fmt.Sprintf("copied %d consecutive tokens from Room A (%s), exceeding limit %d", overlap, matchedSrc, cfg.MaxConsecutiveTokens),
				Snippet:     truncateSnippet(matchedSpan, 96),
			})
		}

		// 3. MinHash + exact Jaccard similarity check for paragraphs/segments (>= 6 tokens).
		if len(toks) >= 6 {
			jacc, jaccSrc := maxSegmentJaccard(toks, corpus, cfg.MaxJaccard)
			if jacc > maxJaccard {
				maxJaccard = jacc
			}
			if jacc >= cfg.MaxJaccard {
				findings = append(findings, Finding{
					Stage:       3,
					StageName:   stageNames[3],
					RuleID:      "JACCARD_SIMILARITY",
					Severity:    SeverityError,
					File:        file,
					JSONPointer: ptr,
					Line:        line,
					Message:     fmt.Sprintf("Jaccard similarity %.2f against Room A (%s) meets/exceeds threshold %.2f", jacc, jaccSrc, cfg.MaxJaccard),
					Snippet:     truncateSnippet(raw, 96),
				})
			}
		}
	}

	for _, bf := range files {
		if bf.IsJSON {
			walkJSONStrings(bf.ParsedJSON, nil, func(ptr, s string) {
				if strings.HasPrefix(ptr, "/wire_interoperability_constants/") && allow.contains(s) {
					return
				}
				checkSegment(bf.RelPath, ptr, 0, s)
			})
			continue
		}
		if !isLikelyText(bf.Data) {
			continue
		}
		for _, p := range splitMarkdownParagraphs(string(bf.Data)) {
			checkSegment(bf.RelPath, "", p.StartLine, p.Text)
		}
	}

	return findings, maxOverlap, maxJaccard
}

func longestConsecutiveOverlap(toks []string, corpus *roomACorpus) (int, string, string) {
	if len(toks) < corpus.K || len(corpus.Docs) == 0 {
		return 0, "", ""
	}
	hashes := rollingKGramHashes(toks, corpus.K)
	bestLen := 0
	bestSrc := ""
	bestStart := 0

	// Check both Winnowing fingerprints and direct k-gram hits for guaranteed recall.
	type pair struct{ docIdx, delta int }
	seen := make(map[pair]bool)

	for pos, h := range hashes {
		hits := corpus.KGramIndex[h]
		for _, hit := range hits {
			d := pair{docIdx: hit.DocIdx, delta: pos - hit.Pos}
			if seen[d] {
				continue
			}
			seen[d] = true

			docToks := corpus.Docs[hit.DocIdx].Tokens
			i, j := pos, hit.Pos
			for i > 0 && j > 0 && toks[i-1] == docToks[j-1] {
				i--
				j--
			}
			endI, endJ := pos+corpus.K, hit.Pos+corpus.K
			for endI < len(toks) && endJ < len(docToks) && toks[endI] == docToks[endJ] {
				endI++
				endJ++
			}
			runLen := endI - i
			if runLen > bestLen {
				bestLen = runLen
				bestSrc = corpus.Docs[hit.DocIdx].Source
				bestStart = i
			}
		}
	}
	if bestLen == 0 {
		return 0, "", ""
	}
	return bestLen, bestSrc, strings.Join(toks[bestStart:bestStart+bestLen], " ")
}

func maxSegmentJaccard(toks []string, corpus *roomACorpus, threshold float64) (float64, string) {
	if len(corpus.Docs) == 0 {
		return 0, ""
	}
	k := 3
	if len(toks) >= corpus.K+4 {
		k = corpus.K
	}
	segSet := buildKGramSet(toks, k)
	if len(segSet) == 0 {
		return 0, ""
	}
	segSig := computeMinHash(segSet, corpus.NumPerms)

	best := 0.0
	bestSrc := ""
	for _, doc := range corpus.Docs {
		var docSet map[uint64]struct{}
		var docSig []uint64
		if k == 3 {
			docSet = doc.KGrams3
			docSig = doc.MinHash3
		} else {
			docSet = doc.KGramsK
			docSig = doc.MinHashK
		}
		if len(docSet) == 0 || len(docSig) == 0 {
			continue
		}
		// Fast MinHash pre-filter before computing exact Jaccard.
		est := estimateMinHashJaccard(segSig, docSig)
		if est < threshold*0.5 && est < best {
			continue
		}
		exact := exactJaccard(segSet, docSet)
		if exact > best {
			best = exact
			bestSrc = doc.Source
		}
	}
	return best, bestSrc
}

func tokenize(s string) []string {
	return reTokenWord.FindAllString(strings.ToLower(s), -1)
}

func rollingKGramHashes(toks []string, k int) []uint64 {
	if len(toks) < k || k <= 0 {
		return nil
	}
	out := make([]uint64, 0, len(toks)-k+1)
	for i := range len(toks) - k + 1 {
		h := fnv.New64a()
		for j := range k {
			if j > 0 {
				_, _ = h.Write([]byte{0})
			}
			_, _ = h.Write([]byte(toks[i+j]))
		}
		out = append(out, h.Sum64())
	}
	return out
}

func buildKGramSet(toks []string, k int) map[uint64]struct{} {
	hashes := rollingKGramHashes(toks, k)
	if len(hashes) == 0 {
		return nil
	}
	set := make(map[uint64]struct{}, len(hashes))
	for _, h := range hashes {
		set[h] = struct{}{}
	}
	return set
}

type winnowFP struct {
	Hash uint64
	Pos  int
}

// winnowFingerprints implements Schleimer et al. (2003) Winnowing over k-gram hashes.
func winnowFingerprints(hashes []uint64, window int) []winnowFP {
	if len(hashes) == 0 {
		return nil
	}
	if window <= 1 || len(hashes) <= window {
		minIdx := 0
		for i := 1; i < len(hashes); i++ {
			if hashes[i] <= hashes[minIdx] {
				minIdx = i
			}
		}
		return []winnowFP{{Hash: hashes[minIdx], Pos: minIdx}}
	}

	var fps []winnowFP
	lastSelected := -1
	for start := range len(hashes) - window + 1 {
		minIdx := start
		for i := start + 1; i < start+window; i++ {
			if hashes[i] <= hashes[minIdx] {
				minIdx = i
			}
		}
		if minIdx != lastSelected {
			fps = append(fps, winnowFP{Hash: hashes[minIdx], Pos: minIdx})
			lastSelected = minIdx
		}
	}
	return fps
}

func computeMinHash(set map[uint64]struct{}, numPerms int) []uint64 {
	sig := make([]uint64, numPerms)
	for i := range numPerms {
		sig[i] = math.MaxUint64
	}
	for h := range set {
		for i := range numPerms {
			// Deterministic odd-multiplier affine mixing per permutation index.
			a := uint64(i)*0x9e3779b97f4a7c15 | 1
			b := uint64(i+1) * 0xbf58476d1ce4e5b9
			v := splitMix64(h*a + b)
			if v < sig[i] {
				sig[i] = v
			}
		}
	}
	return sig
}

func splitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func estimateMinHashJaccard(a, b []uint64) float64 {
	n := min(len(a), len(b))
	if n == 0 {
		return 0
	}
	matches := 0
	for i := range n {
		if a[i] == b[i] {
			matches++
		}
	}
	return float64(matches) / float64(n)
}

func exactJaccard(a, b map[uint64]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// --- Stage 5: Asset & Trademark Hygiene Check ---

func runStage5AssetAndTrademarkCheck(files []bundleFile, cfg ScannerConfig) []Finding {
	var findings []Finding

	trademarkMatchers := make([]struct {
		term string
		re   *regexp.Regexp
	}, 0, len(cfg.TrademarkTerms))
	for _, term := range cfg.TrademarkTerms {
		trimmed := strings.TrimSpace(term)
		if trimmed == "" {
			continue
		}
		re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(trimmed) + `\b`)
		trademarkMatchers = append(trademarkMatchers, struct {
			term string
			re   *regexp.Regexp
		}{term: trimmed, re: re})
	}

	checkTextHygiene := func(file, ptr string, line int, text string) {
		if m := reEmbeddedSVG.FindString(text); m != "" {
			findings = append(findings, Finding{
				Stage:       5,
				StageName:   stageNames[5],
				RuleID:      "EMBEDDED_SVG_ASSET",
				Severity:    SeverityError,
				File:        file,
				JSONPointer: ptr,
				Line:        line,
				Message:     "embedded SVG asset markup is prohibited in sanitized clean-room bundles",
				Snippet:     truncateSnippet(m, 80),
			})
		}
		if m := reDataURIAsset.FindString(text); m != "" {
			findings = append(findings, Finding{
				Stage:       5,
				StageName:   stageNames[5],
				RuleID:      "EMBEDDED_BINARY_DATA_URI",
				Severity:    SeverityError,
				File:        file,
				JSONPointer: ptr,
				Line:        line,
				Message:     "embedded base64 media/font data URI is prohibited in sanitized clean-room bundles",
				Snippet:     truncateSnippet(m, 80),
			})
		}
		if m := reProprietary.FindString(text); m != "" {
			findings = append(findings, Finding{
				Stage:       5,
				StageName:   stageNames[5],
				RuleID:      "PROPRIETARY_NOTICE_LEAK",
				Severity:    SeverityError,
				File:        file,
				JSONPointer: ptr,
				Line:        line,
				Message:     fmt.Sprintf("proprietary rights notice %q detected in sanitized bundle", m),
				Snippet:     truncateSnippet(text, 96),
			})
		}
		if m := reCopyrightLine.FindString(text); m != "" {
			lower := strings.ToLower(m)
			if !strings.Contains(lower, "exokomodo") && !strings.Contains(lower, "cc0-1.0") && !strings.Contains(lower, "mit-0") {
				findings = append(findings, Finding{
					Stage:       5,
					StageName:   stageNames[5],
					RuleID:      "THIRD_PARTY_COPYRIGHT_LEAK",
					Severity:    SeverityError,
					File:        file,
					JSONPointer: ptr,
					Line:        line,
					Message:     fmt.Sprintf("third-party copyright notice %q detected in sanitized bundle", strings.TrimSpace(m)),
					Snippet:     truncateSnippet(m, 96),
				})
			}
		}
		for _, tm := range trademarkMatchers {
			if tm.re.MatchString(text) {
				findings = append(findings, Finding{
					Stage:       5,
					StageName:   stageNames[5],
					RuleID:      "TRADEMARK_TERM",
					Severity:    SeverityWarning,
					File:        file,
					JSONPointer: ptr,
					Line:        line,
					Message:     fmt.Sprintf("proprietary brand/trademark term %q detected; replace with generic functional terminology", tm.term),
					Snippet:     truncateSnippet(text, 96),
				})
			}
		}
	}

	for _, bf := range files {
		ext := strings.ToLower(filepath.Ext(bf.RelPath))
		if blockedAssetExtensions[ext] {
			findings = append(findings, Finding{
				Stage:     5,
				StageName: stageNames[5],
				RuleID:    "BLOCKED_ASSET_FILE",
				Severity:  SeverityError,
				File:      bf.RelPath,
				Message:   fmt.Sprintf("copied binary/media/style/SVG asset (%s) is blocked from Room B promotion", ext),
			})
			continue
		}

		if magicKind := detectBlockedAssetMagic(bf.Data); magicKind != "" {
			findings = append(findings, Finding{
				Stage:     5,
				StageName: stageNames[5],
				RuleID:    "BLOCKED_BINARY_MAGIC",
				Severity:  SeverityError,
				File:      bf.RelPath,
				Message:   fmt.Sprintf("file contains blocked %s binary/asset signature", magicKind),
			})
			continue
		}

		if bf.IsJSON {
			walkJSONStrings(bf.ParsedJSON, nil, func(ptr, s string) {
				checkTextHygiene(bf.RelPath, ptr, 0, s)
			})
			continue
		}

		if !isLikelyText(bf.Data) {
			continue
		}
		for idx, line := range strings.Split(string(bf.Data), "\n") {
			checkTextHygiene(bf.RelPath, "", idx+1, line)
		}
	}
	return findings
}

func detectBlockedAssetMagic(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "PNG image"
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		return "JPEG image"
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return "GIF image"
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "WebP image"
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		return "ELF binary"
	case bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.HasPrefix(data, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.HasPrefix(data, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}):
		return "Mach-O binary"
	case bytes.HasPrefix(data, []byte{0x00, 'a', 's', 'm'}):
		return "WebAssembly binary"
	case bytes.HasPrefix(data, []byte("wOFF")) || bytes.HasPrefix(data, []byte("wOF2")):
		return "WOFF font"
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "PDF document"
	case bytes.HasPrefix(data, []byte("ID3")):
		return "MP3 audio"
	case bytes.HasPrefix(data, []byte("OggS")):
		return "OGG audio"
	case bytes.HasPrefix(data, []byte("fLaC")):
		return "FLAC audio"
	default:
		return ""
	}
}

// --- JSON & Text Traversal Helpers ---

func appendPathSegment(path []string, seg string) []string {
	out := make([]string, len(path)+1)
	copy(out, path)
	out[len(path)] = seg
	return out
}

func walkJSONObjects(v any, path []string, fn func(ptr string, key string, val any)) {
	switch node := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := appendPathSegment(path, k)
			fn(formatJSONPointer(childPath), k, node[k])
			walkJSONObjects(node[k], childPath, fn)
		}
	case []any:
		for i, elem := range node {
			childPath := appendPathSegment(path, strconv.Itoa(i))
			walkJSONObjects(elem, childPath, fn)
		}
	}
}

func walkJSONStrings(v any, path []string, fn func(ptr string, s string)) {
	switch node := v.(type) {
	case string:
		fn(formatJSONPointer(path), node)
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := appendPathSegment(path, k)
			walkJSONStrings(node[k], childPath, fn)
		}
	case []any:
		for i, elem := range node {
			childPath := appendPathSegment(path, strconv.Itoa(i))
			walkJSONStrings(elem, childPath, fn)
		}
	}
}

func isLikelyText(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	return utf8.Valid(sample)
}

func extractPrintableStrings(data []byte, minLen int) []string {
	var out []string
	var cur []byte
	for _, b := range data {
		if (b >= 0x20 && b <= 0x7e) || b == '\t' {
			cur = append(cur, b)
		} else {
			if len(cur) >= minLen {
				out = append(out, string(cur))
			}
			cur = cur[:0]
		}
	}
	if len(cur) >= minLen {
		out = append(out, string(cur))
	}
	return out
}

func splitTextSegments(text string) []string {
	var segments []string
	for _, para := range strings.Split(text, "\n\n") {
		if trimmed := strings.TrimSpace(para); trimmed != "" {
			segments = append(segments, trimmed)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			segments = append(segments, trimmed)
		}
	}
	return segments
}

type textParagraph struct {
	StartLine int
	Text      string
}

func splitMarkdownParagraphs(text string) []textParagraph {
	lines := strings.Split(text, "\n")
	var out []textParagraph
	var cur []string
	startLine := 0
	flush := func() {
		if len(cur) > 0 {
			out = append(out, textParagraph{
				StartLine: startLine,
				Text:      strings.Join(cur, "\n"),
			})
			cur = nil
			startLine = 0
		}
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if startLine == 0 {
			startLine = i + 1
		}
		cur = append(cur, line)
	}
	flush()
	return out
}

func truncateSnippet(s string, maxRunes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	return string(runes[:maxRunes]) + "..."
}
