package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

		walkJSONObjects(bf.ParsedJSON, nil, func(path []string, key string, _ any) {
			if bannedSourceFieldNames[strings.ToLower(key)] {
				findings = append(findings, Finding{
					Stage:       1,
					StageName:   stageNames[1],
					RuleID:      "BANNED_SOURCE_FIELD",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: formatJSONPointer(path),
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
		walkJSONObjects(bf.ParsedJSON, nil, func(path []string, key string, _ any) {
			if bannedSourceFieldNames[strings.ToLower(key)] {
				findings = append(findings, Finding{
					Stage:       1,
					StageName:   stageNames[1],
					RuleID:      "BANNED_SOURCE_FIELD",
					Severity:    SeverityError,
					File:        bf.RelPath,
					JSONPointer: formatJSONPointer(path),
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

// --- Stage 3: Rolling K-gram / Inverted Index Similarity Scan ---

const (
	fnvOffset64 uint64 = 14695981039346656037
	fnvPrime64  uint64 = 1099511628211
)

type corpusDoc struct {
	Source     string
	Tokens     []string
	KGrams3Len int32
	KGramsKLen int32
}

type kgramPos struct {
	DocIdx int32
	Pos    int32
}

type tokSeqKey struct {
	h1     uint64
	h2     uint64
	length int
}

type roomACorpus struct {
	Docs       []corpusDoc
	KGramIndex map[uint64][]kgramPos
	DocIndex3  map[uint64][]int32
	Canaries   []string
	K          int
	Window     int
	NumPerms   int
	seenSeqs   map[tokSeqKey]struct{}
	scratchH3  []uint64
	scratchHK  []uint64
}

func buildRoomACorpus(ws *Workspace, cfg ScannerConfig) (*roomACorpus, error) {
	type corpusFile struct {
		abs  string
		rel  string
		size int64
	}

	var corpusFiles []corpusFile
	var totalBytes int64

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
			var sz int64
			if info, infoErr := d.Info(); infoErr == nil {
				sz = info.Size()
			}
			rel, _ := filepath.Rel(ws.RoomADir(), p)
			corpusFiles = append(corpusFiles, corpusFile{
				abs:  p,
				rel:  filepath.ToSlash(rel),
				size: sz,
			})
			totalBytes += sz
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	estKGrams := clampInt(int(totalBytes/8), 64, 262144)
	estDocs := clampInt(int(totalBytes/64), 32, 65536)

	corpus := &roomACorpus{
		Docs:       make([]corpusDoc, 0, estDocs),
		KGramIndex: make(map[uint64][]kgramPos, estKGrams),
		K:          cfg.WinnowingK,
		Window:     cfg.WinnowingWindow,
		NumPerms:   cfg.MinHashPermutations,
		seenSeqs:   make(map[tokSeqKey]struct{}, estDocs),
	}
	if corpus.K != 3 {
		corpus.DocIndex3 = make(map[uint64][]int32, estKGrams)
	}

	canarySet := make(map[string]bool, len(cfg.CanaryStrings))
	for _, c := range cfg.CanaryStrings {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			canarySet[trimmed] = true
		}
	}

	for _, cf := range corpusFiles {
		data, err := os.ReadFile(cf.abs)
		if err != nil {
			return nil, err
		}

		if isLikelyText(data) {
			text := string(data)
			if strings.Contains(text, "CANARY_") {
				for _, m := range reAutoCanary.FindAllString(text, -1) {
					canarySet[m] = true
				}
			}
			forEachTextSegment(text, func(seg string) {
				toks := tokenize(seg)
				if len(toks) < 3 {
					return
				}
				corpus.addDoc(cf.rel, toks)
			})
		} else {
			forEachPrintableString(data, 4, func(seg string) {
				if strings.Contains(seg, "CANARY_") {
					for _, m := range reAutoCanary.FindAllString(seg, -1) {
						canarySet[m] = true
					}
				}
				toks := tokenize(seg)
				if len(toks) < 3 {
					return
				}
				corpus.addDoc(cf.rel, toks)
			})
		}
	}

	// Release build-only scratch buffers and dedup map before Stage 3 query scanning.
	corpus.seenSeqs = nil
	corpus.scratchH3 = nil
	corpus.scratchHK = nil

	if len(canarySet) > 0 {
		corpus.Canaries = make([]string, 0, len(canarySet))
		for c := range canarySet {
			corpus.Canaries = append(corpus.Canaries, c)
		}
		sort.Strings(corpus.Canaries)
	}
	return corpus, nil
}

func (c *roomACorpus) addDoc(source string, toks []string) {
	seqKey := hashTokenSequence(toks)
	if _, dup := c.seenSeqs[seqKey]; dup {
		return
	}
	c.seenSeqs[seqKey] = struct{}{}

	docIdx := int32(len(c.Docs))
	doc := corpusDoc{
		Source: source,
		Tokens: toks,
	}

	if c.K != 3 && len(toks) >= 3 {
		hashes3 := rollingKGramHashesInto(toks, 3, c.scratchH3[:0])
		c.scratchH3 = hashes3
		var unique3 int32
		for _, h := range hashes3 {
			list := c.DocIndex3[h]
			if len(list) == 0 || list[len(list)-1] != docIdx {
				c.DocIndex3[h] = append(list, docIdx)
				unique3++
			}
		}
		doc.KGrams3Len = unique3
	}

	if len(toks) >= c.K {
		hashesK := rollingKGramHashesInto(toks, c.K, c.scratchHK[:0])
		c.scratchHK = hashesK
		var uniqueK int32
		for pos, h := range hashesK {
			list := c.KGramIndex[h]
			if len(list) == 0 || list[len(list)-1].DocIdx != docIdx {
				uniqueK++
			}
			c.KGramIndex[h] = append(list, kgramPos{DocIdx: docIdx, Pos: int32(pos)})
		}
		doc.KGramsKLen = uniqueK
		if c.K == 3 {
			doc.KGrams3Len = uniqueK
		}
	}

	c.Docs = append(c.Docs, doc)
}

type overlapPair struct {
	docIdx int32
	delta  int32
}

type stage3Scratch struct {
	hashesK   []uint64
	hashes3   []uint64
	seenPairs map[overlapPair]struct{}
	segSet    map[uint64]struct{}
	docCounts map[int32]int
}

func newStage3Scratch() *stage3Scratch {
	return &stage3Scratch{
		seenPairs: make(map[overlapPair]struct{}, 64),
		segSet:    make(map[uint64]struct{}, 64),
		docCounts: make(map[int32]int, 64),
	}
}

func runStage3SimilarityScan(files []bundleFile, corpus *roomACorpus, allow wireAllowlist, cfg ScannerConfig) ([]Finding, int, float64) {
	var findings []Finding
	maxOverlap := 0
	maxJaccard := 0.0
	scratch := newStage3Scratch()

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

		var hashesK []uint64
		if len(toks) >= corpus.K && len(corpus.Docs) > 0 {
			hashesK = rollingKGramHashesInto(toks, corpus.K, scratch.hashesK[:0])
			scratch.hashesK = hashesK
		}

		// 2. Rolling k-gram exact consecutive token overlap detection.
		overlap, matchedSrc, matchedSpan := longestConsecutiveOverlap(toks, hashesK, corpus, scratch)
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

		// 3. Exact inverted-index Jaccard similarity check for paragraphs/segments (>= 6 tokens).
		if len(toks) >= 6 {
			jacc, jaccSrc := maxSegmentJaccard(toks, hashesK, corpus, scratch)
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

func longestConsecutiveOverlap(toks []string, hashes []uint64, corpus *roomACorpus, scratch *stage3Scratch) (int, string, string) {
	if len(hashes) == 0 || len(corpus.Docs) == 0 {
		return 0, "", ""
	}
	bestLen := 0
	bestSrc := ""
	bestStart := 0

	seen := scratch.seenPairs
	if len(seen) > 0 {
		clear(seen)
	}

	for pos, h := range hashes {
		hits := corpus.KGramIndex[h]
		if len(hits) == 0 {
			continue
		}
		for _, hit := range hits {
			d := overlapPair{docIdx: hit.DocIdx, delta: int32(pos) - hit.Pos}
			if _, dup := seen[d]; dup {
				continue
			}
			seen[d] = struct{}{}

			docToks := corpus.Docs[hit.DocIdx].Tokens
			i, j := pos, int(hit.Pos)
			for i > 0 && j > 0 && toks[i-1] == docToks[j-1] {
				i--
				j--
			}
			endI, endJ := pos+corpus.K, int(hit.Pos)+corpus.K
			for endI < len(toks) && endJ < len(docToks) && toks[endI] == docToks[endJ] {
				endI++
				endJ++
			}
			runLen := endI - i
			if runLen > bestLen {
				bestLen = runLen
				bestSrc = corpus.Docs[hit.DocIdx].Source
				bestStart = i
				if bestLen == len(toks) {
					return bestLen, bestSrc, strings.Join(toks[bestStart:bestStart+bestLen], " ")
				}
			}
		}
	}
	if bestLen == 0 {
		return 0, "", ""
	}
	return bestLen, bestSrc, strings.Join(toks[bestStart:bestStart+bestLen], " ")
}

func maxSegmentJaccard(toks []string, hashesK []uint64, corpus *roomACorpus, scratch *stage3Scratch) (float64, string) {
	if len(corpus.Docs) == 0 {
		return 0, ""
	}
	k := 3
	if len(toks) >= corpus.K+4 {
		k = corpus.K
	}

	var segHashes []uint64
	if k == corpus.K {
		segHashes = hashesK
	} else {
		segHashes = rollingKGramHashesInto(toks, 3, scratch.hashes3[:0])
		scratch.hashes3 = segHashes
	}
	if len(segHashes) == 0 {
		return 0, ""
	}

	segSet := scratch.segSet
	if len(segSet) > 0 {
		clear(segSet)
	}
	for _, h := range segHashes {
		segSet[h] = struct{}{}
	}
	segLen := len(segSet)
	if segLen == 0 {
		return 0, ""
	}

	counts := scratch.docCounts
	if len(counts) > 0 {
		clear(counts)
	}

	useKIndex := k == corpus.K
	if useKIndex {
		for h := range segSet {
			hits := corpus.KGramIndex[h]
			lastDoc := int32(-1)
			for _, hit := range hits {
				if hit.DocIdx == lastDoc {
					continue
				}
				lastDoc = hit.DocIdx
				counts[hit.DocIdx]++
			}
		}
	} else {
		for h := range segSet {
			for _, docIdx := range corpus.DocIndex3[h] {
				counts[docIdx]++
			}
		}
	}

	best := 0.0
	bestDocIdx := int32(-1)
	bestSrc := ""
	for docIdx, inter := range counts {
		var docLen int
		if useKIndex {
			docLen = int(corpus.Docs[docIdx].KGramsKLen)
		} else {
			docLen = int(corpus.Docs[docIdx].KGrams3Len)
		}
		union := segLen + docLen - inter
		if union <= 0 {
			continue
		}
		exact := float64(inter) / float64(union)
		if exact > best || (exact == best && (bestDocIdx < 0 || docIdx < bestDocIdx)) {
			best = exact
			bestDocIdx = docIdx
			bestSrc = corpus.Docs[docIdx].Source
		}
	}
	return best, bestSrc
}

func tokenize(s string) []string {
	tokCount := 0
	totalBytes := 0
	inTok := false
	for i := range len(s) {
		b := s[i]
		if b >= 0x80 {
			return reTokenWord.FindAllString(strings.ToLower(s), -1)
		}
		isAlnum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if isAlnum {
			totalBytes++
			if !inTok {
				tokCount++
				inTok = true
			}
		} else {
			inTok = false
		}
	}
	if tokCount == 0 {
		return nil
	}

	var sb strings.Builder
	sb.Grow(totalBytes)
	var stackEnds [64]int
	ends := stackEnds[:0]
	if tokCount > len(stackEnds) {
		ends = make([]int, 0, tokCount)
	}

	inTok = false
	for i := range len(s) {
		b := s[i]
		switch {
		case b >= 'A' && b <= 'Z':
			sb.WriteByte(b + ('a' - 'A'))
			inTok = true
		case (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9'):
			sb.WriteByte(b)
			inTok = true
		case inTok:
			ends = append(ends, sb.Len())
			inTok = false
		}
	}
	if inTok {
		ends = append(ends, sb.Len())
	}

	joined := sb.String()
	out := make([]string, len(ends))
	start := 0
	for i, end := range ends {
		out[i] = joined[start:end]
		start = end
	}
	return out
}

func rollingKGramHashesInto(toks []string, k int, dst []uint64) []uint64 {
	if len(toks) < k || k <= 0 {
		return dst[:0]
	}
	n := len(toks) - k + 1
	if cap(dst) < n {
		dst = make([]uint64, n)
	} else {
		dst = dst[:n]
	}
	for i := range n {
		h := fnvOffset64
		for j := range k {
			if j > 0 {
				h *= fnvPrime64
			}
			tok := toks[i+j]
			for idx := range len(tok) {
				h ^= uint64(tok[idx])
				h *= fnvPrime64
			}
		}
		dst[i] = h
	}
	return dst
}

func hashTokenSequence(toks []string) tokSeqKey {
	const altOffset64 uint64 = fnvOffset64 ^ 0x9e3779b97f4a7c15
	h1 := fnvOffset64
	h2 := altOffset64
	for i, tok := range toks {
		if i > 0 {
			h1 *= fnvPrime64
			h2 = (h2 ^ 0xff) * fnvPrime64
		}
		for j := range len(tok) {
			b := uint64(tok[j])
			h1 = (h1 ^ b) * fnvPrime64
			h2 = (h2 ^ (b + uint64(i&0xff))) * fnvPrime64
		}
	}
	return tokSeqKey{h1: h1, h2: h2, length: len(toks)}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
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

func walkJSONObjects(v any, path []string, fn func(path []string, key string, val any)) {
	switch node := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			path = append(path, k)
			fn(path, k, node[k])
			walkJSONObjects(node[k], path, fn)
			path = path[:len(path)-1]
		}
	case []any:
		for i, elem := range node {
			path = append(path, strconv.Itoa(i))
			walkJSONObjects(elem, path, fn)
			path = path[:len(path)-1]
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
			path = append(path, k)
			walkJSONStrings(node[k], path, fn)
			path = path[:len(path)-1]
		}
	case []any:
		for i, elem := range node {
			path = append(path, strconv.Itoa(i))
			walkJSONStrings(elem, path, fn)
			path = path[:len(path)-1]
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

func forEachPrintableString(data []byte, minLen int, fn func(s string)) {
	start := -1
	for i, b := range data {
		if (b >= 0x20 && b <= 0x7e) || b == '\t' {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= minLen {
				fn(string(data[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= minLen {
		fn(string(data[start:]))
	}
}

func forEachTextSegment(text string, fn func(seg string)) {
	var para strings.Builder
	paraLines := 0
	flushPara := func() {
		if paraLines > 1 {
			if trimmed := strings.TrimSpace(para.String()); trimmed != "" {
				fn(trimmed)
			}
		}
		para.Reset()
		paraLines = 0
	}

	rest := text
	for {
		idx := strings.IndexByte(rest, '\n')
		var rawLine string
		var done bool
		if idx < 0 {
			rawLine = rest
			done = true
		} else {
			rawLine = rest[:idx]
			rest = rest[idx+1:]
		}

		if rawLine == "" {
			flushPara()
		} else {
			if paraLines > 0 {
				para.WriteByte('\n')
			}
			para.WriteString(rawLine)
			paraLines++

			if trimmed := strings.TrimSpace(rawLine); trimmed != "" {
				fn(trimmed)
			}
		}

		if done {
			break
		}
	}
	flushPara()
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
