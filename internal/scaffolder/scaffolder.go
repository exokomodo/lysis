// Package scaffolder implements Stage 3 target repository scaffolding via exokomodo/templates,
// ExoKomodo compliance/hygiene enforcement (MIT-0, CC0-1.0, CODEOWNERS, DCO commit), and
// cuj-design-compatible journey/spec layout generation without Git submodules.
package scaffolder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	// ErrUnsupportedLanguage is returned when a language outside ADR 0002 approved templates is requested.
	ErrUnsupportedLanguage = errors.New("unsupported target template language (ADR 0002 approved: c, golang, python, rust, typescript)")
	// ErrInvalidProjectName is returned when the target repository name fails template validation.
	ErrInvalidProjectName = errors.New("invalid project name")
	// ErrTemplatesNotFound is returned when exokomodo/templates cannot be located.
	ErrTemplatesNotFound = errors.New("exokomodo/templates directory not found")
	// ErrDestinationNotEmpty is returned when the target destination already exists and is non-empty.
	ErrDestinationNotEmpty = errors.New("target destination already exists and is not empty")
)

// ApprovedLanguages lists the 5 ADR 0002 approved exokomodo/templates languages.
var ApprovedLanguages = []string{"c", "golang", "python", "rust", "typescript"}

var reValidProjectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

const canonicalMIT0License = `MIT No Attribution

Copyright 2026 ExoKomodo

Permission is hereby granted, free of charge, to any person obtaining a copy of this
software and associated documentation files (the "Software"), to deal in the Software
without restriction, including without limitation the rights to use, copy, modify,
merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
`

const canonicalCodeowners = "* @exokomodo/admins\n"

// Options configures Stage 3 target repository scaffolding.
type Options struct {
	Language      string
	Name          string
	DestDir       string
	TemplatesDir  string
	SpecsDir      string
	WithCUJ       bool
	Force         bool
	RunSmokeCheck bool
}

// Result summarizes the scaffolded clean-room target repository and compliance checks.
type Result struct {
	Language       string   `json:"language"`
	Name           string   `json:"name"`
	DestDir        string   `json:"dest_dir"`
	TemplatesDir   string   `json:"templates_dir"`
	CopiedSpecs    []string `json:"copied_specs"`
	GeneratedCUJs  []string `json:"generated_cujs"`
	MakefileFixed  bool     `json:"makefile_fixed"`
	CommitSHA      string   `json:"commit_sha"`
	SmokeCheckRan  bool     `json:"smoke_check_ran"`
	SmokeCheckNote string   `json:"smoke_check_note,omitempty"`
}

// IsApprovedLanguage reports whether lang is one of the 5 ADR 0002 approved template languages.
func IsApprovedLanguage(lang string) bool {
	return slices.Contains(ApprovedLanguages, strings.ToLower(strings.TrimSpace(lang)))
}

// ResolveTemplatesDir locates exokomodo/templates from explicit path, EXOKOMODO_TEMPLATES,
// or sibling workspace checkouts (../templates, ../../templates, ../../../templates).
func ResolveTemplatesDir(explicit string) (string, error) {
	if p := strings.TrimSpace(explicit); p != "" {
		if isTemplatesDir(p) {
			return filepath.Abs(p)
		}
		return "", fmt.Errorf("%w: %s", ErrTemplatesNotFound, p)
	}

	if envDir := strings.TrimSpace(os.Getenv("EXOKOMODO_TEMPLATES")); envDir != "" {
		if isTemplatesDir(envDir) {
			return filepath.Abs(envDir)
		}
	}

	if cwd, err := os.Getwd(); err == nil {
		candidates := []string{
			filepath.Join(cwd, "..", "templates"),
			filepath.Join(cwd, "..", "..", "templates"),
			filepath.Join(cwd, "..", "..", "..", "templates"),
		}
		for _, cand := range candidates {
			if isTemplatesDir(cand) {
				return filepath.Abs(cand)
			}
		}
	}

	return "", ErrTemplatesNotFound
}

func isTemplatesDir(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, "Makefile"))
	return err == nil && !info.IsDir()
}

// Scaffold executes Stage 3 target repository scaffolding, post-scaffold ExoKomodo compliance
// enforcement, promoted spec & optional CUJ emission, and DCO-signed Git initialization.
func Scaffold(ctx context.Context, ws *firewall.Workspace, opts Options) (*Result, error) {
	lang := strings.ToLower(strings.TrimSpace(opts.Language))
	if !IsApprovedLanguage(lang) {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedLanguage, opts.Language)
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" && ws != nil {
		name = ws.Config.RunID
	}
	if !reValidProjectName.MatchString(name) {
		return nil, fmt.Errorf("%w: %q (must match ^[A-Za-z0-9][A-Za-z0-9._-]*$)", ErrInvalidProjectName, name)
	}

	destDir := strings.TrimSpace(opts.DestDir)
	if destDir == "" {
		if ws == nil {
			return nil, errors.New("dest_dir or workspace is required")
		}
		destDir = ws.RoomBTargetRepoDir()
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, fmt.Errorf("resolve destination path: %w", err)
	}

	templatesDir, err := ResolveTemplatesDir(opts.TemplatesDir)
	if err != nil {
		return nil, err
	}

	if err := prepareDestination(absDest, opts.Force); err != nil {
		return nil, err
	}

	// Execute exokomodo/templates: make -C <templates_dir> new LANG=<lang> NAME=<name> DEST=<dest>
	cmd := exec.CommandContext(
		ctx,
		"make",
		"-C", templatesDir,
		"new",
		"LANG="+lang,
		"NAME="+name,
		"DEST="+absDest,
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("template scaffold failed: %w\n%s", err, strings.TrimSpace(outBuf.String()))
	}

	// Post-scaffold compliance & hygiene pass.
	if err := enforceCompliance(absDest); err != nil {
		return nil, err
	}
	makefileFixed, err := normalizeMakefileShell(absDest)
	if err != nil {
		return nil, err
	}

	// Copy promoted specs from room-b/specs/ (or explicit SpecsDir) into <dest>/specs/.
	specsSrc := strings.TrimSpace(opts.SpecsDir)
	if specsSrc == "" && ws != nil {
		specsSrc = ws.RoomBSpecsDir()
	}
	copiedSpecs, err := copyPromotedSpecs(specsSrc, absDest)
	if err != nil {
		return nil, err
	}
	if err := ensureCC0DocsHeaders(absDest, name); err != nil {
		return nil, err
	}

	// Emit cuj-design-compatible layout when UI/web target kinds, user_journeys, or --with-cuj apply.
	generatedCUJs, err := maybeEmitCUJLayout(absDest, specsSrc, name, opts.WithCUJ)
	if err != nil {
		return nil, err
	}

	// Initialize Git (main branch) and create DCO-signed initial commit.
	commitSHA, err := initGitAndCommitDCO(ctx, absDest)
	if err != nil {
		return nil, err
	}

	res := &Result{
		Language:      lang,
		Name:          name,
		DestDir:       absDest,
		TemplatesDir:  templatesDir,
		CopiedSpecs:   copiedSpecs,
		GeneratedCUJs: generatedCUJs,
		MakefileFixed: makefileFixed,
		CommitSHA:     commitSHA,
	}

	if opts.RunSmokeCheck {
		note, smokeErr := runOptionalSmokeCheck(ctx, absDest, lang)
		res.SmokeCheckRan = true
		res.SmokeCheckNote = note
		if smokeErr != nil {
			return res, smokeErr
		}
	}

	return res, nil
}

func prepareDestination(dest string, force bool) error {
	info, err := os.Stat(dest)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(filepath.Dir(dest), 0o755)
	}
	if err != nil {
		return fmt.Errorf("stat destination %s: %w", dest, err)
	}
	if !info.IsDir() {
		if !force {
			return fmt.Errorf("%w: %s", ErrDestinationNotEmpty, dest)
		}
		return os.Remove(dest)
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		return fmt.Errorf("read destination dir %s: %w", dest, err)
	}
	if len(entries) > 0 && !force {
		return fmt.Errorf("%w: %s", ErrDestinationNotEmpty, dest)
	}
	// exokomodo/templates Makefile refuses an existing DEST path, so remove empty (or forced) dir.
	return os.RemoveAll(dest)
}

func enforceCompliance(dest string) error {
	// 1. Root LICENSE: MIT No Attribution + Copyright 2026 ExoKomodo.
	licensePath := filepath.Join(dest, "LICENSE")
	rawLic, err := os.ReadFile(licensePath)
	if err != nil || !strings.Contains(string(rawLic), "MIT No Attribution") || !strings.Contains(string(rawLic), "Copyright 2026 ExoKomodo") {
		if writeErr := os.WriteFile(licensePath, []byte(canonicalMIT0License), 0o644); writeErr != nil {
			return fmt.Errorf("write compliant LICENSE: %w", writeErr)
		}
	}

	// 2. .github/CODEOWNERS: * @exokomodo/admins.
	codeownersPath := filepath.Join(dest, ".github", "CODEOWNERS")
	rawCO, err := os.ReadFile(codeownersPath)
	if err != nil || !strings.Contains(string(rawCO), "* @exokomodo/admins") {
		if mkErr := os.MkdirAll(filepath.Dir(codeownersPath), 0o755); mkErr != nil {
			return fmt.Errorf("create .github directory: %w", mkErr)
		}
		if writeErr := os.WriteFile(codeownersPath, []byte(canonicalCodeowners), 0o644); writeErr != nil {
			return fmt.Errorf("write compliant CODEOWNERS: %w", writeErr)
		}
	}

	// 3. Package manifests must declare MIT-0 if present.
	if err := ensureManifestMIT0(filepath.Join(dest, "Cargo.toml"), "toml"); err != nil {
		return err
	}
	if err := ensureManifestMIT0(filepath.Join(dest, "pyproject.toml"), "toml"); err != nil {
		return err
	}
	if err := ensureManifestMIT0(filepath.Join(dest, "package.json"), "json"); err != nil {
		return err
	}
	return nil
}

func ensureManifestMIT0(path, kind string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read manifest %s: %w", filepath.Base(path), err)
	}

	switch kind {
	case "toml":
		text := string(raw)
		if strings.Contains(text, `license = "MIT-0"`) {
			return nil
		}
		reLic := regexp.MustCompile(`(?m)^license\s*=\s*"[^"]*"`)
		if reLic.MatchString(text) {
			updated := reLic.ReplaceAllString(text, `license = "MIT-0"`)
			return os.WriteFile(path, []byte(updated), 0o644)
		}
		return fmt.Errorf("manifest %s does not declare license = \"MIT-0\"", filepath.Base(path))
	case "json":
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("parse %s: %w", filepath.Base(path), err)
		}
		if lic, ok := doc["license"].(string); ok && lic == "MIT-0" {
			return nil
		}
		doc["license"] = "MIT-0"
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		b = append(b, '\n')
		return os.WriteFile(path, b, 0o644)
	default:
		return nil
	}
}

func normalizeMakefileShell(dest string) (bool, error) {
	mkPath := filepath.Join(dest, "Makefile")
	raw, err := os.ReadFile(mkPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read Makefile: %w", err)
	}
	text := string(raw)
	if !strings.Contains(text, "SHELL := /usr/bin/env") {
		return false, nil
	}
	updated := strings.ReplaceAll(text, "SHELL := /usr/bin/env", "SHELL := bash")
	updated = strings.ReplaceAll(updated, ".SHELLFLAGS = bash -e -o pipefail -c", ".SHELLFLAGS := -e -o pipefail -c")
	updated = strings.ReplaceAll(updated, ".SHELLFLAGS := bash -e -o pipefail -c", ".SHELLFLAGS := -e -o pipefail -c")
	if err := os.WriteFile(mkPath, []byte(updated), 0o644); err != nil {
		return false, fmt.Errorf("write normalized Makefile: %w", err)
	}
	return true, nil
}

func copyPromotedSpecs(specsSrc, dest string) ([]string, error) {
	if specsSrc == "" {
		return []string{}, nil
	}
	info, err := os.Stat(specsSrc)
	if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat promoted specs dir %s: %w", specsSrc, err)
	}

	targetSpecsDir := filepath.Join(dest, "specs")
	var copied []string
	err = filepath.WalkDir(specsSrc, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(specsSrc, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst := filepath.Join(targetSpecsDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if err := copyFile(p, dst); err != nil {
			return err
		}
		copied = append(copied, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("copy promoted specs: %w", err)
	}
	slices.Sort(copied)
	return copied, nil
}

func ensureCC0DocsHeaders(dest, name string) error {
	docsReadme := filepath.Join(dest, "docs", "README.md")
	if _, err := os.Stat(docsReadme); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(docsReadme), 0o755); err != nil {
			return err
		}
		content := fmt.Sprintf("# %s Documentation\n\nDedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n", name)
		if err := os.WriteFile(docsReadme, []byte(content), 0o644); err != nil {
			return err
		}
	}

	specsReadme := filepath.Join(dest, "specs", "README.md")
	if err := os.MkdirAll(filepath.Dir(specsReadme), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(specsReadme); errors.Is(err, os.ErrNotExist) {
		content := fmt.Sprintf(
			"# %s Clean-Room Specifications\n\n"+
				"Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n\n"+
				"This directory holds SHA-256 promoted clean-room specifications produced by Lysis.\n",
			name,
		)
		if err := os.WriteFile(specsReadme, []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func maybeEmitCUJLayout(dest, specsSrc, projectName string, forceCUJ bool) ([]string, error) {
	var inv schemas.FeatureInventory
	var spec schemas.BehavioralSpec
	hasUIKind := false

	if specsSrc != "" {
		if raw, err := os.ReadFile(filepath.Join(specsSrc, schemas.FeatureInventorySchema)); err == nil {
			if json.Unmarshal(raw, &inv) == nil {
				allKinds := append([]schemas.TargetKind{inv.TargetClassification.PrimaryKind}, inv.TargetClassification.SecondaryKinds...)
				for _, k := range allKinds {
					if k == schemas.TargetWebAppAPI || k == schemas.TargetDesktopGUI {
						hasUIKind = true
						break
					}
				}
			}
		}
		if raw, err := os.ReadFile(filepath.Join(specsSrc, schemas.BehavioralSpecSchema)); err == nil {
			_ = json.Unmarshal(raw, &spec)
		}
	}

	if !forceCUJ && !hasUIKind && len(spec.UserJourneys) == 0 {
		return []string{}, nil
	}

	journeys := spec.UserJourneys
	if len(journeys) == 0 {
		journeys = []schemas.UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "End User",
				Trigger:         fmt.Sprintf("Launches %s primary workflow", projectName),
				Steps:           []string{"Open primary entrypoint", "Execute core interaction", "Observe persisted result"},
				ExpectedOutcome: "Completes primary user workflow reliably with accessible feedback",
			},
		}
	}

	emitted := make([]string, 0, len(journeys))
	for idx, uj := range journeys {
		cujSlug := slugify(fmt.Sprintf("%s-%s", uj.ID, uj.Trigger))
		if len(cujSlug) > 48 {
			cujSlug = strings.TrimRight(cujSlug[:48], "-")
		}
		if cujSlug == "" {
			cujSlug = fmt.Sprintf("cuj-%04d", idx+1)
		}
		specSlug := "core-" + slugify(uj.ID)

		cujDir := filepath.Join(dest, "cuj", cujSlug)
		specDir := filepath.Join(cujDir, "specs", specSlug)
		if err := os.MkdirAll(specDir, 0o755); err != nil {
			return nil, fmt.Errorf("create cuj dir %s: %w", specDir, err)
		}

		cujMD := renderCUJMarkdown(uj, projectName)
		if err := os.WriteFile(filepath.Join(cujDir, "cuj.md"), []byte(cujMD), 0o644); err != nil {
			return nil, err
		}

		prStackMD := renderPRStackMarkdown(uj, cujSlug, specSlug)
		if err := os.WriteFile(filepath.Join(cujDir, "pr-stack.md"), []byte(prStackMD), 0o644); err != nil {
			return nil, err
		}

		specMD := renderCUJSpecMarkdown(uj, projectName, cujSlug, specSlug)
		if err := os.WriteFile(filepath.Join(specDir, "spec.md"), []byte(specMD), 0o644); err != nil {
			return nil, err
		}

		trackingMD := renderCUJTrackingMarkdown(uj, specSlug)
		if err := os.WriteFile(filepath.Join(specDir, "tracking.md"), []byte(trackingMD), 0o644); err != nil {
			return nil, err
		}

		emitted = append(emitted, filepath.ToSlash(filepath.Join("cuj", cujSlug)))
	}

	return emitted, nil
}

func renderCUJMarkdown(uj schemas.UserJourney, projectName string) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "cuj_id: %s\n", uj.ID)
	b.WriteString("approval_status: approved\n")
	b.WriteString("license: CC0-1.0\n")
	b.WriteString("---\n\n")
	fmt.Fprintf(&b, "# %s: %s\n\n", uj.ID, uj.Trigger)
	b.WriteString("Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n\n")
	fmt.Fprintf(&b, "- **Project:** `%s`\n", projectName)
	fmt.Fprintf(&b, "- **Actor:** %s\n", uj.Actor)
	fmt.Fprintf(&b, "- **Trigger:** %s\n", uj.Trigger)
	fmt.Fprintf(&b, "- **Expected Outcome:** %s\n\n", uj.ExpectedOutcome)

	b.WriteString("## Journey Diagram\n\n")
	b.WriteString("```mermaid\njourney\n")
	fmt.Fprintf(&b, "    title %s\n", strings.ReplaceAll(uj.ID, ":", "-"))
	b.WriteString("    section Primary Flow\n")
	steps := uj.Steps
	if len(steps) == 0 {
		steps = []string{uj.Trigger, uj.ExpectedOutcome}
	}
	for _, st := range steps {
		clean := strings.ReplaceAll(st, ":", "-")
		fmt.Fprintf(&b, "      %s: 5: %s\n", clean, uj.Actor)
	}
	b.WriteString("```\n\n")

	b.WriteString("## Happy Path\n\n")
	for i, st := range steps {
		fmt.Fprintf(&b, "%d. %s\n", i+1, st)
	}
	b.WriteString("\n## Alternate & Error Paths\n\n")
	b.WriteString("- Invalid input or corrupted state produces a clear, deterministic error without partial writes.\n")
	return b.String()
}

func renderPRStackMarkdown(uj schemas.UserJourney, cujSlug, specSlug string) string {
	return fmt.Sprintf(
		"# PR Stack Plan: %s\n\n"+
			"Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n\n"+
			"| Stack Order | Spec | Depends On | Status |\n"+
			"| --- | --- | --- | --- |\n"+
			"| 1 | `cuj/%s/specs/%s/spec.md` | None | planned |\n",
		uj.ID, cujSlug, specSlug,
	)
}

func renderCUJSpecMarkdown(uj schemas.UserJourney, projectName, cujSlug, specSlug string) string {
	return fmt.Sprintf(
		"---\n"+
			"spec_id: %s\n"+
			"cuj_id: %s\n"+
			"target_repo: %s\n"+
			"target_branch: main\n"+
			"submodule_policy: none # ADR 0001: Git submodules are forbidden in ExoKomodo repos\n"+
			"license: CC0-1.0\n"+
			"---\n\n"+
			"# OpenSpec: %s (%s)\n\n"+
			"Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n\n"+
			"## Summary\n\n"+
			"Implements `%s` (`cuj/%s/cuj.md`) using clean-room specifications promoted under `specs/`.\n\n"+
			"## Acceptance Criteria\n\n"+
			"- Satisfies expected outcome: %s\n"+
			"- Passes all linked conformance tests in `specs/conformance-manifest.v1.json`\n\n"+
			"## Non-Goals & Constraints\n\n"+
			"- Must be authored strictly from promoted clean-room specifications (MIT-0).\n"+
			"- Must not introduce Git submodules (ADR 0001).\n",
		specSlug, uj.ID, projectName, uj.Trigger, uj.ID, uj.ID, cujSlug, uj.ExpectedOutcome,
	)
}

func renderCUJTrackingMarkdown(uj schemas.UserJourney, specSlug string) string {
	return fmt.Sprintf(
		"# Tracking: %s (%s)\n\n"+
			"Dedicated to the public domain under **CC0-1.0** by ExoKomodo (2026).\n\n"+
			"- **Status:** planned\n"+
			"- **CUJ:** `%s`\n"+
			"- **Clean-Room Spec Source:** `specs/behavioral-spec.v1.json`\n",
		specSlug, uj.ID, uj.ID,
	)
}

func initGitAndCommitDCO(ctx context.Context, dest string) (string, error) {
	if err := runGit(ctx, dest, "init", "-b", "main"); err != nil {
		return "", fmt.Errorf("git init: %w", err)
	}

	// Set local-only git identity fallback inside target repo if global/system identity is unset (e.g. CI).
	if err := runGit(ctx, dest, "config", "user.name"); err != nil {
		if cfgErr := runGit(ctx, dest, "config", "--local", "user.name", "ExoKomodo Lysis Scaffolder"); cfgErr != nil {
			return "", fmt.Errorf("configure local git user.name: %w", cfgErr)
		}
	}
	if err := runGit(ctx, dest, "config", "user.email"); err != nil {
		if cfgErr := runGit(ctx, dest, "config", "--local", "user.email", "lysis@exokomodo.invalid"); cfgErr != nil {
			return "", fmt.Errorf("configure local git user.email: %w", cfgErr)
		}
	}

	if err := runGit(ctx, dest, "add", "-A"); err != nil {
		return "", fmt.Errorf("git add: %w", err)
	}
	if err := runGit(ctx, dest, "commit", "-s", "-m", "chore: scaffold clean-room target repository via lysis"); err != nil {
		return "", fmt.Errorf("git commit -s: %w", err)
	}

	sha, err := runGitOutput(ctx, dest, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	return strings.TrimSpace(sha), nil
}

func runOptionalSmokeCheck(ctx context.Context, dest, lang string) (string, error) {
	switch lang {
	case "golang":
		if _, err := exec.LookPath("go"); err != nil {
			return "skipped: go not on PATH", nil
		}
		cmd := exec.CommandContext(ctx, "go", "test", "./...")
		cmd.Dir = dest
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("golang smoke check failed: %w\n%s", err, string(out))
		}
		return "go test ./... passed", nil
	case "python":
		if _, err := exec.LookPath("python3"); err != nil {
			return "skipped: python3 not on PATH", nil
		}
		cmd := exec.CommandContext(ctx, "python3", "-m", "compileall", "-q", ".")
		cmd.Dir = dest
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("python smoke check failed: %w\n%s", err, string(out))
		}
		return "python3 compileall passed", nil
	default:
		return "skipped: no native smoke check configured for " + lang, nil
	}
}

func runGit(ctx context.Context, dir string, args ...string) error {
	_, err := runGitOutput(ctx, dir, args...)
	return err
}

func runGitOutput(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func slugify(s string) string {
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
	return strings.Trim(b.String(), "-")
}
