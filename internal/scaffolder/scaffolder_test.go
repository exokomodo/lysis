package scaffolder

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

func createFixtureTemplatesDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	makefile := `.PHONY: new
new:
	@if [ -e "$(DEST)" ]; then echo "DEST exists" >&2; exit 1; fi
	@mkdir -p "$(DEST)"
	@cp -a "$(LANG)/." "$(DEST)/"
`
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, lang := range ApprovedLanguages {
		langDir := filepath.Join(dir, lang)
		if err := os.MkdirAll(filepath.Join(langDir, ".github"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Intentionally omit MIT-0 / CODEOWNERS and include SHELL := /usr/bin/env to prove hygiene enforcement!
		if err := os.WriteFile(filepath.Join(langDir, "Makefile"), []byte("SHELL := /usr/bin/env\n.SHELLFLAGS = bash -e -o pipefail -c\n\nall:\n\t@echo ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(langDir, "README.md"), []byte("# template\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if lang == "typescript" {
			if err := os.WriteFile(filepath.Join(langDir, "package.json"), []byte(`{"name":"demo","license":"MIT"}`), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if lang == "rust" {
			if err := os.WriteFile(filepath.Join(langDir, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nlicense = \"MIT\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if lang == "python" {
			if err := os.WriteFile(filepath.Join(langDir, "pyproject.toml"), []byte("[project]\nname = \"demo\"\nlicense = \"MIT\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	return dir
}

func TestScaffoldRejectsUnapprovedLanguages(t *testing.T) {
	templatesDir := createFixtureTemplatesDir(t)
	for _, bad := range []string{"cpp", "lua", "java", "ruby", ""} {
		_, err := Scaffold(t.Context(), nil, Options{
			Language:     bad,
			Name:         "demo-app",
			DestDir:      filepath.Join(t.TempDir(), "out"),
			TemplatesDir: templatesDir,
		})
		if !errors.Is(err, ErrUnsupportedLanguage) {
			t.Errorf("language %q: got err=%v, want ErrUnsupportedLanguage", bad, err)
		}
	}
}

func TestScaffoldFixtureComplianceCUJAndDCO(t *testing.T) {
	templatesDir := createFixtureTemplatesDir(t)
	wsDir := filepath.Join(t.TempDir(), "ws")
	ws, err := firewall.InitWorkspace(wsDir, firewall.InitOptions{
		RunID: "lysis-scaf-test",
		Mode:  schemas.ModeCleanRoom,
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	// Seed promoted specs with a UI target kind and a user journey so CUJ layout is emitted.
	inv := schemas.FeatureInventory{
		SchemaVersion: schemas.VersionFeatureInventory,
		RunID:         "lysis-scaf-test",
		TargetClassification: schemas.TargetClassification{
			PrimaryKind:      schemas.TargetWebAppAPI,
			SecondaryKinds:   []schemas.TargetKind{},
			ObservedSurfaces: map[string]int{"ui_view": 1},
		},
		Features: []schemas.Feature{},
	}
	invRaw, _ := json.MarshalIndent(inv, "", "  ")
	if err := os.WriteFile(filepath.Join(ws.RoomBSpecsDir(), schemas.FeatureInventorySchema), invRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	spec := schemas.BehavioralSpec{
		SchemaVersion:                 schemas.VersionBehavioralSpec,
		RunID:                         "lysis-scaf-test",
		CleanRoomSanitized:            true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{},
		DataSchemas:                   map[string]map[string]any{},
		StateMachines:                 []schemas.StateMachine{},
		Interfaces:                    []schemas.InterfaceSpec{},
		UserJourneys: []schemas.UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "Reader",
				Trigger:         "Subscribes to an RSS feed",
				Steps:           []string{"Enter feed URL", "Submit subscription form"},
				ExpectedOutcome: "Feed appears in sidebar and fetches latest articles",
			},
		},
	}
	specRaw, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(filepath.Join(ws.RoomBSpecsDir(), schemas.BehavioralSpecSchema), specRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Scaffold(t.Context(), ws, Options{
		Language:     "typescript",
		Name:         "clean-reader",
		TemplatesDir: templatesDir,
	})
	if err != nil {
		t.Fatalf("Scaffold: %v", err)
	}

	if !res.MakefileFixed {
		t.Errorf("expected Makefile SHELL := /usr/bin/env to be normalized")
	}
	if len(res.CopiedSpecs) != 2 {
		t.Errorf("copied_specs = %v, want 2 files", res.CopiedSpecs)
	}
	if len(res.GeneratedCUJs) != 1 {
		t.Fatalf("generated_cujs = %v, want 1 CUJ", res.GeneratedCUJs)
	}
	if res.CommitSHA == "" {
		t.Fatalf("expected non-empty initial commit SHA")
	}

	// Verify LICENSE, CODEOWNERS, package.json MIT-0, Makefile bash, CC0 docs, CUJ files, NO .gitmodules.
	lic, err := os.ReadFile(filepath.Join(res.DestDir, "LICENSE"))
	if err != nil || !strings.Contains(string(lic), "MIT No Attribution") || !strings.Contains(string(lic), "Copyright 2026 ExoKomodo") {
		t.Fatalf("non-compliant LICENSE: %q (%v)", string(lic), err)
	}
	co, err := os.ReadFile(filepath.Join(res.DestDir, ".github", "CODEOWNERS"))
	if err != nil || !strings.Contains(string(co), "* @exokomodo/admins") {
		t.Fatalf("non-compliant CODEOWNERS: %q (%v)", string(co), err)
	}
	pkg, err := os.ReadFile(filepath.Join(res.DestDir, "package.json"))
	if err != nil || !strings.Contains(string(pkg), `"MIT-0"`) {
		t.Fatalf("package.json not updated to MIT-0: %q (%v)", string(pkg), err)
	}
	mk, err := os.ReadFile(filepath.Join(res.DestDir, "Makefile"))
	if err != nil || !strings.Contains(string(mk), "SHELL := bash") || strings.Contains(string(mk), "SHELL := /usr/bin/env") {
		t.Fatalf("Makefile SHELL not normalized: %q (%v)", string(mk), err)
	}
	specsReadme, err := os.ReadFile(filepath.Join(res.DestDir, "specs", "README.md"))
	if err != nil || !strings.Contains(string(specsReadme), "CC0-1.0") {
		t.Fatalf("specs/README.md missing CC0-1.0 header: %q (%v)", string(specsReadme), err)
	}

	cujRoot := filepath.Join(res.DestDir, filepath.FromSlash(res.GeneratedCUJs[0]))
	for _, rel := range []string{"cuj.md", "pr-stack.md", filepath.Join("specs", "core-cuj-0001", "spec.md"), filepath.Join("specs", "core-cuj-0001", "tracking.md")} {
		if _, err := os.Stat(filepath.Join(cujRoot, rel)); err != nil {
			t.Errorf("missing expected CUJ artifact %s: %v", rel, err)
		}
	}
	if _, err := os.Stat(filepath.Join(res.DestDir, ".gitmodules")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gitmodules must NOT exist in scaffolded repo")
	}

	// Verify DCO Signed-off-by trailer on main branch.
	logCmd := exec.CommandContext(t.Context(), "git", "-C", res.DestDir, "log", "-1", "--pretty=%B")
	logOut, err := logCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git log: %v\n%s", err, string(logOut))
	}
	if !strings.Contains(string(logOut), "Signed-off-by:") {
		t.Fatalf("initial commit missing Signed-off-by DCO trailer:\n%s", string(logOut))
	}
}

func TestScaffoldAllFiveApprovedLanguagesLiveTemplates(t *testing.T) {
	templatesDir, err := ResolveTemplatesDir("")
	if errors.Is(err, ErrTemplatesNotFound) {
		t.Skip("sibling exokomodo/templates not found; skipping live 5-language template test")
	}
	if err != nil {
		t.Fatalf("ResolveTemplatesDir: %v", err)
	}

	for _, lang := range ApprovedLanguages {
		t.Run(lang, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "clean-"+lang)
			res, err := Scaffold(t.Context(), nil, Options{
				Language:     lang,
				Name:         "clean-" + lang,
				DestDir:      dest,
				TemplatesDir: templatesDir,
			})
			if err != nil {
				t.Fatalf("Scaffold %s: %v", lang, err)
			}
			if res.CommitSHA == "" {
				t.Fatalf("expected commit SHA for %s", lang)
			}
			lic, err := os.ReadFile(filepath.Join(dest, "LICENSE"))
			if err != nil || !strings.Contains(string(lic), "MIT No Attribution") {
				t.Errorf("%s: missing MIT No Attribution LICENSE", lang)
			}
			co, err := os.ReadFile(filepath.Join(dest, ".github", "CODEOWNERS"))
			if err != nil || !strings.Contains(string(co), "* @exokomodo/admins") {
				t.Errorf("%s: missing CODEOWNERS", lang)
			}
		})
	}
}
