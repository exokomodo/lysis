package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

// ComplianceOptions configures the final Stage 5 compliance & clean-room audit gate.
type ComplianceOptions struct {
	Workspace        *firewall.Workspace
	RepoDir          string
	Branch           string
	AppendAuditEntry bool
	NodeID           string
	WorkerSessionID  string
}

// ComplianceCheck reports the pass/fail result of a single Stage 5 compliance invariant.
type ComplianceCheck struct {
	Name    string   `json:"name"`
	Passed  bool     `json:"passed"`
	Message string   `json:"message"`
	Details []string `json:"details,omitempty"`
}

// ComplianceReport summarizes the full Stage 5 clean-room, licensing, DCO, and provenance audit.
type ComplianceReport struct {
	RunID                string                        `json:"run_id"`
	RepoDir              string                        `json:"repo_dir"`
	Branch               string                        `json:"branch"`
	Passed               bool                          `json:"passed"`
	Contamination        *firewall.ContaminationReport `json:"contamination"`
	Checks               []ComplianceCheck             `json:"checks"`
	ProvenanceEntries    int                           `json:"provenance_entries"`
	ProvenanceHeadSHA256 string                        `json:"provenance_head_sha256,omitempty"`
	AppendedLedgerSeq    int                           `json:"appended_ledger_seq,omitempty"`
}

// ErrorSummary returns a concise summary of all failed compliance checks for Organon node_fail.
func (r *ComplianceReport) ErrorSummary() string {
	if r == nil || r.Passed {
		return ""
	}
	var parts []string
	for _, c := range r.Checks {
		if !c.Passed {
			parts = append(parts, fmt.Sprintf("%s: %s", c.Name, c.Message))
		}
	}
	if len(parts) == 0 {
		return "stage 5 compliance audit failed"
	}
	return "stage 5 compliance audit failed: " + strings.Join(parts, "; ")
}

// RunComplianceAudit executes the final Stage 5 compliance gate over room-b/target-repo:
//  1. 5-stage Contamination Scanner across the entire Room B source tree (0 errors required),
//  2. Root LICENSE (MIT No Attribution + Copyright 2026 ExoKomodo),
//  3. .github/CODEOWNERS (* @exokomodo/admins),
//  4. Package manifests declaring MIT-0 (Cargo.toml, pyproject.toml, package.json, plugin.json, *.asd),
//  5. ADR 0001 no-.gitmodules check,
//  6. DCO Signed-off-by trailers across commits on lysis/integration (or HEAD),
//  7. Hash-chain verification of firewall/provenance-audit.v1.jsonl via firewall.VerifyChain
//     plus appending a Stage 5 audit entry.
func RunComplianceAudit(ctx context.Context, opts ComplianceOptions) (*ComplianceReport, error) {
	if opts.Workspace == nil {
		return nil, errors.New("workspace is required for compliance audit")
	}

	repoDir := strings.TrimSpace(opts.RepoDir)
	if repoDir == "" {
		repoDir = opts.Workspace.RoomBTargetRepoDir()
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, fmt.Errorf("resolve repo dir: %w", err)
	}

	branch := strings.TrimSpace(opts.Branch)
	if branch == "" {
		if runGit(ctx, absRepo, "rev-parse", "--verify", "refs/heads/"+IntegrationBranch) == nil {
			branch = IntegrationBranch
		} else {
			branch = "HEAD"
		}
	}

	report := &ComplianceReport{
		RunID:   opts.Workspace.Config.RunID,
		RepoDir: absRepo,
		Branch:  branch,
		Passed:  true,
		Checks:  make([]ComplianceCheck, 0, 7),
	}

	addCheck := func(c ComplianceCheck) {
		report.Checks = append(report.Checks, c)
		if !c.Passed {
			report.Passed = false
		}
	}

	// 1. 5-stage Contamination Scanner over the Room B source tree.
	contam, err := firewall.ScanSourceTree(opts.Workspace, absRepo)
	if err != nil {
		return nil, fmt.Errorf("contamination scan on %s: %w", absRepo, err)
	}
	report.Contamination = contam
	if contam.Passed && contam.Errors == 0 {
		addCheck(ComplianceCheck{
			Name:    "contamination_scanner",
			Passed:  true,
			Message: fmt.Sprintf("0 errors, %d warning(s) across %d Room B files", contam.Warnings, len(contam.FilesScanned)),
		})
	} else {
		details := make([]string, 0, len(contam.Findings))
		for _, f := range contam.Findings {
			if f.Severity == firewall.SeverityError {
				details = append(details, fmt.Sprintf("[stage %d %s] %s: %s", f.Stage, f.RuleID, f.File, f.Message))
			}
		}
		addCheck(ComplianceCheck{
			Name:    "contamination_scanner",
			Passed:  false,
			Message: fmt.Sprintf("contamination scanner reported %d error(s)", contam.Errors),
			Details: details,
		})
	}

	// 2. Root LICENSE check (MIT No Attribution + Copyright 2026 ExoKomodo).
	addCheck(checkRootLicense(absRepo))

	// 3. .github/CODEOWNERS check (* @exokomodo/admins).
	addCheck(checkCodeowners(absRepo))

	// 4. Package manifest MIT-0 declarations.
	addCheck(checkPackageManifests(absRepo))

	// 5. ADR 0001: No Git submodules.
	addCheck(checkNoGitSubmodules(absRepo))

	// 6. DCO Signed-off-by trailers on all commits in target branch.
	addCheck(checkBranchDCO(ctx, absRepo, branch))

	// 7. Verify firewall/provenance-audit.v1.jsonl hash chain and append Stage 5 audit entry.
	ledgerPath := opts.Workspace.ProvenanceLedgerPath()
	entries, chainErr := firewall.VerifyChain(ledgerPath)
	if chainErr != nil {
		addCheck(ComplianceCheck{
			Name:    "provenance_chain",
			Passed:  false,
			Message: chainErr.Error(),
		})
		return report, nil
	}

	report.ProvenanceEntries = len(entries)
	report.ProvenanceHeadSHA256 = entries[len(entries)-1].EntrySHA256

	if opts.AppendAuditEntry {
		nodeID := strings.TrimSpace(opts.NodeID)
		if nodeID == "" {
			nodeID = "clean_room_and_license_audit"
		}
		event := "firewall_scan_passed"
		if !report.Passed {
			event = "firewall_scan_failed"
		}
		errs := contam.Errors
		warns := contam.Warnings
		overlap := contam.MaxNgramOverlap

		failedChecks := make([]string, 0)
		for _, c := range report.Checks {
			if !c.Passed {
				failedChecks = append(failedChecks, c.Name)
			}
		}

		appended, appendErr := firewall.AppendLedgerEntry(ledgerPath, schemas.ProvenanceAuditEntry{
			Timestamp:       time.Now().UTC().Format(time.RFC3339),
			Event:           event,
			Mode:            opts.Workspace.Config.Mode,
			WorkerSessionID: strings.TrimSpace(opts.WorkerSessionID),
			Compartment:     schemas.CompartmentRoomB,
			NodeID:          nodeID,
			ScannerVersion:  contam.ScannerVersion,
			Errors:          &errs,
			Warnings:        &warns,
			MaxNgramOverlap: &overlap,
			Metadata: map[string]any{
				"stage":             5,
				"audit_kind":        "stage5_compliance",
				"branch":            branch,
				"compliance_passed": report.Passed,
				"files_scanned":     len(contam.FilesScanned),
				"failed_checks":     failedChecks,
			},
		})
		if appendErr != nil {
			addCheck(ComplianceCheck{
				Name:    "provenance_chain",
				Passed:  false,
				Message: fmt.Sprintf("append Stage 5 provenance entry: %v", appendErr),
			})
			return report, nil
		}

		reverified, reverifyErr := firewall.VerifyChain(ledgerPath)
		if reverifyErr != nil {
			addCheck(ComplianceCheck{
				Name:    "provenance_chain",
				Passed:  false,
				Message: fmt.Sprintf("re-verify provenance chain after append: %v", reverifyErr),
			})
			return report, nil
		}
		report.AppendedLedgerSeq = appended.Seq
		report.ProvenanceEntries = len(reverified)
		report.ProvenanceHeadSHA256 = reverified[len(reverified)-1].EntrySHA256
	}

	addCheck(ComplianceCheck{
		Name:    "provenance_chain",
		Passed:  true,
		Message: fmt.Sprintf("verified %d hash-chained provenance entries (head=%s)", report.ProvenanceEntries, report.ProvenanceHeadSHA256),
	})

	return report, nil
}

func checkRootLicense(repoDir string) ComplianceCheck {
	licPath := filepath.Join(repoDir, "LICENSE")
	raw, err := os.ReadFile(licPath)
	if err != nil {
		return ComplianceCheck{
			Name:    "root_license_mit0",
			Passed:  false,
			Message: fmt.Sprintf("missing or unreadable root LICENSE: %v", err),
		}
	}
	text := string(raw)
	var missing []string
	if !strings.Contains(text, "MIT No Attribution") {
		missing = append(missing, "missing 'MIT No Attribution' header")
	}
	if !strings.Contains(text, "Copyright 2026 ExoKomodo") {
		missing = append(missing, "missing 'Copyright 2026 ExoKomodo'")
	}
	if len(missing) > 0 {
		return ComplianceCheck{
			Name:    "root_license_mit0",
			Passed:  false,
			Message: "root LICENSE is not compliant MIT-0",
			Details: missing,
		}
	}
	return ComplianceCheck{
		Name:    "root_license_mit0",
		Passed:  true,
		Message: "root LICENSE declares MIT No Attribution (Copyright 2026 ExoKomodo)",
	}
}

func checkCodeowners(repoDir string) ComplianceCheck {
	coPath := filepath.Join(repoDir, ".github", "CODEOWNERS")
	raw, err := os.ReadFile(coPath)
	if err != nil {
		return ComplianceCheck{
			Name:    "codeowners",
			Passed:  false,
			Message: fmt.Sprintf("missing or unreadable .github/CODEOWNERS: %v", err),
		}
	}
	if !strings.Contains(string(raw), "* @exokomodo/admins") {
		return ComplianceCheck{
			Name:    "codeowners",
			Passed:  false,
			Message: ".github/CODEOWNERS must contain '* @exokomodo/admins'",
		}
	}
	return ComplianceCheck{
		Name:    "codeowners",
		Passed:  true,
		Message: ".github/CODEOWNERS assigns * @exokomodo/admins",
	}
}

var (
	reTOMLLicense = regexp.MustCompile(`(?m)^\s*license\s*=\s*"([^"]+)"`)
	reASDLicense  = regexp.MustCompile(`(?i):license\s+"([^"]+)"`)
)

func checkPackageManifests(repoDir string) ComplianceCheck {
	var checked []string
	var violations []string

	for _, name := range []string{"Cargo.toml", "pyproject.toml"} {
		p := filepath.Join(repoDir, name)
		raw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		checked = append(checked, name)
		m := reTOMLLicense.FindStringSubmatch(string(raw))
		if len(m) < 2 || strings.TrimSpace(m[1]) != "MIT-0" {
			violations = append(violations, name+" must declare license = \"MIT-0\"")
		}
	}

	for _, name := range []string{"package.json", "plugin.json"} {
		p := filepath.Join(repoDir, name)
		raw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		checked = append(checked, name)
		var doc map[string]any
		if decErr := json.Unmarshal(raw, &doc); decErr != nil {
			violations = append(violations, fmt.Sprintf("%s: invalid JSON: %v", name, decErr))
			continue
		}
		if lic, _ := doc["license"].(string); strings.TrimSpace(lic) != "MIT-0" {
			violations = append(violations, name+" must declare \"license\": \"MIT-0\"")
		}
	}

	if asdMatches, err := filepath.Glob(filepath.Join(repoDir, "*.asd")); err == nil {
		for _, p := range asdMatches {
			name := filepath.Base(p)
			raw, readErr := os.ReadFile(p)
			if readErr != nil {
				violations = append(violations, fmt.Sprintf("%s: %v", name, readErr))
				continue
			}
			checked = append(checked, name)
			m := reASDLicense.FindStringSubmatch(string(raw))
			if len(m) < 2 || strings.TrimSpace(m[1]) != "MIT-0" {
				violations = append(violations, name+" must declare :license \"MIT-0\"")
			}
		}
	}

	if len(violations) > 0 {
		return ComplianceCheck{
			Name:    "package_manifests_mit0",
			Passed:  false,
			Message: "one or more package manifests do not declare MIT-0",
			Details: violations,
		}
	}
	if len(checked) == 0 {
		return ComplianceCheck{
			Name:    "package_manifests_mit0",
			Passed:  true,
			Message: "no external package manifests requiring MIT-0 field (root LICENSE applies)",
		}
	}
	return ComplianceCheck{
		Name:    "package_manifests_mit0",
		Passed:  true,
		Message: "verified MIT-0 in package manifest(s): " + strings.Join(checked, ", "),
	}
}

func checkNoGitSubmodules(repoDir string) ComplianceCheck {
	if _, err := os.Stat(filepath.Join(repoDir, ".gitmodules")); err == nil {
		return ComplianceCheck{
			Name:    "no_git_submodules",
			Passed:  false,
			Message: "repository contains forbidden .gitmodules (ADR 0001)",
		}
	}
	return ComplianceCheck{
		Name:    "no_git_submodules",
		Passed:  true,
		Message: "no Git submodules present",
	}
}

func checkBranchDCO(ctx context.Context, repoDir, branch string) ComplianceCheck {
	commits, err := VerifyCommitDCO(ctx, repoDir, branch)
	if err != nil {
		return ComplianceCheck{
			Name:    "dco_signed_off_by",
			Passed:  false,
			Message: err.Error(),
		}
	}
	if len(commits) == 0 {
		return ComplianceCheck{
			Name:    "dco_signed_off_by",
			Passed:  false,
			Message: "no commits found on " + branch,
		}
	}
	return ComplianceCheck{
		Name:    "dco_signed_off_by",
		Passed:  true,
		Message: fmt.Sprintf("all %d commit(s) on %s carry Signed-off-by trailers", len(commits), branch),
	}
}
