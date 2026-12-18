package firewall

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	// ErrAuditNotClean is returned when promotion is attempted with scanner errors.
	ErrAuditNotClean = errors.New("contamination audit has errors; promotion blocked")
	// ErrApprovalRequired is returned when promoting without human approval or allowed auto-approval.
	ErrApprovalRequired = errors.New("explicit human approval required before promoting artifacts to room-b/specs")
	// ErrAutoApproveNotAllowed is returned when --auto-approve-clean-audit is used on a non-synthetic run.
	ErrAutoApproveNotAllowed = errors.New("auto-approve-clean-audit is strictly restricted to synthetic benchmark runs (is_synthetic_benchmark: true)")
	// ErrDigestMismatch is returned when a promoted file fails SHA-256 verification after copy.
	ErrDigestMismatch = errors.New("promoted artifact SHA-256 verification failed")
)

// PromoteOptions configures clean promotion from firewall/sanitized-bundle/ to room-b/specs/.
type PromoteOptions struct {
	Approver              string
	AutoApproveCleanAudit bool
	Report                *ContaminationReport
	Now                   func() time.Time
}

// PromoteResult records the promoted SHA-256 artifact digests and provenance ledger entry.
type PromoteResult struct {
	Approver          string                       `json:"approver"`
	PromotedArtifacts map[string]string            `json:"promoted_artifacts"`
	AuditEntry        schemas.ProvenanceAuditEntry `json:"audit_entry"`
}

// PromoteCleanBundle promotes verified SHA-256 artifacts from firewall/sanitized-bundle/
// to room-b/specs/ ONLY when contamination-report.json reports 0 errors AND either
// explicit human approval is recorded OR AutoApproveCleanAudit is enabled for a
// synthetic benchmark run (is_synthetic_benchmark: true).
func PromoteCleanBundle(ws *Workspace, opts PromoteOptions) (*PromoteResult, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}

	report := opts.Report
	if report == nil {
		loaded, err := ReadContaminationReport(ws.ContaminationReportPath())
		if err != nil {
			return nil, fmt.Errorf("load contamination report before promotion: %w", err)
		}
		report = loaded
	}

	if !report.Passed || report.Errors > 0 {
		return nil, fmt.Errorf("%w: %d error(s) found", ErrAuditNotClean, report.Errors)
	}

	approver := strings.TrimSpace(opts.Approver)
	if opts.AutoApproveCleanAudit {
		if !ws.Config.IsSyntheticBenchmark {
			return nil, ErrAutoApproveNotAllowed
		}
		if approver == "" {
			approver = "auto:synthetic-benchmark"
		}
	} else if approver == "" {
		return nil, ErrApprovalRequired
	}

	files, err := collectBundleFiles(ws.SanitizedBundleDir())
	if err != nil {
		return nil, fmt.Errorf("list sanitized bundle: %w", err)
	}
	if len(files) == 0 {
		return nil, errors.New("sanitized-bundle directory is empty; nothing to promote")
	}

	promoted := make(map[string]string, len(files))
	for _, rel := range files {
		src := filepath.Join(ws.SanitizedBundleDir(), filepath.FromSlash(rel))
		dst := filepath.Join(ws.RoomBSpecsDir(), filepath.FromSlash(rel))

		srcHash, err := hashFileSHA256(src)
		if err != nil {
			return nil, fmt.Errorf("hash source artifact %s: %w", rel, err)
		}
		if err := copyFileVerified(src, dst, srcHash); err != nil {
			return nil, fmt.Errorf("promote artifact %s: %w", rel, err)
		}
		promoted[rel] = "sha256:" + srcHash
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	entry, err := AppendLedgerEntry(ws.ProvenanceLedgerPath(), schemas.ProvenanceAuditEntry{
		Timestamp:         nowFn().UTC().Format(time.RFC3339),
		Event:             "firewall_gate_approved",
		Mode:              ws.Config.Mode,
		Compartment:       schemas.CompartmentFirewall,
		NodeID:            "firewall_signoff",
		Approver:          approver,
		PromotedArtifacts: promoted,
		Metadata: map[string]any{
			"run_id":                   ws.Config.RunID,
			"auto_approve_clean_audit": opts.AutoApproveCleanAudit,
			"is_synthetic_benchmark":   ws.Config.IsSyntheticBenchmark,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("record promotion in provenance ledger: %w", err)
	}

	return &PromoteResult{
		Approver:          approver,
		PromotedArtifacts: promoted,
		AuditEntry:        entry,
	}, nil
}

func copyFileVerified(src, dst, expectedSHA256 string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create destination dir: %w", err)
	}

	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source: %w", err)
	}
	defer func() { _ = in.Close() }()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create temp target: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("copy bytes: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp target: %w", err)
	}

	gotHash, err := hashFileSHA256(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("verify destination hash: %w", err)
	}
	if gotHash != expectedSHA256 {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, expectedSHA256, gotHash)
	}

	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("finalize promoted file: %w", err)
	}
	return nil
}
