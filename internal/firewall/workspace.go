// Package firewall implements Lysis's Room A / Firewall / Room B workspace isolation,
// 5-stage Contamination Scanner, hash-chained provenance ledger, and clean artifact promotion.
package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/exokomodo/lysis/internal/schemas"
)

// ScannerVersion identifies the deterministic contamination scanner implementation version.
const ScannerVersion = "0.1.0"

// Canonical workspace directory and file names.
const (
	ManifestFilename            = "lysis.toml"
	RoomADirName                = "room-a"
	FirewallDirName             = "firewall"
	RoomBDirName                = "room-b"
	SanitizedBundleDirName      = "sanitized-bundle"
	ContaminationReportFilename = "contamination-report.json"
	ProvenanceLedgerFilename    = "provenance-audit.v1.jsonl"
)

var (
	// ErrInvalidMode is returned when an unsupported operating mode is requested.
	ErrInvalidMode = errors.New("invalid operating mode")
	// ErrModeImmutable is returned when code attempts to mutate operating mode after init.
	ErrModeImmutable = errors.New("operating mode is immutable after initialization")
	// ErrWorkspaceExists is returned when initializing an already-initialized workspace.
	ErrWorkspaceExists = errors.New("workspace already initialized")
	// ErrWorkspaceNotInitialized is returned when loading a directory without lysis.toml.
	ErrWorkspaceNotInitialized = errors.New("workspace not initialized")
)

// ScannerConfig configures thresholds and rules for the 5-stage Contamination Scanner.
type ScannerConfig struct {
	MaxConsecutiveTokens  int      `json:"max_consecutive_tokens"    toml:"max_consecutive_tokens"`
	MaxJaccard            float64  `json:"max_jaccard"               toml:"max_jaccard"`
	WinnowingK            int      `json:"winnowing_k"               toml:"winnowing_k"`
	WinnowingWindow       int      `json:"winnowing_window"          toml:"winnowing_window"`
	MinHashPermutations   int      `json:"minhash_permutations"      toml:"minhash_permutations"`
	MaxWireConstantBytes  int      `json:"max_wire_constant_bytes"   toml:"max_wire_constant_bytes"`
	MaxWireConstantTokens int      `json:"max_wire_constant_tokens"  toml:"max_wire_constant_tokens"`
	TrademarkTerms        []string `json:"trademark_terms,omitempty" toml:"trademark_terms,omitempty"`
	CanaryStrings         []string `json:"canary_strings,omitempty"  toml:"canary_strings,omitempty"`
}

// DefaultScannerConfig returns Design 0003 default thresholds for the 5-stage scanner.
func DefaultScannerConfig() ScannerConfig {
	return ScannerConfig{
		MaxConsecutiveTokens:  12,
		MaxJaccard:            0.35,
		WinnowingK:            5,
		WinnowingWindow:       4,
		MinHashPermutations:   64,
		MaxWireConstantBytes:  128,
		MaxWireConstantTokens: 8,
	}
}

// WithDefaults fills any unset zero fields with canonical default thresholds.
func (c ScannerConfig) WithDefaults() ScannerConfig {
	d := DefaultScannerConfig()
	if c.MaxConsecutiveTokens <= 0 {
		c.MaxConsecutiveTokens = d.MaxConsecutiveTokens
	}
	if c.MaxJaccard <= 0 {
		c.MaxJaccard = d.MaxJaccard
	}
	if c.WinnowingK <= 0 {
		c.WinnowingK = d.WinnowingK
	}
	if c.WinnowingWindow <= 0 {
		c.WinnowingWindow = d.WinnowingWindow
	}
	if c.MinHashPermutations <= 0 {
		c.MinHashPermutations = d.MinHashPermutations
	}
	if c.MaxWireConstantBytes <= 0 {
		c.MaxWireConstantBytes = d.MaxWireConstantBytes
	}
	if c.MaxWireConstantTokens <= 0 {
		c.MaxWireConstantTokens = d.MaxWireConstantTokens
	}
	return c
}

// RunConfig models the top-level lysis.toml run manifest.
type RunConfig struct {
	RunID                string                `json:"run_id"                     toml:"run_id"`
	Mode                 schemas.OperatingMode `json:"mode"                       toml:"mode"`
	TargetRef            string                `json:"target_ref,omitempty"       toml:"target_ref,omitempty"`
	TargetSHA256         string                `json:"target_sha256,omitempty"    toml:"target_sha256,omitempty"`
	IsSyntheticBenchmark bool                  `json:"is_synthetic_benchmark"     toml:"is_synthetic_benchmark"`
	OrganonEndpoint      string                `json:"organon_endpoint,omitempty" toml:"organon_endpoint,omitempty"`
	GraphID              string                `json:"graph_id,omitempty"         toml:"graph_id,omitempty"`
	CreatedAt            string                `json:"created_at"                 toml:"created_at"`
	Scanner              ScannerConfig         `json:"scanner"                    toml:"scanner"`
}

// InitOptions configures Workspace initialization.
type InitOptions struct {
	RunID                string
	Mode                 schemas.OperatingMode
	TargetRef            string
	TargetSHA256         string
	IsSyntheticBenchmark bool
	OrganonEndpoint      string
	GraphID              string
	Scanner              ScannerConfig
	Now                  func() time.Time
}

// Workspace represents an initialized partitioned Lysis run directory.
type Workspace struct {
	Root   string
	Config RunConfig
}

// InitWorkspace creates a partitioned Room A / Firewall / Room B workspace under root.
// It refuses to mutate the operating mode of an already-initialized workspace.
func InitWorkspace(root string, opts InitOptions) (*Workspace, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("workspace root path is required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root: %w", err)
	}

	mode := opts.Mode
	if mode == "" {
		mode = schemas.ModeCleanRoom
	}
	if err := validateMode(mode); err != nil {
		return nil, err
	}

	manifestPath := filepath.Join(absRoot, ManifestFilename)
	if _, statErr := os.Stat(manifestPath); statErr == nil {
		existing, loadErr := loadRunConfig(manifestPath)
		if loadErr != nil {
			return nil, fmt.Errorf("read existing manifest: %w", loadErr)
		}
		if existing.Mode != mode {
			return nil, fmt.Errorf("%w: existing=%q requested=%q", ErrModeImmutable, existing.Mode, mode)
		}
		return nil, fmt.Errorf("%w: %s", ErrWorkspaceExists, absRoot)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	runID := strings.TrimSpace(opts.RunID)
	if runID == "" {
		runID = fmt.Sprintf("lysis-%s-%s", now.Format("20060102"), sanitizeRunSlug(filepath.Base(absRoot)))
	}

	targetSHA := strings.TrimSpace(opts.TargetSHA256)
	if targetSHA == "" && opts.TargetRef != "" {
		if info, err := os.Stat(opts.TargetRef); err == nil {
			if info.IsDir() || info.Mode().IsRegular() {
				computed, hashErr := ComputeTargetSHA256(opts.TargetRef)
				if hashErr != nil {
					return nil, fmt.Errorf("hash target %s: %w", opts.TargetRef, hashErr)
				}
				targetSHA = computed
			}
		}
	}

	cfg := RunConfig{
		RunID:                runID,
		Mode:                 mode,
		TargetRef:            opts.TargetRef,
		TargetSHA256:         targetSHA,
		IsSyntheticBenchmark: opts.IsSyntheticBenchmark,
		OrganonEndpoint:      opts.OrganonEndpoint,
		GraphID:              opts.GraphID,
		CreatedAt:            now.Format(time.RFC3339),
		Scanner:              opts.Scanner.WithDefaults(),
	}

	ws := &Workspace{
		Root:   absRoot,
		Config: cfg,
	}

	if err := ws.createDirectories(); err != nil {
		return nil, err
	}
	if err := writeRunConfig(manifestPath, cfg); err != nil {
		return nil, err
	}

	initEntry := schemas.ProvenanceAuditEntry{
		Timestamp:    now.Format(time.RFC3339),
		Event:        "run_initialized",
		Mode:         cfg.Mode,
		TargetSHA256: cfg.TargetSHA256,
		Compartment:  schemas.CompartmentFirewall,
		Metadata: map[string]any{
			"run_id":                 cfg.RunID,
			"is_synthetic_benchmark": cfg.IsSyntheticBenchmark,
		},
	}
	if _, err := AppendLedgerEntry(ws.ProvenanceLedgerPath(), initEntry); err != nil {
		return nil, fmt.Errorf("initialize provenance ledger: %w", err)
	}

	return ws, nil
}

// LoadWorkspace loads an existing Lysis workspace from root.
func LoadWorkspace(root string) (*Workspace, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace root: %w", err)
	}
	manifestPath := filepath.Join(absRoot, ManifestFilename)
	if _, err := os.Stat(manifestPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrWorkspaceNotInitialized, absRoot)
		}
		return nil, fmt.Errorf("stat manifest: %w", err)
	}
	cfg, err := loadRunConfig(manifestPath)
	if err != nil {
		return nil, err
	}
	if err := validateMode(cfg.Mode); err != nil {
		return nil, err
	}
	cfg.Scanner = cfg.Scanner.WithDefaults()
	return &Workspace{
		Root:   absRoot,
		Config: cfg,
	}, nil
}

// UpdateConfig persists non-mode configuration changes while refusing any mutation to Mode.
func (w *Workspace) UpdateConfig(next RunConfig) error {
	manifestPath := w.ConfigPath()
	existing, err := loadRunConfig(manifestPath)
	if err != nil {
		return fmt.Errorf("load existing config: %w", err)
	}
	if next.Mode == "" {
		next.Mode = existing.Mode
	}
	if err := validateMode(next.Mode); err != nil {
		return err
	}
	if next.Mode != existing.Mode {
		return fmt.Errorf("%w: existing=%q requested=%q", ErrModeImmutable, existing.Mode, next.Mode)
	}
	next.Scanner = next.Scanner.WithDefaults()
	if err := writeRunConfig(manifestPath, next); err != nil {
		return err
	}
	w.Config = next
	return nil
}

// ConfigPath returns the path to lysis.toml.
func (w *Workspace) ConfigPath() string {
	return filepath.Join(w.Root, ManifestFilename)
}

// RoomADir returns the path to room-a/.
func (w *Workspace) RoomADir() string {
	return filepath.Join(w.Root, RoomADirName)
}

// RoomATargetDir returns the path to room-a/target/.
func (w *Workspace) RoomATargetDir() string {
	return filepath.Join(w.RoomADir(), "target")
}

// RoomACapturesDir returns the path to room-a/captures/.
func (w *Workspace) RoomACapturesDir() string {
	return filepath.Join(w.RoomADir(), "captures")
}

// RoomAFragmentsDir returns the path to room-a/fragments/.
func (w *Workspace) RoomAFragmentsDir() string {
	return filepath.Join(w.RoomADir(), "fragments")
}

// RoomACandidateSpecDir returns the path to room-a/candidate-spec/.
func (w *Workspace) RoomACandidateSpecDir() string {
	return filepath.Join(w.RoomADir(), "candidate-spec")
}

// FirewallDir returns the path to firewall/.
func (w *Workspace) FirewallDir() string {
	return filepath.Join(w.Root, FirewallDirName)
}

// SanitizedBundleDir returns the path to firewall/sanitized-bundle/.
func (w *Workspace) SanitizedBundleDir() string {
	return filepath.Join(w.FirewallDir(), SanitizedBundleDirName)
}

// ContaminationReportPath returns the path to firewall/contamination-report.json.
func (w *Workspace) ContaminationReportPath() string {
	return filepath.Join(w.FirewallDir(), ContaminationReportFilename)
}

// ProvenanceLedgerPath returns the path to firewall/provenance-audit.v1.jsonl.
func (w *Workspace) ProvenanceLedgerPath() string {
	return filepath.Join(w.FirewallDir(), ProvenanceLedgerFilename)
}

// RoomBDir returns the path to room-b/.
func (w *Workspace) RoomBDir() string {
	return filepath.Join(w.Root, RoomBDirName)
}

// RoomBSpecsDir returns the path to room-b/specs/.
func (w *Workspace) RoomBSpecsDir() string {
	return filepath.Join(w.RoomBDir(), "specs")
}

// RoomBFixturesDir returns the path to room-b/specs/fixtures/.
func (w *Workspace) RoomBFixturesDir() string {
	return filepath.Join(w.RoomBSpecsDir(), "fixtures")
}

// RoomBIssuesDir returns the path to room-b/issues/.
func (w *Workspace) RoomBIssuesDir() string {
	return filepath.Join(w.RoomBDir(), "issues")
}

// RoomBTargetRepoDir returns the path to room-b/target-repo/.
func (w *Workspace) RoomBTargetRepoDir() string {
	return filepath.Join(w.RoomBDir(), "target-repo")
}

// RoomBWorktreesDir returns the path to room-b/worktrees/.
func (w *Workspace) RoomBWorktreesDir() string {
	return filepath.Join(w.RoomBDir(), "worktrees")
}

func (w *Workspace) createDirectories() error {
	if err := os.MkdirAll(w.Root, 0o755); err != nil {
		return fmt.Errorf("create workspace root: %w", err)
	}

	roomADirs := []string{
		w.RoomADir(),
		w.RoomATargetDir(),
		w.RoomACapturesDir(),
		w.RoomAFragmentsDir(),
		w.RoomACandidateSpecDir(),
	}
	for _, dir := range roomADirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create room-a directory %s: %w", dir, err)
		}
	}
	// Explicitly enforce 0700 on room-a/ regardless of process umask.
	if err := os.Chmod(w.RoomADir(), 0o700); err != nil {
		return fmt.Errorf("chmod 0700 room-a: %w", err)
	}

	otherDirs := []string{
		w.FirewallDir(),
		w.SanitizedBundleDir(),
		w.RoomBDir(),
		w.RoomBSpecsDir(),
		w.RoomBFixturesDir(),
		w.RoomBIssuesDir(),
		w.RoomBTargetRepoDir(),
	}
	for _, dir := range otherDirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create workspace directory %s: %w", dir, err)
		}
	}
	return nil
}

// ComputeTargetSHA256 hashes a single file or deterministically hashes a directory tree.
func ComputeTargetSHA256(targetPath string) (string, error) {
	info, err := os.Stat(targetPath)
	if err != nil {
		return "", fmt.Errorf("stat target %s: %w", targetPath, err)
	}
	if !info.IsDir() {
		return hashFileSHA256(targetPath)
	}

	var relPaths []string
	err = filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(targetPath, p)
		if relErr != nil {
			return relErr
		}
		relPaths = append(relPaths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk target dir %s: %w", targetPath, err)
	}
	sort.Strings(relPaths)

	h := sha256.New()
	for _, rel := range relPaths {
		fileHash, hashErr := hashFileSHA256(filepath.Join(targetPath, filepath.FromSlash(rel)))
		if hashErr != nil {
			return "", hashErr
		}
		_, _ = io.WriteString(h, rel+"\x00"+fileHash+"\n")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validateMode(mode schemas.OperatingMode) error {
	switch mode {
	case schemas.ModeCleanRoom, schemas.ModeStandard:
		return nil
	default:
		return fmt.Errorf("%w: %q (must be %q or %q)", ErrInvalidMode, mode, schemas.ModeCleanRoom, schemas.ModeStandard)
	}
}

func loadRunConfig(path string) (RunConfig, error) {
	var cfg RunConfig
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return RunConfig{}, fmt.Errorf("decode %s: %w", path, err)
	}
	return cfg, nil
}

func writeRunConfig(path string, cfg RunConfig) error {
	var b strings.Builder
	enc := toml.NewEncoder(&b)
	if err := enc.Encode(cfg); err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func sanitizeRunSlug(s string) string {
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
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "run"
	}
	return out
}
