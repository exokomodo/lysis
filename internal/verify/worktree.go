// Package verify implements Lysis Stage 5 isolated Git worktree management,
// differential conformance verification, final clean-room & ExoKomodo compliance
// auditing, and the Room B Organon worker loop.
package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/firewall"
)

// IntegrationBranch is the canonical Stage 5 integration branch inside room-b/target-repo.
const IntegrationBranch = "lysis/integration"

var (
	// ErrOutOfScopeEdit is returned when a worktree modifies files outside an issue's owned_paths[].
	ErrOutOfScopeEdit = errors.New("worktree modified files outside issue owned_paths")
	// ErrMissingDCO is returned when one or more commits lack a Signed-off-by trailer.
	ErrMissingDCO = errors.New("commit missing required DCO Signed-off-by trailer")
	// ErrWorktreeConflict is returned when merging a verified branch into lysis/integration conflicts.
	ErrWorktreeConflict = errors.New("merge conflict integrating issue branch")
)

var reDCOTrailer = regexp.MustCompile(`(?m)^Signed-off-by:\s+.+\S\s+<[^>\s]+@[^>\s]+>\s*$`)

// Worktree describes an isolated Stage 5 Git worktree for a single compiled issue.
type Worktree struct {
	IssueID   string `json:"issue_id"`
	IssueSlug string `json:"issue_slug"`
	Branch    string `json:"branch"`
	Path      string `json:"path"`
	BaseRef   string `json:"base_ref"`
}

// OwnedPathsCheckResult summarizes a worktree's changed files checked against owned_paths[] globs.
type OwnedPathsCheckResult struct {
	Passed       bool     `json:"passed"`
	ChangedFiles []string `json:"changed_files"`
	Violations   []string `json:"violations"`
}

// MergeResult summarizes merging a verified issue branch into lysis/integration.
type MergeResult struct {
	IssueID         string   `json:"issue_id"`
	Branch          string   `json:"branch"`
	IntegrationHead string   `json:"integration_head"`
	VerifiedCommits []string `json:"verified_commits"`
	ChangedFiles    []string `json:"changed_files"`
	WorktreeRemoved bool     `json:"worktree_removed"`
}

// WorktreeManager manages isolated Stage 5 Git worktrees under <ws.Root>/room-b/worktrees/
// branched from lysis/integration inside room-b/target-repo.
type WorktreeManager struct {
	RepoDir           string
	WorktreesRoot     string
	IntegrationBranch string
}

// NewWorktreeManager constructs a WorktreeManager bound to ws.
func NewWorktreeManager(ws *firewall.Workspace) (*WorktreeManager, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}
	return &WorktreeManager{
		RepoDir:           ws.RoomBTargetRepoDir(),
		WorktreesRoot:     ws.RoomBWorktreesDir(),
		IntegrationBranch: IntegrationBranch,
	}, nil
}

func (m *WorktreeManager) integrationBranch() string {
	if strings.TrimSpace(m.IntegrationBranch) != "" {
		return strings.TrimSpace(m.IntegrationBranch)
	}
	return IntegrationBranch
}

// EnsureIntegrationBranch ensures the lysis/integration branch exists in RepoDir.
func (m *WorktreeManager) EnsureIntegrationBranch(ctx context.Context) error {
	branch := m.integrationBranch()
	if err := runGit(ctx, m.RepoDir, "rev-parse", "--verify", "refs/heads/"+branch); err == nil {
		return nil
	}
	if err := runGit(ctx, m.RepoDir, "branch", branch, "HEAD"); err != nil {
		return fmt.Errorf("create integration branch %s: %w", branch, err)
	}
	return nil
}

// EnsureWorktree returns an isolated worktree for issueID at <WorktreesRoot>/<issue-slug>,
// creating it from lysis/integration if it does not already exist.
func (m *WorktreeManager) EnsureWorktree(ctx context.Context, issueID string) (*Worktree, error) {
	slug := issueSlug(issueID)
	wtPath := filepath.Join(m.WorktreesRoot, slug)
	branch := "lysis/" + slug
	if _, err := os.Stat(filepath.Join(wtPath, ".git")); err == nil {
		return &Worktree{
			IssueID:   strings.TrimSpace(issueID),
			IssueSlug: slug,
			Branch:    branch,
			Path:      wtPath,
			BaseRef:   m.integrationBranch(),
		}, nil
	}
	return m.CreateWorktree(ctx, issueID)
}

// CreateWorktree creates a fresh isolated Git worktree at <WorktreesRoot>/<issue-slug>
// branched from lysis/integration.
func (m *WorktreeManager) CreateWorktree(ctx context.Context, issueID string) (*Worktree, error) {
	if strings.TrimSpace(issueID) == "" {
		return nil, errors.New("issue_id is required")
	}
	if err := m.EnsureIntegrationBranch(ctx); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.WorktreesRoot, 0o755); err != nil {
		return nil, fmt.Errorf("create worktrees root: %w", err)
	}

	slug := issueSlug(issueID)
	wtPath := filepath.Join(m.WorktreesRoot, slug)
	branch := "lysis/" + slug
	base := m.integrationBranch()

	// Clean any stale worktree directory or unmerged branch left over from an aborted run.
	if _, statErr := os.Stat(wtPath); statErr == nil {
		_ = runGit(ctx, m.RepoDir, "worktree", "remove", "--force", wtPath)
		_ = os.RemoveAll(wtPath)
	}
	_ = runGit(ctx, m.RepoDir, "worktree", "prune")

	if err := runGit(ctx, m.RepoDir, "rev-parse", "--verify", "refs/heads/"+branch); err == nil {
		// Reuse existing branch ref if it exists by attaching a worktree to it.
		if addErr := runGit(ctx, m.RepoDir, "worktree", "add", wtPath, branch); addErr != nil {
			return nil, fmt.Errorf("attach existing worktree branch %s: %w", branch, addErr)
		}
	} else {
		if addErr := runGit(ctx, m.RepoDir, "worktree", "add", "-b", branch, wtPath, base); addErr != nil {
			return nil, fmt.Errorf("create worktree %s from %s: %w", branch, base, addErr)
		}
	}

	if err := ensureGitIdentity(ctx, wtPath); err != nil {
		return nil, err
	}

	return &Worktree{
		IssueID:   strings.TrimSpace(issueID),
		IssueSlug: slug,
		Branch:    branch,
		Path:      wtPath,
		BaseRef:   base,
	}, nil
}

// CheckOwnedPaths inspects committed branch diffs, staged/unstaged changes, and untracked files
// inside worktreePath against ownedPaths[] globs, returning ErrOutOfScopeEdit on any violation.
func (m *WorktreeManager) CheckOwnedPaths(ctx context.Context, worktreePath string, ownedPaths []string) (*OwnedPathsCheckResult, error) {
	changedSet := make(map[string]bool)
	base := m.integrationBranch()

	// 1. Committed changes relative to integration branch.
	if out, err := runGitOutput(ctx, worktreePath, "diff", "--name-only", base+"...HEAD"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if rel := normalizeRelPath(line); rel != "" {
				changedSet[rel] = true
			}
		}
	}

	// 2. Working tree (staged, unstaged, and untracked files).
	statusOut, err := runGitOutput(ctx, worktreePath, "status", "--porcelain=v1", "-uall")
	if err != nil {
		return nil, fmt.Errorf("git status in worktree: %w", err)
	}
	for _, rawLine := range strings.Split(statusOut, "\n") {
		if len(rawLine) < 4 {
			continue
		}
		pathPart := strings.TrimSpace(rawLine[3:])
		// Handle renames formatted as "old -> new".
		if before, after, ok := strings.Cut(pathPart, " -> "); ok {
			if p1 := normalizeRelPath(unquoteGitPath(before)); p1 != "" {
				changedSet[p1] = true
			}
			if p2 := normalizeRelPath(unquoteGitPath(after)); p2 != "" {
				changedSet[p2] = true
			}
			continue
		}
		if rel := normalizeRelPath(unquoteGitPath(pathPart)); rel != "" {
			changedSet[rel] = true
		}
	}

	changed := make([]string, 0, len(changedSet))
	for p := range changedSet {
		changed = append(changed, p)
	}
	sort.Strings(changed)

	var violations []string
	for _, rel := range changed {
		if !MatchesAnyPathGlob(ownedPaths, rel) {
			violations = append(violations, rel)
		}
	}

	res := &OwnedPathsCheckResult{
		Passed:       len(violations) == 0,
		ChangedFiles: changed,
		Violations:   nonNilStrings(violations),
	}
	if !res.Passed {
		return res, fmt.Errorf("%w: %s", ErrOutOfScopeEdit, strings.Join(violations, ", "))
	}
	return res, nil
}

// CommitSigned stages all worktree edits and creates a DCO-signed commit (git commit -s).
// If the worktree has no uncommitted changes, it returns the current HEAD SHA.
func (m *WorktreeManager) CommitSigned(ctx context.Context, worktreePath, message string) (string, error) {
	if err := ensureGitIdentity(ctx, worktreePath); err != nil {
		return "", err
	}
	statusOut, err := runGitOutput(ctx, worktreePath, "status", "--porcelain=v1")
	if err != nil {
		return "", fmt.Errorf("check worktree status: %w", err)
	}
	if strings.TrimSpace(statusOut) != "" {
		if err := runGit(ctx, worktreePath, "add", "-A"); err != nil {
			return "", fmt.Errorf("git add in worktree: %w", err)
		}
		msg := strings.TrimSpace(message)
		if msg == "" {
			msg = "feat: implement clean-room issue"
		}
		if err := runGit(ctx, worktreePath, "commit", "-s", "-m", msg); err != nil {
			return "", fmt.Errorf("git commit -s in worktree: %w", err)
		}
	}
	sha, err := runGitOutput(ctx, worktreePath, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("rev-parse worktree HEAD: %w", err)
	}
	return strings.TrimSpace(sha), nil
}

// VerifyCommitDCO verifies that every commit in revRange carries a DCO Signed-off-by trailer.
// It returns the verified commit SHAs or ErrMissingDCO listing any offending commits.
func VerifyCommitDCO(ctx context.Context, repoDir, revRange string) ([]string, error) {
	revList, err := runGitOutput(ctx, repoDir, "rev-list", revRange)
	if err != nil {
		return nil, fmt.Errorf("git rev-list %s: %w", revRange, err)
	}
	lines := strings.Split(strings.TrimSpace(revList), "\n")
	var verified []string
	var missing []string
	for _, sha := range lines {
		sha = strings.TrimSpace(sha)
		if sha == "" {
			continue
		}
		body, showErr := runGitOutput(ctx, repoDir, "show", "-s", "--format=%B", sha)
		if showErr != nil {
			return nil, fmt.Errorf("inspect commit %s: %w", sha, showErr)
		}
		if !reDCOTrailer.MatchString(body) {
			missing = append(missing, sha)
			continue
		}
		verified = append(verified, sha)
	}
	if len(missing) > 0 {
		return verified, fmt.Errorf("%w: %s", ErrMissingDCO, strings.Join(missing, ", "))
	}
	return verified, nil
}

// MergeAndCleanup validates owned_paths[] and DCO Signed-off-by trailers on wt.Branch,
// merges wt.Branch cleanly into lysis/integration, and removes the temporary worktree and branch.
func (m *WorktreeManager) MergeAndCleanup(ctx context.Context, wt *Worktree, ownedPaths []string) (MergeResult, error) {
	if wt == nil {
		return MergeResult{}, errors.New("worktree is required")
	}

	// Reject uncommitted working-tree edits outside owned_paths or missing commits.
	ownedRes, err := m.CheckOwnedPaths(ctx, wt.Path, ownedPaths)
	if err != nil {
		return MergeResult{}, err
	}

	// Ensure no dirty uncommitted changes remain before merging.
	dirty, err := runGitOutput(ctx, wt.Path, "status", "--porcelain=v1")
	if err != nil {
		return MergeResult{}, fmt.Errorf("check worktree cleanliness: %w", err)
	}
	if strings.TrimSpace(dirty) != "" {
		return MergeResult{}, errors.New("worktree has uncommitted changes; commit with DCO before merging")
	}

	base := m.integrationBranch()
	revRange := fmt.Sprintf("%s..%s", base, wt.Branch)
	verifiedCommits, err := VerifyCommitDCO(ctx, m.RepoDir, revRange)
	if err != nil {
		return MergeResult{}, err
	}

	if err := ensureGitIdentity(ctx, m.RepoDir); err != nil {
		return MergeResult{}, err
	}
	if err := runGit(ctx, m.RepoDir, "checkout", base); err != nil {
		return MergeResult{}, fmt.Errorf("checkout %s: %w", base, err)
	}

	if len(verifiedCommits) > 0 {
		// Prefer fast-forward merge when linear so history stays clean and every commit retains its DCO trailer.
		if ffErr := runGit(ctx, m.RepoDir, "merge", "--ff-only", wt.Branch); ffErr != nil {
			name, _ := runGitOutput(ctx, m.RepoDir, "config", "user.name")
			email, _ := runGitOutput(ctx, m.RepoDir, "config", "user.email")
			mergeMsg := fmt.Sprintf(
				"merge: integrate %s (%s)\n\nSigned-off-by: %s <%s>",
				wt.IssueID,
				wt.Branch,
				strings.TrimSpace(name),
				strings.TrimSpace(email),
			)
			if mErr := runGit(ctx, m.RepoDir, "merge", "--no-ff", "-m", mergeMsg, wt.Branch); mErr != nil {
				_ = runGit(ctx, m.RepoDir, "merge", "--abort")
				return MergeResult{}, fmt.Errorf("%w: %w", ErrWorktreeConflict, mErr)
			}
		}
	}

	headSHA, err := runGitOutput(ctx, m.RepoDir, "rev-parse", "HEAD")
	if err != nil {
		return MergeResult{}, fmt.Errorf("rev-parse integration HEAD: %w", err)
	}

	if err := m.RemoveWorktree(ctx, wt); err != nil {
		return MergeResult{}, err
	}
	_ = runGit(ctx, m.RepoDir, "branch", "-d", wt.Branch)

	return MergeResult{
		IssueID:         wt.IssueID,
		Branch:          wt.Branch,
		IntegrationHead: strings.TrimSpace(headSHA),
		VerifiedCommits: nonNilStrings(verifiedCommits),
		ChangedFiles:    nonNilStrings(ownedRes.ChangedFiles),
		WorktreeRemoved: true,
	}, nil
}

// RemoveWorktree safely removes the isolated Git worktree and prunes stale Git metadata.
func (m *WorktreeManager) RemoveWorktree(ctx context.Context, wt *Worktree) error {
	if wt == nil || strings.TrimSpace(wt.Path) == "" {
		return nil
	}
	if err := runGit(ctx, m.RepoDir, "worktree", "remove", "--force", wt.Path); err != nil {
		if rmErr := os.RemoveAll(wt.Path); rmErr != nil {
			return fmt.Errorf("remove worktree %s: %w", wt.Path, err)
		}
	}
	_ = runGit(ctx, m.RepoDir, "worktree", "prune")
	return nil
}

// MatchesAnyPathGlob reports whether relPath matches at least one glob pattern in patterns.
func MatchesAnyPathGlob(patterns []string, relPath string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, pat := range patterns {
		if MatchPathGlob(pat, relPath) {
			return true
		}
	}
	return false
}

// MatchPathGlob matches a relative slash-normalized path against a glob supporting
// filepath.Match / path.Match wildcards (*, ?, [...]) plus multi-segment ** globs.
func MatchPathGlob(pattern, relPath string) bool {
	pat := normalizeRelPath(pattern)
	rel := normalizeRelPath(relPath)
	if pat == "" || rel == "" {
		return false
	}
	if !strings.Contains(pat, "**") {
		ok, err := filepath.Match(filepath.FromSlash(pat), filepath.FromSlash(rel))
		if err == nil && ok {
			return true
		}
		ok, err = path.Match(pat, rel)
		return err == nil && ok
	}

	patSegs := strings.Split(pat, "/")
	relSegs := strings.Split(rel, "/")
	memo := make(map[[2]int]bool)
	seen := make(map[[2]int]bool)

	var match func(i, j int) bool
	match = func(i, j int) bool {
		key := [2]int{i, j}
		if seen[key] {
			return memo[key]
		}
		seen[key] = true

		var res bool
		switch {
		case i == len(patSegs) && j == len(relSegs):
			res = true
		case i < len(patSegs) && patSegs[i] == "**":
			res = match(i+1, j) || (j < len(relSegs) && match(i, j+1))
		case i == len(patSegs) || j == len(relSegs):
			res = false
		default:
			segOK, err := path.Match(patSegs[i], relSegs[j])
			if err == nil && segOK {
				res = match(i+1, j+1)
			}
		}
		memo[key] = res
		return res
	}
	return match(0, 0)
}

func issueSlug(issueID string) string {
	s := strings.ToLower(strings.TrimSpace(issueID))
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
		return "issue"
	}
	return out
}

func normalizeRelPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return strings.TrimRight(p, "/")
}

func unquoteGitPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

func ensureGitIdentity(ctx context.Context, dir string) error {
	if err := runGit(ctx, dir, "config", "user.name"); err != nil {
		if cfgErr := runGit(ctx, dir, "config", "--local", "user.name", "ExoKomodo Lysis Worker"); cfgErr != nil {
			return fmt.Errorf("configure local git user.name: %w", cfgErr)
		}
	}
	if err := runGit(ctx, dir, "config", "user.email"); err != nil {
		if cfgErr := runGit(ctx, dir, "config", "--local", "user.email", "lysis@exokomodo.invalid"); cfgErr != nil {
			return fmt.Errorf("configure local git user.email: %w", cfgErr)
		}
	}
	return nil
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

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return slices.Clone(in)
}
