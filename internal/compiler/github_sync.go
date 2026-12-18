// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

var (
	// ErrGitHubRepoRequired is returned when GitHub sync is requested without an owner/repo target.
	ErrGitHubRepoRequired = errors.New("github_repo (owner/repo) is required when sync_github is enabled")
	reGitHubRepoSlug      = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	reLysisIssueMarker    = regexp.MustCompile(`<!--\s*lysis-issue-id:\s*(ISS-[0-9]{4,})\s*-->`)
	reLysisTitlePrefix    = regexp.MustCompile(`^\[(ISS-[0-9]{4,})\]`)
)

// RemoteGitHubIssue describes a GitHub issue returned by GitHubIssueClient.
type RemoteGitHubIssue struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	Body   string `json:"body"`
	URL    string `json:"url"`
	State  string `json:"state"`
}

// GitHubIssueClient abstracts GitHub issue list/create/update operations for opt-in Stage 4 sync.
type GitHubIssueClient interface {
	ListIssues(ctx context.Context, repo string) ([]RemoteGitHubIssue, error)
	CreateIssue(ctx context.Context, repo, title, body string, labels []string) (RemoteGitHubIssue, error)
	UpdateIssue(ctx context.Context, repo string, number int, title, body string) (RemoteGitHubIssue, error)
}

// GitHubSyncOptions configures opt-in Stage 4 GitHub Issues synchronization.
type GitHubSyncOptions struct {
	Repo      string
	SpecsRef  string
	DesignRef string
	Labels    []string
	Client    GitHubIssueClient
}

// SyncedIssueRecord summarizes one local issue synchronized to GitHub.
type SyncedIssueRecord struct {
	IssueID     string `json:"issue_id"`
	Action      string `json:"action"` // "created" | "updated"
	Repo        string `json:"repo"`
	IssueNumber int    `json:"issue_number"`
	URL         string `json:"url"`
}

// GitHubSyncResult summarizes a Stage 4 SyncGitHubIssues run.
type GitHubSyncResult struct {
	Repo    string              `json:"repo"`
	Created int                 `json:"created"`
	Updated int                 `json:"updated"`
	Synced  []SyncedIssueRecord `json:"synced"`
}

// SyncGitHubIssues idempotently creates or updates GitHub issues for all compiled ISS-*.json
// files in issuesDir, writing github_sync metadata back to each schema-validated ISS-XXXX.json
// and room-b/issues/index.json.
func SyncGitHubIssues(ctx context.Context, issuesDir string, opts GitHubSyncOptions) (*GitHubSyncResult, error) {
	repo := strings.TrimSpace(opts.Repo)
	if !reGitHubRepoSlug.MatchString(repo) {
		return nil, fmt.Errorf("%w: got %q", ErrGitHubRepoRequired, opts.Repo)
	}

	client := opts.Client
	if client == nil {
		client = NewGHCLIClient("")
	}

	entries, err := os.ReadDir(issuesDir)
	if err != nil {
		return nil, fmt.Errorf("read issues directory %s: %w", issuesDir, err)
	}

	var issueFiles []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, "ISS-") && strings.HasSuffix(name, ".json") {
			issueFiles = append(issueFiles, filepath.Join(issuesDir, name))
		}
	}
	sort.Strings(issueFiles)
	if len(issueFiles) == 0 {
		return nil, fmt.Errorf("no compiled ISS-*.json files found in %s", issuesDir)
	}

	remoteIssues, err := client.ListIssues(ctx, repo)
	if err != nil {
		return nil, fmt.Errorf("list GitHub issues in %s: %w", repo, err)
	}

	remoteByLocalID := make(map[string]RemoteGitHubIssue, len(remoteIssues))
	remoteByNumber := make(map[int]RemoteGitHubIssue, len(remoteIssues))
	for _, ri := range remoteIssues {
		remoteByNumber[ri.Number] = ri
		if localID := extractLysisIssueID(ri); localID != "" {
			remoteByLocalID[localID] = ri
		}
	}

	specsRef := strings.TrimSpace(opts.SpecsRef)
	if specsRef == "" {
		specsRef = "room-b/specs/"
	}

	res := &GitHubSyncResult{
		Repo:   repo,
		Synced: make([]SyncedIssueRecord, 0, len(issueFiles)),
	}
	syncIndexMap := make(map[string]schemas.GitHubSync, len(issueFiles))

	for _, fpath := range issueFiles {
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", filepath.Base(fpath), err)
		}
		var iss schemas.Issue
		if err := json.Unmarshal(raw, &iss); err != nil {
			return nil, fmt.Errorf("parse %s: %w", filepath.Base(fpath), err)
		}

		title := fmt.Sprintf("[%s] %s", iss.ID, iss.Title)
		body := renderGitHubIssueBody(iss, specsRef, opts.DesignRef)

		var targetNum int
		if iss.GitHubSync != nil && iss.GitHubSync.Repo != nil && *iss.GitHubSync.Repo == repo && iss.GitHubSync.IssueNumber != nil && *iss.GitHubSync.IssueNumber > 0 {
			if _, exists := remoteByNumber[*iss.GitHubSync.IssueNumber]; exists || len(remoteByNumber) == 0 {
				targetNum = *iss.GitHubSync.IssueNumber
			}
		}
		if targetNum == 0 {
			if matched, ok := remoteByLocalID[iss.ID]; ok && matched.Number > 0 {
				targetNum = matched.Number
			}
		}

		var remote RemoteGitHubIssue
		var action string
		if targetNum > 0 {
			remote, err = client.UpdateIssue(ctx, repo, targetNum, title, body)
			if err != nil {
				return nil, fmt.Errorf("update GitHub issue #%d for %s: %w", targetNum, iss.ID, err)
			}
			action = "updated"
			res.Updated++
		} else {
			remote, err = client.CreateIssue(ctx, repo, title, body, opts.Labels)
			if err != nil {
				return nil, fmt.Errorf("create GitHub issue for %s: %w", iss.ID, err)
			}
			action = "created"
			res.Created++
		}

		if remote.Number <= 0 {
			return nil, fmt.Errorf("GitHub client returned invalid issue_number %d for %s", remote.Number, iss.ID)
		}
		if strings.TrimSpace(remote.URL) == "" {
			remote.URL = fmt.Sprintf("https://github.com/%s/issues/%d", repo, remote.Number)
		}

		repoCopy := repo
		numCopy := remote.Number
		urlCopy := remote.URL
		iss.GitHubSync = &schemas.GitHubSync{
			Repo:        &repoCopy,
			IssueNumber: &numCopy,
			URL:         &urlCopy,
		}

		encoded, err := marshalPrettyJSON(iss)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", iss.ID, err)
		}
		schemaIssues, err := firewall.ValidateAgainstSchema(schemas.IssueSchema, encoded)
		if err != nil {
			return nil, fmt.Errorf("schema validate %s: %w", iss.ID, err)
		}
		if len(schemaIssues) > 0 {
			return nil, fmt.Errorf("synced %s violated %s: %s (%s)", iss.ID, schemas.IssueSchema, schemaIssues[0].Message, schemaIssues[0].JSONPointer)
		}
		if err := os.WriteFile(fpath, encoded, 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", fpath, err)
		}

		syncIndexMap[iss.ID] = *iss.GitHubSync
		res.Synced = append(res.Synced, SyncedIssueRecord{
			IssueID:     iss.ID,
			Action:      action,
			Repo:        repo,
			IssueNumber: remote.Number,
			URL:         remote.URL,
		})
	}

	// Update room-b/issues/index.json with github_sync map.
	indexPath := filepath.Join(issuesDir, "index.json")
	if rawIdx, err := os.ReadFile(indexPath); err == nil {
		var idx IssueIndex
		if unmarshalErr := json.Unmarshal(rawIdx, &idx); unmarshalErr == nil {
			idx.GitHubSync = syncIndexMap
			if encodedIdx, encErr := marshalPrettyJSON(idx); encErr == nil {
				if writeErr := os.WriteFile(indexPath, encodedIdx, 0o644); writeErr != nil {
					return nil, fmt.Errorf("write %s: %w", indexPath, writeErr)
				}
			}
		}
	}

	return res, nil
}

func extractLysisIssueID(ri RemoteGitHubIssue) string {
	if m := reLysisIssueMarker.FindStringSubmatch(ri.Body); len(m) >= 2 {
		return m[1]
	}
	if m := reLysisTitlePrefix.FindStringSubmatch(strings.TrimSpace(ri.Title)); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func renderGitHubIssueBody(iss schemas.Issue, specsRef, designRef string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- lysis-issue-id: %s -->\n\n", iss.ID)
	fmt.Fprintf(&b, "## Clean-Room Implementation Unit: `%s`\n\n", iss.ID)
	fmt.Fprintf(&b, "- **Priority:** `%s`\n", iss.Priority)
	fmt.Fprintf(&b, "- **Status:** `%s`\n", iss.Status)
	if len(iss.FeatureIDs) > 0 {
		fmt.Fprintf(&b, "- **Features:** %s\n", strings.Join(iss.FeatureIDs, ", "))
	}
	if len(iss.CUJRefs) > 0 {
		fmt.Fprintf(&b, "- **CUJ References:** %s\n", strings.Join(iss.CUJRefs, ", "))
	}
	if len(iss.DependsOn) > 0 {
		fmt.Fprintf(&b, "- **Depends On:** %s\n", strings.Join(iss.DependsOn, ", "))
	}
	if iss.WorkGraphSubgraphID != "" {
		fmt.Fprintf(&b, "- **Organon Subgraph:** `%s`\n", iss.WorkGraphSubgraphID)
	}

	b.WriteString("\n### Clean-Room Specifications\n\n")
	fmt.Fprintf(&b, "- Behavioral Spec: `%sbehavioral-spec.md` (`%sbehavioral-spec.v1.json`)\n", ensureTrailingSlash(specsRef), ensureTrailingSlash(specsRef))
	fmt.Fprintf(&b, "- Conformance Manifest: `%sconformance-manifest.v1.json`\n", ensureTrailingSlash(specsRef))
	if strings.TrimSpace(designRef) != "" {
		fmt.Fprintf(&b, "- Design Reference: `%s`\n", strings.TrimSpace(designRef))
	}

	if len(iss.OwnedPaths) > 0 {
		b.WriteString("\n### Owned Paths\n\n")
		for _, p := range iss.OwnedPaths {
			fmt.Fprintf(&b, "- `%s`\n", p)
		}
	}

	if len(iss.AcceptanceCriteria) > 0 {
		b.WriteString("\n### Acceptance Criteria\n\n")
		for _, c := range iss.AcceptanceCriteria {
			fmt.Fprintf(&b, "- [ ] %s\n", c)
		}
	}

	if len(iss.ConformanceTestIDs) > 0 {
		b.WriteString("\n### Conformance Tests\n\n")
		for _, tid := range iss.ConformanceTestIDs {
			fmt.Fprintf(&b, "- `%s`\n", tid)
		}
	}

	return b.String()
}

func ensureTrailingSlash(s string) string {
	if s == "" || strings.HasSuffix(s, "/") {
		return s
	}
	return s + "/"
}

// GHCLIClient implements GitHubIssueClient by shelling out to the GitHub CLI (`gh`).
type GHCLIClient struct {
	Binary string
}

// NewGHCLIClient creates a GitHubIssueClient backed by the `gh` CLI executable.
func NewGHCLIClient(binary string) *GHCLIClient {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		bin = "gh"
	}
	return &GHCLIClient{Binary: bin}
}

// ListIssues lists existing issues in repo via `gh issue list`.
func (c *GHCLIClient) ListIssues(ctx context.Context, repo string) ([]RemoteGitHubIssue, error) {
	out, err := c.runGH(ctx, "issue", "list", "--repo", repo, "--state", "all", "--limit", "500", "--json", "number,title,body,url,state")
	if err != nil {
		return nil, err
	}
	var issues []RemoteGitHubIssue
	if err := json.Unmarshal(out, &issues); err != nil {
		return nil, fmt.Errorf("parse gh issue list JSON: %w", err)
	}
	return issues, nil
}

// CreateIssue creates a new GitHub issue in repo via `gh issue create`.
func (c *GHCLIClient) CreateIssue(ctx context.Context, repo, title, body string, labels []string) (RemoteGitHubIssue, error) {
	args := []string{"issue", "create", "--repo", repo, "--title", title, "--body", body}
	for _, lbl := range labels {
		if trimmed := strings.TrimSpace(lbl); trimmed != "" {
			args = append(args, "--label", trimmed)
		}
	}
	out, err := c.runGH(ctx, args...)
	if err != nil {
		return RemoteGitHubIssue{}, err
	}
	issueURL := strings.TrimSpace(string(out))
	num, err := parseGitHubIssueNumberFromURL(issueURL)
	if err != nil {
		return RemoteGitHubIssue{}, err
	}
	return RemoteGitHubIssue{
		Number: num,
		Title:  title,
		Body:   body,
		URL:    issueURL,
		State:  "OPEN",
	}, nil
}

// UpdateIssue updates an existing GitHub issue in repo via `gh issue edit`.
func (c *GHCLIClient) UpdateIssue(ctx context.Context, repo string, number int, title, body string) (RemoteGitHubIssue, error) {
	numStr := strconv.Itoa(number)
	out, err := c.runGH(ctx, "issue", "edit", numStr, "--repo", repo, "--title", title, "--body", body)
	if err != nil {
		return RemoteGitHubIssue{}, err
	}
	issueURL := strings.TrimSpace(string(out))
	if issueURL == "" {
		issueURL = fmt.Sprintf("https://github.com/%s/issues/%d", repo, number)
	}
	return RemoteGitHubIssue{
		Number: number,
		Title:  title,
		Body:   body,
		URL:    issueURL,
		State:  "OPEN",
	}, nil
}

func (c *GHCLIClient) runGH(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, fmt.Errorf("gh %s: %w: %s", strings.Join(args[:min(2, len(args))], " "), err, errMsg)
		}
		return nil, fmt.Errorf("gh %s: %w", strings.Join(args[:min(2, len(args))], " "), err)
	}
	return stdout.Bytes(), nil
}

func parseGitHubIssueNumberFromURL(issueURL string) (int, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(issueURL), "/")
	idx := strings.LastIndexByte(trimmed, '/')
	if idx < 0 || idx+1 >= len(trimmed) {
		return 0, fmt.Errorf("cannot parse issue number from gh output %q", issueURL)
	}
	num, err := strconv.Atoi(trimmed[idx+1:])
	if err != nil || num <= 0 {
		return 0, fmt.Errorf("invalid issue number in URL %q", issueURL)
	}
	return num, nil
}
