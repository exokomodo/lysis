// Package compiler implements Lysis Stage 4: compiling promoted Room B clean-room
// specifications into schema-validated atomic issues, deterministic plan validation
// (DAG acyclicity, must-have/required coverage, disjoint parallel owned_paths), and
// Stage 5 Organon graph_expand payload emission.
package compiler

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/schemas"
)

// PlanViolation describes one deterministic failure caught by ValidateIssuePlan.
type PlanViolation struct {
	Code     string   `json:"code"`
	IssueIDs []string `json:"issue_ids,omitempty"`
	Message  string   `json:"message"`
}

// PlanValidationResult summarizes the deterministic Stage 4 validate_issue_plan check.
type PlanValidationResult struct {
	Passed     bool            `json:"passed"`
	Violations []PlanViolation `json:"violations"`
}

// ValidateIssuePlan verifies:
// (a) the issue depends_on DAG is acyclic and references valid issues,
// (b) 100% of must-have features and required conformance tests are covered by at least one issue, and
// (c) no two parallel-eligible issues have overlapping owned_paths globs without an explicit dependency.
func ValidateIssuePlan(
	issues []schemas.Issue,
	inv schemas.FeatureInventory,
	conf schemas.ConformanceManifest,
) *PlanValidationResult {
	res := &PlanValidationResult{
		Passed:     true,
		Violations: []PlanViolation{},
	}

	addViolation := func(code string, ids []string, msg string) {
		res.Passed = false
		res.Violations = append(res.Violations, PlanViolation{
			Code:     code,
			IssueIDs: ids,
			Message:  msg,
		})
	}

	if len(issues) == 0 {
		addViolation("EMPTY_ISSUE_PLAN", nil, "issue plan contains zero issues")
	}

	sortedIssues := make([]schemas.Issue, len(issues))
	copy(sortedIssues, issues)
	sort.Slice(sortedIssues, func(i, j int) bool {
		return sortedIssues[i].ID < sortedIssues[j].ID
	})

	byID := make(map[string]schemas.Issue, len(sortedIssues))
	for _, iss := range sortedIssues {
		if strings.TrimSpace(iss.ID) == "" {
			addViolation("EMPTY_ISSUE_ID", nil, "issue has empty id")
			continue
		}
		if _, dup := byID[iss.ID]; dup {
			addViolation("DUPLICATE_ISSUE_ID", []string{iss.ID}, fmt.Sprintf("duplicate issue id %q", iss.ID))
			continue
		}
		byID[iss.ID] = iss
	}

	// (a) Validate dependency targets and detect cycles via 3-color DFS.
	depsAdj := make(map[string][]string, len(byID))
	for _, iss := range sortedIssues {
		for _, dep := range iss.DependsOn {
			if _, ok := byID[dep]; !ok {
				addViolation("UNKNOWN_DEPENDENCY", []string{iss.ID, dep}, fmt.Sprintf("issue %s depends on unknown issue %s", iss.ID, dep))
				continue
			}
			depsAdj[iss.ID] = append(depsAdj[iss.ID], dep)
		}
	}

	if cycle := findIssueCycle(sortedIssues, depsAdj); len(cycle) > 0 {
		addViolation("DEPENDENCY_CYCLE", cycle, "issue dependency cycle detected: "+strings.Join(cycle, " -> "))
	}

	// (b) 100% coverage of must-have features and required conformance tests.
	coveredFeatures := make(map[string]bool)
	coveredTests := make(map[string]bool)
	for _, iss := range sortedIssues {
		for _, fid := range iss.FeatureIDs {
			coveredFeatures[fid] = true
		}
		for _, tid := range iss.ConformanceTestIDs {
			coveredTests[tid] = true
		}
	}

	for _, f := range inv.Features {
		if f.ParityDecision == "must-have" && !coveredFeatures[f.ID] {
			addViolation("UNCOVERED_MUST_HAVE_FEATURE", nil, fmt.Sprintf("must-have feature %s (%s) is not assigned to any issue", f.ID, f.Slug))
		}
	}

	for _, tc := range conf.Tests {
		if tc.Priority == "required" && !coveredTests[tc.ID] {
			addViolation("UNCOVERED_REQUIRED_CONFORMANCE_TEST", nil, fmt.Sprintf("required conformance test %s (feature %s) is not assigned to any issue", tc.ID, tc.FeatureID))
		}
	}

	// (c) Disjoint owned_paths across parallel-eligible issues (no transitive dependency in either direction).
	ancestors := computeTransitiveAncestors(sortedIssues, depsAdj)
	for i := range sortedIssues {
		for j := i + 1; j < len(sortedIssues); j++ {
			a := sortedIssues[i]
			b := sortedIssues[j]
			if ancestors[a.ID][b.ID] || ancestors[b.ID][a.ID] {
				continue
			}
			for _, pa := range a.OwnedPaths {
				for _, pb := range b.OwnedPaths {
					if GlobsOverlap(pa, pb) {
						addViolation(
							"OVERLAPPING_PARALLEL_OWNED_PATHS",
							[]string{a.ID, b.ID},
							fmt.Sprintf("parallel issues %s and %s have overlapping owned_paths %q and %q without a depends_on edge", a.ID, b.ID, pa, pb),
						)
					}
				}
			}
		}
	}

	return res
}

func findIssueCycle(issues []schemas.Issue, depsAdj map[string][]string) []string {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(issues))
	stack := make([]string, 0, len(issues))
	pos := make(map[string]int, len(issues))

	var cycle []string
	var dfs func(u string) bool
	dfs = func(u string) bool {
		color[u] = visiting
		pos[u] = len(stack)
		stack = append(stack, u)

		deps := slices.Clone(depsAdj[u])
		sort.Strings(deps)
		for _, v := range deps {
			switch color[v] {
			case visiting:
				cycle = append([]string{}, stack[pos[v]:]...)
				cycle = append(cycle, v)
				return true
			case unvisited:
				if dfs(v) {
					return true
				}
			}
		}

		stack = stack[:len(stack)-1]
		delete(pos, u)
		color[u] = visited
		return false
	}

	for _, iss := range issues {
		if color[iss.ID] == unvisited {
			if dfs(iss.ID) {
				return cycle
			}
		}
	}
	return nil
}

func computeTransitiveAncestors(issues []schemas.Issue, depsAdj map[string][]string) map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(issues))
	for _, iss := range issues {
		seen := make(map[string]bool)
		queue := slices.Clone(depsAdj[iss.ID])
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if seen[cur] {
				continue
			}
			seen[cur] = true
			queue = append(queue, depsAdj[cur]...)
		}
		out[iss.ID] = seen
	}
	return out
}

// GlobsOverlap conservatively determines whether two repository path globs (supporting **, *, ?)
// can match at least one common relative path.
func GlobsOverlap(a, b string) bool {
	na := normalizeGlob(a)
	nb := normalizeGlob(b)
	if na == "" || nb == "" {
		return false
	}
	if na == nb {
		return true
	}

	segsA := strings.Split(na, "/")
	segsB := strings.Split(nb, "/")

	memo := make(map[[2]int]bool)
	visited := make(map[[2]int]bool)

	var match func(i, j int) bool
	match = func(i, j int) bool {
		key := [2]int{i, j}
		if visited[key] {
			return memo[key]
		}
		visited[key] = true

		var res bool
		switch {
		case i == len(segsA) && j == len(segsB):
			res = true
		case i < len(segsA) && segsA[i] == "**":
			// ** matches zero segments OR consumes one segment from B (or stays to consume more).
			res = match(i+1, j) || (j < len(segsB) && (match(i, j+1) || match(i+1, j+1)))
		case j < len(segsB) && segsB[j] == "**":
			res = match(i, j+1) || (i < len(segsA) && (match(i+1, j) || match(i+1, j+1)))
		case i == len(segsA) || j == len(segsB):
			res = false
		default:
			res = segmentPatternsOverlap(segsA[i], segsB[j]) && match(i+1, j+1)
		}

		memo[key] = res
		return res
	}

	return match(0, 0)
}

func normalizeGlob(g string) string {
	g = strings.TrimSpace(strings.ReplaceAll(g, "\\", "/"))
	g = strings.TrimPrefix(g, "./")
	g = strings.TrimPrefix(g, "/")
	for strings.Contains(g, "//") {
		g = strings.ReplaceAll(g, "//", "/")
	}
	return strings.TrimRight(g, "/")
}

func segmentPatternsOverlap(p1, p2 string) bool {
	if p1 == p2 || p1 == "*" || p2 == "*" {
		return true
	}
	// If either side has no wildcards, check standard path.Match directly.
	hasWild1 := strings.ContainsAny(p1, "*?[")
	hasWild2 := strings.ContainsAny(p2, "*?[")
	if !hasWild1 && !hasWild2 {
		return p1 == p2
	}
	if !hasWild1 {
		ok, err := path.Match(p2, p1)
		return err == nil && ok
	}
	if !hasWild2 {
		ok, err := path.Match(p1, p2)
		return err == nil && ok
	}

	// Both segments contain wildcards (* / ?): run DP over characters to test non-empty intersection.
	r1 := []rune(p1)
	r2 := []rune(p2)
	memo := make(map[[2]int]bool)
	seen := make(map[[2]int]bool)

	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		key := [2]int{i, j}
		if seen[key] {
			return memo[key]
		}
		seen[key] = true

		var ok bool
		switch {
		case i == len(r1) && j == len(r2):
			ok = true
		case i < len(r1) && r1[i] == '*':
			ok = dp(i+1, j) || (j < len(r2) && dp(i, j+1))
		case j < len(r2) && r2[j] == '*':
			ok = dp(i, j+1) || (i < len(r1) && dp(i+1, j))
		case i == len(r1) || j == len(r2):
			ok = false
		default:
			if r1[i] == '?' || r2[j] == '?' || r1[i] == r2[j] {
				ok = dp(i+1, j+1)
			}
		}
		memo[key] = ok
		return ok
	}
	return dp(0, 0)
}
