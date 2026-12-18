package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/exokomodo/lysis/internal/blueprints"
	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

// ErrPlanValidationFailed is returned when ValidateIssuePlan detects one or more violations.
var ErrPlanValidationFailed = errors.New("issue plan validation failed")

// Options configures Stage 4 Spec-to-Issue compilation.
type Options struct {
	SpecsDir         string
	OutputDir        string
	Language         string
	ParityOverrides  map[string]string
	OrganonRunID     string
	ParentNodeID     string
	ExpectedRevision *int
}

// IssueIndex summarizes compiled Stage 4 issues written to room-b/issues/index.json.
type IssueIndex struct {
	RunID                string                        `json:"run_id"`
	Language             string                        `json:"language,omitempty"`
	IssueCount           int                           `json:"issue_count"`
	IssueIDs             []string                      `json:"issue_ids"`
	CleanRoomSpecDigests map[string]string             `json:"clean_room_spec_digests"`
	Stage5ExpandFile     string                        `json:"stage5_expand_file"`
	ValidationPassed     bool                          `json:"validation_passed"`
	GitHubSync           map[string]schemas.GitHubSync `json:"github_sync,omitempty"`
}

// Result holds all compiled Stage 4 artifacts and validation results.
type Result struct {
	Issues            []schemas.Issue                `json:"issues"`
	Index             IssueIndex                     `json:"index"`
	Validation        *PlanValidationResult          `json:"validation"`
	Stage5Expand      *blueprints.GraphExpandRequest `json:"stage5_expand"`
	OutputDir         string                         `json:"output_dir"`
	WrittenIssueFiles []string                       `json:"written_issue_files"`
	IndexPath         string                         `json:"index_path"`
	Stage5ExpandPath  string                         `json:"stage5_expand_path"`
}

// Compile reads promoted Room B specifications, compiles atomic dependency-ordered issue.v1.json
// files, validates every issue against the embedded issue.v1.json schema, runs ValidateIssuePlan,
// and emits room-b/issues/{ISS-XXXX.json, index.json, stage5-expand.json}.
func Compile(ws *firewall.Workspace, opts Options) (*Result, error) {
	specsDir := strings.TrimSpace(opts.SpecsDir)
	if specsDir == "" {
		if ws == nil {
			return nil, errors.New("specs_dir or workspace is required")
		}
		specsDir = ws.RoomBSpecsDir()
	}
	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		if ws == nil {
			return nil, errors.New("output_dir or workspace is required")
		}
		outDir = ws.RoomBIssuesDir()
	}

	invPath := filepath.Join(specsDir, schemas.FeatureInventorySchema)
	specPath := filepath.Join(specsDir, schemas.BehavioralSpecSchema)
	confPath := filepath.Join(specsDir, schemas.ConformanceManifestSchema)

	invRaw, invDigest, err := readAndDigest(invPath)
	if err != nil {
		return nil, fmt.Errorf("read promoted %s: %w", schemas.FeatureInventorySchema, err)
	}
	specRaw, specDigest, err := readAndDigest(specPath)
	if err != nil {
		return nil, fmt.Errorf("read promoted %s: %w", schemas.BehavioralSpecSchema, err)
	}
	confRaw, confDigest, err := readAndDigest(confPath)
	if err != nil {
		return nil, fmt.Errorf("read promoted %s: %w", schemas.ConformanceManifestSchema, err)
	}

	var inv schemas.FeatureInventory
	if err := json.Unmarshal(invRaw, &inv); err != nil {
		return nil, fmt.Errorf("parse %s: %w", schemas.FeatureInventorySchema, err)
	}
	var spec schemas.BehavioralSpec
	if err := json.Unmarshal(specRaw, &spec); err != nil {
		return nil, fmt.Errorf("parse %s: %w", schemas.BehavioralSpecSchema, err)
	}
	var conf schemas.ConformanceManifest
	if err := json.Unmarshal(confRaw, &conf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", schemas.ConformanceManifestSchema, err)
	}

	// Apply any explicit parity overrides (keyed by feature ID or slug).
	for i := range inv.Features {
		f := &inv.Features[i]
		if ov, ok := opts.ParityOverrides[f.ID]; ok && ov != "" {
			f.ParityDecision = ov
		} else if ov, ok := opts.ParityOverrides[f.Slug]; ok && ov != "" {
			f.ParityDecision = ov
		}
	}

	specDigests := map[string]string{
		schemas.FeatureInventorySchema:    invDigest,
		schemas.BehavioralSpecSchema:      specDigest,
		schemas.ConformanceManifestSchema: confDigest,
	}

	issues, err := compileIssuesFromSpecs(inv, spec, conf, specDigests, opts.Language)
	if err != nil {
		return nil, err
	}

	// Validate every compiled issue strictly against embedded issue.v1.json JSON Schema.
	for _, iss := range issues {
		raw, err := marshalPrettyJSON(iss)
		if err != nil {
			return nil, fmt.Errorf("marshal %s: %w", iss.ID, err)
		}
		schemaIssues, err := firewall.ValidateAgainstSchema(schemas.IssueSchema, raw)
		if err != nil {
			return nil, fmt.Errorf("schema validate %s: %w", iss.ID, err)
		}
		if len(schemaIssues) > 0 {
			return nil, fmt.Errorf("compiled %s violated %s: %s (%s)", iss.ID, schemas.IssueSchema, schemaIssues[0].Message, schemaIssues[0].JSONPointer)
		}
	}

	validation := ValidateIssuePlan(issues, inv, conf)
	if !validation.Passed {
		return nil, fmt.Errorf("%w: %s", ErrPlanValidationFailed, validation.Violations[0].Message)
	}

	runID := strings.TrimSpace(opts.OrganonRunID)
	if runID == "" && ws != nil {
		runID = ws.Config.RunID
	}
	if runID == "" {
		runID = inv.RunID
	}

	parentNode := strings.TrimSpace(opts.ParentNodeID)
	if parentNode == "" {
		parentNode = blueprints.DefaultStage4ExpandAnchor
	}

	expandReq, err := blueprints.BuildStage5Expansion(runID, parentNode, opts.ExpectedRevision, issues)
	if err != nil {
		return nil, fmt.Errorf("build stage5 expansion: %w", err)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create issues output dir %s: %w", outDir, err)
	}

	writtenFiles := make([]string, 0, len(issues))
	issueIDs := make([]string, 0, len(issues))
	for _, iss := range issues {
		raw, err := marshalPrettyJSON(iss)
		if err != nil {
			return nil, err
		}
		fname := iss.ID + ".json"
		fpath := filepath.Join(outDir, fname)
		if err := os.WriteFile(fpath, raw, 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", fpath, err)
		}
		writtenFiles = append(writtenFiles, fname)
		issueIDs = append(issueIDs, iss.ID)
	}

	expandPath := filepath.Join(outDir, "stage5-expand.json")
	rawExpand, err := marshalPrettyJSON(expandReq)
	if err != nil {
		return nil, fmt.Errorf("marshal stage5-expand.json: %w", err)
	}
	if err := os.WriteFile(expandPath, rawExpand, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", expandPath, err)
	}

	index := IssueIndex{
		RunID:                runID,
		Language:             strings.ToLower(strings.TrimSpace(opts.Language)),
		IssueCount:           len(issues),
		IssueIDs:             issueIDs,
		CleanRoomSpecDigests: specDigests,
		Stage5ExpandFile:     "stage5-expand.json",
		ValidationPassed:     validation.Passed,
	}
	indexPath := filepath.Join(outDir, "index.json")
	rawIndex, err := marshalPrettyJSON(index)
	if err != nil {
		return nil, fmt.Errorf("marshal index.json: %w", err)
	}
	if err := os.WriteFile(indexPath, rawIndex, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", indexPath, err)
	}

	return &Result{
		Issues:            issues,
		Index:             index,
		Validation:        validation,
		Stage5Expand:      expandReq,
		OutputDir:         outDir,
		WrittenIssueFiles: writtenFiles,
		IndexPath:         indexPath,
		Stage5ExpandPath:  expandPath,
	}, nil
}

func compileIssuesFromSpecs(
	inv schemas.FeatureInventory,
	spec schemas.BehavioralSpec,
	conf schemas.ConformanceManifest,
	specDigests map[string]string,
	language string,
) ([]schemas.Issue, error) {
	// Index conformance tests by feature ID.
	testsByFeature := make(map[string][]string)
	validTestIDs := make(map[string]bool, len(conf.Tests))
	var orphanRequiredTests []string
	featureSet := make(map[string]schemas.Feature, len(inv.Features))
	for _, f := range inv.Features {
		featureSet[f.ID] = f
	}
	for _, tc := range conf.Tests {
		validTestIDs[tc.ID] = true
		if f, ok := featureSet[tc.FeatureID]; ok && f.ParityDecision != "drop" {
			testsByFeature[tc.FeatureID] = append(testsByFeature[tc.FeatureID], tc.ID)
		} else if tc.Priority == "required" {
			orphanRequiredTests = append(orphanRequiredTests, tc.ID)
		}
	}

	// Collect included features (everything except explicit "drop").
	included := make([]schemas.Feature, 0, len(inv.Features))
	includedByID := make(map[string]schemas.Feature, len(inv.Features))
	for _, f := range inv.Features {
		if f.ParityDecision == "drop" {
			continue
		}
		included = append(included, f)
		includedByID[f.ID] = f
	}
	if len(included) == 0 {
		return nil, errors.New("no non-dropped features found in feature-inventory.v1.json")
	}

	// Topologically order included features (breaking ties by canonical feature ID).
	ordered, err := topoSortFeatures(included, includedByID)
	if err != nil {
		return nil, err
	}

	featToIssueID := make(map[string]string, len(ordered))
	for i, f := range ordered {
		featToIssueID[f.ID] = fmt.Sprintf("ISS-%04d", i+1)
	}

	allCUJIDs := make([]string, 0, len(spec.UserJourneys))
	for _, uj := range spec.UserJourneys {
		if strings.TrimSpace(uj.ID) != "" {
			allCUJIDs = append(allCUJIDs, uj.ID)
		}
	}
	sort.Strings(allCUJIDs)

	usedModuleSlugs := make(map[string]int)
	issues := make([]schemas.Issue, 0, len(ordered))

	for i, f := range ordered {
		issID := featToIssueID[f.ID]

		deps := make([]string, 0, len(f.Dependencies))
		for _, depFeat := range f.Dependencies {
			if depIss, ok := featToIssueID[depFeat]; ok && depIss != issID && !slices.Contains(deps, depIss) {
				deps = append(deps, depIss)
			}
		}
		sort.Strings(deps)

		testIDs := append([]string{}, testsByFeature[f.ID]...)
		for _, tid := range f.ConformanceTestIDs {
			if validTestIDs[tid] && !slices.Contains(testIDs, tid) {
				testIDs = append(testIDs, tid)
			}
		}
		if i == 0 && len(orphanRequiredTests) > 0 {
			for _, tid := range orphanRequiredTests {
				if !slices.Contains(testIDs, tid) {
					testIDs = append(testIDs, tid)
				}
			}
		}
		sort.Strings(testIDs)
		if testIDs == nil {
			testIDs = []string{}
		}

		modName := uniqueModuleSlug(f.Slug, usedModuleSlugs)
		ownedPaths := ownedPathsForModule(language, modName)

		criteria := []string{
			fmt.Sprintf("Implements %s (%s) strictly from promoted room-b/specs/behavioral-spec.v1.json", f.Title, f.ID),
			"Contains zero Room A references and complies with ExoKomodo MIT-0 licensing",
		}
		if len(testIDs) > 0 {
			criteria = append(criteria, "Passes conformance tests: "+strings.Join(testIDs, ", "))
		}

		status := "ready"
		if len(deps) > 0 {
			status = "blocked"
		}

		var cujRefs []string
		if i == 0 && len(allCUJIDs) > 0 {
			cujRefs = allCUJIDs
		}

		iss := schemas.Issue{
			SchemaVersion:        schemas.VersionIssue,
			ID:                   issID,
			Title:                "Implement " + f.Title,
			Status:               status,
			Priority:             priorityForDecision(f.ParityDecision),
			FeatureIDs:           []string{f.ID},
			CUJRefs:              cujRefs,
			DependsOn:            deps,
			OwnedPaths:           ownedPaths,
			AcceptanceCriteria:   criteria,
			ConformanceTestIDs:   testIDs,
			CleanRoomSpecDigests: cloneDigestMap(specDigests),
			EstimatedComplexity:  estimateComplexity(f, len(testIDs)),
			WorkGraphSubgraphID:  "sg_" + strings.ToLower(strings.ReplaceAll(issID, "-", "_")),
			GitHubSync:           &schemas.GitHubSync{},
		}
		issues = append(issues, iss)
	}

	return issues, nil
}

func topoSortFeatures(features []schemas.Feature, byID map[string]schemas.Feature) ([]schemas.Feature, error) {
	inDeg := make(map[string]int, len(features))
	dependents := make(map[string][]string, len(features))
	for _, f := range features {
		inDeg[f.ID] = 0
	}
	for _, f := range features {
		for _, dep := range f.Dependencies {
			if _, ok := byID[dep]; ok && dep != f.ID {
				dependents[dep] = append(dependents[dep], f.ID)
				inDeg[f.ID]++
			}
		}
	}

	var queue []string
	for _, f := range features {
		if inDeg[f.ID] == 0 {
			queue = append(queue, f.ID)
		}
	}
	sort.Strings(queue)

	out := make([]schemas.Feature, 0, len(features))
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		out = append(out, byID[u])

		nexts := dependents[u]
		sort.Strings(nexts)
		for _, v := range nexts {
			inDeg[v]--
			if inDeg[v] == 0 {
				queue = append(queue, v)
			}
		}
		sort.Strings(queue)
	}

	if len(out) != len(features) {
		return nil, errors.New("feature-inventory.v1.json contains a dependency cycle among features")
	}
	return out, nil
}

func uniqueModuleSlug(slug string, used map[string]int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(slug) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	base := strings.Trim(b.String(), "_")
	if base == "" {
		base = "module"
	}
	n := used[base]
	used[base] = n + 1
	if n == 0 {
		return base
	}
	return fmt.Sprintf("%s_%d", base, n+1)
}

func ownedPathsForModule(language, mod string) []string {
	switch strings.ToLower(strings.TrimSpace(language)) {
	case "golang":
		return []string{
			fmt.Sprintf("internal/%s/**", mod),
			fmt.Sprintf("tests/%s_test.go", mod),
		}
	case "c":
		return []string{
			fmt.Sprintf("src/%s/**", mod),
			fmt.Sprintf("include/%s/**", mod),
			fmt.Sprintf("tests/test_%s.c", mod),
		}
	case "python":
		return []string{
			fmt.Sprintf("src/%s/**", mod),
			fmt.Sprintf("tests/test_%s.py", mod),
		}
	case "rust":
		return []string{
			fmt.Sprintf("src/%s/**", mod),
			fmt.Sprintf("tests/%s_test.rs", mod),
		}
	case "typescript":
		return []string{
			fmt.Sprintf("src/%s/**", mod),
			fmt.Sprintf("tests/%s.test.ts", mod),
		}
	default:
		return []string{
			fmt.Sprintf("src/%s/**", mod),
			fmt.Sprintf("tests/%s/**", mod),
		}
	}
}

func priorityForDecision(decision string) string {
	switch decision {
	case "must-have":
		return "p0"
	case "improve":
		return "p1"
	case "should-have":
		return "p2"
	default:
		return "p2"
	}
}

func estimateComplexity(f schemas.Feature, testCount int) string {
	score := len(f.SurfaceRefs) + testCount
	switch {
	case score >= 6:
		return "large"
	case score >= 3:
		return "medium"
	default:
		return "small"
	}
}

func readAndDigest(path string) ([]byte, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return b, "sha256:" + hex.EncodeToString(sum[:]), nil
}

func cloneDigestMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
