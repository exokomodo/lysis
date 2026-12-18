package adapters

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

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

// SanitizedBundleResult summarizes the clean-room v1 artifacts assembled from Stage 2 fragments.
type SanitizedBundleResult struct {
	FeatureInventory    schemas.FeatureInventory    `json:"feature_inventory"`
	BehavioralSpec      schemas.BehavioralSpec      `json:"behavioral_spec"`
	ConformanceManifest schemas.ConformanceManifest `json:"conformance_manifest"`
	Ambiguities         []string                    `json:"ambiguities"`
	WrittenFiles        []string                    `json:"written_files"`
}

// ReduceFeatureInventory deterministically merges Stage 2 feature fragments by canonical slug,
// unions surface_refs and evidence_kinds, retains highest confidence, and re-numbers IDs
// canonically (FEAT-0001..N). It returns the reduced FeatureInventory and an oldID->newID map.
func ReduceFeatureInventory(runID string, inventory SurfaceInventory, fragments []AnalysisFragment) (schemas.FeatureInventory, map[string]string) {
	type mergedFeat struct {
		feat   schemas.Feature
		oldIDs []string
	}

	bySlug := make(map[string]*mergedFeat)
	oldIDToSlug := make(map[string]string)

	for _, frag := range fragments {
		for _, f := range frag.Features {
			slug := sanitizeSlug(f.Slug)
			if slug == "item" && f.Title != "" {
				slug = sanitizeSlug(f.Title)
			}
			if f.ID != "" {
				oldIDToSlug[f.ID] = slug
			}

			cur, exists := bySlug[slug]
			if !exists {
				cloned := f
				cloned.Slug = slug
				if cloned.Title == "" {
					cloned.Title = "Capability " + slug
				}
				if cloned.Category == "" {
					cloned.Category = "general"
				}
				if cloned.ParityDecision == "" {
					cloned.ParityDecision = "must-have"
				}
				cloned.SurfaceRefs = dedupeStrings(cloned.SurfaceRefs)
				cloned.EvidenceKinds = dedupeStrings(cloned.EvidenceKinds)
				cloned.Dependencies = dedupeStrings(cloned.Dependencies)
				cloned.ConformanceTestIDs = dedupeStrings(cloned.ConformanceTestIDs)
				bySlug[slug] = &mergedFeat{
					feat:   cloned,
					oldIDs: []string{f.ID},
				}
				continue
			}

			if f.ID != "" && !slices.Contains(cur.oldIDs, f.ID) {
				cur.oldIDs = append(cur.oldIDs, f.ID)
			}
			if f.Confidence > cur.feat.Confidence {
				cur.feat.Confidence = f.Confidence
				if strings.TrimSpace(f.Title) != "" {
					cur.feat.Title = f.Title
				}
			}
			if cur.feat.ParityDecision == "undecided" && f.ParityDecision != "" && f.ParityDecision != "undecided" {
				cur.feat.ParityDecision = f.ParityDecision
			}
			cur.feat.SurfaceRefs = dedupeStrings(append(cur.feat.SurfaceRefs, f.SurfaceRefs...))
			cur.feat.EvidenceKinds = dedupeStrings(append(cur.feat.EvidenceKinds, f.EvidenceKinds...))
			cur.feat.Dependencies = dedupeStrings(append(cur.feat.Dependencies, f.Dependencies...))
			cur.feat.ConformanceTestIDs = dedupeStrings(append(cur.feat.ConformanceTestIDs, f.ConformanceTestIDs...))
		}
	}

	slugs := make([]string, 0, len(bySlug))
	for slug := range bySlug {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)

	slugToCanonicalID := make(map[string]string, len(slugs))
	oldIDToCanonicalID := make(map[string]string)
	for i, slug := range slugs {
		canonID := fmt.Sprintf("FEAT-%04d", i+1)
		slugToCanonicalID[slug] = canonID
		for _, oldID := range bySlug[slug].oldIDs {
			if oldID != "" {
				oldIDToCanonicalID[oldID] = canonID
			}
		}
	}

	features := make([]schemas.Feature, 0, len(slugs))
	for _, slug := range slugs {
		mf := bySlug[slug]
		feat := mf.feat
		feat.ID = slugToCanonicalID[slug]

		remappedDeps := make([]string, 0, len(feat.Dependencies))
		for _, dep := range feat.Dependencies {
			if targetSlug, ok := oldIDToSlug[dep]; ok {
				if canonDep, ok2 := slugToCanonicalID[targetSlug]; ok2 && canonDep != feat.ID {
					remappedDeps = append(remappedDeps, canonDep)
				}
			} else if canonDep, ok := oldIDToCanonicalID[dep]; ok && canonDep != feat.ID {
				remappedDeps = append(remappedDeps, canonDep)
			}
		}
		feat.Dependencies = dedupeStrings(remappedDeps)
		if feat.SurfaceRefs == nil {
			feat.SurfaceRefs = []string{}
		}
		if feat.EvidenceKinds == nil {
			feat.EvidenceKinds = []string{}
		}
		if feat.ConformanceTestIDs == nil {
			feat.ConformanceTestIDs = []string{}
		}
		features = append(features, feat)
	}

	classification := buildTargetClassification(inventory, features)

	return schemas.FeatureInventory{
		SchemaVersion:        schemas.VersionFeatureInventory,
		RunID:                runID,
		TargetClassification: classification,
		Features:             features,
	}, oldIDToCanonicalID
}

// ReduceSchemas merges observed data/protocol schemas deterministically across fragments,
// recording conflicting field types in the returned ambiguities slice.
func ReduceSchemas(fragments []AnalysisFragment) (map[string]map[string]any, []string) {
	merged := make(map[string]map[string]any)
	var conflicts []string

	// Sort fragments deterministically by adapter name before reducing.
	sortedFrags := make([]AnalysisFragment, len(fragments))
	copy(sortedFrags, fragments)
	sort.SliceStable(sortedFrags, func(i, j int) bool {
		return sortedFrags[i].Adapter < sortedFrags[j].Adapter
	})

	for _, frag := range sortedFrags {
		names := make([]string, 0, len(frag.DataSchemas))
		for name := range frag.DataSchemas {
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			incoming := frag.DataSchemas[name]
			if existing, ok := merged[name]; ok {
				combined, fieldConflicts := mergeSchemaObjects(name, existing, incoming)
				merged[name] = combined
				conflicts = append(conflicts, fieldConflicts...)
			} else {
				merged[name] = cloneJSONMap(incoming)
			}
		}
	}
	return merged, dedupeStrings(conflicts)
}

func mergeSchemaObjects(schemaName string, a, b map[string]any) (map[string]any, []string) {
	out := cloneJSONMap(a)
	var conflicts []string

	typeA, _ := a["type"].(string)
	typeB, _ := b["type"].(string)
	if typeA != "" && typeB != "" && typeA != typeB {
		conflicts = append(conflicts, fmt.Sprintf("schema %s top-level type conflict: %s vs %s", schemaName, typeA, typeB))
	} else if typeA == "" && typeB != "" {
		out["type"] = typeB
	}

	propsA, _ := out["properties"].(map[string]any)
	propsB, _ := b["properties"].(map[string]any)
	if len(propsB) > 0 {
		if propsA == nil {
			propsA = make(map[string]any)
		}
		keys := make([]string, 0, len(propsB))
		for k := range propsB {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			bv := propsB[k]
			if av, exists := propsA[k]; exists {
				am, aOK := av.(map[string]any)
				bm, bOK := bv.(map[string]any)
				if aOK && bOK {
					at, _ := am["type"].(string)
					bt, _ := bm["type"].(string)
					if at != "" && bt != "" && at != bt {
						conflicts = append(conflicts, fmt.Sprintf("schema %s property %q type conflict: %s vs %s", schemaName, k, at, bt))
					} else {
						mergedProp, subConflicts := mergeSchemaObjects(schemaName+"."+k, am, bm)
						propsA[k] = mergedProp
						conflicts = append(conflicts, subConflicts...)
					}
				}
			} else {
				propsA[k] = cloneJSONValue(bv)
			}
		}
		out["properties"] = propsA
	}

	reqA := stringSliceFromInterface(out["required"])
	reqB := stringSliceFromInterface(b["required"])
	if len(reqA) > 0 || len(reqB) > 0 {
		combinedReq := dedupeStrings(append(reqA, reqB...))
		reqAny := make([]any, len(combinedReq))
		for i, r := range combinedReq {
			reqAny[i] = r
		}
		out["required"] = reqAny
	}

	return out, conflicts
}

// ReduceConformanceCases deduplicates conformance tests by (feature_id, runner, canonical input digest),
// assigns canonical CONF-0001..N identifiers, and updates feature.ConformanceTestIDs links.
func ReduceConformanceCases(
	runID string,
	inventory *schemas.FeatureInventory,
	oldIDToCanonical map[string]string,
	fragments []AnalysisFragment,
) schemas.ConformanceManifest {
	// Map adapter+oldID -> canonical feature ID as well as raw oldID -> canonical feature ID.
	validFeatIDs := make(map[string]bool, len(inventory.Features))
	for _, f := range inventory.Features {
		validFeatIDs[f.ID] = true
	}
	fallbackFeatID := ""
	if len(inventory.Features) > 0 {
		fallbackFeatID = inventory.Features[0].ID
	}

	// Track per-fragment old feature ID -> canonical ID to avoid collisions when multiple
	// adapters each emit local FEAT-0001 for different slugs.
	slugToCanon := make(map[string]string, len(inventory.Features))
	for _, f := range inventory.Features {
		slugToCanon[f.Slug] = f.ID
	}

	type dedupEntry struct {
		key  string
		test schemas.ConformanceTest
	}
	seen := make(map[string]bool)
	entries := make([]dedupEntry, 0)

	sortedFrags := make([]AnalysisFragment, len(fragments))
	copy(sortedFrags, fragments)
	sort.SliceStable(sortedFrags, func(i, j int) bool {
		return sortedFrags[i].Adapter < sortedFrags[j].Adapter
	})

	for _, frag := range sortedFrags {
		localOldToCanon := make(map[string]string, len(frag.Features))
		for _, f := range frag.Features {
			slug := sanitizeSlug(f.Slug)
			if slug == "item" && f.Title != "" {
				slug = sanitizeSlug(f.Title)
			}
			if canon, ok := slugToCanon[slug]; ok && f.ID != "" {
				localOldToCanon[f.ID] = canon
			}
		}

		for _, tc := range frag.ConformanceTests {
			featID := tc.FeatureID
			if canon, ok := localOldToCanon[featID]; ok {
				featID = canon
			} else if canon, ok := oldIDToCanonical[featID]; ok {
				featID = canon
			}
			if !validFeatIDs[featID] {
				featID = fallbackFeatID
			}
			if featID == "" {
				continue
			}

			cloned := tc
			cloned.FeatureID = featID
			if cloned.Priority != "required" && cloned.Priority != "optional" {
				cloned.Priority = "required"
			}
			if cloned.OracleMode != "golden_fixture" && cloned.OracleMode != "live_oracle_proxy" {
				cloned.OracleMode = "golden_fixture"
			}
			if cloned.Runner == "" {
				cloned.Runner = "cli"
			}
			if cloned.Input == nil {
				cloned.Input = map[string]any{}
			}
			if cloned.Expected == nil {
				cloned.Expected = map[string]any{}
			}
			if cloned.Normalizers == nil {
				cloned.Normalizers = []string{}
			}
			if cloned.TimeoutMS <= 0 {
				cloned.TimeoutMS = 5000
			}

			dedupKey := conformanceDedupKey(cloned)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true
			entries = append(entries, dedupEntry{key: dedupKey, test: cloned})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].test.FeatureID != entries[j].test.FeatureID {
			return entries[i].test.FeatureID < entries[j].test.FeatureID
		}
		if entries[i].test.Runner != entries[j].test.Runner {
			return entries[i].test.Runner < entries[j].test.Runner
		}
		return entries[i].key < entries[j].key
	})

	tests := make([]schemas.ConformanceTest, 0, len(entries))
	testsByFeature := make(map[string][]string)
	modesSet := make(map[string]bool)
	for i, entry := range entries {
		tc := entry.test
		tc.ID = fmt.Sprintf("CONF-%04d", i+1)
		tests = append(tests, tc)
		testsByFeature[tc.FeatureID] = append(testsByFeature[tc.FeatureID], tc.ID)
		modesSet[tc.OracleMode] = true
	}

	// Update each feature's canonical conformance_test_ids links.
	for i := range inventory.Features {
		fid := inventory.Features[i].ID
		linked := testsByFeature[fid]
		if linked == nil {
			linked = []string{}
		}
		inventory.Features[i].ConformanceTestIDs = linked
	}

	modes := make([]string, 0, len(modesSet)+2)
	for m := range modesSet {
		modes = append(modes, m)
	}
	if !slices.Contains(modes, "golden_fixture") {
		modes = append(modes, "golden_fixture")
	}
	if !slices.Contains(modes, "live_oracle_proxy") {
		modes = append(modes, "live_oracle_proxy")
	}
	sort.Strings(modes)

	return schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                runID,
		OracleModesSupported: modes,
		Normalizers: map[string]schemas.Normalizer{
			"strip_iso_timestamps": {
				Kind:        "regex_replace",
				Pattern:     `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`,
				Replacement: "<TS>",
			},
			"normalize_temp_paths": {
				Kind:        "path_placeholder",
				Placeholder: "<TMP>",
			},
			"canonical_json": {
				Kind: "json_canonicalize",
			},
			"dom_a11y_projection": {
				Kind: "dom_a11y_projection",
			},
		},
		Tests: tests,
	}
}

// ReduceAmbiguities merges, deduplicates, and sorts ambiguities across all fragments and schema conflicts.
func ReduceAmbiguities(fragments []AnalysisFragment, schemaConflicts []string) []string {
	var all []string
	for _, frag := range fragments {
		all = append(all, frag.Ambiguities...)
	}
	all = append(all, schemaConflicts...)
	return dedupeStrings(all)
}

// AssembleSanitizedBundle executes all Stage 2 reducers and writes schema-valid clean-room v1
// artifacts (feature-inventory.v1.json, behavioral-spec.v1.json, behavioral-spec.md,
// conformance-manifest.v1.json) to both room-a/candidate-spec/ and firewall/sanitized-bundle/.
func AssembleSanitizedBundle(
	ws *firewall.Workspace,
	inventory SurfaceInventory,
	fragments []AnalysisFragment,
) (*SanitizedBundleResult, error) {
	if ws == nil {
		return nil, errors.New("workspace is required")
	}

	runID := ws.Config.RunID
	featInv, oldIDToCanon := ReduceFeatureInventory(runID, inventory, fragments)
	dataSchemas, schemaConflicts := ReduceSchemas(fragments)
	confManifest := ReduceConformanceCases(runID, &featInv, oldIDToCanon, fragments)
	ambiguities := ReduceAmbiguities(fragments, schemaConflicts)

	wireConstants := collectWireConstants(fragments, ws.Config.Scanner.WithDefaults())
	interfaces := collectInterfaces(fragments)
	userJourneys := collectUserJourneys(fragments)

	behavioralSpec := schemas.BehavioralSpec{
		SchemaVersion:                 schemas.VersionBehavioralSpec,
		RunID:                         runID,
		CleanRoomSanitized:            true,
		WireInteroperabilityConstants: wireConstants,
		DataSchemas:                   dataSchemas,
		StateMachines:                 []schemas.StateMachine{},
		Interfaces:                    interfaces,
		UserJourneys:                  userJourneys,
	}

	renderedMD := renderBehavioralSpecMarkdown(featInv, behavioralSpec, confManifest)

	files := map[string][]byte{
		"behavioral-spec.md": []byte(renderedMD),
	}

	rawFeat, err := marshalPrettyJSON(featInv)
	if err != nil {
		return nil, fmt.Errorf("marshal feature-inventory: %w", err)
	}
	files[schemas.FeatureInventorySchema] = rawFeat

	rawSpec, err := marshalPrettyJSON(behavioralSpec)
	if err != nil {
		return nil, fmt.Errorf("marshal behavioral-spec: %w", err)
	}
	files[schemas.BehavioralSpecSchema] = rawSpec

	rawConf, err := marshalPrettyJSON(confManifest)
	if err != nil {
		return nil, fmt.Errorf("marshal conformance-manifest: %w", err)
	}
	files[schemas.ConformanceManifestSchema] = rawConf

	written := make([]string, 0, len(files))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, dir := range []string{ws.RoomACandidateSpecDir(), ws.SanitizedBundleDir()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create bundle dir %s: %w", dir, err)
		}
		for _, name := range names {
			dst := filepath.Join(dir, name)
			if err := os.WriteFile(dst, files[name], 0o644); err != nil {
				return nil, fmt.Errorf("write %s: %w", dst, err)
			}
		}
	}
	written = append(written, names...)

	return &SanitizedBundleResult{
		FeatureInventory:    featInv,
		BehavioralSpec:      behavioralSpec,
		ConformanceManifest: confManifest,
		Ambiguities:         ambiguities,
		WrittenFiles:        written,
	}, nil
}

func buildTargetClassification(inv SurfaceInventory, features []schemas.Feature) schemas.TargetClassification {
	kinds := make([]schemas.TargetKind, 0, len(inv.TargetKinds))
	for _, k := range inv.TargetKinds {
		if k != "" && !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		for _, f := range features {
			switch f.Category {
			case "cli":
				if !slices.Contains(kinds, schemas.TargetCLITUI) {
					kinds = append(kinds, schemas.TargetCLITUI)
				}
			case "data-format":
				if !slices.Contains(kinds, schemas.TargetFileFormatProtocol) {
					kinds = append(kinds, schemas.TargetFileFormatProtocol)
				}
			case "web-ui", "protocol-api":
				if !slices.Contains(kinds, schemas.TargetWebAppAPI) {
					kinds = append(kinds, schemas.TargetWebAppAPI)
				}
			case "native-runtime":
				if !slices.Contains(kinds, schemas.TargetNativeBinary) {
					kinds = append(kinds, schemas.TargetNativeBinary)
				}
			case "bytecode-vm":
				if !slices.Contains(kinds, schemas.TargetBytecodeVM) {
					kinds = append(kinds, schemas.TargetBytecodeVM)
				}
			}
		}
	}
	if len(kinds) == 0 {
		kinds = []schemas.TargetKind{schemas.TargetCLITUI}
	}

	primary := kinds[0]
	secondary := make([]schemas.TargetKind, 0)
	for _, k := range kinds[1:] {
		if k != primary && !slices.Contains(secondary, k) {
			secondary = append(secondary, k)
		}
	}
	sort.Slice(secondary, func(i, j int) bool {
		return secondary[i] < secondary[j]
	})

	observed := make(map[string]int)
	for _, s := range inv.Surfaces {
		if s.Kind != "" {
			observed[s.Kind]++
		}
	}
	return schemas.TargetClassification{
		PrimaryKind:      primary,
		SecondaryKinds:   secondary,
		ObservedSurfaces: observed,
	}
}

func collectWireConstants(fragments []AnalysisFragment, cfg firewall.ScannerConfig) []schemas.WireInteroperabilityConstant {
	byName := make(map[string]schemas.WireInteroperabilityConstant)
	for _, frag := range fragments {
		for _, wc := range frag.WireConstants {
			val := strings.TrimSpace(wc.Value)
			just := strings.TrimSpace(wc.Justification)
			if val == "" || just == "" || len(val) > cfg.MaxWireConstantBytes || strings.ContainsAny(val, "\r\n") {
				continue
			}
			name := sanitizeConstantName(wc.Name)
			byName[name] = schemas.WireInteroperabilityConstant{
				Name:          name,
				Value:         val,
				Justification: just,
			}
		}
	}
	names := make([]string, 0, len(byName))
	for k := range byName {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]schemas.WireInteroperabilityConstant, 0, len(names))
	for _, k := range names {
		out = append(out, byName[k])
	}
	return out
}

func collectInterfaces(fragments []AnalysisFragment) []schemas.InterfaceSpec {
	byID := make(map[string]schemas.InterfaceSpec)
	for _, frag := range fragments {
		for _, iface := range frag.Interfaces {
			id := strings.TrimSpace(iface.ID)
			if id == "" {
				continue
			}
			cloned := iface
			if len(cloned.Invariants) == 0 {
				cloned.Invariants = []string{"Conforms to observed black-box interface contract"}
			}
			byID[id] = cloned
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]schemas.InterfaceSpec, 0, len(ids))
	for _, id := range ids {
		out = append(out, byID[id])
	}
	return out
}

func collectUserJourneys(fragments []AnalysisFragment) []schemas.UserJourney {
	var raw []schemas.UserJourney
	seen := make(map[string]bool)
	for _, frag := range fragments {
		for _, uj := range frag.UserJourneys {
			key := strings.ToLower(strings.TrimSpace(uj.Actor + "|" + uj.Trigger))
			if key == "|" || seen[key] {
				continue
			}
			seen[key] = true
			raw = append(raw, uj)
		}
	}
	sort.Slice(raw, func(i, j int) bool {
		return raw[i].Trigger < raw[j].Trigger
	})
	out := make([]schemas.UserJourney, 0, len(raw))
	for i, uj := range raw {
		uj.ID = fmt.Sprintf("CUJ-%04d", i+1)
		out = append(out, uj)
	}
	return out
}

func renderBehavioralSpecMarkdown(
	inv schemas.FeatureInventory,
	spec schemas.BehavioralSpec,
	conf schemas.ConformanceManifest,
) string {
	var b strings.Builder
	b.WriteString("# Clean-Room Behavioral Specification\n\n")
	b.WriteString("<!-- Dedicated to the public domain under CC0-1.0 by ExoKomodo (2026). -->\n\n")
	fmt.Fprintf(&b, "- **Run ID:** `%s`\n", spec.RunID)
	fmt.Fprintf(&b, "- **Primary Target Kind:** `%s`\n", inv.TargetClassification.PrimaryKind)
	fmt.Fprintf(&b, "- **Clean-Room Sanitized:** `%v`\n", spec.CleanRoomSanitized)
	fmt.Fprintf(&b, "- **Features Discovered:** %d\n", len(inv.Features))
	fmt.Fprintf(&b, "- **Conformance Tests:** %d\n\n", len(conf.Tests))

	b.WriteString("## Feature Inventory\n\n")
	for _, f := range inv.Features {
		fmt.Fprintf(&b, "- **%s (`%s`):** %s (priority: `%s`, tests: %d)\n", f.ID, f.Slug, f.Title, f.ParityDecision, len(f.ConformanceTestIDs))
	}

	if len(spec.Interfaces) > 0 {
		b.WriteString("\n## Observable Interfaces\n\n")
		for _, iface := range spec.Interfaces {
			label := iface.ID
			if iface.Command != "" {
				label += " (`" + iface.Command + "`)"
			}
			fmt.Fprintf(&b, "### %s\n\n", label)
			for _, invLine := range iface.Invariants {
				fmt.Fprintf(&b, "- %s\n", invLine)
			}
			b.WriteByte('\n')
		}
	}

	if len(spec.WireInteroperabilityConstants) > 0 {
		b.WriteString("## Wire Interoperability Constants\n\n")
		for _, wc := range spec.WireInteroperabilityConstants {
			fmt.Fprintf(&b, "- `%s`: `%s` — %s\n", wc.Name, wc.Value, wc.Justification)
		}
		b.WriteByte('\n')
	}

	if len(spec.DataSchemas) > 0 {
		b.WriteString("## Data Schemas\n\n")
		names := make([]string, 0, len(spec.DataSchemas))
		for k := range spec.DataSchemas {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(&b, "- `%s`: defined in `behavioral-spec.v1.json`\n", name)
		}
		b.WriteByte('\n')
	}

	if len(spec.UserJourneys) > 0 {
		b.WriteString("## Critical User Journeys\n\n")
		for _, uj := range spec.UserJourneys {
			fmt.Fprintf(&b, "- **%s** (%s): %s -> %s\n", uj.ID, uj.Actor, uj.Trigger, uj.ExpectedOutcome)
		}
		b.WriteByte('\n')
	}

	return b.String()
}

func conformanceDedupKey(tc schemas.ConformanceTest) string {
	rawInput, _ := json.Marshal(tc.Input)
	sum := sha256.Sum256(append([]byte(tc.FeatureID+"|"+tc.Runner+"|"), rawInput...))
	return hex.EncodeToString(sum[:])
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

func cloneJSONMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneJSONMap(x)
	case []any:
		out := make([]any, len(x))
		for i, el := range x {
			out[i] = cloneJSONValue(el)
		}
		return out
	default:
		return v
	}
}

func stringSliceFromInterface(v any) []string {
	switch s := v.(type) {
	case []string:
		return slices.Clone(s)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}
