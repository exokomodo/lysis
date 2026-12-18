package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/schemas"
)

func TestInitWorkspaceLayoutAndModeImmutability(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ws-clean")
	ws, err := InitWorkspace(root, InitOptions{
		RunID: "lysis-20261217-test",
	})
	if err != nil {
		t.Fatalf("InitWorkspace failed: %v", err)
	}
	if ws.Config.Mode != schemas.ModeCleanRoom {
		t.Fatalf("default mode = %q, want %q", ws.Config.Mode, schemas.ModeCleanRoom)
	}

	// Verify partitioned directory layout.
	expectedDirs := []string{
		ws.RoomADir(),
		ws.RoomATargetDir(),
		ws.RoomACapturesDir(),
		ws.RoomAFragmentsDir(),
		ws.RoomACandidateSpecDir(),
		ws.FirewallDir(),
		ws.SanitizedBundleDir(),
		ws.RoomBDir(),
		ws.RoomBSpecsDir(),
		ws.RoomBFixturesDir(),
		ws.RoomBIssuesDir(),
		ws.RoomBTargetRepoDir(),
	}
	for _, dir := range expectedDirs {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("expected directory %s: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
	}

	// Verify room-a/ has strict 0700 permissions.
	roomAInfo, err := os.Stat(ws.RoomADir())
	if err != nil {
		t.Fatalf("stat room-a: %v", err)
	}
	if perm := roomAInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("room-a permissions = %#o, want 0700", perm)
	}

	// Verify initial provenance ledger exists and passes VerifyChain.
	entries, err := VerifyChain(ws.ProvenanceLedgerPath())
	if err != nil {
		t.Fatalf("VerifyChain on fresh workspace failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Event != "run_initialized" || entries[0].PrevSHA256 != GenesisPrevSHA256 {
		t.Fatalf("unexpected initial ledger entries: %+v", entries)
	}

	// Refuse mode mutation on re-init.
	if _, err := InitWorkspace(root, InitOptions{Mode: schemas.ModeStandard}); !errors.Is(err, ErrModeImmutable) {
		t.Fatalf("re-init with different mode error = %v, want ErrModeImmutable", err)
	}

	// Refuse mode mutation on UpdateConfig.
	mutated := ws.Config
	mutated.Mode = schemas.ModeStandard
	if err := ws.UpdateConfig(mutated); !errors.Is(err, ErrModeImmutable) {
		t.Fatalf("UpdateConfig mutating mode error = %v, want ErrModeImmutable", err)
	}

	// Standard mode opt-in works on a fresh workspace.
	stdRoot := filepath.Join(t.TempDir(), "ws-standard")
	stdWS, err := InitWorkspace(stdRoot, InitOptions{Mode: schemas.ModeStandard})
	if err != nil {
		t.Fatalf("InitWorkspace standard mode failed: %v", err)
	}
	if stdWS.Config.Mode != schemas.ModeStandard {
		t.Fatalf("standard mode = %q, want %q", stdWS.Config.Mode, schemas.ModeStandard)
	}
}

func TestProvenanceLedgerTamperReorderAndDeleteDetection(t *testing.T) {
	ws, err := InitWorkspace(filepath.Join(t.TempDir(), "ws-ledger"), InitOptions{})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	zero := 0
	if _, err := AppendLedgerEntry(ws.ProvenanceLedgerPath(), schemas.ProvenanceAuditEntry{
		Event:           "firewall_scan_passed",
		Mode:            schemas.ModeCleanRoom,
		Compartment:     schemas.CompartmentFirewall,
		NodeID:          "firewall_audit",
		ScannerVersion:  ScannerVersion,
		Errors:          &zero,
		Warnings:        &zero,
		MaxNgramOverlap: &zero,
	}); err != nil {
		t.Fatalf("append entry 2: %v", err)
	}

	if _, err := AppendLedgerEntry(ws.ProvenanceLedgerPath(), schemas.ProvenanceAuditEntry{
		Event:       "firewall_gate_approved",
		Mode:        schemas.ModeCleanRoom,
		Compartment: schemas.CompartmentFirewall,
		NodeID:      "firewall_signoff",
		Approver:    "@exokomodo/admins",
	}); err != nil {
		t.Fatalf("append entry 3: %v", err)
	}

	entries, err := VerifyChain(ws.ProvenanceLedgerPath())
	if err != nil {
		t.Fatalf("VerifyChain on valid 3-entry ledger failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3", len(entries))
	}

	origBytes, err := os.ReadFile(ws.ProvenanceLedgerPath())
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}

	// 1. 1-byte tamper in value field.
	tampered := bytes.Replace(origBytes, []byte("@exokomodo/admins"), []byte("@exokomodo/adminx"), 1)
	tamperPath := filepath.Join(t.TempDir(), "tampered-value.jsonl")
	if err := os.WriteFile(tamperPath, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(tamperPath); !errors.Is(err, ErrChainVerificationFailed) {
		t.Fatalf("VerifyChain on 1-byte tampered value error = %v, want ErrChainVerificationFailed", err)
	}

	// 2. 1-byte tamper in whitespace/formatting.
	wsTampered := bytes.Replace(origBytes, []byte(`"seq":1`), []byte(`"seq": 1`), 1)
	wsTamperPath := filepath.Join(t.TempDir(), "tampered-ws.jsonl")
	if err := os.WriteFile(wsTamperPath, wsTampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(wsTamperPath); !errors.Is(err, ErrChainVerificationFailed) {
		t.Fatalf("VerifyChain on 1-byte whitespace tamper error = %v, want ErrChainVerificationFailed", err)
	}

	// 3. Reordered lines.
	lines := bytes.Split(bytes.TrimSuffix(origBytes, []byte("\n")), []byte("\n"))
	reordered := bytes.Join([][]byte{lines[0], lines[2], lines[1]}, []byte("\n"))
	reordered = append(reordered, '\n')
	reorderPath := filepath.Join(t.TempDir(), "reordered.jsonl")
	if err := os.WriteFile(reorderPath, reordered, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(reorderPath); !errors.Is(err, ErrChainVerificationFailed) {
		t.Fatalf("VerifyChain on reordered ledger error = %v, want ErrChainVerificationFailed", err)
	}

	// 4. Deleted middle line.
	deleted := bytes.Join([][]byte{lines[0], lines[2]}, []byte("\n"))
	deleted = append(deleted, '\n')
	deletePath := filepath.Join(t.TempDir(), "deleted.jsonl")
	if err := os.WriteFile(deletePath, deleted, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(deletePath); !errors.Is(err, ErrChainVerificationFailed) {
		t.Fatalf("VerifyChain on line-deleted ledger error = %v, want ErrChainVerificationFailed", err)
	}
}

func writeValidCleanBundle(t *testing.T, ws *Workspace) {
	t.Helper()
	inv := schemas.FeatureInventory{
		SchemaVersion: schemas.VersionFeatureInventory,
		RunID:         ws.Config.RunID,
		TargetClassification: schemas.TargetClassification{
			PrimaryKind:      schemas.TargetCLITUI,
			SecondaryKinds:   []schemas.TargetKind{schemas.TargetFileFormatProtocol},
			ObservedSurfaces: map[string]int{"cli_commands": 2},
		},
		Features: []schemas.Feature{
			{
				ID:                 "FEAT-0001",
				Slug:               "kv-store",
				Title:              "Store and retrieve key-value pairs",
				Category:           "storage",
				SurfaceRefs:        []string{"cli:set", "cli:get"},
				EvidenceKinds:      []string{"dynamic_cli_probe"},
				Confidence:         0.98,
				ParityDecision:     "must-have",
				Dependencies:       []string{},
				ConformanceTestIDs: []string{"CONF-0001"},
			},
		},
	}
	spec := schemas.BehavioralSpec{
		SchemaVersion:      schemas.VersionBehavioralSpec,
		RunID:              ws.Config.RunID,
		CleanRoomSanitized: true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{
			{Name: "format_magic", Value: "LKV1", Justification: "Binary file header magic bytes"},
			{Name: "db_flag", Value: "--db", Justification: "CLI database path flag"},
			{Name: "err_missing", Value: "ERR_KEY_NOT_FOUND", Justification: "Wire stderr error token"},
		},
		DataSchemas: map[string]map[string]any{
			"Record": {"type": "object"},
		},
		StateMachines: []schemas.StateMachine{
			{
				ID:           "SM-0001",
				FeatureID:    "FEAT-0001",
				InitialState: "EMPTY",
				Transitions: []schemas.StateTransition{
					{From: "EMPTY", Event: "SET", To: "POPULATED", Outputs: []string{"exit:0"}},
				},
			},
		},
		Interfaces: []schemas.InterfaceSpec{
			{
				ID:         "IF-CLI-001",
				Kind:       "cli_subcommand",
				Command:    "get",
				Flags:      []schemas.InterfaceFlag{{Name: "--db", Type: "string", Description: "Path to binary store"}},
				ExitCodes:  map[string]string{"0": "found", "3": "ERR_KEY_NOT_FOUND"},
				Invariants: []string{"Prints stored UTF-8 value followed by a newline"},
			},
		},
		UserJourneys: []schemas.UserJourney{
			{
				ID:              "CUJ-0001",
				Actor:           "Operator",
				Trigger:         "Invokes get with --db",
				ExpectedOutcome: "Receives stored value on stdout",
			},
		},
	}
	manifest := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                ws.Config.RunID,
		OracleModesSupported: []string{"golden_fixture", "live_oracle_proxy"},
		Normalizers: map[string]schemas.Normalizer{
			"strip_iso_timestamps": {Kind: "regex_replace", Pattern: `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`, Replacement: "<TS>"},
		},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "cli",
				Input:       map[string]any{"args": []string{"get", "--db", "{WORKDIR}/store.lkv", "alpha"}},
				Expected:    map[string]any{"exit_code": 0, "stdout": "one\n"},
				Normalizers: []string{"strip_iso_timestamps"},
				TimeoutMS:   5000,
			},
		},
	}

	writeJSONFile(t, filepath.Join(ws.SanitizedBundleDir(), schemas.FeatureInventorySchema), inv)
	writeJSONFile(t, filepath.Join(ws.SanitizedBundleDir(), schemas.BehavioralSpecSchema), spec)
	writeJSONFile(t, filepath.Join(ws.SanitizedBundleDir(), schemas.ConformanceManifestSchema), manifest)
	if err := os.WriteFile(
		filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md"),
		[]byte("# Behavioral Specification\n\nStores keys in LKV1 format using `--db`.\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScannerCleanPassAndPromotionGates(t *testing.T) {
	ws, err := InitWorkspace(filepath.Join(t.TempDir(), "ws-clean-pass"), InitOptions{
		RunID:                "lysis-20261217-clean",
		IsSyntheticBenchmark: false,
		Scanner: ScannerConfig{
			TrademarkTerms: []string{"HyperVault"},
		},
	})
	if err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	// Put Room A target prose & canary that are NOT copied into the clean bundle.
	if err := os.WriteFile(
		filepath.Join(ws.RoomATargetDir(), "target.txt"),
		[]byte("LYSIS_CANARY_UNIT_1234\nLKV1\n--db\nERR_KEY_NOT_FOUND\nProprietary documentation paragraph explaining secret internal hashing details for storage buckets.\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	writeValidCleanBundle(t, ws)

	report, entry, err := RunAudit(ws)
	if err != nil {
		t.Fatalf("RunAudit failed: %v", err)
	}
	if !report.Passed || report.Errors != 0 {
		t.Fatalf("expected clean pass, got errors=%d findings=%+v", report.Errors, report.Findings)
	}
	if entry.Event != "firewall_scan_passed" {
		t.Fatalf("audit ledger event = %q, want firewall_scan_passed", entry.Event)
	}

	// Auto-approve MUST be rejected when is_synthetic_benchmark == false.
	if _, err := PromoteCleanBundle(ws, PromoteOptions{AutoApproveCleanAudit: true}); !errors.Is(err, ErrAutoApproveNotAllowed) {
		t.Fatalf("auto-approve on non-synthetic error = %v, want ErrAutoApproveNotAllowed", err)
	}

	// Missing human approval MUST be rejected.
	if _, err := PromoteCleanBundle(ws, PromoteOptions{}); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("promote without approver error = %v, want ErrApprovalRequired", err)
	}

	// Explicit human approval succeeds and verifies SHA-256 digests.
	res, err := PromoteCleanBundle(ws, PromoteOptions{Approver: "@exokomodo/admins"})
	if err != nil {
		t.Fatalf("PromoteCleanBundle with human approver failed: %v", err)
	}
	if len(res.PromotedArtifacts) != 4 {
		t.Fatalf("promoted %d artifacts, want 4", len(res.PromotedArtifacts))
	}
	if _, err := os.Stat(filepath.Join(ws.RoomBSpecsDir(), schemas.BehavioralSpecSchema)); err != nil {
		t.Fatalf("promoted behavioral-spec missing in room-b/specs: %v", err)
	}
	if _, err := VerifyChain(ws.ProvenanceLedgerPath()); err != nil {
		t.Fatalf("VerifyChain after promotion failed: %v", err)
	}
}

func TestScannerCatchesAllFiveStagesLeaks(t *testing.T) {
	ws, err := InitWorkspace(filepath.Join(t.TempDir(), "ws-leaks"), InitOptions{
		RunID:                "lysis-20261217-leaks",
		IsSyntheticBenchmark: true,
		Scanner: ScannerConfig{
			TrademarkTerms: []string{"HyperVault"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	trapProse := "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma"
	if err := os.WriteFile(
		filepath.Join(ws.RoomATargetDir(), "target.txt"),
		[]byte("LYSIS_CANARY_TRAP_8888\n"+trapProse+"\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	writeValidCleanBundle(t, ws)

	// Inject multi-stage leaks:
	// Stage 1: banned field + schema violation in a fixture JSON.
	if err := os.MkdirAll(filepath.Join(ws.SanitizedBundleDir(), "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(ws.SanitizedBundleDir(), "fixtures", "bad.json"),
		[]byte(`{"source_code":"int main() { return 0x1; }"}`),
		0o644,
	); err != nil {
		t.Fatal(err)
	}

	// Stage 2, 3, 5 leaks in behavioral-spec.md.
	leakedMD := strings.Join([]string{
		"# Leaked Spec",
		"",
		"See FUN_00401230 and fcn.decode_header at src/engine.c:142.",
		"mov rax, rbx",
		"Canary leaked: LYSIS_CANARY_TRAP_8888",
		"",
		trapProse,
		"",
		"Uses HyperVault brand branding with <svg><rect width=\"10\"/></svg>.",
	}, "\n")
	if err := os.WriteFile(filepath.Join(ws.SanitizedBundleDir(), "behavioral-spec.md"), []byte(leakedMD), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stage 5: blocked SVG asset file.
	if err := os.WriteFile(filepath.Join(ws.SanitizedBundleDir(), "logo.svg"), []byte("<svg></svg>"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stage 4: oversized wire_interoperability_constant trying to sneak prose.
	specPath := filepath.Join(ws.SanitizedBundleDir(), schemas.BehavioralSpecSchema)
	rawSpec, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var spec schemas.BehavioralSpec
	if err := json.Unmarshal(rawSpec, &spec); err != nil {
		t.Fatal(err)
	}
	spec.WireInteroperabilityConstants = append(spec.WireInteroperabilityConstants, schemas.WireInteroperabilityConstant{
		Name:          "long_prose",
		Value:         "this is way too many words pretending to be a wire constant for interoperability testing purposes",
		Justification: "attempted bypass",
	})
	writeJSONFile(t, specPath, spec)

	report, err := ScanWorkspace(ws)
	if err != nil {
		t.Fatalf("ScanWorkspace failed: %v", err)
	}
	if report.Passed || report.Errors == 0 {
		t.Fatalf("expected scanner to fail, got passed=%v errors=%d", report.Passed, report.Errors)
	}

	wantRules := []string{
		"BANNED_SOURCE_FIELD",
		"GHIDRA_DECOMPILER_LEAK",
		"RADARE2_SYMBOL_LEAK",
		"ASSEMBLY_LEAK",
		"SOURCE_FILE_LINE_LEAK",
		"CANARY_LEAK",
		"NGRAM_OVERLAP",
		"WIRE_CONSTANT_TOO_MANY_TOKENS",
		"BLOCKED_ASSET_FILE",
		"EMBEDDED_SVG_ASSET",
		"TRADEMARK_TERM",
	}
	gotRules := make(map[string]bool)
	for _, f := range report.Findings {
		gotRules[f.RuleID] = true
	}
	for _, want := range wantRules {
		if !gotRules[want] {
			t.Errorf("missing expected finding rule %q; got findings: %+v", want, report.Findings)
		}
	}

	// Promotion must be hard-blocked even with AutoApproveCleanAudit on a synthetic run.
	if _, err := PromoteCleanBundle(ws, PromoteOptions{AutoApproveCleanAudit: true}); !errors.Is(err, ErrAuditNotClean) {
		t.Fatalf("expected ErrAuditNotClean on contaminated bundle, got %v", err)
	}
}
