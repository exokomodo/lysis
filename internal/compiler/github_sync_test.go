// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package compiler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exokomodo/lysis/internal/firewall"
	"github.com/exokomodo/lysis/internal/schemas"
)

type mockGitHubClient struct {
	nextNum     int
	issues      map[int]RemoteGitHubIssue
	createCalls int
	updateCalls int
}

func newMockGitHubClient() *mockGitHubClient {
	return &mockGitHubClient{
		nextNum: 10,
		issues:  make(map[int]RemoteGitHubIssue),
	}
}

func (m *mockGitHubClient) ListIssues(_ context.Context, _ string) ([]RemoteGitHubIssue, error) {
	out := make([]RemoteGitHubIssue, 0, len(m.issues))
	for _, iss := range m.issues {
		out = append(out, iss)
	}
	return out, nil
}

func (m *mockGitHubClient) CreateIssue(_ context.Context, repo, title, body string, _ []string) (RemoteGitHubIssue, error) {
	m.createCalls++
	num := m.nextNum
	m.nextNum++
	iss := RemoteGitHubIssue{
		Number: num,
		Title:  title,
		Body:   body,
		URL:    fmt.Sprintf("https://github.com/%s/issues/%d", repo, num),
		State:  "OPEN",
	}
	m.issues[num] = iss
	return iss, nil
}

func (m *mockGitHubClient) UpdateIssue(_ context.Context, repo string, number int, title, body string) (RemoteGitHubIssue, error) {
	m.updateCalls++
	iss := RemoteGitHubIssue{
		Number: number,
		Title:  title,
		Body:   body,
		URL:    fmt.Sprintf("https://github.com/%s/issues/%d", repo, number),
		State:  "OPEN",
	}
	m.issues[number] = iss
	return iss, nil
}

func TestSyncGitHubIssuesIdempotentAndSchemaValid(t *testing.T) {
	specsDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "issues")

	inv := schemas.FeatureInventory{
		SchemaVersion: schemas.VersionFeatureInventory,
		RunID:         "gh-sync-test",
		TargetClassification: schemas.TargetClassification{
			PrimaryKind:      schemas.TargetWebAppAPI,
			SecondaryKinds:   []schemas.TargetKind{},
			ObservedSurfaces: map[string]int{"http_endpoint": 2},
		},
		Features: []schemas.Feature{
			{
				ID:                 "FEAT-0001",
				Slug:               "health-api",
				Title:              "Serve health API",
				Category:           "protocol-api",
				SurfaceRefs:        []string{"http:get:api-health"},
				EvidenceKinds:      []string{"protocol_net_live_probe"},
				Confidence:         0.95,
				ParityDecision:     "must-have",
				Dependencies:       []string{},
				ConformanceTestIDs: []string{"CONF-0001"},
			},
			{
				ID:                 "FEAT-0002",
				Slug:               "notes-ui",
				Title:              "Render notes UI",
				Category:           "web-ui",
				SurfaceRefs:        []string{"ui:route:root"},
				EvidenceKinds:      []string{"http_a11y_crawl"},
				Confidence:         0.95,
				ParityDecision:     "must-have",
				Dependencies:       []string{"FEAT-0001"},
				ConformanceTestIDs: []string{},
			},
		},
	}
	spec := schemas.BehavioralSpec{
		SchemaVersion:                 schemas.VersionBehavioralSpec,
		RunID:                         "gh-sync-test",
		CleanRoomSanitized:            true,
		WireInteroperabilityConstants: []schemas.WireInteroperabilityConstant{},
		DataSchemas:                   map[string]map[string]any{},
		StateMachines:                 []schemas.StateMachine{},
		Interfaces:                    []schemas.InterfaceSpec{},
		UserJourneys:                  []schemas.UserJourney{},
	}
	conf := schemas.ConformanceManifest{
		SchemaVersion:        schemas.VersionConformanceManifest,
		RunID:                "gh-sync-test",
		OracleModesSupported: []string{"golden_fixture"},
		Normalizers:          map[string]schemas.Normalizer{},
		Tests: []schemas.ConformanceTest{
			{
				ID:          "CONF-0001",
				FeatureID:   "FEAT-0001",
				Priority:    "required",
				OracleMode:  "golden_fixture",
				Runner:      "http",
				Input:       map[string]any{"method": "GET", "path": "/api/health"},
				Expected:    map[string]any{"status_code": 200},
				Normalizers: []string{},
				TimeoutMS:   5000,
			},
		},
	}

	writeJSONFixture := func(name string, v any) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(specsDir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeJSONFixture(schemas.FeatureInventorySchema, inv)
	writeJSONFixture(schemas.BehavioralSpecSchema, spec)
	writeJSONFixture(schemas.ConformanceManifestSchema, conf)

	if _, err := Compile(nil, Options{SpecsDir: specsDir, OutputDir: outDir, Language: "typescript"}); err != nil {
		t.Fatalf("Compile: %v", err)
	}

	// Missing repo must fail clearly.
	if _, err := SyncGitHubIssues(t.Context(), outDir, GitHubSyncOptions{Client: newMockGitHubClient()}); !errors.Is(err, ErrGitHubRepoRequired) {
		t.Fatalf("expected ErrGitHubRepoRequired, got %v", err)
	}

	mock := newMockGitHubClient()
	// First sync creates 2 remote issues.
	res1, err := SyncGitHubIssues(t.Context(), outDir, GitHubSyncOptions{
		Repo:   "exokomodo/notes-clean",
		Client: mock,
	})
	if err != nil {
		t.Fatalf("SyncGitHubIssues (1st): %v", err)
	}
	if res1.Created != 2 || res1.Updated != 0 || mock.createCalls != 2 {
		t.Fatalf("unexpected 1st sync result: %+v (creates=%d)", res1, mock.createCalls)
	}

	// Verify ISS-0001.json contains valid github_sync and validates against issue.v1.json.
	rawIss1, err := os.ReadFile(filepath.Join(outDir, "ISS-0001.json"))
	if err != nil {
		t.Fatal(err)
	}
	schemaViolations, err := firewall.ValidateAgainstSchema(schemas.IssueSchema, rawIss1)
	if err != nil || len(schemaViolations) > 0 {
		t.Fatalf("ISS-0001 schema validation failed: %v %+v", err, schemaViolations)
	}
	var iss1 schemas.Issue
	if err := json.Unmarshal(rawIss1, &iss1); err != nil {
		t.Fatal(err)
	}
	if iss1.GitHubSync == nil || iss1.GitHubSync.Repo == nil || *iss1.GitHubSync.Repo != "exokomodo/notes-clean" || iss1.GitHubSync.IssueNumber == nil || *iss1.GitHubSync.IssueNumber != 10 {
		t.Fatalf("unexpected github_sync in ISS-0001.json: %+v", iss1.GitHubSync)
	}

	// Verify remote issue body links back to room-b/specs/.
	if !strings.Contains(mock.issues[10].Body, "room-b/specs/") {
		t.Fatalf("expected GitHub issue body to link to room-b/specs/, got:\n%s", mock.issues[10].Body)
	}

	// Verify index.json records github_sync map.
	rawIdx, err := os.ReadFile(filepath.Join(outDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx IssueIndex
	if err := json.Unmarshal(rawIdx, &idx); err != nil {
		t.Fatal(err)
	}
	if len(idx.GitHubSync) != 2 {
		t.Fatalf("expected 2 entries in index.json github_sync, got %+v", idx.GitHubSync)
	}

	// Second sync must be idempotent: updates 2 existing issues, creates 0 duplicates!
	res2, err := SyncGitHubIssues(t.Context(), outDir, GitHubSyncOptions{
		Repo:   "exokomodo/notes-clean",
		Client: mock,
	})
	if err != nil {
		t.Fatalf("SyncGitHubIssues (2nd): %v", err)
	}
	if res2.Created != 0 || res2.Updated != 2 || mock.createCalls != 2 || mock.updateCalls != 2 {
		t.Fatalf("expected idempotent update on 2nd sync, got %+v (creates=%d updates=%d)", res2, mock.createCalls, mock.updateCalls)
	}
}
