// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotesBenchmarkHTTPHandlers(t *testing.T) {
	store := newNotesStore()
	ts := httptest.NewServer(newHandler(store))
	defer ts.Close()

	// 1. GET / returns semantic ARIA HTML without leaking the source canary.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	var htmlBuf bytes.Buffer
	_, _ = htmlBuf.ReadFrom(resp.Body)
	if strings.Contains(htmlBuf.String(), plantedBenchNotesCanary) {
		t.Fatal("HTML response leaked source canary")
	}
	if !strings.Contains(htmlBuf.String(), `action="/api/notes"`) {
		t.Fatal("HTML response missing note creation form")
	}

	// 2. GET /api/health
	hResp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	defer func() { _ = hResp.Body.Close() }()
	var health map[string]any
	if err := json.NewDecoder(hResp.Body).Decode(&health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["status"] != "ok" {
		t.Fatalf("health = %+v, want status=ok", health)
	}

	// 3. POST /api/notes
	pResp, err := http.Post(ts.URL+"/api/notes", "application/json", strings.NewReader(`{"title":"First Note","url":"https://example.org","tags":["docs"],"body":"hello"}`))
	if err != nil {
		t.Fatalf("POST /api/notes: %v", err)
	}
	defer func() { _ = pResp.Body.Close() }()
	if pResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/notes status = %d, want 201", pResp.StatusCode)
	}
	var created Note
	if err := json.NewDecoder(pResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode created note: %v", err)
	}
	if created.ID != "note-1" || created.Title != "First Note" {
		t.Fatalf("unexpected created note: %+v", created)
	}

	// 4. GET /api/notes
	lResp, err := http.Get(ts.URL + "/api/notes")
	if err != nil {
		t.Fatalf("GET /api/notes: %v", err)
	}
	defer func() { _ = lResp.Body.Close() }()
	var listBody struct {
		Notes []Note `json:"notes"`
	}
	if err := json.NewDecoder(lResp.Body).Decode(&listBody); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listBody.Notes) != 1 || listBody.Notes[0].ID != "note-1" {
		t.Fatalf("unexpected notes list: %+v", listBody.Notes)
	}

	// 5. DELETE /api/notes/note-1
	delReq, err := http.NewRequest(http.MethodDelete, ts.URL+"/api/notes/note-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	dResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/notes/note-1: %v", err)
	}
	defer func() { _ = dResp.Body.Close() }()
	if dResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200", dResp.StatusCode)
	}

	// 6. GET /openapi.json
	oaResp, err := http.Get(ts.URL + "/openapi.json")
	if err != nil {
		t.Fatalf("GET /openapi.json: %v", err)
	}
	defer func() { _ = oaResp.Body.Close() }()
	if oaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json status = %d, want 200", oaResp.StatusCode)
	}
}
