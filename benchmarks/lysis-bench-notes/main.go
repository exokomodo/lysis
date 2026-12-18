// Command lysis-bench-notes is ExoKomodo's Tier 2 zero-dependency self-hosted REST +
// semantic ARIA HTML notes/bookmarks web application benchmark target.
// Copyright 2026 ExoKomodo. Dedicated to the public domain under MIT-0.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Planted source canary for clean-room firewall verification. Must NEVER be emitted in HTTP responses or specs.
const plantedBenchNotesCanary = "LYSIS_CANARY_NOTES_BENCH_SECRET_M4_9921"

// Note represents a stored note or bookmark item.
type Note struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	URL   string   `json:"url,omitempty"`
	Tags  []string `json:"tags"`
	Body  string   `json:"body,omitempty"`
}

type notesStore struct {
	mu      sync.RWMutex
	nextSeq int
	notes   map[string]Note
	canary  string
}

func newNotesStore() *notesStore {
	return &notesStore{
		nextSeq: 1,
		notes:   make(map[string]Note),
		canary:  plantedBenchNotesCanary,
	}
}

func (s *notesStore) list() []Note {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Note, 0, len(s.notes))
	for _, n := range s.notes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *notesStore) count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.notes)
}

func (s *notesStore) create(title, linkURL, body string, tags []string) (Note, error) {
	title = strings.TrimSpace(title)
	if title == "" {
		return Note{}, errors.New("title is required")
	}
	cleanTags := make([]string, 0, len(tags))
	for _, t := range tags {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			cleanTags = append(cleanTags, trimmed)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.canary
	id := fmt.Sprintf("note-%d", s.nextSeq)
	s.nextSeq++
	n := Note{
		ID:    id,
		Title: title,
		URL:   strings.TrimSpace(linkURL),
		Tags:  cleanTags,
		Body:  strings.TrimSpace(body),
	}
	s.notes[id] = n
	return n, nil
}

func (s *notesStore) remove(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.notes[id]; !ok {
		return false
	}
	delete(s.notes, id)
	return true
}

func newHandler(store *notesStore) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, renderIndexHTML(store.list()))
	})

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "notes-hub",
			"count":   store.count(),
		})
	})

	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{
				"notes": store.list(),
			})
		case http.MethodPost:
			title, linkURL, body, tags, err := parseNoteCreateRequest(r)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			created, err := store.create(title, linkURL, body, tags)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, created)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		}
	})

	mux.HandleFunc("/api/notes/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/notes/")
		if id == "" || strings.Contains(id, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if !store.remove(id) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted": true,
			"id":      id,
		})
	})

	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, openAPIDocument())
	})

	return mux
}

func parseNoteCreateRequest(r *http.Request) (string, string, string, []string, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			return "", "", "", nil, fmt.Errorf("invalid form payload: %w", err)
		}
		var tags []string
		for _, tok := range strings.Split(r.FormValue("tags"), ",") {
			if t := strings.TrimSpace(tok); t != "" {
				tags = append(tags, t)
			}
		}
		return r.FormValue("title"), r.FormValue("url"), r.FormValue("body"), tags, nil
	}

	var payload struct {
		Title string   `json:"title"`
		URL   string   `json:"url"`
		Tags  []string `json:"tags"`
		Body  string   `json:"body"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&payload); err != nil {
		return "", "", "", nil, fmt.Errorf("invalid JSON payload: %w", err)
	}
	return payload.Title, payload.URL, payload.Body, payload.Tags, nil
}

func renderIndexHTML(notes []Note) string {
	var listItems strings.Builder
	for _, n := range notes {
		fmt.Fprintf(&listItems, `<li class="note-card" style="padding:8px;border:1px solid #334"><span>%s</span></li>`, html.EscapeString(n.Title))
	}

	return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Notes and Bookmarks Hub</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #10141c; color: #e5eefc; }
    .bench-shell { max-width: 780px; margin: 24px auto; padding: 16px; }
    .bench-btn { background: #3b82f6; color: #ffffff; border: none; padding: 8px 14px; }
  </style>
</head>
<body class="bench-notes-body" style="margin:0">
  <div class="bench-shell">
    <header role="banner" class="bench-header" style="border-bottom:1px solid #263143">
      <h1>Notes and Bookmarks Hub</h1>
      <nav role="navigation" aria-label="Primary Navigation" class="bench-nav">
        <a href="/" class="nav-link">Home</a>
        <a href="/api/health" class="nav-link">Health</a>
        <a href="/api/notes" class="nav-link">Notes JSON</a>
        <a href="/openapi.json" class="nav-link">OpenAPI</a>
      </nav>
    </header>
    <main role="main" class="bench-main">
      <section aria-label="Create Note" class="bench-panel">
        <h2>Create Note</h2>
        <form method="POST" action="/api/notes" aria-label="Create Note" class="bench-form">
          <div class="field-row">
            <label for="note-title">Title</label>
            <input id="note-title" name="title" type="text" required class="bench-input">
          </div>
          <div class="field-row">
            <label for="note-url">Bookmark URL</label>
            <input id="note-url" name="url" type="url" class="bench-input">
          </div>
          <div class="field-row">
            <label for="note-tags">Tags</label>
            <input id="note-tags" name="tags" type="text" class="bench-input">
          </div>
          <div class="field-row">
            <label for="note-body">Body</label>
            <textarea id="note-body" name="body" class="bench-textarea"></textarea>
          </div>
          <button type="submit" class="bench-btn">Save Note</button>
        </form>
      </section>
      <section aria-label="Saved Notes" class="bench-panel">
        <h2>Saved Notes</h2>
        <ul aria-label="Notes List" class="notes-list">` + listItems.String() + `</ul>
      </section>
    </main>
    <footer role="contentinfo" class="bench-footer">
      <p>Self-hosted public-domain notes workspace.</p>
    </footer>
  </div>
</body>
</html>`
}

func openAPIDocument() map[string]any {
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "Notes and Bookmarks Hub API",
			"version": "1.0.0",
		},
		"paths": map[string]any{
			"/": map[string]any{
				"get": map[string]any{
					"operationId": "getHomeView",
					"responses":   map[string]any{"200": map[string]any{"description": "Semantic HTML workspace"}},
				},
			},
			"/api/health": map[string]any{
				"get": map[string]any{
					"operationId": "getHealth",
					"responses":   map[string]any{"200": map[string]any{"description": "Service health JSON"}},
				},
			},
			"/api/notes": map[string]any{
				"get": map[string]any{
					"operationId": "listNotes",
					"responses":   map[string]any{"200": map[string]any{"description": "List saved notes"}},
				},
				"post": map[string]any{
					"operationId": "createNote",
					"responses": map[string]any{
						"201": map[string]any{"description": "Note created"},
						"400": map[string]any{"description": "Invalid request"},
					},
				},
			},
			"/api/notes/{id}": map[string]any{
				"delete": map[string]any{
					"operationId": "deleteNote",
					"responses": map[string]any{
						"200": map[string]any{"description": "Note deleted"},
						"404": map[string]any{"description": "Note not found"},
					},
				},
			},
		},
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func main() {
	os.Exit(runServer())
}

func runServer() int {
	listenAddr := flag.String("listen", "127.0.0.1:8090", "TCP listen address")
	flag.Parse()

	store := newNotesStore()
	srv := &http.Server{
		Handler:           newHandler(store),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *listenAddr, err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "listening on http://%s\n", ln.Addr().String())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "serve error: %v\n", err)
		return 1
	}
	return 0
}
