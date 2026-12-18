package oracle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Server exposes the Black-Box Oracle Proxy over localhost HTTP or a Unix domain socket.
type Server struct {
	proxy      *Proxy
	httpServer *http.Server
	listener   net.Listener
	unixPath   string
}

// NewServer constructs an Oracle HTTP/Unix-socket server backed by proxy.
func NewServer(proxy *Proxy) (*Server, error) {
	if proxy == nil {
		return nil, errors.New("oracle proxy is required")
	}
	s := &Server{proxy: proxy}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/v1/oracle/run-case", s.handleRunCase)

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s, nil
}

// Handler returns the underlying HTTP handler (useful for testing with httptest).
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// Listen binds the server to a TCP address (e.g. "127.0.0.1:8787") or a Unix domain socket
// ("unix:///path/to/oracle.sock" or an absolute path ending in ".sock").
func (s *Server) Listen(addr string) (net.Addr, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		trimmed = "127.0.0.1:8787"
	}

	if sockPath, isUnix := parseUnixAddr(trimmed); isUnix {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
			return nil, fmt.Errorf("create unix socket parent dir: %w", err)
		}
		_ = os.Remove(sockPath)
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
		}
		s.listener = ln
		s.unixPath = sockPath
		return ln.Addr(), nil
	}

	ln, err := net.Listen("tcp", trimmed)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %s: %w", trimmed, err)
	}
	s.listener = ln
	return ln.Addr(), nil
}

// Serve serves requests on the bound listener until Shutdown is called or an error occurs.
func (s *Server) Serve() error {
	if s.listener == nil {
		return errors.New("server listener not bound; call Listen first")
	}
	err := s.httpServer.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server and removes any Unix socket file it created.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.httpServer.Shutdown(ctx)
	if s.unixPath != "" {
		_ = os.Remove(s.unixPath)
	}
	return err
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"manifest_tests":    s.proxy.TestCount(),
		"target_configured": s.proxy.TargetConfigured(),
	})
}

func (s *Server) handleRunCase(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErrorJSON(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req RunCaseRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("invalid JSON request: %v", err))
		return
	}

	resp, err := s.proxy.RunCase(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnknownTestCase):
			writeErrorJSON(w, http.StatusNotFound, err.Error())
		case errors.Is(err, ErrCandidateRequired):
			writeErrorJSON(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, ErrTargetNotConfigured):
			writeErrorJSON(w, http.StatusServiceUnavailable, err.Error())
		default:
			// Never leak raw target paths in HTTP error responses.
			writeErrorJSON(w, http.StatusInternalServerError, ScrubTargetOutput(err.Error(), s.proxy.forbiddenPaths))
		}
		return
	}

	writeJSONResponse(w, http.StatusOK, resp)
}

func parseUnixAddr(addr string) (string, bool) {
	if path, ok := strings.CutPrefix(addr, "unix://"); ok {
		return path, true
	}
	if strings.HasPrefix(addr, "/") || strings.HasSuffix(addr, ".sock") {
		return addr, true
	}
	return "", false
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeErrorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSONResponse(w, status, map[string]string{"error": msg})
}
