// Package mcp exposes Lysis's 5 thin Design 0003 §4.3 helper tools over the official
// Model Context Protocol Go SDK behind a clean transport interface supporting stdio and
// Streamable HTTP (/mcp), strictly complementing Organon without duplicating scheduling.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Transport abstracts an MCP server transport (stdio, arbitrary IO streams, or Streamable HTTP).
type Transport interface {
	Serve(ctx context.Context, srv *Server) error
}

// StdioTransport serves MCP JSON-RPC 2.0 over process os.Stdin and os.Stdout.
type StdioTransport struct{}

// Serve runs the MCP server over standard input and output until EOF or ctx cancellation.
func (StdioTransport) Serve(ctx context.Context, srv *Server) error {
	return srv.sdk.Run(ctx, &sdkmcp.StdioTransport{})
}

// IOTransport serves MCP JSON-RPC 2.0 over arbitrary reader/writer streams (ideal for tests and pipes).
type IOTransport struct {
	Stdin  io.Reader
	Stdout io.Writer
}

// Serve runs the MCP server over t.Stdin and t.Stdout until EOF or ctx cancellation.
func (t IOTransport) Serve(ctx context.Context, srv *Server) error {
	rc, ok := t.Stdin.(io.ReadCloser)
	if !ok {
		rc = io.NopCloser(t.Stdin)
	}
	wc, ok := t.Stdout.(io.WriteCloser)
	if !ok {
		wc = nopWriteCloser{Writer: t.Stdout}
	}
	return srv.sdk.Run(ctx, &sdkmcp.IOTransport{
		Reader: rc,
		Writer: wc,
	})
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error {
	return nil
}

// Serve runs s over the provided Transport implementation.
func (s *Server) Serve(ctx context.Context, t Transport) error {
	return t.Serve(ctx, s)
}

// RunStdio serves MCP JSON-RPC 2.0 over os.Stdin and os.Stdout.
func (s *Server) RunStdio(ctx context.Context) error {
	return s.Serve(ctx, StdioTransport{})
}

// ServeStdio serves MCP JSON-RPC 2.0 over the provided stdin/stdout streams.
func (s *Server) ServeStdio(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	return s.Serve(ctx, IOTransport{Stdin: stdin, Stdout: stdout})
}

// StreamableHTTPHandler returns the raw MCP Streamable HTTP handler.
func (s *Server) StreamableHTTPHandler() http.Handler {
	return sdkmcp.NewStreamableHTTPHandler(func(*http.Request) *sdkmcp.Server {
		return s.sdk
	}, &sdkmcp.StreamableHTTPOptions{})
}

// HTTPHandler returns an http.Handler mounting the MCP Streamable HTTP endpoint at /mcp
// and a lightweight readiness endpoint at /healthz.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mcpHandler := s.StreamableHTTPHandler()
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/mcp/", mcpHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ok",
			"service": "lysis-mcp",
			"version": s.version,
			"tools":   5,
		})
	})
	return mux
}

// ListenAndServeHTTP serves the MCP Streamable HTTP server on addr until ctx is canceled.
// If onListen is non-nil, it is called with the bound listener address once listening starts.
func (s *Server) ListenAndServeHTTP(ctx context.Context, addr string, onListen func(net.Addr)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if onListen != nil {
		onListen(ln.Addr())
	}

	httpSrv := &http.Server{
		Handler:           s.HTTPHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
