package api

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"gooseyard-indexer/internal/export"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/ingest"
	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/gno/testgen"
	"gooseyard-indexer/internal/gno/verify"
	"gooseyard-indexer/internal/mcpserver"
	"gooseyard-indexer/internal/scheduler"
	"gooseyard-indexer/internal/store"
)

//go:embed ui.html
var uiHTML string

// ServerConfig configures the unified HTTP REST API, Streamable MCP, and 30-minute scanner.
type ServerConfig struct {
	DefaultGraphQL string
	DefaultRPC     string
	DefaultNetwork string
	ScanInterval   time.Duration
	ScanOnStart    bool
	ExportDir      string
}

// Server exposes REST endpoints (/api/v1/*) and Streamable HTTP MCP (/mcp) over a shared store + scanner.
type Server struct {
	store     *store.Store
	cfg       ServerConfig
	scanner   *scheduler.Scanner
	mcpServer *mcp.Server
	mux       *http.ServeMux
}

// NewServer constructs the HTTP API + MCP handler bound to st.
func NewServer(st *store.Store, cfg ServerConfig) *Server {
	if cfg.DefaultGraphQL == "" {
		cfg.DefaultGraphQL = ingest.DefaultMainnetGraphQL
	}
	if cfg.DefaultRPC == "" {
		cfg.DefaultRPC = rpc.DefaultMainnetRPC
	}
	if cfg.DefaultNetwork == "" {
		cfg.DefaultNetwork = "mainnet"
	}

	sc := scheduler.New(st, scheduler.Config{
		Interval:    cfg.ScanInterval,
		ScanOnStart: cfg.ScanOnStart,
		Source:      "graphql",
		Endpoint:    cfg.DefaultGraphQL,
		Network:     cfg.DefaultNetwork,
		ExportDir:   cfg.ExportDir,
	})

	s := &Server{
		store:     st,
		cfg:       cfg,
		scanner:   sc,
		mcpServer: mcpserver.NewServer(st),
		mux:       http.NewServeMux(),
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return s.mcpServer
	}, nil)

	s.mux.HandleFunc("/", s.handleUI)
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/stats", s.handleStats)
	s.mux.HandleFunc("/api/v1/packages", s.handlePackages)
	s.mux.HandleFunc("/api/v1/packages/context", s.handlePackageContext)
	s.mux.HandleFunc("/api/v1/functions", s.handleFunctions)
	s.mux.HandleFunc("/api/v1/functions/details", s.handleFunctionDetails)
	s.mux.HandleFunc("/api/v1/deployers", s.handleDeployers)
	s.mux.HandleFunc("/api/v1/deployers/details", s.handleDeployerDetails)
	s.mux.HandleFunc("/api/v1/score", s.handleScore)
	s.mux.HandleFunc("/api/v1/audit", s.handleAudit)
	s.mux.HandleFunc("/api/v1/testgen", s.handleTestgen)
	s.mux.HandleFunc("/api/v1/verify", s.handleVerify)
	s.mux.HandleFunc("/api/v1/scheduler", s.handleScheduler)
	s.mux.HandleFunc("/api/v1/crawl", s.handleCrawl)
	s.mux.Handle("/mcp", mcpHandler)
	s.mux.Handle("/mcp/", mcpHandler)
	return s
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(uiHTML))
}

// Scanner returns the underlying autonomous blockchain scanner.
func (s *Server) Scanner() *scheduler.Scanner {
	return s.scanner
}

// Handler returns the HTTP handler wrapped with CORS headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	scStatus := s.scanner.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"scheduler": scStatus,
		"mcp_path":  "/mcp",
	})
}

func (s *Server) handleScheduler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.scanner.Status())
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	stats, err := s.store.Stats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	minScore, _ := strconv.ParseFloat(q.Get("min_score"), 64)
	pkgs, err := s.store.SearchPackages(r.Context(), store.PackageFilter{
		Query:         q.Get("query"),
		Kind:          q.Get("kind"),
		Domain:        q.Get("domain"),
		Era:           q.Get("era"),
		Standard:      q.Get("standard"),
		SecurityModel: q.Get("security_model"),
		Deployer:      q.Get("deployer"),
		MinScore:      minScore,
		Limit:         parseIntOr(q.Get("limit"), 25),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"packages": pkgs,
		"count":    len(pkgs),
	})
}

func (s *Server) handlePackageContext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	pkgPath := strings.TrimSpace(q.Get("pkg"))
	if pkgPath == "" {
		writeErr(w, http.StatusBadRequest, "missing required query parameter: pkg")
		return
	}
	bundle, err := s.store.GetContractBundle(r.Context(), pkgPath, parseBool(q.Get("files")))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if strings.EqualFold(q.Get("format"), "md") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(export.FormatBundleMarkdown(bundle)))
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleFunctions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	fns, err := s.store.SearchFunctions(r.Context(), store.FunctionFilter{
		Query:             q.Get("query"),
		Role:              q.Get("role"),
		Capability:        q.Get("capability"),
		CallingConvention: q.Get("calling_convention"),
		Domain:            q.Get("domain"),
		Era:               q.Get("era"),
		PkgPath:           q.Get("pkg"),
		CrossingOnly:      parseBool(q.Get("crossing")),
		ExportedOnly:      parseBool(q.Get("exported")),
		Limit:             parseIntOr(q.Get("limit"), 25),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !parseBool(q.Get("body")) {
		for i := range fns {
			fns[i].Body = ""
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"functions": fns,
		"count":     len(fns),
	})
}

func (s *Server) handleFunctionDetails(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	fnID := strings.TrimSpace(r.URL.Query().Get("id"))
	if fnID == "" {
		writeErr(w, http.StatusBadRequest, "missing required query parameter: id")
		return
	}
	fn, links, callers, err := s.store.GetFunctionDetails(r.Context(), fnID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"function":        fn,
		"test_links":      links,
		"caller_examples": callers,
	})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req verify.Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON payload: "+err.Error())
		return
	}
	res := verify.Verify(r.Context(), s.store, req)
	writeJSON(w, http.StatusOK, res)
}

func decodeAuditRequest(r *http.Request) (audit.Request, int, error) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		pkg := strings.TrimSpace(q.Get("pkg"))
		if pkg == "" {
			pkg = strings.TrimSpace(q.Get("pkg_path"))
		}
		if pkg == "" {
			return audit.Request{}, http.StatusBadRequest, fmt.Errorf("missing required query parameter: pkg")
		}
		return audit.Request{PkgPath: pkg}, http.StatusOK, nil
	case http.MethodPost:
		var req audit.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return audit.Request{}, http.StatusBadRequest, fmt.Errorf("invalid JSON payload: %w", err)
		}
		return req, http.StatusOK, nil
	default:
		return audit.Request{}, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed")
	}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	req, status, err := decodeAuditRequest(r)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	rep, err := audit.Run(r.Context(), s.store, req)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "md") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(audit.FormatMarkdown(rep)))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleTestgen(w http.ResponseWriter, r *http.Request) {
	req, status, err := decodeAuditRequest(r)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	res, err := testgen.Generate(r.Context(), s.store, testgen.Request{
		PkgPath: req.PkgPath,
		Files:   req.Files,
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "md") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(testgen.FormatMarkdown(res)))
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeployers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	deployers, err := s.store.ListDeployers(r.Context(), q.Get("tier"), parseIntOr(q.Get("limit"), 30))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deployers": deployers,
		"count":     len(deployers),
	})
}

func (s *Server) handleDeployerDetails(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing required query parameter: id")
		return
	}
	dp, pkgs, err := s.store.GetDeployerProfile(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deployer": dp,
		"packages": pkgs,
	})
}

func (s *Server) handleScore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	deployers, err := score.RecomputeAll(r.Context(), s.store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"total_deployers": len(deployers),
	})
}

type crawlRequest struct {
	Source   string `json:"source"`
	Endpoint string `json:"endpoint"`
	Network  string `json:"network"`
	Refresh  bool   `json:"refresh"`
	Limit    int    `json:"limit"`
	Sync     bool   `json:"sync"`
}

func (s *Server) handleCrawl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req crawlRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if req.Source == "" {
		req.Source = "graphql"
	}
	if req.Network == "" {
		req.Network = s.cfg.DefaultNetwork
	}
	if req.Endpoint == "" {
		if req.Source == "rpc" {
			req.Endpoint = s.cfg.DefaultRPC
		} else {
			req.Endpoint = s.cfg.DefaultGraphQL
		}
	}

	syncOpts := ingest.SyncOptions{
		Source:   req.Source,
		Endpoint: req.Endpoint,
		Network:  req.Network,
		Refresh:  req.Refresh,
		Limit:    req.Limit,
	}

	if req.Sync || parseBool(r.URL.Query().Get("sync")) {
		rec, started := s.scanner.RunOnce(r.Context(), "manual", syncOpts)
		if !started {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "scan already in progress", "last_scan": rec})
			return
		}
		code := http.StatusOK
		if rec.ErrorMsg != "" && rec.NewPackages == 0 {
			code = http.StatusBadGateway
		}
		writeJSON(w, code, rec)
		return
	}

	if s.scanner.Status().Running {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "scan already in progress", "scheduler": s.scanner.Status()})
		return
	}

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		_, _ = s.scanner.RunOnce(bgCtx, "manual", syncOpts)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "started",
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func parseIntOr(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return v
}

func parseBool(s string) bool {
	return s == "1" || strings.EqualFold(s, "true") || strings.EqualFold(s, "yes")
}

// ListenAndServe starts the HTTP server (and autonomous background scanner) until ctx is canceled.
func ListenAndServe(ctx context.Context, addr string, srv *Server) error {
	go srv.scanner.Start(ctx)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("api server: %w", err)
		}
		return nil
	}
}
