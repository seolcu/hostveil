// Package web is Hostveil's localhost-bound web dashboard. Handlers marshal to
// and from core.Engine and hold no detection, fix, scoring or rollback logic.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

//go:embed assets/*
var assets embed.FS

const maxBody = 1 << 20 // 1 MiB

// sessionCookie carries the dashboard's access token after the first load.
const sessionCookie = "hostveil_session"

// Server hosts the dashboard and API for one engine.
type Server struct {
	engine *core.Engine
	addr   string
	// theme is the palette the page starts in. A theme picked in the browser
	// is stored there and overrides it for that browser only.
	theme string
	// token gates every route. See newToken.
	token string
	// progress is the per-domain snapshot behind GET /api/rescan/status.
	progress progressTracker
	// baseCtx is what a background scan runs under: it outlives the request
	// that started it and ends with the server. ListenAndServe sets it; nil
	// means Background, which only tests see.
	baseCtx context.Context
}

// Opts is what the dashboard is told beyond the engine and the address.
type Opts struct {
	// Theme is an ID; an unknown or empty one falls back to the default.
	Theme string
}

// New builds a web Server bound to addr (e.g. "127.0.0.1:8787").
func New(engine *core.Engine, addr string, opts Opts) *Server {
	return &Server{engine: engine, addr: addr, theme: opts.Theme, token: newToken()}
}

// newToken mints the per-run access token.
//
// Loopback keeps the dashboard off the network but not away from other accounts
// on the machine. The dashboard runs as root, so without a token any local user,
// or a container with host networking, could have it edit files for them.
//
// A CSPRNG failure is fatal, because a guessable token would be no protection.
func newToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("hostveil: cannot generate a dashboard access token: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Handler builds the guarded HTTP handler (dashboard and API).
//
// Every route names its method, so a cross-origin GET such as an <img> tag
// cannot reach one that changes the host.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServer(http.FS(noDirListingFS{mustSub()})))
	// Generated from internal/ui/theme, the registry the TUI also reads.
	mux.HandleFunc("GET /themes.css", s.handleThemesCSS)
	mux.HandleFunc("GET /theme.js", s.handleThemeJS)
	// The enum tables, so that app.js holds no copies.
	mux.HandleFunc("GET /model.js", s.handleModelJS)
	mux.HandleFunc("GET /api/result", s.handleResult)
	mux.HandleFunc("GET /api/preview", s.handlePreview)
	mux.HandleFunc("GET /api/history", s.handleHistory)
	mux.HandleFunc("GET /api/trend", s.handleTrend)
	mux.HandleFunc("GET /api/rescan/status", s.handleRescanStatus)
	mux.HandleFunc("GET /api/explain", s.handleExplain)
	mux.HandleFunc("GET /api/export", s.handleExport)
	mux.HandleFunc("GET /api/advise", s.handleAdvise)
	mux.HandleFunc("GET /api/ai-context", s.handleAIContextGet)
	mux.HandleFunc("POST /api/ai-context", s.handleAIContextSet)
	mux.HandleFunc("POST /api/fix", s.handleFix)
	mux.HandleFunc("POST /api/fix/one", s.handleFixOne)
	mux.HandleFunc("POST /api/fix/all", s.handleFixAll)
	mux.HandleFunc("POST /api/fix/batch", s.handleFixBatch)
	mux.HandleFunc("POST /api/rescan", s.handleRescan)
	mux.HandleFunc("GET /api/activation", s.handleActivation)
	mux.HandleFunc("GET /api/ai", s.handleAIStatus)
	mux.HandleFunc("POST /api/activate", s.handleActivate)
	mux.HandleFunc("POST /api/rollback", s.handleRollback)
	return s.guard(mux)
}

// shutdownGrace bounds how long a shutdown waits for in-flight requests: long
// enough for a handler that is nearly done, short enough for Ctrl-C.
const shutdownGrace = 5 * time.Second

// ListenAndServe serves the dashboard until ctx is cancelled, then stops
// accepting and drains in-flight requests. The first scan runs in the
// background like a rescan, so the page is reachable while it runs.
func (s *Server) ListenAndServe(ctx context.Context) error {
	// Set before the listener opens, so no handler sees it half-initialized.
	s.baseCtx = ctx

	if err := ctx.Err(); err != nil {
		return nil // interrupted before the listener would ever open
	}

	// Bind before scanning, so a port in use fails at once and leaves no scan
	// running behind the error.
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}

	// Always true here, because this is the first scan.
	s.progress.begin()
	go s.runTrackedScan()

	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		// No WriteTimeout: a fix can take minutes, and cutting the response off
		// would look like a crash.
		IdleTimeout: 2 * time.Minute,
	}

	idle := make(chan struct{})
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
		defer cancel()
		_ = srv.Shutdown(grace)
		close(idle)
	}()

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-idle // let the drain finish before the process exits
		return nil
	}
	return err
}

// guard applies the security middleware to every route: a Host allowlist
// (DNS rebinding), the access token, same-origin enforcement on mutating
// requests, a body cap, and hardening headers.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host) {
			http.Error(w, "the dashboard answers only requests for localhost; open the URL Hostveil printed at startup", http.StatusForbidden)
			return
		}
		if !s.authorize(w, r) {
			http.Error(w, "the access token is missing or wrong; open the URL Hostveil printed at startup",
				http.StatusUnauthorized)
			return
		}
		if !isSafeMethod(r.Method) && !sameOrigin(r) {
			http.Error(w, "a request from another site was blocked", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// isSafeMethod reports whether a method is read-only by definition and so
// exempt from the origin check.
func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// authorize checks the access token, from the session cookie or from the ?t=
// parameter in the URL Hostveil printed. A valid parameter earns the cookie,
// because the page's own fetches carry no query string.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) bool {
	if s.token == "" {
		return true // no token configured; only reachable in tests
	}
	if c, err := r.Cookie(sessionCookie); err == nil && tokenEqual(c.Value, s.token) {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if !tokenEqual(r.URL.Query().Get("t"), s.token) {
		return false
	}
	// Secure is unset because the dashboard is plain HTTP on loopback, and a
	// browser would never send a Secure cookie back.
	//nolint:gosec // G124: loopback HTTP has no TLS for Secure to require
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    s.token,
		Path:     "/",
		HttpOnly: true,
		// Lax would send the cookie on a top-level navigation from another
		// site.
		SameSite: http.SameSiteStrictMode,
	})
	return true
}

// tokenEqual compares in constant time, so timing reveals nothing.
func tokenEqual(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// hostAllowed permits only loopback hosts, blocking DNS rebinding.
//
// The port is checked because net.SplitHostPort splits at the last colon and
// accepts anything after it: "127.0.0.1:8787.evil.example.com" yields the host
// 127.0.0.1. It also leaves the brackets on an IPv6 literal with no port.
func hostAllowed(host string) bool {
	h, port, err := net.SplitHostPort(host)
	switch {
	case err != nil:
		h = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	case !isNumericPort(port):
		return false
	}
	switch strings.ToLower(h) {
	case "127.0.0.1", "::1", "localhost", "":
		return true
	default:
		return false
	}
}

// isNumericPort reports whether p is a port number. An empty port is the
// "host:" form, which addresses the default port.
func isNumericPort(p string) bool {
	if p == "" {
		return true
	}
	_, err := strconv.ParseUint(p, 10, 16)
	return err == nil
}

// sameOrigin reports whether a mutating request came from the dashboard itself
// (CSRF). Sec-Fetch-Site is consulted first because every modern browser sends
// it; Origin and Referer cover clients that do not.
func sameOrigin(r *http.Request) bool {
	if r.Host == "" {
		return false
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "cross-site", "same-site":
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		return strings.EqualFold(hostFromURL(origin), r.Host)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		return strings.EqualFold(hostFromURL(ref), r.Host)
	}
	// Neither header: a local client such as curl. It still presented the
	// access token, which a cross-origin page cannot read.
	return true
}

// hostFromURL returns the host:port of an HTTP(S) URL, or "". It uses the real
// parser because trimming prefixes credits the wrong host for userinfo and
// backslash forms.
func hostFromURL(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	return parsed.Host
}

// --- handlers ---

func (s *Server) handleThemesCSS(w http.ResponseWriter, _ *http.Request) {
	serveGenerated(w, "text/css; charset=utf-8", theme.CSS(s.theme))
}

func (s *Server) handleThemeJS(w http.ResponseWriter, _ *http.Request) {
	serveGenerated(w, "text/javascript; charset=utf-8", theme.JS(s.theme))
}

func (s *Server) handleModelJS(w http.ResponseWriter, _ *http.Request) {
	serveGenerated(w, "text/javascript; charset=utf-8", modelJS())
}

// serveGenerated writes an asset generated for this run. no-store because the
// content depends on startup flags, so a cached copy would keep the previous
// run's theme.
func serveGenerated(w http.ResponseWriter, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, body)
}

// resultPayload is the report plus how it differs from the previous scan.
// Report is embedded so its JSON stays flat. HasRun tells a report that was
// never scanned from a scan that found nothing: both have Findings: null.
type resultPayload struct {
	model.Report
	Delta  model.Delta `json:"delta"`
	HasRun bool        `json:"hasRun"`
}

// handleTrend serves the score of every retained scan, plus its sparkline. It
// is separate from /api/result because that is refetched after every fix, and
// the trend moves only when a scan does.
func (s *Server) handleTrend(w http.ResponseWriter, _ *http.Request) {
	points, err := s.engine.ScoreHistory()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, struct {
		Points    []model.ScorePoint `json:"points"`
		Sparkline string             `json:"sparkline"`
	}{Points: points, Sparkline: model.Sparkline(points)})
}

func (s *Server) handleResult(w http.ResponseWriter, _ *http.Request) {
	report, hasRun := s.engine.Current()
	writeJSON(w, resultPayload{Report: report, Delta: s.engine.LastDelta(), HasRun: hasRun})
}

// handleExport renders the last scan in the requested format as a download. It
// does not rescan, so it stays a safe GET.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	report, hasRun := s.engine.Current()
	if !hasRun {
		http.Error(w, "no scan has run yet", http.StatusConflict)
		return
	}
	data, filename, contentType, err := s.engine.Export(report, r.URL.Query().Get("format"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	// Taint reaches here through ?format=, which only selects a renderer;
	// report.Parse rejects anything else.
	//nolint:gosec // G705: false positive; format selects a renderer, it is not written to the body
	_, _ = w.Write(data)
}

// hostWork returns the request's context without its cancellation, for work
// that scans or changes the host. net/http cancels a request when the browser
// disconnects, and a closed tab must not leave a fix half applied. The work is
// still bounded: every command has a deadline.
func hostWork(r *http.Request) context.Context {
	return context.WithoutCancel(r.Context())
}

// handleRescan starts a scan in the background and returns immediately. The
// client polls /api/rescan/status and fetches /api/result when it finishes.
func (s *Server) handleRescan(w http.ResponseWriter, _ *http.Request) {
	if !s.progress.begin() {
		http.Error(w, "a scan is already running", http.StatusConflict)
		return
	}
	go s.runTrackedScan()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte("{\"started\":true}\n"))
}

// scanEventBuffer sizes the progress channel. The engine drops events on a full
// buffer.
const scanEventBuffer = 64

// runTrackedScan runs one scan, feeding the progress tracker until every event
// has been drained.
func (s *Server) runTrackedScan() {
	events := make(chan model.ScanEvent, scanEventBuffer)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for ev := range events {
			s.progress.update(ev)
		}
	}()

	// Nothing above this goroutine recovers, so a panic in the scoring or
	// persistence code would end the process for every connection.
	// check.runOne contains only the checkers' own panics.
	func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintln(os.Stderr, "hostveil: dashboard scan crashed:", r)
			}
		}()
		ctx := s.baseCtx
		if ctx == nil {
			ctx = context.Background()
		}
		s.engine.Scan(ctx, events)
	}()

	close(events)
	<-drained
	s.progress.finish()
}

func (s *Server) handleRescanStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	running, domains := s.progress.snapshot()
	writeJSON(w, struct {
		Running bool              `json:"running"`
		Domains []model.ScanEvent `json:"domains"`
	}{running, domains})
}

// handleExplain returns the deterministic explanation plus an AI one when a
// local provider is reachable. It uses the request's own context, because it
// changes nothing on the host.
func (s *Server) handleExplain(w http.ResponseWriter, r *http.Request) {
	f, ok := s.find(w, r.URL.Query().Get("id"), r.URL.Query().Get("service"))
	if !ok {
		return
	}
	writeJSON(w, s.engine.Explain(r.Context(), f, true))
}

// handleAdvise judges every fixable finding of the last scan against the saved
// host description.
func (s *Server) handleAdvise(w http.ResponseWriter, r *http.Request) {
	report, hasRun := s.engine.Current()
	if !hasRun {
		http.Error(w, "no scan has run yet", http.StatusConflict)
		return
	}
	useAI := r.URL.Query().Get("ai") != "false"
	writeJSON(w, s.engine.Advise(r.Context(), report.Findings, useAI))
}

func (s *Server) handleAIContextGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, struct {
		Text string `json:"text"`
	}{s.engine.AIContext()})
}

type aiContextRequest struct {
	Text string `json:"text"`
}

func (s *Server) handleAIContextSet(w http.ResponseWriter, r *http.Request) {
	var req aiContextRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.engine.SetAIContext(req.Text); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, struct {
		Text string `json:"text"`
	}{req.Text})
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	f, ok := s.find(w, r.URL.Query().Get("id"), r.URL.Query().Get("service"))
	if !ok {
		return
	}
	preview, err := s.engine.PreviewFix(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, preview)
}

type fixRequest struct {
	ID      string `json:"id"`
	Service string `json:"service"`
	Action  int    `json:"action"`
}

func (s *Server) handleFix(w http.ResponseWriter, r *http.Request) {
	var req fixRequest
	if !decode(w, r, &req) {
		return
	}
	f, ok := s.find(w, req.ID, req.Service)
	if !ok {
		return
	}
	outcome, err := s.engine.ApplyFix(hostWork(r), f, req.Action)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, outcome)
}

// fixOneResponse is one finding's outcome from Engine.ApplyOne. Skipped means a
// batch would have counted it as skipped: already fixed, or not eligible.
type fixOneResponse struct {
	model.FixOutcome
	Skipped bool `json:"skipped,omitempty"`
}

// handleFixOne applies one finding under the batch's rules, without the re-check
// POST /api/fix does, so the page can show progress per finding.
func (s *Server) handleFixOne(w http.ResponseWriter, r *http.Request) {
	var req fixRequest
	if !decode(w, r, &req) {
		return
	}
	f, ok := s.find(w, req.ID, req.Service)
	if !ok {
		return
	}
	outcome, eligible, err := s.engine.ApplyOne(hostWork(r), f, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, fixOneResponse{FixOutcome: outcome, Skipped: !eligible})
}

// handleAIStatus reports whether an advisory AI provider answers.
func (s *Server) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	writeJSON(w, map[string]bool{"available": s.engine.AIAvailable(ctx)})
}

// handleActivation reports which applied fixes wait on a container recreate
// and what recreating them would run (core.Engine.PendingActivation).
func (s *Server) handleActivation(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, s.engine.PendingActivation())
}

// handleActivate recreates those services (core.Engine.Activate).
func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.engine.Activate(hostWork(r)))
}

func (s *Server) handleFixAll(w http.ResponseWriter, r *http.Request) {
	report, _ := s.engine.Current()
	// The whole report, because the dashboard's filter narrows the list and
	// not the batch. In the TUI the filter narrows both.
	writeJSON(w, s.engine.ApplyBatch(hostWork(r), report.AutoFixable(model.Filter{})))
}

type fixRef struct {
	ID      string `json:"id"`
	Service string `json:"service"`
}

type batchRequest struct {
	Findings []fixRef `json:"findings"`
}

// handleFixBatch applies the findings the client selected. ApplyBatch skips
// anything that is not a single-action Auto fix.
func (s *Server) handleFixBatch(w http.ResponseWriter, r *http.Request) {
	var req batchRequest
	if !decode(w, r, &req) {
		return
	}
	var sel []model.Finding
	for _, ref := range req.Findings {
		if f, ok := s.lookup(ref.ID, ref.Service); ok {
			sel = append(sel, f)
		}
	}
	writeJSON(w, s.engine.ApplyBatch(hostWork(r), sel))
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	cps, err := s.engine.ListCheckpoints()
	// Unreadable checkpoints still leave a usable list, so send both.
	if err != nil && !core.IsIncompleteHistory(err) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	payload := struct {
		Checkpoints []model.Checkpoint `json:"checkpoints"`
		Warning     string             `json:"warning,omitempty"`
	}{Checkpoints: cps}
	if err != nil {
		payload.Warning = err.Error()
	}
	writeJSON(w, payload)
}

type rollbackRequest struct {
	CheckpointID string `json:"checkpoint_id"`
	// Force restores even when the file changed after the fix wrote it. The
	// page asks first, because rollback keeps no backup of its own.
	Force bool `json:"force"`
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	var req rollbackRequest
	if !decode(w, r, &req) {
		return
	}
	rollback := s.engine.Rollback
	if req.Force {
		rollback = s.engine.RollbackForce
	}
	out, err := rollback(req.CheckpointID)
	if err != nil {
		// 409 lets the client offer to discard the edits. The engine declined;
		// it did not fail.
		if core.IsExternalEdit(err) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, out)
}

// lookup finds an active finding by exact ID and service.
func (s *Server) lookup(id, service string) (model.Finding, bool) {
	report, _ := s.engine.Current()
	// Active, not !Fixed: a pending finding is still on the page, and its
	// Explain and Preview buttons have to work.
	for _, f := range report.Findings {
		if !f.Active() || f.ID != id {
			continue
		}
		if f.Service == service {
			return f, true
		}
	}
	return model.Finding{}, false
}

// find is lookup that answers 404 when there is no such finding.
func (s *Server) find(w http.ResponseWriter, id, service string) (model.Finding, bool) {
	f, ok := s.lookup(id, service)
	if !ok {
		http.Error(w, "the last scan has no such finding", http.StatusNotFound)
	}
	return f, ok
}

// decode reads the JSON request body into v and answers 400 when it cannot.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// writeJSON encodes v as the response body. It encodes into a buffer first,
// because streaming would commit a 200 before a failure could be reported.
func writeJSON(w http.ResponseWriter, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		http.Error(w, "cannot encode response: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

// noDirListingFS opens only the root as a directory, so http.FileServer cannot
// list a subdirectory such as /i18n/.
type noDirListingFS struct{ fs.FS }

func (n noDirListingFS) Open(name string) (fs.File, error) {
	f, err := n.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if name != "." && name != "" {
		if info, err := f.Stat(); err == nil && info.IsDir() {
			_ = f.Close()
			return nil, fs.ErrNotExist
		}
	}
	return f, nil
}

// mustSub returns the embedded files rooted at assets/, so index.html is "/".
func mustSub() fs.FS {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err) // embedded FS is fixed at build time; this cannot fail
	}
	return sub
}

// URL returns the dashboard URL to open, including the access token. The first
// load swaps the token for a session cookie. A wildcard bind is shown as
// 127.0.0.1, because the Host allowlist requires a loopback host.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/?t=%s", browseHost(s.addr), s.token)
}

// browseHost turns a bind address into one a browser can use.
func browseHost(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return net.JoinHostPort("127.0.0.1", port)
	}
	return addr
}
