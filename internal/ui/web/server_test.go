package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/check"
	"github.com/seolcu/hostveil/internal/check/checktest"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(path, []byte("services:\n  cache:\n    image: redis\n    ports:\n      - \"6379:6379\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := core.New(core.Config{
		Registry: check.NewRegistry(composecheck.New()),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
		Runner:   checktest.ComposeProjects(map[string]string{"demo": path}),
	})
	engine.Scan(context.Background(), nil)
	return New(engine, "127.0.0.1:0", Opts{Theme: "nord"}), path
}

// authedClient returns a client carrying the dashboard's access token in its
// cookie jar, which is the state a browser is in after following the URL
// Hostveil prints. Requests without it are rejected before routing, so every
// test that exercises a route needs this client.
func authedClient(t *testing.T, s *Server, srv *httptest.Server) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: s.token}})
	return &http.Client{Jar: jar}
}

// authed adds the access token to a request built with httptest.NewRequest,
// which does not go through a cookie jar.
func authed(s *Server, r *http.Request) *http.Request {
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.token})
	return r
}

func TestResultEndpoint(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	resp, err := authedClient(t, s, srv).Get(srv.URL + "/api/result")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var report model.Report
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Error("expected findings in result")
	}
}

func TestDNSRebindGuard(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/result", nil)
	req.Host = "evil.example.com"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("evil host should be forbidden, got %d", rec.Code)
	}
}

func TestCSRFGuard(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodPost, "/api/rescan", nil))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Origin", "http://evil.example.com")
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST should be forbidden, got %d", rec.Code)
	}
}

func TestFixThroughAPI(t *testing.T) {
	s, path := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	body := strings.NewReader(`{"id":"compose.ds018","service":"cache","action":0}`)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/fix", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := authedClient(t, s, srv).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fix returned %d", resp.StatusCode)
	}
	var outcome model.FixOutcome
	_ = json.NewDecoder(resp.Body).Decode(&outcome)
	if !outcome.Success {
		t.Errorf("fix not successful: %+v", outcome)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("fix not applied to file:\n%s", data)
	}
}

// TestFixOneThroughAPI pins /api/fix/one: the batch loop's own per-item
// step, exposed so the dashboard's progress modal can drive a real loop over
// several findings without routing through /api/fix's verify step (see
// Engine.ApplyOne's doc comment). Skip/eligibility is pinned at the engine
// level (internal/core/applyone_test.go); this is the wire shape: an
// eligible finding applies and is not reported skipped, and an unknown
// finding 404s the same way /api/fix does.
func TestFixOneThroughAPI(t *testing.T) {
	s, path := testServer(t)

	fixOne := func(body string) (int, fixOneResponse) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := authed(s, httptest.NewRequest(http.MethodPost, "/api/fix/one", strings.NewReader(body)))
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Content-Type", "application/json")
		s.Handler().ServeHTTP(rec, req)
		var out fixOneResponse
		_ = json.NewDecoder(rec.Body).Decode(&out)
		return rec.Code, out
	}

	code, out := fixOne(`{"id":"compose.ds018","service":"cache"}`)
	if code != http.StatusOK {
		t.Fatalf("fix/one: status = %d", code)
	}
	if out.Skipped || !out.Success {
		t.Errorf("fix/one: skipped=%v success=%v, want an applied fix", out.Skipped, out.Success)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("fix/one did not apply to the file:\n%s", data)
	}

	if code, _ := fixOne(`{"id":"no.such.finding","service":""}`); code != http.StatusNotFound {
		t.Errorf("fix/one on an unknown finding: status = %d, want 404", code)
	}
}

func TestFixBatchThroughAPI(t *testing.T) {
	s, path := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	body := strings.NewReader(`{"findings":[{"id":"compose.ds018","service":"cache"}]}`)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/fix/batch", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	resp, err := authedClient(t, s, srv).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch fix returned %d", resp.StatusCode)
	}
	var outcome model.BatchOutcome
	_ = json.NewDecoder(resp.Body).Decode(&outcome)
	if len(outcome.Applied) != 1 || outcome.Applied[0] != "compose.ds018" {
		t.Errorf("expected ds018 applied, got %+v", outcome)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("batch fix not applied to file:\n%s", data)
	}
}

// TestHistoryAndRollbackThroughAPI is the web half of "reversible
// anywhere": a fix applied through the dashboard must be undoable through
// the dashboard, restoring the original bytes and bringing the finding
// back into the active list.
func TestHistoryAndRollbackThroughAPI(t *testing.T) {
	s, path := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	client := authedClient(t, s, srv)
	post := func(p, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+p, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", srv.URL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s returned %d", p, resp.StatusCode)
		}
		return resp
	}

	fixResp := post("/api/fix", `{"id":"compose.ds018","service":"cache","action":0}`)
	var applied model.FixOutcome
	_ = json.NewDecoder(fixResp.Body).Decode(&applied)
	fixResp.Body.Close()
	if !applied.Success {
		t.Fatalf("fix not applied: %+v", applied)
	}

	// The history endpoint feeds the browser directly: it must carry a
	// materialized reversible flag and must not leak how backups are stored.
	histResp, err := client.Get(srv.URL + "/api/history")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(histResp.Body)
	histResp.Body.Close()
	if strings.Contains(string(raw), `"blob"`) {
		t.Errorf("/api/history leaks backup blob names to the client: %s", raw)
	}
	var hist struct {
		Checkpoints []model.Checkpoint `json:"checkpoints"`
		Warning     string             `json:"warning"`
	}
	if err := json.Unmarshal(raw, &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Warning != "" {
		t.Errorf("a healthy store must report no warning, got %q", hist.Warning)
	}
	cps := hist.Checkpoints
	if len(cps) != 1 {
		t.Fatalf("want 1 checkpoint, got %d", len(cps))
	}
	if !cps[0].Reversible {
		t.Error("an edit fix's checkpoint must report reversible to the UI")
	}

	rbResp := post("/api/rollback", `{"checkpoint_id":"`+cps[0].ID+`"}`)
	var rb model.RollbackOutcome
	_ = json.NewDecoder(rbResp.Body).Decode(&rb)
	rbResp.Body.Close()
	if len(rb.RestoredFiles) != 1 {
		t.Errorf("unexpected restored files: %v", rb.RestoredFiles)
	}

	if data, _ := os.ReadFile(path); string(data) != string(orig) {
		t.Errorf("rollback did not restore original bytes:\nwant:\n%s\ngot:\n%s", orig, data)
	}

	// The finding must be back in the active list, or the dashboard would
	// show a clean host whose fix had just been undone.
	resResp, err := client.Get(srv.URL + "/api/result")
	if err != nil {
		t.Fatal(err)
	}
	defer resResp.Body.Close()
	var report model.Report
	_ = json.NewDecoder(resResp.Body).Decode(&report)
	var found bool
	for _, f := range report.Findings {
		if f.ID == "compose.ds018" && f.Service == "cache" {
			found = true
			if f.Fixed {
				t.Error("finding still marked fixed after rollback")
			}
		}
	}
	if !found {
		t.Error("rolled-back finding missing from the report")
	}
}

// TestRollbackRejectsUnknownCheckpoint keeps a bad ID from 500ing.
func TestRollbackRejectsUnknownCheckpoint(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodPost, "/api/rollback",
		strings.NewReader(`{"checkpoint_id":"nope"}`)))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Origin", "http://127.0.0.1:8787")
	req.Header.Set("Content-Type", "application/json")
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown checkpoint should be a 400, got %d", rec.Code)
	}
}

func TestDashboardServed(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	resp, err := authedClient(t, s, srv).Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard returned %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "html") {
		t.Errorf("dashboard content-type = %q", ct)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Error("missing CSP header")
	}
}

// TestResultCarriesDelta: the dashboard has to be able to answer "did my
// last round of fixes help?", which means the engine's delta must survive
// the trip through the API. It used to be dropped.
func TestResultCarriesDelta(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	var payload struct {
		Findings []model.Finding `json:"findings"`
		Delta    *model.Delta    `json:"delta"`
	}
	resp, err := authedClient(t, s, srv).Get(srv.URL + "/api/result")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(resp.Body).Decode(&payload)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if payload.Delta == nil {
		t.Error("response carries no delta field")
	}
	// Embedding must not have disturbed the existing flat shape.
	if len(payload.Findings) == 0 {
		t.Error("findings disappeared from the payload")
	}
}

// A rescan takes minutes on a real host, so the route answers 202 and the
// scan runs in the background; the client follows it on the status route
// and fetches the result when the running flag drops.
func TestRescanIsAsynchronous(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := authedClient(t, s, srv)

	resp, err := client.Post(srv.URL+"/api/rescan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("rescan returned %d, want 202", resp.StatusCode)
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		var st struct {
			Running bool `json:"running"`
			Domains []struct {
				Source string `json:"source"`
				State  string `json:"state"`
			} `json:"domains"`
		}
		resp, err := client.Get(srv.URL + "/api/rescan/status")
		if err != nil {
			t.Fatal(err)
		}
		err = json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !st.Running {
			// The finished scan's domains must be visible in the snapshot,
			// with their final states.
			if len(st.Domains) == 0 {
				t.Error("status carries no domain states after a completed scan")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the background scan never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The report the scan produced serves as usual.
	res, err := client.Get(srv.URL + "/api/result")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var report model.Report
	if err := json.NewDecoder(res.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Error("no findings after the background rescan")
	}
}

// A second rescan while one is running queues nothing and answers 409:
// the engine serialises scans behind one mutex, so accepting the request
// would only hold a connection open behind the first.
func TestConcurrentRescanIsRefused(t *testing.T) {
	s, _ := testServer(t)
	if !s.progress.begin() {
		t.Fatal("tracker should be idle at start")
	}
	defer s.progress.finish()

	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodPost, "/api/rescan", nil))
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Errorf("concurrent rescan returned %d, want 409", rec.Code)
	}
}

// The explain route must always answer with the deterministic explanation,
// and with no AI provider wired in (the test engine has none) it says so in
// ai_error: AI is advisory everywhere or it is a
// dependency, and it must not be a dependency.
func TestExplainDegradesWithoutAI(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	client := authedClient(t, s, srv)

	resp, err := client.Get(srv.URL + "/api/explain?id=compose.ds018&service=cache")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explain returned %d", resp.StatusCode)
	}
	var ex model.Explanation
	if err := json.NewDecoder(resp.Body).Decode(&ex); err != nil {
		t.Fatal(err)
	}
	if ex.Plain == "" {
		t.Error("the deterministic explanation must always be present")
	}
	if ex.AI != "" || ex.AIError == "" {
		t.Errorf("with no provider, ai should be empty and ai_error set, got %+v", ex)
	}

	missing, err := client.Get(srv.URL + "/api/explain?id=nope.nothing")
	if err != nil {
		t.Fatal(err)
	}
	missing.Body.Close()
	if missing.StatusCode != http.StatusNotFound {
		t.Errorf("unknown finding returned %d, want 404", missing.StatusCode)
	}
}

// The status route reads scan state gathered as root, so it is gated by
// the token like everything else.
func TestRescanStatusRequiresTheToken(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/rescan/status", nil)
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated status read returned %d, want 401", rec.Code)
	}
}

// The dashboard's palette is generated from internal/ui/theme, so that it and the TUI cannot drift. That only holds if
// the two generated routes serve.
func TestThemeAssets(t *testing.T) {
	s, _ := testServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	for _, tc := range []struct{ path, ctype string }{
		{"/themes.css", "text/css"},
		{"/theme.js", "text/javascript"},
	} {
		resp, err := authedClient(t, s, srv).Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s returned %d", tc.path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, tc.ctype) {
			t.Errorf("%s Content-Type = %q, want %s", tc.path, ct, tc.ctype)
		}
		for _, th := range theme.All() {
			if !strings.Contains(string(body), th.ID) {
				t.Errorf("%s does not mention theme %q", tc.path, th.ID)
			}
		}
	}
}

// The page paints in the theme Hostveil was started with, before any script
// runs: otherwise every load flashes the default palette first.
func TestServedThemeIsTheStartingPalette(t *testing.T) {
	s, _ := testServer(t) // built with "nord"
	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodGet, "/themes.css", nil))
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/themes.css returned %d", rec.Code)
	}

	nord, ok := theme.Lookup("nord")
	if !ok {
		t.Fatal("the nord theme is gone")
	}
	css := rec.Body.String()
	start, end := strings.Index(css, ":root {"), strings.Index(css, ":root[data-theme=")
	if start < 0 || end < start {
		t.Fatalf("no bare :root block in the stylesheet:\n%s", css)
	}
	if root := css[start:end]; !strings.Contains(root, nord.Palette.Ink) {
		t.Errorf(":root is not the served theme's palette:\n%s", root)
	}
}

// Generated routes are inside the same guard as everything else; a page that
// could be styled cross-origin is a page that can be framed convincingly.
func TestThemeAssetsAreGuarded(t *testing.T) {
	s, _ := testServer(t)
	for _, path := range []string{"/themes.css", "/theme.js", "/model.js"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "evil.example.com"
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s from a forbidden host returned %d", path, rec.Code)
		}
	}
}

// The Host allowlist is one string comparison away from crediting the wrong
// host, and net.SplitHostPort will not stop it: that function splits at the
// last colon and never asks whether what follows is a number, so an authority
// whose "port" is the attacker's domain parses as the loopback host. The
// Origin check was moved onto net/url for this exact authority and this one
// was left behind, so both halves are pinned here.
//
// The refusals matter more than the acceptances, but the acceptances are what
// keep a tightened check from silently locking the operator out of their own
// dashboard: http://[::1]/ sends a bracketed authority with no port at all.
func TestHostAllowlistJudgesTheWholeAuthority(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
		why  string
	}{
		{"127.0.0.1:8787", true, "the address Hostveil prints"},
		{"localhost:8787", true, "how a browser usually says it"},
		{"[::1]:8787", true, "IPv6 loopback with a port"},
		{"[::1]", true, "IPv6 loopback with no port, as http://[::1]/ sends it"},
		{"127.0.0.1", true, "bare loopback, no port"},
		{"localhost", true, "bare name, no port"},
		{"127.0.0.1:", true, "empty port addresses the default port"},

		{"evil.example.com", false, "a plain hostile name"},
		{"localhost.evil.com", false, "a name that merely starts with one of ours"},
		{"127.0.0.1.evil.example.com", false, "the same trick with the IP"},
		{"127.0.0.1:8787.evil.example.com", false, "hostile domain smuggled in as the port"},
		{"localhost:8787.evil.example.com", false, "the same, behind the name"},
		{"[::1]:evil.example.com", false, "and again behind the IPv6 literal"},
		{"10.0.0.5:8787", false, "a real address on the LAN"},
		{"[evil.example.com]", false, "brackets do not make a host loopback"},
	} {
		if got := hostAllowed(tc.host); got != tc.want {
			t.Errorf("hostAllowed(%q) = %v, want %v; %s", tc.host, got, tc.want, tc.why)
		}
	}
}

// And the same authority, refused through the middleware, because a guard that is correct but unwired protects nothing.
func TestAGuestPortSmugglingAHostnameIsRefused(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/result", nil)
	req.Host = "127.0.0.1:8787.evil.example.com"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a hostile domain smuggled in as the port returned %d, want %d",
			rec.Code, http.StatusForbidden)
	}
}

// Moving the palette out of app.css and into a generated stylesheet means the
// two files now have to agree: every var(--x) the layout reads must be one the
// theme package declares. A typo, or a variable added to app.css and never to
// a palette, resolves to nothing, and an unset custom property is not an
// error in CSS, it is an invisible element.
func TestEveryCSSVariableIsDeclared(t *testing.T) {
	appCSS, err := assets.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--[a-z0-9-]+):`).FindAllStringSubmatch(theme.CSS("")+string(appCSS), -1) {
		declared[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`var\((--[a-z0-9-]+)`).FindAllStringSubmatch(string(appCSS), -1) {
		if !declared[m[1]] {
			t.Errorf("app.css reads %s, which no palette declares", m[1])
		}
	}
}

// The page has to load the generated files. app.css no
// longer carries a palette, so an index.html that drops either link renders
// the dashboard with no colors at all.
func TestIndexLoadsTheGeneratedThemeAssets(t *testing.T) {
	index, err := assets.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(index)
	for _, want := range []string{`href="/themes.css"`, `src="/theme.js"`} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html does not load %s", want)
		}
	}
	// theme.js restores the saved theme and must run before the first paint;
	// below the stylesheet links it would apply a palette the page has
	// already been drawn without.
	if strings.Index(html, `href="/themes.css"`) > strings.Index(html, `src="/theme.js"`) {
		t.Error("theme.js is loaded before themes.css, so the page can paint unstyled first")
	}
	if !strings.Contains(html, `<select id="theme"`) {
		t.Error("the status bar has no theme picker")
	}
}

// TestMutatingRoutesRejectGET is the regression guard for a live CSRF hole.
//
// The guard checked the origin of POSTs only, and the handlers ignored the
// request method entirely. A GET therefore skipped the origin check and still
// reached the handler, so `<img src="http://127.0.0.1:8787/api/fix/all">` on
// any page in the world made the dashboard apply every Auto fix on the host;
// verified applying three real fixes to a compose file before this landed. An
// <img> cannot carry the access token either, but the method restriction is
// what makes the route unreachable.
func TestMutatingRoutesRejectGET(t *testing.T) {
	s, path := testServer(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, route := range []string{"/api/fix", "/api/fix/one", "/api/fix/all", "/api/fix/batch", "/api/rescan", "/api/rollback"} {
		rec := httptest.NewRecorder()
		req := authed(s, httptest.NewRequest(http.MethodGet, route, nil))
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Origin", "http://evil.example.com")
		s.Handler().ServeHTTP(rec, req)

		if rec.Code == http.StatusOK {
			t.Errorf("GET %s succeeded (%d): a cross-origin <img> can reach it", route, rec.Code)
		}
	}

	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("cross-origin GETs modified the host's compose file:\n%s", after)
	}
}

// The token is the boundary between the operator and every other account on
// the machine. Hostveil auto-elevates for `serve`, so an unauthenticated
// route is root applying fixes on behalf of whoever asked.
func TestRoutesRequireTheAccessToken(t *testing.T) {
	s, _ := testServer(t)
	for _, route := range []string{"/", "/api/result", "/api/history", "/themes.css", "/api/fix/all"} {
		rec := httptest.NewRecorder()
		method := http.MethodGet
		if route == "/api/fix/all" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, route, nil) // no token
		req.Host = "127.0.0.1:8787"
		s.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token returned %d, want 401", method, route, rec.Code)
		}
	}
}

// A wrong token must not be accepted, and must not be distinguishable from
// any other wrong token.
func TestWrongTokenIsRejected(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/result?t="+strings.Repeat("a", 64), nil)
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("a wrong token returned %d, want 401", rec.Code)
	}
}

// The token travels in the URL once and is exchanged for a session cookie,
// so the dashboard's own fetches (which carry no query string) stay
// authorized without the token reappearing in every request.
func TestTokenInURLSetsTheSessionCookie(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/result?t="+s.token, nil)
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("a valid token in the URL returned %d", rec.Code)
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no session cookie was set")
	}
	if !session.HttpOnly {
		t.Error("the session cookie must be HttpOnly; a script should not be able to read the token")
	}
	if session.SameSite != http.SameSiteStrictMode {
		t.Error("the session cookie must be SameSite=Strict; Lax would ride along on a cross-site navigation")
	}
}

// The token travels in the URL because a terminal has no other way to hand a
// credential to a browser, and once the cookie exists the copy in the address
// bar is residue: it stays in the history entry, in a bookmark made without
// thinking, and in every screenshot of the dashboard pasted into an issue.
// So app.js drops it. What makes that safe is that nothing else needs it:
// every dashboard fetch authenticates with the cookie alone.
func TestTheStrippedURLStillWorksOnTheCookieAlone(t *testing.T) {
	s, _ := testServer(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/?t="+s.token, nil)
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusOK {
		t.Fatalf("the printed URL returned %d", rec.Code)
	}

	// The same URL app.js leaves in the address bar: no query string at all.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/result", nil)
	req2.Host = "127.0.0.1:8787"
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	s.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("after stripping ?t= the page could no longer reach its own API: %d %s",
			rec2.Code, rec2.Body.String())
	}
}

// And the stripping itself, which is a line of JavaScript no Go test can
// execute. Guarded the way the deleted model tables are: by asserting the
// shape is still in the file that ships.
func TestAppJSStripsTheTokenFromTheURL(t *testing.T) {
	app, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"history.replaceState", `q.delete("t")`} {
		if !strings.Contains(string(app), want) {
			t.Errorf("app.js no longer strips the access token from the URL: %q is gone", want)
		}
	}
}

// The printed URL has to be the one that works.
func TestURLCarriesTheToken(t *testing.T) {
	s, _ := testServer(t)
	if !strings.Contains(s.URL(), "t="+s.token) {
		t.Errorf("URL() = %q, which does not carry the access token", s.URL())
	}
}

// Origin comparison decides whether a request may mutate the host, so it
// parses the URL. The old hand-rolled
// version credited the host of anything that merely started with the right
// characters.
func TestOriginMatchingIsNotPrefixBased(t *testing.T) {
	s, _ := testServer(t)
	for _, origin := range []string{
		"http://127.0.0.1:8787.evil.example.com",
		"http://evil.example.com/127.0.0.1:8787",
		"http://user@evil.example.com",
	} {
		rec := httptest.NewRecorder()
		req := authed(s, httptest.NewRequest(http.MethodPost, "/api/rescan", nil))
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Origin", origin)
		s.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q returned %d, want 403", origin, rec.Code)
		}
	}
}

// A browser labels every request it makes. When it says the request came
// from another site, that settles it regardless of the other headers.
func TestSecFetchSiteBlocksCrossSite(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodPost, "/api/rescan", nil))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Origin", "http://127.0.0.1:8787") // spoof-friendly header agrees
	req.Header.Set("Sec-Fetch-Site", "cross-site")    // the browser's own account does not
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("a cross-site labelled request returned %d, want 403", rec.Code)
	}
}

// A wildcard bind is an instruction to the listener, and no one can browse
// to it, and the Host allowlist requires a loopback name whatever
// the socket is bound to. The Vagrant demo binds 0.0.0.0 and reaches the
// dashboard through a port-forward, so the URL it prints has to be usable.
func TestURLRendersAWildcardBindAsLoopback(t *testing.T) {
	s, _ := testServer(t)
	for _, tc := range []struct{ addr, want string }{
		{"0.0.0.0:8787", "http://127.0.0.1:8787/"},
		{":8787", "http://127.0.0.1:8787/"},
		{"[::]:8787", "http://127.0.0.1:8787/"},
		{"127.0.0.1:8787", "http://127.0.0.1:8787/"},
	} {
		s.addr = tc.addr
		if got := s.URL(); !strings.HasPrefix(got, tc.want+"?t=") {
			t.Errorf("addr %q → URL %q, want it to start with %q", tc.addr, got, tc.want)
		}
	}
}

// The dashboard runs as root and applies fixes, so it must stop when it is
// told to. Before this it ignored cancellation entirely (cmdServe took a
// context and never looked at it, and ListenAndServe blocked with no
// Shutdown wired up) leaving a process that answered neither Ctrl-C nor
// `systemctl stop` and died only when systemd escalated to SIGKILL.
func TestServeStopsWhenTheContextIsCancelled(t *testing.T) {
	s, _ := testServer(t)
	s.addr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()

	// Give the listener a moment to come up, then ask it to stop.
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("a clean shutdown must not be an error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ListenAndServe ignored its cancelled context")
	}
}

// Cancelled before ListenAndServe is even called is a clean stop: there is no reason to open a socket for a context
// that is already dead.
func TestServeInterruptedDuringTheStartupScanIsNotAnError(t *testing.T) {
	s, _ := testServer(t)
	s.addr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.ListenAndServe(ctx); err != nil {
		t.Errorf("interrupted before serving should be a clean exit, got %v", err)
	}
}

// blockingChecker never returns from Check until the test says to, which is
// what lets TestListenAndServeIsReachableBeforeTheInitialScanFinishes observe
// the server mid-scan instead of racing a real one.
type blockingChecker struct{ unblock <-chan struct{} }

func (blockingChecker) Source() model.Source { return model.SourceFirewall }
func (blockingChecker) Available(context.Context, platform.Env) (bool, string) {
	return true, ""
}
func (c blockingChecker) Check(ctx context.Context, _ platform.Env) ([]model.Finding, error) {
	select {
	case <-c.unblock:
	case <-ctx.Done():
	}
	return nil, nil
}

// ListenAndServe used to run the initial scan synchronously before ever
// opening the listener, so the printed URL connected to nothing for the
// whole first scan: minutes, on a host with many images. It now opens the
// listener immediately and runs that scan the same tracked, backgrounded
// way a rescan runs, and this pins the observable half of that: the server
// answers, and says a scan is running, before the (blocked)
// first scan ever finishes.
func TestListenAndServeIsReachableBeforeTheInitialScanFinishes(t *testing.T) {
	unblock := make(chan struct{})
	engine := core.New(core.Config{
		Registry: check.NewRegistry(blockingChecker{unblock: unblock}),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
	})
	s := New(engine, "127.0.0.1:0", Opts{Theme: "nord"})

	// Claim a free port up front: ListenAndServe resolves ":0" internally
	// and does not hand the chosen port back, so the test needs one it
	// already knows before starting the server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	s.addr = addr

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.ListenAndServe(ctx) }()

	base := "http://" + addr
	get := func(path string) *http.Response {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := http.Get(base + path + "?t=" + s.token)
			if err == nil {
				return resp
			}
			if time.Now().After(deadline) {
				t.Fatalf("server never became reachable: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	var status struct {
		Running bool `json:"running"`
	}
	resp := get("/api/rescan/status")
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !status.Running {
		t.Error("the initial scan should already be reported running by the time the server answers at all")
	}

	resp = get("/api/result")
	var payload resultPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if payload.HasRun {
		t.Error("hasRun is true before the scan the server is running has ever finished")
	}

	close(unblock)

	deadline := time.Now().Add(5 * time.Second)
	for {
		resp := get("/api/rescan/status")
		var st struct {
			Running bool `json:"running"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if !st.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the initial scan never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}

	resp = get("/api/result")
	var finished resultPayload
	if err := json.NewDecoder(resp.Body).Decode(&finished); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !finished.HasRun {
		t.Error("hasRun is false after the initial scan finished")
	}
}

// A browser that goes away must not take a fix or a rescan with it. net/http
// cancels the request context the moment the client disconnects, and a tab
// closes for reasons that have nothing to do with intent, so the work runs
// under a context carrying the request's values but not its cancellation.
func TestHostWorkOutlivesTheRequest(t *testing.T) {
	reqCtx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, "/api/rescan", nil).WithContext(reqCtx)

	work := hostWork(r)
	cancel() // the browser went away

	if err := work.Err(); err != nil {
		t.Errorf("host work was cancelled with the request: %v", err)
	}
}

// Both batch routes must carry the outcome sentence, because the dashboard
// now shows nothing else about what happened.
//
// It shows nothing else because writing it in JavaScript produced two
// summaries of one response that each dropped a different field: the batch
// button never mentioned an interruption, so a batch cut short read exactly
// like a completed one, and the fix-all button reported neither skipped nor
// failed, so a fix that errored moved the score and said nothing. The
// message is rendered once in the engine; these assert it arrives.
func TestBatchRoutesCarryTheOutcomeMessage(t *testing.T) {
	for _, tc := range []struct{ name, route, body string }{
		{"batch", "/api/fix/batch", `{"findings":[{"id":"compose.ds018","service":"cache"}]}`},
		{"fix all", "/api/fix/all", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testServer(t)
			srv := httptest.NewServer(s.Handler())
			defer srv.Close()

			req, _ := http.NewRequest(http.MethodPost, srv.URL+tc.route, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", srv.URL)
			resp, err := authedClient(t, s, srv).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s returned %d", tc.route, resp.StatusCode)
			}

			// Decoded as a bare map as well, so this fails if the field is
			// renamed or dropped from the wire.
			var raw map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
				t.Fatal(err)
			}
			msg, _ := raw["message"].(string)
			if msg == "" {
				t.Fatalf("%s carried no message; the dashboard would flash an empty toast: %v", tc.route, raw)
			}
			for _, want := range []string{"Applied ", "New score: "} {
				if !strings.Contains(msg, want) {
					t.Errorf("%s message = %q, want it to contain %q", tc.route, msg, want)
				}
			}
		})
	}
}

func TestJSONResponsesSetCacheControlNoStore(t *testing.T) {
	s, _ := testServer(t)
	for _, path := range []string{"/api/result", "/api/history", "/api/trend"} {
		rec := httptest.NewRecorder()
		req := authed(s, httptest.NewRequest(http.MethodGet, path, nil))
		req.Host = "127.0.0.1:8787"
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", path, got)
		}
	}
}

func TestLookupRequiresExactServiceMatch(t *testing.T) {
	s, _ := testServer(t)
	if _, ok := s.lookup("compose.ds018", "cache"); !ok {
		t.Fatal("exact id and service should match")
	}
	if _, ok := s.lookup("compose.ds018", ""); ok {
		t.Error("empty service matched a service-scoped finding")
	}
	if _, ok := s.lookup("compose.ds018", "other"); ok {
		t.Error("different service matched a finding")
	}
}

func TestSameOriginAndHostAllowedHardening(t *testing.T) {
	if !hostAllowed("LOCALHOST:8787") || !hostAllowed("Localhost") {
		t.Error("hostAllowed should accept uppercase localhost")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
	req.Host = ""
	req.Header.Set("Origin", "null")
	if sameOrigin(req) {
		t.Error("sameOrigin accepted empty Host with Origin: null")
	}

	for _, origin := range []string{
		"javascript://127.0.0.1:8787",
		"file://127.0.0.1:8787",
		"ftp://127.0.0.1:8787",
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Origin", origin)
		if sameOrigin(req) {
			t.Errorf("sameOrigin accepted non-HTTP origin %q", origin)
		}
	}

	caseReq := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
	caseReq.Host = "localhost:8787"
	caseReq.Header.Set("Origin", "http://LOCALHOST:8787")
	if !sameOrigin(caseReq) {
		t.Error("sameOrigin rejected case-differing matching host")
	}
}

func TestTightenedCSPHeader(t *testing.T) {
	s, _ := testServer(t)
	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodGet, "/", nil))
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"style-src 'self'",
		"style-src-attr 'unsafe-inline'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q is missing %q", csp, want)
		}
	}
}

func TestQueryTokenRejectedOnPOST(t *testing.T) {
	s, _ := testServer(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rescan?t="+s.token, nil)
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("POST with ?t= returned %d, want 401", rec.Code)
	}

	headRec := httptest.NewRecorder()
	headReq := httptest.NewRequest(http.MethodHead, "/?t="+s.token, nil)
	headReq.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Errorf("HEAD with ?t= returned %d, want 200", headRec.Code)
	}
}

func TestDirectoryListingsAreBlocked(t *testing.T) {
	s, _ := testServer(t)

	for _, path := range []string{"/i18n/", "/i18n"} {
		rec := httptest.NewRecorder()
		req := authed(s, httptest.NewRequest(http.MethodGet, path, nil))
		req.Host = "127.0.0.1:8787"
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s returned %d, want 404", path, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	req := authed(s, httptest.NewRequest(http.MethodGet, "/i18n/ko.json", nil))
	req.Host = "127.0.0.1:8787"
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("GET /i18n/ko.json returned %d, want 200", rec.Code)
	}
}

func TestDashboardAssetsHardeningAndA11yInvariants(t *testing.T) {
	jsBytes, err := assets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	if strings.Contains(js, "innerHTML") {
		t.Error("app.js must not use innerHTML")
	}
	for _, want := range []string{
		"detailSeq",
		"aria-pressed",
		`tabindex: "0"`,
		"setTimeout(() => URL.revokeObjectURL",
		"(findings || []).filter",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q", want)
		}
	}

	cssBytes, err := assets.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		".axes:has(.scan-status)",
		".modal-body .error",
		".muted",
		".checkfirst input:focus-visible",
		".modal-fmt input:focus-visible",
		"summary:focus-visible",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q", want)
		}
	}

	htmlBytes, err := assets.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		`aria-label="Domains"`,
		`role="status"`,
		`aria-live="polite"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html is missing %q", want)
		}
	}
}
