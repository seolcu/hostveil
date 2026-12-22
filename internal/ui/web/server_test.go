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

// authedClient returns a client holding the session cookie, as a browser does
// after following the printed URL.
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

func authed(s *Server, r *http.Request) *http.Request {
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.token})
	return r
}

// localRequest builds a request that passes the Host allowlist.
func localRequest(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Host = "127.0.0.1:8787"
	return r
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	return rec
}

// post sends a mutating request the way the page does.
func post(s *Server, path, body string) *httptest.ResponseRecorder {
	r := authed(s, localRequest(http.MethodPost, path, strings.NewReader(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+r.Host)
	return serve(s, r)
}

func readAsset(t *testing.T, name string) string {
	t.Helper()
	b, err := assets.ReadFile("assets/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDNSRebindGuard(t *testing.T) {
	s, _ := testServer(t)
	for _, host := range []string{"evil.example.com", "127.0.0.1:8787.evil.example.com"} {
		for _, path := range []string{"/api/result", "/themes.css", "/theme.js", "/model.js"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = host
			if rec := serve(s, req); rec.Code != http.StatusForbidden {
				t.Errorf("%s from host %q returned %d, want %d", path, host, rec.Code, http.StatusForbidden)
			}
		}
	}
}

func TestFixThroughAPI(t *testing.T) {
	s, path := testServer(t)
	rec := post(s, "/api/fix", `{"id":"compose.ds018","service":"cache","action":0}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("fix returned %d", rec.Code)
	}
	var outcome model.FixOutcome
	_ = json.NewDecoder(rec.Body).Decode(&outcome)
	if !outcome.Success {
		t.Errorf("fix not successful: %+v", outcome)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("fix not applied to file:\n%s", data)
	}
}

// Eligibility is covered in internal/core/applyone_test.go; this is the wire
// shape.
func TestFixOneThroughAPI(t *testing.T) {
	s, path := testServer(t)

	fixOne := func(body string) (int, fixOneResponse) {
		t.Helper()
		req := authed(s, localRequest(http.MethodPost, "/api/fix/one", strings.NewReader(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := serve(s, req)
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
	rec := post(s, "/api/fix/batch", `{"findings":[{"id":"compose.ds018","service":"cache"}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch fix returned %d", rec.Code)
	}
	var outcome model.BatchOutcome
	_ = json.NewDecoder(rec.Body).Decode(&outcome)
	if len(outcome.Applied) != 1 || outcome.Applied[0] != "compose.ds018" {
		t.Errorf("expected ds018 applied, got %+v", outcome)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "127.0.0.1:6379:6379") {
		t.Errorf("batch fix not applied to file:\n%s", data)
	}
}

// A fix applied through the dashboard can be undone there, which restores the
// original bytes and brings the finding back.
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

	// The page needs the reversible flag and must not learn how backups are
	// stored.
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

func TestRollbackRejectsUnknownCheckpoint(t *testing.T) {
	s, _ := testServer(t)
	rec := post(s, "/api/rollback", `{"checkpoint_id":"nope"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown checkpoint should be a 400, got %d", rec.Code)
	}
}

func TestDashboardServed(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard returned %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "html") {
		t.Errorf("dashboard content-type = %q", ct)
	}
}

func TestResultCarriesDelta(t *testing.T) {
	s, _ := testServer(t)
	var payload struct {
		Findings []model.Finding `json:"findings"`
		Delta    *model.Delta    `json:"delta"`
	}
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/api/result", nil)))
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Delta == nil {
		t.Error("response carries no delta field")
	}
	if len(payload.Findings) == 0 {
		t.Error("findings disappeared from the payload")
	}
}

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

// The engine runs one scan at a time, so accepting a second request would only
// hold a connection open.
func TestConcurrentRescanIsRefused(t *testing.T) {
	s, _ := testServer(t)
	if !s.progress.begin() {
		t.Fatal("tracker should be idle at start")
	}
	defer s.progress.finish()

	rec := serve(s, authed(s, localRequest(http.MethodPost, "/api/rescan", nil)))
	if rec.Code != http.StatusConflict {
		t.Errorf("concurrent rescan returned %d, want 409", rec.Code)
	}
}

// AI is optional: with no provider the deterministic explanation is still there
// and ai_error says why the other is not.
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

func TestThemeAssets(t *testing.T) {
	s, _ := testServer(t)
	for _, tc := range []struct{ path, ctype string }{
		{"/themes.css", "text/css"},
		{"/theme.js", "text/javascript"},
	} {
		rec := serve(s, authed(s, localRequest(http.MethodGet, tc.path, nil)))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.ctype) {
			t.Errorf("%s Content-Type = %q, want %s", tc.path, ct, tc.ctype)
		}
		for _, th := range theme.All() {
			if !strings.Contains(rec.Body.String(), th.ID) {
				t.Errorf("%s does not mention theme %q", tc.path, th.ID)
			}
		}
	}
}

// Otherwise every load flashes the default palette first.
func TestServedThemeIsTheStartingPalette(t *testing.T) {
	s, _ := testServer(t) // built with "nord"
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/themes.css", nil)))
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

// net.SplitHostPort does not check that a port is a number, so a hostile domain
// can stand in the port's place. The accepted forms are pinned too, because
// refusing one would lock the operator out.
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
		{"LOCALHOST:8787", true, "host names are case-insensitive"},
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

// An undeclared custom property is not an error in CSS; the element just
// disappears.
func TestEveryCSSVariableIsDeclared(t *testing.T) {
	appCSS := readAsset(t, "app.css")
	declared := map[string]bool{}
	for _, m := range regexp.MustCompile(`(--[a-z0-9-]+):`).FindAllStringSubmatch(theme.CSS("")+appCSS, -1) {
		declared[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`var\((--[a-z0-9-]+)`).FindAllStringSubmatch(appCSS, -1) {
		if !declared[m[1]] {
			t.Errorf("app.css reads %s, which no palette declares", m[1])
		}
	}
}

// app.css carries no palette, so without these the page has no colors.
func TestIndexLoadsTheGeneratedThemeAssets(t *testing.T) {
	html := readAsset(t, "index.html")
	for _, want := range []string{`href="/themes.css"`, `src="/theme.js"`} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html does not load %s", want)
		}
	}
	// theme.js restores the saved theme and must run before the first paint.
	if strings.Index(html, `href="/themes.css"`) > strings.Index(html, `src="/theme.js"`) {
		t.Error("theme.js is loaded before themes.css, so the page can paint unstyled first")
	}
	if !strings.Contains(html, `<select id="theme"`) {
		t.Error("the status bar has no theme picker")
	}
}

// A GET skips the origin check, so an <img> on any web page could apply fixes
// if one of these answered it.
func TestMutatingRoutesRejectGET(t *testing.T) {
	s, path := testServer(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, route := range []string{"/api/fix", "/api/fix/one", "/api/fix/all", "/api/fix/batch", "/api/rescan", "/api/rollback", "/api/activate"} {
		req := authed(s, localRequest(http.MethodGet, route, nil))
		req.Header.Set("Origin", "http://evil.example.com")
		rec := serve(s, req)

		if rec.Code == http.StatusOK {
			t.Errorf("GET %s succeeded (%d): a cross-origin <img> can reach it", route, rec.Code)
		}
	}

	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Errorf("cross-origin GETs modified the host's compose file:\n%s", after)
	}
}

// The dashboard runs as root, so an open route would let any local account
// apply fixes.
func TestRoutesRequireTheAccessToken(t *testing.T) {
	s, _ := testServer(t)
	for _, route := range []string{"/", "/api/result", "/api/history", "/themes.css", "/api/fix/all",
		"/api/rescan/status", "/api/export?format=json", "/api/advise"} {
		method := http.MethodGet
		if route == "/api/fix/all" {
			method = http.MethodPost
		}
		rec := serve(s, localRequest(method, route, nil)) // no token
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token returned %d, want 401", method, route, rec.Code)
		}
	}
}

func TestWrongTokenIsRejected(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, localRequest(http.MethodGet, "/api/result?t="+strings.Repeat("a", 64), nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("a wrong token returned %d, want 401", rec.Code)
	}
}

// The page's own fetches carry no query string, so they need the cookie.
func TestTokenInURLSetsTheSessionCookie(t *testing.T) {
	s, _ := testServer(t)
	rec := serve(s, localRequest(http.MethodGet, "/api/result?t="+s.token, nil))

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

// app.js drops ?t= from the address bar, because it would stay in the history,
// in bookmarks and in screenshots. The cookie alone has to be enough.
func TestTheStrippedURLStillWorksOnTheCookieAlone(t *testing.T) {
	s, _ := testServer(t)

	rec := serve(s, localRequest(http.MethodGet, "/?t="+s.token, nil))
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusOK {
		t.Fatalf("the printed URL returned %d", rec.Code)
	}

	req2 := localRequest(http.MethodGet, "/api/result", nil)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rec2 := serve(s, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("after stripping ?t= the page could no longer reach its own API: %d %s",
			rec2.Code, rec2.Body.String())
	}
}

func TestAppJSStripsTheTokenFromTheURL(t *testing.T) {
	app := readAsset(t, "app.js")
	for _, want := range []string{"history.replaceState", `q.delete("t")`} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js no longer strips the access token from the URL: %q is gone", want)
		}
	}
}

func TestURLCarriesTheToken(t *testing.T) {
	s, _ := testServer(t)
	if !strings.Contains(s.URL(), "t="+s.token) {
		t.Errorf("URL() = %q, which does not carry the access token", s.URL())
	}
}

// This comparison decides whether a request may change the host.
func TestOriginMatchingIsNotPrefixBased(t *testing.T) {
	s, _ := testServer(t)
	for _, origin := range []string{
		"http://evil.example.com",
		"http://127.0.0.1:8787.evil.example.com",
		"http://evil.example.com/127.0.0.1:8787",
		"http://user@evil.example.com",
	} {
		req := authed(s, localRequest(http.MethodPost, "/api/rescan", nil))
		req.Header.Set("Origin", origin)
		rec := serve(s, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q returned %d, want 403", origin, rec.Code)
		}
	}
}

// The browser's own label settles it, whatever the other headers say.
func TestSecFetchSiteBlocksCrossSite(t *testing.T) {
	s, _ := testServer(t)
	req := authed(s, localRequest(http.MethodPost, "/api/rescan", nil))
	req.Header.Set("Origin", "http://127.0.0.1:8787") // spoof-friendly header agrees
	req.Header.Set("Sec-Fetch-Site", "cross-site")    // the browser's own account does not
	rec := serve(s, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("a cross-site labelled request returned %d, want 403", rec.Code)
	}
}

// The Host allowlist requires a loopback name, so the printed URL must use one
// even when the socket is bound to every interface.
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

// The dashboard runs as root and must stop on Ctrl-C and `systemctl stop`.
func TestServeStopsWhenTheContextIsCancelled(t *testing.T) {
	s, _ := testServer(t)
	s.addr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe(ctx) }()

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

func TestServeInterruptedDuringTheStartupScanIsNotAnError(t *testing.T) {
	s, _ := testServer(t)
	s.addr = "127.0.0.1:0"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.ListenAndServe(ctx); err != nil {
		t.Errorf("interrupted before serving should be a clean exit, got %v", err)
	}
}

// blockingChecker holds a scan open until the test releases it.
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

// The first scan can take minutes, so the printed URL has to answer while it is
// still running.
func TestListenAndServeIsReachableBeforeTheInitialScanFinishes(t *testing.T) {
	unblock := make(chan struct{})
	engine := core.New(core.Config{
		Registry: check.NewRegistry(blockingChecker{unblock: unblock}),
		Fixes:    fix.Default(),
		Store:    history.NewStore(t.TempDir()),
	})
	s := New(engine, "127.0.0.1:0", Opts{Theme: "nord"})

	// ListenAndServe does not report the port it chose for ":0".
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

// net/http cancels the request when a tab closes, which must not stop a fix.
func TestHostWorkOutlivesTheRequest(t *testing.T) {
	reqCtx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, "/api/rescan", nil).WithContext(reqCtx)

	work := hostWork(r)
	cancel() // the browser went away

	if err := work.Err(); err != nil {
		t.Errorf("host work was cancelled with the request: %v", err)
	}
}

// The page shows this message and nothing else about the outcome.
func TestBatchRoutesCarryTheOutcomeMessage(t *testing.T) {
	for _, tc := range []struct{ name, route, body string }{
		{"batch", "/api/fix/batch", `{"findings":[{"id":"compose.ds018","service":"cache"}]}`},
		{"fix all", "/api/fix/all", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testServer(t)
			rec := post(s, tc.route, tc.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s returned %d", tc.route, rec.Code)
			}

			var raw map[string]any
			if err := json.NewDecoder(rec.Body).Decode(&raw); err != nil {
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
		rec := serve(s, authed(s, localRequest(http.MethodGet, path, nil)))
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

func TestSameOriginHardening(t *testing.T) {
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
	rec := serve(s, authed(s, localRequest(http.MethodGet, "/", nil)))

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

	rec := serve(s, localRequest(http.MethodPost, "/api/rescan?t="+s.token, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("POST with ?t= returned %d, want 401", rec.Code)
	}

	headRec := serve(s, localRequest(http.MethodHead, "/?t="+s.token, nil))
	if headRec.Code != http.StatusOK {
		t.Errorf("HEAD with ?t= returned %d, want 200", headRec.Code)
	}
}

func TestDirectoryListingsAreBlocked(t *testing.T) {
	s, _ := testServer(t)

	for _, path := range []string{"/i18n/", "/i18n"} {
		rec := serve(s, authed(s, localRequest(http.MethodGet, path, nil)))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s returned %d, want 404", path, rec.Code)
		}
	}

	rec := serve(s, authed(s, localRequest(http.MethodGet, "/i18n/ko.json", nil)))
	if rec.Code != http.StatusOK {
		t.Errorf("GET /i18n/ko.json returned %d, want 200", rec.Code)
	}
}

func TestDashboardAssetsHardeningAndA11yInvariants(t *testing.T) {
	js := readAsset(t, "app.js")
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

	css := readAsset(t, "app.css")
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

	html := readAsset(t, "index.html")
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

func TestAPortInUseFailsBeforeTheScanStarts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, _ := testServer(t)
	s.addr = ln.Addr().String()
	if err := s.ListenAndServe(context.Background()); err == nil {
		t.Fatal("no error for a port that is in use")
	}
	if running, _ := s.progress.snapshot(); running {
		t.Error("a scan was started for a server that never listened")
	}
}
