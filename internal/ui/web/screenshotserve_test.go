package web

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/seolcu/hostveil/internal/ui/theme"
	"github.com/seolcu/hostveil/internal/ui/uitest"
)

// TestScreenshotServe serves the dashboard over uitest.PublishedReport so
// site/assets/web.png can be re-taken, and is skipped otherwise. Only
// /api/result is replaced, and that override answers without the token.
//
//	HOSTVEIL_SCREENSHOT_ADDR=127.0.0.1:8788 go test ./internal/ui/web -run TestScreenshotServe
//	firefox --headless --no-remote --profile "$(mktemp -d)" \
//	        --window-size=1400,900 --screenshot site/assets/web.png \
//	        "$(the URL it prints)"
func TestScreenshotServe(t *testing.T) {
	addr := os.Getenv("HOSTVEIL_SCREENSHOT_ADDR")
	if addr == "" {
		t.Skip("set HOSTVEIL_SCREENSHOT_ADDR to serve the published fixture for a screenshot")
	}

	// testServer picks a non-default theme; the picture shows the default.
	base, _ := testServer(t)
	s := New(base.engine, addr, Opts{Theme: screenshotTheme(t)})
	real := s.Handler()
	rep := uitest.PublishedReport()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/result", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, resultPayload{Report: rep, HasRun: true})
	})
	mux.Handle("/", real)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen on %s: %v", addr, err)
	}
	defer ln.Close() // the process is going away

	fmt.Printf("\nscreenshot fixture at http://%s/?t=%s\n\n", ln.Addr(), s.token)

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ln)
		close(done)
	}()

	// Bounded, so a variable that leaks into CI cannot hang the run.
	select {
	case <-time.After(screenshotServeFor()):
	case <-done:
	}
	_ = srv.Close()
}

// screenshotTheme resolves the theme override. Opts accepts an unknown ID, so a
// typo has to fail here.
func screenshotTheme(t *testing.T) string {
	t.Helper()
	id := os.Getenv("HOSTVEIL_SCREENSHOT_THEME")
	if id == "" {
		return theme.Default().ID
	}
	if _, ok := theme.Lookup(id); !ok {
		t.Fatalf("HOSTVEIL_SCREENSHOT_THEME=%q is not a theme; have %s", id, strings.Join(theme.IDs(), ", "))
	}
	return id
}

// screenshotServeFor is how long the fixture stays up.
func screenshotServeFor() time.Duration {
	if v := os.Getenv("HOSTVEIL_SCREENSHOT_SECONDS"); v != "" {
		if d, err := time.ParseDuration(v + "s"); err == nil {
			return d
		}
	}
	return 45 * time.Second
}
