package selfupdate

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheCacheDecidesWhenToAskAgain(t *testing.T) {
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		checked time.Time
		want    bool
	}{
		{"never checked", time.Time{}, true},
		{"checked a minute ago", now.Add(-time.Minute), false},
		{"checked just under the interval", now.Add(-CheckInterval + time.Second), false},
		{"checked exactly the interval ago", now.Add(-CheckInterval), true},
		{"checked a week ago", now.Add(-7 * 24 * time.Hour), true},
		{"checked in the future", now.Add(time.Hour), false},
		{"checked by a clock a year ahead", now.AddDate(1, 0, 0), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Cache{CheckedAt: tc.checked}).Due(now); got != tc.want {
				t.Errorf("Due = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTheCacheSurvivesTheTripThroughDisk(t *testing.T) {
	dir := t.TempDir()
	if got := LoadCache(dir); got.Latest != "" || !got.CheckedAt.IsZero() {
		t.Fatalf("an empty directory produced %+v, want a zero cache", got)
	}

	when := time.Date(2026, 8, 13, 9, 30, 0, 0, time.UTC)
	SaveCache(dir, Cache{CheckedAt: when, Latest: "3.18.0"})
	got := LoadCache(dir)
	if got.Latest != "3.18.0" || !got.CheckedAt.Equal(when) {
		t.Errorf("read back %+v, want 3.18.0 at %v", got, when)
	}

	// Damage must not make a scan fail.
	if err := os.WriteFile(filepath.Join(dir, cacheName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadCache(dir); got.Latest != "" {
		t.Errorf("a corrupt cache produced %+v, want a zero cache", got)
	}
}

func TestTheNoticeStaysQuietUnlessThereIsSomethingToSay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cache   Cache
		current string
		want    bool
	}{
		{"nothing checked yet", Cache{}, "v3.17.0", false},
		{"already current", Cache{Latest: "3.17.0"}, "v3.17.0", false},
		{"the default development stamp", Cache{Latest: "3.17.0"}, "v3-dev", false},
		{"a distribution's own build", Cache{Latest: "3.17.0"}, "3.17.0-1ubuntu1", false},
		{"an unrecognised version string", Cache{Latest: "3.17.0"}, "v", false},
		{"a version with no leading v", Cache{Latest: "3.18.0"}, "3.17.0", true},
		{"no version stamped at all", Cache{Latest: "3.17.0"}, "", false},
		{"a newer release", Cache{Latest: "3.18.0"}, "v3.17.0", true},
		{"already ahead of latest release", Cache{Latest: "3.17.0"}, "v3.18.0", false},
		{"numeric minor comparison newer", Cache{Latest: "3.10.0"}, "v3.9.0", true},
		{"numeric minor comparison ahead", Cache{Latest: "3.9.0"}, "v3.10.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			note := tc.cache.Notice(tc.current)
			if (note != "") != tc.want {
				t.Fatalf("Notice = %q, want something=%v", note, tc.want)
			}
			if tc.want && !strings.Contains(note, "hostveil update") {
				t.Errorf("the notice does not say what to do about it: %q", note)
			}
		})
	}
}

// slowClient blocks until released, so a test can tell whether the caller waited.
type slowClient struct{ release chan struct{} }

func (c slowClient) Do(*http.Request) (*http.Response, error) {
	<-c.release
	return nil, os.ErrDeadlineExceeded
}

func TestTheBackgroundCheckDoesNotHoldUpTheCaller(t *testing.T) {
	c := slowClient{release: make(chan struct{})}
	defer close(c.release)

	done := make(chan struct{})
	go func() {
		CheckInBackground(context.Background(), c, t.TempDir(), time.Now())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CheckInBackground blocked on the request it was supposed to leave running")
	}
}

func TestAFreshCacheMakesNoRequestAtAll(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	SaveCache(dir, Cache{CheckedAt: now, Latest: "3.17.0"})

	asked := make(chan struct{}, 1)
	CheckInBackground(context.Background(), countingClient{asked}, dir, now)
	select {
	case <-asked:
		t.Fatal("a cache written seconds ago still produced a request to GitHub")
	case <-time.After(200 * time.Millisecond):
	}
}

type countingClient struct{ asked chan struct{} }

func (c countingClient) Do(*http.Request) (*http.Response, error) {
	c.asked <- struct{}{}
	return nil, os.ErrDeadlineExceeded
}

// The check is detached, so a fast scan does not abort it.
func TestTheCheckOutlivesTheScanContextItWasStartedFrom(t *testing.T) {
	dir := t.TempDir()
	c := stubClient{head: "https://github.com/seolcu/hostveil/releases/tag/v3.18.0"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	CheckInBackground(ctx, ctxRespecting{c}, dir, time.Now())
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if LoadCache(dir).Latest == "3.18.0" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the check did not record its result; a cancelled scan context stopped it")
}

// ctxRespecting refuses a request whose context is already done, as net/http
// does. Without it the test above would pass with the detachment removed.
type ctxRespecting struct{ inner Client }

func (c ctxRespecting) Do(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return c.inner.Do(req)
}
