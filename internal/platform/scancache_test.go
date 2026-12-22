package platform

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingRunner counts the commands that reached the host, and can be held
// mid-call to force overlapping requests.
type countingRunner struct {
	runs      atomic.Int64
	lookups   atomic.Int64
	release   chan struct{} // when non-nil, Run blocks until it is closed
	entered   chan struct{} // closed once the first Run has begun
	enterOnce sync.Once
	failWith  error
	perAnswer map[string]string
}

func (c *countingRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	c.runs.Add(1)
	if c.entered != nil {
		c.enterOnce.Do(func() { close(c.entered) })
	}
	if c.release != nil {
		<-c.release
	}
	if c.failWith != nil {
		return nil, c.failWith
	}
	return []byte(c.perAnswer[name+" "+strings.Join(args, " ")]), nil
}

func (c *countingRunner) LookPath(name string) (string, error) {
	c.lookups.Add(1)
	if c.failWith != nil {
		return "", c.failWith
	}
	return "/usr/bin/" + name, nil
}

func TestScanCacheRunsEachCommandOnce(t *testing.T) {
	inner := &countingRunner{perAnswer: map[string]string{"docker ps": "abc"}}
	c := NewScanCache(inner)

	for range 5 {
		out, err := c.Run(context.Background(), "docker", "ps")
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "abc" {
			t.Fatalf("got %q, want %q", out, "abc")
		}
	}
	if n := inner.runs.Load(); n != 1 {
		t.Errorf("command ran %d times, want 1", n)
	}
}

func TestScanCacheKeysOnArguments(t *testing.T) {
	inner := &countingRunner{perAnswer: map[string]string{
		"docker ps":       "running",
		"docker ps --all": "everything",
	}}
	c := NewScanCache(inner)

	first, _ := c.Run(context.Background(), "docker", "ps")
	second, _ := c.Run(context.Background(), "docker", "ps", "--all")
	if string(first) == string(second) {
		t.Fatalf("distinct commands shared a cache entry: both %q", first)
	}
	if n := inner.runs.Load(); n != 2 {
		t.Errorf("ran %d commands, want 2", n)
	}
}

// Checkers start together, so a cache of completed calls alone would let
// duplicates run.
func TestScanCacheCollapsesConcurrentDuplicates(t *testing.T) {
	inner := &countingRunner{
		release:   make(chan struct{}),
		entered:   make(chan struct{}),
		perAnswer: map[string]string{"docker compose ls": "[]"},
	}
	c := NewScanCache(inner)

	const callers = 8
	var wg sync.WaitGroup
	results := make([][]byte, callers)
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := c.Run(context.Background(), "docker", "compose", "ls")
			if err != nil {
				t.Errorf("caller %d: %v", i, err)
			}
			results[i] = out
		}()
	}

	// Hold the first caller so the rest join its call.
	<-inner.entered
	close(inner.release)
	wg.Wait()

	if n := inner.runs.Load(); n != 1 {
		t.Errorf("%d concurrent callers produced %d executions, want 1", callers, n)
	}
	for i, got := range results {
		if string(got) != "[]" {
			t.Errorf("caller %d got %q, want the shared result", i, got)
		}
	}
}

// A command that failed must give the same answer for the rest of the scan.
func TestScanCacheRemembersFailures(t *testing.T) {
	want := errors.New("cannot connect to the Docker daemon")
	inner := &countingRunner{failWith: want}
	c := NewScanCache(inner)

	for range 3 {
		if _, err := c.Run(context.Background(), "docker", "ps"); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	if n := inner.runs.Load(); n != 1 {
		t.Errorf("failed command ran %d times, want 1", n)
	}
}

func TestScanCacheCachesLookPath(t *testing.T) {
	inner := &countingRunner{}
	c := NewScanCache(inner)

	for range 4 {
		path, err := c.LookPath("trivy")
		if err != nil || path != "/usr/bin/trivy" {
			t.Fatalf("LookPath = (%q, %v)", path, err)
		}
	}
	if n := inner.lookups.Load(); n != 1 {
		t.Errorf("LookPath resolved %d times, want 1", n)
	}
}

func TestScanCacheSeparatesRunFromLookPath(t *testing.T) {
	inner := &countingRunner{perAnswer: map[string]string{"docker ": ""}}
	c := NewScanCache(inner)

	if _, err := c.Run(context.Background(), "docker"); err != nil {
		t.Fatal(err)
	}
	path, err := c.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/usr/bin/docker" {
		t.Errorf("LookPath returned %q; it read the Run cache", path)
	}
}

func TestWaiterHonoursItsOwnCancellation(t *testing.T) {
	r := &countingRunner{release: make(chan struct{}), entered: make(chan struct{})}
	c := NewScanCache(r)

	go func() { _, _ = c.Run(context.Background(), "docker", "ps") }()
	<-r.entered // the first call is now parked inside Run

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() {
		_, err := c.Run(ctx, "docker", "ps")
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("waiter should report its own cancellation, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled waiter stayed parked on another caller's command")
	}
	close(r.release)
}

func TestScanCacheDistinguishesZeroArgsFromEmptyArg(t *testing.T) {
	var seen []int
	inner := funcRunner{run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		seen = append(seen, len(args))
		if len(args) == 0 {
			return []byte("no-args"), nil
		}
		return []byte("empty-arg"), nil
	}}
	c := NewScanCache(inner)

	a, err := c.Run(context.Background(), "cmd")
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Run(context.Background(), "cmd", "")
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != "no-args" || string(b) != "empty-arg" || len(seen) != 2 {
		t.Errorf("got (%q, %q) runs=%v, want distinct cached entries", a, b, seen)
	}
}

func TestScanCacheDoesNotCacheCancelledCall(t *testing.T) {
	var runs atomic.Int64
	inner := funcRunner{run: func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		if runs.Add(1) == 1 {
			return nil, ctx.Err()
		}
		return []byte("ok"), nil
	}}
	c := NewScanCache(inner)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Run(cancelled, "docker", "ps"); !errors.Is(err, context.Canceled) {
		t.Fatalf("first call err = %v, want context.Canceled", err)
	}
	out, err := c.Run(context.Background(), "docker", "ps")
	if err != nil || string(out) != "ok" {
		t.Fatalf("second call = (%q, %v), want (\"ok\", nil)", out, err)
	}
	if runs.Load() != 2 {
		t.Errorf("runs = %d, want 2", runs.Load())
	}
}

func TestScanCacheUnblocksWaitersOnPanic(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	inner := funcRunner{run: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		close(entered)
		<-release
		panic("boom")
	}}
	c := NewScanCache(inner)

	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		_, _ = c.Run(context.Background(), "docker", "ps")
	}()
	<-entered

	waiterDone := make(chan struct{})
	go func() {
		_, _ = c.Run(context.Background(), "docker", "ps")
		close(waiterDone)
	}()
	// Give the waiter a moment to join the in-flight call.
	time.Sleep(10 * time.Millisecond)
	close(release)

	if r := <-panicked; r != "boom" {
		t.Fatalf("expected panic boom, got %v", r)
	}
	select {
	case <-waiterDone:
	case <-time.After(5 * time.Second):
		t.Fatal("waiter deadlocked after in-flight call panicked")
	}
}

type funcRunner struct {
	run func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (f funcRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f.run(ctx, name, args...)
}

func (f funcRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }
