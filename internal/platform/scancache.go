package platform

import (
	"context"
	"strconv"
	"strings"
	"sync"
)

// ScanCache is a CommandRunner that remembers each command's result for one scan.
// Checkers run concurrently and ask the same questions (`docker inspect` can
// return megabytes), so a duplicate that arrives while the first is still running
// waits for it.
//
// It must live no longer than one scan, and fixes must not use it: a fix changes
// the host, and the answers with it.
type ScanCache struct {
	inner CommandRunner

	mu    sync.Mutex
	calls map[string]*cachedCall
}

// cachedCall is one command's result, or its in-flight execution. done is
// closed when out/err are final; readers wait on it.
type cachedCall struct {
	done chan struct{}
	out  []byte
	err  error
}

// NewScanCache wraps r so identical commands within one scan run once.
func NewScanCache(r CommandRunner) *ScanCache {
	return &ScanCache{inner: r, calls: map[string]*cachedCall{}}
}

// Run returns the command's cached stdout, running it only on the first request.
// The slice is shared between callers, who must not write to it.
func (c *ScanCache) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	key := strconv.Itoa(len(args)) + "\x00" + name + "\x00" + strings.Join(args, "\x00")

	c.mu.Lock()
	if call, ok := c.calls[key]; ok {
		c.mu.Unlock()
		// The running command carries the deadline of whoever started it, so also
		// stop on this caller's own.
		select {
		case <-call.done:
			return call.out, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &cachedCall{done: make(chan struct{})}
	c.calls[key] = call
	c.mu.Unlock()

	completed := false
	defer func() {
		if !completed || ctx.Err() != nil {
			c.mu.Lock()
			if c.calls[key] == call {
				delete(c.calls, key)
			}
			c.mu.Unlock()
		}
		close(call.done)
	}()

	call.out, call.err = c.inner.Run(ctx, name, args...)
	completed = true
	return call.out, call.err
}

// LookPath resolves a binary, caching the answer.
func (c *ScanCache) LookPath(name string) (string, error) {
	key := "\x00lookpath\x00" + name

	c.mu.Lock()
	if call, ok := c.calls[key]; ok {
		c.mu.Unlock()
		<-call.done
		return string(call.out), call.err
	}
	call := &cachedCall{done: make(chan struct{})}
	c.calls[key] = call
	c.mu.Unlock()

	completed := false
	defer func() {
		if !completed {
			c.mu.Lock()
			if c.calls[key] == call {
				delete(c.calls, key)
			}
			c.mu.Unlock()
		}
		close(call.done)
	}()

	path, err := c.inner.LookPath(name)
	call.out, call.err = []byte(path), err
	completed = true
	return path, err
}
