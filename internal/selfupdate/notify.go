package selfupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/platform"
)

// CheckInterval is how often Hostveil looks for a newer release.
const CheckInterval = 24 * time.Hour

// checkTimeout bounds the request. When it runs out, the next run asks again.
const checkTimeout = 5 * time.Second

// cacheName is the file inside the state directory.
const cacheName = "update-check.json"

// Cache is what the last check found. It is written even when nothing is new,
// because CheckedAt decides when to ask again.
type Cache struct {
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest"`
}

// LoadCache reads the last result. A missing or unreadable file is an empty
// cache, so a scan never fails because of it.
func LoadCache(dir string) Cache {
	data, err := os.ReadFile(filepath.Join(dir, cacheName)) //nolint:gosec // a path Hostveil owns
	if err != nil {
		return Cache{}
	}
	var c Cache
	if err := json.Unmarshal(data, &c); err != nil {
		return Cache{}
	}
	return c
}

// SaveCache records a result, best effort.
func SaveCache(dir string, c Cache) {
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	_ = platform.WriteFileAtomic(filepath.Join(dir, cacheName), data, 0o600)
}

// Due reports whether the cache is old enough to ask again. A check
// dated more than an interval ahead means the clock was wrong when it was written.
func (c Cache) Due(now time.Time) bool {
	age := now.Sub(c.CheckedAt)
	return age >= CheckInterval || age <= -CheckInterval
}

// Notice is the one line an interface shows, or "" when no check has run, this
// version is current, or the version is not a release number.
func (c Cache) Notice(current string) string {
	if !IsNewer(c.Latest, current) {
		return ""
	}
	return fmt.Sprintf("Hostveil %s is available (this is %s). Run `hostveil update`.", c.Latest, current)
}

// IsNewer reports whether candidate is a strictly higher numeric version than
// current. It is false when either cannot be parsed (v3-dev, a distribution's
// build), so neither a notice nor an update recommends a downgrade.
func IsNewer(candidate, current string) bool {
	cand, okC := parseSemver(candidate)
	curr, okCur := parseSemver(current)
	if !okC || !okCur {
		return false
	}
	for i := 0; i < len(cand) || i < len(curr); i++ {
		var a, b int
		if i < len(cand) {
			a = cand[i]
		}
		if i < len(curr) {
			b = curr[i]
		}
		if a != b {
			return a > b
		}
	}
	return false
}

// parseSemver reads a dot-separated numeric version with an optional leading "v".
// It rejects development stamps ("v3-dev") and packager builds ("3.17.0-1").
func parseSemver(v string) ([]int, bool) {
	v = strings.TrimPrefix(v, "v")
	if v == "" || !strings.Contains(v, ".") {
		return nil, false
	}
	parts := strings.Split(v, ".")
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil, false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return nil, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		nums[i] = n
	}
	return nums, true
}

// CheckInBackground refreshes the cache and returns immediately. The result is
// shown by whatever reads the cache next. A failure is not reported, because a
// host with no route to GitHub has no problem to fix.
func CheckInBackground(ctx context.Context, c Client, dir string, now time.Time) {
	if LoadCache(dir).Due(now) {
		go func() {
			// A panic here must not end the command that started the check.
			defer func() { _ = recover() }()
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), checkTimeout)
			defer cancel()
			rel, err := Latest(ctx, c)
			if err != nil {
				return
			}
			SaveCache(dir, Cache{CheckedAt: now, Latest: rel.Version})
		}()
	}
}
