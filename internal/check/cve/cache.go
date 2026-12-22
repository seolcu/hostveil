package cve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/seolcu/hostveil/internal/platform"
)

// resultCache keeps Trivy's JSON report for one scan target on disk, so the next
// scan of an unchanged target is a file read.
//
// A key hashes everything the report depends on: the target's content (an image
// ID, or the digest of the host's package databases), the Trivy release, the
// vulnerability database's UpdatedAt stamp and the scan arguments. The database
// is refreshed on every scan, so a cached report never outlives it. Only a report
// that parsed is stored, and an unreadable entry is a miss.
type resultCache struct {
	store Store // nil disables the cache

	once sync.Once
	db   string // vulnerability database identity; "" disables the cache
	warm error  // warmCache's result, shared with scanAll
}

// Store is where reports are kept between scans. internal/resultcache implements
// it in Hostveil's state directory.
type Store interface {
	Get(key string) ([]byte, bool)
	Put(key string, data []byte)
	Prune()
}

// cacheFormat is part of every key. Bump it when the stored bytes or the way a
// key is built changes.
const cacheFormat = "3"

// prepare refreshes the database and records its identity, once per scan and
// before the first target, so the identity describes the database the scans use.
func (c *resultCache) prepare(ctx context.Context, r platform.CommandRunner) {
	c.once.Do(func() {
		c.warm = warmCache(ctx, r)
		if c.store != nil {
			c.db = dbIdentity(ctx, r)
		}
	})
}

// warmed reports whether the database download succeeded.
func (c *resultCache) warmed(ctx context.Context, r platform.CommandRunner) bool {
	c.prepare(ctx, r)
	return c.warm == nil
}

func (c *resultCache) enabled() bool { return c != nil && c.store != nil && c.db != "" }

func (c *resultCache) key(kind, subject string, args []string) string {
	h := sha256.New()
	for _, part := range append([]string{cacheFormat, kind, subject, c.db}, args...) {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *resultCache) get(key string) ([]byte, bool) {
	if !c.enabled() {
		return nil, false
	}
	data, ok := c.store.Get(key)
	if !ok || !json.Valid(data) {
		return nil, false
	}
	return data, true
}

// put stores a report, reduced by compactReport.
func (c *resultCache) put(key string, data []byte) {
	if !c.enabled() {
		return
	}
	compact, err := compactReport(data)
	if err != nil {
		return
	}
	c.store.Put(key, compact)
}

func (c *resultCache) prune() {
	if c != nil && c.store != nil {
		c.store.Prune()
	}
}

// compactReport keeps the fields trivyReport declares. Trivy's full report
// carries every advisory's text and can exceed 100 MB, which is slower to read
// back than the scan it replaces.
func compactReport(data []byte) ([]byte, error) {
	var r trivyReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// dbIdentity names the vulnerability database Trivy will scan with. "" turns the
// cache off for this scan.
func dbIdentity(ctx context.Context, r platform.CommandRunner) string {
	out, err := r.Run(ctx, "trivy", "version", "--format", "json")
	if err != nil {
		return ""
	}
	var v struct {
		Version         string
		VulnerabilityDB *struct {
			Version   int
			UpdatedAt string
		}
		JavaDB *struct {
			UpdatedAt string
		}
	}
	if json.Unmarshal(out, &v) != nil || v.VulnerabilityDB == nil || v.VulnerabilityDB.UpdatedAt == "" {
		return ""
	}
	parts := []string{v.Version, strconv.Itoa(v.VulnerabilityDB.Version), v.VulnerabilityDB.UpdatedAt}
	if v.JavaDB != nil {
		parts = append(parts, v.JavaDB.UpdatedAt)
	}
	return strings.Join(parts, "|")
}

// imageID returns the local image's ID, or "" when docker does not have it.
// Trivy would then fetch it from a registry, where a tag can move, so that scan
// is not cached.
func imageID(ctx context.Context, r platform.CommandRunner, image string) string {
	out, err := r.Run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", image)
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(out))
	if !strings.HasPrefix(id, "sha256:") || strings.ContainsAny(id, " \n") {
		return ""
	}
	return id
}

// hostPackageDBs are the files a package manager rewrites on any change, plus
// os-release for the distribution version. Missing files are skipped.
var hostPackageDBs = []string{
	"/etc/os-release",
	"/var/lib/dpkg/status",
	"/var/lib/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/lib/apk/db/installed",
}

// hostDigest hashes the files that exist. It is "" when only os-release does,
// because then nothing identifies the installed packages.
func hostDigest(paths []string) string {
	h := sha256.New()
	found := 0
	for _, p := range paths {
		f, err := os.Open(p) //nolint:gosec // G304: p is one of hostPackageDBs, a fixed list of system paths
		if err != nil {
			continue
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return ""
		}
		if !strings.HasSuffix(p, "os-release") {
			found++
		}
	}
	if found == 0 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
