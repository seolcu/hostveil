package compose

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A compose file can hold several YAML documents. The editor reads the first,
// so an edit must keep the others or refuse.
func TestEditingAMultiDocumentFileKeepsTheOtherDocuments(t *testing.T) {
	const second = "services:\n  db:\n    image: postgres\n"
	for name, first := range map[string]string{
		"block": "services:\n  web:\n    image: nginx\n",
		"flow":  "services:\n  web: {image: nginx}\n",
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Load([]byte(first + "---\n" + second))
			if err != nil {
				return
			}
			if err := d.AddSecurityOpt("web", "no-new-privileges:true"); err != nil {
				return
			}
			out, err := d.Bytes()
			if err != nil {
				return
			}
			if !strings.Contains(string(out), second) {
				t.Errorf("the second document was dropped:\n%s", out)
			}
		})
	}
}

// An edit that reports success must be in the output.
func TestAnEditThatSucceedsIsInTheOutput(t *testing.T) {
	for name, src := range map[string]string{
		"empty key":     "services:\n  web:\n    image: nginx\n    security_opt:\n    restart: always\n",
		"aliased list":  "x-opts: &o [\"apparmor:foo\"]\nservices:\n  web:\n    image: nginx\n    security_opt: *o\n",
		"aliased entry": "x-web: &w\n  image: nginx\nservices:\n  web: *w\n",
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Load([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			if err := d.AddSecurityOpt("web", "no-new-privileges:true"); err != nil {
				return
			}
			out, err := d.Bytes()
			if err != nil {
				return
			}
			if !strings.Contains(string(out), "no-new-privileges:true") {
				t.Errorf("AddSecurityOpt succeeded and wrote nothing:\n%s", out)
			}
		})
	}
}

// Compose accepts a single string where it accepts a list.
func TestReadOnlyRootfsKeepsASingleStringTmpfs(t *testing.T) {
	d, err := Load([]byte("services:\n  web:\n    image: nginx\n    tmpfs: /run\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetReadOnlyRootfs("web", []string{"/tmp"}); err != nil {
		t.Fatal(err)
	}
	out, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"read_only: true", "- /run", "- /tmp"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("%q is missing:\n%s", want, out)
		}
	}
}

// A flow-style service forces the re-encode, and yaml.v3 writes this folded
// scalar back without its leading blank line.
func TestReencodingNeverChangesAnotherServicesValue(t *testing.T) {
	src := "services:\n  web: {image: nginx}\n  db:\n    command: >2-\n\n        run\n"
	d, err := Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AddSecurityOpt("web", "no-new-privileges:true"); err != nil {
		t.Fatal(err)
	}
	out, err := d.Bytes()
	if err != nil {
		return // refusing keeps the file as it was
	}
	var before, after struct {
		Services map[string]struct{ Command string }
	}
	if err := yaml.Unmarshal([]byte(src), &before); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(out, &after); err != nil {
		t.Fatal(err)
	}
	if got, want := after.Services["db"].Command, before.Services["db"].Command; got != want {
		t.Errorf("db command = %q, want %q\n%s", got, want, out)
	}
}

// Re-encoding an anchored empty null key turns it into an empty string key,
// which changes the key tag even when duplicate keys prevent decoding into Go
// values.
func TestReencodingRefusesTagChangeBehindDuplicateKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		edit bool
	}{
		"unmodified anchored null key": {
			src: "&0000000:\n a:\n a:",
		},
		"flow edit alongside anchored null key": {
			src:  "services:\n  a: {image: x}\n&0000000:\n  a:\n  a:\n",
			edit: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Load([]byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			if tc.edit {
				if err := d.AddSecurityOpt("a", "no-new-privileges:true"); err != nil {
					t.Fatal(err)
				}
			}
			out, err := d.Bytes()
			if err == nil {
				t.Fatalf("Bytes() succeeded and rewrote anchored null key:\n%s", out)
			}
		})
	}
}

// Non-sequence fields and non-mapping services must be rejected before mutating
// their YAML AST nodes, or a MappingNode can end up with an odd number of child
// nodes and panic inside yaml.v3.
func TestEditorsRejectUnexpectedNodeKinds(t *testing.T) {
	t.Run("mapping security_opt", func(t *testing.T) {
		d := loadOrFail(t, "services:\n a:\n  security_opt:\n   0:")
		if err := d.AddSecurityOpt("a", "no-new-privileges:true"); err == nil {
			t.Fatal("AddSecurityOpt accepted a mapping security_opt")
		}
		if _, err := d.Bytes(); err != nil {
			t.Fatalf("Bytes after rejected edit: %v", err)
		}
	})

	t.Run("mapping tmpfs", func(t *testing.T) {
		const src = "services:\n  a:\n    image: x\n    tmpfs:\n      /tmp: size=10m\n"
		d := loadOrFail(t, src)
		if err := d.SetReadOnlyRootfs("a", []string{"/tmp"}); err == nil {
			t.Fatal("SetReadOnlyRootfs accepted a mapping tmpfs")
		}
		out, err := d.Bytes()
		if err != nil {
			t.Fatalf("Bytes after rejected edit: %v", err)
		}
		if strings.Contains(string(out), "read_only") {
			t.Fatalf("failed SetReadOnlyRootfs mutated read_only:\n%s", out)
		}
	})

	t.Run("mapping ports", func(t *testing.T) {
		d := loadOrFail(t, "services:\n  a:\n    ports:\n      \"80:80\": x\n")
		if err := d.BindPortLoopback("a", "80"); err == nil {
			t.Fatal("BindPortLoopback accepted a mapping ports")
		}
	})

	t.Run("mapping volumes", func(t *testing.T) {
		d := loadOrFail(t, "services:\n  a:\n    volumes:\n      /etc:/e: x\n")
		if err := d.SetVolumeReadOnly("a", "/etc"); err == nil {
			t.Fatal("SetVolumeReadOnly accepted a mapping volumes")
		}
	})

	for name, src := range map[string]string{
		"sequence service": "services:\n  a: [privileged, x]\n",
		"null service":     "services:\n  a:\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := loadOrFail(t, src)
			if err := d.SetScalar("a", "restart", "unless-stopped"); err == nil {
				t.Error("SetScalar accepted a non-mapping service")
			}
			if err := d.AddSecurityOpt("a", "no-new-privileges:true"); err == nil {
				t.Error("AddSecurityOpt accepted a non-mapping service")
			}
			if err := d.RemoveKey("a", "privileged"); err == nil {
				t.Error("RemoveKey accepted a non-mapping service")
			}
			if err := d.SetReadOnlyRootfs("a", []string{"/tmp"}); err == nil {
				t.Error("SetReadOnlyRootfs accepted a non-mapping service")
			}
		})
	}
}

// Mutating a node whose anchor is referenced by an alias would silently change
// every alias target as well.
func TestEditorsRefuseAliasedAnchors(t *testing.T) {
	cases := []struct {
		name string
		src  string
		edit func(*Doc) error
	}{
		{
			name: "anchored service",
			src:  "services:\n  a: &s\n    image: x\n  b: *s\n",
			edit: func(d *Doc) error { return d.AddSecurityOpt("a", "no-new-privileges:true") },
		},
		{
			name: "anchored list add",
			src:  "services:\n  a:\n    image: x\n    security_opt: &o\n      - foo\n  b:\n    image: y\n    security_opt: *o\n",
			edit: func(d *Doc) error { return d.AddSecurityOpt("a", "no-new-privileges:true") },
		},
		{
			name: "anchored list remove",
			src:  "services:\n  a:\n    image: x\n    security_opt: &o\n      - foo\n      - seccomp:unconfined\n  b:\n    image: y\n    security_opt: *o\n",
			edit: func(d *Doc) error { return d.RemoveSecurityOpt("a", "seccomp:unconfined") },
		},
		{
			name: "anchored port entry",
			src:  "services:\n  a:\n    ports:\n      - &p \"80:80\"\n  b:\n    ports:\n      - *p\n",
			edit: func(d *Doc) error { return d.BindPortLoopback("a", "80") },
		},
		{
			name: "anchored volume entry",
			src:  "services:\n  a:\n    volumes:\n      - &v /etc:/e\n  b:\n    volumes:\n      - *v\n",
			edit: func(d *Doc) error { return d.SetVolumeReadOnly("a", "/etc") },
		},
		{
			name: "remove key shadowing earlier anchor",
			src:  "x: &p false\nservices:\n  a:\n    privileged: &p true\n  b:\n    privileged: *p\n",
			edit: func(d *Doc) error { return d.RemoveKey("a", "privileged") },
		},
		{
			name: "remove key with anchored key node",
			src:  "services:\n  a:\n    &k privileged: true\n  b:\n    other: *k\n",
			edit: func(d *Doc) error { return d.RemoveKey("a", "privileged") },
		},
		{
			name: "remove key with nested anchored descendant",
			src:  "services:\n  a:\n    deploy:\n      nested: &n 1\n  b:\n    other: *n\n",
			edit: func(d *Doc) error { return d.RemoveKey("a", "deploy") },
		},
		{
			name: "remove seq item shadowing earlier anchor",
			src:  "x: &v /other:/other\nservices:\n  a:\n    volumes:\n      - &v /var/run/docker.sock:/var/run/docker.sock\n      - /tmp:/tmp\n  b:\n    volumes:\n      - *v\n",
			edit: func(d *Doc) error { return d.RemoveVolume("a", "/var/run/docker.sock") },
		},
		{
			name: "remove seq item with anchored entry",
			src:  "services:\n  a:\n    volumes:\n      - &sock /var/run/docker.sock:/var/run/docker.sock\n      - /tmp:/tmp\n  b:\n    volumes:\n      - *sock\n",
			edit: func(d *Doc) error { return d.RemoveVolume("a", "/var/run/docker.sock") },
		},
		{
			name: "remove sole seq item with nested anchored descendant",
			src:  "services:\n  a:\n    volumes:\n      - type: bind\n        source: &src /var/run/docker.sock\n        target: /var/run/docker.sock\n  b:\n    other: *src\n",
			edit: func(d *Doc) error { return d.RemoveVolume("a", "/var/run/docker.sock") },
		},
		{
			name: "set scalar replacing nested anchored descendant",
			src:  "services:\n  a:\n    restart:\n      nested: &r always\n  b:\n    restart: *r\n",
			edit: func(d *Doc) error { return d.SetScalar("a", "restart", "unless-stopped") },
		},
		{
			name: "bind port replacing anchored host_ip",
			src:  "x: &ip 127.0.0.1\nservices:\n  a:\n    ports:\n      - published: \"80\"\n        target: 80\n        host_ip: &ip 0.0.0.0\n  b:\n    other: *ip\n",
			edit: func(d *Doc) error { return d.BindPortLoopback("a", "80") },
		},
		{
			name: "set volume read-only replacing anchored read_only",
			src:  "x: &ro true\nservices:\n  a:\n    volumes:\n      - type: bind\n        source: /etc\n        target: /e\n        read_only: &ro false\n  b:\n    other: *ro\n",
			edit: func(d *Doc) error { return d.SetVolumeReadOnly("a", "/etc") },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := loadOrFail(t, tc.src)
			err := tc.edit(d)
			if err == nil {
				t.Fatalf("expected error editing aliased anchor")
			}
			if !strings.Contains(err.Error(), "shared through a YAML anchor") {
				t.Fatalf("error = %q, want anchorError", err)
			}
			out, err := d.Bytes()
			if err != nil {
				t.Fatalf("Bytes after rejected edit: %v", err)
			}
			assertOnlyServiceChanged(t, "a", []byte(tc.src), out)
		})
	}
}

// assertOnlyServiceChanged decodes both files and compares them with the named
// service taken out. Input that does not decode has nothing to compare.
func assertOnlyServiceChanged(t *testing.T, service string, before, after []byte) {
	t.Helper()
	rest := func(src []byte) (map[string]any, error) {
		var m map[string]any
		if err := yaml.Unmarshal(src, &m); err != nil {
			return nil, err
		}
		// A mapping with a non-string key decodes as map[any]any.
		switch svcs := m["services"].(type) {
		case map[string]any:
			delete(svcs, service)
		case map[any]any:
			delete(svcs, service)
		}
		return m, nil
	}
	want, err := rest(before)
	if err != nil {
		return
	}
	got, err := rest(after)
	if err != nil {
		t.Fatalf("the edited file does not decode: %v\n%s", err, after)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the edit changed something outside service %s:\n got %#v\nwant %#v\n%s", service, got, want, after)
	}
}
