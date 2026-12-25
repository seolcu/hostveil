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
