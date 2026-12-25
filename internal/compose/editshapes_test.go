package compose

import (
	"strings"
	"testing"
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
