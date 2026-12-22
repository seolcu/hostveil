package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type enum interface {
	~int
	String() string
}

// run checks one enum: names go out and come back, the integers older snapshots
// hold still come back, and nonsense is refused. legacyOrdinal says what an
// integer in an old snapshot means now.
func run[T enum](t *testing.T, kind string, values []T, legacyOrdinal func(int) (T, bool)) {
	t.Helper()
	t.Run(kind, func(t *testing.T) {
		if len(values) == 0 {
			t.Fatal("no values; the enum table is empty")
		}
		for _, v := range values {
			data, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal %v: %v", v, err)
			}

			if got, want := string(data), `"`+v.String()+`"`; got != want {
				t.Errorf("marshal %v = %s, want %s", v, got, want)
			}

			var back T
			if err := json.Unmarshal(data, &back); err != nil {
				t.Fatalf("unmarshal %s: %v", data, err)
			}
			if back != v {
				t.Errorf("%s round-tripped to %v", data, back)
			}
		}

		// The integer form older snapshots hold. If it stopped resolving, the
		// host would appear to have no history.
		for n := 0; n < 8; n++ {
			want, valid := legacyOrdinal(n)
			var got T
			err := json.Unmarshal([]byte(fmt.Sprint(n)), &got)
			if !valid {
				if err == nil {
					t.Errorf("legacy ordinal %d was accepted as a %s", n, kind)
				}
				continue
			}
			if err != nil {
				t.Fatalf("unmarshal legacy %d: %v", n, err)
			}
			if got != want {
				t.Errorf("legacy %d read back as %v, want %v", n, got, want)
			}
		}

		for _, bad := range []string{`"nonsense"`, `9999`, `true`} {
			if err := json.Unmarshal([]byte(bad), new(T)); err == nil {
				t.Errorf("unmarshal %s was accepted; an unknown %s must be an error", bad, kind)
			}
		}
	})
}

// identityOrdinal is for the enums whose numbering never moved.
func identityOrdinal[T ~int](values []T) func(int) (T, bool) {
	return func(n int) (T, bool) {
		for _, v := range values {
			if int(v) == n {
				return v, true
			}
		}
		var zero T
		return zero, false
	}
}

func TestEnumsMarshalAsNamesAndReadBothForms(t *testing.T) {
	run(t, "severity", AllSeverities(), func(n int) (Severity, bool) {
		s, ok := legacySeverityOrdinals[n]
		return s, ok
	})
	sources := append(AllSources(), SourceUnset)
	run(t, "source", sources, identityOrdinal(sources))
	run(t, "remediation", AllRemediationKinds(), identityOrdinal(AllRemediationKinds()))
	run(t, "scan state", AllScanStates(), identityOrdinal(AllScanStates()))
}

// legacySnapshot is a report written before enums had names. It is a literal,
// because a fixture built from the current tables would move with them.
const legacySnapshot = `{
  "findings": [
    {"id": "ssh.rootlogin", "title": "SSH permits root login with a password",
     "severity": 1, "source": 2, "remediation": 2},
    {"id": "cve.outdated-image", "title": "Image ships known vulnerabilities",
     "severity": 0, "source": 5, "remediation": 4}
  ],
  "score": {"overall": 38, "applicable": true},
  "domains": [
    {"source": 2, "state": 2, "finding_count": 1},
    {"source": 5, "state": 4, "reason": "trivy could not read one image", "finding_count": 1},
    {"source": 10, "state": 3, "reason": "no sysctl"}
  ]
}`

// If the integers stopped resolving, the next scan would report every finding
// on the host as new.
func TestAPreviousScanStillReads(t *testing.T) {
	var r Report
	if err := json.Unmarshal([]byte(legacySnapshot), &r); err != nil {
		t.Fatalf("a snapshot written by the previous release no longer reads: %v", err)
	}

	if len(r.Findings) != 2 {
		t.Fatalf("read %d findings, want 2", len(r.Findings))
	}
	for _, want := range []struct {
		id  string
		sev Severity
		src Source
		rem RemediationKind
	}{
		// Ordinal 0 was Critical and 1 was High; both are High now.
		{"ssh.rootlogin", SeverityHigh, SourceSSH, RemediationReview},
		{"cve.outdated-image", SeverityHigh, SourceCVE, RemediationUnavailable},
	} {
		var got Finding
		for _, f := range r.Findings {
			if f.ID == want.id {
				got = f
			}
		}
		if got.Severity != want.sev || got.Source != want.src || got.Remediation != want.rem {
			t.Errorf("%s read back as %v/%v/%v, want %v/%v/%v",
				want.id, got.Severity, got.Source, got.Remediation, want.sev, want.src, want.rem)
		}
	}

	// A misread state turns "could not look" into "found nothing".
	states := map[Source]ScanState{}
	for _, d := range r.Domains {
		states[d.Source] = d.State
	}
	for src, want := range map[Source]ScanState{
		SourceSSH: ScanDone, SourceCVE: ScanDegraded, SourceSysctl: ScanSkipped,
	} {
		if states[src] != want {
			t.Errorf("%v read back as %v, want %v", src, states[src], want)
		}
	}

	// It writes back the named form.
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"severity":"high"`, `"source":"ssh"`, `"remediation":"unavailable"`, `"state":"degraded"`} {
		if !strings.Contains(string(out), want) {
			t.Errorf("re-marshalled snapshot does not contain %s:\n%s", want, out)
		}
	}
}

// namedSnapshot uses the interim severity names exposed, weak and hardening.
// Builds from main wrote them, though no release did.
const namedSnapshot = `{
  "findings": [
    {"id": "ssh.rootlogin", "title": "SSH permits root login with a password",
     "severity": "exposed", "source": "ssh", "remediation": "review"},
    {"id": "compose.ds006", "title": "Container can gain privileges",
     "severity": "weak", "source": "compose", "remediation": "auto"},
    {"id": "sysctl.rp-filter", "title": "Reverse path filtering is off",
     "severity": "hardening", "source": "sysctl", "remediation": "review"}
  ],
  "score": {"overall": 41, "applicable": true},
  "domains": [{"source": "ssh", "state": "done", "finding_count": 1}]
}`

func TestASnapshotFromTheInterimNamesStillReads(t *testing.T) {
	var r Report
	if err := json.Unmarshal([]byte(namedSnapshot), &r); err != nil {
		t.Fatalf("a snapshot written under the previous level names no longer reads: %v", err)
	}
	if len(r.Findings) != 3 {
		t.Fatalf("read %d findings, want 3", len(r.Findings))
	}
	for _, want := range []struct {
		id  string
		sev Severity
	}{
		{"ssh.rootlogin", SeverityHigh},
		{"compose.ds006", SeverityMedium},
		{"sysctl.rp-filter", SeverityLow},
	} {
		var got Finding
		for _, f := range r.Findings {
			if f.ID == want.id {
				got = f
			}
		}
		if got.Severity != want.sev {
			t.Errorf("%s read back as %v, want %v", want.id, got.Severity, want.sev)
		}
	}

	if SeverityHigh >= SeverityMedium || SeverityMedium >= SeverityLow {
		t.Error("the levels no longer sort most-urgent-first")
	}
}

func TestEveryNameHostveilHasWrittenStillParses(t *testing.T) {
	for name, want := range map[string]Severity{
		"high": SeverityHigh, "medium": SeverityMedium, "low": SeverityLow,
		"exposed": SeverityHigh, "weak": SeverityMedium, "hardening": SeverityLow,
		"critical": SeverityHigh,
	} {
		got, ok := ParseSeverity(name)
		if !ok {
			t.Errorf("ParseSeverity(%q) failed, and Hostveil has written that name to disk", name)
			continue
		}
		if got != want {
			t.Errorf("ParseSeverity(%q) = %v, want %v", name, got, want)
		}
	}
}
