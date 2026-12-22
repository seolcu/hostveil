package fix_test

import (
	"strings"
	"testing"

	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/fix/fixtest"
	"github.com/seolcu/hostveil/internal/model"
)

// recommendedFirst names the alternative each Review fix must lead with.
// `fix --all --review` applies index 0 without asking.
var recommendedFirst = map[string]struct{ label, why string }{
	"ssh.rootlogin": {
		label: "prohibit-password",
		why:   "keeps key-based root access working; the alternative locks root out entirely and needs another sudo user in place first",
	},
	"compose.ds010": {
		label: "1g",
		why:   "the warning on every alternative says to start generous and tighten later, so the recommendation cannot be the smallest value",
	},
	"cve.outdated-image": {
		label: "recreate",
		why:   "the alternative downloads the image and changes nothing that is running, so it does not remediate the finding on its own",
	},
	"agent.exec-unrestricted": {
		label: "deny",
		why:   "the rule table's first safe value; ask is the same door with a prompt on it",
	},
	"accounts.uid0": {
		label: "Lock and expire",
		why:   "locking keeps the evidence and can be reversed with usermod; deleting the account cannot be undone and orphans its files",
	},
	"dockerd.no-new-privileges": {
		label: "restart Docker now",
		why:   "the alternative writes the file and changes nothing until an unscheduled restart, so the finding stands",
	},
	"dockerd.userns-remap": {
		label: "restart Docker now",
		why:   "same as dockerd.no-new-privileges; the warning on both says what the restart costs",
	},
	"dockerd.api-tls-unverified": {
		label: "tlsverify",
		why:   "it keeps the remote channel the operator built and adds the authentication it was missing; removing the endpoint is the fallback",
	},
	"proxy.traefik-api-insecure": {
		label: "recreate",
		why:   "the alternative edits the file and leaves the dashboard open until an unscheduled recreate",
	},
	"compose.ds009": {
		label: "1000:1000",
		why:   "an image built to run without root is far more often built for the first regular user than for nobody",
	},
	"proxy.no-scan-jail": {
		label: "fail2ban's own default",
		why:   "an unattended batch applying this should not also be the one picking the longer, harder-to-notice-and-undo ban",
	},
}

const sysctlRecommendedWhy = "the drop-in is file-backed, so it leaves a checkpoint and survives a reboot; `sysctl -w` does neither. " +
	"register.go argues that neither dominates for a person, and it is right, but a batch is not a person, and only one of the two can be undone."

func TestTheFirstAlternativeIsTheRecommendedOne(t *testing.T) {
	r := fix.Default()
	var checked int
	for _, id := range r.Patterns() {
		f := fixtest.Finding(id)
		fx, ok, err := r.Build(f)
		if err != nil || !ok {
			continue // builders that decline on a synthetic finding are covered elsewhere
		}
		if fx.EffectiveKind() != model.RemediationReview || len(fx.Actions) < 2 {
			continue // nothing to choose between
		}
		checked++

		want, named := recommendedFirst[id]
		if strings.HasPrefix(id, "sysctl.") {
			want, named = struct{ label, why string }{"permanently", sysctlRecommendedWhy}, true
		}
		if !named {
			t.Errorf("%s offers %d alternatives and none of them is written down as the recommendation; "+
				"`fix --all --review` applies the first without asking, so somebody has to have decided which that is",
				id, len(fx.Actions))
			continue
		}
		if got := fx.Actions[0].Label; !strings.Contains(got, want.label) {
			t.Errorf("%s recommends %q; the recommendation is the one containing %q, because %s",
				id, got, want.label, want.why)
		}
	}
	if checked == 0 {
		t.Fatal("no multi-alternative fix was reached; the walk is not building anything")
	}
}

func TestNoRecommendationNamesAFixThatIsGone(t *testing.T) {
	r := fix.Default()
	for id := range recommendedFirst {
		if !r.Has(id) {
			t.Errorf("%s is named as a recommendation and is no longer registered", id)
		}
	}
}
