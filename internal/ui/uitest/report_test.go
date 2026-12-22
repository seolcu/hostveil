package uitest

import (
	"testing"

	"github.com/seolcu/hostveil/internal/model"
)

// A domain missing from the fixture would show as N/A with no reason in both
// published screenshots.
func TestPublishedReportAccountsForEveryDomain(t *testing.T) {
	rep := PublishedReport()

	scored := map[model.Source]model.ScoreAxis{}
	for _, ax := range rep.Score.Axes {
		scored[ax.Source] = ax
	}
	explained := map[model.Source]model.DomainResult{}
	for _, d := range rep.Domains {
		explained[d.Source] = d
	}

	for _, src := range model.AllSources() {
		ax, ok := scored[src]
		if !ok {
			t.Errorf("%s has no axis in the published report", src)
			continue
		}
		if ax.Applicable {
			continue
		}
		d, ok := explained[src]
		if !ok {
			t.Errorf("%s renders N/A in both published screenshots with no DomainResult to explain it", src)
			continue
		}
		if d.Reason == "" {
			t.Errorf("%s did not run and carries no reason", src)
		}
	}
}

// An exception left behind after a domain is renamed would do nothing, and its
// notice would vanish from the screenshots.
func TestPublishedReportHasNoDomainsHostveilDoesNotHave(t *testing.T) {
	known := map[model.Source]bool{}
	for _, src := range model.AllSources() {
		known[src] = true
	}
	for _, d := range PublishedReport().Domains {
		if !known[d.Source] {
			t.Errorf("the published report explains %q, which is not a domain", d.Source)
		}
	}
}
