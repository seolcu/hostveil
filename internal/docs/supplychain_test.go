package docs

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A reader who believes a supply-chain claim stops checking, so each one is held
// to the pipeline: a page that says SBOM needs .goreleaser.yaml to produce one,
// and one that says provenance needs release.yml to mint it.
func TestEveryPublishedSupplyChainClaimMatchesTheReleasePipeline(t *testing.T) {
	goreleaser := readRepoFile(t, ".goreleaser.yaml")
	release := readRepoFile(t, filepath.Join(".github", "workflows", "release.yml"))

	for _, page := range supplyChainPages() {
		body := readRepoFile(t, page)
		if strings.Contains(strings.ToLower(body), "sbom") && !strings.Contains(goreleaser, "sboms:") {
			t.Errorf("%s promises an SBOM and .goreleaser.yaml has no sboms: block", page)
		}
		if !mentionsProvenance(body) {
			continue
		}
		if !strings.Contains(release, "attest-build-provenance") {
			t.Errorf("%s promises build provenance and release.yml never mints an attestation", page)
		}
		if !strings.Contains(release, "attestations: write") {
			t.Errorf("%s promises build provenance and release.yml lacks the attestations: write "+
				"permission, so the step cannot sign anything", page)
		}
	}
}

// A failed verification reads as a tampered download, so a wrong --repo here
// would look like a compromise.
func TestEveryVerifyCommandNamesThisRepository(t *testing.T) {
	mod := readRepoFile(t, "go.mod")
	m := regexp.MustCompile(`(?m)^module\s+github\.com/(\S+)\s*$`).FindStringSubmatch(mod)
	if m == nil {
		t.Fatal("could not read the module path out of go.mod")
	}
	repo := m[1]

	verify := regexp.MustCompile(`gh attestation verify\s+\S+\s+--repo\s+([^\s<]+)`)
	var checked int
	for _, page := range append(supplyChainPages(), "README.md", "README.ko.md") {
		for _, hit := range verify.FindAllStringSubmatch(readRepoFile(t, page), -1) {
			checked++
			if hit[1] != repo {
				t.Errorf("%s tells the reader to verify against --repo %s; this repository is %s. "+
					"A failed verification reads as a tampered download.", page, hit[1], repo)
			}
		}
	}
	if checked == 0 {
		t.Errorf("no `gh attestation verify` command is published anywhere. Every release ships "+
			"a signed attestation and %d pages describe the supply chain; if none of them says "+
			"how to check it, the attestation is doing nothing for a reader.", len(supplyChainPages()))
	}
}

// supplyChainPages are the pages that make a claim about how releases are built.
func supplyChainPages() []string {
	var out []string
	for _, lang := range []string{"en", "ko"} {
		for _, slug := range []string{"installation", "cli"} {
			out = append(out, filepath.Join("cmd", "sitegen", "content", lang, "docs", slug+".html"))
		}
		out = append(out, filepath.Join("cmd", "sitegen", "content", lang, "index.html"))
	}
	return out
}

func mentionsProvenance(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "provenance") || strings.Contains(low, "프로버넌스")
}
