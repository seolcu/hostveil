package triage

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
)

// AttackChain groups multiple indicators that share an actor (source IP),
// compromised account, or container into one cross-artifact narrative.
type AttackChain struct {
	EntityType string    `json:"entity_type"` // "ip", "account", "container"
	Entity     string    `json:"entity"`
	MaxVerdict Verdict   `json:"max_verdict"`
	Indicators []string  `json:"indicators"`
	MITRE      []string  `json:"mitre,omitempty"`
	First      time.Time `json:"first,omitempty"`
	Last       time.Time `json:"last,omitempty"`
	Summary    string    `json:"summary"`
}

var (
	ipv4Re      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	homeUserRe  = regexp.MustCompile(`/home/([A-Za-z0-9_.-]+)/`)
	containerRe = regexp.MustCompile(`^Container ([A-Za-z0-9_.-]+)\b`)
)

// correlate links indicators that share a source IP, non-root account, or
// container name across artifacts, surfacing multi-stage attack chains.
func (an *analysis) correlate() {
	knownUsers := map[string]bool{}
	if _, passwd, ok := an.b.one("passwd"); ok {
		for _, l := range lines(passwd) {
			f := strings.Split(l, ":")
			if len(f) >= 7 && f[0] != "" && f[0] != "root" && f[0] != "nobody" {
				knownUsers[f[0]] = true
			}
		}
	}

	type bucket struct {
		entityType string
		entity     string
		maxVerdict Verdict
		ids        map[string]bool
		mitre      map[string]bool
		first      time.Time
		last       time.Time
		count      int
	}
	buckets := map[string]*bucket{}
	touch := func(etype, entity string, in Indicator) {
		key := etype + ":" + entity
		bk := buckets[key]
		if bk == nil {
			bk = &bucket{
				entityType: etype,
				entity:     entity,
				maxVerdict: in.Verdict,
				ids:        map[string]bool{},
				mitre:      map[string]bool{},
			}
			buckets[key] = bk
		}
		if in.Verdict.rank() < bk.maxVerdict.rank() {
			bk.maxVerdict = in.Verdict
		}
		bk.ids[in.ID] = true
		for _, m := range in.MITRE {
			bk.mitre[m] = true
		}
		if !in.First.IsZero() && (bk.first.IsZero() || in.First.Before(bk.first)) {
			bk.first = in.First
		}
		if !in.Last.IsZero() && in.Last.After(bk.last) {
			bk.last = in.Last
		}
		bk.count++
	}

	for _, in := range an.res.Indicators {
		// Gather searchable text from detail and evidence snippets.
		var sb strings.Builder
		sb.WriteString(in.Detail)
		for _, ev := range in.Evidence {
			sb.WriteByte('\n')
			sb.WriteString(ev.Text)
		}
		blob := sb.String()

		// 1. Source IPs (skip loopback and wildcard 0.0.0.0)
		seenIP := map[string]bool{}
		for _, cand := range ipv4Re.FindAllString(blob, -1) {
			ip := net.ParseIP(cand)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || seenIP[cand] {
				continue
			}
			seenIP[cand] = true
			touch("ip", cand, in)
		}

		// 2. Accounts (from /home/<user>/ paths, web-server account indicators, or explicit mentions)
		seenUser := map[string]bool{}
		for _, m := range homeUserRe.FindAllStringSubmatch(blob, -1) {
			if knownUsers[m[1]] && !seenUser[m[1]] {
				seenUser[m[1]] = true
				touch("account", m[1], in)
			}
		}
		for u := range knownUsers {
			if seenUser[u] {
				continue
			}
			// Match whole-token account mentions in Detail (e.g. "as alice", "Account www-data", "www-data executed").
			if containsWord(in.Detail, u) {
				seenUser[u] = true
				touch("account", u, in)
			}
		}

		// 3. Containers
		if m := containerRe.FindStringSubmatch(in.Detail); m != nil {
			touch("container", m[1], in)
		}
	}

	for _, bk := range buckets {
		// Require at least 2 distinct indicator types so a single isolated
		// alert is never duplicated as a "chain".
		if len(bk.ids) < 2 {
			continue
		}
		// Skip pure attempt-only chains unless they span multiple tactics.
		if bk.maxVerdict == Attempt && len(bk.mitre) < 2 {
			continue
		}
		ids := sortedKeys(bk.ids)
		mitres := sortedKeys(bk.mitre)
		summary := fmt.Sprintf("%s %s appears across %d distinct indicators (%s)",
			bk.entityType, bk.entity, len(ids), strings.Join(ids, ", "))
		if len(mitres) > 0 {
			summary += fmt.Sprintf(" covering MITRE ATT&CK %s.", strings.Join(mitres, ", "))
		} else {
			summary += "."
		}
		an.res.Chains = append(an.res.Chains, AttackChain{
			EntityType: bk.entityType,
			Entity:     bk.entity,
			MaxVerdict: bk.maxVerdict,
			Indicators: ids,
			MITRE:      mitres,
			First:      bk.first,
			Last:       bk.last,
			Summary:    summary,
		})
	}

	sort.SliceStable(an.res.Chains, func(i, j int) bool {
		if an.res.Chains[i].MaxVerdict.rank() != an.res.Chains[j].MaxVerdict.rank() {
			return an.res.Chains[i].MaxVerdict.rank() < an.res.Chains[j].MaxVerdict.rank()
		}
		if len(an.res.Chains[i].Indicators) != len(an.res.Chains[j].Indicators) {
			return len(an.res.Chains[i].Indicators) > len(an.res.Chains[j].Indicators)
		}
		if an.res.Chains[i].EntityType != an.res.Chains[j].EntityType {
			return an.res.Chains[i].EntityType < an.res.Chains[j].EntityType
		}
		return an.res.Chains[i].Entity < an.res.Chains[j].Entity
	})
}

func containsWord(s, word string) bool {
	if word == "" {
		return false
	}
	idx := 0
	for {
		pos := strings.Index(s[idx:], word)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(word)
		leftOK := start == 0 || !isIdentByte(s[start-1])
		rightOK := end == len(s) || !isIdentByte(s[end])
		// Avoid matching URL schemes such as "http://" as the Arch web user "http".
		if rightOK && strings.HasPrefix(s[end:], "://") {
			rightOK = false
		}
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
