package triage

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// DiffChange is one forensic state difference between a baseline bundle and
// a later bundle from the same host.
type DiffChange struct {
	Category string  `json:"category"` // account, ssh-key, persistence, suid, socket, kernel-module, container, package, preload
	Action   string  `json:"action"`   // added, removed, modified
	Verdict  Verdict `json:"verdict"`  // compromise, suspicious, attempt (used as info/low)
	Subject  string  `json:"subject"`
	Detail   string  `json:"detail"`
	Before   string  `json:"before,omitempty"`
	After    string  `json:"after,omitempty"`
}

// DiffResult summarizes all baseline-vs-current forensic changes.
type DiffResult struct {
	BaselineHost string       `json:"baseline_host"`
	CurrentHost  string       `json:"current_host"`
	BaselineUTC  time.Time    `json:"baseline_utc"`
	CurrentUTC   time.Time    `json:"current_utc"`
	Changes      []DiffChange `json:"changes"`
}

// Counts returns how many diff changes carry each verdict.
func (d DiffResult) Counts() map[Verdict]int {
	out := map[Verdict]int{}
	for _, ch := range d.Changes {
		out[ch.Verdict]++
	}
	return out
}

// Diff compares two evidence bundles offline and reports state changes
// against the baseline: accounts, SSH keys, persistence files, setuid
// binaries, listening sockets, kernel modules, containers, and package
// verification findings.
func Diff(baselineDir, currentDir string) (*DiffResult, error) {
	base, err := openBundle(baselineDir)
	if err != nil {
		return nil, fmt.Errorf("baseline bundle: %w", err)
	}
	curr, err := openBundle(currentDir)
	if err != nil {
		return nil, fmt.Errorf("current bundle: %w", err)
	}

	res := &DiffResult{
		BaselineHost: base.m.Host,
		CurrentHost:  curr.m.Host,
		BaselineUTC:  base.m.StartedUTC,
		CurrentUTC:   curr.m.StartedUTC,
	}

	diffAccounts(base, curr, res)
	diffAuthorizedKeys(base, curr, res)
	diffArtifactSet(base, curr, "cron", "persistence", Suspicious, res)
	diffArtifactSet(base, curr, "unit", "persistence", Suspicious, res)
	diffArtifactSet(base, curr, "user-unit", "persistence", Suspicious, res)
	diffArtifactSet(base, curr, "sudoers", "persistence", Suspicious, res)
	diffArtifactSet(base, curr, "sshd-dropin", "persistence", Suspicious, res)
	diffArtifactSet(base, curr, "profile", "persistence", Suspicious, res)
	diffPreload(base, curr, res)
	diffSUID(base, curr, res)
	diffListeningSockets(base, curr, res)
	diffKernelModules(base, curr, res)
	diffContainers(base, curr, res)
	diffPackageVerify(base, curr, res)

	sort.SliceStable(res.Changes, func(i, j int) bool {
		if res.Changes[i].Verdict.rank() != res.Changes[j].Verdict.rank() {
			return res.Changes[i].Verdict.rank() < res.Changes[j].Verdict.rank()
		}
		if res.Changes[i].Category != res.Changes[j].Category {
			return res.Changes[i].Category < res.Changes[j].Category
		}
		return res.Changes[i].Subject < res.Changes[j].Subject
	})
	return res, nil
}

func diffAccounts(base, curr *bundle, res *DiffResult) {
	bAcc := parsePasswdMap(base)
	cAcc := parsePasswdMap(curr)
	for user, after := range cAcc {
		before, existed := bAcc[user]
		if !existed {
			v := Suspicious
			if after.uid == "0" {
				v = Compromise
			}
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "added",
				Verdict:  v,
				Subject:  user,
				Detail:   fmt.Sprintf("New account %s (uid=%s, shell=%s) did not exist in the baseline.", user, after.uid, after.shell),
				After:    after.raw,
			})
			continue
		}
		if before.uid != after.uid || before.shell != after.shell {
			v := Suspicious
			if after.uid == "0" && before.uid != "0" {
				v = Compromise
			}
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "modified",
				Verdict:  v,
				Subject:  user,
				Detail:   fmt.Sprintf("Account %s changed (uid %s -> %s, shell %s -> %s).", user, before.uid, after.uid, before.shell, after.shell),
				Before:   before.raw,
				After:    after.raw,
			})
		}
	}
	for user, before := range bAcc {
		if _, exists := cAcc[user]; !exists {
			res.Changes = append(res.Changes, DiffChange{
				Category: "account",
				Action:   "removed",
				Verdict:  Attempt,
				Subject:  user,
				Detail:   fmt.Sprintf("Account %s was removed since the baseline.", user),
				Before:   before.raw,
			})
		}
	}
}

type passwdEntry struct{ uid, shell, raw string }

func parsePasswdMap(b *bundle) map[string]passwdEntry {
	out := map[string]passwdEntry{}
	_, text, ok := b.one("passwd")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		out[f[0]] = passwdEntry{uid: f[2], shell: f[6], raw: l}
	}
	return out
}

func diffAuthorizedKeys(base, curr *bundle, res *DiffResult) {
	bKeys := collectKeyLines(base)
	cKeys := collectKeyLines(curr)
	for src, keys := range cKeys {
		prev := bKeys[src]
		for k := range keys {
			if !prev[k] {
				res.Changes = append(res.Changes, DiffChange{
					Category: "ssh-key",
					Action:   "added",
					Verdict:  Suspicious,
					Subject:  src,
					Detail:   fmt.Sprintf("A new SSH public key was added to %s since the baseline.", src),
					After:    oneLine(k),
				})
			}
		}
	}
	for src, prev := range bKeys {
		cur := cKeys[src]
		for k := range prev {
			if !cur[k] {
				res.Changes = append(res.Changes, DiffChange{
					Category: "ssh-key",
					Action:   "removed",
					Verdict:  Attempt,
					Subject:  src,
					Detail:   fmt.Sprintf("An SSH public key was removed from %s since the baseline.", src),
					Before:   oneLine(k),
				})
			}
		}
	}
}

func collectKeyLines(b *bundle) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, a := range b.all("authorized_keys") {
		m := map[string]bool{}
		for _, l := range lines(b.text(a)) {
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			m[t] = true
		}
		out[a.Source] = m
	}
	return out
}

func diffArtifactSet(base, curr *bundle, name, category string, verdict Verdict, res *DiffResult) {
	bMap := map[string]Artifact{}
	for _, a := range base.all(name) {
		bMap[a.Source] = a
	}
	cMap := map[string]Artifact{}
	for _, a := range curr.all(name) {
		cMap[a.Source] = a
	}
	for src, ca := range cMap {
		ba, existed := bMap[src]
		if !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: category,
				Action:   "added",
				Verdict:  verdict,
				Subject:  src,
				Detail:   fmt.Sprintf("%s file %s was added since the baseline.", name, src),
				After:    ca.SHA256,
			})
			continue
		}
		if ba.SHA256 != ca.SHA256 {
			res.Changes = append(res.Changes, DiffChange{
				Category: category,
				Action:   "modified",
				Verdict:  verdict,
				Subject:  src,
				Detail:   fmt.Sprintf("%s file %s changed since the baseline.", name, src),
				Before:   ba.SHA256,
				After:    ca.SHA256,
			})
		}
	}
}

func diffPreload(base, curr *bundle, res *DiffResult) {
	_, bText, _ := base.one("preload")
	_, cText, _ := curr.one("preload")
	bTrim, cTrim := strings.TrimSpace(bText), strings.TrimSpace(cText)
	if bTrim == cTrim || cTrim == "" {
		return
	}
	res.Changes = append(res.Changes, DiffChange{
		Category: "preload",
		Action:   "added",
		Verdict:  Compromise,
		Subject:  "/etc/ld.so.preload",
		Detail:   "/etc/ld.so.preload changed or appeared since the baseline.",
		Before:   bTrim,
		After:    cTrim,
	})
}

func diffSUID(base, curr *bundle, res *DiffResult) {
	bSet := parseFirstColSet(base, "suid", true)
	cSet := parseFirstColSet(curr, "suid", true)
	for p := range cSet {
		if !bSet[p] {
			res.Changes = append(res.Changes, DiffChange{
				Category: "suid",
				Action:   "added",
				Verdict:  Compromise,
				Subject:  p,
				Detail:   fmt.Sprintf("New setuid binary %s was not present in the baseline.", p),
				After:    p,
			})
		}
	}
}

func parseFirstColSet(b *bundle, name string, skipHeader bool) map[string]bool {
	out := map[string]bool{}
	_, text, ok := b.one(name)
	if !ok {
		return out
	}
	ls := lines(text)
	if skipHeader && len(ls) > 0 {
		ls = ls[1:]
	}
	for _, l := range ls {
		p, _, _ := strings.Cut(l, "\t")
		p = strings.TrimSpace(p)
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func diffListeningSockets(base, curr *bundle, res *DiffResult) {
	bSock := parseListeningSockets(base)
	cSock := parseListeningSockets(curr)
	for key, line := range cSock {
		if _, existed := bSock[key]; !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "socket",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  key,
				Detail:   fmt.Sprintf("New listening socket %s was not open in the baseline.", key),
				After:    oneLine(line),
			})
		}
	}
}

func parseListeningSockets(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("ss")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		if f[1] != "LISTEN" && f[1] != "UNCONN" {
			continue
		}
		key := f[0] + " " + f[4]
		out[key] = l
	}
	return out
}

func diffKernelModules(base, curr *bundle, res *DiffResult) {
	bMods := parseLsmod(base)
	cMods := parseLsmod(curr)
	for mod := range cMods {
		if !bMods[mod] {
			res.Changes = append(res.Changes, DiffChange{
				Category: "kernel-module",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  mod,
				Detail:   fmt.Sprintf("Kernel module %s was loaded after the baseline.", mod),
				After:    mod,
			})
		}
	}
}

func parseLsmod(b *bundle) map[string]bool {
	out := map[string]bool{}
	_, text, ok := b.one("lsmod")
	if !ok {
		return out
	}
	for i, l := range lines(text) {
		if i == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) > 0 {
			out[f[0]] = true
		}
	}
	return out
}

func diffContainers(base, curr *bundle, res *DiffResult) {
	bCon := parseContainerPS(base)
	cCon := parseContainerPS(curr)
	for name, img := range cCon {
		prevImg, existed := bCon[name]
		if !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "container",
				Action:   "added",
				Verdict:  Suspicious,
				Subject:  name,
				Detail:   fmt.Sprintf("Container %s (image %s) was not running in the baseline.", name, img),
				After:    img,
			})
			continue
		}
		if prevImg != img {
			res.Changes = append(res.Changes, DiffChange{
				Category: "container",
				Action:   "modified",
				Verdict:  Suspicious,
				Subject:  name,
				Detail:   fmt.Sprintf("Container %s image changed from %s to %s.", name, prevImg, img),
				Before:   prevImg,
				After:    img,
			})
		}
	}
}

func parseContainerPS(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("container-ps")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		f := strings.Split(l, "\t")
		if len(f) >= 3 {
			out[strings.TrimSpace(f[1])] = strings.TrimSpace(f[2])
		}
	}
	return out
}

func diffPackageVerify(base, curr *bundle, res *DiffResult) {
	bMod := parseModifiedBinaries(base)
	cMod := parseModifiedBinaries(curr)
	for p, line := range cMod {
		if _, existed := bMod[p]; !existed {
			res.Changes = append(res.Changes, DiffChange{
				Category: "package",
				Action:   "modified",
				Verdict:  Compromise,
				Subject:  p,
				Detail:   fmt.Sprintf("Packaged binary or library %s failed checksum verification after the baseline.", p),
				After:    line,
			})
		}
	}
}

func parseModifiedBinaries(b *bundle) map[string]string {
	out := map[string]string{}
	_, text, ok := b.one("pkg-verify")
	if !ok {
		return out
	}
	for _, l := range lines(text) {
		m := dpkgVerifyLine.FindStringSubmatch(l)
		if m == nil || m[2] == "c" || !strings.Contains(m[1], "5") {
			continue
		}
		p := m[3]
		if strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/usr/sbin/") || strings.HasPrefix(p, "/bin/") ||
			strings.HasPrefix(p, "/sbin/") || strings.HasPrefix(p, "/usr/lib/") || strings.HasPrefix(p, "/lib/") {
			out[p] = l
		}
	}
	return out
}

// DiffReport renders a baseline diff for a person.
func DiffReport(d *DiffResult) string {
	var b strings.Builder
	c := d.Counts()
	fmt.Fprintf(&b, "# Triage baseline diff: %s -> %s\n\n", d.BaselineHost, d.CurrentHost)
	fmt.Fprintf(&b, "Baseline: %s (UTC)\nCurrent:  %s (UTC)\n\n",
		d.BaselineUTC.Format(time.RFC3339), d.CurrentUTC.Format(time.RFC3339))
	if len(d.Changes) == 0 {
		b.WriteString("No state changes detected against the baseline.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "| Verdict | Changes |\n|---|---|\n| compromise | %d |\n| suspicious | %d |\n| info | %d |\n\n",
		c[Compromise], c[Suspicious], c[Attempt])
	for _, ch := range d.Changes {
		label := string(ch.Verdict)
		if ch.Verdict == Attempt {
			label = "info"
		}
		fmt.Fprintf(&b, "- **%s** [%s/%s] `%s`: %s\n", label, ch.Category, ch.Action, ch.Subject, ch.Detail)
	}
	return b.String()
}
