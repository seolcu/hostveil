package model

// Source identifies which detection domain produced a finding. The zero value
// is invalid. Its name is also the finding-ID prefix ("ssh.rootlogin").
type Source int

const (
	SourceUnset Source = iota // 0 = invalid; never a real domain
	SourceCompose
	SourceSSH
	SourceFirewall
	SourceUpdates
	SourceCVE
	SourcePorts
	SourceAccounts
	SourceFilePerms
	SourceAgent
	SourceSysctl
	SourceDockerd
	SourceSystemd
	SourceProxy
	SourceProxmox
	SourceKube
	SourceForensic
	SourceBackup

	sourceCount // sentinel; keep last
)

// sourceDef is everything Hostveil knows about a detection domain. A table
// elsewhere keyed by Source would go stale when a domain is added; put the
// column here.
type sourceDef struct {
	source Source
	// name is the stable lowercase domain name. It is the finding-ID prefix
	// and the first field of Finding.Key(), and the fix registry matches
	// globs against it, so changing one breaks data already on disk.
	name string
	// label is the short display name for filter chips, narrower than
	// axisLabel.
	label string
	// axisID and axisLabel name the domain's scoring axis; cap is its
	// share of the overall score. See axisDefs for the reasons.
	axisID    string
	axisLabel string
	cap       int
	// optIn keeps the domain out of a scan unless the operator names it. See
	// Source.OptIn.
	optIn bool
}

// sourceDefs describes every detection domain, in scan, report and axis
// order: most consequential first. cmd/hostveil/app.go registers the checkers
// in the same order, held by TestCheckerRegistrationMatchesSourceOrder.
// Lookups are keyed by the source column; see enum.go.
var sourceDefs = []sourceDef{
	{SourceCompose, "compose", "Container", "container", "Container exposure", 8, false},
	{SourceSSH, "ssh", "SSH", "ssh", "SSH hardening", 8, false},
	{SourceFirewall, "firewall", "Firewall", "firewall", "Host firewall", 6, false},
	{SourceUpdates, "updates", "Updates", "updates", "Auto-updates", 6, false},
	{SourceCVE, "cve", "CVEs", "cve", "Vulnerabilities", 7, false},
	{SourcePorts, "ports", "Ports", "ports", "Exposed services", 6, false},
	{SourceAccounts, "accounts", "Accounts", "accounts", "Account hygiene", 6, false},
	{SourceFilePerms, "fileperms", "File perms", "fileperms", "File permissions", 5, false},
	{SourceAgent, "agent", "AI agents", "agent", "AI agent runtimes", 6, false},
	{SourceSysctl, "sysctl", "Kernel", "sysctl", "Kernel hardening", 5, false},
	{SourceDockerd, "dockerd", "Dockerd", "dockerd", "Docker daemon", 6, false},
	{SourceSystemd, "systemd", "Services", "systemd", "Service hardening", 6, false},
	{SourceProxy, "proxy", "Proxy", "proxy", "Reverse proxy", 6, false},
	{SourceProxmox, "proxmox", "Proxmox", "proxmox", "Proxmox VE host", 6, false},
	{SourceKube, "kube", "Kubernetes", "kube", "Single-node Kubernetes", 5, false},
	{SourceForensic, "forensic", "Forensics", "forensic", "Forensic readiness", 4, true},
	{SourceBackup, "backup", "Backup", "backup", "Backup readiness", 4, false},
}

var sourceIndex = indexBy(sourceDefs, func(d sourceDef) Source { return d.source })

// String returns the stable lowercase domain name, also used as the
// finding-ID prefix each checker owns.
func (s Source) String() string {
	if d, ok := sourceIndex[s]; ok {
		return d.name
	}
	return "unset"
}

// Label returns the short display name every interface shows for the domain.
// An unknown domain has no fallback, so TestEverySourceConstHasATableRow
// catches a missing row.
func (s Source) Label() string {
	return sourceIndex[s].label
}

// Valid reports whether the source is a real domain.
func (s Source) Valid() bool {
	_, ok := sourceIndex[s]
	return ok
}

// OptIn reports whether the domain runs only when the operator names it with
// `--with`. Forensic readiness is the one such domain: it asks for auditd and
// off-host logs, which most owners of a home server have no reason to act on,
// so charging it by default would lower their score for nothing.
func (s Source) OptIn() bool { return sourceIndex[s].optIn }

// OptInSources lists the domains that run only when asked for, in scan order.
func OptInSources() []Source {
	var out []Source
	for _, d := range sourceDefs {
		if d.optIn {
			out = append(out, d.source)
		}
	}
	return out
}

// AllSources lists every real detection domain in scan/report order.
func AllSources() []Source {
	return columnOf(sourceDefs, func(d sourceDef) Source { return d.source })
}

// sourceByName adds SourceUnset, which has no table row but is written as
// "unset" by String and has to be readable again.
var sourceByName = func() map[string]Source {
	m := nameIndex(sourceDefs,
		func(d sourceDef) Source { return d.source },
		func(d sourceDef) string { return d.name })
	m[SourceUnset.String()] = SourceUnset
	return m
}()

// ParseSource resolves a lowercase domain name.
func ParseSource(s string) (Source, bool) {
	src, ok := sourceByName[s]
	return src, ok
}

// MarshalJSON writes the name. See enum.go.
func (s Source) MarshalJSON() ([]byte, error) { return marshalEnum(s.String()) }

// UnmarshalJSON accepts the name or the integer older snapshots hold.
func (s *Source) UnmarshalJSON(data []byte) error {
	v, err := unmarshalEnum(data, "source", sourceByName, func(v Source) bool {
		return v == SourceUnset || v.Valid()
	})
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// presenceGated lists the domains whose subject is a kind of host. Skipped
// there means "this host is not one", so the interfaces do not list the skip.
// Every other domain's skip is a blind spot and stays visible.
var presenceGated = map[Source]bool{
	SourceProxmox: true,
	SourceKube:    true,
}

// PresenceGated reports whether a skip of this domain means the host is not
// the kind of host the domain audits.
func (s Source) PresenceGated() bool { return presenceGated[s] }

// Absent reports whether d is a presence-gated domain that did not run: a
// domain the interfaces leave out entirely.
func (d DomainResult) Absent() bool { return d.State == ScanSkipped && d.Source.PresenceGated() }
