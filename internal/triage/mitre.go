package triage

// mitreTechniques maps every triage indicator ID (without the "triage." prefix)
// to the MITRE ATT&CK for Linux / Containers technique IDs it evidences.
var mitreTechniques = map[string][]string{
	"account.uid0":                    {"T1136.001", "T1078.003"},
	"account.empty-password":          {"T1078.003"},
	"login.after-guessing":            {"T1110", "T1078"},
	"login.password":                  {"T1078"},
	"login.key-not-authorized-now":    {"T1098.004", "T1070"},
	"login.guessing":                  {"T1110.001"},
	"login.guessing-through-proxy":    {"T1110.001", "T1090"},
	"bans.recorded":                   {"T1110"},
	"bans.internal-address":           {"T1090"},
	"web.scanning":                    {"T1595.002"},
	"web.probe-answered":              {"T1595.002", "T1552.001"},
	"web.script-in-upload-dir":        {"T1505.003", "T1190"},
	"web.large-request":               {"T1190"},
	"web.bulk-export":                 {"T1530", "T1048"},
	"process.memfd-exec":              {"T1620"},
	"process.exe-unusual":             {"T1059.004", "T1070.004"},
	"process.webuser-shell":           {"T1505.003", "T1059.004"},
	"process.hidden-pid":              {"T1014"},
	"process.ld-preload-env":          {"T1574.006"},
	"network.reverse-shell":           {"T1059.004", "T1071.001"},
	"kernel.tainted":                  {"T1014", "T1547.006"},
	"kernel.module-hidden":            {"T1014"},
	"kernel.ebpf-suspicious":          {"T1014"},
	"audit.webuser-exec":              {"T1505.003", "T1059.004"},
	"persistence.download-and-run":    {"T1053.003", "T1543.002", "T1105"},
	"persistence.ld-preload":          {"T1574.006"},
	"persistence.recent-change":       {"T1543.002", "T1053.003"},
	"persistence.user-unit":           {"T1543.002"},
	"persistence.shell-profile":       {"T1546.004", "T1574.006"},
	"persistence.ssh-forced-command":  {"T1098.004"},
	"persistence.sshd-command":        {"T1556", "T1098.004"},
	"file.timestamp-mismatch":         {"T1070.006"},
	"container.script-in-layer":       {"T1505.003", "T1610"},
	"container.script-in-scratch":     {"T1059.004", "T1105"},
	"container.unusual-process":       {"T1059.004", "T1609"},
	"container.host-access":           {"T1611"},
	"integrity.setuid-unpackaged":     {"T1548.001"},
	"integrity.package-file-modified": {"T1014", "T1036"},
	"antiforensic.history-disabled":   {"T1070.003"},
	"antiforensic.log-emptied":        {"T1070.002"},
}

// LookupMITRE returns the MITRE ATT&CK technique IDs mapped to a short
// indicator ID (without "triage.") or full indicator ID (with "triage.").
func LookupMITRE(id string) []string {
	if len(id) > len(IDPrefix) && id[:len(IDPrefix)] == IDPrefix {
		id = id[len(IDPrefix):]
	}
	ts := mitreTechniques[id]
	if len(ts) == 0 {
		return nil
	}
	out := make([]string, len(ts))
	copy(out, ts)
	return out
}
