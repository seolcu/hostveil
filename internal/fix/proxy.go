package fix

import (
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerProxy wires the scan-jail fix into the registry. The other proxy fixes
// are in proxy_risky.go.
func registerProxy(r *Registry) {
	r.Register("proxy.no-scan-jail", buildEnableScanJail)
}

// scanJailPath is a hostveil-owned drop-in that neither the operator nor the
// fail2ban package writes, so each action's Transform returns a fixed body.
const scanJailPath = "/etc/fail2ban/jail.d/hostveil-nginx-scan.conf"

func buildEnableScanJail(f model.Finding) (Fix, error) {
	benefit := "An address that keeps asking for pages that do not exist is banned automatically."
	warning := "People who share an address, such as an office or a mobile network, are all " +
		"banned together. The ban covers only the web ports, so SSH keeps working. It starts after " +
		"the next `fail2ban-client reload`. " + canRollBack
	logLines := scanJailLogLines(f)

	return Fix{
		Label: "Turn on fail2ban's nginx-botsearch jail",
		Kind:  model.RemediationReview,
		Actions: []Action{
			// First because `fix --all --review` applies it unattended: fail2ban's
			// own default bantime.
			scanJailAction("Turn it on with fail2ban's default ban time (usually 10 minutes)", benefit, warning, logLines, ""),
			scanJailAction("Turn it on with a ban of one week", benefit, warning, logLines, "bantime = 1w\n"),
		},
	}, nil
}

func scanJailAction(label, benefit, warning, logLines, extra string) Action {
	body := "[nginx-botsearch]\nenabled = true\n" + logLines + extra
	return Action{
		Label:           label,
		Benefit:         benefit,
		Warning:         warning,
		Kind:            ActionEdit,
		Path:            scanJailPath,
		CreateIfMissing: true,
		TakesEffectOn:   "`fail2ban-client reload`",
		Transform: func([]byte) ([]byte, error) {
			return []byte(body), nil
		},
	}
}

// scanJailLogLines always states an explicit backend and logpath. Without
// `backend = auto` fail2ban reads the systemd journal for a filter that defines
// a journalmatch, as nginx-botsearch does, and nginx does not log requests there,
// so the jail would watch nothing.
//
// Both logs are named because the filter matches a 404 in the access log and a
// failed open in the error log, and a vhost that returns its own 404 only
// writes the first. Without evidence the paths are fail2ban's own macros, which
// each distribution defines.
func scanJailLogLines(f model.Finding) string {
	access := firstLogPath(f.Evidence["access-log"], "%(nginx_access_log)s")
	errLog := firstLogPath(f.Evidence["error-log"], "%(nginx_error_log)s")
	return "backend = auto\n" +
		"logpath = " + access + "\n" +
		"          " + errLog + "\n"
}

// firstLogPath takes the first of a comma-joined evidence value, or a fallback
// when the checker recorded none.
func firstLogPath(evidence, fallback string) string {
	if evidence == "" {
		return fallback
	}
	if i := strings.IndexByte(evidence, ','); i >= 0 {
		return evidence[:i]
	}
	return evidence
}
