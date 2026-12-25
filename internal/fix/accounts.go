package fix

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"

	"github.com/seolcu/hostveil/internal/model"
)

func registerAccounts(r *Registry) {
	r.Register("accounts.password-rounds", buildLoginDefaults("Set how many rounds password hashes "+
		"use",
		"New SHA-512 password hashes use between 5000 and 10000 rounds. If someone steals "+
			"/etc/shadow, each password guess takes up to twice the work.",
		[]loginDefault{{"SHA_CRYPT_MIN_ROUNDS", "5000", enoughRounds}, {"SHA_CRYPT_MAX_ROUNDS", "10000", enoughRounds}}))
	r.Register("accounts.default-umask", buildLoginDefaults("Set the default umask to 027",
		"Other accounts can no longer read files that a user creates, unless the user allows it.",
		[]loginDefault{{"UMASK", "027", nil}}))
	r.Register("accounts.password-aging", buildLoginDefaults("Make passwords expire after a year",
		"Passwords of accounts created from now on expire after 365 days, so a leaked one stops "+
			"working. A password can be changed once a day at most.",
		[]loginDefault{
			{"PASS_MIN_DAYS", "1", func(n int) bool { return n >= 1 }},
			{"PASS_MAX_DAYS", "365", func(n int) bool { return n >= 1 && n <= 365 }},
		}))
	r.Register("accounts.core-dumps", buildCoreDumpLimit)
	r.Register("accounts.local-banner", buildAccessBanner)
	r.Register("accounts.remote-banner", buildAccessBanner)
	r.Register("accounts.emptypassword", buildLockEmptyPasswordAccount)
}

// buildLockEmptyPasswordAccount locks the first account the finding names. It
// sets no password, because Hostveil cannot collect one from the operator. The
// account may be the operator's only local way in, which the Warning says.
//
// It handles one account at a time to limit what a single fix can cut off; the
// next scan reports the rest.
func buildLockEmptyPasswordAccount(f model.Finding) (Fix, error) {
	account, err := firstAccount(f)
	if err != nil {
		return Fix{}, err
	}

	return Fix{
		FindingID: f.ID,
		Label:     "Lock " + account + ", which has no password",
		Kind:      model.RemediationAuto, // one action; exec floors it to Review
		Actions: []Action{{
			Label:   "Lock " + account + " with `passwd -l`",
			Benefit: "Nobody can become " + account + " with an empty password any more.",
			Warning: account + " can no longer log in with a password, at the console or with `su`. " +
				"If this is your only way into this machine, check that you can get in another way " +
				"first, such as an SSH key or another account with sudo. " + noRollback + " To undo " +
				"it, set a password with `passwd " + account + "`.",
			Kind:     ActionExec,
			Commands: [][]string{{"passwd", "-l", account}},
		}},
	}, nil
}

func buildCoreDumpLimit(f model.Finding) (Fix, error) {
	path := f.Evidence["config"]
	if path == "" {
		return Fix{}, fmt.Errorf("finding %s does not say which limits file to change; scan again "+
			"before fixing", f.ID)
	}
	return Fix{Label: "Disable core dumps", Kind: model.RemediationAuto, Actions: []Action{{
		Label: "Set a hard core-size limit of zero",
		Benefit: "A crashed program no longer writes its memory, which can contain passwords and " +
			"keys, to disk. This applies to programs started from a login session.",
		Kind: ActionEdit, Path: path, Transform: func(in []byte) ([]byte, error) {
			if hasCoreLimit(in) {
				return in, nil
			}
			out := append([]byte(nil), bytes.TrimRight(in, "\n")...)
			if len(out) > 0 {
				out = append(out, '\n')
			}
			return append(out, []byte("* hard core 0\n")...), nil
		}}}}, nil
}

func hasCoreLimit(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		fields := bytes.Fields(bytes.SplitN(line, []byte("#"), 2)[0])
		if len(fields) == 4 && bytes.Equal(fields[0], []byte("*")) && (bytes.Equal(fields[1], []byte("hard")) || bytes.Equal(fields[1], []byte("-"))) && bytes.Equal(fields[2], []byte("core")) && bytes.Equal(fields[3], []byte("0")) {
			return true
		}
	}
	return false
}

// loginDefault is one login.defs setting. A finding covers several settings and
// is reported when any of them is weak, so keep says which current values are
// strict enough to leave alone. Nil always writes the value.
type loginDefault struct {
	key, value string
	keep       func(int) bool
}

func enoughRounds(n int) bool { return n >= 5000 }

// kept reports whether every line that assigns the setting has a value to leave
// alone.
func (d loginDefault) kept(lines [][]byte) bool {
	if d.keep == nil || len(lines) == 0 {
		return false
	}
	for _, line := range lines {
		n, err := strconv.Atoi(string(bytes.Fields(line)[1]))
		if err != nil || !d.keep(n) {
			return false
		}
	}
	return true
}

func buildLoginDefaults(label, benefit string, values []loginDefault) Builder {
	return func(f model.Finding) (Fix, error) {
		path := f.Evidence["config"]
		if path == "" {
			return Fix{}, fmt.Errorf("finding %s does not say where login.defs is; scan again before "+
				"fixing", f.ID)
		}
		return Fix{Label: label, Kind: model.RemediationAuto, Actions: []Action{{Label: label, Benefit: benefit, Kind: ActionEdit, Path: path, Transform: func(in []byte) ([]byte, error) {
			out := in
			for _, setting := range values {
				quoted := regexp.QuoteMeta(setting.key)
				activeRe := regexp.MustCompile(`(?m)^[ \t]*` + quoted + `[ \t]+[^ \t\n].*$`)
				commentedRe := regexp.MustCompile(`(?m)^[ \t]*#[ \t]*` + quoted + `[ \t]+[0-9]+(?:[ \t]*#.*)?[ \t]*$`)
				line := []byte(setting.key + " " + setting.value)
				switch {
				case setting.kept(activeRe.FindAll(out, -1)):
				case activeRe.Match(out):
					out = activeRe.ReplaceAll(out, line)
				case commentedRe.Match(out):
					loc := commentedRe.FindIndex(out)
					next := make([]byte, 0, len(out)-(loc[1]-loc[0])+len(line))
					next = append(next, out[:loc[0]]...)
					next = append(next, line...)
					next = append(next, out[loc[1]:]...)
					out = next
				default:
					trimmed := bytes.TrimRight(out, "\n")
					if len(trimmed) > 0 {
						out = append(append([]byte(nil), trimmed...), '\n')
					} else {
						out = nil
					}
					out = append(out, append(line, '\n')...)
				}
			}
			return out, nil
		}}}}, nil
	}
}

const accessWarning = "WARNING: Authorized access only. Activity may be monitored and recorded. Unauthorized use is prohibited and may be reported."

func buildAccessBanner(f model.Finding) (Fix, error) {
	path := f.Evidence["config"]
	if path == "" {
		return Fix{}, fmt.Errorf("finding %s does not say which banner file to change; scan again "+
			"before fixing", f.ID)
	}
	return Fix{Label: "Add a pre-login access warning", Kind: model.RemediationAuto, Actions: []Action{{
		Label: "Append the standard access warning",
		Benefit: "Everyone sees before logging in that only authorized use is allowed and that " +
			"activity may be recorded.",
		Warning: "If this server belongs to an organization, have the wording approved there first.",
		Kind:    ActionEdit, Path: path, CreateIfMissing: true, Transform: func(in []byte) ([]byte, error) {
			if bytes.Contains(bytes.ToLower(in), []byte("authorized access only")) {
				return in, nil
			}
			out := append([]byte(nil), bytes.TrimRight(in, "\n")...)
			if len(out) > 0 {
				out = append(out, '\n')
			}
			return append(out, []byte(accessWarning+"\n")...), nil
		}}}}, nil
}
