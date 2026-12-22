package fix

import (
	"bytes"
	"fmt"
	"regexp"

	"github.com/seolcu/hostveil/internal/model"
)

func registerPorts(r *Registry) {
	r.Register("ports.exposed-datastore", buildUFWDenyPort)
	r.Register("ports.exposed-admin", buildUFWDenyPort)
	r.Register("ports.redis-bind", buildRedisDirective("bind", "bind 127.0.0.1", "Make Redis listen "+
		"on 127.0.0.1 only",
		"Only programs on this host can connect to Redis."))
	r.Register("ports.redis-protected-mode", buildRedisDirective("protected-mode", "protected-mode yes", "Turn "+
		"on Redis protected mode",
		"Redis refuses connections from other machines as long as no password is set, even if the "+
			"firewall lets them through."))
	r.Register("ports.redis-disable-config", buildRedisDirective("rename-command CONFIG", `rename-command CONFIG ""`, "Disable "+
		"Redis's CONFIG command",
		"An attacker who can connect to Redis can no longer use CONFIG to write files such as an SSH "+
			"key to this host."))
}

func buildRedisDirective(key, line, label, benefit string) Builder {
	return func(f model.Finding) (Fix, error) {
		path := f.Evidence["config"]
		if path == "" {
			return Fix{}, fmt.Errorf("finding %s does not say where the Redis configuration is; scan "+
				"again before fixing", f.ID)
		}
		return Fix{Label: label, Kind: model.RemediationAuto, Actions: []Action{{Label: label, Benefit: benefit, Warning: "The " +
			"change needs a Redis restart, which disconnects its clients. Check that nothing you run " +
			"needs the old setting.", Kind: ActionEdit, Path: path, TakesEffectOn: "a Redis restart", Transform: func(in []byte) ([]byte, error) {
			re := regexp.MustCompile(`(?mi)^\s*` + regexp.QuoteMeta(key) + `\s+.*$`)
			if re.Match(in) {
				return re.ReplaceAll(in, []byte(line)), nil
			}
			out := append([]byte(nil), bytes.TrimRight(in, "\n")...)
			return append(out, []byte("\n"+line+"\n")...), nil
		}}}}, nil
	}
}

// buildUFWDenyPort closes one exposed port with a ufw rule placed ahead of every
// other, so an earlier allow cannot win. The checker offers it only where ufw is
// running and the port is not Docker's.
func buildUFWDenyPort(f model.Finding) (Fix, error) {
	port := f.Evidence["port"]
	if port == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a port; scan again before fixing", f.ID)
	}
	if f.Evidence["firewall"] == "firewalld" {
		return firewalldRejectPort(f, port)
	}
	rule := port + "/tcp"
	// The allow goes first. ufw treats a deny with the same match as an existing
	// allow as a duplicate ("Skipping inserting existing rule", exit 0), so
	// prepending alone does nothing. Deleting a rule that is not there also
	// exits 0.
	cmds := [][]string{{"ufw", "delete", "allow", rule}, {"ufw", "prepend", "deny", rule}}
	what := f.Service
	if what == "" {
		what = "port " + port
	}
	return Fix{Label: "Close " + rule + " to other machines with ufw", Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{{
			Label: "Add a ufw rule that denies " + rule + " before all other rules",
			Benefit: "Other machines can no longer reach " + what + ". Programs on this host still " +
				"can.",
			Warning: "Every other machine that uses " + what + " loses access, such as an " +
				"application server, a replica, a backup job or your own computer, even if a ufw " +
				"rule for its network let it in before. If there is an `allow " + rule + "` rule, it " +
				"is deleted. " + noRollback + " To undo it, run `ufw delete deny " + rule + "`, and " +
				"`ufw allow " + rule + "` if you had that rule. In the long run, it is better to " +
				"make the service listen on 127.0.0.1 in its own configuration.",
			Kind:     ActionExec,
			Commands: cmds,
		}}}, nil
}

// firewalldRejectPort is buildUFWDenyPort for firewalld: a rich rule at a
// negative priority, which firewalld applies before the zone's own ports and
// services. It is added at runtime and permanently, because a reload would drop
// any rule somebody added without --permanent.
func firewalldRejectPort(f model.Finding, port string) (Fix, error) {
	zone := f.Evidence["zone"]
	if zone == "" {
		return Fix{}, fmt.Errorf("finding %s does not name firewalld's default zone; scan again "+
			"before fixing", f.ID)
	}
	rule := `rule priority="-100" port port="` + port + `" protocol="tcp" reject`
	what := f.Service
	if what == "" {
		what = "port " + port
	}
	return Fix{Label: "Close " + port + "/tcp to other machines with firewalld", Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{{
			Label: "Add a rule that rejects " + port + "/tcp to firewalld's " + zone + " zone, " +
				"before its other rules",
			Benefit: "Other machines can no longer reach " + what + ". Programs on this host still " +
				"can.",
			Warning: "Every other machine that uses " + what + " loses access, such as an " +
				"application server, a replica, a backup job or your own computer, even if the zone " +
				"let it in before. " + noRollback + " To undo it, run `firewall-cmd --zone=" + zone + " " +
				"--remove-rich-rule='" + rule + "'`, and run it again with --permanent. In the long " +
				"run, it is better to make the service listen on 127.0.0.1 in its own configuration.",
			Kind: ActionExec,
			Commands: [][]string{
				{"firewall-cmd", "--zone=" + zone, "--add-rich-rule=" + rule},
				{"firewall-cmd", "--permanent", "--zone=" + zone, "--add-rich-rule=" + rule},
			},
		}}}, nil
}
