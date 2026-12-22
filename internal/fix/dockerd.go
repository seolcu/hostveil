package fix

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
)

// registerDockerd wires the Docker daemon findings. The daemon reads its
// configuration only at start, so AfterWrite restarts it as part of the action.
func registerDockerd(r *Registry) {
	r.Register("dockerd.no-new-privileges", buildDockerdNoNewPrivileges)
	r.Register("dockerd.userns-remap", buildDockerdUsernsRemap)
	r.Register("dockerd.live-restore", buildDockerdLiveRestore)
	r.Register("dockerd.api-unauthenticated", buildDockerdRemoveTCP)
	r.Register("dockerd.api-tls-unverified", buildDockerdRequireClientCerts)
	r.Register("dockerd.socket-world-writable", buildDockerdSocketMode)
	r.Register("dockerd.group-members", buildDockerdRemoveGroupMember)
}

// dockerdValidate is Docker 23's own check of a config file. Older daemons fail
// it on the original file too, and runEditValidator then ignores it.
var dockerdValidate = []string{"dockerd", "--validate", "--config-file", VerifyPathToken}

var restartDocker = [][]string{{"systemctl", "restart", "docker"}}

const dockerdRestartNote = "Restarting Docker stops every container. Containers with a restart policy start again, and " +
	"you have to start the others yourself. If Docker does not start with the new file, Hostveil restores the old one " +
	"and starts Docker again. " + canRollBack + " Rolling back restarts Docker as well."

func daemonJSONPath(f model.Finding) (string, error) {
	p := f.Metadata["daemon_json"]
	if p == "" {
		return "", fmt.Errorf("finding %s does not say where daemon.json is", f.ID)
	}
	return p, nil
}

// daemonKeyEdit is an edit of one daemon.json key, created if the file does
// not exist yet (it does not, on most hosts).
func daemonKeyEdit(p, key, raw, label, benefit, warning string) Action {
	return Action{
		Label: label, Benefit: benefit, Warning: warning,
		Kind: ActionEdit, Path: p, CreateIfMissing: true,
		VerifyCmd: dockerdValidate,
		Transform: func(in []byte) ([]byte, error) { return setJSONKey(in, key, raw) },
	}
}

// daemonDefaultFix offers a daemon-wide default two ways: written and put in
// force by restarting Docker now, or written and left for the operator's own
// restart.
func daemonDefaultFix(f model.Finding, key, raw, label, benefit, risk string) (Fix, error) {
	p, err := daemonJSONPath(f)
	if err != nil {
		return Fix{}, err
	}
	setting := fmt.Sprintf("%q: %s", key, raw)
	now := daemonKeyEdit(p, key, raw, "Set "+setting+" in "+p+" and restart Docker now", benefit,
		risk+" "+dockerdRestartNote)
	now.AfterWrite = restartDocker
	later := daemonKeyEdit(p, key, raw, "Set "+setting+" in "+p+", and restart Docker later "+
		"yourself", benefit,
		risk+" Nothing changes until Docker restarts, and this finding stays until then. "+canRollBack)
	later.TakesEffectOn = "`systemctl restart docker`"
	return Fix{
		Label: label, Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{now, later},
	}, nil
}

func buildDockerdNoNewPrivileges(f model.Finding) (Fix, error) {
	return daemonDefaultFix(f, "no-new-privileges", "true", "Turn on no-new-privileges for all "+
		"containers",
		"In every container started from now on, a program can no longer gain root through a setuid "+
			"file.",
		"A container that needs a setuid file, for example because it runs sudo or switches users "+
			"that way, stops working once you recreate it. Add `security_opt: "+
			"[\"no-new-privileges:false\"]` to that container to turn the setting off for it.")
}

func buildDockerdUsernsRemap(f model.Finding) (Fix, error) {
	return daemonDefaultFix(f, "userns-remap", `"default"`, "Turn on user-namespace remapping",
		"Root in a container is an ordinary user on the host, so an attacker who breaks out is not "+
			"root there.",
		"All your containers and images disappear from Docker until you turn this off again, because "+
			"Docker keeps remapped ones in a separate directory. You have to pull and create them "+
			"again. Containers can no longer write to mounted host files that belong to root. "+
			"Containers with privileged mode, host networking or the host's PID namespace do not run "+
			"unless you add `userns_mode: host` to them.")
}

func buildDockerdLiveRestore(f model.Finding) (Fix, error) {
	p, err := daemonJSONPath(f)
	if err != nil {
		return Fix{}, err
	}
	a := daemonKeyEdit(p, "live-restore", "true", `Set "live-restore": true in `+p+" and reload Docker",
		"Containers keep running while Docker restarts, so you can update Docker without stopping "+
			"your services.",
		"Applying this stops no container. It is not supported in swarm mode. If Docker refuses the "+
			"new file, Hostveil restores the old one. "+canRollBack+" Rolling back restarts "+
			"Docker, and containers keep running if live-restore is still on at that moment.")
	a.AfterWrite = [][]string{{"systemctl", "reload", "docker"}}
	// A reload applies the keys the file has and leaves the rest as they are,
	// so the rollback, which removes the key, needs a restart.
	a.AfterRestore = restartDocker
	// Auto: the reload stops no container, and the checker reports this only
	// on a host that is not a swarm node.
	return Fix{Label: "Keep containers running while Docker restarts", Kind: model.RemediationAuto,
		Actions: []Action{a}}, nil
}

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, model.EvidenceSeparator)
}

// removeTCPAction takes the network endpoints off whichever source declared
// them. Docker refuses to start with hosts in both daemon.json and the unit, so
// a finding that names both is declined.
func removeTCPAction(f model.Finding) (Action, error) {
	fileEPs, unitEPs := splitList(f.Metadata["file_endpoints"]), splitList(f.Metadata["unit_endpoints"])
	benefit := "Nobody on the network can reach the Docker API, which gives root on this host to " +
		"anyone who can connect."
	risk := "Anything that manages this Docker over TCP from another machine loses access, such as " +
		"Portainer, a Docker context on your laptop or a CI runner. Use " +
		"`DOCKER_HOST=ssh://user@host` instead, which needs no open port. " + dockerdRestartNote
	switch {
	case len(fileEPs) > 0 && len(unitEPs) == 0:
		p, err := daemonJSONPath(f)
		if err != nil {
			return Action{}, err
		}
		var keep []string
		for _, h := range splitList(f.Metadata["file_hosts"]) {
			if !slices.Contains(fileEPs, h) {
				keep = append(keep, h)
			}
		}
		if len(keep) == 0 {
			// An empty list is not "the default": it is no socket at all.
			keep = []string{"unix:///var/run/docker.sock"}
		}
		raw, _ := json.Marshal(keep)
		a := daemonKeyEdit(p, "hosts", string(raw), "Remove "+strings.Join(fileEPs, ", ")+" from hosts in "+p+" and restart Docker",
			benefit, risk)
		a.AfterWrite = restartDocker
		return a, nil
	case len(unitEPs) > 0 && len(fileEPs) == 0:
		return unitWithoutEndpoints(f, unitEPs, benefit, risk)
	default:
		return Action{}, fmt.Errorf("finding %s: the network addresses are set in both daemon.json "+
			"and the systemd unit, so no single edit removes them", f.ID)
	}
}

// unitWithoutEndpoints overrides the unit's ExecStart with the same argv
// minus the TCP -H flags, in a drop-in sorted after the packaged ones.
func unitWithoutEndpoints(f model.Finding, eps []string, benefit, risk string) (Action, error) {
	unit, argv := f.Metadata["unit"], f.Metadata["execstart"]
	if unit == "" || argv == "" {
		return Action{}, fmt.Errorf("finding %s: Hostveil could not read a single ExecStart line "+
			"from the systemd unit, so it does not know what to change", f.ID)
	}
	if strings.ContainsAny(argv, "\"'\\$%") {
		return Action{}, fmt.Errorf("finding %s: the ExecStart line in the systemd unit has quotes "+
			"or specifiers that Hostveil cannot safely rewrite", f.ID)
	}
	var kept []string
	fields := strings.Fields(argv)
	for i := 0; i < len(fields); i++ {
		if v, ok := strings.CutPrefix(fields[i], "-H"); ok && slices.Contains(eps, v) {
			continue
		}
		name, val, attached := strings.Cut(fields[i], "=")
		if name == "-H" || name == "--host" {
			if !attached && i+1 < len(fields) {
				i++
				val = fields[i]
			}
			if slices.Contains(eps, val) {
				continue
			}
			kept = append(kept, name, val)
			continue
		}
		kept = append(kept, fields[i])
	}
	dropin := path.Join("/etc/systemd/system", unit+".d", "99-hostveil-api.conf")
	content := "[Service]\nExecStart=\nExecStart=" + strings.Join(kept, " ") + "\n"
	return Action{
		Label:   "Override " + unit + "'s ExecStart without " + strings.Join(eps, ", ") + ", then restart it",
		Benefit: benefit,
		Warning: risk + " The change goes into a new file, " + dropin + ", which rolling back " +
			"deletes.",
		Kind: ActionEdit, Path: dropin, CreateIfMissing: true,
		Transform: func(in []byte) ([]byte, error) {
			if len(in) > 0 && string(in) != content {
				return nil, fmt.Errorf("%s already exists with other content", dropin)
			}
			return []byte(content), nil
		},
		AfterWrite: [][]string{{"systemctl", "daemon-reload"}, {"systemctl", "restart", unit}},
	}, nil
}

func buildDockerdRemoveTCP(f model.Finding) (Fix, error) {
	a, err := removeTCPAction(f)
	if err != nil {
		return Fix{}, err
	}
	return Fix{Label: "Close the Docker API to the network", Kind: model.RemediationReview,
		IndividualOnly: true, Actions: []Action{a}}, nil
}

// buildDockerdRequireClientCerts offers both answers to a TLS socket that does
// not verify clients: make it verify, or remove it. The first is only possible
// from daemon.json and needs a configured CA; without one the daemon refuses to
// start and the edit is reverted.
func buildDockerdRequireClientCerts(f model.Finding) (Fix, error) {
	var actions []Action
	if f.Metadata["unit_endpoints"] == "" && f.Metadata["daemon_json"] != "" {
		verify := daemonKeyEdit(f.Metadata["daemon_json"], "tlsverify", "true",
			`Set "tlsverify": true in `+f.Metadata["daemon_json"]+" and restart Docker",
			"Only clients with a certificate signed by your CA can use the Docker API.",
			"\"tlscacert\" must point to the CA that signs your client certificates, or Docker does "+
				"not start. Every client without a certificate is refused afterwards. "+dockerdRestartNote)
		verify.AfterWrite = restartDocker
		actions = append(actions, verify)
	}
	remove, err := removeTCPAction(f)
	if err == nil {
		actions = append(actions, remove)
	}
	if len(actions) == 0 {
		return Fix{}, err
	}
	return Fix{Label: "Require client certificates on the Docker API", Kind: model.RemediationReview,
		IndividualOnly: true, Actions: actions}, nil
}

// buildDockerdSocketMode sets the mode in a docker.socket drop-in, so it
// survives the next start, and on the live socket, so it holds now. Restarting
// docker.socket would stop the daemon with it.
func buildDockerdSocketMode(f model.Finding) (Fix, error) {
	sock := f.Evidence["path"]
	if sock == "" {
		return Fix{}, fmt.Errorf("finding %s names no socket", f.ID)
	}
	dropin := "/etc/systemd/system/docker.socket.d/99-hostveil.conf"
	return Fix{Label: "Let only the docker group use the Docker socket", Kind: model.RemediationReview, IndividualOnly: true,
		Actions: []Action{{
			Label: "Set SocketMode=0660 in " + dropin + " and change the socket's permissions now",
			Benefit: "Only root and the socket's group can use Docker. Other accounts on this host " +
				"can no longer become root through it.",
			Warning: "An account or a service that uses Docker without being in the group loses " +
				"access. Add it to the group if it needs Docker. " + canRollBack + " Rolling back " +
				"deletes the new file, but the socket keeps mode 0660 until Docker creates it again.",
			Kind: ActionEdit, Path: dropin, CreateIfMissing: true,
			Transform: func(in []byte) ([]byte, error) {
				const content = "[Socket]\nSocketMode=0660\n"
				if len(in) > 0 && string(in) != content {
					return nil, fmt.Errorf("%s already exists with other content", dropin)
				}
				return []byte(content), nil
			},
			AfterWrite: [][]string{{"systemctl", "daemon-reload"}, {"chmod", "0660", sock}},
		}}}, nil
}

func buildDockerdRemoveGroupMember(f model.Finding) (Fix, error) {
	group := f.Evidence["group"]
	member, _, _ := strings.Cut(f.Evidence["members"], model.EvidenceSeparator)
	if group == "" || member == "" {
		return Fix{}, fmt.Errorf("finding %s names no group member", f.ID)
	}
	return Fix{Label: "Remove " + member + " from the " + group + " group", Kind: model.RemediationReview,
		IndividualOnly: true, Actions: []Action{{
			Label: "Remove " + member + " from " + group + " (`gpasswd -d`)",
			Benefit: member + " can no longer become root on this host through Docker, which asks " +
				"for no password and leaves no trace in the sudo log.",
			Warning: "If " + member + " is your own account, you have to use sudo with `docker` from " +
				"now on. If it belongs to a service (Portainer's agent, Watchtower, a CI runner), " +
				"that service can no longer manage containers. Do not remove the account you are " +
				"using now until you have another way in. Sessions that are open keep the group " +
				"until they log out. " + noRollback + " To undo it, run `usermod -aG " + group + " " + member + "`.",
			Kind:     ActionExec,
			Commands: [][]string{{"gpasswd", "-d", member, group}},
		}}}, nil
}
