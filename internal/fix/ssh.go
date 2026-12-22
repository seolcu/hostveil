package fix

import (
	"fmt"

	"github.com/seolcu/hostveil/internal/model"
)

// registerSSH wires the SSH-domain fixes into the registry.
func registerSSH(r *Registry) {
	r.Register("ssh.emptypasswords", buildSSHAuto("PermitEmptyPasswords", "no", "Disable empty passwords",
		"Nobody can log in over SSH with an empty password.", ""))
	r.Register("ssh.maxauthtries", buildSSHAuto("MaxAuthTries", "3", "Lower MaxAuthTries to 3",
		"Each connection gets three attempts, which slows down password guessing.", ""))
	r.Register("ssh.x11forwarding", buildSSHAuto("X11Forwarding", "no", "Disable X11 forwarding",
		"A program on this server can no longer reach the desktop of someone connected over SSH.", ""))
	r.Register("ssh.passwordauth", buildSSHAuto("PasswordAuthentication", "no", "Disable password authentication",
		"Nobody can get in over SSH by guessing a password. Only SSH keys are accepted.",
		"Check that you can log in with your SSH key before you apply this. If you cannot, this "+
			"locks you out of SSH."))
	r.Register("ssh.rootlogin", buildRootLogin)
	r.Register("ssh.logingracetime", buildSSHAuto("LoginGraceTime", "60", "Lower LoginGraceTime to 60 seconds",
		"Bots can no longer hold a connection open for longer than a minute without logging in.", ""))
	r.Register("ssh.gatewayports", buildSSHAuto("GatewayPorts", "no", "Make remote-forwarded ports "+
		"listen on this host only",
		"Ports forwarded with `ssh -R` are reachable from this host only.",
		"If other machines connect through an `ssh -R` tunnel on this host, they lose access."))
	r.Register("ssh.hostbasedauth", buildSSHAuto("HostbasedAuthentication", "no", "Disable host-based authentication",
		"Every login needs the user's own key or password.",
		"Users who log in because this host trusts their machine can no longer do so. Logins with "+
			"their own key keep working."))
	r.Register("ssh.kbdinteractive", buildKbdInteractive)
	r.Register("ssh.permituserenvironment", buildSSHAuto("PermitUserEnvironment", "no", "Disable "+
		"environment variables set by SSH users",
		"A user can no longer set variables such as LD_PRELOAD, which change what runs at login.",
		"Scripts that rely on ~/.ssh/environment no longer get those variables."))
	r.Register("ssh.permittunnel", buildSSHAuto("PermitTunnel", "no", "Disable VPN tunnels over SSH",
		"SSH users can no longer send arbitrary network traffic through this server with a tun/tap "+
			"device.",
		"Any VPN that runs over SSH on this host stops working."))
	r.Register("ssh.allowtcpforwarding", buildSSHAuto("AllowTcpForwarding", "no", "Disable SSH TCP forwarding",
		"Someone who logs in over SSH can no longer use this server to reach other machines through "+
			"a tunnel.",
		"SSH tunnels through this host (`ssh -L`, `-R` and `-D`) stop working."))
	r.Register("ssh.clientalivecountmax", buildSSHAuto("ClientAliveCountMax", "2", "Drop SSH clients "+
		"that miss two checks",
		"Sessions whose client has gone are closed sooner.", ""))
	r.Register("ssh.clientaliveinterval", buildSSHAuto("ClientAliveInterval", "300", "Check idle SSH "+
		"clients every five minutes",
		"sshd notices when a client has gone and closes its session.",
		"A session is closed if its client stops answering, for example while a laptop is asleep."))
	r.Register("ssh.fingerprinthash", buildSSHAuto("FingerprintHash", "sha256", "Use SHA-256 for SSH "+
		"key fingerprints",
		"Fingerprints use SHA-256, which is harder to forge than MD5 and matches what current SSH "+
			"clients show.", ""))
	r.Register("ssh.ignorerhosts", buildSSHAuto("IgnoreRhosts", "yes", "Ignore old rhosts trust files",
		"sshd ignores .rhosts files, so nobody can log in only because of the machine they come from.", ""))
	r.Register("ssh.loglevel", buildSSHAuto("LogLevel", "VERBOSE", "Log the SSH keys that are refused",
		"The log shows the fingerprint of each key sshd refuses, as well as the ones it accepts.", ""))
	r.Register("ssh.maxsessions", buildSSHAuto("MaxSessions", "2", "Limit sessions per SSH connection",
		"One connection can open at most two sessions, which limits what a stolen connection can do.",
		"Programs that open more than two sessions over one SSH connection get an error for the "+
			"extra ones."))
	r.Register("ssh.printlastlog", buildSSHAuto("PrintLastLog", "yes", "Show the previous login",
		"Users see when and from where they last logged in, so they can notice a login they did not "+
			"make.", ""))
	r.Register("ssh.strictmodes", buildSSHAuto("StrictModes", "yes", "Check who can change SSH login "+
		"files",
		"sshd refuses keys and login files that other users can change.", ""))
	r.Register("ssh.tcpkeepalive", buildSSHAuto("TCPKeepAlive", "no", "Disable TCP keepalives for SSH",
		"sshd stops relying on packets that can be forged to decide whether a client is still there.",
		"Set ClientAliveInterval as well. Without it, sshd may not notice that a client has gone."))
	r.Register("ssh.usedns", buildSSHAuto("UseDNS", "no", "Disable DNS lookups at SSH login",
		"Logins no longer wait for DNS.", ""))
	r.Register("ssh.allowagentforwarding", buildSSHAuto("AllowAgentForwarding", "no", "Disable SSH agent forwarding",
		"Root on this server can no longer use a connected user's SSH keys to log in to other "+
			"machines.",
		"Logging in to another machine through this host with a forwarded agent stops working."))
}

// buildKbdInteractive disables keyboard-interactive authentication by setting
// whichever keyword is in force. sshd treats ChallengeResponseAuthentication as
// an alias for KbdInteractiveAuthentication and keeps the first value it sees for
// either, so adding the modern keyword below the old alias would change nothing.
func buildKbdInteractive(f model.Finding) (Fix, error) {
	path, err := sshConfigPath(f)
	if err != nil {
		return Fix{}, err
	}
	key := f.Evidence["directive"]
	if key == "" {
		key = "KbdInteractiveAuthentication"
	}
	label := "Disable keyboard-interactive authentication"
	return Fix{
		Label: label,
		Kind:  model.RemediationAuto,
		Actions: []Action{sshEdit(path, label,
			"Passwords can no longer be guessed at the interactive prompt, which stays open when "+
				"only PasswordAuthentication is off.",
			"One-time codes (2FA) use the same method. Leave it on if your logins ask for one.",
			key, "no")},
	}, nil
}

func sshConfigPath(f model.Finding) (string, error) {
	path := f.Evidence["config"]
	if path == "" {
		return "", fmt.Errorf("finding %s does not say where sshd_config is; scan again before fixing", f.ID)
	}
	return path, nil
}

// sshEdit builds an edit action that sets one sshd directive. `sshd -t` parses
// the effective config, Include files too. See Action.VerifyCmd.
func sshEdit(path, label, benefit, warning, key, value string) Action {
	return Action{
		Label:   label,
		Benefit: benefit,
		Warning: warning,
		Kind:    ActionEdit,
		Path:    path,
		Transform: func(in []byte) ([]byte, error) {
			return setSSHDDirective(in, key, value), nil
		},
		VerifyCmd: []string{"sshd", "-t", "-f", VerifyPathToken},
	}
}

// buildSSHAuto returns a builder for a single-directive Auto fix.
func buildSSHAuto(key, value, label, benefit, warning string) Builder {
	return func(f model.Finding) (Fix, error) {
		path, err := sshConfigPath(f)
		if err != nil {
			return Fix{}, err
		}
		return Fix{
			Label:   label,
			Kind:    model.RemediationAuto,
			Actions: []Action{sshEdit(path, label, benefit, warning, key, value)},
		}, nil
	}
}

// buildRootLogin offers two independent alternatives for PermitRootLogin, so it
// is a Review fix, except where root's password is locked.
func buildRootLogin(f model.Finding) (Fix, error) {
	path, err := sshConfigPath(f)
	if err != nil {
		return Fix{}, err
	}
	// No password login as root works today, so prohibit-password cannot take
	// one away. See markRootLocked in internal/check/ssh.
	if f.Evidence["root password"] == "locked" {
		return Fix{
			Label: "Restrict root login over SSH",
			Kind:  model.RemediationAuto,
			Actions: []Action{sshEdit(path, "Allow root only with an SSH key (prohibit-password)",
				"Nobody can log in as root with a password, and root logins with a key keep working.",
				"", "PermitRootLogin", "prohibit-password")},
		}, nil
	}
	return Fix{
		Label: "Restrict root login over SSH",
		Kind:  model.RemediationReview,
		Actions: []Action{
			sshEdit(path, "Allow root only with an SSH key (prohibit-password)",
				"Nobody can log in as root by guessing a password, and root logins with a key keep "+
					"working.",
				"You need a working SSH key for root, or another user with sudo.", "PermitRootLogin", "prohibit-password"),
			sshEdit(path, "Refuse root login entirely (no)",
				"Nobody can log in as root over SSH. An attacker has to get into a normal account "+
					"first and then get past sudo.",
				"Check that another user can log in and use sudo before you apply this.", "PermitRootLogin", "no"),
		},
	}, nil
}
