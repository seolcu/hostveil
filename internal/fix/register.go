package fix

// Default returns a Registry with every built-in fix registered. The
// engine treats this registry as the authority for which findings are
// Auto/Review; anything without a registered fix is Manual.
//
// # Choosing Auto, Review, or Manual
//
// A finding is Auto only when applying it unattended, as part of "fix all
// safe", is defensible without the user having looked at it. That requires
// all three of:
//
//  1. Reversible. The action leaves a checkpoint that restores exactly what
//     it changed: an edit stores the original bytes, a mode change stores
//     the original permission bits. Exec actions store nothing to restore,
//     so they are never Auto.
//  2. Recoverable in practice as well as on disk. If the change is wrong,
//     the user must still be able to reach the machine to roll it back.
//     Anything that can sever the operator's own access (SSH
//     authentication, firewall policy) fails this even though the file
//     edit itself is reversible.
//  3. Unambiguous. Exactly one correct remediation, and applying it cannot
//     break a legitimate configuration.
//
// Review means the fix is real and Hostveil can apply it, but the user
// should see it first. Use it when the action is not file-backed, when it
// could cut off access to the host, when it can break a service that needs
// the setting, or when there are several defensible remediations.
//
// Manual means there is no action Hostveil can safely take. Prefer it over
// a fix that is technically applicable but likely to break things.
//
// Engine.classify takes the more cautious of the checker's declared kind and
// the registered fix's kind. A fix registered here as Auto is a statement
// about its shape (one mechanical action) and does not override a checker
// that asked for Review.
//
// # Risky fixes, offered one at a time
//
// A fix that may break a deployment which set the key intentionally is a
// Review with a Warning that names what can break, and is IndividualOnly so
// that no batch applies it, `fix --all --review` included. These are in
// compose_risky.go, host_risky.go, network_risky.go, proxy_risky.go,
// dockerd.go, and riskySystemdDirectives in systemd.go.
//
// The firewall fixes need the port sshd listens on, which the checker puts in
// evidence. They allow that port before enabling a policy, because a firewall
// enabled without it locks the operator out with no checkpoint to restore.
// firewall.docker-bypass is ufw-only: Docker on firewalld publishes through
// its own zone and policies, which this fix does not handle.
//
// # Findings left without a fix
//
// TestKnownUnregisteredFindings pins each one, so registering a fix means
// deleting an assertion and answering the reason given here.
// TestEveryFindingIsEitherFixableOrDeclinedOnPurpose reads the IDs from this
// comment, and WhyNoFix gives the user the same reason in one sentence.
//
//   - cve.<vulnerability-id>: must never become fixable. Trivy's
//     fixed_version is the OS package version inside the image
//     (`3.0.11-1~deb12u2`), and nothing maps that to an image tag, so a
//     per-CVE fix would have to invent an image reference. The checker emits
//     one finding per image, cve.outdated-image, whose remediation every CVE
//     in the image shares.
//   - cve.unpatched-image, cve.unpatched-host: Unavailable. They collect the
//     vulnerabilities no vendor has published a fix for, so that an image or
//     host with only those still produces a finding.
//   - compose.dr005: moving a value into an env_file is a two-file change
//     where Action carries one Path, and a move that does not delete the
//     original improves nothing. The secret is also already in backups and
//     git history, so it needs rotating, which Hostveil cannot do.
//   - compose.ds012: the right healthcheck depends on what the service
//     exposes, which a static audit cannot learn. A probe that does not match
//     the app marks a working container unhealthy, and anything waiting on
//     `condition: service_healthy` then never starts.
//   - ports.exposed: the aggregate finding for a host with no active firewall.
//     The remediation is firewall.inactive's, and fixing that clears this one.
//   - ports.tunnel-exposed: enabling Cloudflare Access requires a Zero Trust
//     team name and application AUD tag from the operator's Cloudflare
//     account, which Hostveil cannot generate.
//   - proxy.crowdsec-no-bouncer: choosing between a firewall bouncer and a
//     reverse-proxy bouncer depends on which firewall backend and proxy this
//     host runs, and installing packages is an operator decision.
//   - accounts.duplicate-uid: giving an account a new UID means re-owning
//     every file it holds across the filesystem. That is not one action or one
//     checkpoint, and a partial migration splits the files between two UIDs.
//   - proxmox.webui-open: the values in /etc/default/pveproxy are the
//     operator's: no file Hostveil reads says which network is the management
//     network, and a wrong guess locks them out of the hypervisor's interface
//     at the next restart. LISTEN_IP breaks clusters whose nodes reach each
//     other across subnets, as upstream documents.
//   - proxmox.root-no-tfa: enrolling a second factor takes a person holding a
//     device. Writing tfa.cfg for them would be inventing a credential.
//   - proxmox.lxc-privileged: converting a privileged LXC container to
//     unprivileged requires backing up and restoring the guest with UID
//     remapping, which is a full container migration.
//   - proxmox.lxc-weak-isolation: removing nesting, mount, or AppArmor
//     overrides can stop workloads inside the guest from starting until they
//     are migrated to an unprivileged container or VM.
//   - backup.none-configured: choosing a backup tool, off-host destination,
//     and encryption passphrase is an operator decision Hostveil cannot invent.
//   - accounts.sudo-nopasswd: the finding has nowhere to point an edit. The
//     checker asks `sudo -n -l -U <user>` for the effective grant, and the
//     rule behind it may name the account, a group (%sudo, %wheel) or an
//     alias, in /etc/sudoers or any file #includedir pulls in.
//   - forensic.auditd-missing: a package to install and a daemon to start,
//     with default rules and disk use the operator has to accept.
//   - forensic.time-unsynced: which time source to trust is not written
//     anywhere on the host.
//   - forensic.weblog-no-size: every parser of that log (a fail2ban filter, a
//     log shipper, a traffic report) expects the old format, and Hostveil
//     cannot see which of them read it.
//   - forensic.no-remote-log: needs a second machine to send to.
//   - forensic.docker-log-disabled: requires restarting the Docker daemon,
//     which stops every running container.
//
// Some registered findings still resolve to Manual when a particular host
// gives the fix nothing safe to edit, and the checker's WhyNoFix says why: a
// proxy directive spread over several files, a Caddy admin address read inside
// a container, two Proxmox enterprise source files, a k3s setting on the
// command line, a port Docker publishes, and a gateway bind that is not set in
// the OpenClaw config file.
//
// # Auto fixes that touch a user's home
//
// agent.config-perms and agent.secret-exposed chmod paths under ~/.openclaw
// and ~/.hermes, so root running `fix --all` tightens another user's files.
// That meets the standard: tighten only removes access, SaveModes checkpoints
// the prior mode, and no permission on an agent's state directory can sever
// access to the host. Each target's mode is the baseline in the runtime's own
// hardening guide.
//
// The account that owns a home can also shape the path, so these fixes must be
// safe against a hostile layout. Every step from detection to apply refuses to
// follow a symlink: the checker Lstats and skips non-regular files, planModes
// re-vets the type, and the chmod goes through a descriptor opened O_NOFOLLOW.
// Otherwise a link at ~/.openclaw/openclaw.json to /etc/passwd would have
// `fix --all` tighten the password database. Edits there set Action.NoFollow,
// because a preview renders the file it read into a diff. Any future Auto fix
// whose target another account can influence needs the same.
//
// # The agent config keys
//
// OpenClaw's config is JSON5 with the operator's comments in it, which
// encoding/json would delete, so these fixes edit through internal/json5. It
// has no re-encode fallback and neither runtime ships a config validator;
// json5.Doc.Bytes re-parses its own output and refuses it unless exactly the
// named keys changed.
//
// The checker's DangerRule carries the safe values for each key: one safe value
// is Auto, two are Review. agent.gateway-exposed and agent.auth-disabled share
// one edit, gateway.bind to loopback, because a gateway that is off the network
// with no authentication is the runtime's single-user default.
//
// Hermes findings carry no safe values. Its bind and auth may come from the
// config, ~/.hermes/.env, a systemd unit or a docker -e flag, and the finding
// cannot tell which is in force. Goose reaches agent.exec-unrestricted through
// GOOSE_MODE and is declared Manual by its checker: an environment variable
// overrides its config file, and the remedy is an insert into YAML, which the
// editor does not do.
//
// # The kernel-hardening fixes
//
// An unambiguous setting is Auto: one drop-in in /etc/sysctl.d, created by
// Action.CreateIfMissing. Settings that depend on the host's topology are
// Review with two alternatives, and neither dominates:
//
//   - write the drop-in; persistent, effective at the next boot;
//   - `sysctl -w`; effective now, gone at the next boot.
//
// rp_filter, for example, is 1 on a single-homed server and 2 on a VPN or
// multi-homed one, and sysrq has a restricted-bitmask answer as legitimate
// as 0.
//
// Each finding writes its own file, never a shared 99-hostveil.conf, so that
// rolling one back cannot take another's line with it.
//
// # The service-hardening domain
//
// Every fix is a drop-in at /etc/systemd/system/<unit>.d/50-hostveil.conf with
// one directive. Whether it is safe depends on what the program does, which the
// unit file does not show, so none is Auto. A service that fails under the new
// directive fails only at its next restart, which may be the next reboot.
//
// After an apply the re-check still reports the finding until the unit
// restarts, because the checker asks systemd for the effective configuration.
// That is also why these fixes are absent from roundtrip_test.go.
//
// # The Docker daemon domain
//
// The checker reads the running daemon through `docker info`, while a fix edits
// a file the daemon reads only at start. Action.AfterWrite makes the restart
// part of the action, and a daemon that refuses the new file gets the old one
// back. All of them are IndividualOnly, because restarting Docker is an outage
// the operator schedules.
//
// # Image updates
//
// cve.outdated-image re-pulls the tag the user already chose, so it needs no
// version mapping and does not claim which CVEs the new image fixes. It is
// declined for digest-pinned references, where a pull changes nothing. Every
// other reference counts as mutable: guessing from the spelling which tags are
// pinned would suppress a real fix.
func Default() *Registry {
	r := NewRegistry()
	registerAccounts(r)
	registerCompose(r)
	registerComposeRisky(r)
	registerHostRisky(r)
	registerDockerd(r)
	registerNetworkRisky(r)
	registerProxyRisky(r)
	registerProxmox(r)
	registerKube(r)
	registerFilePerms(r)
	registerSSH(r)
	registerUpdates(r)
	registerPorts(r)
	registerFirewall(r)
	registerAgent(r)
	registerSysctl(r)
	registerSystemd(r)
	registerProxy(r)
	registerForensic(r)
	registerBackup(r)
	r.floorReview()
	return r
}
