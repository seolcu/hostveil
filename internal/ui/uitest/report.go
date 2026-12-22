// Package uitest holds what both UIs' tests share: the host the website's
// screenshots show, and the import check that keeps the UIs thin.
package uitest

import "github.com/seolcu/hostveil/internal/model"

// PublishedReport is the scan the website's screenshots show. The pages claim
// certain things beside the pictures, so the host has every severity, every
// remediation kind, a degraded domain, a skipped one, and enough fixable
// findings for the headroom figure to appear.
func PublishedReport() model.Report {
	findings := []model.Finding{
		model.NewFinding("compose.ds018", "Datastore exposed on all network interfaces", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("cloud/redis"),
			model.WithDescription("The redis container publishes port 6379 on 0.0.0.0, so anything that can reach this host can reach the datastore. Redis has no authentication enabled by default, which means a full read and write of everything the service keeps there."),
			model.WithHowToFix("Bind the published port to 127.0.0.1 so only this host can connect, and reach it from other containers over the compose network instead.")),
		model.NewFinding("compose.ds016", "Docker socket mounted into container", model.SeverityHigh, model.SourceCompose, model.RemediationReview, model.WithService("ops/portainer"),
			model.WithDescription("Mounting /var/run/docker.sock gives the container full control of the Docker daemon, which is equivalent to root on the host.")),
		model.NewFinding("cve.outdated-image", "12 fixable vulnerabilities in nextcloud:27.1.3", model.SeverityHigh, model.SourceCVE, model.RemediationReview, model.WithService("cloud/nextcloud")),
		model.NewFinding("ssh.rootlogin", "SSH permits root login with a password", model.SeverityHigh, model.SourceSSH, model.RemediationReview,
			model.WithDescription("PermitRootLogin is set to yes, so anyone who guesses the root password is root on this host."),
			model.WithHowToFix("Set PermitRootLogin prohibit-password after confirming you have a working key-based login for a non-root user.")),
		model.NewFinding("compose.ds019", "Admin panel exposed on all network interfaces", model.SeverityHigh, model.SourceCompose, model.RemediationAuto, model.WithService("ops/portainer")),
		model.NewFinding("compose.ds006", "Missing no-new-privileges hardening", model.SeverityMedium, model.SourceCompose, model.RemediationAuto, model.WithService("cloud/nextcloud")),
		model.NewFinding("updates.disabled", "Automatic security updates are not enabled", model.SeverityMedium, model.SourceUpdates, model.RemediationReview),
		model.NewFinding("firewall.inactive", "ufw is installed but not enabled", model.SeverityMedium, model.SourceFirewall, model.RemediationReview),
		model.NewFinding("fileperms.shadow", "/etc/shadow is readable beyond root", model.SeverityMedium, model.SourceFilePerms, model.RemediationAuto),
		model.NewFinding("sysctl.kptr-restrict", "Kernel pointers are readable by unprivileged users", model.SeverityLow, model.SourceSysctl, model.RemediationAuto),
		model.NewFinding("compose.ds008", "No restart policy set", model.SeverityLow, model.SourceCompose, model.RemediationAuto, model.WithService("cloud/collabora")),
		model.NewFinding("compose.ds012", "No healthcheck defined", model.SeverityLow, model.SourceCompose, model.RemediationManual, model.WithService("media/jellyfin"),
			model.WithWhyNoFix("The right healthcheck depends on what the service exposes, and a guessed probe marks a working container unhealthy and stalls whatever waits on it.")),
		model.NewFinding("compose.ds010", "No memory limit set", model.SeverityLow, model.SourceCompose, model.RemediationReview, model.WithService("media/jellyfin")),
		model.NewFinding("ssh.maxauthtries", "MaxAuthTries is higher than necessary", model.SeverityLow, model.SourceSSH, model.RemediationAuto),
	}
	// Every domain not listed here is ScanDone. The exceptions have to describe a
	// host that could exist: Dockerd cannot be unreachable while the CVE domain
	// has image results, because Trivy reads images through the daemon.
	exceptions := map[model.Source]model.DomainResult{
		model.SourceAgent: {State: model.ScanSkipped, Reason: "no self-hosted agent runtime found"},
		model.SourcePorts: {State: model.ScanDegraded, Reason: "ss reported no process names; run as root to attribute listeners"},
		// A host with no /etc/pve is not a hypervisor and gets no Proxmox score.
		model.SourceProxmox: {State: model.ScanSkipped, Reason: "not a Proxmox VE host; no /etc/pve"},
		model.SourceKube:    {State: model.ScanSkipped, Reason: "no single-node Kubernetes found; no k3s or k0s"},
	}

	states := map[model.Source]model.ScanState{}
	var domains []model.DomainResult
	for _, src := range model.AllSources() {
		st := model.ScanDone
		if ex, ok := exceptions[src]; ok {
			st = ex.State
			ex.Source = src
			domains = append(domains, ex)
		}
		states[src] = st
	}

	return model.Report{
		Findings: findings,
		Score:    model.ScoreReport(findings, states),
		Domains:  domains,
	}
}
