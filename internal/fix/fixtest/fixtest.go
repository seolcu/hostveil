// Package fixtest builds findings the fix registry can be exercised with, so a
// caller can ask what a user is offered for an ID without a live scan. cmd/sitegen
// and internal/docs use it as well as the fix package's tests.
package fixtest

import "github.com/seolcu/hostveil/internal/model"

// Finding returns a finding for id carrying the union of the metadata and
// evidence every registered builder reads, so a builder that starts reading a new
// key fails here. The source and severity are placeholders, and Review resolves
// against any fix without hiding it.
//
// cmd/sitegen renders these values on the public docs site, so each path is a
// plausible real one. Its tests reject "/tmp/".
func Finding(id string) model.Finding {
	return model.NewFinding(id, "t", model.SeverityHigh, model.SourceCompose, model.RemediationReview,
		model.WithService("app"),
		model.WithMetadata("file", "/opt/example/docker-compose.yml"),
		model.WithMetadata("service", "app"),
		model.WithMetadata("dropin", "/etc/systemd/system/app.service.d/50-hostveil.conf"),
		model.WithEvidence("port", "6379"),
		model.WithEvidence("config", "/etc/ssh/sshd_config"),
		model.WithEvidence("mechanism", "dnf-automatic"),
		model.WithEvidence("package-manager", "apt"),
		model.WithEvidence("package", "auditd"),
		model.WithEvidence("module", "dccp"),
		model.WithEvidence("image", "redis:7"),
		model.WithEvidence("fixable_count", "3"),
		model.WithEvidence("worst_cve", "CVE-2021-1234"),
		model.WithEvidence("reference", "tag"),
		model.WithEvidence("paths", "/etc/shadow"),
		model.WithEvidence("expected", "0640"),
		model.WithEvidence("set", "kernel.kptr_restrict=1"),
		model.WithEvidence("ssh_port", "22"),
		model.WithEvidence("available", "ufw"),
		model.WithEvidence("firewall", "ufw"),
		model.WithEvidence("accounts", "alice"),
		model.WithEvidence("capability", "SYS_ADMIN"),
		model.WithEvidence("mount", "/var/run/docker.sock"),
		model.WithEvidence("path", "/var/run/docker.sock"),
		model.WithEvidence("env_files", ".env"),
		model.WithEvidence("owner-paths", "/etc/shadow"),
		model.WithEvidence("sources", "/etc/apt/sources.list.d/pve-enterprise.list"),
		model.WithEvidence("patterns", "origin=Tailscale,codename=noble,label=Tailscale"),
		model.WithEvidence("set-in", "command: --api.insecure=true"),
		model.WithMetadata("caddy_host", "true"),
		model.WithMetadata("k3s_dropin_dir", "/etc/rancher/k3s/config.yaml.d"),
		model.WithEvidence("published", "8080/tcp (web)"),
		model.WithEvidence("group", "docker"),
		model.WithEvidence("members", "ci-runner"),
		model.WithMetadata("daemon_json", "/etc/docker/daemon.json"),
		model.WithMetadata("unit", "docker.service"),
		model.WithMetadata("file_endpoints", "tcp://0.0.0.0:2375"),
		model.WithMetadata("file_hosts", "tcp://0.0.0.0:2375"),
		model.WithMetadata("journald_dropin", "/etc/systemd/journald.conf.d/90-hostveil-forensic.conf"),
		model.WithMetadata("service_uid", "33"),
		model.WithMetadata("logrotate_file", "/etc/logrotate.d/rsyslog"),
		model.WithMetadata("default_period", "weekly"),
	)
}
