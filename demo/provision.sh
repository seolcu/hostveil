#!/usr/bin/env bash
# Provision a vulnerable Ubuntu 24.04 "home server" for the Hostveil demo. Runs
# as root via Vagrant's shell provisioner.
set -euo pipefail

REPO=/hostveil                 # synced folder: the repo root
DEMO="$REPO/demo"
# The toolchain go.mod asks for, so the build in step 10 never downloads another
# one offline. internal/docs/demo_test.go checks it.
GO_VERSION=1.26.7
export DEBIAN_FRONTEND=noninteractive

echo "==> [0/10] prefer IPv4 (libvirt NAT usually has no IPv6 route out, so apt, curl and docker fail)"
sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true
echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4

echo "==> [1/10] base packages"
apt-get update -y || true
apt-get install -y ca-certificates curl git ufw openssh-server

echo "==> [2/10] Docker (official convenience script: gives 'docker compose')"
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
# vagrant is not in the docker group, so dockerd.group-members has nothing to
# report. The daemon gets one setting a careful operator adds. live-restore and
# userns-remap stay at Docker's defaults, so their findings appear.
install -d /etc/docker
printf '{\n  "no-new-privileges": true\n}\n' > /etc/docker/daemon.json
systemctl enable --now docker
systemctl restart docker

echo "==> [3/10] Go ${GO_VERSION} (apt's Go is too old to build Hostveil)"
ARCH=$(dpkg --print-architecture)     # amd64 | arm64
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go${GO_VERSION}"; then
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go
  tar -C /usr/local -xzf /tmp/go.tgz
  rm -f /tmp/go.tgz
fi
export PATH="$PATH:/usr/local/go/bin"

echo "==> [4/10] Trivy (optional CVE scanner) + vuln DB"
# This runs as root, so it warms only /root/.cache/trivy. A non-root scan
# downloads the DB itself on first use.
if ! command -v trivy >/dev/null 2>&1; then
  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin
fi
trivy image --download-db-only 2>/dev/null || echo "   (trivy DB download skipped: CVE scan will fetch on first run)"

echo "==> [5/10] weak SSH config (a drop-in that outranks the image's own)"
# sshd keeps the first value it reads for each keyword, and Ubuntu's sshd_config
# includes sshd_config.d/*.conf at the top. The image's own drop-ins turn
# PasswordAuthentication off and would beat anything appended to the main file.
# The 00- prefix sorts ahead of them.
install -m 0644 "$DEMO/seed/sshd_hostveil.conf" /etc/ssh/sshd_config.d/00-hostveil-demo.conf

# An older version of this script appended the same settings to the main file.
if grep -q "hostveil demo weak SSH" /etc/ssh/sshd_config; then
  sed -i '/# --- hostveil demo weak SSH/,$d' /etc/ssh/sshd_config
fi

sshd -t && (systemctl restart ssh || systemctl restart sshd || true)

echo "==> [6/10] disable automatic security updates (updates.disabled)"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
# Docker writes its own rules ahead of ufw's, so a published port ufw does not
# allow is still reachable (firewall.docker-bypass). Binding the ports to
# 127.0.0.1 (the compose fixes) closes it.
ufw allow 22/tcp >/dev/null
ufw --force enable

echo "==> [7/10] host: what a careful install already has, and what a hurried one changed"
# Everything here is sound, so the scan reports only what is seeded below. The
# security updates are installed now, because the VM has no internet at the
# booth.
apt-get install -y --no-install-recommends \
  auditd fail2ban debsums rkhunter apt-listchanges apt-show-versions acct \
  libpam-pwquality libpam-tmpdir sysstat
# A plain upgrade holds back a new kernel and phased updates, and
# updates.pending-security reports both.
apt-get -y -o Dpkg::Options::=--force-confold \
  -o APT::Get::Always-Include-Phased-Updates=true full-upgrade
printf 'Authorized access only. Unauthorized access is prohibited and monitored.\n' > /etc/issue
cp /etc/issue /etc/issue.net
# The toolchain packages bring an assembler and linker; a server keeps them to
# administrators (fileperms.compiler).
chmod 0750 /usr/bin/*-linux-gnu-as /usr/bin/*-linux-gnu-ld.bfd /usr/bin/*-linux-gnu-ld.gold 2>/dev/null || true
# Docker turns on forwarding, so sysctl.send-redirects stays a Review finding:
# ip_forward alone cannot settle it.
printf 'net.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.default.send_redirects = 0\n' > /etc/sysctl.d/60-local-net.conf
sysctl -p /etc/sysctl.d/60-local-net.conf >/dev/null || true
printf 'install usb-storage /bin/false\n' > /etc/modprobe.d/blacklist-usb-storage.conf

# What the hurried install changed. `hostveil fix --all` fixes all of it.
#
# A world-readable /etc/shadow exposes every password hash (fileperms.shadow).
chmod 0644 /etc/shadow || true

# Common lines from "gdb: Operation not permitted" and "perf: Permission denied"
# guides (sysctl.ptrace-scope, sysctl.perf-events).
cat > /etc/sysctl.d/98-local.conf <<'EOF2'
kernel.yama.ptrace_scope = 0
kernel.perf_event_paranoid = -1
EOF2
sysctl -p /etc/sysctl.d/98-local.conf >/dev/null || true

echo "==> [8/10] self-hosted AI agent runtime configs (OpenClaw + Hermes)"
# Only the configuration of the two runtimes is seeded. Hostveil detects a
# runtime by its home-directory layout and judges the config and file modes.
#
# The seeded openclaw.json binds the gateway to loopback. To see
# agent.gateway-exposed, set "bind" to "lan" in ~/.openclaw/openclaw.json and
# rescan. With something listening on :18789 the evidence also names the
# listener.
install -d -m 0700 -o vagrant -g vagrant /home/vagrant/.openclaw
install -d -m 0755 -o vagrant -g vagrant /home/vagrant/.openclaw/credentials  # too open: agent.secret-exposed
install -d -m 0700 -o vagrant -g vagrant /home/vagrant/.openclaw/state
install -m 0644 -o vagrant -g vagrant "$DEMO/seed/openclaw.json" /home/vagrant/.openclaw/openclaw.json  # agent.config-perms

install -d -m 0700 -o vagrant -g vagrant /home/vagrant/.hermes
install -m 0644 -o vagrant -g vagrant "$DEMO/seed/hermes.env" /home/vagrant/.hermes/.env  # agent.secret-exposed

echo "==> [9/10] deploy the compose stacks"
mkdir -p /opt/stacks
cp -r "$DEMO/stacks/." /opt/stacks/
# The stacks have no restart policy, so they do not come back after a reboot.
# `demo/run.sh up` starts them.
for dir in /opt/stacks/*/; do
  name=$(basename "$dir")
  echo "   • bringing up stack: $name"
  ( cd "$dir" && docker compose up -d --build ) \
    || echo "     (stack '$name' had a service that failed to start; Hostveil still audits its compose file)"
done

echo "==> [10/10] build Hostveil from the mounted source"
cd "$REPO"
GOFLAGS=-buildvcs=false /usr/local/go/bin/go build -o /usr/local/bin/hostveil ./cmd/hostveil
hostveil version || true

cat <<'BANNER'

============================================================
  Hostveil demo host is ready.

  Try it (SSH in first with:  vagrant ssh):
    sudo hostveil scan                 # scored findings across all domains
    sudo hostveil                      # interactive TUI
    sudo hostveil fix ssh.rootlogin    # preview + apply a fix
    sudo hostveil rollback <id>        # undo it
    sudo hostveil web                  # web UI (reach it with: ssh homelab)

  Reset to the pristine vulnerable state between demos:
    (on the host)  ./homelab reset
============================================================
BANNER
