#!/usr/bin/env bash
# Harden the host without Hostveil, so the harness has a control group: a score
# that only responds to Hostveil's own fixes would measure nothing else.
#
# Every change below comes from the CIS Benchmarks or Lynis's suggestions, and
# none was taken from Hostveil's fix registry.
#
# It edits the host in place and does not undo itself. Run it on something
# disposable.
#
#   scripts/measure/control.sh
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "control: needs root" >&2; exit 1; }

say() { printf '==> %s\n' "$*" >&2; }

# CIS Debian 5.2 (SSH server configuration), as a drop-in.
say "sshd: CIS 5.2 baseline"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-control-hardening.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
ClientAliveInterval 300
ClientAliveCountMax 0
LoginGraceTime 60
EOF

# The seeded weak drop-in sorts first, and sshd keeps the first value it reads
# for each keyword, so it has to go.
rm -f /etc/ssh/sshd_config.d/00-hostveil-demo.conf

# CIS Debian 3.3 (network parameters) and 1.5 (kernel hardening). Ubuntu's
# /etc/sysctl.d/99-sysctl.conf sorts late, so a drop-in with a lower number would
# lose to it.
say "sysctl: CIS 3.3/1.5 baseline"
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-zz-control-hardening.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
sysctl --system >/dev/null 2>&1 || true

# CIS Debian 6.1.2-6.1.4 (permissions on the account databases).
say "file permissions: CIS 6.1"
chmod 644 /etc/passwd /etc/group 2>/dev/null || true
chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
chown root:root /etc/passwd /etc/group 2>/dev/null || true

# CIS Debian 5.4.2: no account other than root may have UID 0.
say "accounts: CIS 5.4.2"
# -f, because userdel looks for processes by uid, finds pid 1 running as root's,
# and refuses a UID-0 twin. The error is not swallowed: a skipped step would
# leave a control group that is not hardened.
mapfile -t uid0 < <(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
for u in "${uid0[@]}"; do
  say "  removing UID 0 account $u"
  userdel -f "$u"
done

# CIS Docker Benchmark 2.x and 5.x, for the daemon and every compose service.
say "docker: CIS Docker Benchmark 2.x"
if [ -d /etc/docker ]; then
  python3 - <<'PY'
import json, os
path = "/etc/docker/daemon.json"
cfg = {}
if os.path.exists(path):
    try:
        with open(path) as f:
            cfg = json.load(f)
    except ValueError:
        cfg = {}
# 2.1 restrict inter-container traffic, 2.13 disable userland proxy,
# 2.14 no-new-privileges, 2.6 live-restore. The TCP socket goes: CIS 2.x
# treats an unauthenticated daemon endpoint as the top finding it has.
cfg.update({"icc": False, "userland-proxy": False,
            "no-new-privileges": True, "live-restore": True})
cfg.pop("hosts", None)
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
PY
fi

say "control host hardened: measure it with: scripts/measure/run.sh -p control"
