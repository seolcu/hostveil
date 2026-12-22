#!/usr/bin/env bash
# Easy on-demand control of the Hostveil demo VM. Nothing auto-starts:
# you bring the demo up only when you want it, and halt it when done.
#
#   ./run.sh up        boot the VM + rebuild Hostveil + start the vulnerable stacks
#   ./run.sh build     re-sync the repo and rebuild Hostveil in the VM
#   ./run.sh scan      run `hostveil scan` on the demo server
#   ./run.sh web       serve the dashboard at http://localhost:8787 (Ctrl-C to stop)
#   ./run.sh shell     open a shell on the demo server (then e.g. `hostveil`)
#   ./run.sh snapshot  save the current state as the clean baseline
#   ./run.sh reset     restore the clean baseline + restart stacks
#   ./run.sh halt      shut the VM down (nothing keeps running)
#   ./run.sh destroy   delete the VM entirely
set -euo pipefail
cd "$(dirname "$0")"
export VAGRANT_CWD="$PWD"

# demo/.env holds the AI variables ai_env_argv forwards and the VM size the
# Vagrantfile reads (see .env.example). set -a exports every name it assigns.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

# An unprivileged libvirt client defaults to qemu:///session, which has no
# management network: the VM boots, never gets an address, and vagrant gives up
# with "not yet ready for SSH". It also leaves a domain behind that makes the
# next attempt fail with "already taken". An explicit LIBVIRT_DEFAULT_URI wins.
if [ "$(uname -s)" = Linux ] && [ -z "${LIBVIRT_DEFAULT_URI:-}" ]; then
  export LIBVIRT_DEFAULT_URI=qemu:///system
fi

# That connection needs libvirtd running and this account in the libvirt group
# (the one-time setup in README.md). Skipped where there is no virsh, or where
# VirtualBox may be the provider.
if [ "${LIBVIRT_DEFAULT_URI:-}" = qemu:///system ] &&
  command -v virsh >/dev/null && ! command -v VBoxManage >/dev/null &&
  ! virsh -c qemu:///system version >/dev/null 2>&1; then
  cat >&2 <<'EOF'
Cannot reach libvirt at qemu:///system, so there is nothing to run the VM.
The usual two reasons, and their one-time fixes:

  sudo systemctl enable --now libvirtd     # the daemon is not running
  sudo usermod -aG libvirt "$USER"         # you are not in the group
                                           # (then log out and back in)

See "One-time setup" in demo/README.md.
EOF
  exit 1
fi

# vagrant-libvirt names the domain after this directory.
domain="$(basename "$PWD")_default"

# vagrant-libvirt forwards the port with a long-lived SSH -L process, which can
# outlive the VM. It then accepts localhost:8787 and forwards to an address that
# no longer exists. Only a tunnel that uses this checkout's key is stopped, and
# only when its domain is not running.
clear_stale_forward() {
  [ "$(uname -s)" = Linux ] || return 0
  command -v virsh >/dev/null || return 0

  state="$(virsh -c "${LIBVIRT_DEFAULT_URI:-qemu:///system}" domstate "$domain" 2>/dev/null || true)"
  [ "$state" = running ] && return 0

  key="$PWD/.vagrant/machines/default/libvirt/private_key"
  pids="$(ps -eo pid=,comm=,args= 2>/dev/null | awk -v key="IdentityFile=\"$key\"" '
    $2 == "ssh" && index($0, key) && index($0, " -L *:8787:") { print $1 }
  ')"
  [ -n "$pids" ] || return 0

  echo "==> stopping stale demo port forward on localhost:8787…"
  # The PID list is split into separate arguments.
  # shellcheck disable=SC2086
  kill $pids
}

# The forwarder binds IPv4 and IPv6 separately. If another process holds one of
# them, `vagrant up` still reports success and localhost reaches either service.
# A running demo is exempt, because its own forwarder is the listener.
require_free_web_port() {
  state="$(vagrant status --machine-readable 2>/dev/null | awk -F, '$3 == "state" { print $4; exit }')"
  [ "$state" = running ] && return 0

  used=false
  if command -v ss >/dev/null; then
    ss -H -ltn 'sport = :8787' 2>/dev/null | grep -q . && used=true
  elif command -v lsof >/dev/null; then
    lsof -nP -iTCP:8787 -sTCP:LISTEN >/dev/null 2>&1 && used=true
  fi
  [ "$used" = false ] && return 0

  cat >&2 <<'EOF'
Host port 8787 is already in use, so the demo dashboard cannot be forwarded
there. Stop the process using it and run this again. The port is not changed
silently because every demo command and URL intentionally uses localhost:8787.
EOF
  exit 1
}

# A domain Vagrant has no record of is left by a creation that did not finish.
# Vagrant reports it as "already taken". This only reports it, because deleting a
# virtual machine is the operator's decision.
warn_orphan_domain() {
  [ -f .vagrant/machines/default/libvirt/id ] && return 0
  command -v virsh >/dev/null || return 0
  virsh dominfo "$domain" >/dev/null 2>&1 || return 0
  # -c is spelled out because the exported URI does not reach the shell of the
  # person reading this.
  cat >&2 <<EOF
A libvirt domain named $domain exists, but Vagrant has no record of it, so it
will refuse to create one over the top. It holds nothing you can get at: an
unfinished VM never had a key inserted, so there is no way to log into it.
Remove it and run this again:

  virsh -c ${LIBVIRT_DEFAULT_URI:-qemu:///system} destroy $domain    # only if it is still running
  virsh -c ${LIBVIRT_DEFAULT_URI:-qemu:///system} undefine $domain --remove-all-storage
EOF
  exit 1
}

# Stacks have no restart policy, so they need starting after each boot.
start_stacks() {
  # Single quotes: $d must reach the guest shell unexpanded.
  # shellcheck disable=SC2016
  vagrant ssh -c 'for d in /opt/stacks/*/; do (cd "$d" && sudo docker compose up -d); done' 2>/dev/null
}

# `vagrant ssh -c` does not forward the host's environment, so these are written
# onto the guest's sudo command line, where `NAME=value` applies regardless of
# env_reset. Only variables the host has set are emitted. See demo/README.md for
# the providers.
ai_env_argv() {
  for name in HOSTVEIL_AI_PROVIDER HOSTVEIL_OLLAMA_HOST HOSTVEIL_OLLAMA_MODEL \
    ANTHROPIC_API_KEY HOSTVEIL_ANTHROPIC_MODEL \
    HOSTVEIL_OPENAI_BASE_URL HOSTVEIL_OPENAI_API_KEY HOSTVEIL_OPENAI_MODEL; do
    val="${!name:-}"
    [ -n "$val" ] && printf '%s=%q ' "$name" "$val"
  done
}

# `vagrant up` runs provisioners only when it creates the VM, and the build is in
# provision.sh. Without this, later boots run the first build.
rebuild() {
  vagrant rsync
  vagrant ssh -c 'cd /hostveil && sudo /usr/local/go/bin/go build -o /usr/local/bin/hostveil ./cmd/hostveil' && return 0

  # A missing compiler usually means the first `up` timed out before provision.sh
  # finished (see Troubleshooting in README.md). Vagrant records the VM as
  # provisioned anyway, so the next `up` skips it.
  vagrant ssh -c 'test -x /usr/local/go/bin/go' >/dev/null 2>&1 && return 1
  cat >&2 <<'EOF'

There is no Go toolchain in the VM, so provisioning never finished: this is
a half-built machine. Finish it:

  vagrant provision

If it dies again at a download timing out, the VM has no route to the
internet: see "The VM has no internet during vagrant up" in demo/README.md.
EOF
  exit 1
}

case "${1:-up}" in
  up)
    clear_stale_forward
    warn_orphan_domain
    require_free_web_port
    vagrant up
    echo "==> rebuilding Hostveil from the synced source…"
    rebuild
    echo "==> starting vulnerable stacks…"
    start_stacks
    echo "Ready.  ./run.sh scan   |   ./run.sh web   |   ./run.sh shell"
    ;;
  build)
    rebuild
    echo "Rebuilt /usr/local/bin/hostveil from the current working tree."
    ;;
  scan)
    # Every argument after `scan` is quoted for the guest shell.
    shift
    extra=""
    for arg in "$@"; do extra+=" $(printf '%q' "$arg")"; done
    vagrant ssh -c "sudo $(ai_env_argv)hostveil scan${extra}"
    ;;
  web)
    # 0.0.0.0 so Vagrant's port forward can reach the listener. The browser still
    # addresses it as localhost, which the dashboard's Host allowlist checks.
    echo "Dashboard: http://localhost:8787   (open the URL printed below; it carries the access token)"
    vagrant ssh -c "sudo $(ai_env_argv)hostveil serve --addr 0.0.0.0:8787"
    ;;
  shell)   vagrant ssh ;;
  snapshot) vagrant snapshot save clean && echo "Saved snapshot 'clean'." ;;
  reset)
    vagrant snapshot restore clean
    # The snapshot carries the binary it was taken with.
    echo "==> rebuilding Hostveil from the synced source…"
    rebuild
    echo "==> restarting vulnerable stacks…"
    start_stacks
    echo "Restored to the clean vulnerable baseline."
    ;;
  halt)
    vagrant halt
    clear_stale_forward
    ;;
  destroy)
    vagrant destroy -f
    clear_stale_forward
    ;;
  *)
    echo "usage: ./run.sh {up|build|scan|web|shell|snapshot|reset|halt|destroy}" >&2
    exit 2
    ;;
esac
