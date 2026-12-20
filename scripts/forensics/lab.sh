#!/usr/bin/env bash
# Run the forensics experiments on QEMU/KVM alone, with no Vagrant.
#
#   ./lab.sh images       boot the Ubuntu cloud image once and keep two disks:
#                         "web" (provision.sh) and "stack" (web + stack.sh)
#   ./lab.sh e1 ... e8    one experiment, each from a fresh copy of its disk
#   ./lab.sh all          every experiment, then score.py
#   ./lab.sh ssh [CMD]    get into the VM as the last experiment left it
#   ./lab.sh down
#
# e4 runs in containers (podman) and needs no VM. Results land in results/.
set -Eeuo pipefail
cd "$(dirname "$0")"
REPO=$(cd ../.. && pwd)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/hostveil/fx
PORT=${HOSTVEIL_FX_PORT:-2230}
IMAGE_URL=https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
# The commit of Atomic Red Team that experiment 3 takes its tests from.
ART_COMMIT=a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6
KEY=$CACHE/id_ed25519
# Each port is its own VM, so experiments can run side by side.
RUN=$CACHE/vm-$PORT
mkdir -p results .bin "$RUN"

SSHOPTS=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=15)
vm() { ssh "${SSHOPTS[@]}" -p "$PORT" ubuntu@127.0.0.1 "$@"; }

down() {
  [[ -f $RUN/pid ]] || return 0
  local pid; pid=$(cat "$RUN/pid")
  kill "$pid" 2>/dev/null || true
  while kill -0 "$pid" 2>/dev/null; do sleep 0.3; done
  rm -f "$RUN/pid"
}

wait_ssh() {
  local start=$SECONDS
  until vm true 2>/dev/null; do
    ((SECONDS - start < 300)) || { echo "lab: the VM did not come up; see $RUN/serial.log" >&2; exit 1; }
    sleep 2
  done
}

boot() { # DISK
  qemu-system-x86_64 -enable-kvm -cpu host -m 2048 -smp 2 \
    -drive "file=$1,if=virtio,cache=unsafe" -drive "file=$CACHE/seed.iso,media=cdrom" \
    -monitor "unix:$RUN/monitor,server,nowait" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22" -device virtio-net-pci,netdev=n0 \
    -display none -serial "file:$RUN/serial.log" -daemonize -pidfile "$RUN/pid"
  wait_ssh
}

push() {
  tar -c --exclude=results --exclude=.vagrant --exclude=__pycache__ . | vm "sudo rm -rf /fx && sudo mkdir /fx && sudo tar -x --no-same-owner -C /fx"
}

fresh() { # web|stack
  down
  rm -f "$RUN/run.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "$CACHE/$1.qcow2" "$RUN/run.qcow2"
  boot "$RUN/run.qcow2"
  push
}

keep() { # NAME: shut the VM down and keep its disk
  vm "sudo rm -rf /fx; sudo cloud-init clean --logs >/dev/null 2>&1; sudo touch /etc/cloud/cloud-init.disabled; sudo poweroff" || true
  local pid; pid=$(cat "$RUN/pid")
  while kill -0 "$pid" 2>/dev/null; do sleep 0.5; done
  rm -f "$RUN/pid"
  mv "$CACHE/build.qcow2" "$CACHE/$1.qcow2"
}

images() {
  [[ -f $CACHE/noble.img ]] || curl -fL -o "$CACHE/noble.img" "$IMAGE_URL"
  [[ -f $KEY ]] || ssh-keygen -q -t ed25519 -N '' -f "$KEY"
  printf '#cloud-config\nusers:\n  - name: ubuntu\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    ssh_authorized_keys: ["%s"]\n' "$(cat "$KEY.pub")" > "$CACHE/user-data"
  printf 'instance-id: fxlab\nlocal-hostname: fxlab\n' > "$CACHE/meta-data"
  genisoimage -quiet -output "$CACHE/seed.iso" -volid cidata -joliet -rock "$CACHE/user-data" "$CACHE/meta-data"
  down
  rm -f "$CACHE"/{build,web,stack}.qcow2
  qemu-img create -q -f qcow2 -F qcow2 -b "$CACHE/noble.img" "$CACHE/build.qcow2" 20G
  boot "$CACHE/build.qcow2"; push
  vm "cloud-init status --wait >/dev/null; sudo /fx/provision.sh"
  keep web
  stack
}

stack() {
  down
  rm -f "$CACHE"/{build,stack}.qcow2
  qemu-img create -q -f qcow2 -F qcow2 -b "$CACHE/web.qcow2" "$CACHE/build.qcow2"
  boot "$CACHE/build.qcow2"; push
  vm "sudo /fx/stack.sh"
  keep stack
}

build() {
  (cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
     -ldflags "-X main.version=$(git describe --tags --always)-forensics" -o scripts/forensics/.bin/hostveil ./cmd/hostveil)
}

fetch() { rm -rf "results/$1"; vm "sudo tar -C /root/results -cz $1" | tar -C results -xz; }
baseline="sudo rkhunter --propupd --nocolors >/dev/null 2>&1 || true"

e1() {
  fresh web
  vm "$baseline; sudo /fx/run-tools.sh e1-clean; sudo /fx/seed.sh all && sudo /fx/run-tools.sh e1-attacked"
  fetch e1-clean; fetch e1-attacked
}

e2() {
  local arm
  for arm in default ready; do
    fresh web
    if [[ $arm == ready ]]; then vm "sudo /fx/readiness.sh"; fi
    vm "sudo /fx/seed.sh e2; sudo systemctl reboot" || true
    sleep 5; wait_ssh; push
    vm "sudo /fx/run-tools.sh e2-$arm triage"
    fetch "e2-$arm"
  done
  vm "sudo cat /root/readiness-before.json" > results/e2-ready/readiness-before.json
  vm "sudo cat /root/readiness-after.json" > results/e2-ready/readiness-after.json
}

SHARDS=${HOSTVEIL_FX_SHARDS:-3}
e3() {
  [[ -d $CACHE/art/atomics ]] || git clone -q https://github.com/redcanaryco/atomic-red-team "$CACHE/art"
  git -C "$CACHE/art" checkout -q "$ART_COMMIT" 2>/dev/null || { git -C "$CACHE/art" fetch -q --depth 1 origin "$ART_COMMIT"; git -C "$CACHE/art" checkout -q "$ART_COMMIT"; }
  rm -rf results/e3; mkdir -p results/e3
  local i pids=()
  for ((i = 0; i < SHARDS; i++)); do
    HOSTVEIL_FX_PORT=$((PORT + 10 + i)) "$0" e3-shard "$i" > "results/e3/log-$i.txt" 2>&1 & pids+=($!)
  done
  for i in "${pids[@]}"; do wait "$i"; done
}

e3_shard() { # I
  fresh web
  tar -C "$CACHE/art" -c atomics | vm "sudo mkdir -p /opt/art && sudo tar -x --no-same-owner -C /opt/art"
  # What the tests' own prerequisite steps would otherwise install each time.
  vm "sudo DEBIAN_FRONTEND=noninteractive sh -c 'apt-get update -q && apt-get install -y -q gcc make at linux-headers-\$(uname -r)' >/dev/null 2>&1; $baseline; sudo mkdir -p /var/lib/lynis"
  python3 atomic.py "$CACHE/art" "$PORT" "$KEY" "$RUN/monitor" "results/e3/${HOSTVEIL_FX_ONLY:+redo-}shard-$1.json" "$1/$SHARDS"
  down
}

e4() { python3 distros.py; }
e5() { fresh stack; vm "sudo /fx/tamper.sh"; fetch e5; }
e6() { fresh web; vm "sudo python3 /fx/scale.py"; fetch e6; }
e7() { fresh stack; vm "$baseline; sudo /fx/containers.sh"; fetch e7; }
e8() { fresh stack; vm "$baseline; sudo /fx/workload.sh"; fetch e8; }

main() {
  case ${1:-} in
    images) images ;;
    stack) stack ;;
    e[1-8]) build; "$1" ;;
    e3-shard) e3_shard "$2" ;;
    all) build; for e in e1 e2 e3 e4 e5 e6 e7 e8; do "$e"; done; down; python3 score.py; python3 score2.py ;;
    ssh) shift; vm "$@" ;;
    down) down ;;
    *) sed -n '2,12p' "$0"; exit 2 ;;
  esac
}
main "$@"
