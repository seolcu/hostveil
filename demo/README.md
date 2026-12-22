# Hostveil demo VM

This directory builds an Ubuntu 24.04 VM with weak security settings, so you can
try Hostveil without touching a real server. It runs real services in Docker, and
fixes and rollbacks change the VM for real.

```bash
cd demo
./run.sh up           # build and start the VM (a few minutes the first time)
./run.sh shell        # open a shell on it
hostveil scan         # inside the VM
```

## Setup

You need Vagrant and a program that runs the VM.

### Fedora

```bash
sudo dnf install -y vagrant vagrant-libvirt qemu-kvm libvirt virt-install
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt "$USER"     # then log out and in again
```

### Debian and Ubuntu

```bash
sudo apt install vagrant vagrant-libvirt qemu-kvm libvirt-daemon-system
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt "$USER"     # then log out and in again
```

### macOS and Windows

1. Install [Vagrant](https://developer.hashicorp.com/vagrant/install).
2. Install [VirtualBox](https://www.virtualbox.org/wiki/Downloads).
3. Run `vagrant plugin install vagrant-disksize`.

On Windows, VirtualBox conflicts with Hyper-V and WSL2, so turn Hyper-V off or
use a provider based on it. Without a bash shell, use the
[Vagrant commands](#vagrant-commands) in place of `run.sh`.

On a Mac with Apple Silicon, the default box does not run under VirtualBox. Use
an arm64 Ubuntu box with another provider, such as QEMU or Parallels.

### Disk and memory

The VM has a 24 GB disk, which takes only the space it uses. VirtualBox needs the
plugin above for that. Without it the disk is 8.7 GB, and Trivy can run out of
room for large images. Hostveil then marks the CVE domain as partial, and its
score is too high. An existing VM keeps its old disk until you run
`./run.sh destroy` and `./run.sh up`.

The VM has 2 GB of memory. If a scan reports `CVEs partial: ... signal: killed`,
Trivy ran out of it. Put `HOSTVEIL_DEMO_MEMORY=4096` in `demo/.env` before you
create the VM. For an existing libvirt VM, shut it down and run:

```bash
virsh -c qemu:///system setmaxmem demo_default 4G --config
virsh -c qemu:///system setmem demo_default 4G --config
./run.sh up
```

## Commands

```bash
./run.sh up        # start the VM, rebuild Hostveil and start the services
./run.sh build     # copy your source into the VM and rebuild Hostveil
./run.sh scan      # run a scan
./run.sh web       # start the dashboard (Ctrl-C to stop)
./run.sh shell     # open a shell in the VM
./run.sh snapshot  # save the current state
./run.sh reset     # return to the saved state
./run.sh halt      # shut the VM down
./run.sh destroy   # delete the VM
```

`./run.sh web` prints a URL such as `http://localhost:8787/?t=...`. Open all of
it, because the dashboard refuses requests without the token.

Inside the VM, `hostveil` runs itself again under `sudo`. To see a scan without
root, run `HOSTVEIL_NO_SUDO=1 hostveil scan`.

### Vagrant commands

`vagrant up` and `vagrant ssh` work too. On Linux, first run
`export LIBVIRT_DEFAULT_URI=qemu:///system`. Otherwise the VM gets no network
address and Vagrant stops with "not yet ready for SSH".

`vagrant up` does not rebuild Hostveil in an existing VM and does not start the
services after a reboot. After editing the source, run one of these:

```bash
vagrant rsync && vagrant provision
vagrant rsync && vagrant ssh -c 'cd /hostveil && sudo /usr/local/go/bin/go build -o /usr/local/bin/hostveil ./cmd/hostveil'
```

## AI explanations (optional)

`hostveil explain <id> --ai` and the "Explain with AI" button need a model. To
set one up for `scan` and `web`, copy the example file, uncomment one provider
and add its key:

```bash
cp .env.example .env
$EDITOR .env
./run.sh web
```

Git ignores `.env`. You can also export the same variables before you call
`run.sh`. Inside `./run.sh shell` they are not set, so export them there again.
[AI explanations](https://hostveil.seolcu.com/docs/ai) lists the variables.

## Presenting with `ssh homelab`

On Linux with libvirt, you can make the VM reachable as an ordinary SSH host. Run
this once, with an internet connection:

```bash
./run.sh up && ./homelab setup
```

After that:

```bash
ssh homelab          # starts the VM if it is off
hostveil             # TUI
hostveil web         # prints a URL that opens on the laptop
```

On the laptop, `homelab reset` returns the VM to its first state in a few
seconds, and `homelab off` shuts it down. `setup` also stores Trivy's database in
the VM, so CVE scans work without internet.

## Demo script (5 minutes)

1. Run `hostveil scan` and show the low score and the findings.
2. Run `hostveil explain compose.ds018 --service redis`, a database open to the
   network.
3. Run `hostveil fix ssh.rootlogin`. It shows the change, backs up the file and
   applies it. `hostveil rollback <id>` restores the file.
4. Run `hostveil fix --all` and agree to recreate the containers.
5. Run `hostveil scan` again to show the higher score and what was resolved.
6. Run `hostveil web` in `ssh homelab` and repeat this in the browser.

## Reset between demos

Save a snapshot after the first `./run.sh up`, and restore it whenever you want
the weak settings back:

```bash
./run.sh snapshot
./run.sh reset
```

## Troubleshooting

### "Name demo_default of domain about to create is already taken"

An earlier attempt left an unfinished VM behind. Remove it and start again:

```bash
virsh -c qemu:///system destroy demo_default        # only if it is still running
virsh -c qemu:///system undefine demo_default --remove-all-storage
```

### No internet in the VM on Linux

If Docker runs on your computer, it blocks forwarded traffic, and the setup stops
with `curl: (28) ... Timeout was reached`. DNS and ping to the gateway still work.
Allow the VM's network to forward traffic:

```bash
br=$(virsh -c qemu:///system net-dumpxml vagrant-libvirt |
  sed -n "s/.*<bridge name='\([^']*\)'.*/\1/p")
sudo firewall-cmd --permanent --direct --add-rule ipv4 filter FORWARD 0 \
  -i "$br" -j ACCEPT
sudo firewall-cmd --permanent --direct --add-rule ipv4 filter FORWARD 0 \
  -o "$br" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo firewall-cmd --reload
```

Then run `vagrant provision` to finish the setup.

The command reads the bridge name because the VM uses the `vagrant-libvirt`
network and not `virbr0`. Keep `--permanent`, or the rules are gone after a
reboot. The second rule lets only replies in, so nobody outside can connect to
the VM and its weak services. VirtualBox does not have this problem.

## Weak settings in the VM

`hostveil fix --all` fixes most of these.

| Domain | Problem | Findings |
|---|---|---|
| Docker / Compose | Postgres and Redis, Adminer (an admin panel) and an nginx app open on every interface; no `no-new-privileges` and no restart policy | `compose.ds018`, `compose.ds019`, `compose.dr002`, `compose.ds006`, `compose.ds008` |
| SSH | Root login (with a locked root password), empty passwords, a high `MaxAuthTries`, X11 forwarding, no keepalive limits | `ssh.rootlogin`, `ssh.emptypasswords` and others |
| Firewall | `ufw` is on, but Docker opens the service ports around it | `firewall.docker-bypass` |
| Auto-updates | unattended-upgrades and sysstat are off | `updates.disabled`, `updates.sysstat-disabled` |
| File permissions | Every account can read `/etc/shadow` | `fileperms.shadow` |
| AI agent runtimes | An OpenClaw config without control UI login checks, with elevated commands and private network access; readable credentials | `agent.control-ui-insecure`, `agent.elevated-enabled`, `agent.secret-exposed` and others |
| Kernel hardening | `ptrace_scope` and `perf_event_paranoid` relaxed, Ubuntu's other defaults, and loadable rare network protocols | `sysctl.ptrace-scope`, `sysctl.module-dccp` and others |
| Docker daemon | live-restore is off, which is the default | `dockerd.live-restore` |

These remain after `fix --all`:

- `ssh.allowtcpforwarding`, because `ssh homelab` uses it for the dashboard.
- `accounts.sudo-nopasswd`, because Vagrant needs it.
- `dockerd.userns-remap`, because it moves every image to new storage.
- `cve.*`, for vulnerabilities in Ubuntu packages and in the container images.

OpenClaw and Hermes Agent are not installed. `provision.sh` writes only their
configuration files, which is what Hostveil reads.

The services are in `stacks/`, the SSH and agent settings in `seed/`, and the VM
itself in `Vagrantfile` and `provision.sh`.
