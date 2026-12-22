# Security policy

## Reporting a vulnerability

Report security issues through GitHub's
[private vulnerability reporting](https://github.com/seolcu/hostveil/security/advisories/new),
and do not open a public issue. Describe what you did, what happened and what you
expected. A proof of concept helps but is not required.

We aim to answer within a week. Hostveil is maintained by a small team, so it can
take longer.

## Supported versions

Only the latest release gets fixes. If you run an older one, update first and
check whether the problem is still there.

## In scope

Hostveil runs as root on the machine it checks. These are vulnerabilities:

- A fix that corrupts a config file or writes outside its declared path.
- A file fix that is written without a valid backup, or that rollback cannot
  restore.
- Command injection through scanned data, such as a container name, image tag,
  file path or config value that ends up being run as a command.
- Access to the web dashboard without its token, from another origin or through
  DNS rebinding. The dashboard listens on loopback by default.
- Leaking what Hostveil reads, such as `/etc/shadow`, SSH keys or secrets in
  Compose files, into a report, a file other accounts can read, or off the host.
- Making the automatic `sudo` step (`cmd/hostveil/elevate.go`) run a different
  program.
- A published release that does not match its source.

## Not in scope

- Findings that Hostveil misses or reports wrongly, and disagreements about a
  severity or the score. Open a public issue.
- Vulnerabilities in the software Hostveil checks, such as Docker or OpenSSH.
  Report them to that project.
- Attacks that need root on the host already.

## Releases

GitHub Actions builds each release from a tag on `main` and publishes checksums,
SBOMs and a provenance attestation. `scripts/install.sh` verifies the checksum
before it installs.
