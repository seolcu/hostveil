# Contributing

Hostveil is a single Go binary that scans a Linux server, scores it and fixes
what it can.

## Setup

You need Go 1.26 and nothing else to build and test.

```bash
git clone https://github.com/seolcu/hostveil
cd hostveil
go build ./cmd/hostveil
go test ./...
```

**Do not run the binary on your own machine**, because it changes system files.
Use the demo VM, which has weak settings for Hostveil to find:

```bash
cd demo && ./run.sh up      # then: ./run.sh scan | web | shell | reset | halt
```

[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) covers the VM setup, the repository
layout and the website.

## Pull requests

Run the same checks as CI before you open one. The script fetches
`golangci-lint` and names each step that fails.

```bash
scripts/gate.sh
```

The title becomes the commit subject, and decides the version number and the
changelog entry. Write it as `fix(check): ...` or `feat(ui): ...`. CI accepts
only the scopes listed in `.github/workflows/pr-title.yml`.

`AGENTS.md` lists the rules the code follows. Read it before your first change.
Two of them come up most often:

- A checker that could not look at something must say so. It returns
  `Available() = false`, which skips the domain, or a `check.PartialError`, which
  marks it as partial. An empty result means that everything was checked and
  nothing was wrong.
- A fix is Auto only if it is safe to apply unattended: it can be rolled back,
  cannot cut off SSH access and has one correct form. Anything else is Review or
  Manual. The doc comment on `fix.Default()` in `internal/fix/register.go` has
  the full rule.

New checks are welcome. Include a test for a correct configuration that must not
trigger the check, as well as one that must.

## Reporting problems

Open an issue if Hostveil misses a problem or reports one wrongly, and include
the relevant config and what you expected. Report a vulnerability in Hostveil
itself privately, as described in [SECURITY.md](SECURITY.md).

## License

Contributions are made under the GPL-3.0, the same license as the project.
