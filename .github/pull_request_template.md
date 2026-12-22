<!--
Title: `type(scope): ...`, e.g. `fix(check): ...` or `feat(ui): ...`. It becomes
the commit subject and decides the version and the changelog entry. The allowed
scopes are in .github/workflows/pr-title.yml.
-->

## What and why

<!-- What does this change do, and which problem does it solve? Link any issue: Closes #123 -->

## Checklist

- [ ] `scripts/gate.sh` passes.
- [ ] For a new or changed check: there is a test for a correct configuration that must **not** trigger it.
- [ ] For a UI change: a screenshot is included.
- [ ] A check that could not look at something reports skipped or partial (see AGENTS.md).
