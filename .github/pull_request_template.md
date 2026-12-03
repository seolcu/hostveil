<!--
Title: conventional and with a scope from the allowlist, e.g. `fix(check): ...`,
`feat(ui): ...`. The title becomes the squashed commit subject and drives the
version bump and changelog, so put the component in the SCOPE, never the type.
The allowlist is in .github/workflows/pr-title.yml. CI enforces it.
-->

## What and why

<!-- What does this change do, and what problem does it solve? Link any issue: Closes #123 -->

## Checklist

- [ ] Title is conventional with a valid scope (`type(scope): ...`).
- [ ] Ran `scripts/gate.sh` locally and it passes.
- [ ] For a new or changed detection rule: added the case that must **not** trigger it as well as the one that must.
- [ ] For a UI change: included a screenshot, or confirmed the TUI/web layering tests still pass.
- [ ] The score stays accurate; a checker that can't look reports skipped/degraded, it never passes "couldn't look" off as "nothing there" (see AGENTS.md invariants).
