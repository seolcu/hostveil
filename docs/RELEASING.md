# Releasing Hostveil

Releases are cut by hand. The tag starts `.github/workflows/release.yml`. Release only when all of these hold:

1. `origin/main` passes `scripts/gate.sh` at the exact commit.
2. There is at least one user-visible change since the last tag.
3. Nothing on main is half-finished.
4. The version follows from the commit subjects: any `feat` means minor, otherwise patch. A major bump needs a maintainer to ask for it.

## Steps

- Write the entry in both `CHANGELOG.md` and `CHANGELOG.ko.md` (`### Features`/`### Bug Fixes`, `### 새 기능`/`### 버그 수정`) and land it through a PR. Move shipped roadmap items in both languages' `roadmap.html` and the roadmap diagrams in `README.md` and `README.ko.md` in the same PR.
- Write the release notes in English, then the Korean inside `<details>`. Images go under `site/assets/releases/<version>/`.
- Create the release:

```bash
gh release create vX.Y.Z --target "$(git rev-parse origin/main)" --title vX.Y.Z --notes-file notes.md
```

- `--target` is mandatory. Never move or delete a published tag.
- If Actions cannot allocate runners, create the release with `--draft` (no tag is created) and publish it later with `gh release edit vX.Y.Z --draft=false`.
