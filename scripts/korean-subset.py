#!/usr/bin/env python3
"""Rebuild site/assets/fonts/: the Korean webfonts the Korean site is set in.

    pip install fonttools brotli
    python3 scripts/korean-subset.py

The site's Latin webfonts have no Hangul, and the system font for it differs on
every machine, so the Korean pages carry Noto Sans KR.

The full face is megabytes, so this keeps only the syllables the site uses. A
new syllable then falls back to a system font in the middle of a word. The
script writes a manifest of what it built, and internal/docs/koreanfont_test.go
fails when a page uses a syllable outside it.

Every @font-face in site/korean.css has a unicode-range of the Hangul blocks,
so Latin text keeps the site's Latin faces and is left out of the subset.

woff2 output depends on the fonttools and brotli versions, so the result is not
byte-reproducible and is not in the `git diff --exit-code site/` gate.
"""

from __future__ import annotations

import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
KO_HTML = ROOT / "site" / "ko"
OUT = ROOT / "site" / "assets" / "fonts"

# Pinned to a commit, because google/fonts rebuilds these files in place. The
# digest is checked too.
UPSTREAM = "https://raw.githubusercontent.com/google/fonts/e1118da94a8cb00cf6d06cdac9ef13eb1e5c6ab7"

SOURCES = [
    {
        "family": "Noto Sans KR",
        "kind": "variable",
        "path": "ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf",
        "sha256": "194018e6b2b293a7964f037b25c0249ce1418bc9ab3c971060a03aa57861e252",
        "license": "ofl/notosanskr/OFL.txt",
        "license_out": "NotoSansKR-OFL.txt",
        "weights": [400, 700],
        "stem": "NotoSansKR",
    },
]

# The blocks site/korean.css declares as the unicode-range. The jamo blocks cover
# a stray jamo or a decomposed syllable.
HANGUL_BLOCKS = [
    (0x1100, 0x11FF),  # Hangul Jamo
    (0x3130, 0x318F),  # Hangul Compatibility Jamo
    (0xA960, 0xA97F),  # Hangul Jamo Extended-A
    (0xAC00, 0xD7A3),  # Hangul Syllables
    (0xD7B0, 0xD7FF),  # Hangul Jamo Extended-B
]


def in_hangul(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in HANGUL_BLOCKS)


def site_hangul() -> list[str]:
    """Every Hangul codepoint the generated Korean site contains.

    Attributes count too: a title attribute is shown in a tooltip.
    """
    pages = sorted(KO_HTML.rglob("*.html"))
    if not pages:
        sys.exit(f"no pages under {KO_HTML}; run `go run ./cmd/sitegen` first")
    seen: set[str] = set()
    for page in pages:
        seen.update(c for c in page.read_text(encoding="utf-8") if in_hangul(c))
    if not seen:
        sys.exit(f"{len(pages)} Korean pages and no Hangul in any of them; something is wrong")
    return sorted(seen)


def fetch(url: str, want: str | None, dest: pathlib.Path) -> bytes:
    print(f"  fetching {url.rsplit('/', 1)[-1]}")
    with urllib.request.urlopen(url, timeout=60) as r:  # noqa: S310 - pinned https URL
        blob = r.read()
    got = hashlib.sha256(blob).hexdigest()
    if want and got != want:
        sys.exit(
            f"{url}\n  expected sha256 {want}\n  got      sha256 {got}\n"
            "  Upstream changed. Look at what changed before bumping the digest:\n"
            "  a new version of the face means the shipped subset and the one this\n"
            "  builds are two different fonts under one name."
        )
    dest.write_bytes(blob)
    return blob


def run(*argv: str) -> None:
    proc = subprocess.run(argv, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"{argv[0]} failed:\n{proc.stdout}\n{proc.stderr}")


def main() -> None:
    for tool in ("fonttools", "pyftsubset"):
        if shutil.which(tool) is None:
            sys.exit(f"{tool} not found; pip install fonttools brotli")

    chars = site_hangul()
    print(f"{len(chars)} distinct Hangul codepoints across {len(list(KO_HTML.rglob('*.html')))} Korean pages")

    OUT.mkdir(parents=True, exist_ok=True)
    built: list[tuple[str, int]] = []

    def subset(src: dict, static: pathlib.Path, served_weight: int) -> None:
        out = OUT / f"{src['stem']}-{served_weight}.woff2"
        run(
            "pyftsubset",
            str(static),
            f"--output-file={out}",
            "--flavor=woff2",
            "--text=" + "".join(chars),
            # Modern Korean is precomposed syllables, one codepoint to one glyph,
            # so the layout tables are not needed.
            "--layout-features=",
            "--no-hinting",
            "--drop-tables+=DSIG",
            "--name-IDs=0,1,2,3,4,6,13,14",
        )
        built.append((out.name, out.stat().st_size))
        print(f"  {out.name}  {out.stat().st_size / 1024:.0f} KB")

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        for src in SOURCES:
            print(f"{src['family']}:")
            fetch(f"{UPSTREAM}/{src['license']}", None, OUT / src["license_out"])

            vf = tmpdir / f"{src['stem']}-VF.ttf"
            fetch(f"{UPSTREAM}/{src['path']}", src["sha256"], vf)
            for weight in src["weights"]:
                static = tmpdir / f"{src['stem']}-{weight}.ttf"
                run("fonttools", "varLib.instancer", "-q", "-o", str(static), str(vf), f"wght={weight}")
                subset(src, static, weight)

    manifest = OUT / "coverage.txt"
    body = [
        "# Generated by scripts/korean-subset.py. Do not edit by hand.",
        "#",
        "# The Korean webfonts under site/assets/fonts/ carry exactly the Hangul",
        "# below and nothing else. internal/docs/koreanfont_test.go reads this file",
        "# and fails the build when the Korean site uses a syllable that is not in",
        "# it, which would otherwise be one character silently rendered by the",
        "# reader's system font in the middle of a word.",
        "#",
        "# Re-run the script after editing Korean copy in cmd/sitegen/content/ko/.",
        "",
        f"upstream {UPSTREAM}",
    ]
    for src in SOURCES:
        clean = src["path"].replace("%5B", "[").replace("%5D", "]")
        body.append(f"source {clean} sha256:{src['sha256']}")
    for name, size in built:
        digest = hashlib.sha256((OUT / name).read_bytes()).hexdigest()
        body.append(f"font {name} {size} sha256:{digest}")
    body.append(f"codepoints {len(chars)}")
    body.append("")
    for i in range(0, len(chars), 64):
        body.append("".join(chars[i : i + 64]))
    body.append("")
    manifest.write_text("\n".join(body), encoding="utf-8")

    total = sum(size for _, size in built)
    print(f"\n{manifest.relative_to(ROOT)}: {len(chars)} codepoints, {total / 1024:.0f} KB of woff2 in total")


if __name__ == "__main__":
    main()
