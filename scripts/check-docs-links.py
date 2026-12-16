#!/usr/bin/env python3
"""Check local Markdown links and anchors in repository documentation.

Scans README.md, CONTRIBUTING.md, SECURITY.md and docs/**/*.md. External
URLs (http/https/mailto/etc.) are skipped; local relative file links must
exist, and links to Markdown headings (#anchor) must match a GitHub-style
heading slug or an explicit HTML anchor/id in the target file.

Usage (from the repository root):
    python scripts/check-docs-links.py [--verbose]

Exit code 0 when all local links/anchors resolve, 1 otherwise.
"""
from __future__ import annotations

import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
FILES = [
    ROOT / "README.md",
    ROOT / "CONTRIBUTING.md",
    ROOT / "SECURITY.md",
]
FILES.extend(sorted((ROOT / "docs").rglob("*.md")))

FENCE_RE = re.compile(r"^\s*(```|~~~)")
BACKTICK_RUN_RE = re.compile(r"`+")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\n]+)\)")
HTML_LINK_RE = re.compile(r"""href=["']([^"']+)["']""")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
HTML_ANCHOR_RE = re.compile(r"""<a\s+[^>]*(?:name|id)=["']([^"']+)["']""", re.IGNORECASE)
MAX_SLUG_INPUT = 4096
MAX_ANCHOR_FILE_BYTES = 2 * 1024 * 1024


def strip_inline_code(line: str) -> str:
    """Replace inline code spans with spaces using a linear backtick-run pass."""
    runs = [(m.start(), m.end(), m.end() - m.start()) for m in BACKTICK_RUN_RE.finditer(line)]
    if not runs:
        return line
    next_same: list[int | None] = [None] * len(runs)
    last_by_len: dict[int, int] = {}
    for idx in range(len(runs) - 1, -1, -1):
        length = runs[idx][2]
        next_same[idx] = last_by_len.get(length)
        last_by_len[length] = idx
    out: list[str] = []
    pos = 0
    idx = 0
    while idx < len(runs):
        start, end, _length = runs[idx]
        close = next_same[idx]
        if close is not None:
            out.append(line[pos:end])
            out.append(" " * (runs[close][0] - end))
            out.append(line[runs[close][0] : runs[close][1]])
            pos = runs[close][1]
            idx = close + 1
        else:
            out.append(line[pos:end])
            pos = end
            idx += 1
    out.append(line[pos:])
    return "".join(out)


def slugify(text: str) -> str:
    text = text[:MAX_SLUG_INPUT]
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").replace("*", "").lower()
    out = []
    for ch in text:
        if ch == " ":
            out.append("-")
        elif ch in ("-", "_"):
            out.append(ch)
        else:
            category = unicodedata.category(ch)
            if category[0] in ("L", "N") or category == "Mn":
                out.append(ch)
    return "".join(out)


def anchors_for(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    if path in cache:
        return cache[path]
    anchors: set[str] = set()
    if path.suffix.lower() == ".md" and path.is_file():
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(MAX_ANCHOR_FILE_BYTES)
        in_fence = False
        counts: dict[str, int] = {}
        for line in text.splitlines():
            if FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for match in HTML_ANCHOR_RE.finditer(line):
                anchors.add(match.group(1))
            heading = HEADING_RE.match(line)
            if heading:
                base = slugify(heading.group(2))
                if not base:
                    continue
                index = counts.get(base, 0)
                counts[base] = index + 1
                anchors.add(base if index == 0 else f"{base}-{index}")
    cache[path] = anchors
    return anchors


def strip_code(lines: list[str]) -> list[tuple[int, str]]:
    out = []
    in_fence = False
    for number, line in enumerate(lines, start=1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        out.append((number, strip_inline_code(line)))
    return out


def parse_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    else:
        # Drop an optional Markdown link title: (path "title")
        parts = target.split(None, 1)
        if len(parts) == 2 and parts[1][:1] in ('"', "'"):
            target = parts[0]
    return target


def main() -> int:
    verbose = "--verbose" in sys.argv[1:]
    cache: dict[Path, set[str]] = {}
    broken: list[str] = []
    local_links = 0
    anchors_checked = 0
    files_checked = 0
    for path in FILES:
        if not path.is_file():
            continue
        files_checked += 1
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for number, line in strip_code(lines):
            targets = [m.group(1) for m in LINK_RE.finditer(line)]
            targets.extend(m.group(1) for m in HTML_LINK_RE.finditer(line))
            for raw in targets:
                target = parse_target(raw)
                if not target or target.startswith("#") and len(target) == 1:
                    continue
                if SCHEME_RE.match(target) or target.startswith("//"):
                    continue
                file_part, _, anchor = target.partition("#")
                file_part = unquote(file_part)
                anchor = unquote(anchor)
                if "\x00" in file_part or "\x00" in anchor:
                    broken.append(
                        f"{path.relative_to(ROOT)}:{number}: target contains NUL byte {target}"
                    )
                    continue
                if file_part:
                    if file_part.startswith(("\\\\", "//")):
                        broken.append(
                            f"{path.relative_to(ROOT)}:{number}: unsupported UNC/network target {target}"
                        )
                        continue
                    try:
                        resolved = (path.parent / file_part).resolve()
                    except (OSError, RuntimeError, ValueError):
                        broken.append(
                            f"{path.relative_to(ROOT)}:{number}: cannot resolve target {target}"
                        )
                        continue
                    try:
                        resolved.relative_to(ROOT)
                    except ValueError:
                        broken.append(
                            f"{path.relative_to(ROOT)}:{number}: target escapes repository root {target}"
                        )
                        continue
                    try:
                        exists = resolved.exists()
                    except (OSError, ValueError):
                        exists = False
                    if not exists:
                        broken.append(f"{path.relative_to(ROOT)}:{number}: missing target {target}")
                        continue
                    local_links += 1
                else:
                    resolved = path
                    local_links += 1
                if anchor and resolved.is_file() and resolved.suffix.lower() == ".md":
                    anchors_checked += 1
                    if anchor not in anchors_for(resolved, cache):
                        broken.append(
                            f"{path.relative_to(ROOT)}:{number}: missing anchor #{anchor} in {resolved.relative_to(ROOT)}"
                        )
    if verbose:
        for item in broken:
            print(item)
    print(
        f"docs link check: files={files_checked} local_links={local_links} "
        f"anchors={anchors_checked} broken={len(broken)}"
    )
    if broken:
        for item in broken[:80]:
            print(item)
        if len(broken) > 80:
            print(f"... and {len(broken) - 80} more")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
