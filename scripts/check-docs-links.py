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
import stat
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
FILES.extend(
    sorted(
        p
        for p in (ROOT / "docs").rglob("*.md")
        if "archive" not in p.relative_to(ROOT / "docs").parts
    )
)

FENCE_RE = re.compile(r"^\s*(```|~~~)")
BACKTICK_RUN_RE = re.compile(r"`+")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
HTML_ATTR_RE = re.compile(r"""(?i)(?:name|id)\s*=\s*["']([^"']+)["']""")
MAX_SLUG_INPUT = 4096
MAX_ANCHOR_FILE_BYTES = 2 * 1024 * 1024


def extract_markdown_targets(line: str) -> list[str]:
    targets: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        open_idx = line.find("[", i)
        if open_idx == -1:
            break
        close_idx = line.find("]", open_idx + 1)
        if close_idx == -1:
            break
        if close_idx + 1 < n and line[close_idx + 1] == "(":
            end_idx = line.find(")", close_idx + 2)
            if end_idx == -1:
                break
            targets.append(line[close_idx + 2 : end_idx])
            i = end_idx + 1
        else:
            i = close_idx + 1
    return targets


def extract_html_href_targets(line: str) -> list[str]:
    targets: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        start = line.find("href=", i)
        if start == -1:
            break
        pos = start + 5
        if pos >= n or line[pos] not in ("'", '"'):
            i = pos
            continue
        quote = line[pos]
        end = line.find(quote, pos + 1)
        if end == -1:
            break
        targets.append(line[pos + 1 : end])
        i = end + 1
    return targets


def extract_html_anchor_ids(line: str) -> list[str]:
    ids: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        start = line.find("<", i)
        if start == -1:
            break
        after = start + 2
        if after < n and line[start + 1] in ("a", "A") and line[after].isspace():
            end = line.find(">", after)
            if end == -1:
                break
            tag = line[after:end]
            for match in HTML_ATTR_RE.finditer(tag):
                ids.append(match.group(1))
            i = end + 1
        else:
            i = start + 1
    return ids


def strip_markdown_links(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        open_idx = -1
        if text[i] == "[":
            open_idx = i
        elif text[i] == "!" and i + 1 < n and text[i + 1] == "[":
            open_idx = i + 1
        if open_idx != -1:
            close_idx = text.find("]", open_idx + 1)
            if close_idx == -1:
                out.append(text[i:])
                break
            if close_idx + 1 < n and text[close_idx + 1] == "(":
                end_idx = text.find(")", close_idx + 2)
                if end_idx != -1:
                    out.append(text[open_idx + 1 : close_idx])
                    i = end_idx + 1
                    continue
                out.append(text[i:])
                break
            out.append(text[i:open_idx] + text[open_idx:close_idx])
            i = close_idx + 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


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
    text = strip_markdown_links(text[:MAX_SLUG_INPUT])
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
    try:
        is_markdown_file = path.suffix.lower() == ".md" and stat.S_ISREG(
            path.stat().st_mode
        )
    except OSError:
        is_markdown_file = False
    if is_markdown_file:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(MAX_ANCHOR_FILE_BYTES)
        except OSError:
            text = ""
        in_fence = False
        counts: dict[str, int] = {}
        for line in text.splitlines():
            if FENCE_RE.match(line):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for anchor_id in extract_html_anchor_ids(line):
                anchors.add(anchor_id)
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


def check_files(files: list[Path], root: Path) -> dict[str, object]:
    root = Path(root).resolve()
    cache: dict[Path, set[str]] = {}
    broken: list[str] = []
    local_links = 0
    anchors_checked = 0
    files_checked = 0
    for raw_path in files:
        path = Path(raw_path)
        try:
            label = path.resolve().relative_to(root)
        except (OSError, RuntimeError, ValueError):
            label = path
        try:
            file_mode = path.stat().st_mode
        except (OSError, ValueError):
            broken.append(f"{label}: cannot stat file")
            continue
        if not stat.S_ISREG(file_mode):
            broken.append(f"{label}: not a regular file")
            continue
        files_checked += 1
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            broken.append(f"{label}: cannot read file")
            continue
        for number, line in strip_code(lines):
            targets = extract_markdown_targets(line)
            targets.extend(extract_html_href_targets(line))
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
                    broken.append(f"{label}:{number}: target contains NUL byte {target}")
                    continue
                if file_part:
                    if file_part.startswith(("\\\\", "//")):
                        broken.append(f"{label}:{number}: unsupported UNC/network target {target}")
                        continue
                    try:
                        resolved = (path.parent / file_part).resolve()
                    except (OSError, RuntimeError, ValueError):
                        broken.append(f"{label}:{number}: cannot resolve target {target}")
                        continue
                    try:
                        resolved.relative_to(root)
                    except ValueError:
                        broken.append(f"{label}:{number}: target escapes repository root {target}")
                        continue
                    try:
                        target_mode = resolved.stat().st_mode
                    except (FileNotFoundError, NotADirectoryError):
                        broken.append(f"{label}:{number}: missing target {target}")
                        continue
                    except (OSError, ValueError):
                        broken.append(f"{label}:{number}: cannot stat target {target}")
                        continue
                    local_links += 1
                else:
                    resolved = path
                    target_mode = file_mode
                    local_links += 1
                if anchor and stat.S_ISREG(target_mode) and resolved.suffix.lower() == ".md":
                    anchors_checked += 1
                    if anchor not in anchors_for(resolved, cache):
                        try:
                            target_label = resolved.relative_to(root)
                        except ValueError:
                            target_label = resolved
                        broken.append(
                            f"{label}:{number}: missing anchor #{anchor} in {target_label}"
                        )
    return {
        "files_checked": files_checked,
        "local_links": local_links,
        "anchors_checked": anchors_checked,
        "broken": broken,
    }


def main() -> int:
    verbose = "--verbose" in sys.argv[1:]
    result = check_files(FILES, ROOT)
    broken = result["broken"]
    if verbose:
        for item in broken:
            print(item)
    print(
        f"docs link check: files={result['files_checked']} local_links={result['local_links']} "
        f"anchors={result['anchors_checked']} broken={len(broken)}"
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
