#!/usr/bin/env python3
"""Collect proof that Nrea was built with OpenCode routed through Fireworks Nexus.

Run from the repo root:  python tools/evidence.py

Writes (public, committed):
  docs/evidence/SESSIONS.md    one row per OpenCode session in this repo: model, provider, tokens
  docs/evidence/sessions.json  the same data as JSON
  docs/evidence/COMMITS.md     commits that carry the "Coding-Agent:" trailer
Writes (private, git-ignored):
  evidence-private/sessions/<id>.json  full session exports, for the judges on request

No prompt or answer text goes into the public files; only metadata.
"""
import datetime as dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUB = ROOT / "docs" / "evidence"
PRIV = ROOT / "evidence-private" / "sessions"
HOME = str(Path.home())
SECRET = re.compile(r"(fw_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,})")


def run(args):
    shell = os.name == "nt"  # opencode is a .cmd shim on Windows
    r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", shell=shell)
    if r.returncode != 0:
        sys.exit(f"failed: {' '.join(args)}\n{r.stderr}")
    return r.stdout


def scrub(text):
    text = SECRET.sub("<REDACTED>", text)
    for h in {HOME, HOME.replace("\\", "\\\\"), HOME.replace("\\", "/")}:
        text = text.replace(h, "~")
    return text


def utc(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")


def main():
    same = os.path.normcase(str(ROOT))
    sessions = [s for s in json.loads(run(["opencode", "session", "list", "--format", "json"]))
                if os.path.normcase(s["directory"]) == same]
    PUB.mkdir(parents=True, exist_ok=True)
    PRIV.mkdir(parents=True, exist_ok=True)
    rows = []
    for s in sorted(sessions, key=lambda s: s["created"]):
        raw = scrub(run(["opencode", "export", s["id"]]))
        (PRIV / f"{s['id']}.json").write_text(raw, encoding="utf-8")
        d = json.loads(raw[raw.index("{"):])
        info = d["info"]
        models = sorted({f"{m['info'].get('providerID')}/{m['info'].get('modelID')}"
                         for m in d["messages"] if m["info"].get("role") == "assistant"})
        t = info.get("tokens", {})
        rows.append({
            "id": s["id"],
            "created_utc": utc(s["created"]),
            "title": info.get("title", ""),
            "opencode_version": info.get("version"),
            "models": models,
            "assistant_messages": sum(1 for m in d["messages"] if m["info"].get("role") == "assistant"),
            "tokens_in": t.get("input", 0),
            "tokens_out": t.get("output", 0) + t.get("reasoning", 0),
            "cache_read": t.get("cache", {}).get("read", 0),
            "files_changed": info.get("summary", {}).get("files", 0),
        })
    (PUB / "sessions.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    nexus = [r for r in rows if r["models"] and all(m.startswith("nexus-fireworks/") for m in r["models"])]
    tin = sum(r["tokens_in"] for r in rows)
    tout = sum(r["tokens_out"] for r in rows)
    md = [
        "# OpenCode sessions in this repo",
        "",
        f"Generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC by `python tools/evidence.py`.",
        "Source: OpenCode's own session store (`opencode session list` / `opencode export`).",
        "",
        f"- Sessions: **{len(rows)}**, of which **{len(nexus)}** ran only on Fireworks Nexus (`nexus-fireworks/*`).",
        f"- Tokens: {tin:,} in, {tout:,} out.",
        "- Full exports are kept private and can be shared with the judges on request.",
        "",
        "| Started (UTC) | Session | Title | Model(s) | Replies | Tokens in | Tokens out | Files changed |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        md.append(f"| {r['created_utc']} | `{r['id']}` | {r['title'].replace('|', '/')} | "
                  f"{', '.join(r['models']) or '-'} | {r['assistant_messages']} | {r['tokens_in']:,} | "
                  f"{r['tokens_out']:,} | {r['files_changed']} |")
    (PUB / "SESSIONS.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    log = run(["git", "log", "--format=%h%x09%ad%x09%s%x09%(trailers:key=Coding-Agent,valueonly,separator=;)",
               "--date=format:%Y-%m-%d"]).strip().splitlines()
    tagged = [l.split("\t") for l in log if l.count("\t") == 3 and l.split("\t")[3].strip()]
    cm = ["# Commits made with the coding agent", "",
          f"{len(tagged)} of {len(log)} commits carry a `Coding-Agent:` trailer.", "",
          "| Commit | Date | Subject | Coding-Agent |", "|---|---|---|---|"]
    cm += [f"| `{h}` | {d} | {s.replace('|', '/')} | {a.strip()} |" for h, d, s, a in tagged]
    (PUB / "COMMITS.md").write_text("\n".join(cm) + "\n", encoding="utf-8")
    print(f"sessions={len(rows)} nexus_only={len(nexus)} tokens_in={tin} tokens_out={tout} tagged_commits={len(tagged)}")


if __name__ == "__main__":
    main()
