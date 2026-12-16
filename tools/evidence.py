#!/usr/bin/env python3
"""Collect proof that Nrea was built with OpenCode routed through Fireworks Nexus.

Run from the repo root:  python tools/evidence.py

Reads OpenCode's own session store directly and read-only (~/.local/share/opencode/opencode.db,
shared by OpenCode CLI 1.x and OpenCode Desktop 2.x), so it works with any OpenCode version.

Writes (public, committed):
  docs/evidence/SESSIONS.md    one row per OpenCode session in this repo: model, provider, tokens
  docs/evidence/sessions.json  the same data as JSON (rows already recorded are never dropped)
  docs/evidence/COMMITS.md     commits that carry the "Coding-Agent:" trailer
Writes (private, git-ignored):
  evidence-private/sessions/<id>.json  full session records, for the judges on request

No prompt or answer text goes into the public files; only metadata.
"""
import datetime as dt
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUB = ROOT / "docs" / "evidence"
PRIV = ROOT / "evidence-private" / "sessions"
HOME = str(Path.home())
SECRET = re.compile(r"(fw_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]{8,})")


def git(*args):
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        sys.exit(f"git failed: {r.stderr}")
    return r.stdout


def scrub(text):
    text = SECRET.sub("<REDACTED>", text)
    for h in {HOME, HOME.replace("\\", "\\\\"), HOME.replace("\\", "/")}:
        text = text.replace(h, "~")
    return text


def utc(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M")


def norm(path):
    return os.path.normcase(str(path or "")).replace("\\", "/").rstrip("/")


def models_in(obj, found):
    if isinstance(obj, dict):
        prov = obj.get("providerID")
        mid = obj.get("modelID") or (obj.get("id") if prov else None)
        if prov and mid:
            found.add(f"{prov}/{mid}")
        for v in obj.values():
            models_in(v, found)
    elif isinstance(obj, list):
        for v in obj:
            models_in(v, found)


def load_sessions():
    db = Path(os.environ.get("OPENCODE_DB", Path.home() / ".local/share/opencode/opencode.db"))
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    # this checkout plus every git worktree of it (autopilot lanes live in worktrees)
    here = {norm(ROOT)} | {norm(l[9:]) for l in git("worktree", "list", "--porcelain").splitlines()
                          if l.startswith("worktree ")}
    out = {}
    for st, mt, pt in (("session", "message", "part"), ("session_v2", "session_message", "session_part")):
        if st not in tables:
            continue
        for s in con.execute(f"select * from {st}"):
            if norm(s["directory"]) not in here or s["id"] in out:
                continue
            msgs = [dict(r) for r in con.execute(
                f"select * from {mt} where session_id=? order by time_created", (s["id"],))]
            parts = [dict(r) for r in con.execute(f"select * from {pt} where session_id=?", (s["id"],))] \
                if pt in tables else []
            datas = [json.loads(m["data"]) if m.get("data") else {} for m in msgs]
            found = set()
            models_in(json.loads(s["model"]) if s["model"] else {}, found)
            assistant = 0
            for m, d in zip(msgs, datas):
                if d.get("role") == "assistant" or m.get("type") == "assistant":
                    assistant += 1
                    models_in({k: d.get(k) for k in ("providerID", "modelID", "model")}, found)
            tk = [d.get("tokens") or {} for d in datas]
            tok_in = s["tokens_input"] or sum(t.get("input", 0) for t in tk)
            tok_out = ((s["tokens_output"] or 0) + (s["tokens_reasoning"] or 0)) or \
                sum(t.get("output", 0) + t.get("reasoning", 0) for t in tk)
            out[s["id"]] = {
                "row": {
                    "id": s["id"],
                    "created_utc": utc(s["time_created"]),
                    "title": s["title"] or "",
                    "opencode_version": s["version"],
                    "models": sorted(found),
                    "assistant_messages": assistant,
                    "tokens_in": tok_in,
                    "tokens_out": tok_out,
                    "files_changed": s["summary_files"] or 0,
                },
                "export": {"session": dict(s), "messages": msgs, "parts": parts},
            }
    return out


def main():
    PUB.mkdir(parents=True, exist_ok=True)
    PRIV.mkdir(parents=True, exist_ok=True)
    old = PUB / "sessions.json"
    keep = {r["id"]: r for r in json.loads(old.read_text(encoding="utf-8"))} if old.exists() else {}
    for sid, item in load_sessions().items():
        (PRIV / f"{sid}.json").write_text(scrub(json.dumps(item["export"], indent=1, ensure_ascii=False)),
                                          encoding="utf-8")
        keep[sid] = item["row"]  # rows already recorded are never dropped
    rows = sorted(keep.values(), key=lambda r: r["created_utc"])
    old.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    nexus = [r for r in rows if r["models"] and all(m.startswith("nexus-fireworks/") for m in r["models"])]
    tin = sum(r["tokens_in"] for r in rows)
    tout = sum(r["tokens_out"] for r in rows)
    md = [
        "# OpenCode sessions in this repo",
        "",
        f"Generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC by `python tools/evidence.py`.",
        "Source: OpenCode's own session store (`~/.local/share/opencode/opencode.db`, read-only).",
        "",
        f"- Sessions: **{len(rows)}**, of which **{len(nexus)}** ran only on Fireworks Nexus (`nexus-fireworks/*`).",
        f"- Tokens: {tin:,} in, {tout:,} out.",
        "- Full session records are kept private and can be shared with the judges on request.",
        "",
        "| Started (UTC) | Session | Title | Model(s) | Replies | Tokens in | Tokens out | Files changed |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        md.append(f"| {r['created_utc']} | `{r['id']}` | {r['title'].replace('|', '/')} | "
                  f"{', '.join(r['models']) or '-'} | {r['assistant_messages']} | {r['tokens_in']:,} | "
                  f"{r['tokens_out']:,} | {r['files_changed']} |")
    (PUB / "SESSIONS.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    log = git("log", "--format=%h%x09%ad%x09%s%x09%(trailers:key=Coding-Agent,valueonly,separator=;)",
              "--date=format:%Y-%m-%d").strip().splitlines()
    tagged = [l.split("\t") for l in log if l.count("\t") == 3 and l.split("\t")[3].strip()]
    cm = ["# Commits made with the coding agent", "",
          f"{len(tagged)} of {len(log)} commits carry a `Coding-Agent:` trailer.", "",
          "| Commit | Date | Subject | Coding-Agent |", "|---|---|---|---|"]
    cm += [f"| `{h}` | {d} | {s.replace('|', '/')} | {a.strip()} |" for h, d, s, a in tagged]
    (PUB / "COMMITS.md").write_text("\n".join(cm) + "\n", encoding="utf-8")
    print(f"sessions={len(rows)} nexus_only={len(nexus)} tokens_in={tin} tokens_out={tout} "
          f"tagged_commits={len(tagged)}")


if __name__ == "__main__":
    main()
