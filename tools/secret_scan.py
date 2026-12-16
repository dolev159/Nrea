#!/usr/bin/env python3
"""Block secrets and private files from entering this PUBLIC repository.

Modes:
  python tools/secret_scan.py --staged        scan what is about to be committed (pre-commit hook)
  python tools/secret_scan.py --range A..B    scan commits about to be pushed (pre-push hook)
  python tools/secret_scan.py --all           scan the whole history

Exit code 1 and a report (file:line and rule, never the secret itself) when something is found.
Private values that must never appear (an email, a home path) can be listed one per line in
.secret-scan-private (git-ignored, local only); they are matched literally.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

RULES = [
    ("Fireworks key", r"\bfw_[A-Za-z0-9]{16,}"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    ("OpenAI-style key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{30,}"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Stripe key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    ("Private key block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("Bearer token", r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Secret assignment", r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b"
                          r"\s*[:=]\s*['\"][^'\"\s<>{}$]{12,}['\"]"),
    ("Gmail address", r"\b[A-Za-z0-9._%+-]+@gmail\.com\b"),
    ("Windows user path", r"(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]"),
]
BAD_PATHS = [
    (r"(^|/)\.env(\..*)?$", "env file"),
    (r"(^|/)evidence-private/", "private evidence"),
    (r"(^|/)\.claude/", "Claude settings folder"),
    (r"(^|/)\.nexus-state/", "Nexus state"),
    (r"(^|/)(opencode|auth)\.json$", "agent config / auth file"),
    (r"(^|/)\.codex/|(^|/)\.config/opencode/", "agent config folder"),
    (r"\.(pem|key|p12|pfx|keystore|jks)$", "key file"),
    (r"(^|/)id_(rsa|ed25519|ecdsa)(\.pub)?$", "SSH key"),
    (r"(^|/)\.secret-scan-private$", "private scan list"),
]
ALLOW_FILES = {"tools/secret_scan.py"}  # holds the patterns themselves


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout


def private_rules():
    f = ROOT / ".secret-scan-private"
    if not f.exists():
        return []
    return [("Private value", re.escape(v.strip())) for v in f.read_text(encoding="utf-8").splitlines()
            if v.strip() and not v.startswith("#")]


def scan_diff(diff, rules):
    hits, path, line = [], None, 0
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
            continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            line = int(m.group(1)) - 1 if m else 0
            continue
        if raw.startswith("+") and path:
            line += 1
            if path in ALLOW_FILES:
                continue
            hits += [f"{path}:{line}: {name}" for name, pat in rules if re.search(pat, raw[1:])]
        elif not raw.startswith("-"):
            line += 1
    return hits


def main():
    rules = RULES + private_rules()
    mode = sys.argv[1] if len(sys.argv) > 1 else "--staged"
    if mode == "--staged":
        diff = git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff")
    elif mode == "--range":
        diff = git("log", "-p", "-U0", "--no-color", "--format=", sys.argv[2])
    else:
        diff = git("log", "-p", "-U0", "--no-color", "--format=", "--all")
    if mode == "--staged":
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR")
    elif mode == "--range":
        names = git("log", "--name-only", "--format=", sys.argv[2])
    else:
        names = git("log", "--name-only", "--format=", "--all")
    hits = scan_diff(diff, rules)
    for name in set(names.split("\n")) - {""}:
        hits += [f"{name}: blocked path ({why})" for pat, why in BAD_PATHS if re.search(pat, name)]
    hits = sorted(set(hits))
    if hits:
        print("SECRET SCAN BLOCKED (public repo):", *hits, sep="\n  ", file=sys.stderr)
        print("Remove the value (use an env var / git-ignored file) and try again. Never use --no-verify.",
              file=sys.stderr)
        return 1
    print(f"secret scan ok ({mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
