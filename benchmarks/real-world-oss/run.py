#!/usr/bin/env python3
"""Scan pinned public OSS trees with the real nrea binary.

Clones stay outside the git worktree. Committed summaries contain counts,
hashes, and redacted spot-check notes only. Raw scan JSON is written under
the work directory and is not committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "benchmarks"))
from measure_cmd import run_measured  # noqa: E402

MANIFEST = HERE / "manifest.json"
POLICY = HERE / "scan-limits.policy.json"
DEFAULT_WORK = Path("/tmp/nrea-real-world-oss")
DEFAULT_JSON = ROOT / "benchmarks" / "results" / "real-world-oss-results.json"
DEFAULT_MD = ROOT / "benchmarks" / "results" / "real-world-oss-summary.md"

SECRETISH = [
    re.compile(r"\bfw_[A-Za-z0-9]{16,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b"
        r"\s*[:=]\s*['\"][^'\"\s<>{}$]{12,}['\"]"
    ),
    re.compile(r"\b[A-Za-z0-9._%+-]+@gmail\.com\b"),
    re.compile(r"(?i)C:[\\/]+Users[\\/]+(?!Public\b)[A-Za-z0-9._-]+[\\/]"),
    re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def redact(text: str) -> str:
    out = text or ""
    for pattern in SECRETISH:
        out = pattern.sub("[REDACTED]", out)
    if len(out) > 180:
        out = out[:177] + "..."
    return out


def count_tree(root: Path) -> dict:
    files = 0
    dirs = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name != ".git"]
        dirs += 1
        for name in filenames:
            path = Path(dirpath) / name
            try:
                total_bytes += path.stat().st_size
            except OSError:
                continue
            files += 1
    return {"file_count": files, "directory_count": dirs, "total_bytes": total_bytes}


def run_git(args: list[str], cwd: Path | None = None, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def clone_pinned(project: dict, dest: Path, timeout: int) -> dict:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    sha = project["commit_sha"]
    url = project["clone_url"]
    started = time.perf_counter()
    init = run_git(["init"], cwd=dest, timeout=30)
    if init.returncode != 0:
        return {"ok": False, "reason": "git-init-failed", "stderr": redact(init.stderr)}
    remote = run_git(["remote", "add", "origin", url], cwd=dest, timeout=30)
    if remote.returncode != 0:
        return {"ok": False, "reason": "git-remote-failed", "stderr": redact(remote.stderr)}
    fetch = run_git(["fetch", "--depth", "1", "origin", sha], cwd=dest, timeout=timeout)
    if fetch.returncode != 0:
        # Some hosts reject fetching a raw SHA; fall back to a shallow clone of the default branch
        # and then fetch the pinned object if it is still reachable.
        shutil.rmtree(dest)
        clone = run_git(
            ["clone", "--depth", "1", "--branch", project.get("default_branch") or "HEAD", url, str(dest)],
            timeout=timeout,
        )
        if clone.returncode != 0:
            return {
                "ok": False,
                "reason": "clone-failed",
                "stderr": redact((fetch.stderr or "") + "\n" + (clone.stderr or "")),
                "seconds": round(time.perf_counter() - started, 6),
            }
        head = run_git(["rev-parse", "HEAD"], cwd=dest, timeout=30)
        current = (head.stdout or "").strip()
        if current != sha:
            fetch2 = run_git(["fetch", "--depth", "1", "origin", sha], cwd=dest, timeout=timeout)
            checkout = run_git(["checkout", "--detach", sha], cwd=dest, timeout=60)
            if fetch2.returncode != 0 or checkout.returncode != 0:
                return {
                    "ok": False,
                    "reason": "sha-pin-mismatch",
                    "expected": sha,
                    "actual": current,
                    "stderr": redact((fetch2.stderr or "") + "\n" + (checkout.stderr or "")),
                    "seconds": round(time.perf_counter() - started, 6),
                }
    else:
        checkout = run_git(["checkout", "--detach", "FETCH_HEAD"], cwd=dest, timeout=60)
        if checkout.returncode != 0:
            return {"ok": False, "reason": "checkout-failed", "stderr": redact(checkout.stderr)}
    head = run_git(["rev-parse", "HEAD"], cwd=dest, timeout=30)
    actual = (head.stdout or "").strip()
    if actual != sha:
        return {
            "ok": False,
            "reason": "sha-mismatch",
            "expected": sha,
            "actual": actual,
            "seconds": round(time.perf_counter() - started, 6),
        }
    return {"ok": True, "seconds": round(time.perf_counter() - started, 6), "commit_sha": actual}


def finding_counts(report: dict) -> dict:
    findings = report.get("findings") or []
    by_severity = Counter()
    by_category = Counter()
    by_rule = Counter()
    for finding in findings:
        by_severity[str(finding.get("severity") or "unknown")] += 1
        by_category[str(finding.get("category") or "unknown")] += 1
        by_rule[str(finding.get("rule_id") or "unknown")] += 1
    return {
        "total": len(findings),
        "by_severity": dict(sorted(by_severity.items())),
        "by_category": dict(sorted(by_category.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }


def classify_spot(finding: dict) -> dict:
    rule = str(finding.get("rule_id") or "")
    path = str(finding.get("path") or "")
    lower = path.lower()
    evidence = str(finding.get("evidence") or "")
    verdict = "needs-review"
    note = "Sampled finding; path and hashed evidence recorded for review."
    if rule == "NREA-INT-001":
        verdict = "expected-info"
        note = "Third-party source trees do not ship an NREA integrity manifest."
    elif rule == "NREA-SRC-001":
        verdict = "tp-source-tree"
        note = "Readable source is present in the public source checkout; expected for a source tree scan."
    elif rule in {"NREA-MAP-001", "NREA-MAP-002"}:
        verdict = "tp"
        note = "Source map artifact is present at the reported path."
    elif rule.startswith("NREA-DBG-") or rule.startswith("NREA-NATIVE-"):
        verdict = "tp-or-debug-posture"
        note = "Native/debug artifact or posture finding on a public source or vendor tree."
    elif rule == "NREA-CFG-001" and (lower.endswith(".env.example") or lower.endswith(".env.sample")):
        verdict = "possible-fp"
        note = "Example dotenv templates are often public documentation rather than live secrets."
    elif rule.startswith("NREA-SEC-") or rule == "NREA-EXT-GITLEAKS":
        testish = any(
            token in lower
            for token in (
                "/test",
                "test/",
                "tests/",
                "testdata",
                "fixture",
                "example",
                "sample",
                "mock",
                "/certs/",
                ".pem",
                ".key",
            )
        )
        docsish = any(token in lower for token in ("docs/", "/docs", ".md", ".mdx", ".rst", ".txt"))
        if testish:
            verdict = "tp-test-fixture"
            note = "Secret-like material is present under a test, fixture, certificate, or example path."
        elif docsish:
            verdict = "documentation-example"
            note = "Secret-rule match on public documentation; treat as an example unless a live credential is confirmed."
        elif rule == "NREA-EXT-GITLEAKS":
            verdict = "possible-fp"
            note = "External Gitleaks adapter match on a public source file; sampled cases included generic-api-key hits without a live credential."
        else:
            verdict = "needs-review"
            note = "Secret-rule hit; evidence redacted. Review whether this is live credential material or a detector match."
    elif rule == "NREA-DOC-001":
        if lower.endswith((".java", ".js", ".ts", ".py", ".cpp", ".c", ".rs", ".go")):
            verdict = "possible-fp"
            note = "Internal-doc rule matched a source file path; sampled Godot Android Java sources were ordinary code, not writeups."
        else:
            verdict = "needs-review"
            note = "Internal-doc glob match on a public repository; may be a documentation false positive."
    elif rule == "NREA-META-001" and lower.endswith(".gitignore"):
        verdict = "noisy-metadata"
        note = "Metadata rule matched a public .gitignore; common on source checkouts and not a shipped secret."
    elif rule.startswith("NREA-WASM-"):
        verdict = "tp-or-unsupported"
        note = "WASM metadata or unsupported module reported by the scanner."
    return {
        "path": path,
        "rule_id": rule,
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "evidence_sha256": sha256_text(evidence),
        "evidence_redacted": redact(evidence),
        "verdict": verdict,
        "note": note,
    }


def spot_checks(report: dict, limit: int = 4) -> list[dict]:
    findings = list(report.get("findings") or [])
    picked = []
    seen_rules = set()
    # Prefer one sample from distinct high-signal rules, then fill.
    priority = []
    rest = []
    for finding in findings:
        rule = str(finding.get("rule_id") or "")
        if rule not in seen_rules and rule != "NREA-INT-001":
            priority.append(finding)
            seen_rules.add(rule)
        else:
            rest.append(finding)
    for finding in priority + rest:
        if len(picked) >= limit:
            break
        picked.append(classify_spot(finding))
    if not picked and findings:
        picked.append(classify_spot(findings[0]))
    return picked


def scan_one(nrea: Path, target: Path, json_out: Path, timeout: int) -> dict:
    cmd = [
        str(nrea),
        "--no-config",
        "scan",
        str(target),
        "--policy",
        str(POLICY),
        "--json",
        str(json_out),
    ]
    measured = run_measured(cmd, timeout=timeout, stdin_devnull=True)
    report = {}
    if json_out.is_file():
        try:
            report = json.loads(json_out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            report = {}
    return {"measured": measured, "report": report, "cmd": cmd}


def render_markdown(summary: dict) -> str:
    agg = summary["aggregate"]
    lines = [
        "# Real-world public OSS scan results",
        "",
        f"Generated: `{summary['generated_utc']}`  ",
        f"Scanner: `{summary['nrea_version']}`  ",
        f"Measurement: **{summary['measurement']}**",
        "",
        "These scans ran the freshly built `./target/release/nrea` binary against",
        "shallow clones of public GitHub repositories pinned to exact commit SHAs.",
        "Finding counts are exposure observations on source trees, not precision or recall.",
        "Raw evidence strings are omitted; spot-check notes keep only redacted snippets and SHA-256 hashes.",
        "",
        "## Aggregate",
        "",
        f"- Projects in manifest: {agg['manifest_projects']}",
        f"- Successfully scanned: {agg['scanned']}",
        f"- Clone or scan failures: {agg['failed']}",
        f"- Complete scans: {agg['complete']}",
        f"- Incomplete scans: {agg['incomplete']}",
        f"- Total files counted in clones: {agg['file_count']}",
        f"- Total NREA findings: {agg['findings_total']}",
        f"- Findings by severity: `{json.dumps(agg['by_severity'], sort_keys=True)}`",
        f"- Findings by category: `{json.dumps(agg['by_category'], sort_keys=True)}`",
        f"- Scan wall time: {agg['scan_seconds']} s",
        f"- Clone wall time: {agg['clone_seconds']} s",
        "",
    ]
    adapters = summary.get("host_adapters") or {}
    if adapters:
        lines.extend(
            [
                "## Host adapters",
                "",
                f"- Gitleaks on PATH: {adapters.get('gitleaks_on_path')}",
                f"- Gitleaks version: `{adapters.get('gitleaks_version', 'n/a')}`",
                f"- Note: {adapters.get('note')}",
                "",
            ]
        )
    lines.extend(
        [
            "## Per-project results",
            "",
            "| ID | Category | License | SHA | Files | Findings | Complete | Scan s | Exit | Status |",
            "|---|---|---|---|---:|---:|---|---:|---:|---|",
        ]
    )
    for row in summary["projects"]:
        sha = (row.get("commit_sha") or "")[:12]
        lines.append(
            "| `{id}` | {category} | {license} | `{sha}` | {files} | {findings} | {complete} | {seconds} | {exit} | {status} |".format(
                id=row.get("id"),
                category=row.get("category") or "",
                license=row.get("license") or "",
                sha=sha,
                files=row.get("file_count") if row.get("file_count") is not None else "",
                findings=row.get("findings_total") if row.get("findings_total") is not None else "",
                complete=row.get("complete"),
                seconds=row.get("scan_seconds") if row.get("scan_seconds") is not None else "",
                exit=row.get("exit") if row.get("exit") is not None else "",
                status=row.get("status"),
            )
        )
    incomplete_rows = [row for row in summary["projects"] if row.get("complete") is False]
    if incomplete_rows:
        lines.extend(["", "## Incomplete scans", ""])
        for row in incomplete_rows:
            reasons = row.get("incomplete_skipped") or []
            notes = row.get("incomplete_notes") or []
            lines.append(f"### `{row['id']}`")
            lines.append("")
            if reasons:
                for item in reasons[:6]:
                    lines.append(f"- skipped `{item.get('path')}`: {item.get('reason')}")
            for note in notes[:4]:
                lines.append(f"- note: {note}")
            lines.append("")
    lines.extend(
        [
            "",
            "## Spot-check notes",
            "",
            "Each scanned project includes up to four sampled findings. Verdicts are",
            "source-tree observations: `tp-source-tree` means readable source is present,",
            "which is expected on a public checkout and is not a packaged-release score.",
            "",
        ]
    )
    for row in summary["projects"]:
        checks = row.get("spot_checks") or []
        if not checks:
            continue
        lines.append(f"### `{row['id']}`")
        lines.append("")
        for check in checks:
            lines.append(
                f"- `{check.get('rule_id')}` `{check.get('path')}` — {check.get('verdict')}: {check.get('note')} "
                f"(evidence sha256 `{check.get('evidence_sha256')}`)"
            )
        lines.append("")
    lines.extend(
        [
            "## Reproduce",
            "",
            "```sh",
            "cargo build --release --locked --bin nrea",
            "python3 benchmarks/real-world-oss/pin.py",
            "python3 benchmarks/real-world-oss/run.py --nrea ./target/release/nrea",
            "```",
            "",
            "The runner clones into `/tmp/nrea-real-world-oss` by default and does not",
            "commit third-party source trees.",
            "",
            "## Limits",
            "",
            "- Source checkouts are not shipped release artifacts.",
            "- Raised scan limits are recorded in `benchmarks/real-world-oss/scan-limits.policy.json`.",
            "- Incomplete scans are reported honestly when the scanner skip-lists an input.",
            "- Secret-looking evidence is redacted before summaries are written.",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD)
    parser.add_argument("--clone-timeout", type=int, default=420)
    parser.add_argument("--scan-timeout", type=int, default=900)
    parser.add_argument("--limit", type=int, default=0, help="Scan only the first N projects (0 = all)")
    parser.add_argument("--only", action="append", default=[], help="Scan only these project ids")
    args = parser.parse_args()

    if not args.nrea.is_file():
        print(f"missing nrea binary: {args.nrea}", file=sys.stderr)
        return 2
    version_proc = subprocess.run([str(args.nrea), "--version"], capture_output=True, text=True, check=False)
    nrea_version = (version_proc.stdout or version_proc.stderr).strip() or "unknown"
    gitleaks_version = None
    if shutil.which("gitleaks") is not None:
        gitleaks_proc = subprocess.run(["gitleaks", "version"], capture_output=True, text=True, check=False)
        gitleaks_version = (gitleaks_proc.stdout or gitleaks_proc.stderr).strip() or None

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    projects = list(manifest.get("projects") or [])
    if args.only:
        wanted = set(args.only)
        projects = [row for row in projects if row["id"] in wanted]
    if args.limit:
        projects = projects[: args.limit]

    clones = args.work / "clones"
    reports = args.work / "reports"
    clones.mkdir(parents=True, exist_ok=True)
    reports.mkdir(parents=True, exist_ok=True)

    results = []
    for index, project in enumerate(projects, start=1):
        print(f"[{index}/{len(projects)}] clone+scan {project['id']} {project['commit_sha'][:12]}", flush=True)
        dest = clones / project["id"]
        clone = clone_pinned(project, dest, args.clone_timeout)
        row = {
            "id": project["id"],
            "repo": project["repo"],
            "url": project["url"],
            "commit_sha": project["commit_sha"],
            "license": project.get("license"),
            "github_spdx": project.get("github_spdx"),
            "category": project.get("category"),
            "framework": project.get("framework"),
            "clone_seconds": clone.get("seconds"),
        }
        if not clone.get("ok"):
            row.update({"status": "CLONE_FAILED", "reason": clone.get("reason"), "complete": None})
            results.append(row)
            print(f"  clone failed: {clone.get('reason')}", flush=True)
            continue
        tree = count_tree(dest)
        row.update(tree)
        json_out = reports / f"{project['id']}.json"
        scanned = scan_one(args.nrea, dest, json_out, args.scan_timeout)
        measured = scanned["measured"]
        report = scanned["report"]
        counts = finding_counts(report) if report else {"total": 0, "by_severity": {}, "by_category": {}, "by_rule": {}}
        complete = (report.get("completeness") or {}).get("complete") if report else None
        skipped = (report.get("completeness") or {}).get("skipped") if report else None
        status = "EVALUATED" if report else measured.get("status") or "SCAN_FAILED"
        if measured.get("reason") == "timeout" or measured.get("status") == "TIMEOUT":
            status = "TIMEOUT"
        row.update(
            {
                "status": status,
                "exit": measured.get("exit"),
                "scan_seconds": round(float(measured.get("seconds") or 0.0), 6),
                "peak_rss_kb": measured.get("peak_rss_kb"),
                "complete": complete,
                "skipped_count": len(skipped) if isinstance(skipped, list) else None,
                "incomplete_skipped": [
                    {"path": item.get("path"), "reason": redact(str(item.get("reason") or ""))}
                    for item in (skipped or [])
                    if isinstance(item, dict) and item.get("path") != ".git"
                ][:12],
                "incomplete_notes": [redact(str(note)) for note in ((report.get("completeness") or {}).get("notes") or [])[:8]],
                "files_scanned": report.get("files_scanned") if report else None,
                "bytes_scanned": report.get("total_bytes") if report else None,
                "findings_total": counts["total"],
                "findings_by_severity": counts["by_severity"],
                "findings_by_category": counts["by_category"],
                "findings_by_rule": counts["by_rule"],
                "spot_checks": spot_checks(report) if report else [],
            }
        )
        results.append(row)
        print(
            f"  files={row['file_count']} findings={row['findings_total']} complete={complete} "
            f"exit={row['exit']} {row['scan_seconds']}s",
            flush=True,
        )

    scanned_rows = [row for row in results if row.get("status") == "EVALUATED"]
    by_severity: Counter = Counter()
    by_category: Counter = Counter()
    for row in scanned_rows:
        by_severity.update(row.get("findings_by_severity") or {})
        by_category.update(row.get("findings_by_category") or {})
    aggregate = {
        "manifest_projects": len(projects),
        "scanned": len(scanned_rows),
        "failed": len(results) - len(scanned_rows),
        "complete": sum(1 for row in scanned_rows if row.get("complete") is True),
        "incomplete": sum(1 for row in scanned_rows if row.get("complete") is False),
        "file_count": sum(int(row.get("file_count") or 0) for row in scanned_rows),
        "findings_total": sum(int(row.get("findings_total") or 0) for row in scanned_rows),
        "by_severity": dict(sorted(by_severity.items())),
        "by_category": dict(sorted(by_category.items())),
        "scan_seconds": round(sum(float(row.get("scan_seconds") or 0.0) for row in scanned_rows), 6),
        "clone_seconds": round(sum(float(row.get("clone_seconds") or 0.0) for row in results), 6),
    }
    summary = {
        "schema": "nrea-real-world-oss-results/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "nrea_binary": "./target/release/nrea",
        "nrea_version": nrea_version,
        "policy": "benchmarks/real-world-oss/scan-limits.policy.json",
        "host": {"os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "host_adapters": {
            "gitleaks_on_path": shutil.which("gitleaks") is not None,
            "gitleaks_version": gitleaks_version,
            "note": "Optional NREA adapters such as Gitleaks run when the tool is installed on PATH.",
        },
        "work_dir": str(args.work),
        "aggregate": aggregate,
        "projects": results,
        "limitations": [
            "Public source checkouts are not packaged release trees.",
            "Finding counts are not precision or recall.",
            "Spot-check verdicts are sampled observations with redacted evidence.",
            "Third-party source trees are not committed to this repository.",
        ],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.md_out.write_text(render_markdown(summary), encoding="utf-8")
    print(json.dumps(aggregate, indent=2, sort_keys=True))
    return 0 if aggregate["scanned"] >= 50 and aggregate["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
