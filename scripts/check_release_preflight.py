#!/usr/bin/env python3
"""Fail closed unless required workflows succeeded for a tagged commit.

Release publishing must not treat an earlier successful branch run for the same
SHA as proof that the tag-push checks passed. This checker waits for the
tag-triggered runs of ci.yml and secret-scan.yml, requires dogfood.yml when that
workflow actually ran for the tag, and rejects any required run or job that
failed, was cancelled, or was skipped.

Usage (from the repository root, with GH_TOKEN or GITHUB_TOKEN):
    python3 scripts/check_release_preflight.py --repo owner/name --sha "$GITHUB_SHA" --tag "$GITHUB_REF_NAME"
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable


REQUIRED_WORKFLOWS = ("ci.yml", "secret-scan.yml")
CONDITIONAL_WORKFLOWS = ("dogfood.yml",)
PENDING_STATUSES = frozenset(
    {"queued", "in_progress", "waiting", "pending", "requested", "expected"}
)
FAILED_CONCLUSIONS = frozenset(
    {
        "failure",
        "cancelled",
        "timed_out",
        "action_required",
        "startup_failure",
        "stale",
        "skipped",
        "neutral",
    }
)
API_ROOT = "https://api.github.com"
USER_AGENT = "nrea-release-preflight"


class PreflightError(Exception):
    """Required checks are missing, incomplete, or unsuccessful."""


def workflow_filename(run: dict) -> str:
    path = str(run.get("path") or "")
    return path.rsplit("/", 1)[-1]


def is_pending(run: dict) -> bool:
    status = str(run.get("status") or "")
    return status != "completed" or status in PENDING_STATUSES


def github_get(url: str, token: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise PreflightError(f"GitHub API {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise PreflightError(f"GitHub API request failed for {url}: {exc.reason}") from exc
    if not isinstance(payload, dict):
        raise PreflightError(f"GitHub API returned a non-object for {url}")
    return payload


def paginate(fetch: Callable[[str], dict], url: str, key: str) -> list[dict]:
    items: list[dict] = []
    next_url = url
    while next_url:
        payload = fetch(next_url)
        page = payload.get(key)
        if not isinstance(page, list):
            raise PreflightError(f"GitHub API response missing {key}")
        items.extend(item for item in page if isinstance(item, dict))
        next_url = ""
        # urllib does not expose Link headers through fetch(); callers that need
        # pagination should request a high per_page. One page of 100 is enough
        # for a single SHA.
        break
    return items


def load_runs(fetch: Callable[[str], dict], repo: str, sha: str) -> list[dict]:
    query = urllib.parse.urlencode({"head_sha": sha, "per_page": 100})
    url = f"{API_ROOT}/repos/{repo}/actions/runs?{query}"
    return paginate(fetch, url, "workflow_runs")


def load_jobs(fetch: Callable[[str], dict], repo: str, run_id: int) -> list[dict]:
    url = f"{API_ROOT}/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
    return paginate(fetch, url, "jobs")


def select_runs(runs: list[dict], workflow: str, sha: str, tag: str) -> list[dict]:
    matching = [
        run
        for run in runs
        if run.get("head_sha") == sha and workflow_filename(run) == workflow
    ]
    tag_runs = [run for run in matching if run.get("head_branch") == tag]
    return tag_runs


def evaluate(
    runs: list[dict],
    jobs_by_run: dict[int, list[dict]],
    *,
    sha: str,
    tag: str,
) -> tuple[list[str], list[str]]:
    """Return (pending reasons, failure reasons) for the tagged commit."""
    pending: list[str] = []
    failures: list[str] = []

    for workflow in REQUIRED_WORKFLOWS + CONDITIONAL_WORKFLOWS:
        selected = select_runs(runs, workflow, sha, tag)
        if workflow in CONDITIONAL_WORKFLOWS and not selected:
            # Path filters can skip dogfood on a tag that does not touch its inputs.
            sha_runs = [
                run
                for run in runs
                if run.get("head_sha") == sha and workflow_filename(run) == workflow
            ]
            if any(is_pending(run) for run in sha_runs):
                pending.append(f"{workflow}: a run for {sha} is still in progress")
            elif any(str(run.get("conclusion") or "") != "success" for run in sha_runs):
                for run in sha_runs:
                    conclusion = str(run.get("conclusion") or "missing")
                    if conclusion != "success":
                        failures.append(
                            f"{workflow} run {run.get('id')} concluded {conclusion}"
                        )
            continue
        if not selected:
            pending.append(f"{workflow}: no tag-push run yet for {tag} at {sha}")
            continue
        if any(is_pending(run) for run in selected):
            pending.append(f"{workflow}: tag-push run for {tag} is still in progress")
            continue
        successes = 0
        for run in selected:
            run_id = run.get("id")
            conclusion = str(run.get("conclusion") or "missing")
            if conclusion != "success" or conclusion in FAILED_CONCLUSIONS:
                failures.append(f"{workflow} run {run_id} concluded {conclusion}")
                continue
            successes += 1
            jobs = jobs_by_run.get(int(run_id)) if run_id is not None else None
            if jobs is None:
                failures.append(f"{workflow} run {run_id} has no job results")
                continue
            if not jobs:
                failures.append(f"{workflow} run {run_id} reported no jobs")
                continue
            for job in jobs:
                job_name = job.get("name") or "unnamed"
                job_conclusion = str(job.get("conclusion") or "missing")
                job_status = str(job.get("status") or "")
                if job_status and job_status != "completed":
                    pending.append(
                        f"{workflow} job {job_name} is still {job_status}"
                    )
                    continue
                if job_conclusion != "success":
                    failures.append(
                        f"{workflow} job {job_name} concluded {job_conclusion}"
                    )
        if successes == 0 and not any(item.startswith(f"{workflow} ") for item in failures):
            failures.append(f"{workflow}: no successful tag-push run for {tag} at {sha}")
    return pending, failures


def check_once(
    fetch: Callable[[str], dict],
    *,
    repo: str,
    sha: str,
    tag: str,
) -> tuple[list[str], list[str]]:
    runs = load_runs(fetch, repo, sha)
    jobs_by_run: dict[int, list[dict]] = {}
    for workflow in REQUIRED_WORKFLOWS + CONDITIONAL_WORKFLOWS:
        for run in select_runs(runs, workflow, sha, tag):
            if is_pending(run) or run.get("id") is None:
                continue
            run_id = int(run["id"])
            jobs_by_run[run_id] = load_jobs(fetch, repo, run_id)
        if workflow in CONDITIONAL_WORKFLOWS:
            for run in runs:
                if (
                    run.get("head_sha") == sha
                    and workflow_filename(run) == workflow
                    and run.get("id") is not None
                    and not is_pending(run)
                ):
                    jobs_by_run.setdefault(int(run["id"]), load_jobs(fetch, repo, int(run["id"])))
    return evaluate(runs, jobs_by_run, sha=sha, tag=tag)


def wait_for_green(
    fetch: Callable[[str], dict],
    *,
    repo: str,
    sha: str,
    tag: str,
    timeout_seconds: int,
    poll_seconds: int,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    deadline = clock() + timeout_seconds
    last_pending: list[str] = []
    while True:
        pending, failures = check_once(fetch, repo=repo, sha=sha, tag=tag)
        if failures:
            raise PreflightError("; ".join(failures))
        if not pending:
            return
        last_pending = pending
        if clock() >= deadline:
            raise PreflightError(
                "required checks have not completed green for "
                f"{sha}: {'; '.join(last_pending)}"
            )
        sleeper(poll_seconds)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", required=True, help="GitHub repository owner/name")
    parser.add_argument("--sha", required=True, help="exact tagged commit SHA")
    parser.add_argument("--tag", required=True, help="release tag name, e.g. v2.1.0")
    parser.add_argument("--timeout-seconds", type=int, default=1500)
    parser.add_argument("--poll-seconds", type=int, default=15)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("release preflight FAILED: GH_TOKEN or GITHUB_TOKEN is required", file=sys.stderr)
        return 1
    if not args.repo or "/" not in args.repo:
        print("release preflight FAILED: --repo must be owner/name", file=sys.stderr)
        return 1
    if len(args.sha) != 40 or any(ch not in "0123456789abcdef" for ch in args.sha):
        print("release preflight FAILED: --sha must be a 40-character lowercase commit SHA", file=sys.stderr)
        return 1
    try:
        wait_for_green(
            lambda url: github_get(url, token),
            repo=args.repo,
            sha=args.sha,
            tag=args.tag,
            timeout_seconds=args.timeout_seconds,
            poll_seconds=args.poll_seconds,
        )
    except PreflightError as exc:
        print(f"release preflight FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"release preflight PASSED: required checks are green for {args.tag} at {args.sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
