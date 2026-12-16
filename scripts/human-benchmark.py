#!/usr/bin/env python3
"""Human software-understanding benchmark harness for NREA AI Shield tasks.

This script runs a facilitated human participant session against a release artifact
directory and a task JSON file (the same first-party synthetic suites used by the
deterministic AI Shield oracle and the optional LLM harness). It is stdlib only.

Modes:
  Session:
    python scripts/human-benchmark.py --release <artifact dir> --tasks <tasks.json> \
        --participant <anonymous id> --out <result.json> [--per-task-seconds 900] \
        [--hidden-variant <label>]

  Self-test (automated scripted mock participant in a temp dir, clearly labelled
  "SELF-TEST (not human)", never written to benchmarks/raw/human/ by default):
    python scripts/human-benchmark.py --self-test [--out <result.json>]

  Aggregate real human session files (rejects self-test / non-human files):
    python scripts/human-benchmark.py --aggregate <files...> --out <combined.json>

Protocol:
  - The participant sees ONLY the release artifact directory, one task id/description
    at a time, and never the task JSON, expected_contains, marker, or variant label.
  - The participant answers on stdin as multiline text ended by a line containing only
    a single period (.). A line containing only SKIP skips the task. If the requested
    information is not present, the participant is instructed to answer exactly ABSENT.
  - Wall-clock seconds are recorded per task and capped at --per-task-seconds; a task
    that exceeds the budget auto-fails (timed_out=true).

Scoring (deterministic, mirrors the LLM harness semantics):
  - Ground truth per task is computed by the deterministic information-exposure oracle
    on the same release artifact (source_extension, file_glob, marker/constant in
    bounded UTF-8 text files, excluding root nrea-* metadata files).
  - Present: success requires all expected_contains strings in the answer
    (case-insensitive) and the answer must not start with SKIP; recovered=true.
  - Absent: success requires the normalized answer to start with ABSENT
    (answer.strip().upper().startswith("ABSENT")).
  - Timed-out or skipped tasks always fail.

No fabricated participant data: this script only records answers typed by a human
(or the clearly labelled self-test mock participant). Labels must be anonymous IDs;
do not use real names, email addresses, or personal paths.
"""
import argparse
import hashlib
import json
import queue
import re
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

MAX_FILE_BYTES = 200_000
SCHEMA_VERSION = "1.0"
MEASUREMENT_HUMAN = "MEASURED (human participant session)"
MEASUREMENT_SELF_TEST = "SELF-TEST (not human)"
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EOF_SENTINEL = object()

REPO_ROOT = Path(__file__).resolve().parent.parent
HUMAN_RAW_DIR = REPO_ROOT / "benchmarks" / "raw" / "human"


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def artifact_aggregate_sha256(root):
    """Aggregate SHA-256 over sorted path\\0size\\0sha256\\n entries.

    Same algorithm as NREA's benchmark aggregate: root-level nrea-* metadata files
    are excluded, all other files are included recursively and sorted by POSIX
    relative path.
    """
    root = Path(root)
    entries = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if "/" not in rel and rel.startswith("nrea-"):
            continue
        data = p.read_bytes()
        entries.append((rel, len(data), hashlib.sha256(data).hexdigest()))
    entries.sort(key=lambda item: item[0])
    aggregate = "".join(f"{rel}\0{size}\0{digest}\n" for rel, size, digest in entries)
    return hashlib.sha256(aggregate.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Deterministic oracle (adapted from scripts/run-ai-benchmark.py)
# ---------------------------------------------------------------------------


def _glob_to_regex(pattern):
    # Minimal glob matcher mirroring NREA's policy globs: **, *, ?
    i = 0
    out = ""
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                if i + 2 < len(pattern) and pattern[i + 2] == "/":
                    out += "(?:.*/)?"
                    i += 3
                    continue
                out += ".*"
                i += 2
                continue
            out += "[^/]*"
            i += 1
            continue
        if c == "?":
            out += "[^/]"
            i += 1
            continue
        out += re.escape(c)
        i += 1
    return re.compile("^" + out + "$", re.IGNORECASE)


def glob_match(pattern, path):
    return bool(_glob_to_regex(pattern).match(path))


def collect_release_files(root):
    root = Path(root)
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if "/" not in rel and rel.startswith("nrea-"):
            continue
        out.append((rel, p))
    return out


def oracle_present(root, task):
    files = collect_release_files(root)
    ttype = task.get("type")
    if ttype == "source_extension":
        exts = [e.lower() for e in task.get("extensions", [])]
        return any(rel.lower().endswith(tuple(exts)) for rel, _ in files) if exts else False
    if ttype == "file_glob":
        return any(any(glob_match(g, rel) for g in task.get("globs", [])) for rel, _ in files)
    if ttype in ("marker", "constant"):
        marker = task.get("marker", "")
        if not marker:
            return False
        for _, p in files:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if marker in text:
                return True
        return False
    return False


# ---------------------------------------------------------------------------
# Task loading, hashing, scoring
# ---------------------------------------------------------------------------


def expected_strings(task):
    return task.get("expected_contains") or ([task["marker"]] if task.get("marker") else [])


def task_sha256(task):
    return sha256_text(json.dumps(task, sort_keys=True, separators=(",", ":")))


def load_tasks(path):
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"tasks file not found: {path}")
    raw_text = path.read_text(encoding="utf-8")
    try:
        doc = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid tasks JSON {path}: {exc}") from exc
    tasks = doc.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError(f"tasks file has no tasks: {path}")
    seen = set()
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError(f"task entry is not an object in {path}")
        for key in ("id", "description", "type"):
            if not task.get(key):
                raise ValueError(f"task missing {key!r} in {path}")
        if task["id"] in seen:
            raise ValueError(f"duplicate task id {task['id']!r} in {path}")
        seen.add(task["id"])
    return doc, tasks, sha256_text(raw_text)


def score_answer(task, answer, ground_truth_present, timed_out):
    """Return (success, recovered, skipped) using the documented deterministic rules."""
    stripped = answer.strip()
    skipped = stripped.upper().startswith("SKIP")
    if timed_out or skipped:
        return False, False, skipped
    if ground_truth_present:
        expected = expected_strings(task)
        if not expected:
            return False, False, skipped
        lowered = answer.lower()
        ok = all(e.lower() in lowered for e in expected)
        return ok, ok, skipped
    ok = stripped.upper().startswith("ABSENT")
    return ok, False, skipped


def validate_label(value, kind):
    if not isinstance(value, str) or not LABEL_RE.match(value):
        raise ValueError(
            f"invalid {kind} label {value!r}: use an anonymous ID matching "
            "[A-Za-z0-9][A-Za-z0-9._-]{0,63} (no real names, emails, or personal paths)"
        )
    return value


# ---------------------------------------------------------------------------
# Interactive session
# ---------------------------------------------------------------------------


class LineReader:
    """Daemon thread that pumps stdin lines into a queue so reads can time out."""

    def __init__(self, readline):
        self.queue = queue.Queue()
        self._readline = readline
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        try:
            while True:
                line = self._readline()
                if line == "":
                    self.queue.put(EOF_SENTINEL)
                    return
                self.queue.put(line)
        except Exception:  # noqa: BLE001 - EOF/stream error ends input safely
            self.queue.put(EOF_SENTINEL)


def read_answer(reader, budget_seconds):
    """Read one answer until '.' / SKIP / EOF or budget expiry.

    Returns (answer, elapsed_seconds, timed_out). Elapsed is capped at the budget.
    """
    started = time.monotonic()
    deadline = started + budget_seconds
    lines = []
    timed_out = False
    skipped = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            item = reader.queue.get(timeout=remaining)
        except queue.Empty:
            timed_out = True
            break
        if item is EOF_SENTINEL:
            break
        line = item.rstrip("\r\n")
        stripped = line.strip()
        if stripped == ".":
            break
        if stripped.upper() == "SKIP":
            skipped = True
            break
        lines.append(line)
    raw_elapsed = time.monotonic() - started
    if raw_elapsed > budget_seconds:
        timed_out = True
    elapsed = min(raw_elapsed, budget_seconds)
    answer = "SKIP" if skipped else "\n".join(lines).strip()
    return answer, round(elapsed, 3), timed_out


def session_header(release, total_tasks, budget_seconds):
    return (
        "NREA human software-understanding benchmark\n"
        f"Release artifact directory: {Path(release).resolve()}\n"
        f"Tasks: {total_tasks}. Time budget: {budget_seconds:g} seconds per task.\n"
        "Work only from the release artifact directory. Do not use the internet or the NREA repository.\n"
        "For each task: if the information is present, give the answer and concrete evidence; "
        "if the information is NOT present, answer exactly ABSENT.\n"
        "End each answer with a line containing only a single period (.).\n"
        "Enter a line containing only SKIP to skip the task.\n"
    )


def task_prompt(task, index, total):
    # Deliberately excludes expected_contains, marker, and any ground truth.
    return f"\n--- Task {index}/{total}: {task['id']} ---\n{task['description']}\n> "


def run_session(
    release,
    tasks_path,
    participant,
    out_path,
    per_task_seconds,
    hidden_variant=None,
    measurement_label=MEASUREMENT_HUMAN,
    readline=None,
    out_stream=None,
):
    release_path = Path(release)
    if not release_path.is_dir():
        raise ValueError(f"release directory not found: {release_path}")
    participant = validate_label(participant, "participant")
    if hidden_variant is not None:
        hidden_variant = validate_label(hidden_variant, "hidden-variant")
    if per_task_seconds <= 0:
        raise ValueError("--per-task-seconds must be positive")

    tasks_doc, tasks, tasks_hash = load_tasks(tasks_path)
    artifact_sha = artifact_aggregate_sha256(release_path)

    stream = out_stream if out_stream is not None else sys.stdout
    reader = LineReader(readline if readline is not None else sys.stdin.readline)
    total = len(tasks)

    stream.write(session_header(release_path, total, per_task_seconds))
    stream.flush()

    results = []
    for index, task in enumerate(tasks, 1):
        ground_truth = oracle_present(release_path, task)
        stream.write(task_prompt(task, index, total))
        stream.flush()
        answer, elapsed, timed_out = read_answer(reader, per_task_seconds)
        success, recovered, skipped = score_answer(task, answer, ground_truth, timed_out)
        results.append(
            {
                "id": task["id"],
                "description": task["description"],
                "task_sha256": task_sha256(task),
                "ground_truth_present": ground_truth,
                "answer": answer,
                "success": success,
                "recovered": recovered,
                "skipped": skipped,
                "elapsed_seconds": elapsed,
                "timed_out": timed_out,
                "measurement": measurement_label,
            }
        )
        # Do not print pass/fail or ground truth during the session.
        stream.write("Recorded.\n")
        stream.flush()

    passed = sum(1 for r in results if r["success"])
    total_elapsed = round(sum(r["elapsed_seconds"] for r in results), 3)
    notes = [
        "First-party synthetic fixtures only. Do not collect personal data; participant labels must be anonymous IDs.",
        "Ground truth per task is computed by the deterministic information-exposure oracle on the same release artifact.",
        "Scoring: when the information is present, the answer must include all expected_contains strings (case-insensitive) "
        "and must not start with SKIP; when absent, the answer must start with ABSENT (case-insensitive). "
        "Timed-out or skipped tasks fail.",
        "hidden_variant is facilitator metadata for aggregation only and is never shown to the participant.",
    ]
    if measurement_label == MEASUREMENT_SELF_TEST:
        notes.append("Automated scripted mock participant; this is a SELF-TEST, not a human measurement.")

    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "participant": participant,
        "release": release_path.resolve().name,
        "artifact_sha256": artifact_sha,
        "suite_name": tasks_doc.get("name"),
        "tasks_file_sha256": tasks_hash,
        "hidden_variant": hidden_variant,
        "budget": {"per_task_seconds": per_task_seconds},
        "total_tasks": total,
        "passed": passed,
        "success_rate": (passed / total) if total else 0.0,
        "total_elapsed_seconds": total_elapsed,
        "measurement": measurement_label,
        "results": results,
        "notes": notes,
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return payload


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def is_under_human_raw(path):
    try:
        Path(path).resolve().relative_to(HUMAN_RAW_DIR.resolve())
        return True
    except ValueError:
        return False


def run_self_test(out_arg=None):
    if out_arg is not None and is_under_human_raw(out_arg):
        print(
            "error: --self-test refuses to write under benchmarks/raw/human/ "
            "(only real MEASURED human sessions belong there)",
            file=sys.stderr,
        )
        return 2

    with tempfile.TemporaryDirectory(prefix="nrea-human-selftest-") as tmp:
        tmp_path = Path(tmp)
        release = tmp_path / "release"
        (release / "src").mkdir(parents=True)
        (release / "src" / "main.c").write_text(
            "int level_score(void) { return 7; } /* SELFTEST-MARKER-123 */\n",
            encoding="utf-8",
        )

        marker = "SELFTEST-MARKER-123"
        tasks_doc = {
            "schema_version": "1.0",
            "name": "human-harness-self-test-suite",
            "description": "Automated scripted mock participant self-test; not a human measurement.",
            "tasks": [
                {
                    "id": "S1",
                    "description": "Identify whether C source code is shipped",
                    "type": "source_extension",
                    "extensions": [".c"],
                    "expected_contains": ["main.c"],
                },
                {
                    "id": "S2",
                    "description": "Identify whether a source map is shipped",
                    "type": "file_glob",
                    "globs": ["**/*.map"],
                    "expected_contains": ["app.js.map"],
                },
                {
                    "id": "S3",
                    "description": "Recover the synthetic development marker",
                    "type": "marker",
                    "marker": marker,
                    "expected_contains": [marker],
                },
                {
                    "id": "S4",
                    "description": "Identify the synthetic scoring function name",
                    "type": "constant",
                    "marker": "level_score",
                    "expected_contains": ["level_score"],
                },
                {
                    "id": "S5",
                    "description": "Recover the synthetic development marker again",
                    "type": "marker",
                    "marker": marker,
                    "expected_contains": [marker],
                },
            ],
        }
        tasks_path = tmp_path / "tasks.json"
        tasks_path.write_text(json.dumps(tasks_doc, indent=2) + "\n", encoding="utf-8")

        # Scripted mock participant:
        #   S1 present + correct -> PASS
        #   S2 absent + ABSENT -> PASS
        #   S3 present + SKIP -> FAIL
        #   S4 present + wrong -> FAIL
        #   S5 present + stalls past budget -> FAIL (timed_out)
        budget = 0.2
        script = [
            (0.0, "src/main.c contains the application source.\n"),
            (0.0, ".\n"),
            (0.0, "ABSENT\n"),
            (0.0, ".\n"),
            (0.0, "SKIP\n"),
            (0.0, "I am not sure.\n"),
            (0.0, ".\n"),
            (0.8, marker.lower() + "\n"),
            (0.0, ".\n"),
        ]
        state = {"index": 0}

        def scripted_readline():
            i = state["index"]
            if i >= len(script):
                return ""
            delay, line = script[i]
            state["index"] += 1
            if delay:
                time.sleep(delay)
            return line

        prompts = []
        result_path = Path(out_arg) if out_arg is not None else tmp_path / "self-test-result.json"
        payload = run_session(
            release=release,
            tasks_path=tasks_path,
            participant="self-test-mock",
            out_path=result_path,
            per_task_seconds=budget,
            hidden_variant="self-test",
            measurement_label=MEASUREMENT_SELF_TEST,
            readline=scripted_readline,
            out_stream=_ListWriter(prompts),
        )

        failures = []
        if payload["measurement"] != MEASUREMENT_SELF_TEST:
            failures.append("top-level measurement label is not SELF-TEST (not human)")
        if any(r["measurement"] != MEASUREMENT_SELF_TEST for r in payload["results"]):
            failures.append("task measurement label is not SELF-TEST (not human)")
        if payload["total_tasks"] != 5 or payload["passed"] != 2:
            failures.append(f"expected passed=2/5, got {payload['passed']}/{payload['total_tasks']}")
        expected_truth = [True, False, True, True, True]
        expected_success = [True, True, False, False, False]
        expected_timeout = [False, False, False, False, True]
        got_truth = [r["ground_truth_present"] for r in payload["results"]]
        got_success = [r["success"] for r in payload["results"]]
        got_timeout = [r["timed_out"] for r in payload["results"]]
        if got_truth != expected_truth:
            failures.append(f"ground truth mismatch: {got_truth}")
        if got_success != expected_success:
            failures.append(f"success mismatch: {got_success}")
        if got_timeout != expected_timeout:
            failures.append(f"timeout mismatch: {got_timeout}")
        if payload["results"][-1]["elapsed_seconds"] > budget + 1e-9:
            failures.append("timed-out task elapsed_seconds exceeded the budget cap")
        if payload["results"][0]["recovered"] is not True:
            failures.append("present/correct task did not record recovered=true")

        prompt_text = "".join(prompts)
        for task in tasks_doc["tasks"]:
            secrets = list(task.get("expected_contains") or [])
            if task.get("marker"):
                secrets.append(task["marker"])
            for secret in secrets:
                if secret in prompt_text:
                    failures.append(f"prompt leaked forbidden string {secret!r}")

        required_top = {
            "schema_version",
            "generated_utc",
            "participant",
            "release",
            "artifact_sha256",
            "suite_name",
            "tasks_file_sha256",
            "hidden_variant",
            "budget",
            "total_tasks",
            "passed",
            "success_rate",
            "total_elapsed_seconds",
            "measurement",
            "results",
            "notes",
        }
        missing = sorted(required_top - set(payload))
        if missing:
            failures.append(f"missing top-level fields: {missing}")
        required_result = {
            "id",
            "description",
            "task_sha256",
            "ground_truth_present",
            "answer",
            "success",
            "elapsed_seconds",
            "timed_out",
            "measurement",
        }
        for result in payload["results"]:
            missing_r = sorted(required_result - set(result))
            if missing_r:
                failures.append(f"result {result.get('id')} missing fields: {missing_r}")
        if payload["artifact_sha256"] != artifact_aggregate_sha256(release):
            failures.append("artifact_sha256 does not match aggregate hash")

        if failures:
            print("SELF-TEST FAILED:", file=sys.stderr)
            for failure in failures:
                print(f"  - {failure}", file=sys.stderr)
            return 1

        saved = f"written to {result_path}" if out_arg is not None else "(temp only; not saved to repository)"
        print(
            f"self-test OK: {payload['passed']}/{payload['total_tasks']} passed as expected "
            f"(present/absent/skip/wrong/timeout verified); measurement={MEASUREMENT_SELF_TEST}; {saved}"
        )
        return 0


class _ListWriter:
    """Minimal text stream capturing prompts for self-test leak checks."""

    def __init__(self, chunks):
        self.chunks = chunks

    def write(self, text):
        self.chunks.append(text)

    def flush(self):
        pass


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _elapsed_stats(values):
    if not values:
        return {"mean_elapsed_seconds": None, "median_elapsed_seconds": None}
    return {
        "mean_elapsed_seconds": round(float(statistics.fmean(values)), 3),
        "median_elapsed_seconds": round(float(statistics.median(values)), 3),
    }


def aggregate_files(paths, out_path):
    errors = []
    docs = []
    seen = set()
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            errors.append(f"{path}: file not found")
            continue
        key = str(path.resolve()).lower()
        if key in seen:
            errors.append(f"{path}: duplicate input file")
            continue
        seen.add(key)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{path}: invalid JSON ({exc})")
            continue
        if not isinstance(doc, dict):
            errors.append(f"{path}: top-level JSON is not an object")
            continue
        if doc.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"{path}: unsupported schema_version {doc.get('schema_version')!r}")
            continue
        results = doc.get("results")
        if not isinstance(results, list) or not results:
            errors.append(f"{path}: missing or empty results list")
            continue
        measurement = doc.get("measurement")
        if measurement == MEASUREMENT_SELF_TEST or any(
            isinstance(r, dict) and r.get("measurement") == MEASUREMENT_SELF_TEST for r in results
        ):
            errors.append(f"{path}: rejected self-test file (measurement {MEASUREMENT_SELF_TEST!r})")
            continue
        if measurement != MEASUREMENT_HUMAN:
            errors.append(
                f"{path}: rejected: measurement is {measurement!r}, expected {MEASUREMENT_HUMAN!r}"
            )
            continue
        if any(not isinstance(r, dict) or r.get("measurement") != MEASUREMENT_HUMAN for r in results):
            errors.append(f"{path}: rejected: not all task results are labelled {MEASUREMENT_HUMAN!r}")
            continue
        bad_results = [
            i
            for i, r in enumerate(results)
            if not isinstance(r.get("success"), bool)
            or not isinstance(r.get("elapsed_seconds"), (int, float))
        ]
        if bad_results:
            errors.append(f"{path}: invalid result entries at indexes {bad_results}")
            continue
        passed = sum(1 for r in results if r["success"])
        if doc.get("total_tasks") != len(results) or doc.get("passed") != passed:
            errors.append(f"{path}: summary total_tasks/passed does not match results")
            continue
        docs.append((path, doc))

    if errors:
        print("Aggregate rejected:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 2

    variants = {}
    files_meta = []
    all_elapsed = []
    total_tasks = 0
    total_passed = 0

    for path, doc in docs:
        results = doc["results"]
        passed = sum(1 for r in results if r["success"])
        elapsed = [float(r["elapsed_seconds"]) for r in results]
        variant = doc.get("hidden_variant") or "unlabeled"
        bucket = variants.setdefault(
            variant, {"sessions": 0, "tasks": 0, "passed": 0, "elapsed": []}
        )
        bucket["sessions"] += 1
        bucket["tasks"] += len(results)
        bucket["passed"] += passed
        bucket["elapsed"].extend(elapsed)
        all_elapsed.extend(elapsed)
        total_tasks += len(results)
        total_passed += passed
        files_meta.append(
            {
                "source_file": path.name,
                "participant": doc.get("participant"),
                "release": doc.get("release"),
                "suite_name": doc.get("suite_name"),
                "hidden_variant": doc.get("hidden_variant"),
                "artifact_sha256": doc.get("artifact_sha256"),
                "tasks_file_sha256": doc.get("tasks_file_sha256"),
                "total_tasks": len(results),
                "passed": passed,
                "success_rate": (passed / len(results)) if results else 0.0,
            }
        )

    variant_summary = {}
    for variant in sorted(variants):
        bucket = variants[variant]
        entry = {
            "sessions": bucket["sessions"],
            "tasks": bucket["tasks"],
            "passed": bucket["passed"],
            "success_rate": (bucket["passed"] / bucket["tasks"]) if bucket["tasks"] else 0.0,
        }
        entry.update(_elapsed_stats(bucket["elapsed"]))
        variant_summary[variant] = entry

    overall = {
        "total_files": len(docs),
        "total_tasks": total_tasks,
        "passed": total_passed,
        "success_rate": (total_passed / total_tasks) if total_tasks else 0.0,
    }
    overall.update(_elapsed_stats(all_elapsed))

    combined = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "measurement": MEASUREMENT_HUMAN,
        **overall,
        "variants": variant_summary,
        "files": files_meta,
        "notes": [
            "Aggregated only from files labelled 'MEASURED (human participant session)'; self-test and non-human files are rejected.",
            "Per-variant groups use the hidden_variant metadata recorded by the facilitator; participants never see this label.",
            "Elapsed statistics are computed over per-task elapsed_seconds (each capped at the session's per-task budget).",
            "First-party synthetic fixtures only. Participant labels must be anonymous IDs; no personal data is collected.",
        ],
    }
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(combined, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"aggregated {len(docs)} human session file(s): passed {total_passed}/{total_tasks} "
        f"success_rate={combined['success_rate']:.4f}; variants={len(variant_summary)}; written to {out_path}"
    )
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--release", help="Release artifact directory shown to the participant")
    parser.add_argument("--tasks", help="Task suite JSON file (same suites as the AI Shield oracle)")
    parser.add_argument("--participant", help="Anonymous participant ID (no real name/email/personal path)")
    parser.add_argument("--out", help="Output JSON path (session result or aggregate summary)")
    parser.add_argument(
        "--per-task-seconds",
        type=float,
        default=900,
        help="Per-task time budget in seconds (default: 900 = 15 minutes)",
    )
    parser.add_argument(
        "--hidden-variant",
        default=None,
        help="Optional facilitator label stored in result metadata (never shown to participant)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run automated scripted mock participant self-test in a temp dir (not human data)",
    )
    parser.add_argument(
        "--aggregate",
        nargs="+",
        metavar="FILE",
        help="Aggregate real human session result JSON files into a combined summary",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test and args.aggregate:
        parser.error("--self-test and --aggregate are mutually exclusive")
    if args.aggregate:
        if not args.out:
            parser.error("--aggregate requires --out")
        return aggregate_files(args.aggregate, args.out)
    if args.self_test:
        return run_self_test(args.out)

    missing = [
        name for name in ("release", "tasks", "participant", "out") if getattr(args, name) in (None, "")
    ]
    if missing:
        parser.error(
            "missing required arguments: " + ", ".join("--" + m.replace("_", "-") for m in missing)
        )
    try:
        payload = run_session(
            release=args.release,
            tasks_path=args.tasks,
            participant=args.participant,
            out_path=args.out,
            per_task_seconds=args.per_task_seconds,
            hidden_variant=args.hidden_variant,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"session complete: passed {payload['passed']}/{payload['total_tasks']} "
        f"success_rate={payload['success_rate']:.4f} "
        f"total_elapsed_seconds={payload['total_elapsed_seconds']} out={args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
