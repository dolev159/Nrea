#!/usr/bin/env python3
"""Offline / tool-assisted evaluation for NREA AI Shield task suites.

Scores precomputed reconstruction answers (for example local authorized
decompiler/disassembler output transcribed into the harness ANSWER format,
or reconstructed source with ANSWER lines) against the existing deterministic
task/case scoring in scripts/run-ai-benchmark.py.

Local-only and bounded:
- never opens a network connection, never calls a provider, never spends money;
- never executes, imports, or shells out to precomputed artifacts or answers;
- all answer/manifest/tasks/artifact inputs are bounded in size.

Raw output JSON is compatible with scripts/summarize-ai-runs.py (same result
shape, task_sha256, failure_class, function_io_cases, measurement labels, and
failure_summary). Ground truth for verdict tasks uses a bounded inventory of every
regular file under --release; function_io ground truth is the same
as the LLM harness (reference behavior is present).

Defensive-only: no prompt injection, no analyzer disruption, no hidden
instructions. A MEASURED label here means the provided precomputed text was
scored by this local run; it does not prove real-world protection.

Stdlib only.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

MAX_ANSWER_CHARS = 200_000
MAX_READ_BYTES = 4_000_000
MAX_MANIFEST_BYTES = 4_000_000
MAX_TASKS_BYTES = 2_000_000
MAX_ARTIFACT_FILES = 500
MAX_ARTIFACT_ENTRIES = 100_000
MAX_ARTIFACT_FILE_BYTES = 50_000_000
MAX_ARTIFACT_TOTAL_BYTES = 200_000_000
MAX_LABEL_CHARS = 200
HASH_CHUNK_BYTES = 65_536
MAX_RELEASE_MARKERS = 128
MAX_MARKER_BYTES = 4096
SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _load_harness():
    path = Path(__file__).resolve().with_name("run-ai-benchmark.py")
    spec = importlib.util.spec_from_file_location(
        "nrea_run_ai_benchmark_offline_shared", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HARNESS = _load_harness()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return HARNESS.sha256_text(text)


def _safe_label(value, max_chars=MAX_LABEL_CHARS):
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    return text[:max_chars]


def _safe_basename(value):
    text = _safe_label(value)
    if text is None:
        return None
    return Path(text.replace("\\", "/")).name[:MAX_LABEL_CHARS] or None


def _read_bounded_text(path, max_chars, max_bytes=None):
    """Read a UTF-8 text file with deterministic byte/char bounds.

    Returns (text, truncated, bytes_read, file_size). Invalid UTF-8 bytes are
    replaced deterministically; no exception is raised for encoding errors.
    """
    path = Path(path)
    file_size = path.stat().st_size
    if max_bytes is None:
        max_bytes = max(max_chars * 4, 1024)
    read_limit = max(0, min(file_size, max_bytes))
    with path.open("rb") as handle:
        data = handle.read(read_limit)
    truncated = file_size > len(data)
    text = data.decode("utf-8", errors="replace")
    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True
    return text, truncated, len(data), file_size


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key in offline input")
        result[key] = value
    return result


def _read_json_file_bounded(path, max_bytes, label):
    path = Path(path)
    with path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes")
    try:
        return raw, json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    except RecursionError as exc:
        raise ValueError(f"{label} is too deeply nested") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"{label} is invalid JSON at line {exc.lineno} column {exc.colno}"
        ) from exc


def _validate_tasks(data):
    if not isinstance(data, dict):
        raise ValueError("tasks file must be a JSON object")
    tasks = data.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValueError("tasks file must contain a non-empty tasks list")
    seen = set()
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            raise ValueError(f"task at index {index} is not an object")
        task_id = task.get("id")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError(f"task at index {index} has no string id")
        if task_id in seen:
            raise ValueError(f"duplicate task id: {task_id}")
        seen.add(task_id)
        if not isinstance(task.get("description"), str):
            raise ValueError(f"task {task_id} has no string description")
        if task.get("type") == "function_io":
            cases = task.get("cases")
            if not isinstance(cases, list):
                raise ValueError(f"function_io task {task_id} has no cases list")
    return tasks


def _normalize_manifest(data):
    if not isinstance(data, dict):
        raise ValueError("answers manifest must be a JSON object")
    answers = data.get("answers")
    if not isinstance(answers, dict):
        raise ValueError("answers manifest must contain an 'answers' object")
    return data, answers


def _normalize_tool_metadata(value):
    if isinstance(value, str):
        label = _safe_label(value)
        return {"name": label} if label else None
    if not isinstance(value, dict):
        return None
    out = {}
    for key in ("name", "version", "mode", "description"):
        label = _safe_label(value.get(key))
        if label is not None:
            out[key] = label
    return out or None


def _tool_label(tool_metadata):
    if not isinstance(tool_metadata, dict):
        return None
    name = tool_metadata.get("name")
    version = tool_metadata.get("version")
    if name and version:
        return f"{name} {version}"[:MAX_LABEL_CHARS]
    if name:
        return name
    if version:
        return version
    return None


def _is_link_like(path):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse)


def _hash_and_match(path, size, remaining):
    """Hash exactly the declared bytes, matching literal UTF-8 across read boundaries."""
    hasher = hashlib.sha256()
    overlap = max((len(marker) - 1 for marker in remaining or ()), default=0)
    tail = b""
    with open(path, "rb") as handle:
        while size:
            chunk = handle.read(min(HASH_CHUNK_BYTES, size))
            if not chunk:
                raise OSError("file shrank during inventory")
            hasher.update(chunk)
            size -= len(chunk)
            if remaining:
                window = tail + chunk
                remaining.difference_update({marker for marker in remaining if marker in window})
                tail = window[-overlap:] if overlap else b""
        if handle.read(1):
            raise OSError("file grew during inventory")
    return hasher.hexdigest()


def collect_artifacts_metadata(
    root,
    max_files=MAX_ARTIFACT_FILES,
    max_file_bytes=MAX_ARTIFACT_FILE_BYTES,
    max_total_bytes=MAX_ARTIFACT_TOTAL_BYTES,
    max_entries=MAX_ARTIFACT_ENTRIES,
    *,
    release_markers=None,
):
    """Hash and describe a local directory of precomputed artifacts.

    Never executes files. Paths are relative POSIX strings only. Files are
    hashed streaming; oversized files or runs beyond the byte/file/entry
    limits are recorded as skipped/truncated rather than failing the
    evaluation. Symlinks and directory junctions/reparse points are never
    followed and traversal stops at the entry cap before descending further.
    Passing a set of release_markers selects strict release inventory mode;
    on completion the set contains only literals that were not found.
    """
    root = Path(root)
    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        raise ValueError("artifacts path is not a directory") from exc
    try:
        root_is_link = _is_link_like(root)
    except OSError as exc:
        raise ValueError("artifacts path is not a directory") from exc
    if root_is_link or not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError("artifacts path is not a regular directory (links/reparse points are not followed)")
    files = []
    total_bytes = 0
    total_hashed = 0
    truncated = False
    listing_errors = 0
    entry_errors = 0
    visited = 0
    stop = False
    stack = [(str(root), "")]
    while stack and not stop:
        dirpath, rel_prefix = stack.pop()
        try:
            with os.scandir(dirpath) as it:
                entries = []
                for entry in it:
                    visited += 1
                    if visited > max_entries:
                        truncated = True
                        stop = True
                        break
                    entries.append(entry)
        except OSError:
            listing_errors += 1
            truncated = True
            continue
        if stop:
            break
        entries.sort(key=lambda item: item.name)
        subdirs = []
        for entry in entries:
            name = entry.name
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                if entry.is_symlink() or _is_link_like(entry.path):
                    if release_markers is not None:
                        raise ValueError("incomplete release inventory: link or reparse point")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append((entry.path, rel))
                    continue
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    if release_markers is not None:
                        raise ValueError("incomplete release inventory: non-regular file")
                    continue
            except OSError:
                entry_errors += 1
                truncated = True
                continue
            if len(files) >= max_files:
                truncated = True
                stop = True
                break
            size = st.st_size
            total_bytes += size
            digest = None
            skipped_reason = None
            if size > max_file_bytes:
                skipped_reason = "file_too_large"
            elif total_hashed + size > max_total_bytes:
                skipped_reason = "total_byte_limit"
            else:
                try:
                    digest = _hash_and_match(entry.path, size, release_markers)
                except OSError:
                    skipped_reason = "read_error"
                else:
                    total_hashed += size
            row = {"path": rel, "bytes": size, "sha256": digest}
            if skipped_reason:
                row["skipped_reason"] = skipped_reason
            files.append(row)
        for subdir in reversed(subdirs):
            stack.append(subdir)
    files.sort(key=lambda item: item["path"])
    aggregate_lines = [
        f"{row['path']}\0{row['bytes']}\0{row['sha256']}\n"
        for row in files
        if row["sha256"] is not None
    ]
    return {
        "root_label": _safe_basename(str(root)) or "artifacts",
        "files": files,
        "file_count": len(files),
        "total_bytes": total_bytes,
        "total_bytes_hashed": total_hashed,
        "aggregate_sha256": sha256_text("".join(aggregate_lines)),
        "truncated": truncated,
        "listing_errors": listing_errors,
        "entry_errors": entry_errors,
        "limits": {
            "max_files": max_files,
            "max_entries": max_entries,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
        },
    }


def _release_oracle(root, tasks):
    """Score all verdicts from one bounded, complete, hash-bound inventory."""
    remaining = set()
    for task in tasks:
        kind = task.get("type")
        if kind in ("marker", "constant"):
            marker = task.get("marker")
            if not isinstance(marker, str) or not 0 < len(marker.encode()) <= MAX_MARKER_BYTES:
                raise ValueError("invalid or oversized release marker")
            remaining.add(marker.encode())
        elif kind in ("source_extension", "file_glob"):
            values = task.get("extensions" if kind == "source_extension" else "globs")
            if not isinstance(values, list) or not values or not all(
                isinstance(value, str) and value for value in values
            ):
                raise ValueError("missing or invalid path selectors")
        else:
            raise ValueError("unsupported verdict task type")
    if len(remaining) > MAX_RELEASE_MARKERS:
        raise ValueError("too many distinct release markers")
    for parent in root.absolute().parents:
        if _is_link_like(parent):
            raise ValueError("release path contains a linked parent")
    inventory = collect_artifacts_metadata(root, release_markers=remaining)
    if inventory["truncated"] or any(row["sha256"] is None for row in inventory["files"]):
        raise ValueError("incomplete release inventory: check limits and readability")
    if not inventory["total_bytes"]:
        raise ValueError("empty release inventory")
    paths = [row["path"] for row in inventory["files"]]
    verdicts = {}
    for task in tasks:
        kind = task["type"]
        if kind == "source_extension":
            extensions = tuple(ext.lower() for ext in task["extensions"])
            present = any(path.lower().endswith(extensions) for path in paths)
        elif kind == "file_glob":
            present = any(HARNESS.glob_match(glob, path) for glob in task["globs"] for path in paths)
        else:
            present = task["marker"].encode() not in remaining
        verdicts[task["id"]] = present
    return verdicts, inventory


def _answers_from_manifest(manifest, answers, tasks, max_answer_chars):
    out = {}
    for task in tasks:
        task_id = task["id"]
        if task_id not in answers:
            out[task_id] = {
                "answer": "",
                "answer_source": "manifest",
                "answer_truncated": False,
                "answer_sha256": sha256_text(""),
                "input_error": "missing_answer",
            }
            continue
        raw = answers[task_id]
        source = "manifest"
        if isinstance(raw, dict):
            source = _safe_basename(raw.get("source")) or "manifest"
            raw = raw.get("text")
        if not isinstance(raw, str):
            out[task_id] = {
                "answer": "",
                "answer_source": source,
                "answer_truncated": False,
                "answer_sha256": sha256_text(""),
                "input_error": "invalid_answer_value",
            }
            continue
        truncated = len(raw) > max_answer_chars
        text = raw[:max_answer_chars] if truncated else raw
        out[task_id] = {
            "answer": text,
            "answer_source": source,
            "answer_truncated": truncated,
            "answer_sha256": sha256_text(text),
            "input_error": None,
        }
    return out


def _answers_from_dir(directory, tasks, max_answer_chars):
    root = Path(directory)
    if not root.is_dir():
        raise ValueError("answers directory does not exist")
    out = {}
    for task in tasks:
        task_id = task["id"]
        if not SAFE_TASK_ID_RE.match(task_id) or task_id in (".", ".."):
            out[task_id] = {
                "answer": "",
                "answer_source": None,
                "answer_truncated": False,
                "answer_sha256": sha256_text(""),
                "input_error": "unsafe_task_id",
            }
            continue
        chosen = None
        for suffix in (".txt", ".md", ".json"):
            candidate = root / f"{task_id}{suffix}"
            if candidate.is_file() and not candidate.is_symlink():
                chosen = candidate
                break
        if chosen is None:
            out[task_id] = {
                "answer": "",
                "answer_source": None,
                "answer_truncated": False,
                "answer_sha256": sha256_text(""),
                "input_error": "missing_answer",
            }
            continue
        try:
            text, truncated, _, _ = _read_bounded_text(
                chosen, max_answer_chars, max_bytes=MAX_READ_BYTES
            )
        except OSError:
            out[task_id] = {
                "answer": "",
                "answer_source": chosen.name,
                "answer_truncated": False,
                "answer_sha256": sha256_text(""),
                "input_error": "answer_read_error",
            }
            continue
        out[task_id] = {
            "answer": text,
            "answer_source": chosen.name,
            "answer_truncated": truncated,
            "answer_sha256": sha256_text(text),
            "input_error": None,
        }
    return out


def evaluate(
    tasks_path,
    *,
    answers_path=None,
    answers_dir=None,
    artifacts_dir=None,
    release_dir=None,
    max_answer_chars=MAX_ANSWER_CHARS,
    variant=None,
    tool=None,
    model_label=None,
):
    """Evaluate precomputed answers locally and return a summarizer-compatible dict."""
    if isinstance(max_answer_chars, bool) or not isinstance(max_answer_chars, int):
        raise ValueError("max_answer_chars must be a non-negative integer")
    if max_answer_chars < 0:
        raise ValueError("max_answer_chars must be a non-negative integer")
    if (answers_path is None) == (answers_dir is None):
        raise ValueError("provide exactly one of answers_path or answers_dir")

    tasks_raw, tasks_data = _read_json_file_bounded(
        tasks_path, MAX_TASKS_BYTES, "tasks file"
    )
    tasks = _validate_tasks(tasks_data)

    verdict_tasks = [task for task in tasks if task.get("type") != "function_io"]
    if release_dir is not None:
        release_path = Path(release_dir)
        if not release_path.is_dir():
            raise ValueError("release path is not a directory")
    else:
        release_path = None
        if verdict_tasks:
            raise ValueError(
                "suite contains verdict tasks; --release is required for oracle ground truth"
            )

    inventory = None
    if verdict_tasks:
        verdicts, inventory = _release_oracle(release_path, verdict_tasks)

    artifacts_meta = {
        "provided": False,
        "root_label": None,
        "files": [],
        "file_count": 0,
        "total_bytes": 0,
        "total_bytes_hashed": 0,
        "aggregate_sha256": None,
        "truncated": False,
        "listing_errors": 0,
        "entry_errors": 0,
        "limits": {
            "max_files": MAX_ARTIFACT_FILES,
            "max_entries": MAX_ARTIFACT_ENTRIES,
            "max_file_bytes": MAX_ARTIFACT_FILE_BYTES,
            "max_total_bytes": MAX_ARTIFACT_TOTAL_BYTES,
        },
    }
    if artifacts_dir is not None:
        if inventory is not None and Path(artifacts_dir) == release_path:
            artifacts_meta = inventory.copy()
        else:
            artifacts_meta = collect_artifacts_metadata(artifacts_dir)
        artifacts_meta["provided"] = True

    manifest = {}
    manifest_sha = None
    if answers_path is not None:
        manifest_raw, manifest_data = _read_json_file_bounded(
            answers_path, MAX_MANIFEST_BYTES, "answers manifest"
        )
        manifest_sha = sha256_bytes(manifest_raw)
        manifest, manifest_answers = _normalize_manifest(manifest_data)
        answer_map = _answers_from_manifest(
            manifest, manifest_answers, tasks, max_answer_chars
        )
    else:
        answer_map = _answers_from_dir(answers_dir, tasks, max_answer_chars)

    tool_metadata = _normalize_tool_metadata(tool)
    if tool_metadata is None:
        tool_metadata = _normalize_tool_metadata(manifest.get("tool"))
    resolved_variant = _safe_label(variant)
    if resolved_variant is None:
        resolved_variant = _safe_label(manifest.get("variant"))
    resolved_model = _safe_label(model_label)
    if resolved_model is None:
        resolved_model = _safe_label(manifest.get("model"))
    if resolved_model is None:
        resolved_model = _tool_label(tool_metadata) or "precomputed-offline"

    results = []
    started = time.time()
    bundle_parts = []
    for task in tasks:
        task_id = task["id"]
        task_hash = sha256_text(
            json.dumps(task, sort_keys=True, separators=(",", ":"))
        )
        entry = answer_map[task_id]
        answer = entry["answer"]
        input_error = entry["input_error"]
        if task.get("type") == "function_io":
            ground_truth = True
        else:
            ground_truth = verdicts[task_id]
        scored = HARNESS.score_task(task, answer, ground_truth)
        success = bool(scored["success"]) and input_error is None
        if input_error is None:
            error = None
            error_type = None
            failure_class = HARNESS.classify_failure(
                success,
                None,
                task_type=scored["task_type"],
                function_io_cases=scored.get("function_io_cases"),
                parse_mode=scored.get("parse_mode"),
                verdict=scored.get("verdict"),
            )
            measurement = "MEASURED"
        else:
            error = input_error
            error_type = "OfflineInputError"
            failure_class = "parse_error"
            measurement = "ERROR"
        result = {
            "id": task_id,
            "description": task["description"],
            "task_type": scored["task_type"],
            "task_sha256": task_hash,
            "ground_truth_present": bool(ground_truth),
            "verdict": scored["verdict"],
            "success": success,
            "expected_contains": scored["expected_contains"],
            "answer": answer,
            "answer_sha256": entry["answer_sha256"],
            "answer_chars": len(answer),
            "answer_source": entry["answer_source"],
            "answer_truncated": entry["answer_truncated"],
            "error": error,
            "error_type": error_type,
            "finish_reason": None,
            "failure_class": failure_class,
            "duration_ms": 0,
            "usage": {
                "input_tokens": 0,
                "output_tokens": 0,
                "completion_tokens": 0,
                "reasoning_tokens": 0,
                "raw_usage": {},
            },
            "measurement": measurement,
        }
        if task.get("type") == "function_io":
            result["function_io_cases"] = scored["function_io_cases"]
            result["parse_mode"] = scored["parse_mode"]
        results.append(result)
        bundle_parts.append(f"=== TASK: {task_id} ===\n{answer}\n")

    total = len(results)
    passed = sum(1 for result in results if result["success"])
    notes = [
        "Offline tool-assisted evaluation: no network requests and no paid provider calls were made.",
        "Precomputed answers were scored with the same deterministic parser/normalizer as scripts/run-ai-benchmark.py; raw answer text and hashes are recorded.",
        "MEASURED means the provided precomputed text was scored by this local run. It does not prove real-world protection, semantic resistance, or that any human/tool/model could not reverse the artifact.",
        "Defensive-only: answers and artifacts are treated as inert data; nothing is executed, imported, or sent to a model or shell. Inputs are bounded by max_answer_chars and artifact hash limits.",
        "Ground truth per task is computed by the deterministic information-exposure oracle on the same release artifact; function_io tasks treat reference behavior as present, matching scripts/run-ai-benchmark.py.",
    ]
    if any(task.get("type") == "function_io" for task in tasks):
        notes.append(
            "function_io scoring: success requires every case to match its expected output after deterministic normalization, parsed from strict ANSWER <case_id>: <value> lines or a JSON object mapping; UNKNOWN or prose-only mentions fail."
        )
    notes.append(
        "Failure classification is deterministic: none (pass), budget_exhausted, timeout, wrong_answer, parse_error (missing or invalid required answer format, or missing/invalid precomputed input), provider_error, other. Offline runs do not call providers, so provider_error/timeout/budget_exhausted should not occur for normal inputs."
    )

    out = {
        "schema_version": "1.0",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provider": "offline",
        "model": resolved_model,
        "observed_models": [],
        "tool": tool_metadata,
        "mode": "offline-tool-assisted",
        "reported_cost_usd": 0.0,
        "release": release_path.name if release_path is not None else "offline",
        "artifact_text_sha256": sha256_text("".join(bundle_parts)),
        "precomputed_artifacts": artifacts_meta,
        "suite_name": tasks_data.get("name"),
        "tasks_file_sha256": sha256_bytes(tasks_raw),
        "budget": {
            "temperature": 0,
            "max_output_tokens": None,
            "max_artifact_chars": max_answer_chars,
        },
        "total_tasks": total,
        "passed": passed,
        "success_rate": (passed / total) if total else 0.0,
        "failure_summary": HARNESS.build_failure_summary(results),
        "wall_clock_seconds": round(time.time() - started, 2),
        "measurement": "MEASURED",
        "results": results,
        "notes": notes,
    }
    if inventory is not None:
        out["release_inventory"] = {
            "scope": "all-regular-files-utf8-literals-v1",
            "complete": True,
            "file_count": inventory["file_count"],
            "total_bytes": inventory["total_bytes"],
            "aggregate_sha256": inventory["aggregate_sha256"],
            "limits": inventory["limits"],
        }
        notes.append(
            "Release verdicts use exact UTF-8 byte markers across all regular files, including "
            "root nrea-* names. Compare only matching inventory scopes. Absence is not proof of protection."
        )
    if resolved_variant is not None:
        out["variant"] = resolved_variant
    if manifest_sha is not None:
        out["answers_manifest_sha256"] = manifest_sha
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tasks", required=True, help="Task suite JSON (benchmarks/tasks/*.json)")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--answers",
        help="JSON manifest with an 'answers' object mapping task id to precomputed answer text",
    )
    group.add_argument(
        "--answers-dir",
        help="Directory containing <task_id>.txt/.md/.json precomputed answer files",
    )
    ap.add_argument(
        "--artifacts",
        default=None,
        help="Optional directory of precomputed artifacts (decompiler output, source) to hash/metadata only",
    )
    ap.add_argument(
        "--release",
        default=None,
        help="Optional release directory for verdict-task oracle ground truth (required for verdict tasks)",
    )
    ap.add_argument("--out", required=True, help="Output raw JSON path")
    ap.add_argument(
        "--require-match",
        action="store_true",
        help="Write the report but exit 1 for failed tasks, truncated answers or incomplete supplied artifacts",
    )
    ap.add_argument("--variant", default=None, help="Variant label recorded for the summarizer")
    ap.add_argument("--tool", default=None, help="Tool label, e.g. 'ilspy 9.1' or 'javap'")
    ap.add_argument("--model", default=None, help="Optional label recorded as model/tool")
    ap.add_argument(
        "--max-answer-chars",
        type=int,
        default=MAX_ANSWER_CHARS,
        help="Maximum characters scored per task answer (bounded truncation is recorded)",
    )
    args = ap.parse_args(argv)
    try:
        out = evaluate(
            args.tasks,
            answers_path=args.answers,
            answers_dir=args.answers_dir,
            artifacts_dir=args.artifacts,
            release_dir=args.release,
            max_answer_chars=args.max_answer_chars,
            variant=args.variant,
            tool=args.tool,
            model_label=args.model,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(out, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"offline success_rate={out['passed']}/{out['total_tasks']} "
        f"written to {out_path}"
    )
    if args.require_match:
        artifacts = out["precomputed_artifacts"]
        incomplete = artifacts["provided"] and (
            not artifacts["total_bytes"] or artifacts["total_bytes"] != artifacts["total_bytes_hashed"]
            or artifacts["truncated"] or artifacts["listing_errors"] or artifacts["entry_errors"]
        )
        if incomplete or any(row["answer_truncated"] for row in out["results"]):
            print("offline gate failed: incomplete evidence", file=sys.stderr)
            return 1
        if out["passed"] != out["total_tasks"]:
            print("offline gate failed: expectations did not match", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
