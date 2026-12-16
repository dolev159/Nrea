#!/usr/bin/env python3
"""Deterministic summarizer for NREA AI Shield raw LLM benchmark runs.

Accepts a directory (recursively scanned for *.json), a single JSON file, or a
glob of JSON files produced by scripts/run-ai-benchmark.py. Produces a stable
JSON and/or Markdown summary with pass rates, failure_class counts, reported
costs, provider/model/max_tokens, and per-variant aggregates.

Older raw files without failure_class / finish_reason are supported: the
failure class is derived deterministically from error/success/scoring fields.
Malformed JSON files are skipped with a clear warning on stderr; non-benchmark
JSON files (for example scan reports) are ignored. Output never contains
absolute or personal filesystem paths.

Usage:
  python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo \
      --json summary.json --markdown summary.md

Stdlib only. Read-only: never calls a provider and never modifies raw evidence.
"""
import argparse
import glob
import importlib.util
import json
import os
import re
import sys
from pathlib import Path


def _load_harness():
    path = Path(__file__).resolve().with_name("run-ai-benchmark.py")
    spec = importlib.util.spec_from_file_location("nrea_run_ai_benchmark_shared", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HARNESS = _load_harness()
FAILURE_CLASSES = tuple(HARNESS.FAILURE_CLASSES)

KNOWN_VARIANT_TOKENS = (
    "baseline",
    "protected",
    "terser",
    "obfuscated",
    "obfuscator",
    "strong1",
    "strong2",
    "strong3",
    "strong4",
    "wasm",
    "hardened",
    "minified",
    "default",
    "control",
    "release",
)


def _safe_label(path, base):
    path = Path(path)
    try:
        return path.resolve().relative_to(Path(base).resolve()).as_posix()
    except (ValueError, OSError):
        pass
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (ValueError, OSError):
        return path.name


def _resolve_inputs(spec):
    path = Path(spec)
    if path.is_dir():
        return sorted(p for p in path.rglob("*.json") if p.is_file()), path, True
    if path.is_file():
        return [path], path.parent, False
    matches = sorted(
        Path(m) for m in glob.glob(spec, recursive=True) if Path(m).is_file()
    )
    if not matches:
        return [], Path.cwd(), False
    parents = [str(p.resolve().parent) for p in matches]
    try:
        base = Path(os.path.commonpath(parents))
    except ValueError:
        base = matches[0].parent
    return matches, base, False


def looks_like_ai_run(data):
    if not isinstance(data, dict):
        return False
    results = data.get("results")
    if not isinstance(results, list):
        return False
    if not any(isinstance(r, dict) and "id" in r and "success" in r for r in results):
        return False
    return "provider" in data or "model" in data or "total_tasks" in data


def derive_variant(path, data):
    """Derive a variant label from an explicit field, filename tokens, or release name."""
    explicit = data.get("variant")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    stem = Path(path).stem.lower()
    tokens = [t for t in re.split(r"[-_.]+", stem) if t]
    known = [t for t in tokens if t in KNOWN_VARIANT_TOKENS]
    if known:
        return "-".join(known)
    kept = []
    for token in tokens:
        if token in ("llm", "reconstruct", "functional", "large", "results", "run"):
            continue
        if re.fullmatch(r"run\d+", token) or re.fullmatch(r"mt\d+", token):
            continue
        kept.append(token)
    if kept:
        return "-".join(kept)
    release = data.get("release")
    if isinstance(release, str) and release.strip():
        return release.strip()
    return "unknown"


def _number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    return None


def _int_or_zero(value):
    number = _number(value)
    if number is None:
        return 0
    return int(number)


def _run_cost(data, results):
    reported = _number(data.get("reported_cost_usd"))
    if reported is not None:
        return reported
    total = 0.0
    for result in results:
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        raw = usage.get("raw_usage") if isinstance(usage.get("raw_usage"), dict) else {}
        cost = _number(raw.get("cost"))
        if cost is not None:
            total += float(cost)
    return total


def _empty_failure_counts():
    return {cls: 0 for cls in FAILURE_CLASSES}


def _normalize_failure_class(value):
    return value if value in FAILURE_CLASSES else "other"


def summarize_run(path, data, label, variant):
    results = data.get("results", [])
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise ValueError("malformed results list")
    failure_counts = _empty_failure_counts()
    rows = []
    recorded_count = 0
    reasoning_total = 0
    completion_total = 0
    observed_models = set()
    for result in results:
        recorded = result.get("failure_class")
        if recorded in FAILURE_CLASSES:
            recorded_count += 1
            failure_class = recorded
        else:
            failure_class = _normalize_failure_class(
                HARNESS.failure_class_from_result(result)
            )
        failure_counts[failure_class] += 1
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        raw = usage.get("raw_usage") if isinstance(usage.get("raw_usage"), dict) else {}
        reasoning_tokens, completion_tokens = HARNESS.extract_token_usage(usage)
        reasoning_total += _int_or_zero(reasoning_tokens)
        completion_total += _int_or_zero(completion_tokens)
        if raw.get("response_model"):
            observed_models.add(str(raw.get("response_model")))
        finish_reason = result.get("finish_reason")
        if finish_reason is None:
            finish_reason = usage.get("finish_reason")
        if finish_reason is None:
            finish_reason = raw.get("finish_reason")
        rows.append({
            "id": str(result.get("id")),
            "success": bool(result.get("success")),
            "failure_class": failure_class,
            "finish_reason": finish_reason,
            "error": result.get("error"),
            "error_type": result.get("error_type"),
            "parse_mode": result.get("parse_mode"),
            "verdict": result.get("verdict"),
            "reasoning_tokens": reasoning_tokens,
            "completion_tokens": completion_tokens,
        })
    total = len(rows)
    passed = sum(1 for row in rows if row["success"])
    if results and recorded_count == len(results):
        source = "recorded"
    elif recorded_count == 0:
        source = "derived"
    else:
        source = "mixed"
    budget = data.get("budget") if isinstance(data.get("budget"), dict) else {}
    declared_observed = data.get("observed_models")
    if isinstance(declared_observed, list):
        observed = sorted({str(m) for m in declared_observed if m})
    else:
        observed = sorted(observed_models)
    return {
        "file": label,
        "variant": variant,
        "suite_name": data.get("suite_name"),
        "provider": data.get("provider"),
        "model": data.get("model"),
        "observed_models": observed,
        "max_tokens": budget.get("max_output_tokens"),
        "max_artifact_chars": budget.get("max_artifact_chars"),
        "total_tasks": total,
        "passed": passed,
        "failed": total - passed,
        "success_rate": round(passed / total, 6) if total else 0.0,
        "reported_cost_usd": round(float(_run_cost(data, results)), 8),
        "reasoning_tokens": reasoning_total,
        "completion_tokens": completion_total,
        "failure_counts": failure_counts,
        "failure_class_source": source,
        "results": rows,
    }


def _aggregate(runs):
    total = sum(run["total_tasks"] for run in runs)
    passed = sum(run["passed"] for run in runs)
    failure_counts = _empty_failure_counts()
    for run in runs:
        for cls in FAILURE_CLASSES:
            failure_counts[cls] += run["failure_counts"].get(cls, 0)
    providers = sorted({str(r["provider"]) for r in runs if r.get("provider")})
    models = sorted({str(r["model"]) for r in runs if r.get("model")})
    observed = sorted({m for run in runs for m in run.get("observed_models", [])})
    max_tokens = sorted(
        {int(r["max_tokens"]) for r in runs if isinstance(r.get("max_tokens"), int)}
    )
    suites = sorted({str(r["suite_name"]) for r in runs if r.get("suite_name")})
    return {
        "runs": len(runs),
        "total_tasks": total,
        "passed": passed,
        "failed": total - passed,
        "success_rate": round(passed / total, 6) if total else 0.0,
        "reported_cost_usd": round(sum(run["reported_cost_usd"] for run in runs), 8),
        "reasoning_tokens": sum(run["reasoning_tokens"] for run in runs),
        "completion_tokens": sum(run["completion_tokens"] for run in runs),
        "failure_counts": failure_counts,
        "providers": providers,
        "models": models,
        "observed_models": observed,
        "max_tokens": max_tokens,
        "suite_names": suites,
    }


def summarize(input_spec):
    files, base, is_dir = _resolve_inputs(input_spec)
    runs = []
    skipped = []
    ignored = 0
    for path in files:
        label = _safe_label(path, base)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            skipped.append({"file": label, "reason": type(exc).__name__})
            print(f"SKIP {label}: unreadable or invalid JSON ({type(exc).__name__})", file=sys.stderr)
            continue
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            reason = f"invalid JSON at line {exc.lineno} column {exc.colno}"
            skipped.append({"file": label, "reason": reason})
            print(f"SKIP {label}: {reason}", file=sys.stderr)
            continue
        if not looks_like_ai_run(data):
            if not is_dir and len(files) == 1:
                skipped.append({"file": label, "reason": "not an AI benchmark run"})
                print(f"SKIP {label}: not an AI benchmark run", file=sys.stderr)
            else:
                ignored += 1
            continue
        variant = derive_variant(path, data)
        try:
            run = summarize_run(path, data, label, variant)
        except ValueError as exc:
            reason = str(exc)
            skipped.append({"file": label, "reason": reason})
            print(f"SKIP {label}: {reason}", file=sys.stderr)
            continue
        runs.append(run)
    runs.sort(key=lambda run: (run["file"], run["variant"]))
    variants = {}
    for variant in sorted({run["variant"] for run in runs}):
        variant_runs = [run for run in runs if run["variant"] == variant]
        variants[variant] = _aggregate(variant_runs)
    overall = _aggregate(runs)
    overall["input_files"] = len(files)
    overall["ignored_non_benchmark_files"] = ignored
    overall["skipped_files"] = skipped
    return {
        "schema_version": "1.0",
        "tool": "summarize-ai-runs",
        "overall": overall,
        "variants": variants,
        "runs": runs,
    }


def render_markdown(summary):
    overall = summary["overall"]
    lines = [
        "# AI benchmark run summary",
        "",
        f"- Runs: {overall['runs']}",
        f"- Tasks: {overall['total_tasks']}",
        f"- Passed: {overall['passed']}",
        f"- Failed: {overall['failed']}",
        f"- Success rate: {overall['success_rate']}",
        f"- Reported cost USD: {overall['reported_cost_usd']:.8f}",
        f"- Providers: {', '.join(overall['providers']) or '(none)'}",
        f"- Requested models: {', '.join(overall['models']) or '(none)'}",
        f"- Observed models: {', '.join(overall['observed_models']) or '(none)'}",
        f"- Max tokens: {', '.join(str(v) for v in overall['max_tokens']) or '(none)'}",
        f"- Skipped malformed files: {len(overall['skipped_files'])}",
        "",
        "## Failure classes",
        "",
        "| failure_class | count |",
        "| --- | ---: |",
    ]
    for cls in FAILURE_CLASSES:
        lines.append(f"| {cls} | {overall['failure_counts'][cls]} |")
    lines.extend([
        "",
        "## Per variant",
        "",
        "| variant | runs | tasks | passed | failed | success_rate | cost_usd | "
        + " | ".join(FAILURE_CLASSES)
        + " |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | "
        + " | ".join("---:" for _ in FAILURE_CLASSES)
        + " |",
    ])
    for variant, agg in summary["variants"].items():
        counts = " | ".join(str(agg["failure_counts"][cls]) for cls in FAILURE_CLASSES)
        lines.append(
            f"| {variant} | {agg['runs']} | {agg['total_tasks']} | {agg['passed']} | "
            f"{agg['failed']} | {agg['success_rate']} | {agg['reported_cost_usd']:.8f} | "
            f"{counts} |"
        )
    lines.extend([
        "",
        "## Runs",
        "",
        "| file | variant | provider | model | max_tokens | tasks | passed | "
        "success_rate | cost_usd | failure_class_source | failure classes |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- |",
    ])
    for run in summary["runs"]:
        counts = ", ".join(
            f"{cls}={run['failure_counts'][cls]}"
            for cls in FAILURE_CLASSES
            if run["failure_counts"].get(cls)
        )
        max_tokens = run.get("max_tokens")
        lines.append(
            f"| {run['file']} | {run['variant']} | {run['provider']} | {run['model']} | "
            f"{max_tokens if max_tokens is not None else ''} | {run['total_tasks']} | "
            f"{run['passed']} | {run['success_rate']} | {run['reported_cost_usd']:.8f} | "
            f"{run['failure_class_source']} | {counts or '-'} |"
        )
    if overall["skipped_files"]:
        lines.extend(["", "## Skipped files", ""])
        for skipped in overall["skipped_files"]:
            lines.append(f"- {skipped['file']}: {skipped['reason']}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--input",
        required=True,
        help="Directory of raw benchmark JSON files, a JSON file, or a glob pattern",
    )
    ap.add_argument("--json", dest="json_out", default=None, help="Write JSON summary here")
    ap.add_argument(
        "--markdown", dest="markdown_out", default=None, help="Write Markdown summary here"
    )
    args = ap.parse_args(argv)
    summary = summarize(args.input)
    if not summary["runs"]:
        print("No AI benchmark run files found in the given input.", file=sys.stderr)
        return 1
    json_text = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    markdown_text = render_markdown(summary)
    wrote = False
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json_text, encoding="utf-8")
        wrote = True
    if args.markdown_out:
        out_path = Path(args.markdown_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown_text, encoding="utf-8")
        wrote = True
    if not wrote:
        sys.stdout.write(json_text)
    else:
        print(
            f"summarized {summary['overall']['runs']} run(s), "
            f"{summary['overall']['total_tasks']} task(s), "
            f"{len(summary['overall']['skipped_files'])} skipped file(s)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
