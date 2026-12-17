#!/usr/bin/env python3
"""Deterministic summarizer for NREA AI Shield raw LLM benchmark runs.

Accepts a directory (recursively scanned for *.json), a single JSON file, or a
glob of JSON files produced by scripts/run-ai-benchmark.py. Produces a stable
JSON and/or Markdown summary with pass rates, explicit task and case
denominators, failure_class counts, reported costs, provider/model/max_tokens,
per-run/per-variant/per-task aggregates, and variant x provider x model x
max_tokens groups. Functional outcomes distinguish complete, partial and
incorrect answers from inconclusive attempts without changing pass rates.

Statistics: exact Clopper-Pearson binomial confidence intervals (two-sided and
one-sided) for task-level and case-level success rates, plus required independent
trials for a zero-success one-sided upper bound at targets 10% / 5% / 1%.
Confidence level defaults to 0.95 and is configurable with --confidence.

Older raw files without failure_class / finish_reason are supported: the
failure class is derived deterministically from error/success/scoring fields.
Malformed JSON files are skipped with a clear warning on stderr; non-benchmark
JSON files (for example scan reports) are ignored. Output never contains
absolute or personal filesystem paths.

Usage:
  python scripts/summarize-ai-runs.py --input benchmarks/raw/js-protect-demo \
      --json summary.json --markdown summary.md
  python scripts/summarize-ai-runs.py --input benchmarks/raw/llm-budget-research \
      --confidence 0.95 --json summary.json --markdown summary.md

Stdlib only. Read-only: never calls a provider and never modifies raw evidence.
"""
import argparse
import glob
import importlib.util
import json
import math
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


# ---------------------------------------------------------------------------
# Exact binomial statistics (Clopper-Pearson, stdlib only)
# ---------------------------------------------------------------------------

REQUIRED_TRIAL_TARGETS = (0.10, 0.05, 0.01)


def _betacf(a, b, x):
    """Continued fraction for the regularized incomplete beta function."""
    max_iter = 300
    eps = 3.0e-14
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _regularized_incomplete_beta(x, a, b):
    """Regularized incomplete beta I_x(a, b) for a, b > 0 and 0 <= x <= 1."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _beta_quantile(p, a, b):
    """Inverse CDF of Beta(a, b) by deterministic bisection on I_x(a, b)."""
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    if a <= 0.0 or b <= 0.0:
        raise ValueError("beta parameters must be positive")
    lo = 0.0
    hi = 1.0
    for _ in range(120):
        mid = (lo + hi) / 2.0
        if _regularized_incomplete_beta(mid, a, b) < p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2.0


def clopper_pearson(successes, trials, confidence=0.95):
    """Exact Clopper-Pearson binomial interval and one-sided bounds.

    Two-sided interval: equal-tailed at level `confidence` (alpha/2 per tail).
    One-sided bounds: level `confidence` (alpha in one tail).
    Returns rounded floats for deterministic output; bounds are None when
    trials <= 0.
    """
    if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
        raise ValueError("confidence must be a number between 0 and 1")
    if not (0.0 < float(confidence) < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1")
    confidence = float(confidence)
    alpha = 1.0 - confidence
    k = int(successes)
    n = int(trials)
    if n <= 0 or k < 0 or k > n:
        return {
            "method": "clopper-pearson-exact",
            "confidence": confidence,
            "successes": k,
            "trials": max(n, 0),
            "rate": None,
            "two_sided": {"lower": None, "upper": None},
            "one_sided": {"lower": None, "upper": None},
        }
    # Two-sided bounds.
    if k == 0:
        two_lower = 0.0
    else:
        two_lower = _beta_quantile(alpha / 2.0, k, n - k + 1)
    if k == n:
        two_upper = 1.0
    else:
        two_upper = _beta_quantile(1.0 - alpha / 2.0, k + 1, n - k)
    # One-sided bounds at the same confidence level.
    if k == 0:
        one_lower = 0.0
        one_upper = 1.0 - (alpha ** (1.0 / n))
    elif k == n:
        one_lower = alpha ** (1.0 / n)
        one_upper = 1.0
    else:
        one_lower = _beta_quantile(alpha, k, n - k + 1)
        one_upper = _beta_quantile(1.0 - alpha, k + 1, n - k)
    return {
        "method": "clopper-pearson-exact",
        "confidence": confidence,
        "successes": k,
        "trials": n,
        "rate": round(k / n, 6),
        "two_sided": {
            "lower": round(two_lower, 6),
            "upper": round(two_upper, 6),
        },
        "one_sided": {
            "lower": round(one_lower, 6),
            "upper": round(one_upper, 6),
        },
    }


def required_trials_zero_success(confidence=0.95, targets=REQUIRED_TRIAL_TARGETS):
    """Minimum independent trials n for zero-success one-sided upper <= target.

    Solve 1 - (1 - confidence)^(1/n) <= target for integer n:
        n >= ln(1 - confidence) / ln(1 - target)
    so n = ceil(ln(1 - confidence) / ln(1 - target)).
    """
    if not (0.0 < float(confidence) < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1")
    confidence = float(confidence)
    rows = []
    for target in targets:
        if not (0.0 < float(target) < 1.0):
            raise ValueError("target must be strictly between 0 and 1")
        target = float(target)
        continuous = math.log(1.0 - confidence) / math.log(1.0 - target)
        required = int(math.ceil(continuous))
        upper_at_n = 1.0 - (1.0 - confidence) ** (1.0 / required)
        rows.append({
            "target_upper_bound": target,
            "confidence": confidence,
            "required_trials": required,
            "continuous_estimate": round(continuous, 4),
            "zero_success_one_sided_upper_at_n": round(upper_at_n, 6),
        })
    return rows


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
        try:
            if not math.isfinite(float(value)):
                return None
        except (OverflowError, ValueError):
            return None
        return value
    return None


def _int_or_zero(value):
    number = _number(value)
    if number is None:
        return 0
    return int(number)


def _finite_sum(values):
    cleaned = []
    for value in values:
        number = _number(value)
        if number is not None:
            cleaned.append(float(number))
    try:
        total = math.fsum(cleaned)
    except (OverflowError, ValueError):
        return None
    return total if math.isfinite(total) else None


def _round_cost(value):
    return None if value is None else round(float(value), 8)


def _fmt_cost(value):
    return "n/a" if value is None else f"{value:.8f}"


def _run_cost(data, results):
    reported = _number(data.get("reported_cost_usd"))
    if reported is not None:
        return reported
    costs = []
    for result in results:
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        raw = usage.get("raw_usage") if isinstance(usage.get("raw_usage"), dict) else {}
        cost = _number(raw.get("cost"))
        if cost is not None:
            costs.append(cost)
    return _finite_sum(costs)


def _empty_failure_counts():
    return {cls: 0 for cls in FAILURE_CLASSES}


def _normalize_failure_class(value):
    return value if value in FAILURE_CLASSES else "other"


def _score_fields(result, failure_class):
    success = result.get("success")
    if not isinstance(success, bool):
        raise ValueError("task success must be a JSON boolean")
    if success != (failure_class == "none") or (success and result.get("error")):
        raise ValueError("task success contradicts failure_class or error")
    cases = result.get("function_io_cases", [])
    if not isinstance(cases, list) or any(
        not isinstance(case, dict) or not isinstance(case.get("correct"), bool)
        for case in cases
    ):
        raise ValueError("function_io_cases must be a list of objects with boolean correct")
    total = len(cases)
    passed = sum(case["correct"] for case in cases)
    if result.get("task_type") != "function_io":
        return total, passed, None
    if success and passed != total:
        raise ValueError("successful function_io task has incorrect cases")
    if failure_class not in ("none", "wrong_answer"):
        outcome = failure_class
    elif not cases or any(not isinstance(case.get("answer_value"), str) for case in cases):
        outcome = "missing_evidence"
    elif success:
        outcome = "complete"
    elif passed == total:
        raise ValueError("wrong_answer contradicts all-correct cases")
    else:
        outcome = "partial" if passed else "incorrect"
    return total, passed, outcome


def _functional_counts(rows):
    counts = {"attempts": 0, "scorable": 0, "complete": 0, "partial": 0,
              "incorrect": 0, "inconclusive": 0, "inconclusive_reasons": {}}
    reasons = counts["inconclusive_reasons"]
    for row in rows:
        outcome = row["reconstruction_outcome"]
        if outcome is None:
            continue
        counts["attempts"] += 1
        if outcome in ("complete", "partial", "incorrect"):
            counts[outcome] += 1
            counts["scorable"] += 1
        else:
            counts["inconclusive"] += 1
            reasons[outcome] = reasons.get(outcome, 0) + 1
    return counts


def _per_task_entry():
    return {
        "attempts": 0,
        "passed": 0,
        "failed": 0,
        "cases_total": 0,
        "cases_passed": 0,
        "failure_counts": _empty_failure_counts(),
    }


def _finalize_per_task(per_task, confidence):
    finalized = {}
    for task_id in sorted(per_task):
        entry = per_task[task_id]
        attempts = entry["attempts"]
        passed = entry["passed"]
        cases_total = entry["cases_total"]
        cases_passed = entry["cases_passed"]
        finalized[task_id] = {
            "attempts": attempts,
            "passed": passed,
            "failed": attempts - passed,
            "success_rate": round(passed / attempts, 6) if attempts else 0.0,
            "cases_total": cases_total,
            "cases_passed": cases_passed,
            "cases_failed": cases_total - cases_passed,
            "case_success_rate": (
                round(cases_passed / cases_total, 6) if cases_total else None
            ),
            "failure_counts": entry["failure_counts"],
            "confidence_intervals": {
                "task_level": clopper_pearson(passed, attempts, confidence),
                "case_level": clopper_pearson(cases_passed, cases_total, confidence),
            },
        }
    return finalized


def summarize_run(path, data, label, variant, confidence=0.95):
    results = data.get("results", [])
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise ValueError("malformed results list")
    failure_counts = _empty_failure_counts()
    rows = []
    recorded_count = 0
    reasoning_total = 0
    completion_total = 0
    cases_total = 0
    cases_passed = 0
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
        row_cases_total, row_cases_passed, outcome = _score_fields(result, failure_class)
        cases_total += row_cases_total
        cases_passed += row_cases_passed
        rows.append({
            "id": str(result.get("id")),
            "task_type": result.get("task_type"),
            "success": result["success"],
            "reconstruction_outcome": outcome,
            "failure_class": failure_class,
            "finish_reason": finish_reason,
            "error": result.get("error"),
            "error_type": result.get("error_type"),
            "parse_mode": result.get("parse_mode"),
            "verdict": result.get("verdict"),
            "reasoning_tokens": reasoning_tokens,
            "completion_tokens": completion_tokens,
            "cases_total": row_cases_total,
            "cases_passed": row_cases_passed,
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
    per_task_raw = {}
    for row in rows:
        entry = per_task_raw.setdefault(row["id"], _per_task_entry())
        entry["attempts"] += 1
        if row["success"]:
            entry["passed"] += 1
        else:
            entry["failed"] += 1
        entry["cases_total"] += row["cases_total"]
        entry["cases_passed"] += row["cases_passed"]
        entry["failure_counts"][row["failure_class"]] += 1
    per_task = _finalize_per_task(per_task_raw, confidence)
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
        "cases_total": cases_total,
        "cases_passed": cases_passed,
        "cases_failed": cases_total - cases_passed,
        "case_success_rate": round(cases_passed / cases_total, 6) if cases_total else None,
        "reported_cost_usd": _round_cost(_run_cost(data, results)),
        "reasoning_tokens": reasoning_total,
        "completion_tokens": completion_total,
        "failure_counts": failure_counts,
        "failure_class_source": source,
        "functional_outcomes": _functional_counts(rows),
        "per_task": per_task,
        "confidence_intervals": {
            "task_level": clopper_pearson(passed, total, confidence),
            "case_level": clopper_pearson(cases_passed, cases_total, confidence),
        },
        "results": rows,
    }


def _aggregate(runs, confidence=0.95):
    total = sum(run["total_tasks"] for run in runs)
    passed = sum(run["passed"] for run in runs)
    cases_total = sum(run.get("cases_total", 0) for run in runs)
    cases_passed = sum(run.get("cases_passed", 0) for run in runs)
    failure_counts = _empty_failure_counts()
    for run in runs:
        for cls in FAILURE_CLASSES:
            failure_counts[cls] += run["failure_counts"].get(cls, 0)
    per_task_raw = {}
    for run in runs:
        for row in run.get("results", []):
            task_id = str(row.get("id"))
            entry = per_task_raw.setdefault(task_id, _per_task_entry())
            entry["attempts"] += 1
            if row.get("success"):
                entry["passed"] += 1
            else:
                entry["failed"] += 1
            entry["cases_total"] += int(row.get("cases_total", 0) or 0)
            entry["cases_passed"] += int(row.get("cases_passed", 0) or 0)
            cls = row.get("failure_class")
            if cls not in failure_counts:
                cls = "other"
            entry["failure_counts"][cls] += 1
    per_task = _finalize_per_task(per_task_raw, confidence)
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
        "cases_total": cases_total,
        "cases_passed": cases_passed,
        "cases_failed": cases_total - cases_passed,
        "case_success_rate": round(cases_passed / cases_total, 6) if cases_total else None,
        "reported_cost_usd": _round_cost(_finite_sum(run["reported_cost_usd"] for run in runs)),
        "reasoning_tokens": sum(run["reasoning_tokens"] for run in runs),
        "completion_tokens": sum(run["completion_tokens"] for run in runs),
        "failure_counts": failure_counts,
        "functional_outcomes": _functional_counts(row for run in runs for row in run["results"]),
        "providers": providers,
        "models": models,
        "observed_models": observed,
        "max_tokens": max_tokens,
        "suite_names": suites,
        "per_task": per_task,
        "confidence_intervals": {
            "task_level": clopper_pearson(passed, total, confidence),
            "case_level": clopper_pearson(cases_passed, cases_total, confidence),
        },
    }


def _group_key(run):
    variant = run.get("variant")
    provider = run.get("provider")
    model = run.get("model")
    max_tokens = run.get("max_tokens")
    variant_key = str(variant) if variant not in (None, "") else "unknown"
    provider_key = str(provider) if provider not in (None, "") else "unknown"
    model_key = str(model) if model not in (None, "") else "unknown"
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, (int, float)):
        max_tokens_key = "unknown"
    else:
        max_tokens_key = str(int(max_tokens)) if float(max_tokens).is_integer() else str(max_tokens)
    safe = lambda value: value.replace("|", "/")
    return (
        f"variant={safe(variant_key)};provider={safe(provider_key)};"
        f"model={safe(model_key)};max_tokens={safe(max_tokens_key)}"
    )


def summarize(input_spec, confidence=0.95):
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ValueError("confidence must be a number between 0 and 1")
    confidence = float(confidence)
    if not (0.0 < confidence < 1.0):
        raise ValueError("confidence must be strictly between 0 and 1")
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
            run = summarize_run(path, data, label, variant, confidence=confidence)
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
        variants[variant] = _aggregate(variant_runs, confidence)
    groups = {}
    group_runs = {}
    for run in runs:
        group_runs.setdefault(_group_key(run), []).append(run)
    for key in sorted(group_runs):
        group_agg = _aggregate(group_runs[key], confidence)
        first = group_runs[key][0]
        group_agg["group_key"] = key
        group_agg["variant"] = first.get("variant")
        group_agg["provider"] = first.get("provider")
        group_agg["model"] = first.get("model")
        group_agg["max_tokens"] = first.get("max_tokens")
        groups[key] = group_agg
    overall = _aggregate(runs, confidence)
    overall["input_files"] = len(files)
    overall["ignored_non_benchmark_files"] = ignored
    overall["skipped_files"] = skipped
    statistics = {
        "method": "clopper-pearson-exact",
        "confidence": confidence,
        "alpha": round(1.0 - confidence, 10),
        "interval_definition": (
            "two_sided: equal-tailed exact binomial interval at the configured "
            "confidence (alpha/2 per tail); one_sided: exact one-sided bound at "
            "the configured confidence (alpha in one tail)"
        ),
        "task_level": {
            "overall": clopper_pearson(overall["passed"], overall["total_tasks"], confidence),
            "by_variant": {
                variant: clopper_pearson(
                    variants[variant]["passed"], variants[variant]["total_tasks"], confidence
                )
                for variant in sorted(variants)
            },
            "by_group": {
                key: clopper_pearson(
                    groups[key]["passed"], groups[key]["total_tasks"], confidence
                )
                for key in sorted(groups)
            },
            "by_task": {
                task_id: overall["per_task"][task_id]["confidence_intervals"]["task_level"]
                for task_id in sorted(overall["per_task"])
            },
        },
        "case_level": {
            "overall": clopper_pearson(
                overall["cases_passed"], overall["cases_total"], confidence
            ),
            "by_variant": {
                variant: clopper_pearson(
                    variants[variant]["cases_passed"],
                    variants[variant]["cases_total"],
                    confidence,
                )
                for variant in sorted(variants)
            },
            "by_group": {
                key: clopper_pearson(
                    groups[key]["cases_passed"], groups[key]["cases_total"], confidence
                )
                for key in sorted(groups)
            },
            "by_task": {
                task_id: overall["per_task"][task_id]["confidence_intervals"]["case_level"]
                for task_id in sorted(overall["per_task"])
            },
        },
        "required_trials_zero_success": required_trials_zero_success(confidence),
        "zero_success_one_sided_upper_formula": "1 - (1 - confidence)^(1/n)",
        "caveats": [
            "Task-level denominator counts task attempts across runs; repeated runs of the same task/artifact are not independent representative samples.",
            "Case-level denominator counts only recorded function_io_cases entries; tasks without recorded cases contribute 0 cases and are excluded from the case denominator.",
            "Clopper-Pearson intervals assume independent Bernoulli trials with a common success probability; use them descriptively alongside per-task and failure_class counts.",
            "Budget exhaustion, timeouts and provider errors are not evidence of semantic resistance.",
        ],
    }
    return {
        "schema_version": "1.0",
        "tool": "summarize-ai-runs",
        "statistics": statistics,
        "overall": overall,
        "variants": variants,
        "groups": groups,
        "runs": runs,
    }


def _fmt_ci(ci, kind="two_sided"):
    if not isinstance(ci, dict) or ci.get("trials", 0) <= 0:
        return "n/a"
    bounds = ci.get(kind) if isinstance(ci.get(kind), dict) else {}
    lower = bounds.get("lower")
    upper = bounds.get("upper")
    if lower is None or upper is None:
        return "n/a"
    return f"[{lower:.4f}, {upper:.4f}]"


def _fmt_bound(ci, kind, side):
    if not isinstance(ci, dict) or ci.get("trials", 0) <= 0:
        return "n/a"
    bounds = ci.get(kind) if isinstance(ci.get(kind), dict) else {}
    value = bounds.get(side)
    return "n/a" if value is None else f"{value:.4f}"


def _fmt_case_rate(agg):
    rate = agg.get("case_success_rate")
    return "n/a" if rate is None else f"{rate:.4f}"


def _failure_cell(counts):
    parts = [
        f"{cls}={counts[cls]}"
        for cls in FAILURE_CLASSES
        if counts.get(cls)
    ]
    return ", ".join(parts) if parts else "-"


def render_markdown(summary):
    overall = summary["overall"]
    stats = summary.get("statistics", {})
    confidence = stats.get("confidence", 0.95)
    conf_label = f"{confidence * 100:g}%"
    task_overall_ci = overall["confidence_intervals"]["task_level"]
    case_overall_ci = overall["confidence_intervals"]["case_level"]
    outcomes = overall["functional_outcomes"]
    lines = [
        "# AI benchmark run summary",
        "",
        f"- Runs: {overall['runs']}",
        f"- Tasks: {overall['total_tasks']}",
        f"- Passed: {overall['passed']}",
        f"- Failed: {overall['failed']}",
        f"- Success rate: {overall['success_rate']}",
        f"- Task success rate {conf_label} CI (two-sided): {_fmt_ci(task_overall_ci)}",
        f"- Task success rate {conf_label} one-sided bounds: lower "
        f"{_fmt_bound(task_overall_ci, 'one_sided', 'lower')}, upper "
        f"{_fmt_bound(task_overall_ci, 'one_sided', 'upper')}",
        f"- Cases passed/total (recorded function_io_cases): "
        f"{overall['cases_passed']}/{overall['cases_total']}",
        f"- Case success rate: {_fmt_case_rate(overall)}",
        f"- Case success rate {conf_label} CI (two-sided): {_fmt_ci(case_overall_ci)}",
        f"- Reported cost USD: {_fmt_cost(overall['reported_cost_usd'])}",
        f"- Providers: {', '.join(overall['providers']) or '(none)'}",
        f"- Requested models: {', '.join(overall['models']) or '(none)'}",
        f"- Observed models: {', '.join(overall['observed_models']) or '(none)'}",
        f"- Max tokens: {', '.join(str(v) for v in overall['max_tokens']) or '(none)'}",
        f"- Skipped malformed files: {len(overall['skipped_files'])}",
        "",
        "## Functional reconstruction outcomes",
        "",
        f"- Scorable `function_io` attempts: {outcomes['scorable']}/{outcomes['attempts']}",
        f"- Complete: {outcomes['complete']}; partial: {outcomes['partial']}; "
        f"incorrect: {outcomes['incorrect']}; inconclusive: {outcomes['inconclusive']}",
        "- Inconclusive reasons: " + (", ".join(
            f"{reason}={count}" for reason, count in sorted(outcomes['inconclusive_reasons'].items())
        ) or "none"),
        "- Partial means some but not all recorded outputs matched in a fully answered task. "
        "Inconclusive attempts do not demonstrate protection. Original pass rates are unchanged.",
        "",
        "## Statistical summary",
        "",
        f"- Method: {stats.get('method', 'clopper-pearson-exact')} (exact binomial)",
        f"- Confidence level: {conf_label} (alpha={stats.get('alpha', 1.0 - confidence)})",
        "- Task-level denominator: task attempts across runs (passed / total tasks).",
        "- Case-level denominator: recorded `function_io_cases` entries only; tasks without "
        "recorded cases contribute 0 cases and are excluded from the case denominator.",
        f"- Task-level {conf_label} two-sided CI: {_fmt_ci(task_overall_ci)}; one-sided lower "
        f"{_fmt_bound(task_overall_ci, 'one_sided', 'lower')}, one-sided upper "
        f"{_fmt_bound(task_overall_ci, 'one_sided', 'upper')}.",
        f"- Case-level {conf_label} two-sided CI: {_fmt_ci(case_overall_ci)}; one-sided lower "
        f"{_fmt_bound(case_overall_ci, 'one_sided', 'lower')}, one-sided upper "
        f"{_fmt_bound(case_overall_ci, 'one_sided', 'upper')}.",
        "- Caveats: Clopper-Pearson assumes independent Bernoulli trials; repeated runs of the "
        "same task/artifact are not independent representative samples. Budget exhaustion, "
        "timeouts and provider errors are not evidence of semantic resistance.",
        "",
        "### Required independent trials for a zero-success upper bound",
        "",
        "Formula: n >= ln(1 - confidence) / ln(1 - target), rounded up; zero-success one-sided "
        "upper bound = 1 - (1 - confidence)^(1/n).",
        "",
        "| target_upper_bound | confidence | required_trials | continuous_estimate | "
        "zero_success_upper_at_n |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in stats.get("required_trials_zero_success", []):
        lines.append(
            f"| {row['target_upper_bound'] * 100:g}% | {row['confidence'] * 100:g}% | "
            f"{row['required_trials']} | {row['continuous_estimate']:.4f} | "
            f"{row['zero_success_one_sided_upper_at_n']:.6f} |"
        )
    lines.extend([
        "",
        "## Failure classes",
        "",
        "| failure_class | count |",
        "| --- | ---: |",
    ])
    for cls in FAILURE_CLASSES:
        lines.append(f"| {cls} | {overall['failure_counts'][cls]} |")
    lines.extend([
        "",
        "## Per variant",
        "",
        "| variant | runs | tasks | passed | failed | success_rate | task_CI_two_sided | "
        "cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | "
        + " | ".join(FAILURE_CLASSES)
        + " |",
        "| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | "
        + " | ".join("---:" for _ in FAILURE_CLASSES)
        + " |",
    ])
    for variant, agg in summary["variants"].items():
        counts = " | ".join(str(agg["failure_counts"][cls]) for cls in FAILURE_CLASSES)
        task_ci = agg["confidence_intervals"]["task_level"]
        case_ci = agg["confidence_intervals"]["case_level"]
        lines.append(
            f"| {variant} | {agg['runs']} | {agg['total_tasks']} | {agg['passed']} | "
            f"{agg['failed']} | {agg['success_rate']} | {_fmt_ci(task_ci)} | "
            f"{agg['cases_passed']}/{agg['cases_total']} | {_fmt_case_rate(agg)} | "
            f"{_fmt_ci(case_ci)} | {_fmt_cost(agg['reported_cost_usd'])} | {counts} |"
        )
    lines.extend([
        "",
        "## Per group (variant x provider x model x max_tokens)",
        "",
        "| group | runs | tasks | passed | task_success_rate | task_CI_two_sided | "
        "cases_passed/total | case_success_rate | case_CI_two_sided | cost_usd | "
        "failure classes |",
        "| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- |",
    ])
    for key, agg in summary.get("groups", {}).items():
        task_ci = agg["confidence_intervals"]["task_level"]
        case_ci = agg["confidence_intervals"]["case_level"]
        lines.append(
            f"| {key} | {agg['runs']} | {agg['total_tasks']} | {agg['passed']} | "
            f"{agg['success_rate']} | {_fmt_ci(task_ci)} | "
            f"{agg['cases_passed']}/{agg['cases_total']} | {_fmt_case_rate(agg)} | "
            f"{_fmt_ci(case_ci)} | {_fmt_cost(agg['reported_cost_usd'])} | "
            f"{_failure_cell(agg['failure_counts'])} |"
        )
    lines.extend([
        "",
        "## Per task (aggregated across runs)",
        "",
        "| task | attempts | passed | failed | task_success_rate | task_CI_two_sided | "
        "cases_passed/total | case_success_rate | case_CI_two_sided | failure classes |",
        "| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | --- |",
    ])
    for task_id, entry in overall.get("per_task", {}).items():
        task_ci = entry["confidence_intervals"]["task_level"]
        case_ci = entry["confidence_intervals"]["case_level"]
        lines.append(
            f"| {task_id} | {entry['attempts']} | {entry['passed']} | {entry['failed']} | "
            f"{entry['success_rate']} | {_fmt_ci(task_ci)} | "
            f"{entry['cases_passed']}/{entry['cases_total']} | "
            f"{_fmt_case_rate(entry)} | {_fmt_ci(case_ci)} | "
            f"{_failure_cell(entry['failure_counts'])} |"
        )
    lines.extend([
        "",
        "## Runs",
        "",
        "| file | variant | provider | model | max_tokens | tasks | passed | "
        "success_rate | task_CI_two_sided | cases_passed/total | case_success_rate | "
        "case_CI_two_sided | cost_usd | failure_class_source | failure classes |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- | ---: | --- | --- |",
    ])
    for run in summary["runs"]:
        counts = _failure_cell(run["failure_counts"])
        max_tokens = run.get("max_tokens")
        task_ci = run["confidence_intervals"]["task_level"]
        case_ci = run["confidence_intervals"]["case_level"]
        lines.append(
            f"| {run['file']} | {run['variant']} | {run['provider']} | {run['model']} | "
            f"{max_tokens if max_tokens is not None else ''} | {run['total_tasks']} | "
            f"{run['passed']} | {run['success_rate']} | {_fmt_ci(task_ci)} | "
            f"{run['cases_passed']}/{run['cases_total']} | {_fmt_case_rate(run)} | "
            f"{_fmt_ci(case_ci)} | {_fmt_cost(run['reported_cost_usd'])} | "
            f"{run['failure_class_source']} | {counts} |"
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
    ap.add_argument(
        "--fail-on-skipped", action="store_true",
        help="Exit without writing a summary if any input is skipped (unrelated files remain ignored)",
    )
    ap.add_argument("--json", dest="json_out", default=None, help="Write JSON summary here")
    ap.add_argument(
        "--markdown", dest="markdown_out", default=None, help="Write Markdown summary here"
    )
    ap.add_argument(
        "--confidence",
        type=float,
        default=0.95,
        help="Confidence level for Clopper-Pearson intervals (default 0.95)",
    )
    args = ap.parse_args(argv)
    if not (0.0 < args.confidence < 1.0):
        ap.error("--confidence must be strictly between 0 and 1")
    summary = summarize(args.input, confidence=args.confidence)
    if args.fail_on_skipped and summary["overall"]["skipped_files"]:
        print("Skipped input files; refusing to write a partial summary.", file=sys.stderr)
        return 1
    if not summary["runs"]:
        print("No AI benchmark run files found in the given input.", file=sys.stderr)
        return 1
    json_text = (
        json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    )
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
