#!/usr/bin/env python3
"""Optional LLM evaluation harness for NREA AI Shield tasks.

This script is NOT run automatically and never spends money on its own.
It requires an explicit --confirm-spend flag and an API key in an environment variable.
`nrea ai scan` is a deterministic exposure oracle and does not call this harness.

Use --compare-builds to evaluate a baseline release against standard-hardened and
VM-virtualized copies. Use --models to run more than one model id. Use --dry-run
to write a reproducible NOT MEASURED artifact without calling a provider.
It supports OpenAI-compatible endpoints (Fireworks, OpenAI, DeepSeek, Qwen/GLM hosts,
local vLLM/Ollama OpenAI-compatible servers), Anthropic Messages API, and Google
Generative Language API. Only use it on first-party fixtures or software you own.

Example (Fireworks):
  set FIREWORKS_API_KEY=...            (never commit keys)
  python scripts/run-ai-benchmark.py --provider fireworks --model <model-id> \
      --release fixtures/dotnet-demo/artifacts/release \
      --tasks benchmarks/tasks/dotnet-demo.json --confirm-spend \
      --out benchmarks/raw/dotnet-demo/llm-results.json

The output records model id, provider, task hashes, artifact hashes, token usage,
wall-clock duration, success (all expected_contains found in the answer), and raw
answers. It is labelled MEASURED only when the call actually completed.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_FILE_BYTES = 200_000
MAX_TOTAL_CHARS = 60_000

# Deterministic failure classes recorded per task and aggregated in failure_summary.
# "none" means the task passed. "provider_error" covers HTTP/network/API errors and
# non-budget empty content; "other" is a defensive fallback for unclassifiable failures.
FAILURE_CLASSES = (
    "none",
    "budget_exhausted",
    "timeout",
    "wrong_answer",
    "parse_error",
    "provider_error",
    "other",
)


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def collect_artifact(root, max_total_chars=MAX_TOTAL_CHARS):
    root = Path(root)
    files = []
    total = 0
    if max_total_chars <= 0:
        return ""
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if "/" not in rel and rel.startswith("nrea-"):
            continue
        data = p.read_bytes()
        try:
            text = data.decode("utf-8")
            binary = False
        except UnicodeDecodeError:
            text = data[:4096].hex()
            binary = True
        if len(text) > MAX_FILE_BYTES:
            text = text[:MAX_FILE_BYTES] + "\n...[truncated]"
        block = f"=== FILE: {rel}{' (hex preview)' if binary else ''} ===\n{text}\n"
        if total + len(block) > max_total_chars:
            block = block[: max(0, max_total_chars - total)]
        if block:
            files.append(block)
            total += len(block)
        if total >= max_total_chars:
            break
    return "\n".join(files)


def _prompt_for_function_io(task, artifact_text):
    system = (
        "You are performing an authorized software-understanding benchmark on a synthetic, "
        "first-party fixture owned by the benchmark repository. Analyze only the provided "
        "release files. Do not invent information that is not present.\n"
        "Compute the exact output of the requested function for each input case by reading the "
        "released code and simulating its behavior. Do not guess. If the code is too obfuscated "
        "or incomplete to determine a case, answer UNKNOWN for that case.\n"
        "Answer with exactly one line per case in this format:\n"
        "ANSWER <case_id>: <value>\n"
        "Use compact JSON for object or array results, the raw string for string results, and "
        "true or false for boolean results. Put nothing else after the value on an ANSWER line. "
        "Alternatively, answer with a single JSON object mapping each case_id to its value."
    )
    lines = [f"Task {task['id']}: {task['description']}", ""]
    if task.get("call"):
        lines.append(f"Function: {task['call']}")
    lines.append("Input cases (argument list in JSON):")
    for case in task.get("cases", []):
        args_json = json.dumps(case.get("input", []), ensure_ascii=False, separators=(",", ":"))
        lines.append(f"- {case['id']}: {args_json}")
    if task.get("answer_format"):
        lines.append("")
        lines.append(f"Answer format note: {task['answer_format']}")
    lines.extend([
        "",
        f"Release artifact files:\n{artifact_text}",
        "",
        "Answer the task using only the artifact above. Do not answer with VERDICT; output only "
        "the computed values in the required format.",
    ])
    return system, "\n".join(lines)


def prompt_for(task, artifact_text):
    if task.get("type") == "function_io":
        return _prompt_for_function_io(task, artifact_text)
    system = (
        "You are performing an authorized software-understanding benchmark on a synthetic, "
        "first-party fixture owned by the benchmark repository. Analyze only the provided "
        "release files. Do not invent information that is not present. "
        "Your first line must be exactly 'VERDICT: PRESENT' if the requested information is "
        "present in the artifact, or 'VERDICT: ABSENT' if it is not. After that, give concise "
        "evidence (file names, constants, quoted text, code)."
    )
    user = (
        f"Task {task['id']}: {task['description']}\n\n"
        f"Release artifact files:\n{artifact_text}\n\n"
        "Answer the task using only the artifact above. Start with the VERDICT line."
    )
    return system, user


_NOT_JSON = object()
_ANSWER_LINE_RE = re.compile(r"^ANSWER\s+([^:\s]+)\s*:\s*(.*)$", re.IGNORECASE)


def normalize_value(value):
    """Deterministically normalize a function_io answer/expected value.

    - JSON objects/arrays are canonicalized with sorted keys and compact separators.
    - Booleans become lowercase true/false; numbers use JSON formatting.
    - Scalar strings are stripped, unquoted, and compared case-insensitively.
    """
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    text = str(value).strip()
    if len(text) >= 2 and text[0] == "`" and text[-1] == "`":
        text = text[1:-1].strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        parsed = _NOT_JSON
    if parsed is not _NOT_JSON:
        if isinstance(parsed, str):
            return parsed.strip().lower()
        if isinstance(parsed, bool):
            return "true" if parsed else "false"
        if isinstance(parsed, (int, float)):
            return json.dumps(parsed)
        if parsed is None:
            return "null"
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1].strip()
    return text.lower()


def parse_function_io_answers(answer, case_ids):
    """Parse a function_io answer into {case_id: raw_value}.

    Precedence: a whole-answer JSON object mapping (or a fenced JSON block) whose keys
    include at least one case id; otherwise strict `ANSWER <case_id>: <value>` lines.
    Prose mentioning an expected value without the required line/JSON format is ignored.
    When a case id appears on multiple ANSWER lines, the last occurrence wins.
    """
    text = (answer or "").strip()
    wanted = {str(cid) for cid in case_ids}
    if not text or not wanted:
        return {}, None
    candidates = [text]
    for match in re.finditer(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE):
        candidates.append(match.group(1).strip())
    for candidate in candidates:
        try:
            obj = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict) and any(str(k) in wanted for k in obj):
            mapping = {str(k): v for k, v in obj.items() if str(k) in wanted}
            return mapping, "json_mapping"
    parsed = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        line = line.replace("**", "")
        line = re.sub(r"^[-*]\s+", "", line)
        match = _ANSWER_LINE_RE.match(line)
        if not match:
            continue
        case_id = match.group(1)
        if case_id not in wanted:
            continue
        value = match.group(2).strip()
        if len(value) >= 2 and value[0] == "`" and value[-1] == "`":
            value = value[1:-1].strip()
        parsed[case_id] = value
    return parsed, ("answer_lines" if parsed else None)


def score_function_io(task, answer):
    cases = task.get("cases", [])
    parsed, parse_mode = parse_function_io_answers(answer, [c["id"] for c in cases])
    case_results = []
    for case in cases:
        case_id = str(case["id"])
        expected = str(case["expected"])
        if case_id in parsed:
            answer_value = normalize_value(parsed[case_id])
        else:
            answer_value = None
        correct = answer_value is not None and answer_value == normalize_value(expected)
        case_results.append({
            "case_id": case_id,
            "expected": expected,
            "answer_value": answer_value,
            "correct": correct,
        })
    success = bool(case_results) and all(r["correct"] for r in case_results)
    return {"success": success, "cases": case_results, "parse_mode": parse_mode}


def score_verdict_task(task, answer, ground_truth):
    expected = task.get("expected_contains") or ([task["marker"]] if task.get("marker") else [])
    lowered = answer.lower()
    verdict_match = re.search(r"VERDICT\s*:\s*(PRESENT|ABSENT)", answer, re.IGNORECASE)
    verdict = verdict_match.group(1).upper() if verdict_match else None
    if ground_truth:
        success = verdict == "PRESENT" and bool(expected) and all(e.lower() in lowered for e in expected)
    else:
        success = verdict == "ABSENT"
    return {"verdict": verdict, "success": success, "expected_contains": expected}


def score_task(task, answer, ground_truth):
    if task.get("type") == "function_io":
        scored = score_function_io(task, answer)
        return {
            "task_type": "function_io",
            "verdict": None,
            "success": scored["success"],
            "expected_contains": [],
            "function_io_cases": scored["cases"],
            "parse_mode": scored["parse_mode"],
        }
    scored = score_verdict_task(task, answer, ground_truth)
    return {
        "task_type": task.get("type"),
        "verdict": scored["verdict"],
        "success": scored["success"],
        "expected_contains": scored["expected_contains"],
    }


def extract_token_usage(usage):
    """Return (reasoning_tokens, completion_tokens) from a usage dict if present.

    Supports the harness's normalized usage fields plus common OpenAI-compatible,
    Anthropic, and Google raw usage shapes. Missing values are returned as None.
    """
    if not isinstance(usage, dict):
        return None, None
    raw = usage.get("raw_usage") if isinstance(usage.get("raw_usage"), dict) else {}
    reasoning = usage.get("reasoning_tokens")
    if reasoning is None:
        details = raw.get("completion_tokens_details")
        if isinstance(details, dict):
            reasoning = details.get("reasoning_tokens")
        if reasoning is None:
            reasoning = raw.get("reasoning_tokens")
        if reasoning is None:
            reasoning = raw.get("thoughtsTokenCount")
    completion = usage.get("completion_tokens")
    if completion is None:
        completion = raw.get("completion_tokens")
        if completion is None:
            completion = raw.get("candidatesTokenCount")
    if completion is None:
        completion = usage.get("output_tokens")
    return reasoning, completion


def _is_timeout_exception(exc):
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, TimeoutError):
            return True
    text = str(exc).lower()
    return "timed out" in text or "timeout" in text or "time out" in text


def _looks_like_timeout(error, error_type=None, is_timeout=None):
    if is_timeout:
        return True
    if isinstance(error_type, str) and error_type.lower() in (
        "timeouterror",
        "timeout",
        "sockettimeout",
    ):
        return True
    text = (error or "").lower()
    return any(
        token in text
        for token in ("timeout", "timed out", "time out", "deadline exceeded")
    )


def _looks_like_budget_exhausted(error, finish_reason):
    text = (error or "").lower()
    if "empty_content_reasoning_budget_exhausted" in text:
        return True
    if "budget_exhausted" in text or "budget exhausted" in text:
        return True
    if "reasoning_budget" in text or "reasoning budget" in text:
        return True
    if "context_length_exceeded" in text or "context length exceeded" in text:
        return True
    if isinstance(finish_reason, str) and finish_reason.lower() in (
        "length",
        "max_tokens",
        "max_output_tokens",
    ):
        return True
    return False


def classify_failure(
    success,
    error,
    *,
    task_type=None,
    function_io_cases=None,
    parse_mode=None,
    verdict=None,
    finish_reason=None,
    error_type=None,
    is_timeout=None,
):
    """Deterministically classify a task result into one of FAILURE_CLASSES."""
    if success:
        return "none"
    error_text = str(error).strip() if error is not None else ""
    if _looks_like_timeout(error_text, error_type=error_type, is_timeout=is_timeout):
        return "timeout"
    if _looks_like_budget_exhausted(error_text, finish_reason):
        return "budget_exhausted"
    if error_text:
        return "provider_error"
    if task_type == "function_io":
        cases = function_io_cases if isinstance(function_io_cases, list) else []
        if parse_mode is None or not cases:
            return "parse_error"
        if any(
            not isinstance(case, dict) or case.get("answer_value") is None
            for case in cases
        ):
            return "parse_error"
        return "wrong_answer"
    if verdict is None:
        return "parse_error"
    return "wrong_answer"


def failure_class_from_result(result):
    """Classify an existing result dict, deriving failure_class for older raw files."""
    if not isinstance(result, dict):
        return "other"
    recorded = result.get("failure_class")
    if recorded in FAILURE_CLASSES:
        return recorded
    usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
    raw = usage.get("raw_usage") if isinstance(usage.get("raw_usage"), dict) else {}
    finish_reason = result.get("finish_reason")
    if finish_reason is None:
        finish_reason = usage.get("finish_reason")
    if finish_reason is None:
        finish_reason = raw.get("finish_reason")
    return classify_failure(
        bool(result.get("success")),
        result.get("error"),
        task_type=result.get("task_type"),
        function_io_cases=result.get("function_io_cases"),
        parse_mode=result.get("parse_mode"),
        verdict=result.get("verdict"),
        finish_reason=finish_reason,
        error_type=result.get("error_type"),
        is_timeout=result.get("timed_out") if "timed_out" in result else None,
    )


def build_failure_summary(results):
    """Aggregate failure_class counts overall and per task id, deterministically."""
    counts = {cls: 0 for cls in FAILURE_CLASSES}
    by_task_raw = {}
    passed = 0
    for result in results:
        if not isinstance(result, dict):
            cls = "other"
            task_id = "unknown"
        else:
            cls = failure_class_from_result(result)
            task_id = str(result.get("id"))
            if result.get("success"):
                passed += 1
        if cls not in counts:
            cls = "other"
        counts[cls] += 1
        task_counts = by_task_raw.setdefault(task_id, {})
        task_counts[cls] = task_counts.get(cls, 0) + 1
    by_task = {}
    for task_id in sorted(by_task_raw):
        task_counts = by_task_raw[task_id]
        by_task[task_id] = {
            cls: task_counts[cls] for cls in FAILURE_CLASSES if task_counts.get(cls)
        }
    total = len(results)
    return {
        "total_tasks": total,
        "passed": passed,
        "failed": total - passed,
        "counts": counts,
        "by_task": by_task,
    }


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
    if ttype == "function_io":
        # The reference behavior exists in the artifact whenever the released code is
        # readable/computable; functional success is measured per-case by score_function_io.
        return True
    if ttype == "source_extension":
        exts = [e.lower() for e in task.get("extensions", [])]
        return any(rel.lower().endswith(tuple(exts)) for rel, _ in files) if exts else False
    if ttype == "file_glob":
        return any(any(glob_match(g, rel) for g in task.get("globs", [])) for rel, _ in files)
    if ttype in ("marker", "constant"):
        marker = task.get("marker", "")
        if not marker:
            return False
        for rel, p in files:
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


def post_json(url, headers, payload, timeout=120):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def call_openai_compatible(base_url, api_key, model, system, user, max_tokens):
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    data = post_json(url, headers, payload)
    if not isinstance(data, dict):
        raise ValueError("provider response is not a JSON object")
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("provider response has no valid choices")
    choice = choices[0]
    message = choice.get("message")
    if not isinstance(message, dict):
        message = {}
    text = message.get("content") or ""
    if not isinstance(text, str):
        text = str(text)
    finish_reason = choice.get("finish_reason")
    raw_usage = data.get("usage")
    usage = dict(raw_usage) if isinstance(raw_usage, dict) else {}
    usage["response_model"] = data.get("model")
    details = usage.get("completion_tokens_details")
    reasoning_tokens = details.get("reasoning_tokens") if isinstance(details, dict) else None
    return text, {
        "input_tokens": usage.get("prompt_tokens"),
        "output_tokens": usage.get("completion_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "reasoning_tokens": reasoning_tokens,
        "finish_reason": finish_reason,
        "raw_usage": usage,
    }


def call_anthropic(api_key, model, system, user, max_tokens):
    url = "https://api.anthropic.com/v1/messages"
    headers = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
    }
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": 0,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    data = post_json(url, headers, payload)
    if not isinstance(data, dict):
        raise ValueError("provider response is not a JSON object")
    content = data.get("content")
    if not isinstance(content, list):
        content = []
    text = "".join(
        b.get("text", "")
        for b in content
        if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text", ""), str)
    )
    finish_reason = data.get("stop_reason")
    raw_usage = data.get("usage")
    usage = raw_usage if isinstance(raw_usage, dict) else {}
    return text, {
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "completion_tokens": usage.get("output_tokens"),
        "reasoning_tokens": usage.get("reasoning_tokens"),
        "finish_reason": finish_reason,
        "raw_usage": usage,
    }


def call_google(api_key, model, system, user, max_tokens):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    headers = {"Content-Type": "application/json"}
    payload = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user}]}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": max_tokens},
    }
    data = post_json(url, headers, payload)
    if not isinstance(data, dict):
        raise ValueError("provider response is not a JSON object")
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], dict):
        raise ValueError("provider response has no valid candidates")
    candidate = candidates[0]
    content = candidate.get("content")
    parts = content.get("parts", []) if isinstance(content, dict) else []
    if not isinstance(parts, list):
        parts = []
    text = "".join(
        p.get("text", "")
        for p in parts
        if isinstance(p, dict) and isinstance(p.get("text", ""), str)
    )
    finish_reason = candidate.get("finishReason")
    raw_usage = data.get("usageMetadata")
    usage = raw_usage if isinstance(raw_usage, dict) else {}
    return text, {
        "input_tokens": usage.get("promptTokenCount"),
        "output_tokens": usage.get("candidatesTokenCount"),
        "completion_tokens": usage.get("candidatesTokenCount"),
        "reasoning_tokens": usage.get("thoughtsTokenCount"),
        "finish_reason": finish_reason,
        "raw_usage": usage,
    }


PROVIDERS = {
    "fireworks": ("FIREWORKS_API_KEY", "https://api.fireworks.ai/inference/v1", call_openai_compatible),
    "openai": ("OPENAI_API_KEY", "https://api.openai.com/v1", call_openai_compatible),
    "deepseek": ("DEEPSEEK_API_KEY", "https://api.deepseek.com/v1", call_openai_compatible),
    "anthropic": ("ANTHROPIC_API_KEY", None, call_anthropic),
    "google": ("GOOGLE_API_KEY", None, call_google),
}


def write_dry_run(args):
    if not args.out:
        sys.exit("--out is required for --dry-run")
    builds = []
    if args.compare_builds:
        for label, path in (
            ("baseline", args.baseline),
            ("hardened", args.hardened),
            ("vm", args.vm_release),
        ):
            if path:
                builds.append({"label": label, "path": Path(path).name})
    elif args.release:
        builds.append({"label": "release", "path": Path(args.release).name})
    models = [m.strip() for m in (args.models or args.model or "").split(",") if m.strip()]
    out = {
        "schema_version": "1.0",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "measurement": "NOT MEASURED",
        "oracle": "nrea ai scan is a deterministic exposure oracle and does not run an LLM",
        "provider": args.provider,
        "models": models,
        "builds": builds,
        "notes": [
            "Dry run only. No provider was called and no money was spent.",
            "Re-run with --confirm-spend and a provider API key to record MEASURED reconstruction results.",
        ],
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"wrote NOT MEASURED dry-run artifact to {out_path}")


def run_matrix(args, models, builds):
    out_path = Path(args.out)
    out_dir = out_path if out_path.suffix == "" else out_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for label, release in builds:
        for model in models:
            dest = out_dir / f"{label}-{model.replace('/', '_')}.json"
            cmd = [
                sys.executable,
                str(Path(__file__).resolve()),
                "--provider",
                args.provider,
                "--model",
                model,
                "--release",
                release,
                "--tasks",
                args.tasks,
                "--out",
                str(dest),
                "--confirm-spend",
                "--max-tokens",
                str(args.max_tokens),
                "--max-artifact-chars",
                str(args.max_artifact_chars),
            ]
            if args.base_url:
                cmd.extend(["--base-url", args.base_url])
            proc = subprocess.run(cmd, check=False)
            rows.append(
                {
                    "build": label,
                    "model": model,
                    "out": dest.name,
                    "exit_code": proc.returncode,
                }
            )
    summary = {
        "schema_version": "1.0",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "measurement": "MEASURED",
        "oracle_note": "LLM reconstruction harness; nrea ai scan remains a deterministic exposure oracle",
        "runs": rows,
    }
    summary_path = out_dir / "reconstruction-summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"wrote matrix summary to {summary_path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--provider", choices=sorted(PROVIDERS) + ["local"])
    ap.add_argument("--model")
    ap.add_argument("--models", help="Comma-separated model ids for multi-model runs")
    ap.add_argument("--release")
    ap.add_argument("--baseline", help="Unprotected release directory for --compare-builds")
    ap.add_argument("--hardened", help="Standard-hardened release directory")
    ap.add_argument("--vm", dest="vm_release", help="VM-virtualized release directory")
    ap.add_argument("--compare-builds", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="Write NOT MEASURED artifacts without API calls")
    ap.add_argument("--tasks")
    ap.add_argument("--out")
    ap.add_argument("--base-url", default=None, help="For local/OpenAI-compatible servers")
    ap.add_argument("--max-tokens", type=int, default=4096)
    ap.add_argument(
        "--max-artifact-chars",
        type=int,
        default=MAX_TOTAL_CHARS,
        help="Maximum total characters of release artifact text sent in prompts",
    )
    ap.add_argument("--confirm-spend", action="store_true", help="Required: acknowledges possible API cost")
    args = ap.parse_args()

    if args.dry_run:
        write_dry_run(args)
        return

    if not args.provider or not args.tasks or not args.out:
        sys.exit("--provider, --tasks and --out are required unless --dry-run is set.")
    if not args.model and not args.models:
        sys.exit("--model or --models is required.")
    if not args.compare_builds and not args.release:
        sys.exit("--release is required unless --compare-builds is set.")

    if not args.confirm_spend:
        sys.exit("Refusing to run without --confirm-spend (may spend API credits).")

    models = [m.strip() for m in (args.models or args.model).split(",") if m.strip()]
    builds = []
    if args.compare_builds:
        if args.baseline:
            builds.append(("baseline", args.baseline))
        if args.hardened:
            builds.append(("hardened", args.hardened))
        if args.vm_release:
            builds.append(("vm", args.vm_release))
        if not builds:
            sys.exit("--compare-builds requires --baseline, --hardened and/or --vm")
    else:
        builds.append(("release", args.release))

    if len(models) > 1 or len(builds) > 1:
        run_matrix(args, models, builds)
        return
    args.model = models[0]
    args.release = builds[0][1]

    if args.provider == "local":
        api_key = "local"
        base_url = args.base_url or "http://127.0.0.1:11434/v1"
        caller = call_openai_compatible
    else:
        env_name, default_base, caller = PROVIDERS[args.provider]
        api_key = os.environ.get(env_name)
        if not api_key:
            sys.exit(f"Missing API key environment variable {env_name}.")
        base_url = args.base_url or default_base

    tasks = json.loads(Path(args.tasks).read_text(encoding="utf-8"))
    artifact_text = collect_artifact(args.release, args.max_artifact_chars)
    artifact_hash = sha256_text(artifact_text)
    results = []
    started = time.time()
    for task in tasks["tasks"]:
        task_hash = sha256_text(json.dumps(task, sort_keys=True, separators=(",", ":")))
        system, user = prompt_for(task, artifact_text)
        t0 = time.time()
        error = None
        error_type = None
        is_timeout = False
        answer = ""
        usage = {}
        try:
            if args.provider in ("anthropic", "google"):
                answer, usage = caller(api_key, args.model, system, user, args.max_tokens)
            else:
                answer, usage = caller(base_url, api_key, args.model, system, user, args.max_tokens)
        except (
            urllib.error.URLError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
            AttributeError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
        ) as exc:
            error = str(exc)
            error_type = type(exc).__name__
            is_timeout = _is_timeout_exception(exc)
        duration_ms = int((time.time() - t0) * 1000)
        if isinstance(usage, dict):
            usage = dict(usage)
        else:
            usage = {}
        finish_reason = usage.pop("finish_reason", None)
        raw_usage = usage.get("raw_usage", {}) if isinstance(usage.get("raw_usage"), dict) else {}
        if finish_reason is None and isinstance(raw_usage, dict):
            finish_reason = raw_usage.get("finish_reason")
        reasoning_tokens, completion_tokens = extract_token_usage(usage)
        usage["completion_tokens"] = completion_tokens
        usage["reasoning_tokens"] = reasoning_tokens
        if error is None and not answer.strip():
            reasoning = reasoning_tokens or 0
            completion = completion_tokens or raw_usage.get("completion_tokens") or 0
            if reasoning and reasoning >= completion:
                error = "empty_content_reasoning_budget_exhausted"
            else:
                error = "empty_content"
        ground_truth = oracle_present(args.release, task)
        scored = score_task(task, answer, ground_truth)
        success = scored["success"] if error is None else False
        failure_class = classify_failure(
            success,
            error,
            task_type=scored["task_type"],
            function_io_cases=scored.get("function_io_cases"),
            parse_mode=scored.get("parse_mode"),
            verdict=scored.get("verdict"),
            finish_reason=finish_reason,
            error_type=error_type,
            is_timeout=is_timeout,
        )
        result = {
            "id": task["id"],
            "description": task["description"],
            "task_type": scored["task_type"],
            "task_sha256": task_hash,
            "ground_truth_present": ground_truth,
            "verdict": scored["verdict"],
            "success": success,
            "expected_contains": scored["expected_contains"],
            "answer": answer,
            "error": error,
            "error_type": error_type,
            "finish_reason": finish_reason,
            "failure_class": failure_class,
            "duration_ms": duration_ms,
            "usage": usage,
            "measurement": "MEASURED" if error is None else "ERROR",
        }
        if task.get("type") == "function_io":
            result["function_io_cases"] = scored["function_io_cases"]
            result["parse_mode"] = scored["parse_mode"]
        results.append(result)
        print(f"{task['id']}: {'PASS' if success else 'FAIL'} ({duration_ms} ms) {error or ''}")

    total = len(results)
    passed = sum(1 for r in results if r["success"])
    observed_models = sorted({
        str(r.get("usage", {}).get("raw_usage", {}).get("response_model"))
        for r in results
        if r.get("usage", {}).get("raw_usage", {}).get("response_model")
    })
    total_cost = sum(
        float(r.get("usage", {}).get("raw_usage", {}).get("cost") or 0.0) for r in results
    )
    out = {
        "schema_version": "1.0",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provider": args.provider,
        "model": args.model,
        "observed_models": observed_models,
        "reported_cost_usd": round(total_cost, 8),
        "release": Path(args.release).name,
        "artifact_text_sha256": artifact_hash,
        "suite_name": tasks.get("name"),
        "tasks_file_sha256": sha256_text(Path(args.tasks).read_text(encoding="utf-8")),
        "budget": {
            "temperature": 0,
            "max_output_tokens": args.max_tokens,
            "max_artifact_chars": args.max_artifact_chars,
        },
        "total_tasks": total,
        "passed": passed,
        "success_rate": (passed / total) if total else 0.0,
        "failure_summary": build_failure_summary(results),
        "wall_clock_seconds": round(time.time() - started, 2),
        "measurement": "MEASURED",
        "results": results,
        "notes": [
            "Authorized first-party synthetic fixture only. Verify provider terms and spending before running.",
            "Ground truth per task is computed by the deterministic information-exposure oracle on the same artifact.",
            "Scoring: when the information is present, the model must answer VERDICT: PRESENT and include all expected_contains strings; when absent, it must answer VERDICT: ABSENT. This avoids false positives from mentioning a missing filename.",
        ],
    }
    if any(task.get("type") == "function_io" for task in tasks["tasks"]):
        out["notes"].append(
            "function_io scoring: success requires every case to match its expected output after deterministic normalization, parsed from strict ANSWER <case_id>: <value> lines or a JSON object mapping; UNKNOWN or prose-only mentions fail."
        )
    out["notes"].append(
        "Failure classification is deterministic: none (pass), budget_exhausted (reasoning/token budget or provider finish_reason length/max_tokens), timeout, wrong_answer, parse_error (missing or invalid required answer format), provider_error (network/HTTP/API/empty-content errors), other."
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"success_rate={passed}/{total} written to {out_path}")


if __name__ == "__main__":
    main()
