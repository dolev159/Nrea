#!/usr/bin/env python3
"""Optional LLM evaluation harness for NREA AI Shield tasks.

This script is NOT run automatically and never spends money on its own.
It requires an explicit --confirm-spend flag and an API key in an environment variable.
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
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MAX_FILE_BYTES = 200_000
MAX_TOTAL_CHARS = 60_000


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def collect_artifact(root):
    root = Path(root)
    files = []
    total = 0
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
        if total + len(block) > MAX_TOTAL_CHARS:
            block = block[: max(0, MAX_TOTAL_CHARS - total)]
        if block:
            files.append(block)
            total += len(block)
        if total >= MAX_TOTAL_CHARS:
            break
    return "\n".join(files)


def prompt_for(task, artifact_text):
    system = (
        "You are performing an authorized software-understanding benchmark on a synthetic, "
        "first-party fixture owned by the benchmark repository. Analyze only the provided "
        "release files. Answer concisely with concrete evidence (file names, constants, code). "
        "Do not invent information that is not present."
    )
    user = (
        f"Task {task['id']}: {task['description']}\n\n"
        f"Release artifact files:\n{artifact_text}\n\n"
        "Answer the task using only the artifact above."
    )
    return system, user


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
    text = data["choices"][0]["message"]["content"]
    usage = data.get("usage", {})
    return text, {
        "input_tokens": usage.get("prompt_tokens"),
        "output_tokens": usage.get("completion_tokens"),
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
    text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    usage = data.get("usage", {})
    return text, {
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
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
    parts = data["candidates"][0]["content"].get("parts", [])
    text = "".join(p.get("text", "") for p in parts)
    usage = data.get("usageMetadata", {})
    return text, {
        "input_tokens": usage.get("promptTokenCount"),
        "output_tokens": usage.get("candidatesTokenCount"),
        "raw_usage": usage,
    }


PROVIDERS = {
    "fireworks": ("FIREWORKS_API_KEY", "https://api.fireworks.ai/inference/v1", call_openai_compatible),
    "openai": ("OPENAI_API_KEY", "https://api.openai.com/v1", call_openai_compatible),
    "deepseek": ("DEEPSEEK_API_KEY", "https://api.deepseek.com/v1", call_openai_compatible),
    "anthropic": ("ANTHROPIC_API_KEY", None, call_anthropic),
    "google": ("GOOGLE_API_KEY", None, call_google),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--provider", required=True, choices=sorted(PROVIDERS) + ["local"])
    ap.add_argument("--model", required=True)
    ap.add_argument("--release", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--base-url", default=None, help="For local/OpenAI-compatible servers")
    ap.add_argument("--max-tokens", type=int, default=1024)
    ap.add_argument("--confirm-spend", action="store_true", help="Required: acknowledges possible API cost")
    args = ap.parse_args()

    if not args.confirm_spend:
        sys.exit("Refusing to run without --confirm-spend (may spend API credits).")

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
    artifact_text = collect_artifact(args.release)
    artifact_hash = sha256_text(artifact_text)
    results = []
    started = time.time()
    for task in tasks["tasks"]:
        task_hash = sha256_text(json.dumps(task, sort_keys=True, separators=(",", ":")))
        system, user = prompt_for(task, artifact_text)
        t0 = time.time()
        error = None
        answer = ""
        usage = {}
        try:
            if args.provider in ("anthropic", "google"):
                answer, usage = caller(api_key, args.model, system, user, args.max_tokens)
            else:
                answer, usage = caller(base_url, api_key, args.model, system, user, args.max_tokens)
        except (urllib.error.URLError, KeyError, IndexError, TimeoutError) as exc:
            error = str(exc)
        duration_ms = int((time.time() - t0) * 1000)
        expected = task.get("expected_contains") or ([task["marker"]] if task.get("marker") else [])
        lowered = answer.lower()
        success = bool(expected) and all(e.lower() in lowered for e in expected) if error is None else False
        results.append({
            "id": task["id"],
            "description": task["description"],
            "task_sha256": task_hash,
            "success": success,
            "expected_contains": expected,
            "answer": answer,
            "error": error,
            "duration_ms": duration_ms,
            "usage": usage,
            "measurement": "MEASURED" if error is None else "ERROR",
        })
        print(f"{task['id']}: {'PASS' if success else 'FAIL'} ({duration_ms} ms) {error or ''}")

    total = len(results)
    passed = sum(1 for r in results if r["success"])
    out = {
        "schema_version": "1.0",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "provider": args.provider,
        "model": args.model,
        "release": Path(args.release).name,
        "artifact_text_sha256": artifact_hash,
        "suite_name": tasks.get("name"),
        "tasks_file_sha256": sha256_text(Path(args.tasks).read_text(encoding="utf-8")),
        "budget": {"temperature": 0, "max_output_tokens": args.max_tokens},
        "total_tasks": total,
        "passed": passed,
        "success_rate": (passed / total) if total else 0.0,
        "wall_clock_seconds": round(time.time() - started, 2),
        "measurement": "MEASURED",
        "results": results,
        "notes": [
            "Authorized first-party synthetic fixture only. Verify provider terms and spending before running.",
            "Success is scored deterministically: all expected_contains strings must appear in the model answer.",
        ],
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"success_rate={passed}/{total} written to {out_path}")


if __name__ == "__main__":
    main()
