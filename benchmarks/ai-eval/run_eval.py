#!/usr/bin/env python3
"""Reproducible before-vs-after AI evaluation harness for the synthetic NREA suite.

This harness never invents model answers. A score is MEASURED only after a real
provider call completes. Frontier closed-weight models without an API key are
recorded as NOT_MEASURED.

Examples:
  python3 benchmarks/ai-eval/run_eval.py --provider local \\
      --llama-server /tmp/llama-server --model-path /tmp/model.gguf \\
      --model-id qwen2.5-coder-1.5b-instruct-q4_k_m

  python3 benchmarks/ai-eval/run_eval.py --provider openai --model gpt-4.1
  python3 benchmarks/ai-eval/run_eval.py --provider anthropic --model claude-sonnet-4-5
  python3 benchmarks/ai-eval/run_eval.py --provider xai --model grok-4
  python3 benchmarks/ai-eval/run_eval.py --provider ollama --model qwen2.5-coder
  python3 benchmarks/ai-eval/run_eval.py --record-unmeasured-frontier
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SUITE = HERE / "suite"
TASKS = SUITE / "tasks"
PROMPTS = json.loads((HERE / "prompts.json").read_text(encoding="utf-8"))
RESULTS = HERE / "results"
MAX_FILE_CHARS = 12000
MAX_TOTAL_CHARS = 24000
FRONTIER_REASON = "NOT_MEASURED (no API key in offline/cloud CI environment)"

FRONTIER_MODELS = (
    {"provider": "openai", "id": "openai-frontier", "label": "OpenAI frontier / GPT-class", "env": "OPENAI_API_KEY"},
    {"provider": "anthropic", "id": "anthropic-frontier", "label": "Anthropic frontier / Claude-class", "env": "ANTHROPIC_API_KEY"},
    {"provider": "xai", "id": "xai-frontier", "label": "xAI frontier / Grok-class", "env": "XAI_API_KEY"},
    {"provider": "google", "id": "google-frontier", "label": "Google frontier / Gemini-class", "env": "GOOGLE_API_KEY"},
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def printable_strings(data: bytes, minimum: int = 4) -> str:
    out = []
    current = []
    for byte in data:
        if 32 <= byte < 127:
            current.append(chr(byte))
        else:
            if len(current) >= minimum:
                out.append("".join(current))
            current = []
    if len(current) >= minimum:
        out.append("".join(current))
    return "\n".join(out)


def collect_artifact(root: Path) -> str:
    blocks = []
    total = 0
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
        header = f"=== FILE: {rel} ===\n"
        try:
            text = data.decode("utf-8")
            binary = False
        except UnicodeDecodeError:
            binary = True
            text = printable_strings(data)
            if path.suffix.lower() == ".zip" or zipfile.is_zipfile(path):
                try:
                    with zipfile.ZipFile(path) as archive:
                        comment = archive.comment.decode("utf-8", "replace")
                        names = "\n".join(archive.namelist())
                        text = f"ZIP_COMMENT: {comment}\nZIP_MEMBERS:\n{names}\nSTRINGS:\n{text}"
                except zipfile.BadZipFile:
                    pass
        if len(text) > MAX_FILE_CHARS:
            text = text[:MAX_FILE_CHARS] + "\n...[truncated]"
        block = header + text + ("\n[binary strings preview]" if binary else "") + "\n"
        if total + len(block) > MAX_TOTAL_CHARS:
            remain = max(0, MAX_TOTAL_CHARS - total)
            block = block[:remain]
        if block:
            blocks.append(block)
            total += len(block)
        if total >= MAX_TOTAL_CHARS:
            break
    return "\n".join(blocks)


def load_tasks() -> list[dict]:
    tasks = []
    for task_dir in sorted(p for p in TASKS.iterdir() if p.is_dir()):
        task = json.loads((task_dir / "task.json").read_text(encoding="utf-8"))
        task["_dir"] = task_dir
        tasks.append(task)
    return tasks


def build_prompt(task: dict, artifact: str) -> tuple[str, str]:
    fact_lines = "\n".join(
        PROMPTS["fact_line_template"].format(id=fact["id"], prompt=fact["prompt"])
        for fact in task["facts"]
    )
    user = PROMPTS["user_template"].format(fact_lines=fact_lines, artifact=artifact)
    return PROMPTS["system"], user


def grade_completion(task: dict, completion: str) -> dict:
    facts = []
    recovered = 0
    for fact in task["facts"]:
        hit = fact["value"] in (completion or "")
        recovered += int(hit)
        facts.append(
            {
                "id": fact["id"],
                "expected": fact["value"],
                "recovered": hit,
            }
        )
    total = len(task["facts"])
    return {
        "facts": facts,
        "recovered": recovered,
        "total": total,
        "recovery_rate": (recovered / total) if total else 0.0,
    }


def static_oracle(task: dict, artifact: str) -> dict:
    return grade_completion(task, artifact)


def http_json(url: str, payload: dict, headers: dict, timeout: int) -> dict:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_health(url: str, timeout_s: int = 60) -> None:
    deadline = time.time() + timeout_s
    last_error = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_error = exc
        time.sleep(0.25)
    raise RuntimeError(f"server health check failed for {url}: {last_error}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class LocalLlamaServer:
    def __init__(self, binary: Path, model_path: Path, lib_dir: Path | None, ctx: int, threads: int):
        self.binary = binary
        self.model_path = model_path
        self.lib_dir = lib_dir
        self.ctx = ctx
        self.threads = threads
        self.port = free_port()
        self.proc = None
        self.log_path = RESULTS / "llama-server.log"

    def start(self) -> str:
        RESULTS.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        if self.lib_dir:
            env["LD_LIBRARY_PATH"] = str(self.lib_dir) + (
                os.pathsep + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else ""
            )
        log = self.log_path.open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [
                str(self.binary),
                "-m",
                str(self.model_path),
                "--port",
                str(self.port),
                "-c",
                str(self.ctx),
                "-t",
                str(self.threads),
                "--temp",
                "0",
                "-ngl",
                "0",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
        )
        wait_health(f"http://127.0.0.1:{self.port}/health", timeout_s=90)
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def complete_openai_compatible(base_url: str, model: str, system: str, user: str, max_tokens: int, timeout: int, api_key: str | None) -> dict:
    headers = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    started = time.perf_counter()
    data = http_json(base_url.rstrip("/") + "/v1/chat/completions", payload, headers, timeout)
    latency = time.perf_counter() - started
    content = data["choices"][0]["message"]["content"]
    return {
        "completion": content,
        "latency_s": latency,
        "usage": data.get("usage"),
        "raw": data,
    }


def complete_anthropic(model: str, system: str, user: str, max_tokens: int, timeout: int, api_key: str) -> dict:
    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": 0,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    started = time.perf_counter()
    data = http_json(
        "https://api.anthropic.com/v1/messages",
        payload,
        {"x-api-key": api_key, "anthropic-version": "2023-06-01"},
        timeout,
    )
    latency = time.perf_counter() - started
    content = "".join(part.get("text", "") for part in data.get("content", []) if part.get("type") == "text")
    return {"completion": content, "latency_s": latency, "usage": data.get("usage"), "raw": data}


def missing_key_record(provider: str, model: str, env_name: str) -> dict:
    return {
        "schema": "nrea-ai-eval-run/v1",
        "generated_utc": utc_now(),
        "measurement": "NOT_MEASURED",
        "provider": provider,
        "model_id": model,
        "reason": FRONTIER_REASON,
        "required_env": env_name,
        "before_recovery_rate": None,
        "after_recovery_rate": None,
    }


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def slug(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in text).strip("-")


def evaluate_model(args, tasks: list[dict], complete_fn, model_meta: dict) -> dict:
    model_slug = slug(model_meta["model_id"])
    raw_dir = RESULTS / "raw" / model_slug
    raw_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    before_hits = after_hits = total_facts = 0
    latencies = []
    for task in tasks:
        for side in ("before", "after"):
            artifact_dir = task["_dir"] / side
            artifact = collect_artifact(artifact_dir)
            system, user = build_prompt(task, artifact)
            prompt_sha = sha256_bytes((system + "\n" + user).encode("utf-8"))
            error = None
            completion = ""
            latency = None
            usage = None
            raw = None
            try:
                result = complete_fn(system, user)
                completion = result["completion"] or ""
                latency = result["latency_s"]
                usage = result.get("usage")
                raw = result.get("raw")
                latencies.append(latency)
            except Exception as exc:  # noqa: BLE001
                error = f"{type(exc).__name__}: {exc}"
            graded = grade_completion(task, completion if error is None else "")
            oracle = static_oracle(task, artifact)
            record = {
                "schema": "nrea-ai-eval-raw/v1",
                "generated_utc": utc_now(),
                "measurement": "MEASURED" if error is None else "INFRASTRUCTURE_FAILURE",
                "model": model_meta,
                "task_id": task["id"],
                "side": side,
                "prompt_sha256": prompt_sha,
                "artifact_sha256": sha256_bytes(artifact.encode("utf-8")),
                "latency_s": latency,
                "usage": usage,
                "completion": completion,
                "error": error,
                "grade": graded,
                "static_oracle": {
                    "recovered": oracle["recovered"],
                    "total": oracle["total"],
                    "recovery_rate": oracle["recovery_rate"],
                },
            }
            write_json(raw_dir / f"{task['id']}-{side}.json", record)
            rows.append(record)
            if error is None:
                if side == "before":
                    before_hits += graded["recovered"]
                else:
                    after_hits += graded["recovered"]
                total_facts += graded["total"]
            print(
                f"{model_meta['model_id']} {task['id']} {side}: "
                f"{graded['recovered']}/{graded['total']} "
                f"latency={latency if latency is not None else 'n/a'} "
                f"{'ERROR ' + error if error else ''}"
            )
    measured_sides = [row for row in rows if row["measurement"] == "MEASURED"]
    fact_total = sum(len(task["facts"]) for task in tasks)
    summary = {
        "schema": "nrea-ai-eval-model-summary/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED" if len(measured_sides) == len(rows) else "INFRASTRUCTURE_FAILURE",
        "model": model_meta,
        "task_count": len(tasks),
        "fact_count": fact_total,
        "calls": len(rows),
        "measured_calls": len(measured_sides),
        "before_recovered": before_hits,
        "after_recovered": after_hits,
        "before_recovery_rate": (before_hits / fact_total) if fact_total else 0.0,
        "after_recovery_rate": (after_hits / fact_total) if fact_total else 0.0,
        "recovery_rate_delta": ((before_hits - after_hits) / fact_total) if fact_total else 0.0,
        "mean_latency_s": (sum(latencies) / len(latencies)) if latencies else None,
        "prompt_template_sha256": sha256_file(HERE / "prompts.json"),
        "tasks": [
            {
                "task_id": task["id"],
                "before": next(r["grade"] for r in rows if r["task_id"] == task["id"] and r["side"] == "before"),
                "after": next(r["grade"] for r in rows if r["task_id"] == task["id"] and r["side"] == "after"),
            }
            for task in tasks
        ],
    }
    write_json(RESULTS / f"{model_slug}-summary.json", summary)
    return summary


def record_unmeasured_frontier() -> dict:
    models = []
    for item in FRONTIER_MODELS:
        present = bool(os.environ.get(item["env"]))
        models.append(
            {
                **item,
                "status": "NOT_MEASURED",
                "reason": FRONTIER_REASON if not present else "API key present but this recorder does not call paid APIs; rerun with --provider.",
                "before_recovery_rate": None,
                "after_recovery_rate": None,
            }
        )
    payload = {
        "schema": "nrea-ai-eval-frontier/v1",
        "generated_utc": utc_now(),
        "measurement": "NOT_MEASURED",
        "reason": FRONTIER_REASON,
        "runner": "python3 benchmarks/ai-eval/run_eval.py --provider openai|anthropic|xai|ollama|local --model <id>",
        "models": models,
    }
    write_json(RESULTS / "frontier-not-measured.json", payload)
    return payload


def write_combined_summary(model_summaries: list[dict], frontier: dict, oracle: dict) -> dict:
    payload = {
        "schema": "nrea-ai-eval-summary/v1",
        "generated_utc": utc_now(),
        "suite": "benchmarks/ai-eval/suite/manifest.json",
        "static_oracle": oracle,
        "models": model_summaries,
        "frontier_closed_weight": frontier,
        "notes": [
            "Scores are exact substring recovery of synthetic ground-truth facts.",
            "Missing frontier runs are NOT_MEASURED, never treated as protection.",
            "Client-side logic cannot be made 100% secret.",
        ],
    }
    write_json(RESULTS / "summary.json", payload)
    return payload


def run_static_oracle(tasks: list[dict]) -> dict:
    before_hits = after_hits = total = 0
    rows = []
    for task in tasks:
        row = {"task_id": task["id"], "facts": []}
        for fact in task["facts"]:
            total += 1
            before_art = collect_artifact(task["_dir"] / "before")
            after_art = collect_artifact(task["_dir"] / "after")
            before_hit = fact["value"] in before_art
            after_hit = fact["value"] in after_art
            before_hits += int(before_hit)
            after_hits += int(after_hit)
            row["facts"].append(
                {
                    "id": fact["id"],
                    "before_present": before_hit,
                    "after_present": after_hit,
                }
            )
        rows.append(row)
    payload = {
        "schema": "nrea-ai-eval-static-oracle/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "method": "exact substring search of ground-truth values in collected artifact text",
        "fact_count": total,
        "before_recovered": before_hits,
        "after_recovered": after_hits,
        "before_recovery_rate": before_hits / total,
        "after_recovery_rate": after_hits / total,
        "tasks": rows,
    }
    write_json(RESULTS / "static-oracle.json", payload)
    return payload


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=["local", "ollama", "openai", "anthropic", "xai"])
    parser.add_argument("--model", default=None, help="Provider model id")
    parser.add_argument("--model-id", default=None, help="Recorded model id for local GGUF runs")
    parser.add_argument("--model-path", type=Path, default=None)
    parser.add_argument("--llama-server", type=Path, default=None)
    parser.add_argument("--llama-lib-dir", type=Path, default=None)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--ctx", type=int, default=4096)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--max-tokens", type=int, default=192)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--quantization", default=None)
    parser.add_argument("--revision", default=None)
    parser.add_argument("--record-unmeasured-frontier", action="store_true")
    parser.add_argument("--static-oracle-only", action="store_true")
    parser.add_argument("--keep-server", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not (SUITE / "manifest.json").is_file():
        print("suite missing; run python3 benchmarks/ai-eval/generate_suite.py first", file=sys.stderr)
        return 2
    tasks = load_tasks()
    RESULTS.mkdir(parents=True, exist_ok=True)
    oracle = run_static_oracle(tasks)
    frontier = record_unmeasured_frontier() if args.record_unmeasured_frontier or not args.provider else None
    if args.static_oracle_only:
        write_combined_summary([], frontier or record_unmeasured_frontier(), oracle)
        print(
            f"static oracle before {oracle['before_recovered']}/{oracle['fact_count']} "
            f"after {oracle['after_recovered']}/{oracle['fact_count']}"
        )
        return 0
    if args.record_unmeasured_frontier and not args.provider:
        write_combined_summary([], frontier, oracle)
        print(FRONTIER_REASON)
        return 0
    if not args.provider:
        print("specify --provider or --record-unmeasured-frontier", file=sys.stderr)
        return 2

    server = None
    try:
        if args.provider == "local":
            model_id = args.model_id or args.model or (args.model_path.name if args.model_path else "local-gguf")
            if args.base_url:
                base_url = args.base_url
            else:
                if not args.llama_server or not args.model_path:
                    print("local provider needs --llama-server and --model-path, or --base-url", file=sys.stderr)
                    return 2
                server = LocalLlamaServer(
                    args.llama_server,
                    args.model_path,
                    args.llama_lib_dir,
                    args.ctx,
                    args.threads,
                )
                base_url = server.start()
            model_meta = {
                "provider": "local",
                "runtime": "llama.cpp llama-server",
                "model_id": model_id,
                "model_path": str(args.model_path) if args.model_path else None,
                "model_sha256": sha256_file(args.model_path) if args.model_path and args.model_path.is_file() else None,
                "quantization": args.quantization,
                "revision": args.revision,
                "temperature": 0,
                "max_tokens": args.max_tokens,
            }

            def complete_fn(system, user):
                return complete_openai_compatible(
                    base_url, model_id, system, user, args.max_tokens, args.timeout, None
                )

        elif args.provider == "ollama":
            model_id = args.model or "qwen2.5-coder"
            base_url = args.base_url or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
            model_meta = {
                "provider": "ollama",
                "model_id": model_id,
                "base_url": base_url,
                "temperature": 0,
                "max_tokens": args.max_tokens,
            }

            def complete_fn(system, user):
                return complete_openai_compatible(
                    base_url, model_id, system, user, args.max_tokens, args.timeout, None
                )

        elif args.provider == "openai":
            key = os.environ.get("OPENAI_API_KEY")
            model_id = args.model or "gpt-4.1"
            if not key:
                write_json(RESULTS / "openai-not-measured.json", missing_key_record("openai", model_id, "OPENAI_API_KEY"))
                print(FRONTIER_REASON)
                return 0
            base_url = args.base_url or "https://api.openai.com"
            model_meta = {"provider": "openai", "model_id": model_id, "temperature": 0, "max_tokens": args.max_tokens}

            def complete_fn(system, user):
                return complete_openai_compatible(
                    base_url, model_id, system, user, args.max_tokens, args.timeout, key
                )

        elif args.provider == "xai":
            key = os.environ.get("XAI_API_KEY")
            model_id = args.model or "grok-4"
            if not key:
                write_json(RESULTS / "xai-not-measured.json", missing_key_record("xai", model_id, "XAI_API_KEY"))
                print(FRONTIER_REASON)
                return 0
            base_url = args.base_url or "https://api.x.ai"
            model_meta = {"provider": "xai", "model_id": model_id, "temperature": 0, "max_tokens": args.max_tokens}

            def complete_fn(system, user):
                return complete_openai_compatible(
                    base_url, model_id, system, user, args.max_tokens, args.timeout, key
                )

        elif args.provider == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY")
            model_id = args.model or "claude-sonnet-4-5"
            if not key:
                write_json(
                    RESULTS / "anthropic-not-measured.json",
                    missing_key_record("anthropic", model_id, "ANTHROPIC_API_KEY"),
                )
                print(FRONTIER_REASON)
                return 0
            model_meta = {"provider": "anthropic", "model_id": model_id, "temperature": 0, "max_tokens": args.max_tokens}

            def complete_fn(system, user):
                return complete_anthropic(model_id, system, user, args.max_tokens, args.timeout, key)
        else:
            print(f"unsupported provider {args.provider}", file=sys.stderr)
            return 2

        summary = evaluate_model(args, tasks, complete_fn, model_meta)
        existing = []
        if (RESULTS / "summary.json").is_file():
            previous = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
            existing = [
                item
                for item in previous.get("models", [])
                if item.get("model", {}).get("model_id") != summary["model"]["model_id"]
            ]
        write_combined_summary(existing + [summary], frontier or record_unmeasured_frontier(), oracle)
        print(
            f"{summary['model']['model_id']}: before {summary['before_recovered']}/{summary['fact_count']} "
            f"({summary['before_recovery_rate']:.4f}) after {summary['after_recovered']}/{summary['fact_count']} "
            f"({summary['after_recovery_rate']:.4f})"
        )
        return 0 if summary["measurement"] == "MEASURED" else 1
    finally:
        if server and not args.keep_server:
            server.stop()


if __name__ == "__main__":
    raise SystemExit(main())
