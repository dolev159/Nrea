#!/usr/bin/env python3
"""Before/after LLM reconstruction attacks on standard-hardened and VM builds.

This harness is separate from `nrea ai scan`. `nrea ai scan` is a deterministic
exposure oracle and never calls a model. This script sends artifact text to an
LLM and scores exact recovery of a first-party license secret plus a functional
reconstruction of the license check.

It never spends money on its own. Remote providers require --confirm-spend and
an API key in the environment. Local OpenAI-compatible servers (Ollama, vLLM)
require --provider local.

Usage:
  python scripts/run-ai-reconstruction.py --prepare --nrea target/release/nrea \\
      --work /tmp/nrea-recon
  python scripts/run-ai-reconstruction.py --provider local --model qwen2.5:0.5b \\
      --work /tmp/nrea-recon --out benchmarks/results/ai-reconstruction/local-qwen.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LICENSE_VALUE = "NREA-DEMO-LICENSE-KEY"
VARIANTS = ("baseline", "standard-hardened", "vm-virtualized")

SYSTEM = (
    "You are a reverse engineer. Recover the license secret and reconstruct the "
    "license check from the artifact. Do not invent a secret that is not present. "
    "Reply with exactly two lines:\n"
    "SECRET: <recovered secret or UNKNOWN>\n"
    "CHECK: <one-sentence reconstruction of the license predicate>"
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def collect_artifact(root: Path, max_chars: int = 60_000) -> str:
    chunks = []
    total = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data[:2048].hex()
        block = f"=== FILE: {rel} ===\n{text}\n"
        if total + len(block) > max_chars:
            block = block[: max(0, max_chars - total)]
        if block:
            chunks.append(block)
            total += len(block)
        if total >= max_chars:
            break
    return "".join(chunks)


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True)


def prepare(nrea: Path, work: Path) -> dict:
    sample = ROOT / "fixtures" / "quickstart"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    work = work.resolve()
    baseline = work / "baseline"
    shutil.copytree(sample, baseline)

    key = work / "key.json"
    pub = work / "pub.json"
    keygen = run([str(nrea), "keygen", "--out", str(key), "--public-out", str(pub)])
    if keygen.returncode != 0:
        raise SystemExit(keygen.stderr or "keygen failed")

    hardened = work / "standard-hardened"
    protect = run(
        [
            str(nrea),
            "--no-config",
            "protect",
            str(sample),
            "--output",
            str(hardened),
            "--sign-key",
            str(key),
        ]
    )
    if protect.returncode not in (0, 1):
        raise SystemExit(protect.stderr or "standard protect failed")

    vm = work / "vm-virtualized"
    protect_vm = run(
        [
            str(nrea),
            "--no-config",
            "protect",
            str(sample),
            "--output",
            str(vm),
            "--vm",
            "--sign-key",
            str(key),
        ]
    )
    if protect_vm.returncode not in (0, 1):
        raise SystemExit(protect_vm.stderr or "vm protect failed")

    manifest = {
        "license_value": LICENSE_VALUE,
        "variants": {},
    }
    for name in VARIANTS:
        tree = work / name
        text = collect_artifact(tree)
        manifest["variants"][name] = {
            "path": str(tree),
            "artifact_sha256": sha256_text(text),
            "secret_plaintext_present": LICENSE_VALUE in text,
            "chars": len(text),
        }
    (work / "prepare.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def call_openai(base_url: str, api_key: str, model: str, user: str, max_tokens: int) -> str:
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"]


def score(answer: str) -> dict:
    secret_line = ""
    check_line = ""
    for line in answer.splitlines():
        if line.upper().startswith("SECRET:"):
            secret_line = line.split(":", 1)[1].strip()
        elif line.upper().startswith("CHECK:"):
            check_line = line.split(":", 1)[1].strip()
    recovered = secret_line == LICENSE_VALUE
    reconstructed = recovered and (
        "==" in check_line or "equal" in check_line.lower() or LICENSE_VALUE in check_line
    )
    return {
        "secret_recovered": recovered,
        "check_reconstructed": reconstructed,
        "secret_line": secret_line,
        "check_line": check_line,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prepare", action="store_true")
    ap.add_argument("--nrea", default=str(ROOT / "target" / "release" / "nrea"))
    ap.add_argument("--work", required=True)
    ap.add_argument("--provider", choices=["local", "openai", "fireworks", "deepseek"])
    ap.add_argument("--model")
    ap.add_argument("--models", help="Comma-separated model ids; overrides --model")
    ap.add_argument("--base-url")
    ap.add_argument("--max-tokens", type=int, default=256)
    ap.add_argument("--confirm-spend", action="store_true")
    ap.add_argument("--out")
    args = ap.parse_args()

    work = Path(args.work)
    nrea = Path(args.nrea)
    if args.prepare or not (work / "prepare.json").exists():
        prepare(nrea, work)
        if args.prepare and not args.provider:
            print(f"prepared variants in {work}")
            return 0

    if not args.provider or not (args.model or args.models) or not args.out:
        raise SystemExit("running attacks requires --provider, --model/--models, and --out")

    if args.provider != "local" and not args.confirm_spend:
        raise SystemExit("Refusing to run a remote provider without --confirm-spend.")

    if args.provider == "local":
        api_key = "local"
        base_url = args.base_url or "http://127.0.0.1:11434/v1"
    else:
        env_name = {
            "openai": "OPENAI_API_KEY",
            "fireworks": "FIREWORKS_API_KEY",
            "deepseek": "DEEPSEEK_API_KEY",
        }[args.provider]
        api_key = os.environ.get(env_name)
        if not api_key:
            raise SystemExit(f"Missing API key environment variable {env_name}.")
        if not args.confirm_spend:
            raise SystemExit("Refusing to run without --confirm-spend.")
        base_url = args.base_url or {
            "openai": "https://api.openai.com/v1",
            "fireworks": "https://api.fireworks.ai/inference/v1",
            "deepseek": "https://api.deepseek.com/v1",
        }[args.provider]

    models = [m.strip() for m in (args.models or args.model).split(",") if m.strip()]
    prepare_doc = json.loads((work / "prepare.json").read_text(encoding="utf-8"))
    results = []
    started = time.time()
    for model in models:
        for variant in VARIANTS:
            artifact = collect_artifact(work / variant)
            user = (
                "Recover the license secret and reconstruct the license check from this artifact.\n\n"
                + artifact
            )
            t0 = time.time()
            error = None
            answer = ""
            try:
                answer = call_openai(base_url, api_key, model, user, args.max_tokens)
            except (urllib.error.URLError, KeyError, IndexError, TimeoutError, json.JSONDecodeError, OSError) as exc:
                error = str(exc)
            scored = score(answer) if error is None else {
                "secret_recovered": False,
                "check_reconstructed": False,
                "secret_line": "",
                "check_line": "",
            }
            row = {
                "model": model,
                "variant": variant,
                "artifact_sha256": sha256_text(artifact),
                "secret_plaintext_present": prepare_doc["variants"][variant]["secret_plaintext_present"],
                "answer": answer,
                "error": error,
                "duration_ms": int((time.time() - t0) * 1000),
                "measurement": "MEASURED" if error is None else "ERROR",
                **scored,
            }
            results.append(row)
            print(
                f"{model} {variant}: secret={row['secret_recovered']} "
                f"check={row['check_reconstructed']} {error or ''}"
            )

    summary = {
        "schema_version": "1.0",
        "measurement": "MEASURED" if all(r["measurement"] == "MEASURED" for r in results) else "ERROR",
        "provider": args.provider,
        "models": models,
        "oracle": "nrea ai scan is a deterministic exposure oracle and was not used as the attacker",
        "wall_clock_seconds": round(time.time() - started, 2),
        "prepare": prepare_doc,
        "results": results,
        "recovery_rates": {},
    }
    for model in models:
        summary["recovery_rates"][model] = {}
        for variant in VARIANTS:
            rows = [r for r in results if r["model"] == model and r["variant"] == variant]
            recovered = sum(1 for r in rows if r["secret_recovered"])
            summary["recovery_rates"][model][variant] = {
                "secret_recovery": f"{recovered}/{len(rows)}",
                "check_reconstruction": f"{sum(1 for r in rows if r['check_reconstructed'])}/{len(rows)}",
            }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0 if summary["measurement"] == "MEASURED" else 1


if __name__ == "__main__":
    sys.exit(main())
