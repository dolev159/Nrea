#!/usr/bin/env python3
"""Shared helpers for the LLM reverse-engineering benchmark.

Stdlib only. Used by the generator, scorer, baseline runner, and tests.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmarks" / "llm-re-benchmark"
SUITE = BENCH / "suite"
LEGACY_TRUTH = BENCH / "ground_truth.json"
LEGACY_SOURCES = BENCH / "sources"
SUITE_TRUTH = SUITE / "ground_truth.json"
SUITE_SOURCES = SUITE / "sources"
TIERS = ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm")
SUITE_SEED = 20261220
WILSON_Z = 1.959963984540054  # ~95%


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def dump_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def find_nrea(explicit: str | None = None) -> Path | None:
    if explicit:
        path = Path(explicit)
        return path if path.is_file() else None
    for candidate in (ROOT / "target" / "release" / "nrea", ROOT / "target" / "debug" / "nrea"):
        if candidate.is_file():
            return candidate
    return None


def as_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    return None


def normalize_const(value: Any) -> str:
    text = str(value).strip().lower().replace("_", "")
    if text.startswith("0x"):
        try:
            return str(int(text, 16))
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+", text):
        return str(int(text))
    return text


def wilson_interval(successes: int, n: int, z: float = WILSON_Z) -> dict[str, float | int | None]:
    if n <= 0:
        return {"successes": successes, "n": n, "rate": None, "low": None, "high": None}
    phat = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    centre = phat + z2 / (2.0 * n)
    margin = z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * n)) / n)
    low = max(0.0, (centre - margin) / denom)
    high = min(1.0, (centre + margin) / denom)
    return {
        "successes": successes,
        "n": n,
        "rate": round(phat, 6),
        "low": round(low, 6),
        "high": round(high, 6),
        "method": "wilson-score",
        "confidence": 0.95,
    }


def bootstrap_mean_ci(
    values: list[float],
    *,
    seed: int = SUITE_SEED,
    rounds: int = 2000,
    confidence: float = 0.95,
) -> dict[str, float | int | None]:
    if not values:
        return {"n": 0, "mean": None, "low": None, "high": None, "rounds": rounds}
    rng = random.Random(seed)
    n = len(values)
    means = []
    for _ in range(rounds):
        sample = [values[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    alpha = (1.0 - confidence) / 2.0
    lo_idx = min(rounds - 1, max(0, int(math.floor(alpha * rounds))))
    hi_idx = min(rounds - 1, max(0, int(math.ceil((1.0 - alpha) * rounds) - 1)))
    return {
        "n": n,
        "mean": round(sum(values) / n, 6),
        "low": round(means[lo_idx], 6),
        "high": round(means[hi_idx], 6),
        "rounds": rounds,
        "seed": seed,
        "method": "percentile-bootstrap",
        "confidence": confidence,
    }


def parse_cli_int(text: str) -> int | None:
    stripped = text.strip()
    if re.fullmatch(r"-?\d+", stripped):
        return int(stripped)
    return None


def nrea_eval_source(
    nrea: Path,
    source: Path,
    entry: str,
    args: dict[str, int],
    arg_order: list[str],
) -> int | None:
    cmd = [str(nrea), "--no-config", "vm", "eval", str(source), "--func", entry]
    for name in arg_order:
        if name not in args:
            return None
        cmd.extend(["--arg", str(args[name])])
    proc = subprocess.run(cmd, check=False, text=True, capture_output=True)
    if proc.returncode != 0:
        return None
    return parse_cli_int(proc.stdout)


def nrea_eval_text(
    nrea: Path,
    source_text: str,
    entry: str,
    args: dict[str, int],
    arg_order: list[str],
) -> int | None:
    with tempfile.TemporaryDirectory(prefix="nrea-recovered-") as tmp:
        path = Path(tmp) / "recovered.nrea"
        path.write_text(source_text, encoding="utf-8")
        return nrea_eval_source(nrea, path, entry, args, arg_order)


def decode_tier1_js(text: str) -> str | None:
    match = re.search(r"const _0x = '([0-9a-fA-F]+)'", text)
    if not match:
        return None
    try:
        return bytes.fromhex(match.group(1)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def extract_int_literals(text: str) -> list[int]:
    values = []
    for match in re.finditer(r"(?<![A-Za-z0-9_])-?\d+", text):
        values.append(int(match.group(0)))
    # Preserve order but unique.
    seen = set()
    out = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def strings_dump(data: bytes, minimum: int = 4) -> str:
    out: list[str] = []
    current: list[str] = []
    for byte in data:
        if 32 <= byte < 127:
            current.append(chr(byte))
        else:
            if len(current) >= minimum:
                out.append("".join(current))
            current = []
    if len(current) >= minimum:
        out.append("".join(current))
    return "\n".join(out) + ("\n" if out else "")


def obfuscate_js(source: str, name: str) -> str:
    compact = []
    for line in source.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        compact.append(stripped)
    body = " ".join(compact)
    hexed = body.encode("utf-8").hex()
    return (
        f"// tier1 obfuscated {name}; not virtualized\n"
        f"const _0x = '{hexed}';\n"
        "function _d(h){let s='';for(let i=0;i<h.length;i+=2)"
        "s+=String.fromCharCode(parseInt(h.substr(i,2),16));return s;}\n"
        "module.exports.source = _d(_0x);\n"
    )


def parsed_args(guess_input: Any, arg_order: list[str]) -> dict[str, int] | None:
    if not isinstance(guess_input, dict) or not guess_input:
        return None
    parsed: dict[str, int] = {}
    for name in arg_order:
        if name not in guess_input:
            return None
        value = as_int(guess_input[name])
        if value is None:
            return None
        parsed[name] = value
    return parsed


def magic_scores(guessed: list[Any], truth: list[Any]) -> dict[str, float]:
    guessed_set = {normalize_const(v) for v in guessed}
    truth_set = {normalize_const(v) for v in truth}
    if not truth_set:
        recall = 1.0
    else:
        recall = len(guessed_set & truth_set) / len(truth_set)
    if not guessed_set:
        precision = 1.0 if not truth_set else 0.0
    else:
        precision = len(guessed_set & truth_set) / len(guessed_set)
    if precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2.0 * precision * recall / (precision + recall)
    fp = len(guessed_set - truth_set)
    fn = len(truth_set - guessed_set)
    return {
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "false_positives": float(fp),
        "false_negatives": float(fn),
    }
