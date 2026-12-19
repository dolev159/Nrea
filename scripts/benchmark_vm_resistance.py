#!/usr/bin/env python3
"""Measure static-analysis and entropy resistance of real `.nreavm` modules.

Every number written by this script is MEASURED from compiled modules produced
by the local `nrea` binary. The script does not model or invent results.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE = ROOT / "fixtures" / "sample-game" / "logic" / "license.nrea"


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, check=False, text=True, capture_output=True)


def find_nrea(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    release = ROOT / "target" / "release" / "nrea"
    debug = ROOT / "target" / "debug" / "nrea"
    if release.is_file():
        return release
    if debug.is_file():
        return debug
    raise SystemExit("nrea binary not found; build with cargo build --release -p nrea-cli")


def shannon_bits_per_byte(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def parse_module(blob: bytes) -> dict:
    if blob[:8] != b"NREAVM1\n":
        raise ValueError("not an NREA VM module")
    env_len = int.from_bytes(blob[106:110], "little")
    env_start = 110
    env_end = env_start + env_len
    if env_end + 64 != len(blob):
        raise ValueError("module length mismatch")
    wrap = blob[10:42]
    wrapped = blob[42:74]
    aes_key = bytes(a ^ b for a, b in zip(wrapped, wrap))
    envelope = json.loads(blob[env_start:env_end].decode("utf-8"))
    nonce = bytes.fromhex(envelope["nonce"])
    ciphertext = bytes.fromhex(envelope["ciphertext"])
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise SystemExit("python package 'cryptography' is required for AES-GCM open") from exc
    plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, b"nrea-vm-module/v1")
    payload = json.loads(plaintext.decode("utf-8"))
    opcode_map = bytes.fromhex(payload["opcode_map_hex"])
    return {
        "header": blob[:110],
        "envelope": blob[env_start:env_end],
        "ciphertext": ciphertext,
        "tag": ciphertext[-16:],
        "signature": blob[env_end:],
        "payload": payload,
        "encode": opcode_map[:256],
        "entropy": shannon_bits_per_byte(ciphertext),
        "blob": blob,
    }


def compile_module(nrea: Path, source: Path, output: Path, sign_key: Path) -> None:
    proc = run(
        [
            str(nrea),
            "--no-config",
            "vm",
            "compile",
            str(source),
            "--output",
            str(output),
            "--sign-key",
            str(sign_key),
        ]
    )
    if proc.returncode != 0:
        raise SystemExit(f"vm compile failed:\n{proc.stdout}\n{proc.stderr}")


def try_open(nrea: Path, module: Path, public_key: Path) -> bool:
    proc = run(
        [
            str(nrea),
            "--no-config",
            "vm",
            "inspect",
            str(module),
            "--public-key",
            str(public_key),
        ]
    )
    return proc.returncode == 0


def _strings_tokens(data: bytes, minimum: int = 4) -> set[bytes]:
    tokens = set()
    current = bytearray()
    for b in data:
        if 32 <= b < 127:
            current.append(b)
        else:
            if len(current) >= minimum:
                tokens.add(bytes(current))
            current = bytearray()
    if len(current) >= minimum:
        tokens.add(bytes(current))
    return tokens


def strings_command_tokens(path: Path, minimum: int = 4) -> set[bytes]:
    proc = subprocess.run(
        ["strings", "-n", str(minimum), str(path)],
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0:
        return _strings_tokens(path.read_bytes(), minimum)
    return {line for line in proc.stdout.splitlines() if line}


def needles_from_source(source: Path) -> tuple[list[bytes], list[int]]:
    text = source.read_text(encoding="utf-8")
    ascii_needles = []
    for match in re.findall(r'"([^"]+)"', text):
        ascii_needles.append(match.encode("utf-8"))
    for match in re.findall(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", text):
        ascii_needles.append(match.encode("ascii"))
    for match in re.findall(r"\bconst\s+([A-Za-z_][A-Za-z0-9_]*)", text):
        ascii_needles.append(match.encode("ascii"))
    numbers = sorted({int(n) for n in re.findall(r"\b\d+\b", text)})
    # Keep unique ASCII needles and drop empty strings.
    uniq = []
    seen = set()
    for needle in ascii_needles:
        if needle and needle not in seen:
            seen.add(needle)
            uniq.append(needle)
    return uniq, numbers


def ciphertext_tag_index(blob: bytes) -> int:
    env_len = int.from_bytes(blob[106:110], "little")
    env_start = 110
    envelope = blob[env_start : env_start + env_len]
    marker = b'"ciphertext":"'
    at = envelope.find(marker)
    if at < 0:
        return env_start + max(8, env_len // 2)
    hex_start = env_start + at + len(marker)
    hex_end = blob.find(b'"', hex_start)
    # Last 32 hex chars are the 16-byte GCM tag.
    return max(hex_start, hex_end - 16)


def mutate(blob: bytes, index: int) -> bytes:
    data = bytearray(blob)
    data[index] ^= 0x01
    return bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", help="path to the nrea binary")
    parser.add_argument("--source", default=str(DEFAULT_SOURCE))
    parser.add_argument("--builds", type=int, default=100)
    parser.add_argument(
        "--report",
        default=str(ROOT / "benchmarks" / "vm-resistance.md"),
    )
    parser.add_argument(
        "--json",
        default=str(ROOT / "benchmarks" / "results" / "vm-resistance.json"),
    )
    args = parser.parse_args()
    nrea = find_nrea(args.nrea)
    source = Path(args.source)
    builds = args.builds
    if builds < 2:
        raise SystemExit("--builds must be at least 2")

    work = Path(tempfile.mkdtemp(prefix="nrea-vm-resist-"))
    try:
        key = work / "private.json"
        public = work / "public.json"
        keygen = run(
            [
                str(nrea),
                "--no-config",
                "keygen",
                "--out",
                str(key),
                "--public-out",
                str(public),
            ]
        )
        if keygen.returncode != 0:
            raise SystemExit(keygen.stderr)

        ascii_needles, numeric_constants = needles_from_source(source)
        parsed = []
        encode_tables = []
        leak_hits = []
        for i in range(builds):
            out = work / f"build-{i:03d}.nreavm"
            compile_module(nrea, source, out, key)
            blob = out.read_bytes()
            info = parse_module(blob)
            parsed.append(info)
            encode_tables.append(info["encode"])
            tokens = strings_command_tokens(out, 3)
            tokens |= _strings_tokens(blob, 3)
            for needle in ascii_needles:
                if needle in blob or needle in info["ciphertext"] or needle in tokens:
                    leak_hits.append(
                        {
                            "build": i,
                            "needle": needle.decode("latin1"),
                            "where": "ascii",
                        }
                    )
            for value in numeric_constants:
                decimal = str(value).encode("ascii")
                # Single-digit literals are not leak needles: isolated digit bytes
                # occur in sealed random modules and are not source recovery.
                if len(decimal) < 2:
                    continue
                if decimal in tokens or decimal in blob:
                    # Hex-encoded ciphertext can contain short digit sequences.
                    # Count a hit only when `strings` recovered the decimal as its
                    # own token, or when the decimal appears outside the envelope.
                    env_len = int.from_bytes(blob[106:110], "little")
                    outside = blob[:110] + blob[110 + env_len :]
                    if decimal in tokens or decimal in outside:
                        leak_hits.append(
                            {
                                "build": i,
                                "needle": str(value),
                                "where": "strings-token",
                            }
                        )

        unique_maps = len({table for table in encode_tables})
        op_count = 50
        fixed = []
        for canon in range(1, op_count):
            wires = {table[canon] for table in encode_tables}
            if len(wires) == 1:
                fixed.append(canon)
        fixed_predictability = (len(fixed) / (op_count - 1)) * 100.0

        entropies = [item["entropy"] for item in parsed]
        entropy_min = min(entropies)
        entropy_max = max(entropies)
        entropy_mean = sum(entropies) / len(entropies)

        # Tamper one representative module in four regions.
        sample_path = work / "sample.nreavm"
        compile_module(nrea, source, sample_path, key)
        sample = sample_path.read_bytes()
        info = parse_module(sample)
        env_len = int.from_bytes(sample[106:110], "little")
        env_start = 110
        env_end = env_start + env_len
        regions = {
            "header": 12,
            "ciphertext": env_start + max(8, env_len // 2),
            "auth_tag": ciphertext_tag_index(sample),
            "signature": len(sample) - 1,
        }
        tamper = {}
        rejected = 0
        for name, index in regions.items():
            mutated = work / f"tamper-{name}.nreavm"
            mutated.write_bytes(mutate(sample, index))
            ok = try_open(nrea, mutated, public)
            tamper[name] = {
                "index": index,
                "rejected": (not ok),
            }
            if not ok:
                rejected += 1
        tamper_rate = (rejected / len(regions)) * 100.0

        version = run([str(nrea), "--version"]).stdout.strip()
        summary = {
            "label": "MEASURED",
            "tool": version,
            "source": str(source.relative_to(ROOT)) if source.is_relative_to(ROOT) else str(source),
            "builds": builds,
            "unique_opcode_maps": unique_maps,
            "fixed_opcode_predictability_percent": round(fixed_predictability, 4),
            "fixed_canonical_opcodes": fixed,
            "entropy_bits_per_byte": {
                "min": round(entropy_min, 4),
                "max": round(entropy_max, 4),
                "mean": round(entropy_mean, 4),
            },
            "plaintext_leak_hits": leak_hits,
            "plaintext_leak_count": len(leak_hits),
            "tamper": tamper,
            "tamper_rejection_percent": tamper_rate,
            "needles": [n.decode("latin1") for n in ascii_needles],
            "numeric_constants": numeric_constants,
            "leak_scan_note": (
                "Needles are taken from the source module: string literals, function "
                "names, const names, and integer constants. ASCII needles are searched "
                "in module bytes, decoded ciphertext, and `strings` output. Decimal "
                "constants with two or more digits are counted when `strings` recovers "
                "them as their own token or they appear outside the hex envelope. "
                "Single-digit literals are listed but not treated as leak needles, "
                "because isolated digit bytes occur in sealed random modules."
            ),
        }

        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

        report = Path(args.report)
        lines = [
            "# VM static-analysis and entropy resistance",
            "",
            "All numbers below are **MEASURED** by `scripts/benchmark_vm_resistance.py`",
            f"against real `.nreavm` modules compiled by `{version}`.",
            "",
            f"- Source module: `{summary['source']}`",
            f"- Independent builds: **{builds}**",
            f"- Unique opcode wire maps: **{unique_maps} / {builds}**",
            f"- Fixed-opcode predictability: **{fixed_predictability:.2f}%** "
            "(share of canonical opcodes whose wire byte was identical in every build)",
            f"- Encrypted payload Shannon entropy: min **{entropy_min:.4f}**, "
            f"mean **{entropy_mean:.4f}**, max **{entropy_max:.4f}** bits/byte",
            f"- Plaintext constant/string leakage hits: **{len(leak_hits)}** "
            f"(ASCII needles: {', '.join(n.decode() for n in ascii_needles)}; "
            f"numeric constants: {', '.join(str(v) for v in numeric_constants)})",
            f"- Leak scan note: {summary['leak_scan_note']}",
            f"- 1-byte mutation rejection: **{tamper_rate:.0f}%** "
            f"({rejected}/{len(regions)} regions: header, ciphertext, auth tag, Ed25519 signature)",
            "",
            "## Tamper regions",
            "",
            "| Region | Byte index | Rejected |",
            "|---|---:|---|",
        ]
        for name, row in tamper.items():
            lines.append(
                f"| {name} | {row['index']} | {'yes' if row['rejected'] else 'NO'} |"
            )
        lines += [
            "",
            "## Honest limits",
            "",
            "- Opcode maps and payloads are randomized per build; this raises static recovery cost.",
            "- A client-side interpreter can still be studied by a determined analyst.",
            "- These measurements do not claim that virtualized logic is impossible to reverse.",
            "- Blind LLM reconstruction of VM builds is a separate evaluation "
            "(`benchmarks/llm-re-resistance.md`) and is not included in the numbers above.",
            "",
            f"Raw summary: `{json_path.relative_to(ROOT).as_posix()}`",
            "",
        ]
        report.write_text("\n".join(lines), encoding="utf-8")
        print(report.read_text(encoding="utf-8"))
        if unique_maps != builds or fixed_predictability != 0.0 or leak_hits or tamper_rate != 100.0:
            return 1
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
