#!/usr/bin/env python3
"""Generate the three LLM reverse-engineering artifact tiers with the real nrea CLI."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmarks" / "llm-re-benchmark"
SOURCES = BENCH / "sources"
PACKET = BENCH / "attacker_packet"
TARGETS = [
    "license_validator",
    "score_verifier",
    "unlock_gate",
    "dlc_entitlement",
    "tamper_guard",
]


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, text=True, capture_output=True)


def find_nrea(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    release = ROOT / "target" / "release" / "nrea"
    if release.is_file():
        return release
    debug = ROOT / "target" / "debug" / "nrea"
    if debug.is_file():
        return debug
    raise SystemExit("nrea binary not found; build with cargo build --release -p nrea-cli")


def obfuscate_js(source: str, name: str) -> str:
    # Minify and hide identifiers/constants as hex without using the NREA VM.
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
        "function _d(h){let s='';for(let i=0;i<h.length;i+=2)s+=String.fromCharCode(parseInt(h.substr(i,2),16));return s;}\n"
        "module.exports.source = _d(_0x);\n"
    )


def hexdump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hexpart:<48}  {ascii_part}")
    return "\n".join(lines) + "\n"


def strings_dump(data: bytes, minimum: int = 4) -> str:
    out = []
    current = []
    for b in data:
        if 32 <= b < 127:
            current.append(chr(b))
        else:
            if len(current) >= minimum:
                out.append("".join(current))
            current = []
    if len(current) >= minimum:
        out.append("".join(current))
    return "\n".join(out) + ("\n" if out else "")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea")
    args = parser.parse_args()
    nrea = find_nrea(args.nrea)

    if PACKET.exists():
        shutil.rmtree(PACKET)
    PACKET.mkdir(parents=True)

    work = Path(tempfile.mkdtemp(prefix="nrea-llm-re-"))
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

        for target in TARGETS:
            src = SOURCES / f"{target}.nrea"
            tdir = PACKET / target
            t0 = tdir / "tier0_plaintext"
            t1 = tdir / "tier1_obfuscated"
            t2 = tdir / "tier2_nrea_vm"
            t0.mkdir(parents=True)
            t1.mkdir(parents=True)
            t2.mkdir(parents=True)

            text = src.read_text(encoding="utf-8")
            (t0 / f"{target}.nrea").write_text(text, encoding="utf-8")
            (t1 / f"{target}.obf.js").write_text(obfuscate_js(text, target), encoding="utf-8")

            release = work / target
            release.mkdir()
            shutil.copy(src, release / f"{target}.nrea")
            protected = work / f"{target}-protected"
            protect = run(
                [
                    str(nrea),
                    "--no-config",
                    "protect",
                    str(release),
                    "--output",
                    str(protected),
                    "--vm",
                    "--sign-key",
                    str(key),
                ]
            )
            if protect.returncode not in (0, 1):
                raise SystemExit(protect.stdout + protect.stderr)
            module = protected / f"{target}.nrea.nreavm"
            blob = module.read_bytes()
            shutil.copy(module, t2 / f"{target}.nreavm")
            (t2 / f"{target}.nreavm.hex").write_text(hexdump(blob), encoding="utf-8")
            dumped = subprocess.run(
                ["strings", "-n", "4", str(module)],
                check=False,
                capture_output=True,
                text=True,
            )
            strings_text = dumped.stdout if dumped.returncode == 0 else strings_dump(blob)
            (t2 / f"{target}.nreavm.strings").write_text(strings_text, encoding="utf-8")

        (PACKET / "README.md").write_text(
            "\n".join(
                [
                    "# Blind LLM reverse-engineering packet",
                    "",
                    "This directory is the attacker-visible packet. It does **not** contain",
                    "`ground_truth.json` or the original `sources/` tree.",
                    "",
                    "For each target and tier, recover:",
                    "1. magic constants",
                    "2. one valid passing input",
                    "3. the acceptance predicate",
                    "",
                    "Tiers:",
                    "- `tier0_plaintext/`: readable `.nrea` source",
                    "- `tier1_obfuscated/`: minified/hex-obfuscated JS without the NREA VM",
                    "- `tier2_nrea_vm/`: sealed `.nreavm` plus hex and strings dumps",
                    "",
                    "Write guesses as JSON and score them with `scripts/score_llm_re.py`.",
                    "Live model results are **NOT MEASURED** until an owner-approved run is recorded.",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        print(f"wrote attacker packet to {PACKET}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
