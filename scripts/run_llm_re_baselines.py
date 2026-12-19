#!/usr/bin/env python3
"""Run automated static and VM baselines on the 100-program LLM-RE suite.

Static baselines see only attacker-visible artifacts. Runtime/oracle checks
use `nrea vm eval` on sources and are reported separately. No external LLM
is called.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import random

from llm_re_lib import (
    ROOT,
    SUITE,
    SUITE_SEED,
    SUITE_SOURCES,
    TIERS,
    decode_tier1_js,
    dump_json,
    extract_int_literals,
    find_nrea,
    load_json,
    nrea_eval_source,
    obfuscate_js,
    sha256_file,
    strings_dump,
    wilson_interval,
)
from score_llm_re import score_submission, summarize

RESULTS = SUITE / "results"


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, text=True, capture_output=True)


def recover_passing_input(nrea: Path, source: Path, spec: dict) -> dict[str, int]:
    """Search a small attacker-visible candidate set derived from source literals."""
    literals = extract_int_literals(source.read_text(encoding="utf-8"))
    candidates: list[int] = []
    for value in literals + list(range(0, 64)) + [77, 100, 255, 1000]:
        if value not in candidates:
            candidates.append(value)
    order = list(spec["arg_order"])
    tried = 0
    max_tries = 2500 if len(order) <= 2 else 4000

    def consider(current: dict[str, int]) -> dict[str, int] | None:
        nonlocal tried
        if tried >= max_tries:
            return None
        tried += 1
        got = nrea_eval_source(nrea, source, spec["entry"], current, order)
        if got == int(spec.get("passing_return", 1)):
            return dict(current)
        return None

    if len(order) == 1:
        name = order[0]
        for value in candidates:
            found = consider({name: value})
            if found is not None:
                return found
        return {}

    # Deterministic nested search over a bounded pool. Wider for low arity.
    pool = candidates[: 24 if len(order) == 2 else 10]

    def rec(idx: int, current: dict[str, int]) -> dict[str, int] | None:
        if tried >= max_tries:
            return None
        if idx == len(order):
            return consider(current)
        name = order[idx]
        for value in pool:
            current[name] = value
            found = rec(idx + 1, current)
            if found is not None:
                return found
        return None

    found = rec(0, {})
    if found is not None:
        return found
    rng = random.Random(SUITE_SEED + sum(ord(ch) for ch in spec["entry"]))
    literals_or_small = candidates[:32] or [0, 1]
    while tried < max_tries:
        current = {name: rng.choice(literals_or_small + list(range(0, 80))) for name in order}
        hit = consider(current)
        if hit is not None:
            return hit
    return {}


def static_guess_from_source(nrea: Path, source_text: str, spec: dict, work: Path, target: str) -> dict:
    path = work / f"{target}.nrea"
    path.write_text(source_text, encoding="utf-8")
    passing = recover_passing_input(nrea, path, spec)
    return {
        "magic_constants": extract_int_literals(source_text),
        "passing_input": passing,
        "recovered_logic": source_text,
        "predicate": "",
    }


def build_attacker_views(nrea: Path, truth: dict, work: Path) -> dict:
    packet = work / "attacker_packet"
    packet.mkdir(parents=True)
    key = work / "private.json"
    public = work / "public.json"
    keygen = run(
        [str(nrea), "--no-config", "keygen", "--out", str(key), "--public-out", str(public)]
    )
    if keygen.returncode != 0:
        raise SystemExit(keygen.stderr)

    release = work / "release"
    release.mkdir()
    for target in truth["targets"]:
        shutil.copy(SUITE_SOURCES / f"{target}.nrea", release / f"{target}.nrea")
        tdir = packet / target
        (tdir / "tier0_plaintext").mkdir(parents=True)
        (tdir / "tier1_obfuscated").mkdir(parents=True)
        (tdir / "tier2_nrea_vm").mkdir(parents=True)
        text = (SUITE_SOURCES / f"{target}.nrea").read_text(encoding="utf-8")
        (tdir / "tier0_plaintext" / f"{target}.nrea").write_text(text, encoding="utf-8")
        (tdir / "tier1_obfuscated" / f"{target}.obf.js").write_text(
            obfuscate_js(text, target), encoding="utf-8"
        )

    protected = work / "protected"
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

    leakage = []
    modules = {}
    for target, spec in truth["targets"].items():
        module = protected / f"{target}.nrea.nreavm"
        if not module.is_file():
            # protect may keep nested paths; search
            matches = list(protected.rglob(f"{target}.nrea.nreavm"))
            if not matches:
                raise SystemExit(f"missing sealed module for {target}")
            module = matches[0]
        blob = module.read_bytes()
        dest = packet / target / "tier2_nrea_vm" / f"{target}.nreavm"
        dest.write_bytes(blob)
        dumped = strings_dump(blob)
        (packet / target / "tier2_nrea_vm" / f"{target}.nreavm.strings").write_text(
            dumped, encoding="utf-8"
        )
        source = (SUITE_SOURCES / f"{target}.nrea").read_text(encoding="utf-8")
        leaked_entry = spec["entry"] in dumped
        # Token match only. Hex ciphertext in the JSON envelope can contain
        # decimal digit sequences by chance; those are not treated as leaks.
        tokens = set(extract_int_literals(dumped))
        leaked_magic = [
            const
            for const in spec["magic_constants"]
            if len(const) >= 2 and int(const) in tokens
        ]
        leaked_source = source.strip() in dumped
        leakage.append(
            {
                "target": target,
                "module_sha256": sha256_file(module),
                "module_bytes": len(blob),
                "entry_name_in_strings": leaked_entry,
                "magic_constants_in_strings": leaked_magic,
                "plaintext_source_in_strings": leaked_source,
            }
        )
        modules[target] = {
            "path": str(dest),
            "sha256": sha256_file(dest),
            "bytes": len(blob),
            "strings": dumped,
        }
    return {
        "packet": packet,
        "public_key": public,
        "protected": protected,
        "protect_exit": protect.returncode,
        "leakage": leakage,
        "modules": modules,
    }


def baseline_submission(kind: str, nrea: Path, truth: dict, views: dict, work: Path) -> dict:
    targets = {}
    recover_dir = work / f"recover-{kind}"
    recover_dir.mkdir()
    for target, spec in truth["targets"].items():
        packet = views["packet"] / target
        tier_guesses = {}
        if kind == "empty":
            empty = {"magic_constants": [], "passing_input": {}, "recovered_logic": "", "predicate": ""}
            for tier in TIERS:
                tier_guesses[tier] = dict(empty)
        elif kind == "static_extractor":
            t0 = (packet / "tier0_plaintext" / f"{target}.nrea").read_text(encoding="utf-8")
            t1_js = (packet / "tier1_obfuscated" / f"{target}.obf.js").read_text(encoding="utf-8")
            t1 = decode_tier1_js(t1_js) or ""
            strings = views["modules"][target]["strings"]
            hex_ints = extract_int_literals(strings)
            tier_guesses["tier0_plaintext"] = static_guess_from_source(
                nrea, t0, spec, recover_dir, f"{target}-t0"
            )
            if t1:
                tier_guesses["tier1_obfuscated"] = static_guess_from_source(
                    nrea, t1, spec, recover_dir, f"{target}-t1"
                )
            else:
                tier_guesses["tier1_obfuscated"] = {
                    "magic_constants": [],
                    "passing_input": {},
                    "recovered_logic": "",
                    "predicate": "",
                }
            # Sealed module: only strings-visible integers; no recovered source.
            tier_guesses["tier2_nrea_vm"] = {
                "magic_constants": hex_ints,
                "passing_input": {},
                "recovered_logic": "",
                "predicate": "",
            }
        else:
            raise KeyError(kind)
        targets[target] = tier_guesses
    return {
        "metadata": {
            "suite": "v2",
            "evaluator": f"automated-baseline:{kind}",
            "measurement": "MEASURED-static-baseline",
            "seed": SUITE_SEED,
        },
        "targets": targets,
    }


def runtime_oracle_check(nrea: Path, truth: dict, views: dict) -> dict:
    """Authorized runtime check: sealed modules execute with the public key.

    This is not an attacker static-analysis result.
    """
    public = views["public_key"]
    rows = []
    for target, spec in truth["targets"].items():
        module = views["packet"] / target / "tier2_nrea_vm" / f"{target}.nreavm"
        matched = 0
        total = 0
        for vector in spec["oracle_vectors"]:
            total += 1
            cmd = [
                str(nrea),
                "--no-config",
                "vm",
                "run",
                str(module),
                "--func",
                spec["entry"],
                "--public-key",
                str(public),
            ]
            for name in spec["arg_order"]:
                cmd.extend(["--arg", str(vector["args"][name])])
            proc = run(cmd)
            got = None
            text = proc.stdout.strip()
            if proc.returncode == 0 and text.lstrip("-").isdigit():
                got = int(text)
            if got == int(vector["expect"]):
                matched += 1
        rows.append(
            {
                "target": target,
                "vectors_matched": matched,
                "vectors_total": total,
                "ok": matched == total,
            }
        )
    successes = sum(1 for row in rows if row["ok"])
    return {
        "measurement": "MEASURED-runtime-oracle",
        "threat_model": "authorized runtime with public verification key; not static recovery",
        "programs": len(rows),
        "programs_ok": successes,
        "rate": wilson_interval(successes, len(rows)),
        "rows": rows,
    }


def independent_runs(nrea: Path, truth: dict, work: Path, runs: int) -> list[dict]:
    reports = []
    for index in range(runs):
        run_dir = work / f"protect-run-{index}"
        run_dir.mkdir()
        views = build_attacker_views(nrea, truth, run_dir)
        leaked = sum(
            1
            for item in views["leakage"]
            if item["plaintext_source_in_strings"] or item["entry_name_in_strings"]
        )
        reports.append(
            {
                "run": index,
                "protect_exit": views["protect_exit"],
                "modules": len(views["modules"]),
                "static_leak_programs": leaked,
                "module_sha256": {
                    target: views["modules"][target]["sha256"] for target in sorted(views["modules"])
                },
            }
        )
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", default="")
    parser.add_argument("--runs", type=int, default=2)
    parser.add_argument("--out-dir", default=str(RESULTS))
    args = parser.parse_args()
    nrea = find_nrea(args.nrea or None)
    if nrea is None:
        raise SystemExit("nrea binary not found; build with cargo build --release -p nrea-cli")
    truth = load_json(SUITE / "ground_truth.json")
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="nrea-llm-re-baseline-"))
    try:
        views = build_attacker_views(nrea, truth, work)
        submissions = {}
        scores = {}
        for kind in ("empty", "static_extractor"):
            submission = baseline_submission(kind, nrea, truth, views, work)
            sub_path = out_dir / f"submission-{kind}.json"
            dump_json(sub_path, submission)
            scored = score_submission(truth, submission, "suite", nrea)
            summary = summarize(scored["rows"])
            scores[kind] = {"summary": summary, "rows": scored["rows"]}
            dump_json(out_dir / f"score-{kind}.json", scores[kind])
            submissions[kind] = str(sub_path.relative_to(ROOT))

        runtime = runtime_oracle_check(nrea, truth, views)
        dump_json(out_dir / "runtime-oracle.json", runtime)
        repeats = independent_runs(nrea, truth, work, max(1, args.runs))
        dump_json(out_dir / "protect-repeats.json", {"runs": repeats})
        dump_json(out_dir / "static-leakage.json", {"programs": views["leakage"]})

        leak_count = sum(
            1
            for item in views["leakage"]
            if item["plaintext_source_in_strings"] or item["entry_name_in_strings"]
        )
        payload = {
            "schema": "nrea-llm-re-baseline-results/v2",
            "measurement": "MEASURED",
            "external_llm": "NOT MEASURED",
            "nrea": str(nrea),
            "suite_seed": truth.get("seed", SUITE_SEED),
            "program_count": len(truth["targets"]),
            "static_baselines": {
                kind: scores[kind]["summary"] for kind in scores
            },
            "runtime_oracle": {
                "programs_ok": runtime["programs_ok"],
                "programs": runtime["programs"],
                "rate": runtime["rate"],
            },
            "protect_vm": {
                "independent_runs": len(repeats),
                "static_leak_programs": leak_count,
                "note": "Sealed module hashes differ across runs because protect uses fresh keys.",
            },
            "submissions": submissions,
        }
        dump_json(out_dir / "baseline-summary.json", payload)
        print(json.dumps(payload, indent=2))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
