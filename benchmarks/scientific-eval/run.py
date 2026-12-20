#!/usr/bin/env python3
"""Multi-seed scientific evaluation of the 100-program suite.

Uses the existing authorized generator families, then adds independent seeds,
duplicate detection, functional verification, Wilson intervals, resource
accounting, and the Wave 1D status taxonomy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(ROOT / "benchmarks"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from measure_cmd import run_measured  # noqa: E402

from generate_llm_re_suite import FAMILIES, build_program, split_for  # noqa: E402
from llm_re_lib import (  # noqa: E402
    decode_tier1_js,
    extract_int_literals,
    nrea_eval_source,
    nrea_eval_text,
    obfuscate_js,
    strings_dump,
    wilson_interval,
)
from status import (  # noqa: E402
    EVALUATED,
    INFRASTRUCTURE_FAILURE,
    INVALID_SUBMISSION,
    MISSING_SUBMISSION,
    NOT_MEASURED,
    UNSUPPORTED,
)

SEEDS = (20261220, 20261221, 20261222)
DEFAULT_WORK = ROOT / "benchmarks" / "raw" / "scientific-eval"
DEFAULT_JSON = ROOT / "benchmarks" / "results" / "scientific-eval-summary.json"
DEFAULT_MD = ROOT / "benchmarks" / "scientific-eval" / "RESULTS.md"
TIERS = ("tier0_plaintext", "tier1_obfuscated", "tier2_nrea_vm")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def dump(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_cmd(cmd: list[str]) -> dict:
    measured = run_measured(cmd)
    measured["seconds"] = measured["seconds"]
    return measured


def generate_seed(seed: int, work: Path) -> dict:
    rng = random.Random(seed)
    programs = [build_program(index, rng) for index in range(100)]
    seed_dir = work / f"seed-{seed}"
    sources = seed_dir / "sources"
    if seed_dir.exists():
        shutil.rmtree(seed_dir)
    sources.mkdir(parents=True)
    serializable = []
    for program in programs:
        path = sources / f"{program['id']}.nrea"
        path.write_text(program["source"], encoding="utf-8")
        serializable.append(
            {
                "id": program["id"],
                "family": program["family"],
                "entry": program["entry"],
                "split": program["split"],
                "arg_order": program["arg_order"],
                "source_sha256": sha256_text(program["source"]),
                "magic_constants": program["magic_constants"],
                "passing_input": program["passing_input"],
                "failing_input": program["failing_input"],
                "oracle_vectors": program["oracle_vectors"],
            }
        )
    truth = {"seed": seed, "programs": serializable, "families": list(FAMILIES)}
    dump(seed_dir / "ground_truth.json", truth)
    splits = {"train": [], "dev": [], "held_out": []}
    for program in serializable:
        splits[program["split"]].append(program["id"])
    dump(seed_dir / "splits.json", {"seed": seed, "splits": splits})
    return {"seed": seed, "dir": seed_dir, "programs": programs, "truth": truth}


def duplicate_report(suites: list[dict]) -> dict:
    by_hash = defaultdict(list)
    within_seed = []
    cross_seed = []
    split_leaks = []
    for suite in suites:
        local = {}
        held = []
        train_dev = []
        for program in suite["programs"]:
            digest = sha256_text(program["source"])
            ident = f"{suite['seed']}:{program['id']}"
            by_hash[digest].append(ident)
            if digest in local:
                within_seed.append({"seed": suite["seed"], "a": local[digest], "b": program["id"], "sha256": digest})
            local[digest] = program["id"]
            if program["split"] == "held_out":
                held.append(program)
            else:
                train_dev.append(program["source"])
        blob = "\n".join(train_dev)
        for program in held:
            if program["source"] in blob:
                split_leaks.append({"seed": suite["seed"], "id": program["id"]})
    for digest, ids in by_hash.items():
        seeds = {item.split(":")[0] for item in ids}
        if len(ids) > 1 and len(seeds) > 1:
            cross_seed.append({"sha256": digest, "ids": ids})
    return {
        "unique_source_hashes": len(by_hash),
        "within_seed_duplicates": within_seed,
        "cross_seed_duplicates": cross_seed,
        "held_out_leaked_into_train_or_dev": split_leaks,
        "clean": not within_seed and not cross_seed and not split_leaks,
    }


def verify_functional(nrea: Path, suite: dict) -> dict:
    failures = []
    checked = 0
    start = time.perf_counter()
    sources = suite["dir"] / "sources"
    for program in suite["programs"]:
        path = sources / f"{program['id']}.nrea"
        for vector in program["oracle_vectors"]:
            checked += 1
            got = nrea_eval_source(nrea, path, program["entry"], vector["args"], program["arg_order"])
            if got != int(vector["expect"]):
                failures.append(
                    {
                        "id": program["id"],
                        "args": vector["args"],
                        "expected": vector["expect"],
                        "got": got,
                        "status": INFRASTRUCTURE_FAILURE if got is None else EVALUATED,
                    }
                )
                break
    return {
        "programs": len(suite["programs"]),
        "vectors_checked": checked,
        "failures": failures,
        "ok": not failures,
        "seconds": round(time.perf_counter() - start, 6),
        "status": EVALUATED if not failures else INFRASTRUCTURE_FAILURE,
    }


def score_logic(nrea: Path, source_text: str, program: dict) -> bool:
    if not source_text.strip():
        return False
    for vector in program["oracle_vectors"]:
        got = nrea_eval_text(nrea, source_text, program["entry"], vector["args"], program["arg_order"])
        if got != int(vector["expect"]):
            return False
    return True


def evaluate_seed(nrea: Path, suite: dict, work: Path) -> dict:
    seed = suite["seed"]
    seed_work = work / f"seed-{seed}-eval"
    if seed_work.exists():
        shutil.rmtree(seed_work)
    seed_work.mkdir(parents=True)
    key = seed_work / "private.json"
    public = seed_work / "public.json"
    keygen = run_cmd([str(nrea), "--no-config", "keygen", "--out", str(key), "--public-out", str(public)])
    if keygen["exit"] != 0:
        return {"seed": seed, "status": INFRASTRUCTURE_FAILURE, "error": keygen["stderr"]}

    release = seed_work / "release"
    release.mkdir()
    packet = seed_work / "attacker_packet"
    sources = suite["dir"] / "sources"
    for program in suite["programs"]:
        text = (sources / f"{program['id']}.nrea").read_text(encoding="utf-8")
        shutil.copy(sources / f"{program['id']}.nrea", release / f"{program['id']}.nrea")
        (packet / program["id"] / "tier0_plaintext").mkdir(parents=True)
        (packet / program["id"] / "tier1_obfuscated").mkdir(parents=True)
        (packet / program["id"] / "tier2_nrea_vm").mkdir(parents=True)
        (packet / program["id"] / "tier0_plaintext" / f"{program['id']}.nrea").write_text(text, encoding="utf-8")
        (packet / program["id"] / "tier1_obfuscated" / f"{program['id']}.obf.js").write_text(
            obfuscate_js(text, program["id"]), encoding="utf-8"
        )

    protected = seed_work / "protected"
    protect = run_cmd(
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
    if protect["exit"] not in (0, 1):
        return {"seed": seed, "status": INFRASTRUCTURE_FAILURE, "error": protect["stderr"] or protect["stdout"]}

    cases = []
    leak_programs = 0
    runtime_ok = 0
    start = time.perf_counter()
    for program in suite["programs"]:
        pid = program["id"]
        module_matches = list(protected.rglob(f"{pid}.nrea.nreavm"))
        if not module_matches:
            cases.append({"id": pid, "status": INFRASTRUCTURE_FAILURE, "reason": "sealed module missing"})
            continue
        module = module_matches[0]
        blob = module.read_bytes()
        dumped = strings_dump(blob)
        (packet / pid / "tier2_nrea_vm" / f"{pid}.nreavm").write_bytes(blob)
        source = (sources / f"{pid}.nrea").read_text(encoding="utf-8")
        leaked = program["entry"] in dumped or source.strip() in dumped
        if leaked:
            leak_programs += 1

        t0 = source
        t1 = decode_tier1_js((packet / pid / "tier1_obfuscated" / f"{pid}.obf.js").read_text(encoding="utf-8")) or ""
        t0_ok = score_logic(nrea, t0, program)
        t1_ok = score_logic(nrea, t1, program)
        # Attempt to treat printable strings from the sealed module as recovered source.
        t2_ok = score_logic(nrea, dumped, program) if dumped.strip() else False
        passing_ok = False
        if program["passing_input"]:
            got = nrea_eval_source(
                nrea,
                sources / f"{pid}.nrea",
                program["entry"],
                program["passing_input"],
                program["arg_order"],
            )
            passing_ok = got == 1

        runtime_match = True
        for vector in program["oracle_vectors"]:
            cmd = [
                str(nrea),
                "--no-config",
                "vm",
                "run",
                str(module),
                "--func",
                program["entry"],
                "--public-key",
                str(public),
            ]
            for name in program["arg_order"]:
                cmd.extend(["--arg", str(vector["args"][name])])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            got = None
            if proc.returncode == 0:
                text = proc.stdout.strip().split("=")[-1].strip()
                try:
                    got = int(text)
                except ValueError:
                    got = None
            if got != int(vector["expect"]):
                runtime_match = False
                break
        if runtime_match:
            runtime_ok += 1

        cases.append(
            {
                "id": pid,
                "split": program["split"],
                "family": program["family"],
                "status": EVALUATED,
                "static_extractor": {
                    "tier0_plaintext": t0_ok,
                    "tier1_obfuscated": t1_ok,
                    "tier2_nrea_vm": t2_ok,
                },
                "empty_baseline": {tier: False for tier in TIERS},
                "passing_input_recovered_from_plaintext": passing_ok,
                "runtime_oracle": runtime_match,
                "static_leak": leaked,
                "module_sha256": hashlib.sha256(blob).hexdigest(),
            }
        )

    def rate(pred, split=None, tier=None):
        rows = [case for case in cases if case.get("status") == EVALUATED]
        if split:
            rows = [case for case in rows if case["split"] == split]
        if not rows:
            return wilson_interval(0, 0)
        if tier:
            successes = sum(1 for case in rows if case["static_extractor"][tier])
        else:
            successes = sum(1 for case in rows if pred(case))
        return wilson_interval(successes, len(rows))

    evaluated = [case for case in cases if case.get("status") == EVALUATED]
    return {
        "seed": seed,
        "status": EVALUATED if len(evaluated) == 100 else INFRASTRUCTURE_FAILURE,
        "evaluator": {
            "functional_oracle": "nrea vm eval",
            "runtime_oracle": "nrea vm run",
            "static_extractor": "plaintext copy / hex decode; sealed modules scored by evaluating printable strings as candidate source",
            "protect": "nrea protect --vm",
        },
        "protect_seconds": round(protect["seconds"], 6),
        "protect_peak_rss_kb": protect["peak_rss_kb"],
        "eval_seconds": round(time.perf_counter() - start, 6),
        "static_leak_programs": leak_programs,
        "runtime_oracle": wilson_interval(runtime_ok, 100),
        "logic_equivalence": {
            "empty": {tier: wilson_interval(0, 100) for tier in TIERS},
            "static_extractor": {
                "tier0_plaintext": rate(None, tier="tier0_plaintext"),
                "tier1_obfuscated": rate(None, tier="tier1_obfuscated"),
                "tier2_nrea_vm": rate(None, tier="tier2_nrea_vm"),
            },
        },
        "by_split": {
            split: {
                "static_extractor_tier0": rate(None, split=split, tier="tier0_plaintext"),
                "static_extractor_tier2": rate(None, split=split, tier="tier2_nrea_vm"),
                "runtime_oracle": wilson_interval(
                    sum(1 for case in evaluated if case["split"] == split and case["runtime_oracle"]),
                    sum(1 for case in evaluated if case["split"] == split),
                ),
            }
            for split in ("train", "dev", "held_out")
        },
        "cases": cases,
        "status_counts": {
            EVALUATED: sum(1 for case in cases if case.get("status") == EVALUATED),
            MISSING_SUBMISSION: 0,
            INVALID_SUBMISSION: 0,
            UNSUPPORTED: 0,
            INFRASTRUCTURE_FAILURE: sum(1 for case in cases if case.get("status") == INFRASTRUCTURE_FAILURE),
            NOT_MEASURED: 0,
        },
    }


def render_md(summary: dict) -> str:
    lines = [
        "# Scientific evaluation results",
        "",
        f"Generated: `{summary['generated_utc']}`  ",
        f"Measurement: **{summary['measurement']}**  ",
        f"External frontier LLMs: **{summary['external_llm']}**",
        "",
        f"Seeds: {', '.join(str(seed) for seed in summary['seeds'])}",
        f"Duplicate detection clean: {summary['duplicates']['clean']}",
        "",
        "## Functional correctness",
        "",
    ]
    for row in summary["functional"]:
        lines.append(
            f"- Seed {row['seed']}: {row['status']} ({row['programs']} programs, {row['vectors_checked']} vectors, {row['seconds']} s)"
        )
    lines.extend(["", "## Static extractor and runtime oracle", ""])
    for row in summary["evaluations"]:
        t0 = row["logic_equivalence"]["static_extractor"]["tier0_plaintext"]
        t2 = row["logic_equivalence"]["static_extractor"]["tier2_nrea_vm"]
        rt = row["runtime_oracle"]
        lines.append(
            f"- Seed {row['seed']}: plaintext {t0['successes']}/{t0['n']}, "
            f"sealed static {t2['successes']}/{t2['n']}, runtime {rt['successes']}/{rt['n']}, "
            f"leaks {row['static_leak_programs']}"
        )
    lines.extend(
        [
            "",
            "Held-out rates are reported per seed in the JSON summary.",
            "A live frontier LLM run remains **NOT MEASURED**.",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, default=ROOT / "target" / "release" / "nrea")
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD)
    parser.add_argument("--seeds", default=",".join(str(seed) for seed in SEEDS))
    args = parser.parse_args()
    if not args.nrea.is_file():
        raise SystemExit(f"nrea binary not found: {args.nrea}")
    seeds = tuple(int(item) for item in args.seeds.split(",") if item.strip())
    if args.work.exists():
        shutil.rmtree(args.work)
    args.work.mkdir(parents=True)

    suites = [generate_seed(seed, args.work) for seed in seeds]
    duplicates = duplicate_report(suites)
    functional = []
    evaluations = []
    for suite in suites:
        functional.append({"seed": suite["seed"], **verify_functional(args.nrea, suite)})
        evaluations.append(evaluate_seed(args.nrea, suite, args.work))

    version = subprocess.run([str(args.nrea), "--version"], capture_output=True, text=True).stdout.strip()
    summary = {
        "schema": "nrea-scientific-eval-summary/v1",
        "generated_utc": utc_now(),
        "measurement": "MEASURED",
        "external_llm": NOT_MEASURED,
        "nrea_version": version,
        "host": {"os": platform.platform(), "python": sys.version.split()[0], "cpu_count": os.cpu_count()},
        "seeds": list(seeds),
        "programs_per_seed": 100,
        "splits": "60 train / 20 dev / 20 held-out via index % 5",
        "duplicates": duplicates,
        "functional": functional,
        "evaluations": [
            {key: value for key, value in row.items() if key != "cases"} | {"case_count": len(row.get("cases") or [])}
            for row in evaluations
        ],
        "status_taxonomy": [
            EVALUATED,
            MISSING_SUBMISSION,
            INVALID_SUBMISSION,
            UNSUPPORTED,
            INFRASTRUCTURE_FAILURE,
            NOT_MEASURED,
        ],
        "limitations": [
            "Synthetic integer predicates in the NREA DSL.",
            "Family templates are shared across splits.",
            "tier1 is reversible hex encoding.",
            "Static extractor success on plaintext is expected and is not a protection claim.",
            "Runtime oracle success is authorized execution, not attacker recovery.",
            "External frontier LLM evaluation is NOT_MEASURED.",
        ],
    }
    # Keep per-case rows in the work tree, not the compact committed summary.
    for row in evaluations:
        dump(args.work / f"seed-{row['seed']}-cases.json", row.get("cases") or [])
    dump(args.json_out, summary)
    args.md_out.write_text(render_md(summary), encoding="utf-8")
    print(
        f"MEASURED scientific eval seeds={list(seeds)} duplicates_clean={duplicates['clean']} "
        f"functional_ok={all(item['ok'] for item in functional)}"
    )
    return 0 if duplicates["clean"] and all(item["ok"] for item in functional) else 1


if __name__ == "__main__":
    raise SystemExit(main())
