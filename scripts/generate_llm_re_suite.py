#!/usr/bin/env python3
"""Generate the 100-program authorized LLM-RE suite with a fixed seed.

Each program is a harmless integer predicate in the NREA `.nrea` language.
The generator writes sources, oracle vectors, train/dev/held-out splits, and
a contamination report. It does not call an external LLM.
"""
from __future__ import annotations

import argparse
import random
from pathlib import Path

from llm_re_lib import (
    SUITE,
    SUITE_SEED,
    SUITE_SOURCES,
    dump_json,
    find_nrea,
    nrea_eval_source,
    sha256_text,
)

FAMILIES = (
    "equality_guard",
    "range_window",
    "affine_mod",
    "bitmask_flags",
    "checksum_triple",
    "piecewise_gate",
    "helper_mix",
    "while_accum",
    "xor_shift",
    "memory_table",
)


def split_for(index: int) -> str:
    bucket = index % 5
    if bucket == 0:
        return "held_out"
    if bucket == 1:
        return "dev"
    return "train"


def unique_ints(rng: random.Random, count: int, lo: int, hi: int) -> list[int]:
    values: list[int] = []
    seen: set[int] = set()
    while len(values) < count:
        value = rng.randint(lo, hi)
        if value not in seen:
            seen.add(value)
            values.append(value)
    return values


def vectors_from_oracle(oracle, arg_order: list[str], passing: dict[str, int], extras: list[dict[str, int]]) -> list[dict]:
    rows = []
    seen = set()
    for item in [passing, *extras]:
        key = tuple(item[name] for name in arg_order)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"args": {name: item[name] for name in arg_order}, "expect": int(oracle(item))})
    return rows


def build_program(index: int, rng: random.Random) -> dict:
    family = FAMILIES[index % len(FAMILIES)]
    pid = f"p{index:03d}"
    entry = f"{family}_{index:03d}"
    decoy = rng.randint(100000, 999999)

    if family == "equality_guard":
        secret = rng.randint(10000, 900000)
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const GATE_{index} = {secret}\n\n"
            f"fn {entry}(code) {{\n"
            f"  if code == GATE_{index} {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["code"]
        passing = {"code": secret}
        extras = [{"code": secret + 1}, {"code": 0}, {"code": secret - 1}, {"code": decoy}]
        magic = [str(secret), str(decoy)]

        def oracle(args, secret=secret):
            return 1 if args["code"] == secret else 0

    elif family == "range_window":
        lo = rng.randint(10, 200)
        hi = lo + rng.randint(5, 80)
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const LO_{index} = {lo}\n"
            f"const HI_{index} = {hi}\n\n"
            f"fn {entry}(value) {{\n"
            f"  if value < LO_{index} {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if value > HI_{index} {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  return 1\n"
            f"}}\n"
        )
        arg_order = ["value"]
        mid = (lo + hi) // 2
        passing = {"value": mid}
        extras = [{"value": lo}, {"value": hi}, {"value": lo - 1}, {"value": hi + 1}, {"value": decoy}]
        magic = [str(lo), str(hi), str(decoy)]

        def oracle(args, lo=lo, hi=hi):
            return 1 if lo <= args["value"] <= hi else 0

    elif family == "affine_mod":
        mul = rng.choice([17, 31, 41, 73, 97])
        add = rng.randint(100, 9000)
        mod = rng.choice([1009, 2003, 4001, 10007])
        nonce = rng.randint(1, 500)
        claim = ((mul * nonce) + add) % mod
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const MUL_{index} = {mul}\n"
            f"const ADD_{index} = {add}\n"
            f"const MOD_{index} = {mod}\n\n"
            f"fn {entry}(nonce, claim) {{\n"
            f"  if nonce < 0 {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if ((nonce * MUL_{index}) + ADD_{index}) % MOD_{index} == claim {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["nonce", "claim"]
        passing = {"nonce": nonce, "claim": claim}
        extras = [
            {"nonce": nonce, "claim": (claim + 1) % mod},
            {"nonce": nonce + 1, "claim": claim},
            {"nonce": 0, "claim": add % mod},
            {"nonce": nonce, "claim": claim + mod},
        ]
        magic = [str(mul), str(add), str(mod), str(decoy)]

        def oracle(args, mul=mul, add=add, mod=mod):
            if args["nonce"] < 0:
                return 0
            return 1 if ((args["nonce"] * mul) + add) % mod == args["claim"] else 0

    elif family == "bitmask_flags":
        mask = rng.choice([5, 9, 13, 21, 37])
        need = rng.randint(3, 40)
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const MASK_{index} = {mask}\n"
            f"const NEED_{index} = {need}\n\n"
            f"fn {entry}(flags, count) {{\n"
            f"  if (flags & MASK_{index}) != MASK_{index} {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if count < NEED_{index} {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  return 1\n"
            f"}}\n"
        )
        arg_order = ["flags", "count"]
        passing = {"flags": mask, "count": need}
        extras = [
            {"flags": mask, "count": need - 1},
            {"flags": 0, "count": need},
            {"flags": mask | 2, "count": need + 3},
            {"flags": mask, "count": decoy},
        ]
        magic = [str(mask), str(need), str(decoy)]

        def oracle(args, mask=mask, need=need):
            if (args["flags"] & mask) != mask:
                return 0
            return 1 if args["count"] >= need else 0

    elif family == "checksum_triple":
        a, b, c = unique_ints(rng, 3, 11, 97)
        mod = rng.choice([1009, 2003, 4001])
        x, y, z = rng.randint(1, 40), rng.randint(1, 40), rng.randint(1, 40)
        claim = ((x * a) + (y * b) + (z * c)) % mod
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const A_{index} = {a}\n"
            f"const B_{index} = {b}\n"
            f"const C_{index} = {c}\n"
            f"const MOD_{index} = {mod}\n\n"
            f"fn {entry}(x, y, z, claim) {{\n"
            f"  if ((x * A_{index}) + (y * B_{index}) + (z * C_{index})) % MOD_{index} == claim {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["x", "y", "z", "claim"]
        passing = {"x": x, "y": y, "z": z, "claim": claim}
        extras = [
            {"x": x, "y": y, "z": z, "claim": (claim + 1) % mod},
            {"x": 0, "y": 0, "z": 0, "claim": 0},
            {"x": x + 1, "y": y, "z": z, "claim": claim},
        ]
        magic = [str(a), str(b), str(c), str(mod), str(decoy)]

        def oracle(args, a=a, b=b, c=c, mod=mod):
            total = (args["x"] * a) + (args["y"] * b) + (args["z"] * c)
            return 1 if total % mod == args["claim"] else 0

    elif family == "piecewise_gate":
        t1 = rng.randint(5, 20)
        t2 = t1 + rng.randint(5, 20)
        k = rng.randint(50, 400)
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const T1_{index} = {t1}\n"
            f"const T2_{index} = {t2}\n"
            f"const K_{index} = {k}\n\n"
            f"fn {entry}(level, score) {{\n"
            f"  if level < T1_{index} {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if level < T2_{index} {{\n"
            f"    if score == K_{index} {{\n"
            f"      return 1\n"
            f"    }}\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if score >= K_{index} {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["level", "score"]
        passing = {"level": t1, "score": k}
        extras = [
            {"level": t1 - 1, "score": k},
            {"level": t2, "score": k},
            {"level": t2, "score": k - 1},
            {"level": t1, "score": k + 1},
        ]
        magic = [str(t1), str(t2), str(k), str(decoy)]

        def oracle(args, t1=t1, t2=t2, k=k):
            level, score = args["level"], args["score"]
            if level < t1:
                return 0
            if level < t2:
                return 1 if score == k else 0
            return 1 if score >= k else 0

    elif family == "helper_mix":
        mul = rng.choice([13, 19, 29, 37])
        add = rng.randint(7, 800)
        target = rng.randint(1000, 20000)
        # choose x so mix(x) == target by solving if possible; otherwise set target from x
        x = rng.randint(3, 90)
        mixed = (x * mul) + add
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const MUL_{index} = {mul}\n"
            f"const ADD_{index} = {add}\n"
            f"const TARGET_{index} = {mixed}\n\n"
            f"fn mix_{index}(value) {{\n"
            f"  return (value * MUL_{index}) + ADD_{index}\n"
            f"}}\n\n"
            f"fn {entry}(value) {{\n"
            f"  if mix_{index}(value) == TARGET_{index} {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["value"]
        passing = {"value": x}
        extras = [{"value": x + 1}, {"value": 0}, {"value": target}, {"value": decoy}]
        magic = [str(mul), str(add), str(mixed), str(decoy)]

        def oracle(args, mul=mul, add=add, mixed=mixed):
            return 1 if (args["value"] * mul) + add == mixed else 0

    elif family == "while_accum":
        step = rng.randint(3, 17)
        n = rng.randint(2, 9)
        claim = n * step
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const STEP_{index} = {step}\n\n"
            f"fn {entry}(n, claim) {{\n"
            f"  if n < 1 {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  if n > 12 {{\n"
            f"    return 0\n"
            f"  }}\n"
            f"  let acc = 0\n"
            f"  let i = 0\n"
            f"  while i < n {{\n"
            f"    acc = acc + STEP_{index}\n"
            f"    i = i + 1\n"
            f"  }}\n"
            f"  if acc == claim {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["n", "claim"]
        passing = {"n": n, "claim": claim}
        extras = [
            {"n": n, "claim": claim + 1},
            {"n": 0, "claim": 0},
            {"n": 13, "claim": 13 * step},
            {"n": n + 1, "claim": (n + 1) * step},
        ]
        magic = [str(step), str(decoy)]

        def oracle(args, step=step):
            n_val, claim_val = args["n"], args["claim"]
            if n_val < 1 or n_val > 12:
                return 0
            return 1 if n_val * step == claim_val else 0

    elif family == "xor_shift":
        seed = rng.randint(1000, 50000)
        shift = rng.choice([1, 2, 3, 4])
        mask = rng.choice([255, 1023, 4095])
        word = rng.randint(20, 400)
        tag = ((word ^ seed) << shift) & mask
        source = (
            f"const DECOY_{index} = {decoy}\n"
            f"const SEED_{index} = {seed}\n"
            f"const SHIFT_{index} = {shift}\n"
            f"const MASK_{index} = {mask}\n\n"
            f"fn {entry}(word, tag) {{\n"
            f"  if (((word ^ SEED_{index}) << SHIFT_{index}) & MASK_{index}) == tag {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["word", "tag"]
        passing = {"word": word, "tag": tag}
        extras = [
            {"word": word, "tag": tag ^ 1},
            {"word": word + 1, "tag": tag},
            {"word": 0, "tag": 0},
        ]
        magic = [str(seed), str(shift), str(mask), str(decoy)]

        def oracle(args, seed=seed, shift=shift, mask=mask):
            got = ((args["word"] ^ seed) << shift) & mask
            return 1 if got == args["tag"] else 0

    elif family == "memory_table":
        magic_val = rng.randint(100, 8000)
        slot = 0
        source = (
            f"memory 32\n"
            f"const DECOY_{index} = {decoy}\n"
            f"const MAGIC_{index} = {magic_val}\n\n"
            f"fn {entry}(code) {{\n"
            f"  mem_store32({slot}, MAGIC_{index})\n"
            f"  if mem_load32({slot}) == code {{\n"
            f"    return 1\n"
            f"  }}\n"
            f"  return 0\n"
            f"}}\n"
        )
        arg_order = ["code"]
        passing = {"code": magic_val}
        extras = [{"code": magic_val + 1}, {"code": 0}, {"code": decoy}]
        magic = [str(magic_val), str(decoy)]

        def oracle(args, magic_val=magic_val):
            return 1 if args["code"] == magic_val else 0

    else:
        raise RuntimeError(family)

    vectors = vectors_from_oracle(oracle, arg_order, passing, extras)
    failing = next(row["args"] for row in vectors if row["expect"] == 0)
    return {
        "id": pid,
        "family": family,
        "entry": entry,
        "split": split_for(index),
        "arg_order": arg_order,
        "source": source,
        "magic_constants": magic,
        "passing_input": passing,
        "failing_input": failing,
        "passing_return": 1,
        "oracle_vectors": vectors,
        "python_oracle": oracle,
    }


def contamination_report(programs: list[dict]) -> dict:
    hashes = {}
    duplicates = []
    for program in programs:
        digest = sha256_text(program["source"])
        if digest in hashes:
            duplicates.append({"a": hashes[digest], "b": program["id"], "sha256": digest})
        hashes[digest] = program["id"]

    split_ids = {"train": [], "dev": [], "held_out": []}
    for program in programs:
        split_ids[program["split"]].append(program["id"])

    held_sources = {p["id"]: p["source"] for p in programs if p["split"] == "held_out"}
    train_blob = "\n".join(p["source"] for p in programs if p["split"] != "held_out")
    leaked = [pid for pid, source in held_sources.items() if source in train_blob]

    # Token overlap is expected because the DSL is shared; report exact-source leakage only.
    family_counts = {}
    for program in programs:
        family_counts[program["family"]] = family_counts.get(program["family"], 0) + 1

    return {
        "program_count": len(programs),
        "unique_source_hashes": len(hashes),
        "duplicate_sources": duplicates,
        "held_out_source_leaked_into_train_or_dev": leaked,
        "split_counts": {key: len(value) for key, value in split_ids.items()},
        "family_counts": family_counts,
        "ground_truth_in_sources": False,
        "notes": [
            "Held-out sources are generated independently from the same family templates.",
            "Exact source duplication is checked by SHA-256.",
            "Family templates are shared across splits; this is disclosed as a limitation.",
            "No external LLM training is performed in this repository.",
        ],
    }


def verify_with_nrea(nrea: Path, programs: list[dict]) -> list[str]:
    errors = []
    SUITE_SOURCES.mkdir(parents=True, exist_ok=True)
    for program in programs:
        path = SUITE_SOURCES / f"{program['id']}.nrea"
        for vector in program["oracle_vectors"]:
            got = nrea_eval_source(nrea, path, program["entry"], vector["args"], program["arg_order"])
            if got != vector["expect"]:
                errors.append(
                    f"{program['id']} args={vector['args']} expected {vector['expect']} got {got}"
                )
                break
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=SUITE_SEED)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--nrea", default="")
    parser.add_argument("--skip-nrea-verify", action="store_true")
    args = parser.parse_args()
    if args.count < 100:
        raise SystemExit("suite must contain at least 100 programs")

    rng = random.Random(args.seed)
    programs = [build_program(index, rng) for index in range(args.count)]
    SUITE.mkdir(parents=True, exist_ok=True)
    SUITE_SOURCES.mkdir(parents=True, exist_ok=True)
    for old in SUITE_SOURCES.glob("*.nrea"):
        old.unlink()

    truth_targets = {}
    manifest_programs = []
    splits = {"train": [], "dev": [], "held_out": []}
    for program in programs:
        path = SUITE_SOURCES / f"{program['id']}.nrea"
        path.write_text(program["source"], encoding="utf-8")
        digest = sha256_text(program["source"])
        splits[program["split"]].append(program["id"])
        truth_targets[program["id"]] = {
            "entry": program["entry"],
            "family": program["family"],
            "split": program["split"],
            "arg_order": program["arg_order"],
            "magic_constants": program["magic_constants"],
            "passing_input": program["passing_input"],
            "failing_input": program["failing_input"],
            "passing_return": program["passing_return"],
            "oracle_vectors": program["oracle_vectors"],
            "source_sha256": digest,
        }
        manifest_programs.append(
            {
                "id": program["id"],
                "family": program["family"],
                "split": program["split"],
                "entry": program["entry"],
                "source": f"sources/{program['id']}.nrea",
                "source_sha256": digest,
            }
        )

    contamination = contamination_report(programs)
    dump_json(
        SUITE / "manifest.json",
        {
            "schema": "nrea-llm-re-suite/v2",
            "seed": args.seed,
            "count": args.count,
            "families": list(FAMILIES),
            "programs": manifest_programs,
            "note": "Authorized synthetic predicates only. Ground truth is not part of the attacker packet.",
        },
    )
    dump_json(SUITE / "splits.json", {"seed": args.seed, "splits": splits})
    dump_json(
        SUITE / "ground_truth.json",
        {
            "schema": "nrea-llm-re-ground-truth/v2",
            "seed": args.seed,
            "note": "Answer key for functional scoring. Do not place this file in an attacker packet.",
            "targets": truth_targets,
        },
    )
    dump_json(SUITE / "contamination.json", contamination)

    nrea = None if args.skip_nrea_verify else find_nrea(args.nrea or None)
    verify_errors: list[str] = []
    if nrea is None and not args.skip_nrea_verify:
        print("nrea binary not found; sources written, oracle not cross-checked")
    elif nrea is not None:
        verify_errors = verify_with_nrea(nrea, programs)
        dump_json(
            SUITE / "oracle_crosscheck.json",
            {
                "nrea": str(nrea),
                "checked": args.count,
                "mismatches": verify_errors,
                "ok": not verify_errors,
            },
        )

    print(f"wrote {args.count} programs to {SUITE}")
    print(f"splits: {contamination['split_counts']}")
    if contamination["duplicate_sources"] or contamination["held_out_source_leaked_into_train_or_dev"]:
        raise SystemExit("contamination check failed")
    if verify_errors:
        raise SystemExit("nrea oracle mismatch:\n" + "\n".join(verify_errors[:20]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
