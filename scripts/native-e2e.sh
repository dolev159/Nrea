#!/usr/bin/env bash
# Native executable hardening end-to-end measurement (Linux / WSL).
# Usage: bash scripts/native-e2e.sh
#
# Builds fixtures/native-demo in temporary directories outside the repository,
# verifies functional equivalence, measures size/symbols/debug info/strings/
# runtime/memory, runs NREA scan/protect/verify/benchmark, and writes sanitized
# evidence under benchmarks/raw/native-demo/ plus an HTML dashboard.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

RAW="$ROOT/benchmarks/raw/native-demo"
RESULTS="$ROOT/benchmarks/results"
FIXTURE="$ROOT/fixtures/native-demo"
NREA="$ROOT/target/release/nrea"

mkdir -p "$RAW" "$RESULTS"

if [ ! -x "$NREA" ]; then
  echo "== building nrea-cli release binary =="
  cargo build --release -p nrea-cli
fi

WORK="$(mktemp -d /tmp/nrea-native-XXXXXX)"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== building baseline and hardened native variants in $WORK =="
mkdir -p "$WORK/baseline" "$WORK/hardened"
bash "$FIXTURE/build-baseline.sh" "$WORK/baseline"
bash "$FIXTURE/build-hardened.sh" "$WORK/hardened"

echo "== functional tests and cross-binary equivalence =="
FUNCTIONAL_LOG="$RAW/functional-tests.txt"
{
  bash "$FIXTURE/tests/test-quote.sh" "$WORK/baseline/quote" "$WORK/hardened/quote"
} | tee "$FUNCTIONAL_LOG"

echo "== symbol tables =="
dump_symbols() {
  local dir="$1" label="$2" out="$3"
  (
    cd "$dir"
    echo "# nm --defined-only quote ($label)"
    nm --defined-only quote 2>&1 || true
    echo
    echo "# nm -D --defined-only quote ($label)"
    nm -D --defined-only quote 2>&1 || true
  ) > "$out"
}
dump_symbols "$WORK/baseline" baseline "$RAW/symbols-baseline.txt"
dump_symbols "$WORK/hardened" hardened "$RAW/symbols-hardened.txt"

echo "== NREA scan / protect / verify / compare / benchmark =="
set +e
"$NREA" scan "$WORK/baseline" --json "$RAW/scan-baseline.json"
SCAN_BASE_RC=$?
"$NREA" scan "$WORK/hardened" --json "$RAW/scan-hardened.json"
SCAN_HARD_RC=$?
set -e
echo "scan exit codes: baseline=$SCAN_BASE_RC hardened=$SCAN_HARD_RC"

"$NREA" protect "$WORK/hardened" --output "$WORK/protected" --json "$RAW/protect.json"
"$NREA" verify "$WORK/protected" --json "$RAW/verify.json"
set +e
"$NREA" compare "$WORK/baseline" "$WORK/hardened" --json "$RAW/compare.json"
COMPARE_RC=$?
set -e
echo "compare exit=$COMPARE_RC"

"$NREA" benchmark "$WORK/baseline" --command "$WORK/baseline/quote --self-test" --runs 5 --json "$RAW/benchmark-baseline.json"
"$NREA" benchmark "$WORK/hardened" --command "$WORK/hardened/quote --self-test" --runs 5 --json "$RAW/benchmark-hardened.json"

echo "== measuring size, symbols, debug sections, strings, runtime, memory =="
python3 - "$WORK" "$RAW" "$ROOT" <<'PY'
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

work, raw, root = sys.argv[1], sys.argv[2], sys.argv[3]

SENSITIVE = [
    "compute_quote_breakdown",
    "verify_entitlement_token",
    "apply_loyalty_discount",
    "tier_base_price_cents",
    "entitlement_seat_ceiling",
    "fnv1a_fingerprint",
    "NREA-SYNTHETIC-LICENSE-SALT-V1",
]

EXPECTED_QUOTE = (
    '{"seats":75,"tier":"business","annual":1,"loyalty":3,"term_months":12,'
    '"subtotal_cents":8010000,"volume_discount_cents":801000,"annual_discount_cents":1081350,'
    '"loyalty_discount_cents":367659,"total_cents":5759991,"per_seat_cents":76800,'
    '"entitlement":"valid","fingerprint":"223c7c2f"}'
)


def cmd_out(args, cwd=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True).stdout


def symbol_count(text):
    n = 0
    for line in text.splitlines():
        if re.match(r"^[0-9a-fA-F]+\s+\S\s+\S+", line):
            n += 1
    return n


def measure_times(cmd, runs):
    times = []
    passed = 0
    for _ in range(runs):
        start = time.perf_counter()
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elapsed = (time.perf_counter() - start) * 1000.0
        times.append(round(elapsed, 3))
        if proc.returncode == 0:
            passed += 1
    return {
        "runs": runs,
        "passed": passed,
        "min_ms": round(min(times), 3),
        "median_ms": round(statistics.median(times), 3),
        "mean_ms": round(statistics.mean(times), 3),
        "max_ms": round(max(times), 3),
        "raw_run_ms": times,
    }


def measure_hyperfine(cmd, runs):
    tmp = os.path.join(work, "hyperfine.json")
    proc = subprocess.run(
        ["hyperfine", "--warmup", "3", "--runs", str(runs), "--export-json", tmp,
         "--", *cmd],
        capture_output=True, text=True,
    )
    if proc.returncode != 0 or not os.path.exists(tmp):
        return None
    with open(tmp, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    times = [round(t * 1000.0, 3) for t in data["results"][0]["times"]]
    return {
        "runs": len(times),
        "passed": len(times),
        "min_ms": round(min(times), 3),
        "median_ms": round(statistics.median(times), 3),
        "mean_ms": round(statistics.mean(times), 3),
        "max_ms": round(max(times), 3),
        "raw_run_ms": times,
    }


def measure_memory(cmd, runs=5):
    values = []
    for _ in range(runs):
        proc = subprocess.run(["/usr/bin/time", "-v", *cmd], capture_output=True, text=True)
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
        if m and proc.returncode == 0:
            values.append(int(m.group(1)))
    if not values:
        return {"runs": 0, "measurement": "NOT MEASURED"}
    return {
        "runs": len(values),
        "min_kb": min(values),
        "median_kb": int(statistics.median(values)),
        "max_kb": max(values),
        "raw_kb": values,
        "measurement": "MEASURED (/usr/bin/time -v Maximum resident set size)",
    }


hyperfine_available = shutil.which("hyperfine") is not None
gcc_macros = subprocess.run(
    ["gcc", "-O2", "-dM", "-E", "-"], input="", capture_output=True, text=True
).stdout
fortify_macro = ""
for line in gcc_macros.splitlines():
    if line.startswith("#define _FORTIFY_SOURCE "):
        fortify_macro = line.split()[-1]
gcc_opts = cmd_out(["gcc", "-O2", "-Q", "--help=optimizers"])
stack_default = any(
    "-fstack-protector-strong" in line and "[enabled]" in line
    for line in gcc_opts.splitlines()
)
variants = {}
for label in ("baseline", "hardened"):
    vdir = os.path.join(work, label)
    binpath = os.path.join(vdir, "quote")
    nm_defined = cmd_out(["nm", "--defined-only", "quote"], cwd=vdir)
    nm_dynamic = cmd_out(["nm", "-D", "--defined-only", "quote"], cwd=vdir)
    nm_all_dynamic = cmd_out(["nm", "-D", "quote"], cwd=vdir)
    readelf_sections = cmd_out(["readelf", "-S", "-W", "quote"], cwd=vdir)
    debug_sections = []
    for line in readelf_sections.splitlines():
        m = re.match(r"^\s*\[\s*\d+\]\s+(\S+)", line)
        if m and (m.group(1).startswith(".debug") or m.group(1).startswith(".zdebug")):
            debug_sections.append(m.group(1))
    readelf_program = cmd_out(["readelf", "-l", "-W", "quote"], cwd=vdir)
    readelf_dynamic = cmd_out(["readelf", "-d", "-W", "quote"], cwd=vdir)
    strings_out = cmd_out(["strings", "-a", "quote"], cwd=vdir)
    string_lines = strings_out.splitlines()
    sensitive_counts = {}
    for ident in SENSITIVE:
        sensitive_counts[ident] = sum(1 for line in string_lines if ident in line)
    sensitive_present = [ident for ident, count in sensitive_counts.items() if count > 0]

    cmd_self = [binpath, "--self-test"]
    cmd_quote = [binpath, "--quote", "75", "2", "1", "3"]
    quote_proc = subprocess.run(cmd_quote, capture_output=True, text=True)

    if hyperfine_available:
        runtime_self = measure_hyperfine(cmd_self, 50) or measure_times(cmd_self, 50)
        runtime_quote = measure_hyperfine(cmd_quote, 50) or measure_times(cmd_quote, 50)
        runtime_tool = "hyperfine" if runtime_self["runs"] == 50 else "python3 time.perf_counter"
    else:
        runtime_self = measure_times(cmd_self, 50)
        runtime_quote = measure_times(cmd_quote, 50)
        runtime_tool = "python3 time.perf_counter (hyperfine not installed)"

    variants[label] = {
        "binary": f"{label}/quote",
        "size_bytes": os.path.getsize(binpath),
        "defined_symbols": symbol_count(nm_defined),
        "dynamic_defined_symbols": symbol_count(nm_dynamic),
        "debug_sections": debug_sections,
        "debug_sections_present": len(debug_sections) > 0,
        "hardening_indicators": {
            "gnu_relro_segment": "GNU_RELRO" in readelf_program,
            "bind_now": ("BIND_NOW" in readelf_dynamic) or ("Flags: NOW" in readelf_dynamic) or (" NOW " in readelf_dynamic),
            "stack_chk_fail_symbol": "__stack_chk_fail" in nm_all_dynamic,
            "fortify_chk_symbol": "__snprintf_chk" in nm_all_dynamic,
        },
        "strings": {
            "total_lines": len(string_lines),
            "sensitive_identifiers": sensitive_counts,
            "sensitive_present": sensitive_present,
            "sensitive_present_count": len(sensitive_present),
        },
        "runtime": {
            "tool": runtime_tool,
            "self_test": runtime_self,
            "quote_vector": runtime_quote,
        },
        "memory": {
            "self_test": measure_memory(cmd_self, 5),
        },
        "quote_vector_output_matches_expected": quote_proc.stdout.strip() == EXPECTED_QUOTE,
    }

summary = {
    "schema_version": "1.0",
    "measurement_note": "All numeric values are MEASURED on this machine; timings vary with load.",
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "fixture": "fixtures/native-demo (synthetic proprietary pricing/entitlement quote)",
    "toolchain": {
        "gcc": cmd_out(["gcc", "--version"]).splitlines()[0].strip(),
        "nrea": cmd_out([os.path.join(root, "target", "release", "nrea"), "--version"]).strip(),
        "hyperfine_available": hyperfine_available,
        "gcc_defaults": {
            "fortify_source_macro": fortify_macro,
            "stack_protector_strong_default_enabled": stack_default,
        },
        "note": "On Ubuntu 24.04 this gcc already enables stack protector, FORTIFY_SOURCE, PIE, and NOW/RELRO by default; the baseline inherits those indicators, so the explicit hardened flags mainly make them portable while stripping/LTO drive the measured size, symbol, debug, and string delta.",
    },
    "build_flags": {
        "baseline": "gcc -O2 -g -o <out>/quote src/quote.c",
        "hardened": "gcc -O2 -s -fvisibility=hidden -fstack-protector-strong -D_FORTIFY_SOURCE=2 -flto -Wl,-z,relro,-z,now -Wl,--as-needed -o <out>/quote src/quote.c",
    },
    "functional": {
        "self_test_and_vectors": "pass (see functional-tests.txt)",
        "cross_binary_equivalence": "pass",
    },
    "variants": variants,
}

with open(os.path.join(raw, "size-runtime-summary.json"), "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")

print(json.dumps({
    label: {
        "size_bytes": v["size_bytes"],
        "defined_symbols": v["defined_symbols"],
        "debug_sections": len(v["debug_sections"]),
        "sensitive_present": v["strings"]["sensitive_present"],
        "self_test_median_ms": v["runtime"]["self_test"]["median_ms"],
        "memory_max_kb": v["memory"]["self_test"].get("max_kb"),
    }
    for label, v in variants.items()
}, indent=2))
PY

echo "== generating HTML dashboard via nrea report =="
"$NREA" report --input "$RAW/scan-hardened.json" --format html \
  --output "$RESULTS/native-demo-dashboard.html" \
  --protect "$RAW/protect.json" --verify "$RAW/verify.json" \
  --benchmark "$RAW/benchmark-hardened.json" \
  --compare "$RAW/compare.json" >/dev/null

echo "== scrubbing absolute paths from evidence =="
python3 - "$ROOT" "$WORK" "$RAW" "$RESULTS" <<'PY'
import os
import re
import sys

root, work, raw, results = sys.argv[1:5]
targets = []
for base in (raw,):
    for name in os.listdir(base):
        targets.append(os.path.join(base, name))
targets.append(os.path.join(results, "native-demo-dashboard.html"))

patterns = [
    (re.compile(re.escape(root)), "<repo>"),
    (re.compile(re.escape(work)), "<work>"),
    (re.compile(r"/tmp/nrea-native-[A-Za-z0-9._-]+"), "<work>"),
    (re.compile(r"/mnt/[A-Za-z]/Nrea"), "<repo>"),
]
for path in targets:
    if not os.path.isfile(path):
        continue
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    new = text
    for pat, repl in patterns:
        new = pat.sub(repl, new)
    if new != text:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(new)
PY

if grep -R -n -E "/mnt/[A-Za-z]/Nrea|/tmp/nrea-native-" "$RAW" "$RESULTS/native-demo-dashboard.html"; then
  echo "ERROR: absolute path leaked into evidence" >&2
  exit 1
fi

echo "native e2e OK; evidence: benchmarks/raw/native-demo/ and benchmarks/results/native-demo-dashboard.html"
