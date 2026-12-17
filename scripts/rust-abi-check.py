"""Build and load only the first-party Rust quote fixture, never a user-supplied library."""

import ctypes
import hashlib
import json
from pathlib import Path
import platform
import runpy
import subprocess
import tempfile


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PARSE_ELF = runpy.run_path(str(FIXTURES / "native-exports-demo/self-test.py"))["parse_elf64"]
HELPERS = {"seat_rate_cents", "seat_ceiling"}
CASES = [
    (0, 1, 2900), (0, 9, 26100), (0, 10, 27550), (0, 25, 68875),
    (1, 49, 251370), (1, 50, 243000), (1, 100, 486000),
    (0, 0, -1), (0, 26, -1), (1, 101, -1), (2, 1, -1),
    (1, 0xFFFFFFFF, -1), (0xFFFFFFFF, 1, -1),
]


def check_variant(work, name, wide, debug):
    output = work / f"{name}.so.1"
    source = FIXTURES / "rust-abi-demo"
    flags = ["--edition=2021", "--crate-type=cdylib", "-Clinker=rust-lld", "-Cpanic=abort", "-Copt-level=2"]
    flags.append("-Cdebuginfo=2" if debug else "-Cstrip=symbols")
    if wide:
        flags.extend(["--cfg", "wide"])
    subprocess.run(
        ["rustc", *flags, f"--remap-path-prefix={source}=.", "quote.rs", "-o", output],
        cwd=source, check=True, timeout=60,
    )
    data = output.read_bytes()
    metadata = PARSE_ELF(data)
    expected = {"quote_cents"} | (HELPERS if wide else set())
    exports = sorted(metadata["exports"])
    if exports != sorted(expected):
        raise AssertionError((name, exports))
    sections = metadata["sections"]
    debug_count = sum(section.startswith(".debug_") for section in sections)
    if bool(debug_count) != debug or (".symtab" in sections) != debug:
        raise AssertionError(f"unexpected debug/symbol sections: {name}")
    library = ctypes.CDLL(str(output))
    for symbol in HELPERS:
        if hasattr(library, symbol) != wide:
            raise AssertionError(f"unexpected loader visibility: {name} {symbol}")
    quote = library.quote_cents
    quote.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    quote.restype = ctypes.c_int32
    for tier, seats, expected_total in CASES:
        if quote(tier, seats) != expected_total:
            raise AssertionError((name, tier, seats))
    return {
        "variant": name, "rustc_flags": flags, "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(), "exports": exports,
        "debug_sections": debug_count, "symtab": ".symtab" in sections,
        "quote_cases_passed": len(CASES), "helper_lookups_checked": len(HELPERS),
    }


def main():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("This replay requires Linux x86_64.")
    with tempfile.TemporaryDirectory() as work:
        results = [check_variant(Path(work), *settings) for settings in [
            ("debug-wide", True, True), ("stripped-wide", True, False), ("stripped-public", False, False),
        ]]
    print(json.dumps({
        "measurement": "MEASURED: fixture ELF metadata and ctypes calls, not AI reconstruction",
        "platform": "Linux x86_64", "python": platform.python_version(),
        "rustc": subprocess.check_output(["rustc", "--version"], text=True, timeout=10).strip(),
        "quote_cases_per_variant": len(CASES), "results": results,
    }, indent=2))


if __name__ == "__main__":
    main()
