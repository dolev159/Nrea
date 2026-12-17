"""Cross-compile NREA's C fixture, compare object metadata, optionally scan with the CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "fixtures/native-audit-demo/src/native_audit_demo.c"
READER = runpy.run_path(str(ROOT / "fixtures/macho-audit-demo/self-test.py"))


def build(directory, target, cpu, debug):
    output = directory / ("debug.o" if debug else "release.o")
    flags = ["-target", target, "-O2", "-g" if debug else "-g0", "-fdebug-compilation-dir=."]
    subprocess.run(["zig", "cc", *flags, "-c", SOURCE.name, "-o", output],
                   cwd=SOURCE.parent, check=True, timeout=120)
    data = output.read_bytes()
    info = READER["parse_thin"](data)
    if not info["is64"] or info["be"] or info["filetype"] != 1 or struct.unpack_from("<I", data, 4)[0] != cpu:
        raise AssertionError("unexpected object format or target")
    sections = READER["debug_sections"](info)
    symbols = sum(table["nsyms"] for table in info["symtabs"])
    if bool(sections) != debug or not symbols:
        raise AssertionError("unexpected debug or symbol table metadata")
    return {"flags": flags, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "debug_sections": len(sections), "symbols": symbols}


def check_cli(binary, release, report):
    subprocess.run([binary, "scan", release, "--json", report], check=True, timeout=60,
                   stdout=subprocess.DEVNULL)
    data = json.loads(report.read_text(encoding="utf-8"))
    findings = sorted((row["path"], row["rule_id"]) for row in data["findings"]
                      if row["rule_id"].startswith("NREA-NATIVE-"))
    if not data["completeness"]["complete"] or findings != [
        ("debug.o", "NREA-NATIVE-001"), ("debug.o", "NREA-NATIVE-005"),
        ("release.o", "NREA-NATIVE-005"),
    ]:
        raise AssertionError("native report disagrees with object metadata")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nrea", type=Path, help="Also require agreement with a locally built CLI")
    args = parser.parse_args()
    results = {}
    with tempfile.TemporaryDirectory() as work:
        for target, cpu in [("aarch64-macos", 0x0100000C), ("x86_64-macos", 0x01000007)]:
            directory = Path(work).resolve() / target
            directory.mkdir()
            results[target] = [build(directory, target, cpu, debug) for debug in (True, False)]
            if args.nrea:
                check_cli(args.nrea.resolve(), directory, directory.with_suffix(".json"))
    print(json.dumps({
        "label": "MEASURED: first-party Mach-O objects, not execution or signing",
        "zig": subprocess.check_output(["zig", "version"], text=True, timeout=10).strip(),
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "cli_checked": args.nrea is not None, "objects": results,
    }, indent=2))


if __name__ == "__main__":
    main()
