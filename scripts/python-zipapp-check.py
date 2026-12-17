"""Replay CPython packaging and execute only freshly built first-party pricing fixtures."""

import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import zipapp


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "fixtures/python-demo/app-src"
GATE = ROOT / "integrations/python/verify_zipapp.py"


def run(*args, cwd, status=0):
    result = subprocess.run([sys.executable, *args], capture_output=True, cwd=cwd, timeout=30)
    if result.returncode != status:
        raise RuntimeError(f"expected exit {status}, got {result.returncode}")
    return result.stdout


def fixture():
    pricing = (SOURCE / "src/pricing_engine.py").read_text(encoding="utf-8")
    tests = (SOURCE / "tests/test_pricing.py").read_text(encoding="utf-8")
    entry = tests + '\ntest_member_discount()\ntest_seat_limit()\nprint("passed")\n'
    return {"pricing_engine.py": pricing.encode(), "__main__.py": entry.encode()}


def build(work, members, compressed):
    source = work / "src"
    source.mkdir(parents=True)
    for name, data in members.items():
        path = source / name
        path.write_bytes(data)
        os.utime(path, (1700000000, 1700000000))
    artifact = work / "fixture.pyz"
    zipapp.create_archive(source, artifact, interpreter="/usr/bin/env python3", compressed=compressed)
    return artifact


def main():
    evidence = {"label": "MEASURED", "implementation": platform.python_implementation(),
                "python": platform.python_version(), "platform": sys.platform, "runs": []}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        files = fixture()
        inventory = root / "inventory.json"
        inventory.write_text(json.dumps({name: hashlib.sha256(data).hexdigest() for name, data in files.items()}))
        for variant, compressed, members, reason in [
            ("stored", False, files, None),
            ("deflated", True, files, None),
            ("changed", True, {**files, "pricing_engine.py": files["pricing_engine.py"] + b"\n"}, "digest_mismatch"),
            ("extra", True, {**files, "notes.txt": b"internal"}, "unexpected_file"),
            ("missing", True, {"__main__.py": files["__main__.py"]}, "missing_file"),
        ]:
            artifact = build(root / variant, members, compressed)
            report = json.loads(run(GATE, artifact, "--inventory", inventory, cwd=root, status=int(bool(reason))))
            if report.get("error") != reason or report["ok"] != (reason is None):
                raise RuntimeError(f"unexpected verdict for {variant}")
            checks = 0
            if reason is None:
                if run("-I", "-S", artifact, cwd=root).strip() != b"passed":
                    raise RuntimeError("unexpected fixture output")
                checks = 2
            evidence["runs"].append({"variant": variant, "archive_bytes": artifact.stat().st_size,
                                     "gate": report, "fixture_checks_passed": checks})
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
