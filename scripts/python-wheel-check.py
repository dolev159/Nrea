"""Build and run only NREA's own synthetic pricing module; no install or dependency resolution."""

import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "fixtures/python-demo/app-src"
CHECK = ROOT / "integrations/python/verify_wheel.py"


def run(*args, cwd, status=0):
    result = subprocess.run(
        [sys.executable, *args], cwd=cwd, capture_output=True, timeout=60,
        env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"},
    )
    if result.returncode != status:
        raise RuntimeError(f"{Path(args[0]).name}: expected {status}, got {result.returncode}")
    return result.stdout


def build(root, variant):
    work = root / variant
    (work / "src").mkdir(parents=True)
    for rel in ["pyproject.toml", "src/pricing_engine.py"]:
        text = (SOURCE / rel).read_text(encoding="utf-8")
        if variant == "changed" and rel.endswith(".py"):
            text += "\nBUILD_LABEL = 'changed'\n"
        (work / rel).write_text(text, encoding="utf-8", newline="\n")
    run("-m", "build", "--wheel", "--no-isolation", ".", cwd=work)
    wheel, = (work / "dist").glob("*.whl")
    return wheel


def main():
    evidence = {
        "label": "MEASURED",
        "python": platform.python_version(),
        "platform": sys.platform,
        "build_tools": {name: version(name) for name in ["build", "setuptools", "wheel"]},
        "runs": [],
    }
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        baseline = build(root, "baseline")
        pin = hashlib.sha256(baseline.read_bytes()).hexdigest()
        for variant in ["baseline", "replay", "changed"]:
            wheel = baseline if variant == "baseline" else build(root, variant)
            integrity = json.loads(run(CHECK, wheel, cwd=root))
            changed = variant == "changed"
            pinned = json.loads(run(CHECK, wheel, "--sha256", pin, cwd=root, status=int(changed)))
            if not integrity["ok"] or integrity["python_sources"] != 1 or pinned["pin_matched"] != (not changed):
                raise RuntimeError("unexpected wheel verification result")
            if changed and pinned.get("error") != "pin_mismatch":
                raise RuntimeError("expected original pin to reject changed wheel")
            item = {"variant": variant, "wheel_bytes": wheel.stat().st_size, "record": integrity,
                    "original_pin_matched": pinned["pin_matched"]}
            if not changed:
                test = (SOURCE / "tests/test_pricing.py").read_text(encoding="utf-8")
                program = ("import sys\nsys.path.insert(0, sys.argv[1])\n" + test +
                           "\ntest_member_discount()\ntest_seat_limit()\n")
                run("-I", "-S", "-c", program, wheel, cwd=root)
                item["fixture_checks_passed"] = 2
            evidence["runs"].append(item)
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
