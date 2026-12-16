#!/usr/bin/env python3
"""Deterministic builder for the synthetic NREA Python release fixture.

Copies app-src/ into a release tree (normalizing text files to LF), writes a
synthetic .env exposure (git-ignored; placeholder values only), and compiles
pricing_engine.py with py_compile in checked-hash mode:

- release/pricing_engine.pyc uses a synthetic co_filename path
  (/home/ci/build/pricing_engine.py) to demonstrate source-path exposure
  deterministically without any real machine path.
- release/__pycache__/pricing_engine.<cache_tag>.pyc uses a relative dfile and
  demonstrates an accidentally shipped bytecode cache artifact.

No real credentials are included. The synthetic placeholder marker is assembled
at runtime so tracked fixture files never contain a secret-like assignment.

Usage (from repo root):
  python fixtures/python-demo/build_fixture.py [--out <dir>]
"""

import argparse
import hashlib
import py_compile
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "app-src"
SYNTHETIC_DFILE = "/home/ci/build/pricing_engine.py"
DEMO_MARKER = "DEMO_ONLY_NOT_A_REAL_" + "SECRET_2026"


def normalize_text(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def safe_clean(out: Path) -> None:
    if out.exists():
        resolved = out.resolve()
        allowed = False
        for base in (HERE.resolve(), Path(tempfile.gettempdir()).resolve()):
            try:
                resolved.relative_to(base)
                allowed = True
                break
            except ValueError:
                continue
        if not allowed:
            raise SystemExit(f"refusing to remove directory outside fixture/temp: {out}")
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the synthetic NREA Python fixture release.")
    parser.add_argument("--out", default=str(HERE / "release"))
    args = parser.parse_args()
    if sys.version_info < (3, 7):
        raise SystemExit("Python >= 3.7 is required (PEP 552 checked-hash pyc)")

    out = Path(args.out).resolve()
    safe_clean(out)

    for src_path in sorted(SRC.rglob("*")):
        if not src_path.is_file():
            continue
        rel = src_path.relative_to(SRC)
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(normalize_text(src_path.read_bytes()))

    # Synthetic .env exposure: assembled at runtime; placeholder only, never a real credential.
    env_text = "DEMO_ENVIRONMENT=demo\n" + 'API_KEY="' + DEMO_MARKER + '"\n'
    (out / ".env").write_bytes(env_text.encode("utf-8"))

    source_py = out / "src" / "pricing_engine.py"
    root_pyc = out / "pricing_engine.pyc"
    cache_dir = out / "__pycache__"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_tag = sys.implementation.cache_tag or "cpython-312"
    cache_pyc = cache_dir / f"pricing_engine.{cache_tag}.pyc"

    py_compile.compile(
        str(source_py),
        cfile=str(root_pyc),
        dfile=SYNTHETIC_DFILE,
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )
    py_compile.compile(
        str(source_py),
        cfile=str(cache_pyc),
        dfile="src/pricing_engine.py",
        doraise=True,
        invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
    )

    # py_compile with an explicit cfile must not leave extra cache files behind.
    for stray in out.rglob("__pycache__"):
        if stray != cache_dir:
            shutil.rmtree(stray)

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    file_count = sum(1 for p in out.rglob("*") if p.is_file())
    print(
        f"built python-demo release: {file_count} files; "
        f"pricing_engine.pyc {root_pyc.stat().st_size} bytes sha256 {digest(root_pyc)}; "
        f"__pycache__/pricing_engine.{cache_tag}.pyc {cache_pyc.stat().st_size} bytes "
        f"sha256 {digest(cache_pyc)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
