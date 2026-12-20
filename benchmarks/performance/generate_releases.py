#!/usr/bin/env python3
"""Deterministic release-tree generator for the scalability lab."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

SEED = 20261220


def write_file_count_tree(root: Path, files: int, payload_bytes: int = 256) -> dict:
    if root.exists():
        for path in sorted(root.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                path.rmdir()
    root.mkdir(parents=True, exist_ok=True)
    total = 0
    for index in range(files):
        directory = root / f"d{index // 1000:04d}"
        directory.mkdir(exist_ok=True)
        body = f"asset-{SEED}-{index:08d}-".encode("utf-8")
        if len(body) < payload_bytes:
            body = body + (b"x" * (payload_bytes - len(body)))
        else:
            body = body[:payload_bytes]
        path = directory / f"f{index:08d}.dat"
        path.write_bytes(body)
        total += len(body)
    return {"root": str(root), "files": files, "bytes": total, "kind": "file-count"}


def write_byte_tree(root: Path, total_bytes: int, chunk: int = 1024 * 1024) -> dict:
    if root.exists():
        for path in sorted(root.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                path.rmdir()
    root.mkdir(parents=True, exist_ok=True)
    remaining = total_bytes
    index = 0
    written = 0
    while remaining > 0:
        size = min(chunk, remaining)
        # Deterministic payload; not sparse.
        block = hashlib.sha256(f"{SEED}:{index}".encode("utf-8")).digest()
        data = (block * ((size // len(block)) + 1))[:size]
        (root / f"blob_{index:04d}.dat").write_bytes(data)
        remaining -= size
        written += size
        index += 1
    return {"root": str(root), "files": index, "bytes": written, "kind": "byte-size"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--files", type=int, default=0)
    parser.add_argument("--bytes", type=int, default=0)
    args = parser.parse_args()
    if args.files:
        info = write_file_count_tree(args.out, args.files)
    elif args.bytes:
        info = write_byte_tree(args.out, args.bytes)
    else:
        raise SystemExit("pass --files or --bytes")
    print(info)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
