#!/usr/bin/env python3
"""Fail closed when a locked dependency license is missing or incompatible.

Uses `cargo metadata --locked`. SPDX OR expressions pass when any branch is
allowed. AND expressions require every branch to be allowed. Workspace crates
must declare the workspace MIT license.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path


ALLOWED = {
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unlicense",
    "CC0-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "BSL-1.0",
    "0BSD",
}

TOKEN = re.compile(r"\(|\)|AND|OR|WITH|[A-Za-z0-9.+-]+")


def tokenize(expr: str) -> list[str]:
    cleaned = expr.replace("/", " OR ")
    tokens = TOKEN.findall(cleaned)
    if not tokens:
        raise ValueError(f"empty license expression: {expr!r}")
    return tokens


class Parser:
    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.index = 0

    def peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def take(self, expected: str | None = None) -> str:
        token = self.peek()
        if token is None:
            raise ValueError("unexpected end of license expression")
        if expected is not None and token != expected:
            raise ValueError(f"expected {expected}, found {token}")
        self.index += 1
        return token

    def parse(self) -> bool:
        value = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"unexpected token {self.peek()}")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() == "OR":
            self.take("OR")
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_with()
        while self.peek() == "AND":
            self.take("AND")
            value = self.parse_with() and value
        return value

    def parse_with(self) -> bool:
        value = self.parse_atom()
        if self.peek() == "WITH":
            self.take("WITH")
            exception = self.take()
            # License exceptions are accepted only with an otherwise allowed license.
            return value and bool(exception)
        return value

    def parse_atom(self) -> bool:
        token = self.take()
        if token == "(":
            value = self.parse_or()
            self.take(")")
            return value
        if token in {")", "AND", "OR", "WITH"}:
            raise ValueError(f"unexpected token {token}")
        return token in ALLOWED


def expression_allowed(expr: str) -> bool:
    return Parser(tokenize(expr)).parse()


def cargo_metadata(root: Path) -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(proc.returncode or 1)
    return json.loads(proc.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    metadata = cargo_metadata(root)
    workspace = set(metadata.get("workspace_members") or [])
    errors: list[str] = []
    checked = 0
    for package in metadata.get("packages") or []:
        checked += 1
        name = f"{package.get('name')} {package.get('version')}"
        license_expr = package.get("license")
        ident = package.get("id")
        if ident in workspace:
            if license_expr != "MIT":
                errors.append(f"workspace crate {name} license is {license_expr!r}, expected 'MIT'")
            continue
        if not license_expr:
            errors.append(f"dependency {name} has no SPDX license field")
            continue
        try:
            allowed = expression_allowed(license_expr)
        except ValueError as exc:
            errors.append(f"dependency {name} license {license_expr!r} could not be parsed: {exc}")
            continue
        if not allowed:
            errors.append(f"dependency {name} license {license_expr!r} is not in the compatibility allowlist")
    if errors:
        print("license compatibility check FAILED", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"license compatibility check PASSED ({checked} packages)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
