#!/usr/bin/env python3
"""Synthetic release entry point for the NREA Python fixture (self-test only)."""

import sys

import pricing_engine as engine


def check(name, condition, failures):
    if condition:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}")
        failures.append(name)


def main(argv):
    if "--self-test" not in argv:
        print("usage: app.py --self-test")
        return 2
    failures = []
    check("engine-loaded-from-pyc", engine.__file__.lower().endswith(".pyc"), failures)
    check(
        "total-no-member",
        engine.calculate_total(1200, False)
        == {"subtotal": 1200, "discount": 0, "total": 1200},
        failures,
    )
    check(
        "total-member-1200",
        engine.calculate_total(1200, True)
        == {"subtotal": 1200, "discount": 180, "total": 1020},
        failures,
    )
    check(
        "total-member-999",
        engine.calculate_total(999, True)
        == {"subtotal": 999, "discount": 150, "total": 849},
        failures,
    )
    check("seat-free", engine.seat_limit("free") == 1, failures)
    check("seat-pro", engine.seat_limit("pro") == 5, failures)
    check("seat-enterprise", engine.seat_limit("enterprise") == 25, failures)
    check(
        "license-invalid-rejected",
        engine.is_valid_license_key("not-a-license") is False,
        failures,
    )
    check(
        "license-valid-accepted",
        engine.is_valid_license_key("DEMO-1234-ABCD") is True,
        failures,
    )
    check("format-price", engine.format_price(1020) == "$10.20", failures)
    total = 10
    if failures:
        print(f"self-test: {total - len(failures)}/{total} checks passed")
        return 1
    print(f"self-test: {total}/{total} checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
