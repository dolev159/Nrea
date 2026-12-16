"""Synthetic pricing engine for the NREA Python fixture.

This module is intentionally small and synthetic. build_fixture.py compiles it
to a sourceless pricing_engine.pyc at the release root (with a synthetic build
path in co_filename) and also ships this source under src/ to demonstrate
accidental source exposure.
"""

MEMBER_DISCOUNT_PERCENT = 15
SEAT_LIMITS = {"free": 1, "pro": 5, "enterprise": 25}


def calculate_total(subtotal_cents, member=False):
    subtotal_cents = int(subtotal_cents)
    discount = (subtotal_cents * MEMBER_DISCOUNT_PERCENT + 50) // 100 if member else 0
    return {
        "subtotal": subtotal_cents,
        "discount": discount,
        "total": subtotal_cents - discount,
    }


def seat_limit(plan):
    return SEAT_LIMITS.get(str(plan).lower(), 0)


def is_valid_license_key(value):
    import re

    return bool(re.fullmatch(r"DEMO-\d{4}-[A-Z]{4}", str(value)))


def format_price(cents):
    return f"${int(cents) / 100:.2f}"
