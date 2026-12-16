"""Synthetic tests accidentally shipped in the NREA Python fixture."""

from pricing_engine import calculate_total, seat_limit


def test_member_discount():
    assert calculate_total(1200, True)["total"] == 1020


def test_seat_limit():
    assert seat_limit("pro") == 5
