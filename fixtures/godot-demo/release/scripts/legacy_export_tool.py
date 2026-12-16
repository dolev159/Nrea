# Synthetic legacy export helper (first-party fixture for NREA).
# This file is intentionally shipped loose in the release tree so
# `nrea protect` can demonstrate removing loose source exposures.

BASE_SEAT_CENTS = 4900


def quote(seats: int) -> int:
    total = seats * BASE_SEAT_CENTS
    if seats >= 25:
        total = int(total * 0.85)
    elif seats >= 10:
        total = int(total * 0.92)
    return total


if __name__ == "__main__":
    print(quote(12))
