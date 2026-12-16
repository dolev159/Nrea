#!/usr/bin/env python3
"""Measure readable metadata/identifier exposure in a compiled .NET assembly.

Usage: python scripts/analyze-dotnet-metadata.py <assembly.dll> [--out result.json]

Counts printable ASCII strings and how many known first-party synthetic identifiers
(from fixtures/dotnet-demo/Program.cs) still appear in plaintext in the assembly bytes.
This is a coarse, deterministic exposure metric for comparing baseline vs obfuscated builds;
it is not a decompiler and does not prove how much logic can be reconstructed.
"""
import argparse
import json
import re
import sys
from pathlib import Path

KNOWN_IDENTIFIERS = [
    "Program", "PricingEngine", "Entitlements", "ComputeQuote", "VolumeRateBps",
    "Fingerprint", "Has", "BaseSeatPriceCents", "VolumeTierTwoThreshold",
    "VolumeTierThreeThreshold", "VolumeTierTwoBps", "VolumeTierThreeBps",
    "LoyaltyBonusBps", "AnnualBonusBps", "MaxDiscountBps", "Quote", "PlanRanks",
    "FeatureRanks", "GetOption", "HasFlag", "SubtotalCents", "DiscountRateBps",
    "DiscountCents", "TotalCents",
]
KNOWN_CONSTANTS = [
    "pricing.engine", "audit.export", "sso.saml", "custom.contracts",
    "starter", "pro", "enterprise",
]


def analyze(path: Path) -> dict:
    data = path.read_bytes()
    strings = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
    joined = "\n".join(strings)
    ident_hits = {name: joined.count(name) for name in KNOWN_IDENTIFIERS}
    const_hits = {name: joined.count(name) for name in KNOWN_CONSTANTS}
    return {
        "schema_version": "1.0",
        "file": path.name,
        "size_bytes": len(data),
        "printable_strings_ge4": len(strings),
        "known_identifiers_found": sorted([k for k, v in ident_hits.items() if v > 0]),
        "known_identifiers_hits": sum(ident_hits.values()),
        "known_constants_found": sorted([k for k, v in const_hits.items() if v > 0]),
        "known_constants_hits": sum(const_hits.values()),
        "measurement": "MEASURED (plaintext ASCII string scan of assembly bytes)",
        "limitations": [
            "Counts plaintext strings only; does not decompile IL or measure semantic recoverability.",
            "Absence of a plaintext name does not prove the logic cannot be reconstructed.",
        ],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("assembly")
    ap.add_argument("--out")
    args = ap.parse_args()
    path = Path(args.assembly)
    if not path.is_file():
        sys.exit(f"assembly not found: {path}")
    result = analyze(path)
    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
