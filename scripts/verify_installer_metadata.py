#!/usr/bin/env python3
"""Verify signed release metadata for one installer asset.

SHA-256 sidecar checks prove integrity of the downloaded bytes against a
checksum file from the same channel. This script checks cryptographic
authenticity: the metadata signature must verify with the caller-supplied
trust root, the tag must match, and the installed asset digest must match
the signed metadata entry.

The repository does not ship a publisher public key. The trust root is the
PEM or JSON public key passed with --public-key. See scripts/installer-trust-root.md.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_checks as release
import release_metadata


def file_sha256(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--asset", required=True)
    parser.add_argument("--asset-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        release.stable_version(args.tag)
        raw = release_metadata.read_json_bytes(args.metadata, release_metadata.MAX_METADATA, "metadata JSON")
        data = release_metadata.validate_metadata(
            release_metadata.decode_json_object(raw, release_metadata.MAX_METADATA, "metadata JSON")
        )
        public_key, fingerprint = release_metadata.load_public_key(args.public_key)
        if data["key_id"] != fingerprint:
            raise ValueError("metadata key_id does not match the trusted public key")
        if data["tag"] != args.tag:
            raise ValueError(
                f"metadata tag {data['tag']!r} does not match requested version {args.tag!r}"
            )
        release_metadata._verify_signature(public_key, data)
        digest, size = file_sha256(args.asset_file)
        match = next((item for item in data["assets"] if item["name"] == args.asset), None)
        if match is None:
            raise ValueError(f"signed metadata has no entry for asset {args.asset}")
        if match["sha256"] != digest or match["size"] != size:
            raise ValueError(
                f"signed metadata digest mismatch for {args.asset}: "
                f"metadata {match['sha256']} ({match['size']} bytes), "
                f"file {digest} ({size} bytes)"
            )
    except (ValueError, OSError) as exc:
        print(f"error: signed metadata verification failed: {exc}", file=sys.stderr)
        print(
            "error: SHA-256 may still have matched; authenticity was not established.",
            file=sys.stderr,
        )
        return 1
    print(f"Signed release metadata verified for {args.tag} ({args.asset})")
    print(f"Trust root key_id: {fingerprint}")
    print("Cryptographic authenticity established against the caller-supplied public key.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
