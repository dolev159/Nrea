#!/usr/bin/env bash
# Verifies published NREA GitHub release assets with curl and Python 3.
# Downloads the Windows, Linux and macOS binaries plus their .sha256 files,
# validates release metadata and SHA-256 digests, and on Linux runs smoke
# checks on the downloaded Linux binary (version, doctor, scan).
#
# Usage:
#   bash scripts/verify-release.sh
#   bash scripts/verify-release.sh --version v2.0.0-rc.1
#   bash scripts/verify-release.sh --keep-downloads
#   bash scripts/verify-release.sh --skip-smoke
#
# Exit codes: 0 all checks passed, 1 any check failed.
set -eu

VERSION="v2.0.0-rc.1"
WORK_DIR=""
KEEP_DOWNLOADS=0
SKIP_SMOKE=0
LINUX_PIN=""
PUBLIC_KEY=""
SIGNATURE=""
MINIMUM=""
METADATA_FILE=""
METADATA_PUBLIC_KEY=""
METADATA_KEYRING=""
REVOCATION_LIST=""
REVOCATION_PUBLIC_KEY=""
REVOCATION_KEYRING=""
METADATA_FLOOR=""
METADATA_LEDGER=""
METADATA_LEDGER_PUBLIC_KEY=""
METADATA_LEDGER_KEYRING=""
METADATA_LEDGER_REQUIRE_LATEST=0
METADATA_LEDGER_EXPECTED_HEAD=""
UPDATE_METADATA_FLOOR=0
METADATA_NOW=""
REPO="dolev159/Nrea"

usage() {
    cat <<'EOF'
Usage: verify-release.sh [options]
  Specify each option at most once, including aliases.
  --version <tag>     Release tag to verify (default: v2.0.0-rc.1; use "latest" for latest)
  --work-dir <dir>    Empty/nonexistent directory for downloads (default: unique temp dir)
  --keep-downloads    Keep the work directory after verification
  --skip-smoke        Verify downloads without executing the Linux binary
  --linux-sha256 HEX  Also require a trusted Linux digest for an explicit tag
  --publisher-key PEM Trusted Ed25519 key for --signature or --metadata; requires --minimum-tag
  --signature FILE    Detached release signature; verify before smoke
  --minimum-tag TAG   Trusted inclusive stable version floor, e.g. v1.0.0
  --metadata FILE     Verify offline nrea-release-metadata-v1 JSON against downloaded assets
  --metadata-public-key PEM  Metadata signer (defaults to --publisher-key when supplied)
  --metadata-keyring FILE  Trusted nrea-release-keyring-v1 JSON for --metadata (requires --metadata)
  --metadata-now UTC  Deterministic UTC timestamp for metadata/revocation checks
  --revocation-list FILE  Optional v1 unsigned or v2 signed revocation list for metadata checks
  --revocation-public-key PEM  Trusted Ed25519 public key for signed v2 revocation lists
  --revocation-keyring FILE  Trusted nrea-release-keyring-v1 JSON for signed v2 revocation signer rotation
  --metadata-floor FILE  Persisted nrea-metadata-floor-v1 file for metadata checks/update
  --update-metadata-floor  Advance --metadata-floor after successful metadata verification
  --metadata-ledger FILE  Require metadata to be recorded in a local signed transparency ledger
  --metadata-ledger-public-key PEM  Trusted Ed25519 public key for the metadata ledger
  --metadata-ledger-keyring FILE  Trusted nrea-release-keyring-v1 JSON for ledger signer rotation
  --metadata-ledger-expected-head SHA256  Require an independently approved exact ledger head
  --metadata-ledger-require-latest  Require the metadata to be the latest ledger entry
  --repo <owner/repo> GitHub repository (default: dolev159/Nrea)
  -h, --help          Show this help
EOF
}

seen_options=" "
while [ $# -gt 0 ]; do
    case "$1" in
        -Version) option=--version ;;
        -WorkDir) option=--work-dir ;;
        -Repo) option=--repo ;;
        -SkipSmoke) option=--skip-smoke ;;
        -KeepDownloads) option=--keep-downloads ;;
        *) option="$1" ;;
    esac
    if [[ "$seen_options" == *" $option "* ]]; then
        echo "Duplicate option: $option" >&2
        exit 1
    fi
    seen_options+="$option "
    case "$option" in
        --version|--work-dir|--repo|--linux-sha256|--publisher-key|--signature|--minimum-tag|--metadata|--metadata-public-key|--metadata-keyring|--metadata-now|--revocation-list|--revocation-public-key|--revocation-keyring|--metadata-floor|--metadata-ledger|--metadata-ledger-public-key|--metadata-ledger-keyring)
            [[ -n "${2:-}" && "$2" != -* ]] || { echo "Missing value for $1" >&2; exit 1; } ;;
    esac
    case "$option" in
        --publisher-key) PUBLIC_KEY="$2"; shift 2 ;;
        --signature) SIGNATURE="$2"; shift 2 ;;
        --minimum-tag) MINIMUM="$2"; shift 2 ;;
        --metadata) METADATA_FILE="$2"; shift 2 ;;
        --metadata-public-key) METADATA_PUBLIC_KEY="$2"; shift 2 ;;
        --metadata-keyring) METADATA_KEYRING="$2"; shift 2 ;;
        --metadata-now) METADATA_NOW="$2"; shift 2 ;;
        --revocation-list) REVOCATION_LIST="$2"; shift 2 ;;
        --revocation-public-key) REVOCATION_PUBLIC_KEY="$2"; shift 2 ;;
        --revocation-keyring) REVOCATION_KEYRING="$2"; shift 2 ;;
        --metadata-floor) METADATA_FLOOR="$2"; shift 2 ;;
        --update-metadata-floor) UPDATE_METADATA_FLOOR=1; shift ;;
        --metadata-ledger) METADATA_LEDGER="$2"; shift 2 ;;
        --metadata-ledger-public-key) METADATA_LEDGER_PUBLIC_KEY="$2"; shift 2 ;;
        --metadata-ledger-keyring) METADATA_LEDGER_KEYRING="$2"; shift 2 ;;
        --metadata-ledger-expected-head)
            if [[ -n "$METADATA_LEDGER_EXPECTED_HEAD" || ! "${2:-}" =~ ^[0-9a-f]{64}$ ]]; then
                echo 'Supply --metadata-ledger-expected-head once with a lowercase SHA-256 digest' >&2
                exit 1
            fi
            METADATA_LEDGER_EXPECTED_HEAD="$2"; shift 2 ;;
        --metadata-ledger-require-latest) METADATA_LEDGER_REQUIRE_LATEST=1; shift ;;
        --linux-sha256)
            [[ "$2" =~ ^[0-9A-Fa-f]{64}$ ]] || { echo 'Invalid SHA-256 pin' >&2; exit 1; }
            LINUX_PIN="$2"; shift 2 ;;
        --version) VERSION="${2:-}"; shift 2 ;;
        --work-dir) WORK_DIR="${2:-}"; shift 2 ;;
        --keep-downloads) KEEP_DOWNLOADS=1; shift ;;
        --skip-smoke) SKIP_SMOKE=1; shift ;;
        --repo) REPO="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -n "$PUBLIC_KEY$SIGNATURE$MINIMUM" ]]; then
    if [[ -z "$PUBLIC_KEY" || -z "$SIGNATURE$METADATA_FILE" || -z "$MINIMUM" || "$REPO" != dolev159/Nrea ]]; then
        echo 'Use --publisher-key, --minimum-tag and --signature or --metadata for dolev159/Nrea' >&2
        exit 1
    fi
    if [[ -n "$SIGNATURE" ]]; then
        set -- "$PUBLIC_KEY" "$SIGNATURE" "$MINIMUM"
    elif [[ -n "$METADATA_PUBLIC_KEY$METADATA_KEYRING" ]]; then
        echo 'Use only one trusted key for metadata without a detached signature' >&2
        exit 1
    fi
    if [[ -n "$METADATA_FILE" && -z "$METADATA_PUBLIC_KEY$METADATA_KEYRING" ]]; then
        METADATA_PUBLIC_KEY="$PUBLIC_KEY"
    fi
elif [[ -z "$METADATA_FILE" ]]; then
    echo 'WARNING: No publisher signature or rollback policy requested' >&2
fi
if [[ -n "$METADATA_LEDGER_EXPECTED_HEAD" && -z "$METADATA_LEDGER" ]]; then
    echo 'Use --metadata-ledger-expected-head with --metadata-ledger' >&2
    exit 1
fi
if [[ -n "$METADATA_FILE" || -n "$METADATA_PUBLIC_KEY" || -n "$METADATA_KEYRING" || -n "$METADATA_NOW" || -n "$REVOCATION_LIST" || -n "$REVOCATION_PUBLIC_KEY" || -n "$REVOCATION_KEYRING" || -n "$METADATA_FLOOR" || "$UPDATE_METADATA_FLOOR" -eq 1 || -n "$METADATA_LEDGER" || -n "$METADATA_LEDGER_PUBLIC_KEY" || -n "$METADATA_LEDGER_KEYRING" || "$METADATA_LEDGER_REQUIRE_LATEST" -eq 1 ]]; then
    if [[ "$REPO" != dolev159/Nrea || -z "$METADATA_FILE" ]]; then
        echo 'Use --metadata with --metadata-public-key or --metadata-keyring for signed metadata checks' >&2
        exit 1
    fi
    if [[ -n "$METADATA_PUBLIC_KEY" && -n "$METADATA_KEYRING" ]]; then
        echo 'Use either --metadata-public-key or --metadata-keyring, not both' >&2
        exit 1
    fi
    if [[ -z "$METADATA_PUBLIC_KEY" && -z "$METADATA_KEYRING" ]]; then
        echo 'Use --metadata with --metadata-public-key or --metadata-keyring for signed metadata checks' >&2
        exit 1
    fi
    if [[ -n "$REVOCATION_PUBLIC_KEY" && -z "$REVOCATION_LIST" ]]; then
        echo 'Use --revocation-public-key with --revocation-list' >&2
        exit 1
    fi
    if [[ -n "$REVOCATION_KEYRING" && -z "$REVOCATION_LIST" ]]; then
        echo 'Use --revocation-keyring with --revocation-list' >&2
        exit 1
    fi
    if [[ -n "$REVOCATION_PUBLIC_KEY" && -n "$REVOCATION_KEYRING" ]]; then
        echo 'Use either --revocation-public-key or --revocation-keyring, not both' >&2
        exit 1
    fi
    if [[ "$UPDATE_METADATA_FLOOR" -eq 1 && -z "$METADATA_FLOOR" ]]; then
        echo 'Use --update-metadata-floor with --metadata-floor' >&2
        exit 1
    fi
    if [[ -n "$METADATA_LEDGER_PUBLIC_KEY" && -n "$METADATA_LEDGER_KEYRING" ]]; then
        echo 'Use either --metadata-ledger-public-key or --metadata-ledger-keyring, not both' >&2
        exit 1
    fi
    if [[ ( -n "$METADATA_LEDGER_PUBLIC_KEY" || -n "$METADATA_LEDGER_KEYRING" ) && -z "$METADATA_LEDGER" ]]; then
        echo 'Use metadata ledger trust options with --metadata-ledger' >&2
        exit 1
    fi
    if [[ "$METADATA_LEDGER_REQUIRE_LATEST" -eq 1 && -z "$METADATA_LEDGER" ]]; then
        echo 'Use --metadata-ledger-require-latest with --metadata-ledger' >&2
        exit 1
    fi
    if [[ -n "$METADATA_LEDGER" && -z "$METADATA_LEDGER_PUBLIC_KEY" && -z "$METADATA_LEDGER_KEYRING" ]]; then
        echo 'Use --metadata-ledger with --metadata-ledger-public-key or --metadata-ledger-keyring' >&2
        exit 1
    fi
fi
if [[ -n "$LINUX_PIN" && "$VERSION" == latest ]]; then
    echo 'Use an explicit release tag with --linux-sha256' >&2
    exit 1
fi
[[ "$REPO" =~ ^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$ ]] || exit 1
[[ "$VERSION" == latest || "$VERSION" =~ ^v[0-9][0-9A-Za-z.+-]*$ ]] || exit 1
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CHECKS="$SCRIPT_DIR/release_checks.py"
for tool in curl python3; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

WORK_DIR_ACTIVE=""
cleanup() {
    if [ -n "$WORK_DIR_ACTIVE" ] && [ -d "$WORK_DIR_ACTIVE" ]; then
        if [ "$KEEP_DOWNLOADS" -eq 1 ]; then
            echo "Downloads kept in: $WORK_DIR_ACTIVE"
        else
            rm -rf -- "$WORK_DIR_ACTIVE"
        fi
    fi
}
trap cleanup EXIT

fail() {
    echo "RESULT: FAIL - $*"
    exit 1
}

if [ -n "$WORK_DIR" ]; then
    mkdir -p -- "$WORK_DIR" || fail "Could not create work directory"
    WORK_DIR=$(cd -- "$WORK_DIR" && pwd -P) || fail "Invalid work directory"
    contents=$(find "$WORK_DIR" -mindepth 1 -maxdepth 1 -print -quit) || fail "Cannot list work directory"
    [ -z "$contents" ] || fail "--work-dir must be empty"
fi
WORK_DIR_ACTIVE=$(mktemp -d "${WORK_DIR:-${TMPDIR:-/tmp}}/nrea-verify-XXXXXX") || fail "Cannot create private work directory"

DOWNLOAD_DIR="$WORK_DIR_ACTIVE/assets"
SMOKE_DIR="$WORK_DIR_ACTIVE/smoke"
mkdir -p -- "$DOWNLOAD_DIR" "$SMOKE_DIR"

echo "Fetching release metadata for '$VERSION' from $REPO ..."
META_FILE="$WORK_DIR_ACTIVE/release.json"
if [ "$VERSION" = "latest" ]; then
    API_URL="https://api.github.com/repos/$REPO/releases/latest"
else
    API_URL="https://api.github.com/repos/$REPO/releases/tags/$VERSION"
fi
if ! curl -q -fsSL --proto =https --retry 3 --max-filesize 4194304 -H "Accept: application/vnd.github+json" -H "User-Agent: nrea-verify-release" "$API_URL" -o "$META_FILE"; then
    fail "Could not fetch release metadata for '$VERSION' from $API_URL"
fi

PLAN="$WORK_DIR_ACTIVE/downloads.txt"
python3 -I "$CHECKS" plan "$META_FILE" "$VERSION" > "$PLAN" || fail "Invalid release metadata"
{
    read -r TAG
    echo "Release: $TAG"
    while read -r name size; do
        url="https://github.com/$REPO/releases/download/$TAG/$name"
        curl -q -fsSL --proto =https --retry 3 --max-filesize "$size" -H "User-Agent: nrea-verify-release" \
            "$url" -o "$DOWNLOAD_DIR/$name" || fail "Failed to download $name"
    done
} < "$PLAN"
python3 -I "$CHECKS" verify "$META_FILE" "$TAG" "$DOWNLOAD_DIR" "$LINUX_PIN" "$@" || fail "Asset verification failed"

if [ -n "$METADATA_LEDGER" ]; then
    LEDGER_ARGS=(--ledger "$METADATA_LEDGER" --metadata "$METADATA_FILE" --out "$WORK_DIR_ACTIVE/recorded.json")
    if [ -n "$METADATA_LEDGER_PUBLIC_KEY" ]; then LEDGER_ARGS+=(--public-key "$METADATA_LEDGER_PUBLIC_KEY"); fi
    if [ -n "$METADATA_LEDGER_KEYRING" ]; then LEDGER_ARGS+=(--keyring "$METADATA_LEDGER_KEYRING"); fi
    if [ "$METADATA_LEDGER_REQUIRE_LATEST" -eq 1 ]; then LEDGER_ARGS+=(--require-latest); fi
    if [ -n "$METADATA_LEDGER_EXPECTED_HEAD" ]; then LEDGER_ARGS+=(--expected-head "$METADATA_LEDGER_EXPECTED_HEAD"); fi
    if ! python3 -I "$SCRIPT_DIR/verify_recorded_metadata.py" "${LEDGER_ARGS[@]}" > "$WORK_DIR_ACTIVE/release-ledger-verify.json"; then
        cat "$WORK_DIR_ACTIVE/release-ledger-verify.json" >&2 || true
        fail "Release transparency ledger verification failed"
    fi
    METADATA_FILE="$WORK_DIR_ACTIVE/recorded.json"
fi

if [ -n "$METADATA_FILE" ]; then
    META_ARGS=(verify --metadata "$METADATA_FILE" --assets-dir "$DOWNLOAD_DIR" --require-tag "$TAG" --min-tag "${MINIMUM:-$TAG}" --json)
    if [[ -n "$METADATA_PUBLIC_KEY" ]]; then META_ARGS+=(--public-key "$METADATA_PUBLIC_KEY"); fi
    if [[ -n "$METADATA_KEYRING" ]]; then META_ARGS+=(--keyring "$METADATA_KEYRING"); fi
    if [ -n "$METADATA_NOW" ]; then META_ARGS+=(--now "$METADATA_NOW"); fi
    if [ -n "$REVOCATION_LIST" ]; then META_ARGS+=(--revocation-list "$REVOCATION_LIST"); fi
    if [ -n "$REVOCATION_PUBLIC_KEY" ]; then META_ARGS+=(--revocation-public-key "$REVOCATION_PUBLIC_KEY"); fi
    if [ -n "$REVOCATION_KEYRING" ]; then META_ARGS+=(--revocation-keyring "$REVOCATION_KEYRING"); fi
    if [ -n "$METADATA_FLOOR" ]; then META_ARGS+=(--floor-file "$METADATA_FLOOR"); fi
    if [ "$UPDATE_METADATA_FLOOR" -eq 1 ]; then META_ARGS+=(--update-floor); fi
    if ! python3 -I "$SCRIPT_DIR/release_metadata.py" "${META_ARGS[@]}" > "$WORK_DIR_ACTIVE/release-metadata-verify.json"; then
        cat "$WORK_DIR_ACTIVE/release-metadata-verify.json" >&2 || true
        fail "Signed release metadata verification failed"
    fi
    echo "Signed release metadata verified for $TAG"
    if [ -n "$METADATA_LEDGER" ]; then echo "Release metadata recorded in transparency ledger for $TAG"; fi
fi

if [ "$SKIP_SMOKE" -eq 1 ]; then
    SMOKE_SUMMARY="SKIPPED (--skip-smoke)"
elif [ "$(uname -s)" != Linux ]; then
    SMOKE_SUMMARY="SKIPPED (requires Linux)"
else
    case "$(uname -m)" in
        x86_64|amd64) linux_bin="$DOWNLOAD_DIR/nrea-linux-x86_64" ;;
        aarch64|arm64) linux_bin="$DOWNLOAD_DIR/nrea-linux-aarch64" ;;
        *)
            SMOKE_SUMMARY="SKIPPED (unsupported Linux architecture)"
            linux_bin=""
            ;;
    esac
fi
if [ -n "${linux_bin:-}" ] && [ "$SKIP_SMOKE" -eq 0 ] && [ "$(uname -s)" = Linux ]; then
    version="${TAG#v}"
    fixture="$(cd -- "$SCRIPT_DIR/.." && pwd)/fixtures/generic-release"
    chmod +x -- "$linux_bin" || fail "Cannot make verified binary executable"
    output=$("$linux_bin" --version) || fail "Version smoke failed"
    [ "$output" = "nrea $version" ] || fail "Unexpected CLI version"
    "$linux_bin" doctor --json "$SMOKE_DIR/doctor.json" || fail "Doctor smoke failed"
    python3 -I "$CHECKS" smoke "$SMOKE_DIR/doctor.json" "$version" || fail "Invalid doctor output"
    "$linux_bin" scan "$fixture" --json "$SMOKE_DIR/scan.json" --fail-on critical || fail "Scan smoke failed"
    python3 -I "$CHECKS" smoke "$SMOKE_DIR/scan.json" "$version" "$WORK_DIR_ACTIVE" "$fixture" || fail "Invalid scan output"
    SMOKE_SUMMARY="PASS (version, doctor, scan)"
fi
echo "RESULT: PASS - release $TAG assets downloaded, checksums verified, smoke: $SMOKE_SUMMARY"
exit 0
