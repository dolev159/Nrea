#!/usr/bin/env bash
# Verifies published NREA GitHub release assets with curl and sha256sum.
# Downloads the Windows, Linux and macOS binaries plus their .sha256 files,
# validates release metadata and SHA-256 digests, and on Linux runs smoke
# checks on the downloaded Linux binary (version, doctor, scan).
#
# Usage:
#   bash scripts/verify-release.sh
#   bash scripts/verify-release.sh --version v0.5.0
#   bash scripts/verify-release.sh --keep-downloads
#   bash scripts/verify-release.sh --skip-smoke
#
# Exit codes: 0 all checks passed, 1 any check failed.
set -u

VERSION="v0.5.0"
WORK_DIR=""
KEEP_DOWNLOADS=0
SKIP_SMOKE=0
REPO="dolev159/Nrea"

usage() {
    cat <<'EOF'
Usage: verify-release.sh [options]
  --version <tag>     Release tag to verify (default: v0.5.0; use "latest" for latest)
  --work-dir <dir>    Empty/nonexistent directory for downloads (default: unique temp dir)
  --keep-downloads    Keep the work directory after verification
  --skip-smoke        Verify checksums only; skip Linux binary smoke checks
  --repo <owner/repo> GitHub repository (default: dolev159/Nrea)
  -h, --help          Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version|-Version) VERSION="${2:-}"; shift 2 ;;
        --work-dir|-WorkDir) WORK_DIR="${2:-}"; shift 2 ;;
        --keep-downloads|-KeepDownloads) KEEP_DOWNLOADS=1; shift ;;
        --skip-smoke|-SkipSmoke) SKIP_SMOKE=1; shift ;;
        --repo|-Repo) REPO="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

BINARIES=(
    "nrea-windows-x86_64.exe"
    "nrea-linux-x86_64"
    "nrea-macos-x86_64"
)
EXPECTED_ASSETS=(
    "nrea-windows-x86_64.exe"
    "nrea-windows-x86_64.exe.sha256"
    "nrea-linux-x86_64"
    "nrea-linux-x86_64.sha256"
    "nrea-macos-x86_64"
    "nrea-macos-x86_64.sha256"
)

for tool in curl sha256sum awk sed grep; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "RESULT: FAIL - required tool not found: $tool" >&2
        exit 1
    fi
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
    if [ -e "$WORK_DIR" ] && [ ! -d "$WORK_DIR" ]; then
        fail "--work-dir must be a directory, not a file: $WORK_DIR"
    fi
    if [ -d "$WORK_DIR" ]; then
        if [ -n "$(find "$WORK_DIR" -mindepth 1 -maxdepth 1 2>/dev/null | head -n 1)" ]; then
            fail "--work-dir must be empty or not exist yet (it is cleaned up unless --keep-downloads): $WORK_DIR"
        fi
    else
        mkdir -p -- "$WORK_DIR" || fail "Could not create work directory: $WORK_DIR"
    fi
    WORK_DIR_ACTIVE="$(cd -- "$WORK_DIR" && pwd)"
else
    WORK_DIR_ACTIVE="$(mktemp -d "${TMPDIR:-/tmp}/nrea-verify-XXXXXX")" || fail "Could not create a temporary directory"
fi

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
if ! curl -fsSL --retry 3 -H "Accept: application/vnd.github+json" -H "User-Agent: nrea-verify-release" "$API_URL" -o "$META_FILE"; then
    fail "Could not fetch release metadata for '$VERSION' from $API_URL"
fi

TAG="$(grep -Eo '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' "$META_FILE" | head -n 1 | sed -E 's/.*"([^"]*)"$/\1/')"
[ -n "$TAG" ] || fail "Release metadata did not include a tag name."
if [ "$VERSION" != "latest" ] && [ "$TAG" != "$VERSION" ]; then
    fail "Release tag mismatch: requested '$VERSION', got '$TAG'."
fi
DRAFT_FLAG="$(grep -Eo '"draft"[[:space:]]*:[[:space:]]*(true|false)' "$META_FILE" | head -n 1 | sed -E 's/.*:[[:space:]]*//')"
if [ "$DRAFT_FLAG" != "false" ]; then
    fail "Release '$TAG' is a draft or draft flag missing; refusing to verify unpublished assets."
fi
RELEASE_URL="$(grep -Eo '"html_url"[[:space:]]*:[[:space:]]*"[^"]*"' "$META_FILE" | head -n 1 | sed -E 's/.*"(https[^"]*)"$/\1/')"
echo "Release: $TAG (not draft, source: GitHub REST API, url: ${RELEASE_URL:-unknown})"

MISSING=()
for name in "${EXPECTED_ASSETS[@]}"; do
    escaped="$(printf '%s' "$name" | sed 's/[.[\*^$()+?{}|]/\\&/g')"
    if ! grep -Eq "\"name\"[[:space:]]*:[[:space:]]*\"${escaped}\"" "$META_FILE"; then
        MISSING+=("$name")
    fi
done
if [ "${#MISSING[@]}" -gt 0 ]; then
    fail "Release '$TAG' is missing expected asset(s): ${MISSING[*]}"
fi

EXTRA=()
ASSETS_BLOB="$(tr -d '\r\n' < "$META_FILE" | sed -n 's/.*"assets":\[\(.*\)\],"tarball_url".*/\1/p')"
if [ -n "$ASSETS_BLOB" ]; then
    while IFS= read -r api_name; do
        [ -n "$api_name" ] || continue
        is_expected=0
        for name in "${EXPECTED_ASSETS[@]}"; do
            if [ "$api_name" = "$name" ]; then is_expected=1; break; fi
        done
        if [ "$is_expected" -eq 0 ]; then EXTRA+=("$api_name"); fi
    done < <(printf '%s' "$ASSETS_BLOB" | grep -Eo '"name"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"$/\1/')
fi
if [ "${#EXTRA[@]}" -gt 0 ]; then
    echo "WARNING: Release '$TAG' contains unexpected extra asset(s) (not downloaded, not a failure): ${EXTRA[*]}" >&2
else
    echo "Asset set: 6 expected assets present, no unexpected extras."
fi

echo "Downloading 6 assets to a temporary directory ..."
for name in "${EXPECTED_ASSETS[@]}"; do
    url="https://github.com/$REPO/releases/download/$TAG/$name"
    if ! curl -fsSL --retry 3 -H "User-Agent: nrea-verify-release" "$url" -o "$DOWNLOAD_DIR/$name"; then
        fail "Failed to download $name from $url"
    fi
    if [ ! -s "$DOWNLOAD_DIR/$name" ]; then
        fail "Downloaded asset is empty or missing: $name"
    fi
done

FAILURES=()
ROW_ASSET=()
ROW_BYTES=()
ROW_SHA=()
ROW_SMOKE=()
COMPUTED_LINES=()
VERIFIED_BINARIES=()

file_size() {
    wc -c < "$1" | tr -d '[:space:]'
}

lower() {
    printf '%s' "$1" | tr 'A-F' 'a-f'
}

for binary in "${BINARIES[@]}"; do
    bin_path="$DOWNLOAD_DIR/$binary"
    sha_path="$DOWNLOAD_DIR/$binary.sha256"
    bytes="$(file_size "$bin_path")"
    sha_status="MATCH"
    if [ ! -s "$sha_path" ]; then
        sha_status="FAIL (empty or missing .sha256)"
        FAILURES+=("Checksum file missing or empty: $binary.sha256")
    else
        raw="$(cat -- "$sha_path")"
        raw="${raw//$'\r'/}"
        if [ -z "$raw" ] || [[ "$raw" == *$'\n'* ]]; then
            sha_status="FAIL (format: expected one line)"
            FAILURES+=("Checksum file $binary.sha256 must contain exactly one non-empty line.")
        elif [[ "$raw" =~ ^([0-9A-Fa-f]{64})\ \ (.+)$ ]]; then
            expected="$(lower "${BASH_REMATCH[1]}")"
            listed="${BASH_REMATCH[2]}"
            if [ "$listed" != "$binary" ]; then
                sha_status="FAIL (filename '$listed')"
                FAILURES+=("Checksum file $binary.sha256 lists '$listed' instead of '$binary'.")
            else
                actual="$(sha256sum -- "$bin_path" | awk '{print $1}')"
                actual="$(lower "$actual")"
                COMPUTED_LINES+=("$actual  $binary")
                if [ "$actual" = "$expected" ]; then
                    sha_status="MATCH"
                else
                    sha_status="MISMATCH"
                    FAILURES+=("SHA-256 mismatch for $binary: expected $expected, got $actual")
                fi
            fi
        else
            sha_status="FAIL (format: expected '<sha256>  <filename>')"
            FAILURES+=("Checksum file $binary.sha256 has unexpected format.")
        fi
    fi
    if [ "$sha_status" = "MATCH" ]; then
        VERIFIED_BINARIES+=("$binary")
    fi
    ROW_ASSET+=("$binary")
    ROW_BYTES+=("$bytes")
    ROW_SHA+=("$sha_status")
    ROW_SMOKE+=("-")
    if [ "$sha_status" = "MATCH" ]; then
        sha_row="checksum file (format checked)"
    else
        sha_row="checksum file (FAIL)"
    fi
    ROW_ASSET+=("$binary.sha256")
    ROW_BYTES+=("$(file_size "$sha_path")")
    ROW_SHA+=("$sha_row")
    ROW_SMOKE+=("-")
done

UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
VERSION_NUMBER="${TAG#v}"
SMOKE_SUMMARY="SKIPPED"
SMOKE_RESULTS=()

run_smoke() {
    local label="$1" detail="$2" status="$3"
    SMOKE_RESULTS+=("[$status] $label: $detail")
}

if [ "$SKIP_SMOKE" -eq 1 ]; then
    SMOKE_SUMMARY="SKIPPED (--skip-smoke)"
    echo "Smoke checks skipped by --skip-smoke; checksums only."
elif [ "$UNAME_S" != "Linux" ]; then
    SMOKE_SUMMARY="SKIPPED (host is $UNAME_S, Linux binary cannot be executed here)"
    echo "Smoke checks skipped: host is $UNAME_S; only Linux smoke is supported by this script."
elif [[ " ${VERIFIED_BINARIES[*]} " != *" nrea-linux-x86_64 "* ]]; then
    SMOKE_SUMMARY="SKIPPED (checksum not verified)"
    FAILURES+=("Linux smoke test refused: downloaded binary did not pass SHA-256 verification.")
    echo "Smoke checks refused: checksum verification did not pass; binary was not executed."
else
    linux_bin="$DOWNLOAD_DIR/nrea-linux-x86_64"
    chmod +x -- "$linux_bin" 2>/dev/null || true
    smoke_failed=0

    ver_out="$("$linux_bin" --version 2>&1)"
    ver_code=$?
    ver_out="$(printf '%s' "$ver_out" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [ "$ver_code" -eq 0 ] && printf '%s' "$ver_out" | grep -Eq "^nrea[[:space:]]+${VERSION_NUMBER}([[:space:]]|$)"; then
        run_smoke "--version" "$ver_out" "PASS"
    else
        smoke_failed=1
        FAILURES+=("Linux smoke --version failed: exit $ver_code, output '$ver_out' (expected prefix 'nrea $VERSION_NUMBER')")
        run_smoke "--version" "exit $ver_code, output '$ver_out'" "FAIL"
    fi

    doctor_json="$SMOKE_DIR/doctor.json"
    if "$linux_bin" doctor --json "$doctor_json" >/dev/null 2>&1 && [ -s "$doctor_json" ] \
        && grep -Eq '"name"[[:space:]]*:[[:space:]]*"nrea"' "$doctor_json" \
        && grep -Eq "\"version\"[[:space:]]*:[[:space:]]*\"${VERSION_NUMBER}\"" "$doctor_json"; then
        run_smoke "doctor --json" "tool nrea $VERSION_NUMBER" "PASS"
    else
        smoke_failed=1
        FAILURES+=("Linux smoke doctor failed (exit or JSON content mismatch).")
        run_smoke "doctor --json" "failed (exit or JSON content mismatch)" "FAIL"
    fi

    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
    FIXTURE="$REPO_ROOT/fixtures/generic-release"
    scan_json="$SMOKE_DIR/scan.json"
    if [ ! -d "$FIXTURE" ]; then
        smoke_failed=1
        FAILURES+=("Linux smoke scan failed: fixture directory not found: fixtures/generic-release")
        run_smoke "scan fixtures/generic-release" "fixture fixtures/generic-release not found" "FAIL"
    elif "$linux_bin" scan "$FIXTURE" --json "$scan_json" --fail-on critical >/dev/null 2>&1 && [ -s "$scan_json" ] \
        && grep -Eq '"schema_version"' "$scan_json" \
        && grep -Eq "\"version\"[[:space:]]*:[[:space:]]*\"${VERSION_NUMBER}\"" "$scan_json" \
        && ! grep -Fq -- "$WORK_DIR_ACTIVE" "$scan_json" \
        && ! grep -Fq -- "$FIXTURE" "$scan_json"; then
        files_scanned="$(sed -n 's/.*"files_scanned"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$scan_json" | head -n 1)"
        findings_count="$(grep -c '"rule_id"' "$scan_json" || true)"
        run_smoke "scan fixtures/generic-release" "${files_scanned:-?} files, $findings_count findings, exit 0 with --fail-on critical, no local paths" "PASS"
    else
        smoke_failed=1
        FAILURES+=("Linux smoke scan failed (exit, JSON content mismatch, or local path in report).")
        run_smoke "scan fixtures/generic-release" "failed (exit, JSON content mismatch, or local path in report)" "FAIL"
    fi

    if [ "$smoke_failed" -eq 0 ]; then
        SMOKE_SUMMARY="PASS (version, doctor, scan)"
    else
        SMOKE_SUMMARY="FAIL"
    fi
    echo ""
    echo "Linux smoke checks:"
    for line in "${SMOKE_RESULTS[@]}"; do
        echo "  $line"
    done
fi

if [ "${#SMOKE_RESULTS[@]}" -eq 0 ] && [ "$SMOKE_SUMMARY" = "SKIPPED" ]; then
    SMOKE_SUMMARY="SKIPPED (host is $UNAME_S)"
fi
for i in "${!ROW_ASSET[@]}"; do
    if [ "${ROW_ASSET[$i]}" = "nrea-linux-x86_64" ]; then
        ROW_SMOKE[$i]="$SMOKE_SUMMARY"
    fi
done

echo ""
echo "Release verification summary ($TAG):"
printf '%-32s %10s %-34s %s\n' "Asset" "Bytes" "SHA-256" "Smoke"
printf '%-32s %10s %-34s %s\n' "-----" "-----" "-------" "-----"
for i in "${!ROW_ASSET[@]}"; do
    printf '%-32s %10s %-34s %s\n' "${ROW_ASSET[$i]}" "${ROW_BYTES[$i]}" "${ROW_SHA[$i]}" "${ROW_SMOKE[$i]}"
done
echo "Computed SHA-256:"
if [ "${#COMPUTED_LINES[@]}" -gt 0 ]; then
    for line in "${COMPUTED_LINES[@]}"; do
        echo "  $line"
    done
fi

if [ "${#FAILURES[@]}" -gt 0 ]; then
    echo ""
    echo "FAILED checks:"
    for f in "${FAILURES[@]}"; do
        echo "  - $f"
    done
    exit 1
fi
echo ""
echo "RESULT: PASS - release $TAG assets downloaded, checksums verified, smoke: $SMOKE_SUMMARY"
exit 0
