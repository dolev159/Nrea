#!/usr/bin/env bash
# Read-only NREA pre-commit gate.
#
# Runs `nrea scan` against a directory without --json/--sarif/--html outputs and
# never calls protect/harden, so source files are not modified.
#
# Options (also settable through environment variables):
#   --path <dir>        NREA_PRECOMMIT_PATH      default: .
#   --profile <name>    NREA_PRECOMMIT_PROFILE   default: standard
#   --fail-on <level>   NREA_PRECOMMIT_FAIL_ON   default: high
#   --baseline <file>   NREA_PRECOMMIT_BASELINE  optional previous scan JSON report
#   --nrea <binary>     NREA_BIN                 default: nrea
#
# Exit codes: 0 = pass, 1 = findings at/above threshold, 2 = usage/IO error.
set -u

NREA_BIN="${NREA_BIN:-nrea}"
SCAN_PATH="${NREA_PRECOMMIT_PATH:-.}"
PROFILE="${NREA_PRECOMMIT_PROFILE:-standard}"
FAIL_ON="${NREA_PRECOMMIT_FAIL_ON:-high}"
BASELINE="${NREA_PRECOMMIT_BASELINE:-}"

usage() {
    printf '%s\n' \
        'Usage: pre-commit-nrea.sh [--path <dir>] [--profile <name>] [--fail-on <level>] [--baseline <file>] [--nrea <binary>]' \
        'Runs a read-only NREA scan (no report files are written).'
}

die_usage() {
    printf 'nrea pre-commit: %s\n' "$*" >&2
    exit 2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --path)
            [ "$#" -ge 2 ] || die_usage "--path requires a value"
            SCAN_PATH="$2"
            shift 2
            ;;
        --path=*)
            SCAN_PATH="${1#*=}"
            shift
            ;;
        --profile)
            [ "$#" -ge 2 ] || die_usage "--profile requires a value"
            PROFILE="$2"
            shift 2
            ;;
        --profile=*)
            PROFILE="${1#*=}"
            shift
            ;;
        --fail-on)
            [ "$#" -ge 2 ] || die_usage "--fail-on requires a value"
            FAIL_ON="$2"
            shift 2
            ;;
        --fail-on=*)
            FAIL_ON="${1#*=}"
            shift
            ;;
        --baseline)
            [ "$#" -ge 2 ] || die_usage "--baseline requires a value"
            BASELINE="$2"
            shift 2
            ;;
        --baseline=*)
            BASELINE="${1#*=}"
            shift
            ;;
        --nrea)
            [ "$#" -ge 2 ] || die_usage "--nrea requires a value"
            NREA_BIN="$2"
            shift 2
            ;;
        --nrea=*)
            NREA_BIN="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die_usage "unknown argument: $1 (use --help)"
            ;;
    esac
done

if ! command -v "$NREA_BIN" >/dev/null 2>&1; then
    printf 'nrea pre-commit: %s was not found on PATH. Install NREA or pass --nrea / set NREA_BIN.\n' "$NREA_BIN" >&2
    exit 2
fi
if [ ! -d "$SCAN_PATH" ]; then
    printf 'nrea pre-commit: scan path is not a directory: %s\n' "$SCAN_PATH" >&2
    exit 2
fi

if [ -n "$BASELINE" ]; then
    "$NREA_BIN" scan "$SCAN_PATH" --profile "$PROFILE" --fail-on "$FAIL_ON" --baseline "$BASELINE"
else
    "$NREA_BIN" scan "$SCAN_PATH" --profile "$PROFILE" --fail-on "$FAIL_ON"
fi
status=$?

case "$status" in
    0)
        printf 'nrea pre-commit: PASS (no findings at or above %s in %s, profile %s)\n' "$FAIL_ON" "$SCAN_PATH" "$PROFILE"
        exit 0
        ;;
    1)
        printf 'nrea pre-commit: FAIL (findings at or above %s in %s, profile %s). Fix the findings or adjust the gate with --fail-on / NREA_PRECOMMIT_FAIL_ON. The scan was read-only; no files were modified.\n' "$FAIL_ON" "$SCAN_PATH" "$PROFILE" >&2
        exit 1
        ;;
    *)
        printf 'nrea pre-commit: ERROR (nrea scan exited %s; usage or IO error)\n' "$status" >&2
        exit "$status"
        ;;
esac
