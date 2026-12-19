#!/bin/sh
# Installs the NREA CLI on Linux or macOS (x86_64 and aarch64) with SHA-256 verification.
set -eu

DEFAULT_VERSION="latest"
VERSION="$DEFAULT_VERSION"
INSTALL_DIR="${NREA_INSTALL_DIR:-$HOME/.local/bin}"
LOCAL_BINARY=""
LOCAL_CHECKSUM=""
WORK=""
STAGE=""
VERIFIED_DIGEST=""

usage() {
    cat <<'EOF'
Install the NREA CLI on Linux or macOS (x86_64 and aarch64) with SHA-256 verification.

Usage:
  install.sh [--version <tag>] [--install-dir <dir>] [--local-binary <path>] [--local-checksum <path>]

Options:
  --version <tag>         Release tag to install, or latest (default: latest)
  --install-dir <dir>     Destination directory (default: $NREA_INSTALL_DIR or $HOME/.local/bin)
  --local-binary <path>   Install a local Linux/macOS binary instead of downloading
  --local-checksum <path> SHA-256 file for --local-binary (default: <local-binary>.sha256 if present)
  -h, --help              Show this help

Environment:
  NREA_INSTALL_DIR        Default install directory when --install-dir is not given
EOF
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "${STAGE:-}" ] && [ -e "$STAGE" ]; then
        rm -f "$STAGE" || true
    fi
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK" || true
    fi
}
trap cleanup 0
trap 'exit 129' 1
trap 'exit 130' 2
trap 'exit 143' 15

seen_options=" "
while [ "$#" -gt 0 ]; do
    option=${1%%=*}
    case "$1" in -h|--help) usage; exit 0 ;; esac
    case "$option" in
        --version|--install-dir|--local-binary|--local-checksum) ;;
        *) die "unknown option: $1 (use --help)" ;;
    esac
    case "$seen_options" in
        *" $option "*) die "duplicate option: $option" ;;
    esac
    seen_options="$seen_options$option "
    case "$1" in
        *=*) value=${1#*=} ;;
        *)
            [ "$#" -ge 2 ] || die "$option requires a value"
            shift
            case "$1" in --*|-h) die "$option requires a value" ;; esac
            value=$1
            ;;
    esac
    [ -n "$value" ] || die "$option requires a nonempty value"
    case "$option" in
        --version) VERSION=$value ;;
        --install-dir) INSTALL_DIR=$value ;;
        --local-binary) LOCAL_BINARY=$value ;;
        --local-checksum) LOCAL_CHECKSUM=$value ;;
    esac
    shift
done

[ -n "$INSTALL_DIR" ] || die "install directory must not be empty"
if [ -n "$LOCAL_CHECKSUM" ] && [ -z "$LOCAL_BINARY" ]; then
    die "--local-checksum requires --local-binary"
fi
if [ -z "$LOCAL_BINARY" ]; then
    [ -n "$VERSION" ] || die "version must not be empty"
    case "$VERSION" in
        *[!A-Za-z0-9._-]*) die "invalid version tag: $VERSION" ;;
    esac
    case "$VERSION" in
        latest|LATEST) VERSION="latest" ;;
        v*) ;;
        V*) VERSION="v${VERSION#?}" ;;
        *) VERSION="v$VERSION" ;;
    esac
fi

OS_NAME=$(uname -s)
ARCH_NAME=$(uname -m)
case "$OS_NAME" in
    Linux) OS="linux" ;;
    Darwin) OS="macos" ;;
    *) die "unsupported operating system: $OS_NAME (supported: Linux and macOS)" ;;
esac
case "$ARCH_NAME" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) die "unsupported architecture: $ARCH_NAME on $OS_NAME (supported: x86_64 and aarch64)" ;;
esac

if [ "$OS" = "linux" ]; then
    if [ "$ARCH" = "aarch64" ]; then
        ASSET="nrea-linux-aarch64"
    else
        ASSET="nrea-linux-x86_64"
    fi
    HASH_TOOL="sha256sum"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required to verify the download"
else
    if [ "$ARCH" = "aarch64" ]; then
        ASSET="nrea-macos-aarch64"
    else
        ASSET="nrea-macos-x86_64"
    fi
    HASH_TOOL="shasum"
    command -v shasum >/dev/null 2>&1 || die "shasum is required to verify the download"
fi

compute_sha256() {
    if [ "$HASH_TOOL" = "sha256sum" ]; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

verify_sha256() {
    verify_file=$1
    checksum_file=$2
    [ -f "$checksum_file" ] || die "checksum file not found: $checksum_file"
    if [ -n "${3:-}" ]; then
        [ "$(wc -c < "$checksum_file")" -le 256 ] || die "oversized release checksum"
        digest=$(LC_ALL=C awk 'NR == 1 { print substr($0, 1, 64) }' < "$checksum_file")
        if ! printf '%s  %s\n' "$digest" "$3" | cmp -s - "$checksum_file" &&
           ! printf '%s  %s\r\n' "$digest" "$3" | cmp -s - "$checksum_file" &&
           ! printf '%s  %s' "$digest" "$3" | cmp -s - "$checksum_file"; then
            die "expected one release checksum record for $3"
        fi
        expected=$(printf '%s' "$digest" | tr 'A-F' 'a-f')
    else
        expected=$(awk 'NR == 1 { print $1 }' "$checksum_file" | tr -d '\r' | tr 'A-F' 'a-f')
    fi
    [ -n "$expected" ] || die "invalid SHA-256 checksum in $checksum_file"
    case "$expected" in
        *[!0-9a-f]*) die "invalid SHA-256 checksum in $checksum_file" ;;
    esac
    [ "${#expected}" -eq 64 ] || die "invalid SHA-256 checksum in $checksum_file (expected 64 hex characters)"
    actual=$(compute_sha256 "$verify_file" | tr 'A-F' 'a-f')
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for $(basename "$verify_file"): expected $expected, got $actual. Nothing was installed."
    fi
    VERIFIED_DIGEST=$expected
    printf 'SHA-256 verified: %s\n' "$actual"
}

TMP_ROOT="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMP_ROOT/nrea-install.XXXXXX") || die "failed to create temporary directory under $TMP_ROOT"

if [ -n "$LOCAL_BINARY" ]; then
    [ -f "$LOCAL_BINARY" ] || die "local binary not found: $LOCAL_BINARY"
    [ -r "$LOCAL_BINARY" ] || die "local binary is not readable: $LOCAL_BINARY"
    if [ -n "$LOCAL_CHECKSUM" ]; then
        [ -f "$LOCAL_CHECKSUM" ] || die "local checksum file not found: $LOCAL_CHECKSUM"
        checksum_file="$LOCAL_CHECKSUM"
    elif [ -f "$LOCAL_BINARY.sha256" ]; then
        checksum_file="$LOCAL_BINARY.sha256"
    else
        checksum_file=""
    fi
    cp "$LOCAL_BINARY" "$WORK/nrea" || die "failed to copy local binary: $LOCAL_BINARY"
    if [ -n "$checksum_file" ]; then
        verify_sha256 "$WORK/nrea" "$checksum_file"
    else
        printf 'warning: no local .sha256 file found next to %s; installing without checksum verification.\n' "$LOCAL_BINARY" >&2
    fi
    printf 'Using local binary: %s\n' "$LOCAL_BINARY"
else
    if command -v curl >/dev/null 2>&1; then
        download() {
            curl -fsSL --retry 3 -o "$2" "$1"
        }
    elif command -v wget >/dev/null 2>&1; then
        download() {
            wget -q --tries=3 -O "$2" "$1"
        }
    else
        die "curl or wget is required to download NREA"
    fi
    if [ "$VERSION" = "latest" ]; then
        BASE_URL="https://github.com/dolev159/Nrea/releases/latest/download"
    else
        BASE_URL="https://github.com/dolev159/Nrea/releases/download/$VERSION"
    fi
    printf 'Downloading NREA %s (%s) from GitHub releases...\n' "$VERSION" "$ASSET"
    download "$BASE_URL/$ASSET" "$WORK/$ASSET" || die "failed to download $BASE_URL/$ASSET"
    download "$BASE_URL/$ASSET.sha256" "$WORK/$ASSET.sha256" || die "failed to download $BASE_URL/$ASSET.sha256"
    verify_sha256 "$WORK/$ASSET" "$WORK/$ASSET.sha256" "$ASSET"
    mv "$WORK/$ASSET" "$WORK/nrea"
fi

mkdir -p "$INSTALL_DIR" || die "failed to create install directory: $INSTALL_DIR"
[ -d "$INSTALL_DIR" ] || die "install path is not a directory: $INSTALL_DIR"
[ -w "$INSTALL_DIR" ] || die "install directory is not writable: $INSTALL_DIR"

destination="$INSTALL_DIR/nrea"
check_destination() {
    if [ -L "$destination" ] || { [ -e "$destination" ] && [ ! -f "$destination" ]; }; then
        die "install destination must be a regular file or absent: $destination"
    fi
}

check_candidate() {
    [ -f "$STAGE" ] && [ ! -L "$STAGE" ] || die "invalid staged binary"
    if [ -n "$VERIFIED_DIGEST" ]; then
        staged_digest=$(compute_sha256 "$STAGE" | tr 'A-F' 'a-f')
        [ "$staged_digest" = "$VERIFIED_DIGEST" ] || die "staged binary checksum changed"
    else
        cmp -s "$WORK/nrea" "$STAGE" || die "staged binary changed"
    fi
}

check_destination
STAGE=$(mktemp "$INSTALL_DIR/.nrea.tmp.XXXXXX") || die "failed to reserve staged binary"
cp "$WORK/nrea" "$STAGE" || die "failed to stage binary in $INSTALL_DIR"
chmod +rx "$STAGE" || die "failed to make staged binary executable"
check_candidate
version_output=$("$STAGE" --version) || die "staged binary failed to run (--version)"
check_candidate
check_destination
mv -f "$STAGE" "$destination" || die "failed to install binary to $destination"
STAGE=""

printf 'Installed: %s\n' "$destination"
printf 'Verified staged binary: %s\n' "$version_output"

case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*)
        printf 'PATH: %s is already on PATH.\n' "$INSTALL_DIR"
        ;;
    *)
        printf '\nAdd NREA to your PATH if it is not already:\n'
        printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        printf 'Add that line to your shell profile (for example ~/.bashrc or ~/.zshrc) to keep it.\n'
        ;;
esac
