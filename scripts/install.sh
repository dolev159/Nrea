#!/bin/sh
# Installs the NREA CLI on Linux/macOS x86_64 or aarch64 with SHA-256 verification.
# SHA-256 proves integrity of the downloaded bytes. It does not prove publisher
# authenticity. Optional signed metadata verification uses a caller-supplied
# trust root; see scripts/installer-trust-root.md.
set -eu

DEFAULT_VERSION="v2.0.0"
VERSION="$DEFAULT_VERSION"
VERSION_EXPLICIT=0
INSTALL_DIR="${NREA_INSTALL_DIR:-$HOME/.local/bin}"
LOCAL_BINARY=""
LOCAL_CHECKSUM=""
ARCHIVE=""
CHECKSUM=""
OFFLINE=0
METADATA=""
METADATA_PUBLIC_KEY=""
WORK=""
STAGE=""
BACKUP=""
VERIFIED_DIGEST=""
ASSET=""

usage() {
    cat <<'EOF'
Install the NREA CLI on Linux or macOS (x86_64 or aarch64).

Usage:
  install.sh [--version <tag>] [--install-dir <dir>] [--local-binary <path>] [--local-checksum <path>]
  install.sh --offline --archive <path> --checksum <path> [--install-dir <dir>]
  install.sh --version <tag> --metadata <file> --metadata-public-key <pem>

Options:
  --version <tag>              Exact release tag to install (default: v2.0.0)
  --install-dir <dir>          Destination directory (default: $NREA_INSTALL_DIR or $HOME/.local/bin)
  --local-binary <path>        Install a local Linux/macOS binary instead of downloading
  --local-checksum <path>      SHA-256 file for --local-binary (default: <local-binary>.sha256 if present)
  --offline                    Refuse network downloads; require a local archive and checksum
  --archive <path>             Offline release binary, or a directory that contains the platform asset
  --checksum <path>            SHA-256 file for --archive
  --metadata <file>            Optional signed nrea-release-metadata-v1 JSON
  --metadata-public-key <pem>  Trust root for --metadata (required with --metadata)
  -h, --help                   Show this help

Environment:
  NREA_INSTALL_DIR        Default install directory when --install-dir is not given

SHA-256 verification checks integrity only. Authenticity requires signed
metadata and an independently trusted public key. This repository does not
ship a publisher key; the trust root is --metadata-public-key.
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
    if [ -n "${BACKUP:-}" ] && [ -e "$BACKUP" ] && [ -n "${destination:-}" ] && [ ! -e "$destination" ]; then
        mv -f "$BACKUP" "$destination" || true
    fi
    if [ -n "${WORK:-}" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK" || true
    fi
}
trap cleanup 0
trap 'exit 129' 1
trap 'exit 130' 2
trap 'exit 143' 15

normalize_version() {
    raw=$1
    [ -n "$raw" ] || die "version must not be empty"
    case "$raw" in
        latest|LATEST) die "invalid version tag: $raw (exact requested version required, e.g. v2.0.0)" ;;
        *[!A-Za-z0-9._-]*) die "invalid version tag: $raw" ;;
    esac
    case "$raw" in
        v*) tag=$raw ;;
        V*) tag="v${raw#?}" ;;
        *) tag="v$raw" ;;
    esac
    printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' \
        || die "invalid version tag: $raw (expected exact vMAJOR.MINOR.PATCH or prerelease tag)"
    VERSION=$tag
}

seen_options=" "
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --offline)
            case "$seen_options" in
                *" --offline "*) die "duplicate option: --offline" ;;
            esac
            seen_options="$seen_options--offline "
            OFFLINE=1
            shift
            continue
            ;;
    esac
    option=${1%%=*}
    case "$option" in
        --version|--install-dir|--local-binary|--local-checksum|--archive|--checksum|--metadata|--metadata-public-key) ;;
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
        --version) VERSION=$value; VERSION_EXPLICIT=1 ;;
        --install-dir) INSTALL_DIR=$value ;;
        --local-binary) LOCAL_BINARY=$value ;;
        --local-checksum) LOCAL_CHECKSUM=$value ;;
        --archive) ARCHIVE=$value ;;
        --checksum) CHECKSUM=$value ;;
        --metadata) METADATA=$value ;;
        --metadata-public-key) METADATA_PUBLIC_KEY=$value ;;
    esac
    shift
done

[ -n "$INSTALL_DIR" ] || die "install directory must not be empty"
if [ -n "$LOCAL_CHECKSUM" ] && [ -z "$LOCAL_BINARY" ]; then
    die "--local-checksum requires --local-binary"
fi
if [ -n "$CHECKSUM" ] && [ -z "$ARCHIVE" ]; then
    die "--checksum requires --archive"
fi
if [ -n "$ARCHIVE" ] && [ -n "$LOCAL_BINARY" ]; then
    die "use either --archive or --local-binary, not both"
fi
if [ -n "$METADATA" ] && [ -z "$METADATA_PUBLIC_KEY" ]; then
    die "--metadata requires --metadata-public-key (caller-supplied trust root)"
fi
if [ -n "$METADATA_PUBLIC_KEY" ] && [ -z "$METADATA" ]; then
    die "--metadata-public-key requires --metadata"
fi
if [ "$OFFLINE" -eq 1 ]; then
    if [ -z "$ARCHIVE" ] && [ -z "$LOCAL_BINARY" ]; then
        die "--offline requires --archive and --checksum (or --local-binary and --local-checksum)"
    fi
    if [ -n "$ARCHIVE" ] && [ -z "$CHECKSUM" ]; then
        die "--offline --archive requires --checksum"
    fi
    if [ -n "$LOCAL_BINARY" ] && [ -z "$LOCAL_CHECKSUM" ] && [ ! -f "$LOCAL_BINARY.sha256" ]; then
        die "--offline requires a checksum file for the local binary"
    fi
fi

if [ -z "$LOCAL_BINARY" ] && [ -z "$ARCHIVE" ]; then
    normalize_version "$VERSION"
elif [ "$VERSION_EXPLICIT" -eq 1 ]; then
    normalize_version "$VERSION"
fi

OS_NAME=$(uname -s)
ARCH_NAME=$(uname -m)
case "$OS_NAME" in
    Linux) OS="linux" ;;
    Darwin) OS="macos" ;;
    *) die "unsupported operating system: $OS_NAME (supported: Linux, macOS)" ;;
esac
case "$ARCH_NAME" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) die "unsupported architecture: $ARCH_NAME on $OS_NAME (supported: x86_64, aarch64)" ;;
esac
printf 'Detected platform: %s/%s\n' "$OS" "$ARCH"

if [ "$OS" = "linux" ]; then
    ASSET="nrea-linux-$ARCH"
    HASH_TOOL="sha256sum"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required to verify the download"
else
    ASSET="nrea-macos-$ARCH"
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
    printf 'SHA-256 checksum verified: %s\n' "$actual"
    printf 'Integrity check only: SHA-256 does not prove publisher authenticity.\n'
    printf 'Cryptographic authenticity requires signed release metadata and a trusted public key.\n'
}

resolve_archive() {
    archive_path=$1
    if [ -d "$archive_path" ]; then
        if [ -f "$archive_path/$ASSET" ]; then
            printf '%s\n' "$archive_path/$ASSET"
            return
        fi
        die "offline archive directory does not contain $ASSET: $archive_path"
    fi
    [ -f "$archive_path" ] || die "offline archive not found: $archive_path"
    printf '%s\n' "$archive_path"
}

verify_signed_metadata() {
    asset_file=$1
    asset_name=$2
    [ -f "$METADATA" ] || die "metadata file not found: $METADATA"
    [ -f "$METADATA_PUBLIC_KEY" ] || die "metadata public key not found: $METADATA_PUBLIC_KEY"
    command -v python3 >/dev/null 2>&1 || die "python3 is required for signed metadata verification"
    SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
    helper="$SCRIPT_DIR/verify_installer_metadata.py"
    [ -f "$helper" ] || die "signed metadata helper not found: $helper"
    python3 -I "$helper" \
        --metadata "$METADATA" \
        --public-key "$METADATA_PUBLIC_KEY" \
        --tag "$VERSION" \
        --asset "$asset_name" \
        --asset-file "$asset_file" \
        || die "signed metadata verification failed; previous installation was left unchanged"
}

TMP_ROOT="${TMPDIR:-/tmp}"
WORK=$(mktemp -d "$TMP_ROOT/nrea-install.XXXXXX") || die "failed to create temporary directory under $TMP_ROOT"

if [ -n "$ARCHIVE" ]; then
    LOCAL_BINARY=$(resolve_archive "$ARCHIVE")
    if [ -n "$CHECKSUM" ]; then
        LOCAL_CHECKSUM=$CHECKSUM
    elif [ -z "$LOCAL_CHECKSUM" ] && [ -f "$LOCAL_BINARY.sha256" ]; then
        LOCAL_CHECKSUM="$LOCAL_BINARY.sha256"
    fi
fi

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
    if [ "$OFFLINE" -eq 1 ] && [ -z "$checksum_file" ]; then
        die "offline installation requires a SHA-256 checksum file"
    fi
    cp "$LOCAL_BINARY" "$WORK/nrea" || die "failed to copy local binary: $LOCAL_BINARY"
    if [ -n "$checksum_file" ]; then
        verify_sha256 "$WORK/nrea" "$checksum_file"
    else
        printf 'warning: no local .sha256 file found next to %s; installing without checksum verification.\n' "$LOCAL_BINARY" >&2
        printf 'warning: integrity and authenticity were not verified.\n' >&2
    fi
    if [ -n "$METADATA" ]; then
        verify_signed_metadata "$WORK/nrea" "$ASSET"
    fi
    printf 'Using local binary: %s\n' "$LOCAL_BINARY"
else
    if [ "$OFFLINE" -eq 1 ]; then
        die "offline installation refused network download"
    fi
    if command -v curl >/dev/null 2>&1; then
        download() {
            curl -q -fsSL --proto =https --retry 3 -o "$2" "$1"
        }
    elif command -v wget >/dev/null 2>&1; then
        download() {
            wget -q --tries=3 -O "$2" "$1"
        }
    else
        die "curl or wget is required to download NREA"
    fi
    BASE_URL="https://github.com/dolev159/Nrea/releases/download/$VERSION"
    printf 'Downloading NREA %s for %s/%s (%s) from GitHub releases...\n' "$VERSION" "$OS" "$ARCH" "$ASSET"
    download "$BASE_URL/$ASSET" "$WORK/$ASSET" || die "failed to download $BASE_URL/$ASSET"
    download "$BASE_URL/$ASSET.sha256" "$WORK/$ASSET.sha256" || die "failed to download $BASE_URL/$ASSET.sha256"
    verify_sha256 "$WORK/$ASSET" "$WORK/$ASSET.sha256" "$ASSET"
    if [ -n "$METADATA" ]; then
        if [ ! -f "$WORK/nrea-release-metadata.json" ]; then
            download "$BASE_URL/nrea-release-metadata.json" "$WORK/nrea-release-metadata.json" \
                || die "failed to download signed release metadata"
        fi
        verify_signed_metadata "$WORK/$ASSET" "$ASSET"
    fi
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
    if [ ! -f "$STAGE" ] || [ -L "$STAGE" ]; then
        die "invalid staged binary"
    fi
    if [ -n "$VERIFIED_DIGEST" ]; then
        staged_digest=$(compute_sha256 "$STAGE" | tr 'A-F' 'a-f')
        [ "$staged_digest" = "$VERIFIED_DIGEST" ] || die "staged binary checksum changed"
    else
        cmp -s "$WORK/nrea" "$STAGE" || die "staged binary changed"
    fi
}

restore_previous() {
    if [ -n "${BACKUP:-}" ] && [ -f "$BACKUP" ]; then
        mv -f "$BACKUP" "$destination" || true
        BACKUP=""
        printf 'Previous working binary restored: %s\n' "$destination" >&2
    fi
}

check_destination
STAGE=$(mktemp "$INSTALL_DIR/.nrea.tmp.XXXXXX") || die "failed to reserve staged binary"
cp "$WORK/nrea" "$STAGE" || die "failed to stage binary in $INSTALL_DIR"
chmod +rx "$STAGE" || die "failed to make staged binary executable"
check_candidate
version_output=$("$STAGE" --version) || die "staged binary failed to run (--version). Previous installation was left unchanged."
check_candidate
if [ -z "$LOCAL_BINARY" ] || [ "$VERSION_EXPLICIT" -eq 1 ] || [ -n "$ARCHIVE" ]; then
    expected_version="nrea ${VERSION#v}"
    [ "$version_output" = "$expected_version" ] \
        || die "installed binary version mismatch: requested $VERSION, staged binary reported '$version_output'. Previous installation was left unchanged."
fi
check_destination

if [ -f "$destination" ]; then
    BACKUP="$INSTALL_DIR/.nrea.previous.$$"
    cp -p "$destination" "$BACKUP" || die "failed to preserve previous binary for rollback"
fi

mv -f "$STAGE" "$destination" || {
    restore_previous
    die "failed to install binary to $destination"
}
STAGE=""

if [ -n "$VERIFIED_DIGEST" ]; then
    installed_digest=$(compute_sha256 "$destination" | tr 'A-F' 'a-f')
    if [ "$installed_digest" != "$VERIFIED_DIGEST" ]; then
        restore_previous
        die "installed binary checksum changed after activation. Previous installation was restored."
    fi
fi
if [ -n "${BACKUP:-}" ] && [ -e "$BACKUP" ]; then
    rm -f "$BACKUP" || true
    BACKUP=""
fi

printf 'Installed: %s\n' "$destination"
printf 'Verified staged binary: %s\n' "$version_output"
if [ -z "$METADATA" ]; then
    printf 'Authenticity: not verified (no signed metadata / trust root supplied).\n'
fi

case ":${PATH:-}:" in
    *":$INSTALL_DIR:"*)
        printf 'PATH: %s is already on PATH.\n' "$INSTALL_DIR"
        ;;
    *)
        printf '\nAdd NREA to your PATH if it is not already:\n'
        # The printed profile line must keep a literal $PATH for the user.
        # shellcheck disable=SC2016
        printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        printf 'Add that line to your shell profile (for example ~/.bashrc or ~/.zshrc) to keep it.\n'
        ;;
esac
