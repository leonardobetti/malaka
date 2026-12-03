#!/bin/sh
set -eu

REPO="leonardobetti/malaka"
DEFAULT_PREFIX="${MALAKA_INSTALL_DIR:-${HOME}/.local/bin}"

VERSION=""
PREFIX="${DEFAULT_PREFIX}"
WITH_DESKTOP=0

usage() {
    cat <<'EOF'
Malaka installer (offline .mlk encryption CLI & desktop app)

Usage:
  install.sh [OPTIONS]

Options:
  --with-desktop     Also install malaka-desktop (Linux .AppImage / macOS .app)
  --version <tag>    Install a specific release tag (e.g., v0.1.0); defaults to latest
  --prefix <dir>     Binary install directory (default: $MALAKA_INSTALL_DIR or ~/.local/bin)
  -h, --help         Show this help message
EOF
}

log() {
    printf '%s\n' "$*"
}

err() {
    printf 'Error: %s\n' "$*" >&2
}

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "required command '$1' was not found in PATH"
        exit 1
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --with-desktop)
            WITH_DESKTOP=1
            shift
            ;;
        --version)
            if [ "$#" -lt 2 ]; then
                err "--version requires a tag argument (e.g., v0.1.0)"
                exit 1
            fi
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#*=}"
            shift
            ;;
        --prefix)
            if [ "$#" -lt 2 ]; then
                err "--prefix requires a directory argument"
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            err "unknown option: $1"
            usage >&2
            exit 1
            ;;
    esac
done

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp
need_cmd chmod
need_cmd mkdir

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "${OS_RAW}" in
    Linux)
        OS="linux"
        ;;
    Darwin)
        OS="darwin"
        ;;
    *)
        err "unsupported operating system: ${OS_RAW} (supported: Linux, Darwin)"
        exit 1
        ;;
esac

case "${ARCH_RAW}" in
    x86_64|amd64)
        ARCH="x86_64"
        ;;
    arm64|aarch64)
        ARCH="aarch64"
        ;;
    *)
        err "unsupported architecture: ${ARCH_RAW} (supported: x86_64, aarch64)"
        exit 1
        ;;
esac

case "${OS}-${ARCH}" in
    linux-x86_64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    linux-aarch64)
        TARGET="aarch64-unknown-linux-gnu"
        ;;
    darwin-aarch64)
        TARGET="aarch64-apple-darwin"
        ;;
    darwin-x86_64)
        TARGET="x86_64-apple-darwin"
        ;;
    *)
        err "unsupported platform combination: ${OS}-${ARCH}"
        exit 1
        ;;
esac

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        err "neither 'sha256sum' nor 'shasum' is installed; cannot verify checksum"
        exit 1
    fi
}

verify_checksum() {
    sums_file="$1"
    asset_name="$2"
    asset_path="$3"

    expected="$(awk -v name="$asset_name" '
        {
            f = $2
            sub(/^\*/, "", f)
            if (f == name) {
                print $1
                exit
            }
        }
    ' "$sums_file")"

    if [ -z "$expected" ]; then
        err "checksum entry for '${asset_name}' not found in SHA256SUMS.txt"
        exit 1
    fi

    actual="$(compute_sha256 "$asset_path")"
    if [ "$expected" != "$actual" ]; then
        err "SHA-256 verification failed for ${asset_name} (expected ${expected}, got ${actual})"
        exit 1
    fi
    log "Verified SHA-256 for ${asset_name}"
}

resolve_latest_version() {
    effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    tag="${effective_url##*/}"
    if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
        # GitHub /releases/latest ignores prereleases, so fall back to the newest published release tag.
        tag="$(
            curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/${REPO}/releases?per_page=1" \
                | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
                | head -n 1
        )"
    fi
    if [ -z "$tag" ]; then
        err "could not determine latest release tag from GitHub; pass --version <tag>"
        exit 1
    fi
    printf '%s' "$tag"
}

if [ -z "${VERSION}" ]; then
    VERSION="$(resolve_latest_version)"
fi

case "${VERSION}" in
    v*)
        TAG="${VERSION}"
        ;;
    *)
        TAG="v${VERSION}"
        ;;
esac

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'malaka-install')"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"

log "Installing Malaka ${TAG} for ${TARGET}..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${SUMS_PATH}"

CLI_ASSET="malaka-cli-${TAG}-${TARGET}.tar.gz"
CLI_ARCHIVE="${TMP_DIR}/${CLI_ASSET}"
curl -fsSL "${BASE_URL}/${CLI_ASSET}" -o "${CLI_ARCHIVE}"
verify_checksum "${SUMS_PATH}" "${CLI_ASSET}" "${CLI_ARCHIVE}"

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "${EXTRACT_DIR}" "${PREFIX}"
tar -xzf "${CLI_ARCHIVE}" -C "${EXTRACT_DIR}"

if [ ! -f "${EXTRACT_DIR}/malaka-cli" ]; then
    err "expected binary 'malaka-cli' not found in ${CLI_ASSET}"
    exit 1
fi

cp "${EXTRACT_DIR}/malaka-cli" "${PREFIX}/malaka-cli"
chmod 0755 "${PREFIX}/malaka-cli"
log "Installed malaka-cli to ${PREFIX}/malaka-cli"

if [ "${WITH_DESKTOP}" -eq 1 ]; then
    if [ "${OS}" = "linux" ]; then
        if [ "${ARCH}" = "x86_64" ]; then
            APPIMAGE_ASSET="Malaka-${TAG}-x86_64.AppImage"
            APPIMAGE_TMP="${TMP_DIR}/${APPIMAGE_ASSET}"
            APPIMAGE_DEST="${PREFIX}/Malaka-x86_64.AppImage"
            curl -fsSL "${BASE_URL}/${APPIMAGE_ASSET}" -o "${APPIMAGE_TMP}"
            verify_checksum "${SUMS_PATH}" "${APPIMAGE_ASSET}" "${APPIMAGE_TMP}"
            cp "${APPIMAGE_TMP}" "${APPIMAGE_DEST}"
            chmod 0755 "${APPIMAGE_DEST}"
            ln -sf "${APPIMAGE_DEST}" "${PREFIX}/malaka-desktop"
            log "Installed malaka-desktop AppImage to ${APPIMAGE_DEST} (linked at ${PREFIX}/malaka-desktop)"
        else
            log "Note: prebuilt Linux .AppImage is published for x86_64 only; build from source on ${ARCH} with: cargo build --release -p malaka-desktop"
        fi
    elif [ "${OS}" = "darwin" ]; then
        APP_ASSET="Malaka-${TAG}-${TARGET}.app.tar.gz"
        APP_ARCHIVE="${TMP_DIR}/${APP_ASSET}"
        APP_EXTRACT="${TMP_DIR}/app-extract"
        APP_BASE="${HOME}/Applications"
        APP_DEST="${APP_BASE}/Malaka.app"

        curl -fsSL "${BASE_URL}/${APP_ASSET}" -o "${APP_ARCHIVE}"
        verify_checksum "${SUMS_PATH}" "${APP_ASSET}" "${APP_ARCHIVE}"

        mkdir -p "${APP_EXTRACT}" "${APP_BASE}"
        tar -xzf "${APP_ARCHIVE}" -C "${APP_EXTRACT}"
        if [ ! -d "${APP_EXTRACT}/Malaka.app" ]; then
            err "expected Malaka.app bundle not found in ${APP_ASSET}"
            exit 1
        fi
        rm -rf "${APP_DEST}"
        mv "${APP_EXTRACT}/Malaka.app" "${APP_DEST}"
        ln -sf "${APP_DEST}/Contents/MacOS/malaka-desktop" "${PREFIX}/malaka-desktop"
        log "Installed Malaka.app to ${APP_DEST} (CLI launcher linked at ${PREFIX}/malaka-desktop)"
    fi
fi

case ":${PATH}:" in
    *":${PREFIX}:"*)
        ;;
    *)
        log ""
        log "Warning: '${PREFIX}' is not in your PATH."
        log "Add it to your shell profile, for example:"
        log "  export PATH=\"${PREFIX}:\$PATH\""
        ;;
esac
