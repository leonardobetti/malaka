#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
    x86_64|amd64)
        APPIMAGE_ARCH="x86_64"
        ;;
    aarch64|arm64)
        APPIMAGE_ARCH="aarch64"
        ;;
    *)
        echo "Error: unsupported Linux architecture for AppImage: ${ARCH_RAW}" >&2
        exit 1
        ;;
esac

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
BIN_PATH="${TARGET_DIR}/release/malaka-desktop"
DESKTOP_SRC="${REPO_ROOT}/packaging/linux/malaka-desktop.desktop"
ICON_SRC="${REPO_ROOT}/packaging/linux/malaka-desktop.svg"
DIST_DIR="${REPO_ROOT}/dist"
OUT_PATH="${DIST_DIR}/Malaka-${APPIMAGE_ARCH}.AppImage"

if [ ! -f "${DESKTOP_SRC}" ] || [ ! -f "${ICON_SRC}" ]; then
    echo "Error: missing Linux packaging assets under packaging/linux/" >&2
    exit 1
fi

echo "Building malaka-desktop in release mode..."
cargo build --release --locked --manifest-path "${REPO_ROOT}/Cargo.toml" -p malaka-desktop

if [ ! -x "${BIN_PATH}" ]; then
    echo "Error: expected release binary not found at ${BIN_PATH}" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'malaka-appimage')"
cleanup() {
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT INT TERM

APPDIR="${WORK_DIR}/Malaka.AppDir"
mkdir -p \
    "${APPDIR}/usr/bin" \
    "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/icons/hicolor/scalable/apps" \
    "${DIST_DIR}"

install -m 0755 "${BIN_PATH}" "${APPDIR}/usr/bin/malaka-desktop"
install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/usr/share/applications/malaka-desktop.desktop"
install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/malaka-desktop.desktop"
install -m 0644 "${ICON_SRC}" "${APPDIR}/usr/share/icons/hicolor/scalable/apps/malaka-desktop.svg"
install -m 0644 "${ICON_SRC}" "${APPDIR}/malaka-desktop.svg"
ln -sf malaka-desktop.svg "${APPDIR}/.DirIcon"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/bin/sh
HERE="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
export PATH="${HERE}/usr/bin:${PATH}"
exec "${HERE}/usr/bin/malaka-desktop" "$@"
EOF
chmod 0755 "${APPDIR}/AppRun"

resolve_appimagetool() {
    if [ -n "${APPIMAGETOOL:-}" ]; then
        if [ -x "${APPIMAGETOOL}" ]; then
            printf '%s' "${APPIMAGETOOL}"
            return 0
        fi
        echo "Error: APPIMAGETOOL='${APPIMAGETOOL}' is not executable" >&2
        return 1
    fi

    if command -v appimagetool >/dev/null 2>&1; then
        command -v appimagetool
        return 0
    fi

    cached_tool="${REPO_ROOT}/target/appimagetool-${APPIMAGE_ARCH}.AppImage"
    if [ -x "${cached_tool}" ]; then
        printf '%s' "${cached_tool}"
        return 0
    fi

    tool_url="https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${APPIMAGE_ARCH}.AppImage"
    echo "appimagetool not found in PATH; downloading from ${tool_url}..." >&2
    if command -v curl >/dev/null 2>&1 && curl -fsSL "${tool_url}" -o "${cached_tool}"; then
        chmod 0755 "${cached_tool}"
        printf '%s' "${cached_tool}"
        return 0
    fi

    rm -f "${cached_tool}"
    cat >&2 <<EOF
Error: could not locate or download appimagetool.
If you are offline, install appimagetool manually or set APPIMAGETOOL=/path/to/appimagetool-${APPIMAGE_ARCH}.AppImage:
  1. Download https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${APPIMAGE_ARCH}.AppImage
  2. chmod +x appimagetool-${APPIMAGE_ARCH}.AppImage
  3. APPIMAGETOOL=./appimagetool-${APPIMAGE_ARCH}.AppImage ./scripts/build-appimage.sh
EOF
    return 1
}

APPIMAGETOOL_BIN="$(resolve_appimagetool)"

echo "Packaging ${OUT_PATH}..."
rm -f "${OUT_PATH}"
APPIMAGE_EXTRACT_AND_RUN=1 ARCH="${APPIMAGE_ARCH}" "${APPIMAGETOOL_BIN}" "${APPDIR}" "${OUT_PATH}"
chmod 0755 "${OUT_PATH}"

echo "Built AppImage: ${OUT_PATH}"
