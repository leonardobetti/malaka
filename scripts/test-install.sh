#!/usr/bin/env bash
# End-to-end verification suite for scripts/install.sh (5-option menu, pipe mode, bash -c, uninstall, SHA-256).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT_DIR}/scripts/install.sh"

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local context="$3"
    if [[ "${haystack}" != *"${needle}"* ]]; then
        printf 'FAIL [%s]: expected output to contain %q\n--- output ---\n%s\n--------------\n' \
            "${context}" "${needle}" "${haystack}" >&2
        exit 1
    fi
}

sh -n "${INSTALL_SH}"
bash -n "${INSTALL_SH}"
printf '[1/10] Shell syntax checks passed\n'

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_SRC="${WORK_DIR}/stage"
mkdir -p "${STAGE_SRC}"
cat > "${STAGE_SRC}/malaka-cli" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    printf 'malaka-cli 0.9.9-test\n'
    exit 0
fi
printf 'malaka-cli stub\n'
EOF
chmod 0755 "${STAGE_SRC}/malaka-cli"
cp "${ROOT_DIR}/LICENSE" "${STAGE_SRC}/LICENSE"

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "${OS_RAW}" in
    Linux) OS="linux" ;;
    Darwin) OS="darwin" ;;
    *) echo "Unsupported test OS: ${OS_RAW}" >&2; exit 1 ;;
esac
case "${ARCH_RAW}" in
    x86_64|amd64) ARCH="x86_64" ;;
    arm64|aarch64) ARCH="aarch64" ;;
    *) echo "Unsupported test arch: ${ARCH_RAW}" >&2; exit 1 ;;
esac
case "${OS}-${ARCH}" in
    linux-x86_64) TARGET="x86_64-unknown-linux-gnu" ;;
    linux-aarch64) TARGET="aarch64-unknown-linux-gnu" ;;
    darwin-aarch64) TARGET="aarch64-apple-darwin" ;;
    darwin-x86_64) TARGET="x86_64-apple-darwin" ;;
esac

TAG="v0.9.9-test"
RELEASE_DIR="${WORK_DIR}/release"
mkdir -p "${RELEASE_DIR}"

CLI_ASSET="malaka-cli-${TAG}-${TARGET}.tar.gz"
tar -C "${STAGE_SRC}" -czf "${RELEASE_DIR}/${CLI_ASSET}" malaka-cli LICENSE

GUI_SUPPORTED=0
DESKTOP_ASSET=""
if [ "${OS}" = "linux" ] && [ "${ARCH}" = "x86_64" ]; then
    GUI_SUPPORTED=1
    DESKTOP_ASSET="Malaka-${TAG}-x86_64.AppImage"
    cat > "${RELEASE_DIR}/${DESKTOP_ASSET}" <<'EOF'
#!/bin/sh
printf 'malaka-desktop appimage stub\n'
EOF
    chmod 0755 "${RELEASE_DIR}/${DESKTOP_ASSET}"
elif [ "${OS}" = "darwin" ]; then
    GUI_SUPPORTED=1
    DESKTOP_ASSET="Malaka-${TAG}-${TARGET}.app.tar.gz"
    MAC_STAGE="${WORK_DIR}/mac-stage/Malaka.app/Contents/MacOS"
    mkdir -p "${MAC_STAGE}"
    cat > "${MAC_STAGE}/malaka-desktop" <<'EOF'
#!/bin/sh
printf 'malaka-desktop macos stub\n'
EOF
    chmod 0755 "${MAC_STAGE}/malaka-desktop"
    tar -C "${WORK_DIR}/mac-stage" -czf "${RELEASE_DIR}/${DESKTOP_ASSET}" Malaka.app
fi

(
    cd "${RELEASE_DIR}"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- * > SHA256SUMS.txt
    else
        shasum -a 256 -- * > SHA256SUMS.txt
    fi
)

# Helper: drive a shell command inside a Python PTY, sending answers to sequential prompt triggers.
# Usage: run_in_pty "<shell cmd>" "<colorterm>" "<trigger1>:::<reply1>" ["<trigger2>:::<reply2>" ...]
run_in_pty() {
    local cmd="$1"
    local colorterm="$2"
    shift 2
    python3 - "$cmd" "$colorterm" "$@" <<'PY'
import fcntl, os, pty, select, subprocess, sys, termios, time

cmd = sys.argv[1]
colorterm = sys.argv[2]
pairs = []
for raw in sys.argv[3:]:
    trig, rep = raw.split(":::", 1)
    pairs.append((trig.encode("utf-8"), rep.encode("utf-8")))

master_fd, slave_fd = pty.openpty()

env = os.environ.copy()
env["TERM"] = "xterm-256color"
env["LANG"] = "C.UTF-8"
env.pop("LC_ALL", None)
if colorterm:
    env["COLORTERM"] = colorterm
else:
    env.pop("COLORTERM", None)
env.pop("NO_COLOR", None)

def setup_ctty():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    ["/bin/sh", "-c", cmd],
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    preexec_fn=setup_ctty,
    close_fds=True,
    env=env,
)
os.close(slave_fd)

captured = bytearray()
step_idx = 0
search_offset = 0
deadline = time.monotonic() + 20.0

while time.monotonic() < deadline:
    rlist, _, _ = select.select([master_fd], [], [], 0.05)
    if rlist:
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            break
        captured.extend(chunk)
        while step_idx < len(pairs):
            trig, rep = pairs[step_idx]
            pos = captured.find(trig, search_offset)
            if pos == -1:
                break
            search_offset = pos + len(trig)
            step_idx += 1
            time.sleep(0.03)
            os.write(master_fd, rep)
    elif proc.poll() is not None:
        break

os.close(master_fd)
rc = proc.wait(timeout=10)
sys.stdout.buffer.write(captured)
sys.exit(rc)
PY
}

# 1. --help documents the 5-option menu and CLI flags.
HELP_OUT="$(sh "${INSTALL_SH}" --help)"
assert_contains "${HELP_OUT}" "1) CLI and GUI (default)" "help-menu-1"
assert_contains "${HELP_OUT}" "4) Uninstall" "help-menu-4"
assert_contains "${HELP_OUT}" "--cli-only" "help-cli-only"
assert_contains "${HELP_OUT}" "--gui-only" "help-gui-only"
assert_contains "${HELP_OUT}" "--uninstall" "help-uninstall"
printf '[2/10] --help check passed\n'

# 2. Option 1 (default via bare Enter at [1-5], then 'y' at [Y/n]) over `cat install.sh | sh`.
PREFIX_BOTH="${WORK_DIR}/bin-both"
APPS_BOTH="${WORK_DIR}/apps-both"
PTY_BOTH_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_BOTH}" \
    MALAKA_APP_DIR="${APPS_BOTH}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
        "(default: 1):::"$'\n' \
        "[Y/n]:::"$'y\n'
)"
test -x "${PREFIX_BOTH}/malaka-cli"
"${PREFIX_BOTH}/malaka-cli" --version >/dev/null
assert_contains "${PTY_BOTH_OUT}" "Select Option" "menu-header"
assert_contains "${PTY_BOTH_OUT}" "CLI and GUI" "both-mode-label"
assert_contains "${PTY_BOTH_OUT}" "Installation Complete" "both-complete"
if [ "${GUI_SUPPORTED}" -eq 1 ]; then
    test -L "${PREFIX_BOTH}/malaka-desktop"
    "${PREFIX_BOTH}/malaka-desktop" >/dev/null
fi
if [[ "${PTY_BOTH_OUT}" == *'\033'* ]]; then
    echo "FAIL: Literal \\033 escape leaked into output!" >&2
    exit 1
fi
printf '[3/10] Option 1 (default CLI + GUI via Enter + Y) passed\n'

# 3. Option 2 (CLI only: '2' at menu, bare Enter at [Y/n]) over `bash -c "$(cat install.sh)"`.
PREFIX_CLI="${WORK_DIR}/bin-cli"
APPS_CLI="${WORK_DIR}/apps-cli"
PTY_CLI_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_CLI}" \
    MALAKA_APP_DIR="${APPS_CLI}" \
    run_in_pty "bash -c \"\$(cat '${INSTALL_SH}')\"" "" \
        "(default: 1):::"$'2\n' \
        "[Y/n]:::"$'\n'
)"
test -x "${PREFIX_CLI}/malaka-cli"
test ! -e "${PREFIX_CLI}/malaka-desktop"
assert_contains "${PTY_CLI_OUT}" "CLI only" "cli-only-label"
assert_contains "${PTY_CLI_OUT}" "Installation Complete" "cli-only-complete"
printf '[4/10] Option 2 (CLI only) passed\n'

# 4. Option 3 (GUI only: '3' at menu, 'y' at [Y/n]) on supported GUI targets.
if [ "${GUI_SUPPORTED}" -eq 1 ]; then
    PREFIX_GUI="${WORK_DIR}/bin-gui"
    APPS_GUI="${WORK_DIR}/apps-gui"
    PTY_GUI_OUT="$(
        MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
        MALAKA_VERSION="${TAG}" \
        MALAKA_INSTALL_DIR="${PREFIX_GUI}" \
        MALAKA_APP_DIR="${APPS_GUI}" \
        run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
            "(default: 1):::"$'3\n' \
            "[Y/n]:::"$'y\n'
    )"
    test ! -e "${PREFIX_GUI}/malaka-cli"
    test -L "${PREFIX_GUI}/malaka-desktop"
    "${PREFIX_GUI}/malaka-desktop" >/dev/null
    assert_contains "${PTY_GUI_OUT}" "GUI only" "gui-only-label"
    assert_contains "${PTY_GUI_OUT}" "Installation Complete" "gui-only-complete"
fi
printf '[5/10] Option 3 (GUI only) passed\n'

# 5. Option 4 (Uninstall: '4' at menu, 'y' at [Y/n]) removes binaries cleanly, keeps .mlk files, and is idempotent.
touch "${PREFIX_BOTH}/vault.mlk"
PTY_UNINSTALL_OUT="$(
    MALAKA_INSTALL_DIR="${PREFIX_BOTH}" \
    MALAKA_APP_DIR="${APPS_BOTH}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
        "(default: 1):::"$'4\n' \
        "[Y/n]:::"$'y\n'
)"
assert_contains "${PTY_UNINSTALL_OUT}" "Uninstall Plan" "uninstall-plan"
assert_contains "${PTY_UNINSTALL_OUT}" "Uninstall Complete" "uninstall-complete"
test ! -e "${PREFIX_BOTH}/malaka-cli"
test ! -L "${PREFIX_BOTH}/malaka-desktop"
test ! -e "${PREFIX_BOTH}/Malaka-x86_64.AppImage"
test ! -d "${APPS_BOTH}/Malaka.app"
test -f "${PREFIX_BOTH}/vault.mlk"

PTY_UNINSTALL_AGAIN="$(
    MALAKA_INSTALL_DIR="${PREFIX_BOTH}" \
    MALAKA_APP_DIR="${APPS_BOTH}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
        "(default: 1):::"$'4\n'
)"
assert_contains "${PTY_UNINSTALL_AGAIN}" "No installed Malaka binaries were found" "uninstall-idempotent"
printf '[6/10] Option 4 (Uninstall + idempotent repeat) passed\n'

# 6. Option 5 (Exit: '5' at menu) quits immediately with exit 0 without network or file changes.
PREFIX_EXIT="${WORK_DIR}/bin-exit"
PTY_EXIT_OUT="$(
    MALAKA_RELEASE_BASE_URL="file:///nonexistent-should-never-be-fetched" \
    MALAKA_INSTALL_DIR="${PREFIX_EXIT}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
        "(default: 1):::"$'5\n'
)"
assert_contains "${PTY_EXIT_OUT}" "Exited installer" "menu-exit"
test ! -e "${PREFIX_EXIT}"
printf '[7/10] Option 5 (Exit) passed\n'

# 7. Choosing option 1 then answering 'n' at [Y/n] cancels cleanly without modifying disk.
PREFIX_CANCEL="${WORK_DIR}/bin-cancel"
PTY_CANCEL_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_CANCEL}" \
    MALAKA_APP_DIR="${WORK_DIR}/apps-cancel" \
    run_in_pty "cat '${INSTALL_SH}' | sh" "truecolor" \
        "(default: 1):::"$'1\n' \
        "[Y/n]:::"$'n\n'
)"
assert_contains "${PTY_CANCEL_OUT}" "Cancelled by user" "yn-cancel"
test ! -e "${PREFIX_CANCEL}/malaka-cli"
printf '[8/10] Option 1 + N cancel passed\n'

# 8. Detached non-TTY pipe without --yes rejects with exit 1 and instructs to pass --yes.
PREFIX_NOTTY="${WORK_DIR}/bin-notty"
set +e
NOTTY_OUT="$(
    python3 - "${INSTALL_SH}" "${RELEASE_DIR}" "${TAG}" "${PREFIX_NOTTY}" <<'PY'
import os, subprocess, sys
install_sh, rel_dir, tag, prefix = sys.argv[1:]
env = os.environ.copy()
env["MALAKA_RELEASE_BASE_URL"] = f"file://{rel_dir}"
env["MALAKA_VERSION"] = tag
env["MALAKA_INSTALL_DIR"] = prefix
env["NO_COLOR"] = "1"
with open(install_sh, "rb") as f:
    script_bytes = f.read()
res = subprocess.run(
    ["/bin/sh"],
    input=script_bytes,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    start_new_session=True,
    env=env,
)
sys.stdout.buffer.write(res.stdout)
sys.exit(res.returncode)
PY
)"
NOTTY_RC=$?
set -e
if [ "${NOTTY_RC}" -eq 0 ]; then
    echo "FAIL: Expected non-TTY run without --yes to fail!" >&2
    exit 1
fi
assert_contains "${NOTTY_OUT}" "--yes" "notty-requires-yes"
test ! -e "${PREFIX_NOTTY}/malaka-cli"
printf '[9/10] Non-TTY rejection without --yes passed\n'

# 9. NO_COLOR=1 + --yes installs default (CLI + GUI) cleanly with zero ANSI escapes, and tampered archive fails.
PREFIX_NOCOLOR="${WORK_DIR}/bin-nocolor"
APPS_NOCOLOR="${WORK_DIR}/apps-nocolor"
NOCOLOR_OUT="$(
    NO_COLOR=1 \
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_APP_DIR="${APPS_NOCOLOR}" \
    sh "${INSTALL_SH}" --yes --version "${TAG}" --prefix "${PREFIX_NOCOLOR}"
)"
test -x "${PREFIX_NOCOLOR}/malaka-cli"
if [ "${GUI_SUPPORTED}" -eq 1 ]; then
    test -L "${PREFIX_NOCOLOR}/malaka-desktop"
fi
ESC_CHAR="$(printf '\033')"
if [[ "${NOCOLOR_OUT}" == *"${ESC_CHAR}"* ]]; then
    echo "FAIL: NO_COLOR=1 output contained ANSI escape codes!" >&2
    exit 1
fi

BAD_RELEASE="${WORK_DIR}/bad-release"
mkdir -p "${BAD_RELEASE}"
cp "${RELEASE_DIR}/SHA256SUMS.txt" "${BAD_RELEASE}/SHA256SUMS.txt"
printf 'corrupted-bytes' > "${BAD_RELEASE}/${CLI_ASSET}"
PREFIX_BAD="${WORK_DIR}/bin-bad"
set +e
BAD_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${BAD_RELEASE}" \
    MALAKA_APP_DIR="${WORK_DIR}/apps-bad" \
    sh "${INSTALL_SH}" --cli-only --yes --version "${TAG}" --prefix "${PREFIX_BAD}" 2>&1
)"
BAD_RC=$?
set -e
if [ "${BAD_RC}" -eq 0 ]; then
    echo "FAIL: Expected tampered archive to fail SHA-256 check!" >&2
    exit 1
fi
assert_contains "${BAD_OUT}" "SHA-256 mismatch" "tampered-sha256"
test ! -e "${PREFIX_BAD}/malaka-cli"
printf '[10/10] NO_COLOR default CLI+GUI and SHA-256 tamper rejection passed\n'
