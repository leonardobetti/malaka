#!/usr/bin/env bash
# End-to-end verification suite for scripts/install.sh (pipe mode, bash -c, PTY confirmation, SHA-256).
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
printf '[1/7] Shell syntax checks passed\n'

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Use a small deterministic executable stub so tar/hash tests run in milliseconds across CI OSes.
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

(
    cd "${RELEASE_DIR}"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${CLI_ASSET}" > SHA256SUMS.txt
    else
        shasum -a 256 "${CLI_ASSET}" > SHA256SUMS.txt
    fi
)

# Helper: drive a shell command inside an isolated Python pseudo-TTY with explicit controlling TTY.
run_in_pty() {
    local cmd="$1"
    local reply="$2"
    local colorterm="${3:-truecolor}"
    python3 - "$cmd" "$reply" "$colorterm" <<'PY'
import fcntl, os, pty, select, subprocess, sys, termios, time

cmd, reply, colorterm = sys.argv[1], sys.argv[2], sys.argv[3]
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
replied = False
deadline = time.monotonic() + 15.0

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
        if not replied and b"[Y/n]" in captured:
            time.sleep(0.03)
            os.write(master_fd, reply.encode("utf-8"))
            replied = True
    elif proc.poll() is not None:
        break

os.close(master_fd)
rc = proc.wait(timeout=10)
sys.stdout.buffer.write(captured)
sys.exit(rc)
PY
}

# 1. --help exits 0 and documents --yes.
HELP_OUT="$(sh "${INSTALL_SH}" --help)"
assert_contains "${HELP_OUT}" "--yes" "help-flag"
printf '[2/7] --help check passed\n'

# 2. Interactive curl-pipe simulation (`cat install.sh | sh`) answering `y\n` on a real PTY.
PREFIX_1="${WORK_DIR}/bin1"
PTY_OUT_1="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_1}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" $'y\n' "truecolor"
)"
test -x "${PREFIX_1}/malaka-cli"
"${PREFIX_1}/malaka-cli" --version >/dev/null
assert_contains "${PTY_OUT_1}" "Installation Plan" "pty-pipe-plan"
assert_contains "${PTY_OUT_1}" "fresh install" "pty-pipe-fresh"
assert_contains "${PTY_OUT_1}" "SHA-256 verified" "pty-pipe-sha256"
assert_contains "${PTY_OUT_1}" "Installation Complete" "pty-pipe-complete"
if [[ "${PTY_OUT_1}" == *'\033'* ]]; then
    echo "FAIL: Literal \\033 escape leaked into output!" >&2
    exit 1
fi
printf '[3/7] Interactive curl | sh PTY approval passed\n'

# 3. Interactive `bash -c "$(cat install.sh)"` pressing bare Enter (default Y) & detecting upgrade.
PTY_OUT_2="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_1}" \
    run_in_pty "bash -c \"\$(cat '${INSTALL_SH}')\"" $'\n' ""
)"
assert_contains "${PTY_OUT_2}" "replaces malaka-cli" "pty-bash-c-upgrade"
assert_contains "${PTY_OUT_2}" "Installation Complete" "pty-bash-c-complete"
printf '[4/7] Interactive bash -c upgrade passed\n'

# 4. Interactive `cat install.sh | sh` answering `n\n` cancels cleanly with exit 0 and writes nothing.
PREFIX_CANCEL="${WORK_DIR}/bin-cancel"
PTY_CANCEL_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_CANCEL}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" $'n\n' "truecolor"
)"
assert_contains "${PTY_CANCEL_OUT}" "Installation cancelled by user" "pty-cancel"
if [ -e "${PREFIX_CANCEL}/malaka-cli" ]; then
    echo "FAIL: Cancelled install must not create binary!" >&2
    exit 1
fi
printf '[5/7] Interactive PTY cancellation passed\n'

# 5. Detached non-TTY pipe without --yes rejects with exit 1 and instructs to pass --yes.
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
printf '[6/7] Non-TTY rejection without --yes passed\n'

# 6. NO_COLOR=1 + --yes installs cleanly with zero ANSI escape sequences, and tampered archive fails.
PREFIX_NOCOLOR="${WORK_DIR}/bin-nocolor"
NOCOLOR_OUT="$(
    NO_COLOR=1 \
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    sh "${INSTALL_SH}" --yes --version "${TAG}" --prefix "${PREFIX_NOCOLOR}"
)"
test -x "${PREFIX_NOCOLOR}/malaka-cli"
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
    sh "${INSTALL_SH}" --yes --version "${TAG}" --prefix "${PREFIX_BAD}" 2>&1
)"
BAD_RC=$?
set -e
if [ "${BAD_RC}" -eq 0 ]; then
    echo "FAIL: Expected tampered archive to fail SHA-256 check!" >&2
    exit 1
fi
assert_contains "${BAD_OUT}" "SHA-256 mismatch" "tampered-sha256"
test ! -e "${PREFIX_BAD}/malaka-cli"
printf '[7/7] NO_COLOR and SHA-256 tamper rejection passed\n'
