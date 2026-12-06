#!/usr/bin/env bash
# End-to-end verification suite for scripts/install.sh (pipe mode, bash -c, PTY confirmation, SHA-256).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SH="${ROOT_DIR}/scripts/install.sh"

sh -n "${INSTALL_SH}"
bash -n "${INSTALL_SH}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# Build a lightweight executable stub (or copy compiled malaka-cli if available) for deterministic archive packaging.
STAGE_SRC="${WORK_DIR}/stage"
mkdir -p "${STAGE_SRC}"

if [ -x "${ROOT_DIR}/target/debug/malaka-cli" ]; then
    cp "${ROOT_DIR}/target/debug/malaka-cli" "${STAGE_SRC}/malaka-cli"
else
    cat > "${STAGE_SRC}/malaka-cli" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "--version" ]; then
    printf 'malaka-cli 0.9.9-test\n'
    exit 0
fi
printf 'malaka-cli stub\n'
EOF
fi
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

# Helper: drive a shell command inside an isolated Python pseudo-TTY, answering prompts interactively.
run_in_pty() {
    local cmd="$1"
    local reply="$2"
    local colorterm="${3:-truecolor}"
    python3 - "$cmd" "$reply" "$colorterm" <<'PY'
import os, pty, select, subprocess, sys, time

cmd, reply, colorterm = sys.argv[1], sys.argv[2], sys.argv[3]
master_fd, slave_fd = pty.openpty()

env = os.environ.copy()
env["TERM"] = "xterm-256color"
env["LANG"] = "en_US.UTF-8"
if colorterm:
    env["COLORTERM"] = colorterm
else:
    env.pop("COLORTERM", None)
env.pop("NO_COLOR", None)

proc = subprocess.Popen(
    ["/bin/sh", "-c", cmd],
    stdin=slave_fd,
    stdout=slave_fd,
    stderr=slave_fd,
    start_new_session=True,
    close_fds=True,
    env=env,
)
os.close(slave_fd)

captured = bytearray()
replied = False

while True:
    rlist, _, _ = select.select([master_fd], [], [], 0.1)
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
printf '%s' "${HELP_OUT}" | grep -q -- "--yes"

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
printf '%s' "${PTY_OUT_1}" | grep -q "Installation Plan"
printf '%s' "${PTY_OUT_1}" | grep -q "fresh install"
printf '%s' "${PTY_OUT_1}" | grep -q "SHA-256 verified"
printf '%s' "${PTY_OUT_1}" | grep -q "Installation Complete"
if printf '%s' "${PTY_OUT_1}" | grep -q '\\033'; then
    echo "Literal \\033 escape leaked into output!" >&2
    exit 1
fi

# 3. Interactive `bash -c "$(cat install.sh)"` pressing bare Enter (default Y) & detecting existing install.
PTY_OUT_2="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_1}" \
    run_in_pty "bash -c \"\$(cat '${INSTALL_SH}')\"" $'\n' ""
)"
printf '%s' "${PTY_OUT_2}" | grep -q "replaces malaka-cli"
printf '%s' "${PTY_OUT_2}" | grep -q "Installation Complete"

# 4. Interactive `cat install.sh | sh` answering `n\n` cancels cleanly with exit 0 and writes nothing.
PREFIX_CANCEL="${WORK_DIR}/bin-cancel"
PTY_CANCEL_OUT="$(
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    MALAKA_VERSION="${TAG}" \
    MALAKA_INSTALL_DIR="${PREFIX_CANCEL}" \
    run_in_pty "cat '${INSTALL_SH}' | sh" $'n\n' "truecolor"
)"
printf '%s' "${PTY_CANCEL_OUT}" | grep -q "Installation cancelled by user"
if [ -e "${PREFIX_CANCEL}/malaka-cli" ]; then
    echo "Cancelled install must not create binary!" >&2
    exit 1
fi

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
    echo "Expected non-TTY run without --yes to fail!" >&2
    exit 1
fi
printf '%s' "${NOTTY_OUT}" | grep -q -- "--yes"
test ! -e "${PREFIX_NOTTY}/malaka-cli"

# 6. NO_COLOR=1 + --yes installs cleanly with zero ANSI escape sequences.
PREFIX_NOCOLOR="${WORK_DIR}/bin-nocolor"
NOCOLOR_OUT="$(
    NO_COLOR=1 \
    MALAKA_RELEASE_BASE_URL="file://${RELEASE_DIR}" \
    sh "${INSTALL_SH}" --yes --version "${TAG}" --prefix "${PREFIX_NOCOLOR}"
)"
test -x "${PREFIX_NOCOLOR}/malaka-cli"
if printf '%s' "${NOCOLOR_OUT}" | LC_ALL=C grep -q $'\x1b'; then
    echo "NO_COLOR=1 output contained ANSI escape codes!" >&2
    exit 1
fi

# 7. Tampered archive fails SHA-256 verification and leaves destination untouched.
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
    echo "Expected tampered archive to fail SHA-256 check!" >&2
    exit 1
fi
printf '%s' "${BAD_OUT}" | grep -q "SHA-256 mismatch"
test ! -e "${PREFIX_BAD}/malaka-cli"

printf 'All 7 install.sh verification suites passed.\n'
