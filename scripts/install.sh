#!/bin/sh
# Malaka CLI & Desktop interactive installer and uninstaller.
# Supports both:
#   curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh
#   bash -c "$(curl -sLo- https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh)"
set -eu

REPO="${MALAKA_REPO:-leonardobetti/malaka}"
DEFAULT_PREFIX="${MALAKA_INSTALL_DIR:-${HOME}/.local/bin}"
APP_BASE="${MALAKA_APP_DIR:-${HOME}/Applications}"

VERSION="${MALAKA_VERSION:-}"
PREFIX="${DEFAULT_PREFIX}"
ACTION=""
ASSUME_YES=0
COLOR_MODE="auto"

case "${MALAKA_YES:-}" in
    1|true|TRUE|yes|YES)
        ASSUME_YES=1
        ;;
esac

# ---------------------------------------------------------------------------
# Color & glyph initialization (Truecolor palette with 16-color & NO_COLOR)
# ---------------------------------------------------------------------------
C_RESET=""
C_BOLD=""
C_DIM=""
C_WHITE=""
C_MUTED=""
C_INDIGO=""
C_BLUE=""
C_SKY=""
C_CYAN=""
C_TEAL=""
C_EMERALD=""
C_AMBER=""
C_ROSE=""

G_DIAMOND="*"
G_CHECK="[ok]"
G_CROSS="[x]"
G_WARN="[!]"
G_ARROW="->"
G_MENU_TOP="--- Select Option ---------------------------------------------"
G_PLAN_TOP="--- Installation Plan -----------------------------------------"
G_UNINSTALL_TOP="--- Uninstall Plan --------------------------------------------"
G_DONE_TOP="--- [ok] Complete ---------------------------------------------"
G_MID="|"
G_BOT="---------------------------------------------------------------"
UNICODE_OK=0

detect_unicode() {
    locale_str="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"
    case "${locale_str}" in
        *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*)
            UNICODE_OK=1
            ;;
        "")
            if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ]; then
                UNICODE_OK=1
            fi
            ;;
    esac
}

init_ui() {
    detect_unicode
    if [ "${UNICODE_OK}" -eq 1 ]; then
        G_DIAMOND="◆"
        G_CHECK="✔"
        G_CROSS="✖"
        G_WARN="▲"
        G_ARROW="▸"
        G_MID="│"
        G_BOT="╰────────────────────────────────────────────────────────────────"
    fi

    use_color=0
    case "${COLOR_MODE}" in
        always)
            use_color=1
            ;;
        never)
            use_color=0
            ;;
        auto|*)
            if [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
                if [ -t 1 ] || ( : >/dev/tty ) 2>/dev/null; then
                    use_color=1
                fi
            fi
            ;;
    esac

    if [ "${use_color}" -eq 1 ]; then
        esc="$(printf '\033')"
        C_RESET="${esc}[0m"
        C_BOLD="${esc}[1m"
        C_DIM="${esc}[2m"
        case "${COLORTERM:-}" in
            truecolor|24bit)
                C_WHITE="${esc}[38;2;238;242;255m"
                C_MUTED="${esc}[38;2;148;163;184m"
                C_INDIGO="${esc}[38;2;129;140;248m"
                C_BLUE="${esc}[38;2;96;165;250m"
                C_SKY="${esc}[38;2;56;189;248m"
                C_CYAN="${esc}[38;2;34;211;238m"
                C_TEAL="${esc}[38;2;45;212;191m"
                C_EMERALD="${esc}[38;2;52;211;153m"
                C_AMBER="${esc}[38;2;251;191;36m"
                C_ROSE="${esc}[38;2;251;113;133m"
                ;;
            *)
                C_WHITE="${esc}[1;37m"
                C_MUTED="${esc}[0;37m"
                C_INDIGO="${esc}[1;35m"
                C_BLUE="${esc}[1;34m"
                C_SKY="${esc}[0;36m"
                C_CYAN="${esc}[1;36m"
                C_TEAL="${esc}[0;32m"
                C_EMERALD="${esc}[1;32m"
                C_AMBER="${esc}[1;33m"
                C_ROSE="${esc}[1;31m"
                ;;
        esac
    fi
}

usage() {
    cat <<'EOF'
Malaka installer (offline .mlk encryption CLI & desktop GUI)

Usage:
  install.sh [OPTIONS]

Interactive menu (default when no mode option is passed):
  1) CLI and GUI (default)
  2) CLI only
  3) GUI only
  4) Uninstall
  5) Exit

Options:
  --both, --with-desktop Install both malaka-cli and malaka-desktop (default mode)
  --cli, --cli-only      Install malaka-cli only
  --gui, --gui-only      Install malaka-desktop GUI only
  --uninstall            Uninstall installed Malaka binaries
  -y, --yes              Skip interactive prompts (defaults to CLI + GUI if no mode set)
  --version <tag>        Install a specific release tag (e.g., v0.1.0-beta.2); defaults to latest
  --prefix <dir>         Binary install directory (default: $MALAKA_INSTALL_DIR or ~/.local/bin)
  --color <mode>         Color output: auto, always, or never (default: auto)
  -h, --help             Show this help message

Examples:
  curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh
  bash -c "$(curl -sLo- https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh)"
  curl -fsSL https://raw.githubusercontent.com/leonardobetti/malaka/main/scripts/install.sh | sh -s -- --yes
EOF
}

die() {
    printf '\n  %s%s %sError:%s %s\n' "${C_ROSE}" "${G_CROSS}" "${C_BOLD}" "${C_RESET}" "$*" >&2
    exit 1
}

warn() {
    printf '  %s%s %s%s\n' "${C_AMBER}" "${G_WARN}" "$*" "${C_RESET}"
}

step_info() {
    step_idx="$1"
    step_total="$2"
    shift 2
    printf '  %s[%s/%s]%s %s%s%s\n' \
        "${C_INDIGO}${C_BOLD}" "${step_idx}" "${step_total}" "${C_RESET}" \
        "${C_WHITE}" "$*" "${C_RESET}"
}

step_ok() {
    printf '        %s%s%s %s%s%s\n' \
        "${C_EMERALD}${C_BOLD}" "${G_CHECK}" "${C_RESET}" \
        "${C_MUTED}" "$*" "${C_RESET}"
}

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        die "Required command '$1' was not found in PATH."
    fi
}

print_banner() {
    printf '\n'
    if [ "${UNICODE_OK}" -eq 1 ]; then
        printf '  %s███╗   ███╗ █████╗ ██╗      █████╗ ██╗  ██╗ █████╗ %s\n' "${C_INDIGO}${C_BOLD}" "${C_RESET}"
        printf '  %s████╗ ████║██╔══██╗██║     ██╔══██╗██║ ██╔╝██╔══██╗%s\n' "${C_BLUE}${C_BOLD}" "${C_RESET}"
        printf '  %s██╔████╔██║███████║██║     ███████║█████╔╝ ███████║%s\n' "${C_SKY}${C_BOLD}" "${C_RESET}"
        printf '  %s██║╚██╔╝██║██╔══██║██║     ██╔══██║██╔═██╗ ██╔══██║%s\n' "${C_CYAN}${C_BOLD}" "${C_RESET}"
        printf '  %s██║ ╚═╝ ██║██║  ██║███████╗██║  ██║██║  ██╗██║  ██║%s\n' "${C_TEAL}${C_BOLD}" "${C_RESET}"
        printf '  %s╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝%s\n' "${C_EMERALD}${C_BOLD}" "${C_RESET}"
    else
        printf '  %s __  __     _     _        _     _  __    _    %s\n' "${C_INDIGO}${C_BOLD}" "${C_RESET}"
        printf '  %s|  \/  |   / \   | |      / \   | |/ /   / \   %s\n' "${C_BLUE}${C_BOLD}" "${C_RESET}"
        printf '  %s| |\/| |  / _ \  | |     / _ \  | '\'' /   / _ \  %s\n' "${C_CYAN}${C_BOLD}" "${C_RESET}"
        printf '  %s| |  | | / ___ \ | |___ / ___ \ | . \  / ___ \ %s\n' "${C_TEAL}${C_BOLD}" "${C_RESET}"
        printf '  %s|_|  |_|/_/   \_\_____/_/   \_\|_|\_\/_/   \_\%s\n' "${C_EMERALD}${C_BOLD}" "${C_RESET}"
    fi
    printf '  %s%s%s %sOffline .mlk Encryption Suite%s  %s•  Argon2id + XChaCha20-Poly1305%s\n\n' \
        "${C_CYAN}${C_BOLD}" "${G_DIAMOND}" "${C_RESET}" \
        "${C_WHITE}${C_BOLD}" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}"
}

# ---------------------------------------------------------------------------
# Parse CLI arguments
# ---------------------------------------------------------------------------
while [ "$#" -gt 0 ]; do
    case "$1" in
        -y|--yes)
            ASSUME_YES=1
            shift
            ;;
        --both|--with-desktop)
            ACTION="both"
            shift
            ;;
        --cli|--cli-only|--no-desktop)
            ACTION="cli"
            shift
            ;;
        --gui|--gui-only|--desktop-only)
            ACTION="gui"
            shift
            ;;
        --uninstall)
            ACTION="uninstall"
            shift
            ;;
        --version)
            if [ "$#" -lt 2 ]; then
                init_ui
                die "--version requires a tag argument (e.g., v0.1.0-beta.2)."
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
                init_ui
                die "--prefix requires a directory argument."
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#*=}"
            shift
            ;;
        --color)
            if [ "$#" -lt 2 ]; then
                init_ui
                die "--color requires auto, always, or never."
            fi
            COLOR_MODE="$2"
            shift 2
            ;;
        --color=*)
            COLOR_MODE="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            init_ui
            printf '  %s%s Unknown option:%s %s\n\n' "${C_ROSE}${C_BOLD}" "${G_CROSS}" "${C_RESET}" "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

case "${COLOR_MODE}" in
    auto|always|never) ;;
    *)
        COLOR_MODE="auto"
        init_ui
        die "Invalid --color value (expected auto, always, or never)."
        ;;
esac

init_ui
print_banner

need_cmd uname

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "${OS_RAW}" in
    Linux)
        OS="linux"
        OS_LABEL="Linux"
        ;;
    Darwin)
        OS="darwin"
        OS_LABEL="macOS"
        ;;
    *)
        die "Unsupported operating system '${OS_RAW}' (supported: Linux, Darwin)."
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
        die "Unsupported CPU architecture '${ARCH_RAW}' (supported: x86_64, aarch64)."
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
        die "Unsupported platform combination '${OS}-${ARCH}'."
        ;;
esac

on_interrupt() {
    printf '\n\n  %s%s Cancelled (SIGINT). No files were modified.%s\n' \
        "${C_AMBER}${C_BOLD}" "${G_WARN}" "${C_RESET}" >&2
    exit 130
}
trap on_interrupt INT TERM

# ---------------------------------------------------------------------------
# Interactive 5-option menu & [Y/n] confirmation helpers (/dev/tty)
# ---------------------------------------------------------------------------
select_action_menu() {
    if [ -n "${ACTION}" ]; then
        return 0
    fi

    if [ "${ASSUME_YES}" -eq 1 ]; then
        ACTION="both"
        return 0
    fi

    if ! ( : </dev/tty ) 2>/dev/null; then
        die "No interactive terminal (/dev/tty) available for menu selection. Re-run with --yes (-y) for unattended CLI + GUI installation."
    fi

    if [ "${UNICODE_OK}" -eq 1 ]; then
        printf '  %s╭─%s %s%s Select Option%s %s──────────────────────────────────────────────%s\n' \
            "${C_INDIGO}" "${C_RESET}" \
            "${C_WHITE}${C_BOLD}" "${G_DIAMOND}" "${C_RESET}" \
            "${C_INDIGO}" "${C_RESET}"
    else
        printf '  %s%s%s\n' "${C_INDIGO}" "${G_MENU_TOP}" "${C_RESET}"
    fi

    printf '  %s%s%s  %s1)%s %s%-16s%s %smalaka-cli + malaka-desktop%s %s(default)%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_CYAN}${C_BOLD}" "${C_RESET}" \
        "${C_WHITE}${C_BOLD}" "CLI and GUI" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}" \
        "${C_EMERALD}${C_BOLD}" "${C_RESET}"
    printf '  %s%s%s  %s2)%s %s%-16s%s %smalaka-cli (terminal commands & TUI)%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_CYAN}${C_BOLD}" "${C_RESET}" \
        "${C_WHITE}" "CLI" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}"
    printf '  %s%s%s  %s3)%s %s%-16s%s %smalaka-desktop (native GPUI window)%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_CYAN}${C_BOLD}" "${C_RESET}" \
        "${C_WHITE}" "GUI" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}"
    printf '  %s%s%s  %s4)%s %s%-16s%s %sRemove installed Malaka binaries%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_AMBER}${C_BOLD}" "${C_RESET}" \
        "${C_WHITE}" "Uninstall" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}"
    printf '  %s%s%s  %s5)%s %s%-16s%s %sQuit without changes%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_ROSE}${C_BOLD}" "${C_RESET}" \
        "${C_WHITE}" "Exit" "${C_RESET}" \
        "${C_MUTED}" "${C_RESET}"
    printf '  %s%s%s\n\n' "${C_INDIGO}" "${G_BOT}" "${C_RESET}"

    menu_attempts=0
    while :; do
        printf '  %s?%s %sChoose an option [1-5]%s %s(default: 1)%s: ' \
            "${C_CYAN}${C_BOLD}" "${C_RESET}" \
            "${C_WHITE}${C_BOLD}" "${C_RESET}" \
            "${C_MUTED}" "${C_RESET}" >/dev/tty
        if ! IFS= read -r choice </dev/tty; then
            printf '\n\n  %s%s Cancelled (EOF). No files were modified.%s\n' \
                "${C_AMBER}${C_BOLD}" "${G_WARN}" "${C_RESET}"
            exit 0
        fi
        case "${choice}" in
            ""|1)
                ACTION="both"
                printf '\n'
                return 0
                ;;
            2)
                ACTION="cli"
                printf '\n'
                return 0
                ;;
            3)
                ACTION="gui"
                printf '\n'
                return 0
                ;;
            4)
                ACTION="uninstall"
                printf '\n'
                return 0
                ;;
            5|q|Q|exit|EXIT|Exit)
                ACTION="exit"
                printf '\n  %s%s Exited installer. No files were modified.%s\n\n' \
                    "${C_MUTED}${C_BOLD}" "${G_CROSS}" "${C_RESET}"
                exit 0
                ;;
            *)
                menu_attempts=$((menu_attempts + 1))
                if [ "${menu_attempts}" -ge 3 ]; then
                    die "Too many invalid menu selections; aborted."
                fi
                printf '  %sPlease enter 1, 2, 3, 4, or 5 (or press Enter for 1).%s\n' \
                    "${C_AMBER}" "${C_RESET}" >/dev/tty
                ;;
        esac
    done
}

confirm_yes_no() {
    prompt_label="$1"
    if [ "${ASSUME_YES}" -eq 1 ]; then
        printf '  %s%s%s %sConfirmation:%s %sAuto-approved (--yes)%s\n\n' \
            "${C_EMERALD}${C_BOLD}" "${G_CHECK}" "${C_RESET}" \
            "${C_WHITE}${C_BOLD}" "${C_RESET}" \
            "${C_MUTED}" "${C_RESET}"
        return 0
    fi

    if ! ( : </dev/tty ) 2>/dev/null; then
        die "No interactive terminal (/dev/tty) available to confirm. Re-run with --yes (-y) for unattended execution."
    fi

    yn_attempts=0
    while :; do
        printf '  %s?%s %s%s%s %s[Y/n]%s ' \
            "${C_CYAN}${C_BOLD}" "${C_RESET}" \
            "${C_WHITE}${C_BOLD}" "${prompt_label}" "${C_RESET}" \
            "${C_MUTED}" "${C_RESET}" >/dev/tty
        if ! IFS= read -r reply </dev/tty; then
            printf '\n\n  %s%s Cancelled (EOF). No files were modified.%s\n' \
                "${C_AMBER}${C_BOLD}" "${G_WARN}" "${C_RESET}"
            exit 0
        fi
        case "${reply}" in
            ""|y|Y|yes|YES|Yes)
                printf '\n'
                return 0
                ;;
            n|N|no|NO|No)
                printf '\n  %s%s Cancelled by user. No files were modified.%s\n\n' \
                    "${C_AMBER}${C_BOLD}" "${G_CROSS}" "${C_RESET}"
                exit 0
                ;;
            *)
                yn_attempts=$((yn_attempts + 1))
                if [ "${yn_attempts}" -ge 3 ]; then
                    die "Too many unrecognized responses; aborted."
                fi
                printf '  %sPlease answer '\''y'\'' (yes) or '\''n'\'' (no).%s\n' \
                    "${C_AMBER}" "${C_RESET}" >/dev/tty
                ;;
        esac
    done
}

select_action_menu

# ---------------------------------------------------------------------------
# Option 4: Offline Uninstall Flow
# ---------------------------------------------------------------------------
run_uninstall() {
    need_cmd rm

    cli_bin="${PREFIX}/malaka-cli"
    desktop_link="${PREFIX}/malaka-desktop"
    appimage_bin="${PREFIX}/Malaka-x86_64.AppImage"
    macos_app="${APP_BASE}/Malaka.app"

    found_count=0
    has_cli=0
    has_desktop_link=0
    has_appimage=0
    has_macos_app=0

    if [ -e "${cli_bin}" ] || [ -L "${cli_bin}" ]; then
        has_cli=1
        found_count=$((found_count + 1))
    fi
    if [ -e "${desktop_link}" ] || [ -L "${desktop_link}" ]; then
        has_desktop_link=1
        found_count=$((found_count + 1))
    fi
    if [ -e "${appimage_bin}" ] || [ -L "${appimage_bin}" ]; then
        has_appimage=1
        found_count=$((found_count + 1))
    fi
    if [ "${OS}" = "darwin" ] && { [ -e "${macos_app}" ] || [ -L "${macos_app}" ]; }; then
        has_macos_app=1
        found_count=$((found_count + 1))
    fi

    if [ "${found_count}" -eq 0 ]; then
        printf '  %s%s%s %sNo installed Malaka binaries were found in %s.%s\n\n' \
            "${C_EMERALD}${C_BOLD}" "${G_CHECK}" "${C_RESET}" \
            "${C_MUTED}" "${PREFIX}" "${C_RESET}"
        exit 0
    fi

    if [ "${UNICODE_OK}" -eq 1 ]; then
        printf '  %s╭─%s %s%s Uninstall Plan%s %s─────────────────────────────────────────────%s\n' \
            "${C_AMBER}" "${C_RESET}" \
            "${C_WHITE}${C_BOLD}" "${G_WARN}" "${C_RESET}" \
            "${C_AMBER}" "${C_RESET}"
    else
        printf '  %s%s%s\n' "${C_AMBER}" "${G_UNINSTALL_TOP}" "${C_RESET}"
    fi

    if [ "${has_cli}" -eq 1 ]; then
        printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
            "${C_AMBER}" "${G_MID}" "${C_RESET}" \
            "${C_MUTED}" "Remove CLI" "${C_RESET}" \
            "${C_ROSE}" "${cli_bin}" "${C_RESET}"
    fi
    if [ "${has_appimage}" -eq 1 ]; then
        printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
            "${C_AMBER}" "${G_MID}" "${C_RESET}" \
            "${C_MUTED}" "Remove GUI" "${C_RESET}" \
            "${C_ROSE}" "${appimage_bin}" "${C_RESET}"
    fi
    if [ "${has_macos_app}" -eq 1 ]; then
        printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
            "${C_AMBER}" "${G_MID}" "${C_RESET}" \
            "${C_MUTED}" "Remove App" "${C_RESET}" \
            "${C_ROSE}" "${macos_app}" "${C_RESET}"
    fi
    if [ "${has_desktop_link}" -eq 1 ]; then
        printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
            "${C_AMBER}" "${G_MID}" "${C_RESET}" \
            "${C_MUTED}" "Remove Link" "${C_RESET}" \
            "${C_ROSE}" "${desktop_link}" "${C_RESET}"
    fi
    printf '  %s%s%s  %s%-13s%s %sEncrypted .mlk files are never touched%s\n' \
        "${C_AMBER}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "Safety" "${C_RESET}" \
        "${C_EMERALD}" "${C_RESET}"
    printf '  %s%s%s\n\n' "${C_AMBER}" "${G_BOT}" "${C_RESET}"

    confirm_yes_no "Confirm uninstall of Malaka?"

    if [ "${has_cli}" -eq 1 ]; then
        rm -f "${cli_bin}"
    fi
    if [ "${has_desktop_link}" -eq 1 ]; then
        rm -f "${desktop_link}"
    fi
    if [ "${has_appimage}" -eq 1 ]; then
        rm -f "${appimage_bin}"
    fi
    if [ "${has_macos_app}" -eq 1 ]; then
        rm -rf "${macos_app}"
    fi

    if [ "${UNICODE_OK}" -eq 1 ]; then
        printf '  %s╭─%s %s%s Uninstall Complete%s %s─────────────────────────────────────────%s\n' \
            "${C_EMERALD}" "${C_RESET}" \
            "${C_EMERALD}${C_BOLD}" "${G_CHECK}" "${C_RESET}" \
            "${C_EMERALD}" "${C_RESET}"
    else
        printf '  %s%s%s\n' "${C_EMERALD}" "${G_DONE_TOP}" "${C_RESET}"
    fi
    printf '  %s%s%s  %s%-13s%s %sRemoved %s Malaka item(s)%s\n' \
        "${C_EMERALD}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "Status" "${C_RESET}" \
        "${C_WHITE}${C_BOLD}" "${found_count}" "${C_RESET}"
    printf '  %s%s%s\n\n' "${C_EMERALD}" "${G_BOT}" "${C_RESET}"
    exit 0
}

if [ "${ACTION}" = "uninstall" ]; then
    run_uninstall
fi

# ---------------------------------------------------------------------------
# Options 1, 2, 3: Installation Flow (CLI + GUI, CLI only, GUI only)
# ---------------------------------------------------------------------------
need_cmd curl
need_cmd tar
need_cmd mktemp
need_cmd chmod
need_cmd mkdir
need_cmd awk
need_cmd mv

INSTALL_CLI=0
INSTALL_GUI=0
case "${ACTION}" in
    both)
        INSTALL_CLI=1
        INSTALL_GUI=1
        MODE_LABEL="CLI and GUI"
        ;;
    cli)
        INSTALL_CLI=1
        INSTALL_GUI=0
        MODE_LABEL="CLI only"
        ;;
    gui)
        INSTALL_CLI=0
        INSTALL_GUI=1
        MODE_LABEL="GUI only"
        ;;
    *)
        die "Internal error: unexpected action '${ACTION}'."
        ;;
esac

if [ "${INSTALL_GUI}" -eq 1 ] && [ "${OS}" = "linux" ] && [ "${ARCH}" != "x86_64" ]; then
    if [ "${INSTALL_CLI}" -eq 0 ]; then
        die "Prebuilt Linux GUI (.AppImage) is currently published for x86_64 only. Run again and choose option 2 (CLI) or build malaka-desktop from source with 'cargo build --release -p malaka-desktop'."
    fi
fi

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        die "Neither 'sha256sum' nor 'shasum' is installed; cannot verify SHA-256 checksum."
    fi
}

lookup_expected_sha256() {
    sums_file="$1"
    asset_name="$2"
    awk -v name="$asset_name" '
        {
            f = $2
            sub(/^\*/, "", f)
            if (f == name) {
                print $1
                exit
            }
        }
    ' "$sums_file"
}

verify_checksum() {
    sums_file="$1"
    asset_name="$2"
    asset_path="$3"

    expected="$(lookup_expected_sha256 "$sums_file" "$asset_name")"
    if [ -z "$expected" ]; then
        die "Checksum entry for '${asset_name}' was not found in SHA256SUMS.txt."
    fi

    actual="$(compute_sha256 "$asset_path")"
    if [ "$expected" != "$actual" ]; then
        die "SHA-256 mismatch for ${asset_name} (expected ${expected}, got ${actual})."
    fi
    printf '%s' "$actual"
}

format_hash_preview() {
    awk -v h="$1" 'BEGIN {
        if (length(h) >= 24) {
            printf "%s...%s", substr(h, 1, 12), substr(h, length(h) - 11)
        } else {
            printf "%s", h
        }
    }'
}

format_file_size() {
    file="$1"
    bytes="$(wc -c < "$file" | awk '{print $1}')"
    awk -v b="$bytes" 'BEGIN {
        if (b >= 1048576) {
            printf "%.2f MiB", b / 1048576
        } else if (b >= 1024) {
            printf "%.1f KiB", b / 1024
        } else {
            printf "%d B", b
        }
    }'
}

resolve_latest_version() {
    effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
    tag="${effective_url##*/}"
    if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
        tag="$(
            curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/${REPO}/releases?per_page=1" \
                | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
                | head -n 1
        )"
    fi
    if [ -z "$tag" ]; then
        die "Could not determine latest release tag from GitHub; pass --version <tag>."
    fi
    printf '%s' "$tag"
}

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'malaka-install')"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [ -z "${VERSION}" ]; then
    printf '  %s%s%s %sResolving latest release for %s (%s)...%s\n' \
        "${C_CYAN}" "${G_ARROW}" "${C_RESET}" \
        "${C_MUTED}" "${OS_LABEL}" "${ARCH}" "${C_RESET}"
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

BASE_URL="${MALAKA_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download/${TAG}}"
SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"

if ! curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${SUMS_PATH}"; then
    die "Could not fetch release manifest at ${BASE_URL}/SHA256SUMS.txt (check --version '${TAG}')."
fi

CLI_ASSET=""
EXPECTED_CLI_SHA=""
CLI_DEST="${PREFIX}/malaka-cli"
CLI_ACTION_NOTE=""
if [ "${INSTALL_CLI}" -eq 1 ]; then
    CLI_ASSET="malaka-cli-${TAG}-${TARGET}.tar.gz"
    EXPECTED_CLI_SHA="$(lookup_expected_sha256 "${SUMS_PATH}" "${CLI_ASSET}")"
    if [ -z "${EXPECTED_CLI_SHA}" ]; then
        die "CLI asset '${CLI_ASSET}' is not listed in ${TAG} SHA256SUMS.txt."
    fi
    CLI_ACTION_NOTE="fresh install"
    if [ -x "${CLI_DEST}" ]; then
        existing_ver="$("${CLI_DEST}" --version 2>/dev/null | head -n 1 || true)"
        if [ -n "${existing_ver}" ]; then
            CLI_ACTION_NOTE="replaces ${existing_ver}"
        else
            CLI_ACTION_NOTE="overwrites existing binary"
        fi
    fi
fi

DESKTOP_PLAN=""
DESKTOP_ASSET=""
EXPECTED_DESKTOP_SHA=""
DESKTOP_SKIP_NOTE=""
if [ "${INSTALL_GUI}" -eq 1 ]; then
    if [ "${OS}" = "linux" ] && [ "${ARCH}" = "x86_64" ]; then
        DESKTOP_ASSET="Malaka-${TAG}-x86_64.AppImage"
        DESKTOP_PLAN="${PREFIX}/Malaka-x86_64.AppImage (+ malaka-desktop link)"
    elif [ "${OS}" = "linux" ]; then
        DESKTOP_SKIP_NOTE="Prebuilt Linux AppImage is x86_64-only (CLI will still install)"
    elif [ "${OS}" = "darwin" ]; then
        DESKTOP_ASSET="Malaka-${TAG}-${TARGET}.app.tar.gz"
        DESKTOP_PLAN="${APP_BASE}/Malaka.app (+ malaka-desktop link)"
    fi
    if [ -n "${DESKTOP_ASSET}" ]; then
        EXPECTED_DESKTOP_SHA="$(lookup_expected_sha256 "${SUMS_PATH}" "${DESKTOP_ASSET}")"
        if [ -z "${EXPECTED_DESKTOP_SHA}" ]; then
            die "Desktop GUI asset '${DESKTOP_ASSET}' is not listed in ${TAG} SHA256SUMS.txt."
        fi
    fi
fi

IN_PATH=0
case ":${PATH}:" in
    *":${PREFIX}:"*)
        IN_PATH=1
        PATH_STATUS="${C_EMERALD}in PATH${C_RESET}"
        ;;
    *)
        PATH_STATUS="${C_AMBER}not in PATH yet${C_RESET}"
        ;;
esac

# ---------------------------------------------------------------------------
# Render pre-install confirmation plan & [Y/n] prompt
# ---------------------------------------------------------------------------
if [ "${UNICODE_OK}" -eq 1 ]; then
    printf '  %s╭─%s %s%s Installation Plan%s %s──────────────────────────────────────────%s\n' \
        "${C_INDIGO}" "${C_RESET}" \
        "${C_WHITE}${C_BOLD}" "${G_DIAMOND}" "${C_RESET}" \
        "${C_INDIGO}" "${C_RESET}"
else
    printf '  %s%s%s\n' "${C_INDIGO}" "${G_PLAN_TOP}" "${C_RESET}"
fi

printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
    "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
    "${C_MUTED}" "Selection" "${C_RESET}" \
    "${C_EMERALD}${C_BOLD}" "${MODE_LABEL}" "${C_RESET}"
printf '  %s%s%s  %s%-13s%s %s%s%s %s(%s %s)%s\n' \
    "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
    "${C_MUTED}" "Release" "${C_RESET}" \
    "${C_CYAN}${C_BOLD}" "${TAG}" "${C_RESET}" \
    "${C_MUTED}" "${OS_LABEL}" "${ARCH}" "${C_RESET}"

if [ "${INSTALL_CLI}" -eq 1 ]; then
    printf '  %s%s%s  %s%-13s%s %s%s%s %s(%s)%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "CLI Binary" "${C_RESET}" \
        "${C_CYAN}" "${CLI_DEST}" "${C_RESET}" \
        "${C_MUTED}" "${CLI_ACTION_NOTE}" "${C_RESET}"
    printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "CLI SHA-256" "${C_RESET}" \
        "${C_EMERALD}" "$(format_hash_preview "${EXPECTED_CLI_SHA}")" "${C_RESET}"
fi

if [ -n "${DESKTOP_ASSET}" ]; then
    printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "Desktop GUI" "${C_RESET}" \
        "${C_CYAN}" "${DESKTOP_PLAN}" "${C_RESET}"
    printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
        "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "GUI SHA-256" "${C_RESET}" \
        "${C_EMERALD}" "$(format_hash_preview "${EXPECTED_DESKTOP_SHA}")" "${C_RESET}"
fi

printf '  %s%s%s  %s%-13s%s %s%s%s %s(%s%s)%s\n' \
    "${C_INDIGO}" "${G_MID}" "${C_RESET}" \
    "${C_MUTED}" "PATH Check" "${C_RESET}" \
    "${C_WHITE}" "${PREFIX}" "${C_RESET}" \
    "${C_MUTED}" "${PATH_STATUS}" "${C_MUTED}" "${C_RESET}"
printf '  %s%s%s\n\n' "${C_INDIGO}" "${G_BOT}" "${C_RESET}"

if [ -n "${DESKTOP_SKIP_NOTE}" ]; then
    warn "${DESKTOP_SKIP_NOTE}"
    printf '\n'
fi

confirm_yes_no "Proceed with Malaka ${TAG} (${MODE_LABEL}) installation?"

# ---------------------------------------------------------------------------
# Download, verify SHA-256, and atomically install selected components
# ---------------------------------------------------------------------------
TOTAL_STEPS=0
if [ "${INSTALL_CLI}" -eq 1 ]; then
    TOTAL_STEPS=$((TOTAL_STEPS + 3))
fi
if [ -n "${DESKTOP_ASSET}" ]; then
    TOTAL_STEPS=$((TOTAL_STEPS + 3))
fi
CUR_STEP=0

INSTALLED_CLI_VER=""
if [ "${INSTALL_CLI}" -eq 1 ]; then
    CLI_ARCHIVE="${TMP_DIR}/${CLI_ASSET}"
    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Downloading ${CLI_ASSET}..."
    curl -fsSL "${BASE_URL}/${CLI_ASSET}" -o "${CLI_ARCHIVE}"
    CLI_SIZE="$(format_file_size "${CLI_ARCHIVE}")"
    step_ok "Downloaded ${CLI_SIZE}"

    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Verifying CLI SHA-256 cryptographic digest..."
    VERIFIED_CLI_SHA="$(verify_checksum "${SUMS_PATH}" "${CLI_ASSET}" "${CLI_ARCHIVE}")"
    step_ok "SHA-256 verified (${VERIFIED_CLI_SHA})"

    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Extracting and installing malaka-cli..."
    EXTRACT_DIR="${TMP_DIR}/extract"
    mkdir -p "${EXTRACT_DIR}" "${PREFIX}"
    tar -xzf "${CLI_ARCHIVE}" -C "${EXTRACT_DIR}"

    if [ ! -f "${EXTRACT_DIR}/malaka-cli" ]; then
        die "Expected binary 'malaka-cli' was not found inside ${CLI_ASSET}."
    fi

    STAGE_BIN="${PREFIX}/.malaka-cli.tmp.$$"
    cp "${EXTRACT_DIR}/malaka-cli" "${STAGE_BIN}"
    chmod 0755 "${STAGE_BIN}"
    mv -f "${STAGE_BIN}" "${CLI_DEST}"

    INSTALLED_CLI_VER="$("${CLI_DEST}" --version 2>/dev/null | head -n 1 || printf 'malaka-cli %s' "${TAG}")"
    step_ok "Installed ${INSTALLED_CLI_VER} -> ${CLI_DEST}"
fi

DESKTOP_INSTALLED_SUMMARY=""
if [ -n "${DESKTOP_ASSET}" ]; then
    DESKTOP_TMP="${TMP_DIR}/${DESKTOP_ASSET}"
    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Downloading ${DESKTOP_ASSET}..."
    curl -fsSL "${BASE_URL}/${DESKTOP_ASSET}" -o "${DESKTOP_TMP}"
    GUI_SIZE="$(format_file_size "${DESKTOP_TMP}")"
    step_ok "Downloaded ${GUI_SIZE}"

    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Verifying GUI SHA-256 cryptographic digest..."
    VERIFIED_GUI_SHA="$(verify_checksum "${SUMS_PATH}" "${DESKTOP_ASSET}" "${DESKTOP_TMP}")"
    step_ok "SHA-256 verified (${VERIFIED_GUI_SHA})"

    CUR_STEP=$((CUR_STEP + 1))
    step_info "${CUR_STEP}" "${TOTAL_STEPS}" "Installing malaka-desktop..."
    mkdir -p "${PREFIX}"
    if [ "${OS}" = "linux" ]; then
        APPIMAGE_DEST="${PREFIX}/Malaka-x86_64.AppImage"
        APPIMAGE_STAGE="${PREFIX}/.Malaka-x86_64.AppImage.tmp.$$"
        cp "${DESKTOP_TMP}" "${APPIMAGE_STAGE}"
        chmod 0755 "${APPIMAGE_STAGE}"
        mv -f "${APPIMAGE_STAGE}" "${APPIMAGE_DEST}"
        ln -sf "${APPIMAGE_DEST}" "${PREFIX}/malaka-desktop"
        DESKTOP_INSTALLED_SUMMARY="${APPIMAGE_DEST} (linked at ${PREFIX}/malaka-desktop)"
        step_ok "Installed ${DESKTOP_INSTALLED_SUMMARY}"
    elif [ "${OS}" = "darwin" ]; then
        APP_EXTRACT="${TMP_DIR}/app-extract"
        APP_DEST="${APP_BASE}/Malaka.app"
        mkdir -p "${APP_EXTRACT}" "${APP_BASE}"
        tar -xzf "${DESKTOP_TMP}" -C "${APP_EXTRACT}"
        if [ ! -d "${APP_EXTRACT}/Malaka.app" ]; then
            die "Expected Malaka.app bundle was not found inside ${DESKTOP_ASSET}."
        fi
        rm -rf "${APP_DEST}"
        mv "${APP_EXTRACT}/Malaka.app" "${APP_DEST}"
        ln -sf "${APP_DEST}/Contents/MacOS/malaka-desktop" "${PREFIX}/malaka-desktop"
        DESKTOP_INSTALLED_SUMMARY="${APP_DEST} (linked at ${PREFIX}/malaka-desktop)"
        step_ok "Installed ${DESKTOP_INSTALLED_SUMMARY}"
    fi
fi

# ---------------------------------------------------------------------------
# Post-install confirmation card & shell-specific PATH hint
# ---------------------------------------------------------------------------
printf '\n'
if [ "${UNICODE_OK}" -eq 1 ]; then
    printf '  %s╭─%s %s%s Installation Complete%s %s──────────────────────────────────────%s\n' \
        "${C_EMERALD}" "${C_RESET}" \
        "${C_EMERALD}${C_BOLD}" "${G_CHECK}" "${C_RESET}" \
        "${C_EMERALD}" "${C_RESET}"
else
    printf '  %s%s%s\n' "${C_EMERALD}" "${G_DONE_TOP}" "${C_RESET}"
fi

printf '  %s%s%s  %s%-13s%s %s%s (%s)%s\n' \
    "${C_EMERALD}" "${G_MID}" "${C_RESET}" \
    "${C_MUTED}" "Installed" "${C_RESET}" \
    "${C_WHITE}${C_BOLD}" "${MODE_LABEL}" "${TAG}" "${C_RESET}"
if [ -n "${INSTALLED_CLI_VER}" ]; then
    printf '  %s%s%s  %s%-13s%s %s%s%s %s(%s)%s\n' \
        "${C_EMERALD}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "CLI" "${C_RESET}" \
        "${C_CYAN}" "${CLI_DEST}" "${C_RESET}" \
        "${C_MUTED}" "${INSTALLED_CLI_VER}" "${C_RESET}"
fi
if [ -n "${DESKTOP_INSTALLED_SUMMARY}" ]; then
    printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
        "${C_EMERALD}" "${G_MID}" "${C_RESET}" \
        "${C_MUTED}" "Desktop GUI" "${C_RESET}" \
        "${C_CYAN}" "${DESKTOP_INSTALLED_SUMMARY}" "${C_RESET}"
fi
printf '  %s%s%s  %s%-13s%s %s%s%s\n' \
    "${C_EMERALD}" "${G_MID}" "${C_RESET}" \
    "${C_MUTED}" "Integrity" "${C_RESET}" \
    "${C_EMERALD}" "SHA-256 verified against ${TAG} manifest" "${C_RESET}"
printf '  %s%s%s\n' "${C_EMERALD}" "${G_BOT}" "${C_RESET}"

if [ "${IN_PATH}" -eq 0 ]; then
    shell_name="${SHELL##*/}"
    case "${shell_name}" in
        zsh)
            rc_hint="echo 'export PATH=\"${PREFIX}:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
            ;;
        bash)
            rc_hint="echo 'export PATH=\"${PREFIX}:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
            ;;
        fish)
            rc_hint="fish_add_path \"${PREFIX}\""
            ;;
        *)
            rc_hint="export PATH=\"${PREFIX}:\$PATH\""
            ;;
    esac
    printf '\n  %s%s Add %s to your PATH (%s):%s\n' \
        "${C_AMBER}${C_BOLD}" "${G_WARN}" "${PREFIX}" "${shell_name:-shell}" "${C_RESET}"
    printf '    %s%s%s\n' "${C_CYAN}" "${rc_hint}" "${C_RESET}"
fi

printf '\n  %sQuick start%s\n' "${C_WHITE}${C_BOLD}" "${C_RESET}"
if [ -n "${DESKTOP_INSTALLED_SUMMARY}" ]; then
    printf '    %s%-28s%s %s%s%s\n' "${C_CYAN}${C_BOLD}" "malaka-desktop" "${C_RESET}" "${C_MUTED}" "Launch native desktop GUI window" "${C_RESET}"
fi
if [ "${INSTALL_CLI}" -eq 1 ]; then
    printf '    %s%-28s%s %s%s%s\n' "${C_CYAN}${C_BOLD}" "malaka-cli" "${C_RESET}" "${C_MUTED}" "Launch interactive terminal UI" "${C_RESET}"
    printf '    %s%-28s%s %s%s%s\n' "${C_CYAN}" "malaka-cli lock <path>" "${C_RESET}" "${C_MUTED}" "Encrypt a file or folder into .mlk" "${C_RESET}"
    printf '    %s%-28s%s %s%s%s\n' "${C_CYAN}" "malaka-cli inspect <file>" "${C_RESET}" "${C_MUTED}" "Inspect .mlk header & key type" "${C_RESET}"
    printf '    %s%-28s%s %s%s%s\n' "${C_CYAN}" "malaka-cli unlock <file>" "${C_RESET}" "${C_MUTED}" "Decrypt .mlk back to original" "${C_RESET}"
fi
printf '\n'
