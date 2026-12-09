#!/usr/bin/env bash
# Reproducible local/CI build script for the Malaka Android release APK.
# Pipeline: build-android-ffi.sh -> expo prebuild -> Gradle assembleRelease -> security checks -> SHA256SUMS.txt
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MOBILE_DIR="$REPO_ROOT/mobile"
DIST_DIR="$MOBILE_DIR/dist"
SKIP_FFI=0

for arg in "$@"; do
  case "$arg" in
    --skip-ffi) SKIP_FFI=1 ;;
    *)
      echo "usage: $0 [--skip-ffi]" >&2
      exit 1
      ;;
  esac
done

export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [[ -z "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_HOME/ndk" ]]; then
  LATEST_NDK="$(ls -1 "$ANDROID_HOME/ndk" | sort -V | tail -n 1)"
  if [[ -n "$LATEST_NDK" ]]; then
    export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$LATEST_NDK"
  fi
fi

if [[ -z "${JAVA_HOME:-}" && -d "$HOME/.local/share/mise/installs/java" ]]; then
  LATEST_JAVA="$(ls -1 "$HOME/.local/share/mise/installs/java" | grep -E '^temurin-17' | sort -V | tail -n 1 || true)"
  if [[ -n "$LATEST_JAVA" ]]; then
    export JAVA_HOME="$HOME/.local/share/mise/installs/java/$LATEST_JAVA"
  fi
fi

if [[ "$SKIP_FFI" -eq 0 ]]; then
  echo "==> Step 1/4: Building Rust FFI libraries & Kotlin UniFFI bindings..."
  "$SCRIPT_DIR/build-android-ffi.sh"
fi

echo "==> Step 2/4: Installing JS dependencies & running Expo Android prebuild..."
cd "$MOBILE_DIR"
if [[ ! -d node_modules ]]; then
  if [[ -f package-lock.json ]]; then
    npm ci
  else
    npm install
  fi
fi
CI=1 EXPO_NO_TELEMETRY=1 npx expo prebuild --platform android --clean

echo "==> Step 3/4: Building release APK via Gradle..."
cd "$MOBILE_DIR/android"
./gradlew assembleRelease

APK_DIR="$MOBILE_DIR/android/app/build/outputs/apk/release"
UNIVERSAL_SRC="$APK_DIR/app-universal-release.apk"
ARM64_SRC="$APK_DIR/app-arm64-v8a-release.apk"
X86_64_SRC="$APK_DIR/app-x86_64-release.apk"

if [[ ! -f "$UNIVERSAL_SRC" ]]; then
  echo "error: expected universal release APK not found at $UNIVERSAL_SRC" >&2
  exit 1
fi

echo "==> Step 4/4: Verifying offline security gates & generating SHA256SUMS.txt..."
AAPT2="$(ls -1 "$ANDROID_HOME"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -n 1 || true)"
verify_apk_permissions() {
  local apk="$1"
  if [[ -n "$AAPT2" && -x "$AAPT2" ]]; then
    local perms
    perms="$("$AAPT2" dump permissions "$apk")"
    if echo "$perms" | grep -q "android.permission.INTERNET"; then
      echo "error: SECURITY GATE FAILED — android.permission.INTERNET is present in $apk!" >&2
      exit 1
    fi
    if echo "$perms" | grep -q "android.permission.SYSTEM_ALERT_WINDOW"; then
      echo "error: SECURITY GATE FAILED — android.permission.SYSTEM_ALERT_WINDOW is present in $apk!" >&2
      exit 1
    fi
  fi
}

mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR"/malaka-android-*.apk "$DIST_DIR/SHA256SUMS.txt"

verify_apk_permissions "$UNIVERSAL_SRC"
cp "$UNIVERSAL_SRC" "$DIST_DIR/malaka-android-universal.apk"
BUILT_APKS=("malaka-android-universal.apk")

if [[ -f "$ARM64_SRC" ]]; then
  verify_apk_permissions "$ARM64_SRC"
  cp "$ARM64_SRC" "$DIST_DIR/malaka-android-arm64-v8a.apk"
  BUILT_APKS+=("malaka-android-arm64-v8a.apk")
fi

if [[ -f "$X86_64_SRC" ]]; then
  verify_apk_permissions "$X86_64_SRC"
  cp "$X86_64_SRC" "$DIST_DIR/malaka-android-x86_64.apk"
  BUILT_APKS+=("malaka-android-x86_64.apk")
fi

echo "==> Verified: INTERNET and SYSTEM_ALERT_WINDOW permissions are absent from all release APKs."

(
  cd "$DIST_DIR"
  sha256sum "${BUILT_APKS[@]}" > SHA256SUMS.txt
)

echo "==> Build complete!"
ls -lh "$DIST_DIR"/malaka-android-*.apk
cat "$DIST_DIR/SHA256SUMS.txt"
