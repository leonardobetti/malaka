#!/usr/bin/env bash
# Builds libmalaka_ffi.so for Android ABIs (arm64-v8a, armeabi-v7a, x86_64) with
# Google Play 16 KB ELF page alignment and generates Kotlin UniFFI bindings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

JNI_LIBS_DIR="$REPO_ROOT/mobile/modules/malaka-native/android/src/main/jniLibs"
KOTLIN_OUT_DIR="$REPO_ROOT/mobile/modules/malaka-native/android/src/main/java"

# Auto-detect ANDROID_NDK_HOME if not already exported.
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
  if [[ -d "$SDK_ROOT/ndk" ]]; then
    LATEST_NDK="$(ls -1 "$SDK_ROOT/ndk" | sort -V | tail -n 1)"
    if [[ -n "$LATEST_NDK" ]]; then
      export ANDROID_NDK_HOME="$SDK_ROOT/ndk/$LATEST_NDK"
    fi
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "$ANDROID_NDK_HOME" ]]; then
  echo "error: ANDROID_NDK_HOME is not set and no NDK was found under \$ANDROID_HOME/ndk or ~/Android/Sdk/ndk" >&2
  exit 1
fi

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "error: cargo-ndk is not installed. Run: cargo install cargo-ndk" >&2
  exit 1
fi

cd "$REPO_ROOT"

mkdir -p "$JNI_LIBS_DIR" "$KOTLIN_OUT_DIR"

echo "==> Using ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
echo "==> Building libmalaka_ffi.so for arm64-v8a, armeabi-v7a, x86_64 (16 KB ELF page alignment)..."

RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384" \
  cargo ndk \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --platform 24 \
    -t arm64-v8a \
    -t armeabi-v7a \
    -t x86_64 \
    -o "$JNI_LIBS_DIR" \
    build --release -p malaka-ffi --lib

echo "==> Building unstripped host cdylib for UniFFI metadata extraction..."
cargo build \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p malaka-ffi \
  --lib

HOST_LIB="$REPO_ROOT/target/debug/libmalaka_ffi.so"
if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_LIB="$REPO_ROOT/target/debug/libmalaka_ffi.dylib"
fi

echo "==> Generating Kotlin UniFFI bindings into $KOTLIN_OUT_DIR..."
cargo run \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p malaka-ffi \
  --features bindgen-cli \
  --bin uniffi-bindgen -- \
  generate \
  --library "$HOST_LIB" \
  --language kotlin \
  --no-format \
  --out-dir "$KOTLIN_OUT_DIR"

GENERATED_KT="$KOTLIN_OUT_DIR/uniffi/malaka_ffi/malaka_ffi.kt"
if [[ ! -f "$GENERATED_KT" ]]; then
  echo "error: expected Kotlin bindings at $GENERATED_KT were not generated!" >&2
  exit 1
fi

if command -v readelf >/dev/null 2>&1; then
  echo "==> Verifying 16 KB ELF LOAD segment alignment (arm64-v8a & x86_64)..."
  for abi in arm64-v8a x86_64; do
    so_path="$JNI_LIBS_DIR/$abi/libmalaka_ffi.so"
    echo "--- $abi: $so_path"
    readelf -l "$so_path" | grep -E "LOAD|Align" || true
    if readelf -l "$so_path" | awk '/LOAD/{getline; print $NF}' | grep -vqE '^0x(4000|10000|20000|40000)$'; then
      echo "error: $so_path has a LOAD segment with alignment < 16 KB!" >&2
      exit 1
    fi
  done
  echo "==> 16 KB ELF alignment verified!"
fi

echo "==> Done! Built .so libraries:"
ls -lh "$JNI_LIBS_DIR"/*/libmalaka_ffi.so
