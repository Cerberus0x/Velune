#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../core"
ndk="${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/27.3.13750724}"
case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *) echo "Build the Android library with a macOS or Linux NDK host" >&2; exit 1 ;;
esac
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android26-clang"
set -- --target aarch64-linux-android -p apate-jni
unset APATE_RELEASE_STORE_FILE APATE_RELEASE_STORE_PASSWORD APATE_RELEASE_KEY_ALIAS APATE_RELEASE_KEY_PASSWORD
APATE_ANDROID_LINK=1 bash ./build-local.sh "$@"
dest="${APATE_ANDROID_BUILD_DIR:-../android/app/build}/generated/vault/arm64-v8a"
mkdir -p "$dest"
cp "${CARGO_TARGET_DIR:-target}/aarch64-linux-android/release/libapate_jni.so" "$dest/"
