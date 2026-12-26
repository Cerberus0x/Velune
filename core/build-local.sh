#!/usr/bin/env bash
# Build release binaries from a source tree without exposing local registry paths.
set -euo pipefail
cd "$(dirname "$0")"
sep=$'\x1f'
flags=()
if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
    IFS="$sep" read -ra flags <<<"$CARGO_ENCODED_RUSTFLAGS"
elif [[ -n "${RUSTFLAGS:-}" ]]; then
    read -ra flags <<<"$RUSTFLAGS"
fi
if [[ -n "${APATE_ANDROID_LINK:-}" ]]; then
    flags+=("-C" "link-arg=-Wl,-z,max-page-size=16384" "-C" "link-arg=-Wl,-z,common-page-size=16384")
fi
flags+=("--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
        "--remap-path-prefix=$(pwd -P)=/apate/core")
export CARGO_ENCODED_RUSTFLAGS="$(IFS="$sep"; echo "${flags[*]}")"
exec cargo build --release --locked "$@"
