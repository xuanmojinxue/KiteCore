#!/usr/bin/env bash
# build.sh - 交叉编译 kite-core 到 Android (aarch64, musl 静态)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${IN_KITE_NIX_SHELL:-}" ] && ! command -v zig >/dev/null 2>&1; then
    LIBCLANG_DRV="$(nix build --no-link --print-out-paths nixpkgs#llvmPackages.libclang.lib)"
    export LIBCLANG_PATH="$LIBCLANG_DRV/lib"
    export IN_KITE_NIX_SHELL=1
    exec nix shell nixpkgs#zig nixpkgs#llvmPackages.bintools nixpkgs#cmake nixpkgs#ninja \
        --command bash "$0" "$@"
fi

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
SRC="$ROOT/src"
TOOL="$ROOT/toolchain"

export PATH="$TOOL:$HOME/.cargo/bin:$PATH"
ZIG_BIN="$(command -v zig)"
export ZIG_LIB="$(dirname "$(dirname "$ZIG_BIN")")/lib/zig"
export CC_aarch64_unknown_linux_musl="$TOOL/aarch64-linux-musl-gcc"
export CXX_aarch64_unknown_linux_musl="$TOOL/aarch64-linux-musl-g++"
export AR_aarch64_unknown_linux_musl="$(command -v llvm-ar)"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$TOOL/zig-link"
export CMAKE_C_COMPILER_LAUNCHER=""
export CMAKE_CXX_COMPILER_LAUNCHER=""

MUSL_INC="-isystem $ZIG_LIB/libc/include/aarch64-linux-musl -isystem $ZIG_LIB/libc/include/generic-musl -isystem $ZIG_LIB/libc/include/any-linux-any"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl="$MUSL_INC"
export BINDGEN_EXTRA_CLANG_ARGS="$MUSL_INC"
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$ROOT=/src"

cd "$SRC"
FEATURES="ebpf,rprx,clash-api,jemalloc"
cargo build --release -p kite-core --no-default-features --features "$FEATURES" \
    --target aarch64-unknown-linux-musl "$@"

OUT="$SRC/target/aarch64-unknown-linux-musl/release/kite-core"
echo
echo "================ kite-core 构建完成 ================"
ls -lh "$OUT"
file "$OUT" 2>/dev/null || true
