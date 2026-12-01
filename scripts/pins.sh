#!/bin/sh
# Shared pinned toolchain, Reth source commit, and SHA-256 helpers.

RUST_TOOLCHAIN=1.100.0
RUSTUP_VERSION=1.28.1
RETH_COMMIT=b9abbcc1b982755baa9021e6874e2e58936ca65f
RETH_SHA256=86f7f684fc8345ab237f2c80a65c26ca6106ce18259dba1d518e4f32537428e0

sha256_digest() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        sha256sum "$1" | awk '{print $1}'
    fi
}

rustup_init_sha256_for_host() {
    case "$1" in
        aarch64-apple-darwin) printf '%s\n' "966892cda29f0152315f5b4add9b865944c97d5573ae33855b8fc2c0d592ca5a" ;;
        x86_64-apple-darwin) printf '%s\n' "e4b1f9ec613861232247e0cb6361c9bb1a86525d628ecd4b9feadc9ef9e0c228" ;;
        x86_64-unknown-linux-gnu) printf '%s\n' "a3339fb004c3d0bb9862ba0bce001861fe5cbde9c10d16591eb3f39ee6cd3e7f" ;;
        aarch64-unknown-linux-gnu) printf '%s\n' "c64b33db2c6b9385817ec0e49a84bcfe018ed6e328fe755c3c809580cc70ce7a" ;;
        *) return 1 ;;
    esac
}

verify_rust_toolchain_file() {
    toolchain_toml="$1/rust-toolchain.toml"
    if ! grep -Fq "channel = \"$RUST_TOOLCHAIN\"" "$toolchain_toml"; then
        printf '%s\n' "rust-toolchain.toml disagrees with pinned RUST_TOOLCHAIN=$RUST_TOOLCHAIN" >&2
        return 1
    fi
}
