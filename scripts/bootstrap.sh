#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/scripts/pins.sh"
verify_rust_toolchain_file "$ROOT"

export CARGO_HOME="$ROOT/.tools/cargo"
export RUSTUP_HOME="$ROOT/.tools/rustup"
mkdir -p "$CARGO_HOME/bin" "$ROOT/.tools/downloads"

if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
    if command -v rustup >/dev/null 2>&1; then
        cp "$(command -v rustup)" "$CARGO_HOME/bin/rustup"
    else
        case "$(uname -s):$(uname -m)" in
            Darwin:arm64) HOST=aarch64-apple-darwin ;;
            Darwin:x86_64) HOST=x86_64-apple-darwin ;;
            Linux:x86_64) HOST=x86_64-unknown-linux-gnu ;;
            Linux:aarch64|Linux:arm64) HOST=aarch64-unknown-linux-gnu ;;
            *) printf '%s\n' 'Install rustup first on this platform.' >&2; exit 1 ;;
        esac
        EXPECTED_RUSTUP_SHA256=$(rustup_init_sha256_for_host "$HOST")
        RUSTUP_BIN="$ROOT/.tools/downloads/rustup-init-$RUSTUP_VERSION-$HOST"
        curl --proto '=https' --tlsv1.2 -fL --retry 2 \
            "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$HOST/rustup-init" \
            -o "$RUSTUP_BIN"
        ACTUAL_RUSTUP_SHA256=$(sha256_digest "$RUSTUP_BIN")
        if [ "$ACTUAL_RUSTUP_SHA256" != "$EXPECTED_RUSTUP_SHA256" ]; then
            printf '%s\n' "rustup-init checksum mismatch: expected $EXPECTED_RUSTUP_SHA256, got $ACTUAL_RUSTUP_SHA256" >&2
            rm -f "$RUSTUP_BIN"
            exit 1
        fi
        chmod +x "$RUSTUP_BIN"
        "$RUSTUP_BIN" -y --no-modify-path --profile minimal --default-toolchain "$RUST_TOOLCHAIN" -c rustfmt -c clippy
    fi
fi

if ! "$CARGO_HOME/bin/rustup" which --toolchain "$RUST_TOOLCHAIN" rustc >/dev/null 2>&1; then
    "$CARGO_HOME/bin/rustup" toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rustfmt --component clippy --no-self-update
fi
if ! "$CARGO_HOME/bin/rustup" which --toolchain "$RUST_TOOLCHAIN" rustfmt >/dev/null 2>&1 \
    || ! "$CARGO_HOME/bin/rustup" which --toolchain "$RUST_TOOLCHAIN" clippy-driver >/dev/null 2>&1; then
    "$CARGO_HOME/bin/rustup" component add --toolchain "$RUST_TOOLCHAIN" rustfmt clippy
fi

ARCHIVE="$ROOT/.tools/downloads/$RETH_SHA256.tar.gz"

if [ ! -f "$ARCHIVE" ]; then
    TMP_ARCHIVE="$ARCHIVE.tmp.$$"
    trap 'rm -f "$TMP_ARCHIVE"' EXIT
    curl --proto '=https' --tlsv1.2 -fL --retry 2 "https://codeload.github.com/paradigmxyz/reth/tar.gz/$RETH_COMMIT" -o "$TMP_ARCHIVE"
    ACTUAL=$(sha256_digest "$TMP_ARCHIVE")
    if [ "$ACTUAL" != "$RETH_SHA256" ]; then
        printf '%s\n' "Reth source checksum mismatch: expected $RETH_SHA256, got $ACTUAL" >&2
        rm -f "$TMP_ARCHIVE"
        exit 1
    fi
    mv "$TMP_ARCHIVE" "$ARCHIVE"
    trap - EXIT
fi

ACTUAL=$(sha256_digest "$ARCHIVE")
if [ "$ACTUAL" != "$RETH_SHA256" ]; then
    printf '%s\n' "Reth source checksum mismatch: expected $RETH_SHA256, got $ACTUAL" >&2
    rm -f "$ARCHIVE"
    exit 1
fi

RETH_SRC="$ROOT/.tools/reth-src"
PATCH_SHA256=$(sha256_digest "$ROOT/scripts/reth-preview-unwind.patch")
CURRENT_PIN=""
if [ -f "$RETH_SRC/.ochain-source-pin" ]; then
    CURRENT_PIN=$(cat "$RETH_SRC/.ochain-source-pin")
fi
CURRENT_PATCH_PIN=""
if [ -f "$RETH_SRC/.ochain-patch-pin" ]; then
    CURRENT_PATCH_PIN=$(cat "$RETH_SRC/.ochain-patch-pin")
fi
if [ "$CURRENT_PIN" != "$RETH_COMMIT" ] || [ "$CURRENT_PATCH_PIN" != "$PATCH_SHA256" ]; then
    rm -rf "$RETH_SRC"
    mkdir -p "$RETH_SRC"
    tar -xzf "$ARCHIVE" --strip-components=1 -C "$RETH_SRC"
    printf '%s\n' "$RETH_COMMIT" > "$RETH_SRC/.ochain-source-pin"
    printf '%s\n' "$PATCH_SHA256" > "$RETH_SRC/.ochain-patch-pin"
fi

test "$(cat "$RETH_SRC/.ochain-source-pin")" = "$RETH_COMMIT"
test "$(cat "$RETH_SRC/.ochain-patch-pin")" = "$PATCH_SHA256"
"$ROOT/scripts/verify-reth.sh" "$RETH_SRC"
"$ROOT/scripts/cargo.sh" --version
