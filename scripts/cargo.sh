#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/scripts/pins.sh"
verify_rust_toolchain_file "$ROOT"

RETH_SRC="$ROOT/.tools/reth-src"
"$ROOT/scripts/verify-reth.sh" "$RETH_SRC"
export CARGO_HOME="$ROOT/.tools/cargo"
export RUSTUP_HOME="$ROOT/.tools/rustup"

if [ -x "$CARGO_HOME/bin/rustup" ]; then
    RUSTUP_BIN="$CARGO_HOME/bin/rustup"
elif command -v rustup >/dev/null 2>&1; then
    RUSTUP_BIN=$(command -v rustup)
else
    printf '%s\n' "Pinned rustup toolchain ($RUST_TOOLCHAIN) not found; run ./scripts/bootstrap.sh first." >&2
    exit 1
fi

RUSTC=$("$RUSTUP_BIN" which --toolchain "$RUST_TOOLCHAIN" rustc)
RUSTDOC=$("$RUSTUP_BIN" which --toolchain "$RUST_TOOLCHAIN" rustdoc)
export RUSTC RUSTDOC
PATH="$(dirname -- "$RUSTC"):$CARGO_HOME/bin:$PATH"
export PATH
exec "$RUSTUP_BIN" run "$RUST_TOOLCHAIN" cargo "$@"
