#!/bin/sh
set -eu
src=${1:?expected Reth source directory}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$script_dir/.." && pwd)
. "$script_dir/pins.sh"
verify_rust_toolchain_file "$root"

target="$src/crates/engine/tree/src/tree/mod.rs"
original=6298b2596ec58bf21ea15d9e64dfdd4c59061516428a0dd3da9ef7f39a52533d
patched=a837b84d97e1ce230e425c2110618d774714213f395053dd25285952e9aaf654

test "$(cat "$src/.ochain-source-pin")" = "$RETH_COMMIT"
case "$(sha256_digest "$target")" in
    "$patched") exit 0 ;;
    "$original")
        tmp=$(mktemp "${target}.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        patch -s -o - "$target" "$script_dir/reth-preview-unwind.patch" > "$tmp"
        test "$(sha256_digest "$tmp")" = "$patched"
        chmod 644 "$tmp"
        mv "$tmp" "$target"
        ;;
    *) echo "Unexpected Reth engine source digest in $target" >&2; exit 1 ;;
esac
