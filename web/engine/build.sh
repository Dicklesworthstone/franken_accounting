#!/usr/bin/env bash
# Build the site's two WebAssembly engines (WASI preview1 commands):
#   fa-web     this crate: production crates (fa-money, fa-canon, fa-statements, fa-policy,
#              fa-palimpsest, fa-query, fa-gen, fa-verify's tree) and the fa-reference oracle
#   fa-verify  the product's offline verifier binary, unchanged
# into engine/dist/, where src/build.ts picks them up and content-hashes them.
#
# For working on one chapter alone (several at once, without sharing a cargo lock):
#   FEATURES=<chapter>  build fa-web with only that chapter's module of ops
#   TARGET_DIR=<dir>    cargo's target directory (seeded from engine/target by an APFS clone)
#   DIST=<dir>          where the .wasm files go (pass the same dir to src/build.ts as ENGINE_DIST)
#   WEB_ONLY=1          skip fa-verify and copy it from engine/dist instead
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
toolchain="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$here/../../rust-toolchain.toml")"
target="${TARGET_DIR:-$here/target}"
dist="${DIST:-$here/dist}"
rustup target list --installed --toolchain "$toolchain" | grep -qx wasm32-wasip1 ||
  rustup target add wasm32-wasip1 --toolchain "$toolchain"
if [ ! -d "$target" ] && [ -d "$here/target" ]; then
  cp -cR "$here/target" "$target" 2>/dev/null || cp -R "$here/target" "$target"
fi
build=(cargo build --manifest-path "$here/Cargo.toml" --target-dir "$target" --release
  --target wasm32-wasip1 -p fa-web)
[ "${WEB_ONLY:-0}" = 1 ] || build+=(-p fa-verify)
build+=(--bins)
[ -z "${FEATURES:-}" ] || build+=(--no-default-features --features "$FEATURES")
if command -v rch >/dev/null 2>&1; then
  # The wasm target is installed on this machine, not on the rch workers. rch builds a project
  # outside its canonical root on the local lane, so the build runs from a neutral directory.
  (cd "${TMPDIR:-/tmp}" && RUSTUP_TOOLCHAIN="$toolchain" rch exec -- "${build[@]}")
else
  RUSTUP_TOOLCHAIN="$toolchain" "${build[@]}"
fi
mkdir -p "$dist"
names=(fa-web)
if [ "${WEB_ONLY:-0}" = 1 ]; then
  cp "$here/dist/fa-verify.wasm" "$dist/fa-verify.wasm"
else
  names+=(fa-verify)
fi
for name in "${names[@]}"; do
  built="$target/wasm32-wasip1/release/$name.wasm"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
      --enable-mutable-globals "$built" -o "$dist/$name.wasm"
  else
    cp "$built" "$dist/$name.wasm"
  fi
done
for name in fa-web fa-verify; do
  printf '%-10s %8d bytes\n' "$name" "$(wc -c <"$dist/$name.wasm")"
done
