#!/usr/bin/env bash
# =============================================================================
# scripts/check_reproducible_verify.sh — Reproducible build, linkage,
# controlled-perturbation, and offline golden verification gate for `fa-verify`
# (plan §13.3, §19 G4-05, beads fa-eqk, fa-q5kx)
#
# Verifies:
#   1. `crates/fa-verify/Cargo.toml` declares zero dependency tables (std-only)
#      and a planted `[dependencies]` addition is refused;
#   2. Two independent clean builds of `fa-verify` (in separate staging roots
#      with path remapping on the pinned toolchain) produce byte-identical
#      binaries with identical SHA-256 checksums (explicitly labeled same-host;
#      cross-builder equality requires distinct builder receipts compared via
#      `scripts/release_verify.py verify-distinct-builders`);
#   3. A real controlled semantic perturbation in an isolated source copy
#      compiled under the same path remapping produces a distinct digest and is
#      caught by the comparator;
#   4. Real platform linkage inspection (`readelf`/`ldd`/`file` on Linux;
#      `otool -L`/`file` on Darwin) records actual binary linkage without
#      conflating std-only with static linkage;
#   5. The built `fa-verify` binary verifies real pinned golden fixtures
#      (`checkpoint_v1.txt`, `bundle_v1.txt`) offline with independently
#      supplied public keys and rejects tampered bytes and wrong keys (exit 8);
#   6. Writes `SHA256SUMS` and a machine-readable `receipt.json` into the
#      retained staging directory (NEVER `rm -rf` on EXIT).
#
# No-claim boundary: two builds on one host prove same-host reproducibility for
# the recorded target/toolchain/source closure, NOT cross-worker reproducibility
# or static linkage on targets where the platform links a dynamic libc/libSystem.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
. "$ROOT/scripts/lib/gate_verdict.sh"

gate_init "reproducible-verify"

MANIFEST="$ROOT/crates/fa-verify/Cargo.toml"
STD_ONLY="false"
if grep -v '^[[:space:]]*#' "$MANIFEST" | grep -Eq '(\[.*dependencies.*\]|^(dev-|build-)?dependencies\.)'; then
  gate_fail "reproducible-verify — crates/fa-verify/Cargo.toml declares a dependency table (must be std-only)"
else
  STD_ONLY="true"
  gate_pass "reproducible-verify — crates/fa-verify/Cargo.toml is std-only"
fi

# Retain all build artifacts, logs, checksums, linkage outputs, and receipts.
# Never remove staging directories automatically (no deletion trap).
if [ -n "${FA_VERIFY_REPRO_WORKDIR:-}" ]; then
  WORK="$FA_VERIFY_REPRO_WORKDIR"
  if [ -e "$WORK" ] && [ -n "$(ls -A "$WORK" 2>/dev/null || true)" ]; then
    gate_abort_unrun "reproducible-verify — FA_VERIFY_REPRO_WORKDIR already exists and is non-empty: $WORK"
  fi
  mkdir -p "$WORK"
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/fa-verify-repro.XXXXXX")"
fi
WORK="$(cd "$WORK" && pwd)"
printf 'reproducible-verify staging retained: %s\n' "$WORK"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    gate_abort_unrun "reproducible-verify — neither sha256sum nor shasum found"
  fi
}

verify_sha256sums() {
  local dir="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && shasum -a 256 -c SHA256SUMS >/dev/null)
  else
    return 1
  fi
}

# Planted negative for std-only manifest check.
cp "$MANIFEST" "$WORK/planted.toml"
printf '\n[dependencies]\nserde = "1.0"\n' >>"$WORK/planted.toml"
if grep -v '^[[:space:]]*#' "$WORK/planted.toml" | grep -Eq '(\[.*dependencies.*\]|^(dev-|build-)?dependencies\.)'; then
  gate_pass "reproducible-verify — planted dependency in scratch Cargo.toml is caught"
else
  gate_fail "reproducible-verify — planted dependency in scratch Cargo.toml was not caught"
fi

if ! command -v rustc >/dev/null 2>&1; then
  gate_abort_unrun "reproducible-verify — rustc not found in PATH"
fi

RUSTC_VV="$(rustc -vV)"
HOST_TRIPLE="$(printf '%s\n' "$RUSTC_VV" | awk '/^host:/ {print $2}')"
TARGET_TRIPLE="${FA_VERIFY_TARGET:-$HOST_TRIPLE}"
BUILDER_ID="${FA_BUILDER_ID:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || printf 'unknown-host')}"
SOURCE_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown')"
SOURCE_TREE="$(git -C "$ROOT" rev-parse 'HEAD^{tree}' 2>/dev/null || printf 'unknown')"
PKG_VERSION="$(python3 -B - "$MANIFEST" <<'PY'
import pathlib, sys, tomllib
doc = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(doc["package"]["version"])
PY
)"

# Compute exact source closure digest over crates/fa-verify/{Cargo.toml,src/**}.
SOURCE_CLOSURE_SHA256="$(
  (
    cd "$ROOT" || exit 1
    {
      printf 'crates/fa-verify/Cargo.toml\n'
      find crates/fa-verify/src -type f -name '*.rs' | LC_ALL=C sort
    } | while IFS= read -r rel; do
      printf '%s  %s\n' "$(sha256_file "$rel")" "$rel"
    done
  ) | tee "$WORK/source-closure.sha256" | (
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum | awk '{print $1}'
    else
      shasum -a 256 | awk '{print $1}'
    fi
  )
)"

COMPILER_FLAGS_STR="--edition=2024 -C opt-level=2 -C codegen-units=1 -C debuginfo=0 -C strip=symbols --target=$TARGET_TRIPLE"

build_isolated_fa_verify() {
  local tag="$1"
  local perturb="${2:-none}"
  local dir="$WORK/$tag"
  mkdir -p "$dir/out"
  cp -R "$ROOT/crates/fa-verify/src" "$dir/src"

  if [ "$perturb" = "semantic-marker" ]; then
    # Real controlled semantic perturbation in an isolated copy of src/main.rs:
    # appends a live string marker to HELP while preserving identical path
    # remapping, proving path remapping never masks real semantic differences.
    python3 -B - "$dir/src/main.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
src = p.read_text(encoding="utf-8")
needle = 'const HELP: &str = "fa-verify'
assert needle in src, "expected HELP constant in fa-verify/src/main.rs"
p.write_text(src.replace(needle, 'const HELP: &str = "fa-verify [controlled-perturbation]', 1), encoding="utf-8")
PY
  fi

  # Note: rustc applies --remap-path-prefix in reverse (last match wins), so
  # $HOME must precede $dir whenever $WORK lives inside $HOME.
  local common_flags=(
    --edition=2024
    -C opt-level=2
    -C codegen-units=1
    -C debuginfo=0
    -C strip=symbols
    --target "$TARGET_TRIPLE"
    --remap-path-prefix="$HOME=/builder"
    --remap-path-prefix="$dir=/franken_accounting/crates/fa-verify"
  )
  if printf '%s' "$TARGET_TRIPLE" | grep -q 'linux-musl'; then
    common_flags+=(-C target-feature=+crt-static)
  fi

  CARGO_PKG_NAME="fa-verify" \
  CARGO_PKG_VERSION="$PKG_VERSION" \
  rustc "${common_flags[@]}" \
    --crate-name fa_verify \
    --crate-type rlib \
    -C metadata="fa-verify-lib-v1" \
    "$dir/src/lib.rs" \
    -o "$dir/out/libfa_verify.rlib"

  CARGO_PKG_NAME="fa-verify" \
  CARGO_PKG_VERSION="$PKG_VERSION" \
  rustc "${common_flags[@]}" \
    --crate-name fa_verify \
    --crate-type bin \
    -C metadata="fa-verify-bin-v1" \
    "$dir/src/main.rs" \
    --extern "fa_verify=$dir/out/libfa_verify.rlib" \
    -L "dependency=$dir/out" \
    -o "$dir/out/fa-verify"
}

build_isolated_fa_verify "build-a" "none" >"$WORK/build-a.log" 2>&1 &
PID_A=$!
build_isolated_fa_verify "build-b" "none" >"$WORK/build-b.log" 2>&1 &
PID_B=$!
build_isolated_fa_verify "build-perturbed" "semantic-marker" >"$WORK/build-perturbed.log" 2>&1 &
PID_P=$!

BUILD_FAIL=0
for pair in "build-a:$PID_A" "build-b:$PID_B" "build-perturbed:$PID_P"; do
  tag="${pair%%:*}"
  pid="${pair##*:}"
  if ! wait "$pid"; then
    BUILD_FAIL=1
    cat "$WORK/$tag.log" >&2
    gate_fail "reproducible-verify — isolated rustc build failed for $tag (log retained at $WORK/$tag.log)"
  fi
done
if [ "$BUILD_FAIL" -ne 0 ]; then
  gate_verdict
fi

BIN_A="$WORK/build-a/out/fa-verify"
BIN_B="$WORK/build-b/out/fa-verify"
BIN_P="$WORK/build-perturbed/out/fa-verify"

SHA_A="$(sha256_file "$BIN_A")"
SHA_B="$(sha256_file "$BIN_B")"
SHA_P="$(sha256_file "$BIN_P")"

SAME_HOST_MATCH="false"
if [ "$SHA_A" = "$SHA_B" ] && cmp -s "$BIN_A" "$BIN_B"; then
  SAME_HOST_MATCH="true"
  gate_pass "reproducible-verify — two independent same-host builds of fa-verify are byte-identical (target=$TARGET_TRIPLE sha256=$SHA_A)"
else
  gate_fail "reproducible-verify — build-a ($SHA_A) != build-b ($SHA_B)"
fi

PERTURBATION_DETECTED="false"
if [ "$SHA_A" != "$SHA_P" ] && ! cmp -s "$BIN_A" "$BIN_P"; then
  PERTURBATION_DETECTED="true"
  gate_pass "reproducible-verify — controlled build perturbation produced a distinct digest and was caught (perturbed_sha256=$SHA_P)"
else
  gate_fail "reproducible-verify — controlled build perturbation was NOT caught (build-a=$SHA_A perturbed=$SHA_P)"
fi

# Real object/linkage inspection — never equate std-only with static linkage.
FILE_OUTPUT="$(file "$BIN_A" 2>&1 || true)"
printf '%s\n' "$FILE_OUTPUT" >"$WORK/linkage-file.txt"
LINKAGE_TOOL=""
LINKAGE_RAW=""
LINKAGE_KIND="unknown"
if printf '%s' "$TARGET_TRIPLE" | grep -q 'apple-darwin'; then
  if command -v otool >/dev/null 2>&1; then
    LINKAGE_TOOL="otool -L"
    LINKAGE_RAW="$(otool -L "$BIN_A" 2>&1 || true)"
    printf '%s\n' "$LINKAGE_RAW" >"$WORK/linkage-detail.txt"
    if printf '%s\n' "$LINKAGE_RAW" | grep -qE 'libSystem|@rpath|\.dylib'; then
      LINKAGE_KIND="dynamic"
    else
      LINKAGE_KIND="static"
    fi
  fi
elif printf '%s' "$TARGET_TRIPLE" | grep -q 'linux'; then
  if command -v readelf >/dev/null 2>&1; then
    LINKAGE_TOOL="readelf -d -l"
    LINKAGE_RAW="$(readelf -d -l "$BIN_A" 2>&1 || true)"
    printf '%s\n' "$LINKAGE_RAW" >"$WORK/linkage-detail.txt"
    if printf '%s\n' "$LINKAGE_RAW" | grep -qE 'NEEDED|INTERP'; then
      LINKAGE_KIND="dynamic"
    else
      LINKAGE_KIND="static"
    fi
  elif command -v ldd >/dev/null 2>&1; then
    LINKAGE_TOOL="ldd"
    LINKAGE_RAW="$(ldd "$BIN_A" 2>&1 || true)"
    printf '%s\n' "$LINKAGE_RAW" >"$WORK/linkage-detail.txt"
    if printf '%s\n' "$LINKAGE_RAW" | grep -qiE 'not a dynamic executable|statically linked'; then
      LINKAGE_KIND="static"
    else
      LINKAGE_KIND="dynamic"
    fi
  fi
fi

if [ "$LINKAGE_KIND" = "static" ] || [ "$LINKAGE_KIND" = "dynamic" ]; then
  gate_pass "reproducible-verify — inspected actual binary linkage via $LINKAGE_TOOL: target=$TARGET_TRIPLE linkage=$LINKAGE_KIND"
else
  gate_fail "reproducible-verify — could not classify actual binary linkage for $TARGET_TRIPLE"
fi

# Execute the built binary offline on real pinned golden fixtures (positive,
# tampered negative, and wrong-key negative) when targeting the host triple.
GOLDENS_STATUS="unrun_cross_target"
if [ "$TARGET_TRIPLE" = "$HOST_TRIPLE" ]; then
  if "$BIN_A" --help >"$WORK/help.stdout" 2>"$WORK/help.stderr"; then
    gate_pass "reproducible-verify — built fa-verify binary executes --help cleanly"
  else
    gate_fail "reproducible-verify — built fa-verify binary failed --help"
  fi

  GOLDENS_DIR="$WORK/goldens"
  mkdir -p "$GOLDENS_DIR"
  python3 -B - "$ROOT/crates/fa-verify/tests/fixtures" "$GOLDENS_DIR" <<'PY'
import pathlib, sys
src_dir, dst_dir = map(pathlib.Path, sys.argv[1:])

def extract(fixture_name: str, key: str) -> str:
    for line in (src_dir / fixture_name).read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        k, _, v = line.partition(" ")
        if k == key:
            return v.strip()
    raise KeyError(f"{fixture_name}: missing {key}")

def flip_one_byte_hex(hex_str: str, byte_index: int) -> str:
    raw = bytearray(bytes.fromhex(hex_str))
    raw[byte_index] ^= 0x01
    return raw.hex()

pubkey = extract("checkpoint_v1.txt", "public_key")
wrong_pubkey = flip_one_byte_hex(pubkey, 0)
ckpt = extract("checkpoint_v1.txt", "checkpoint")
ckpt_tampered = flip_one_byte_hex(ckpt, 100)
bundle_prefix = extract("bundle_v1.txt", "bundle_prefix")
bundle_tampered = flip_one_byte_hex(bundle_prefix, 120)
receipt = extract("bundle_v1.txt", "receipt")

(dst_dir / "public_key.hex").write_text(pubkey, encoding="utf-8")
(dst_dir / "wrong_public_key.hex").write_text(wrong_pubkey, encoding="utf-8")
(dst_dir / "checkpoint.hex").write_text(ckpt, encoding="utf-8")
(dst_dir / "checkpoint_tampered.hex").write_text(ckpt_tampered, encoding="utf-8")
(dst_dir / "bundle_prefix.hex").write_text(bundle_prefix, encoding="utf-8")
(dst_dir / "bundle_tampered.hex").write_text(bundle_tampered, encoding="utf-8")
(dst_dir / "receipt.hex").write_text(receipt, encoding="utf-8")
PY

  PUBKEY="$(cat "$GOLDENS_DIR/public_key.hex")"
  WRONG_KEY="$(cat "$GOLDENS_DIR/wrong_public_key.hex")"
  GOLDENS_OK=1

  if "$BIN_A" checkpoint "$GOLDENS_DIR/checkpoint.hex" --key "$PUBKEY" --hex --json >"$WORK/golden-checkpoint.stdout" 2>"$WORK/golden-checkpoint.stderr" \
    && grep -q '"verdict":"verified"' "$WORK/golden-checkpoint.stdout"; then
    gate_pass "reproducible-verify — offline golden checkpoint verifies with independent --key"
  else
    GOLDENS_OK=0
    gate_fail "reproducible-verify — offline golden checkpoint failed verification"
  fi

  set +e
  "$BIN_A" checkpoint "$GOLDENS_DIR/checkpoint_tampered.hex" --key "$PUBKEY" --hex --json >"$WORK/golden-checkpoint-tampered.stdout" 2>"$WORK/golden-checkpoint-tampered.stderr"
  RC_CKPT_TAMPER=$?
  "$BIN_A" checkpoint "$GOLDENS_DIR/checkpoint.hex" --key "$WRONG_KEY" --hex --json >"$WORK/golden-checkpoint-wrongkey.stdout" 2>"$WORK/golden-checkpoint-wrongkey.stderr"
  RC_CKPT_WRONGKEY=$?
  set -e
  if [ "$RC_CKPT_TAMPER" -eq 8 ] && [ "$RC_CKPT_WRONGKEY" -eq 8 ]; then
    gate_pass "reproducible-verify — tampered golden checkpoint and wrong --key both refused (exit 8)"
  else
    GOLDENS_OK=0
    gate_fail "reproducible-verify — expected exit 8 for tampered ($RC_CKPT_TAMPER) and wrong-key ($RC_CKPT_WRONGKEY) checkpoint"
  fi

  if "$BIN_A" bundle "$GOLDENS_DIR/bundle_prefix.hex" --key "$PUBKEY" --receipt "$GOLDENS_DIR/receipt.hex" --hex --json >"$WORK/golden-bundle.stdout" 2>"$WORK/golden-bundle.stderr" \
    && grep -q '"verdict":"verified"' "$WORK/golden-bundle.stdout"; then
    gate_pass "reproducible-verify — offline golden bundle + production receipt verifies with independent --key"
  else
    GOLDENS_OK=0
    gate_fail "reproducible-verify — offline golden bundle + receipt failed verification"
  fi

  set +e
  "$BIN_A" bundle "$GOLDENS_DIR/bundle_tampered.hex" --key "$PUBKEY" --receipt "$GOLDENS_DIR/receipt.hex" --hex --json >"$WORK/golden-bundle-tampered.stdout" 2>"$WORK/golden-bundle-tampered.stderr"
  RC_BUNDLE_TAMPER=$?
  set -e
  if [ "$RC_BUNDLE_TAMPER" -eq 8 ]; then
    gate_pass "reproducible-verify — tampered golden bundle refused (exit 8)"
  else
    GOLDENS_OK=0
    gate_fail "reproducible-verify — expected exit 8 for tampered golden bundle, got $RC_BUNDLE_TAMPER"
  fi

  if [ "$GOLDENS_OK" -eq 1 ]; then
    GOLDENS_STATUS="passed"
  else
    GOLDENS_STATUS="failed"
  fi
fi

# Write SHA256SUMS manifest and verify cleanly.
(
  cd "$WORK/build-a/out" || exit 1
  printf '%s  fa-verify\n' "$SHA_A" >SHA256SUMS
)
if verify_sha256sums "$WORK/build-a/out"; then
  gate_pass "reproducible-verify — SHA256SUMS manifest verified"
else
  gate_fail "reproducible-verify — SHA256SUMS verification failed"
fi

# Emit structured machine-readable build receipt (retained alongside binaries).
python3 -B - "$WORK/receipt.json" \
  "$BUILDER_ID" "$HOST_TRIPLE" "$TARGET_TRIPLE" "$SOURCE_COMMIT" "$SOURCE_TREE" \
  "$SOURCE_CLOSURE_SHA256" "$COMPILER_FLAGS_STR" "$STD_ONLY" "$SHA_A" "$SHA_B" \
  "$SHA_P" "$SAME_HOST_MATCH" "$PERTURBATION_DETECTED" "$LINKAGE_TOOL" \
  "$LINKAGE_KIND" "$GOLDENS_STATUS" "$RUSTC_VV" "$FILE_OUTPUT" "$LINKAGE_RAW" <<'PY'
import json, pathlib, sys
(
    out_path, builder_id, host_triple, target_triple, source_commit, source_tree,
    source_closure_sha256, compiler_flags, std_only, sha_a, sha_b,
    sha_p, same_host_match, perturbation_detected, linkage_tool,
    linkage_kind, goldens_status, rustc_vv, file_output, linkage_raw
) = sys.argv[1:]

receipt = {
    "schema_version": 1,
    "artifact": "fa-verify",
    "reproducibility_scope": "same_host",
    "builder_id": builder_id,
    "host_triple": host_triple,
    "target_triple": target_triple,
    "rustc_version": rustc_vv.strip(),
    "source_commit": source_commit,
    "source_tree": source_tree,
    "source_closure_sha256": source_closure_sha256,
    "compiler_flags": compiler_flags,
    "std_only": std_only == "true",
    "build_a_sha256": sha_a,
    "build_b_sha256": sha_b,
    "binary_sha256": sha_a,
    "same_host_match": same_host_match == "true",
    "perturbed_sha256": sha_p,
    "perturbation_detected": perturbation_detected == "true",
    "linkage": {
        "tool": linkage_tool,
        "kind": linkage_kind,
        "file_output": file_output.strip(),
        "raw_detail": linkage_raw.strip(),
    },
    "offline_goldens": goldens_status,
}
pathlib.Path(out_path).write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY

gate_verdict
