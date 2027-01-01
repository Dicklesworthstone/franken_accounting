#!/usr/bin/env bash
# =============================================================================
# scripts/gate_evidence_check.sh — positive completion markers, test-inventory
# witness, and per-crate evidence ratchet (bead fa-czx)
#
# Usage:
#   scripts/gate_evidence_check.sh <repo-root> <test-list.log> <test.log> <workdir> \
#     [--landing <git-repo> <commit>] [--base-root <dir> --commit-msg-file <file>]
#
# Enforces three honesty properties over the gate's test execution and the
# working tree:
#   1. Positive completion markers: both <test-list.log> and <test.log> must
#      contain `Remote command finished: exit=0`; <test-list.log> must list at
#      least one `: test` entry; <test.log> must contain at least one
#      `test result: ok.` line and a positive total of passed tests. Missing
#      completion markers are UNRUN (retryable), never PASS.
#   2. Test-inventory witness: every test listed in <test-list.log> must appear
#      as an executed (`ok` or `ignored`) test line in <test.log>, and the
#      counts must match (no silent skips or dropped test binaries). In
#      addition, no source `#[test]` function present in the baseline tree may
#      disappear without being named (`crate::test` or `test`) in a
#      `Retired-tests:` trailer of a commit of the landing.
#   3. Per-crate evidence ratchet: for every crate in `crates/`, the count of
#      planted negative tests and the count of `assert` sites (`assert!`,
#      `assert_eq!`, `assert_ne!`, `matches!`) must not decrease relative to
#      the baseline tree unless a commit of the landing carries a
#      `Weakened-tests:` trailer naming the crate, one of its tests, or `all`
#      first, or a `Retired-tests:` trailer naming a test removed from it.
#
# A landing can be many commits, and the gate runs once, at its end (fa-dcfo).
# The baseline is therefore the newest ancestor of <commit> (default: HEAD of
# <repo-root>) whose published verdict note records this step as PASS. While no
# note does, it is the merge base with origin/main, and for a commit already
# there its parent. Trailers are read from every commit after the baseline.
# A baseline that cannot be read is UNRUN, never a skipped comparison.
# =============================================================================
set -u

# On macOS, Bash 5.1+ uses pipe-backed here-documents that can deadlock before
# the embedded Python helper starts reading. Keep here-documents file-backed.
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  BASH_COMPAT=5.0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT_DEFAULT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
. "$REPO_ROOT_DEFAULT/scripts/lib/gate_verdict.sh"

if [ "$#" -lt 4 ]; then
  printf 'FAIL gate_evidence_check.sh: usage: gate_evidence_check.sh <repo-root> <test-list.log> <test.log> <workdir> [--landing <git-repo> <commit>] [--base-root <dir> --commit-msg-file <file>]\n'
  exit 1
fi

ROOT="$1"
LIST_LOG="$2"
TEST_LOG="$3"
WORK="$4"
shift 4

LANDING_REPO="$ROOT"
LANDING_COMMIT="HEAD"
BASE_ROOT=""
COMMIT_MSG_FILE=""
REQUIRE_BINARY_COVERAGE=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --landing)
      LANDING_REPO="${2:-}"
      LANDING_COMMIT="${3:-}"
      if [ -z "$LANDING_REPO" ] || [ -z "$LANDING_COMMIT" ]; then
        printf 'FAIL gate_evidence_check.sh: --landing needs <git-repo> <commit>\n'
        exit 1
      fi
      shift 3
      ;;
    --base-root)
      BASE_ROOT="${2:-}"
      shift 2
      ;;
    --commit-msg-file)
      COMMIT_MSG_FILE="${2:-}"
      shift 2
      ;;
    --require-binary-coverage)
      REQUIRE_BINARY_COVERAGE=1
      shift
      ;;
    *)
      printf 'FAIL gate_evidence_check.sh: unknown argument %s\n' "$1"
      exit 1
      ;;
  esac
done

gate_init "gate-evidence"
mkdir -p "$WORK" || gate_abort_unrun "gate-evidence — cannot create workdir $WORK"

# ---- 1. Positive completion markers on test-list.log and test.log -----------
if [ ! -r "$LIST_LOG" ]; then
  gate_abort_unrun "gate-evidence — test-list log is missing or unreadable; log: $LIST_LOG"
fi
if [ ! -r "$TEST_LOG" ]; then
  gate_abort_unrun "gate-evidence — test log is missing or unreadable; log: $TEST_LOG"
fi

if ! grep -Fq 'Remote command finished: exit=0' "$LIST_LOG"; then
  gate_abort_unrun "gate-evidence — test-list log lacks 'Remote command finished: exit=0' completion marker; log: $LIST_LOG"
fi
if ! grep -Fq 'Remote command finished: exit=0' "$TEST_LOG"; then
  gate_abort_unrun "gate-evidence — test log lacks 'Remote command finished: exit=0' completion marker; log: $TEST_LOG"
fi

awk '{ sub(/\r$/, ""); if (/: test$/) { line = $0; sub(/: test$/, "", line); sub(/^[[:space:]]+/, "", line); if (line != "") print line } }' "$LIST_LOG" \
  | LC_ALL=C sort >"$WORK/listed-tests.txt"
LISTED_COUNT="$(wc -l <"$WORK/listed-tests.txt" | tr -d ' ')"
if [ "${LISTED_COUNT:-0}" -le 0 ]; then
  gate_abort_unrun "gate-evidence — test-list log contains zero listed tests; log: $LIST_LOG"
fi

PASSED_TOTAL="$(awk '/^test result: ok\./ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$TEST_LOG")"
if ! grep -Eq '^test result: ok\. ' "$TEST_LOG" || [ "${PASSED_TOTAL:-0}" -le 0 ]; then
  gate_abort_unrun "gate-evidence — test log has no positive 'test result: ok. N passed' completion marker (passed=${PASSED_TOTAL:-0}); log: $TEST_LOG"
fi

gate_pass "gate-evidence — positive completion markers present ($LISTED_COUNT listed, $PASSED_TOTAL passed)"

# ---- 2. Executed vs listed test-inventory witness ---------------------------
# A run adds a test's mode to its name and a listing does not: ` - should panic`,
# and after the line of a documentation test ` - compile fail` or ` - compile`.
awk '{ sub(/\r$/, ""); if (/^test .+ \.\.\. (ok|ignored(, .*)?)$/) { line = $0; sub(/^test /, "", line); sub(/ \.\.\. (ok|ignored(, .*)?)$/, "", line); sub(/ - should panic$/, "", line); if (line ~ / \(line [0-9]+\) - compile( fail)?$/) sub(/ - compile( fail)?$/, "", line); if (line != "") print line } }' "$TEST_LOG" \
  | LC_ALL=C sort >"$WORK/executed-tests.txt"
EXECUTED_COUNT="$(wc -l <"$WORK/executed-tests.txt" | tr -d ' ')"

LC_ALL=C comm -23 "$WORK/listed-tests.txt" "$WORK/executed-tests.txt" >"$WORK/dropped-tests.txt"
DROPPED_COUNT="$(wc -l <"$WORK/dropped-tests.txt" | tr -d ' ')"

if [ "${DROPPED_COUNT:-0}" -gt 0 ] || [ "$EXECUTED_COUNT" -lt "$LISTED_COUNT" ]; then
  FIRST_DROPPED="$(head -n 1 "$WORK/dropped-tests.txt")"
  gate_fail "gate-evidence — test-inventory mismatch: listed $LISTED_COUNT tests but executed $EXECUTED_COUNT ($DROPPED_COUNT listed test(s) dropped, first: ${FIRST_DROPPED:-count-mismatch}); witness: $WORK/dropped-tests.txt"
else
  cp "$WORK/listed-tests.txt" "$WORK/test-inventory.txt"
  gate_pass "gate-evidence — test-inventory witness verified ($EXECUTED_COUNT/$LISTED_COUNT listed tests executed; witness: $WORK/test-inventory.txt)"
fi

# ---- 2b. Workspace test-binary coverage witness (fa-0hs4.2) -----------------
# When `--require-binary-coverage` is passed (always in `scripts/check.sh`) or
# when `$ROOT/Cargo.toml` defines a workspace and `$TEST_LOG` carries Cargo
# `Running <target> (<exe>)` headers, prove every workspace crate's lib/bin/
# integration test binary actually ran and printed `test result: ok.`.
if [ "$REQUIRE_BINARY_COVERAGE" -eq 1 ] \
  || { [ -f "$ROOT/Cargo.toml" ] && grep -Eq '^[[:space:]]*Running[[:space:]]+' "$TEST_LOG"; }; then
  python3 -B - "$ROOT" "$TEST_LOG" "$WORK" <<'PY' >"$WORK/binary-coverage.out" 2>"$WORK/binary-coverage.err"
import glob
import os
import pathlib
import re
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
test_log = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
work = pathlib.Path(sys.argv[3])

TEST_ATTR_RE = re.compile(r"#\[(?:[\w:]+::)?test(?:\([^\)]*\))?\]")
RUNNING_RE = re.compile(r"^\s*Running\s+(.+?)\s+\(([^)]+)\)\s*$")
RESULT_OK_RE = re.compile(r"^test result: ok\.\s+\d+\s+passed;")


def has_tests(paths: list[pathlib.Path]) -> bool:
    for p in paths:
        if p.is_file():
            try:
                if TEST_ATTR_RE.search(p.read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                continue
    return False


def strip_cargo_hash(exe_path: str) -> str:
    base = os.path.basename(exe_path.strip())
    if base.endswith(".exe"):
        base = base[:-4]
    m = re.match(r"^(.+)-[0-9a-f]{8,}$", base)
    return m.group(1) if m else base


manifest_path = root / "Cargo.toml"
if not manifest_path.is_file():
    print("FAIL\tmissing workspace Cargo.toml for binary coverage check")
    sys.exit(1)

ws = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
member_patterns = ws.get("workspace", {}).get("members", [])
if not member_patterns:
    print("FAIL\tCargo.toml declares no [workspace].members for binary coverage check")
    sys.exit(1)

member_dirs: list[pathlib.Path] = []
seen_dirs: set[pathlib.Path] = set()
for pattern in member_patterns:
    for match in sorted(glob.glob(str(root / pattern))):
        p = pathlib.Path(match)
        if p.is_dir() and (p / "Cargo.toml").is_file():
            rp = p.resolve()
            if rp not in seen_dirs:
                seen_dirs.add(rp)
                member_dirs.append(p)

expected: list[tuple[str, str, str]] = []  # (pkg, target_label, expected_stem)
for mdir in member_dirs:
    pkg_toml = tomllib.loads((mdir / "Cargo.toml").read_text(encoding="utf-8"))
    pkg_section = pkg_toml.get("package")
    if not isinstance(pkg_section, dict) or "name" not in pkg_section:
        continue
    pkg = pkg_section["name"]
    autotests = pkg_section.get("autotests", True)
    autobins = pkg_section.get("autobins", True)

    # 1. Library unit-test binary
    lib_cfg = pkg_toml.get("lib", {})
    if isinstance(lib_cfg, dict) and lib_cfg.get("test", True) is not False:
        lib_rel = lib_cfg.get("path", "src/lib.rs")
        lib_path = mdir / lib_rel
        if lib_path.is_file():
            src_rs = list((mdir / "src").rglob("*.rs")) if (mdir / "src").is_dir() else [lib_path]
            if has_tests(src_rs):
                lib_stem = str(lib_cfg.get("name", pkg)).replace("-", "_")
                expected.append((pkg, f"unittests {lib_rel}", lib_stem))

    # 2. Binary unit-test targets
    explicit_bin_paths: set[pathlib.Path] = set()
    for bin_cfg in pkg_toml.get("bin", []):
        if not isinstance(bin_cfg, dict) or bin_cfg.get("test", True) is False:
            continue
        bname = bin_cfg.get("name")
        if not bname:
            continue
        brel = bin_cfg.get("path", f"src/bin/{bname}.rs")
        bpath = mdir / brel
        if bpath.is_file():
            explicit_bin_paths.add(bpath.resolve())
            if has_tests([bpath]):
                expected.append((pkg, f"unittests {brel}", str(bname).replace("-", "_")))
    if autobins:
        main_rs = mdir / "src/main.rs"
        if main_rs.is_file() and main_rs.resolve() not in explicit_bin_paths and has_tests([main_rs]):
            expected.append((pkg, "unittests src/main.rs", pkg.replace("-", "_")))
        bin_dir = mdir / "src/bin"
        if bin_dir.is_dir():
            for bf in sorted(bin_dir.glob("*.rs")):
                if bf.resolve() not in explicit_bin_paths and has_tests([bf]):
                    rel = bf.relative_to(mdir).as_posix()
                    expected.append((pkg, f"unittests {rel}", bf.stem.replace("-", "_")))

    # 3. Integration test binaries (explicit [[test]] + discovered tests/*.rs and tests/*/main.rs)
    explicit_test_paths: set[pathlib.Path] = set()
    for t_cfg in pkg_toml.get("test", []):
        if not isinstance(t_cfg, dict) or t_cfg.get("harness", True) is False:
            continue
        tname = t_cfg.get("name")
        if not tname:
            continue
        trel = t_cfg.get("path", f"tests/{tname}.rs")
        tpath = mdir / trel
        if tpath.is_file():
            explicit_test_paths.add(tpath.resolve())
            t_sources = [tpath]
            if tpath.name == "main.rs":
                t_sources.extend(tpath.parent.rglob("*.rs"))
            else:
                sib_dir = tpath.parent / tpath.stem
                if sib_dir.is_dir():
                    t_sources.extend(sib_dir.rglob("*.rs"))
            if has_tests(t_sources):
                expected.append((pkg, trel, str(tname).replace("-", "_")))

    tests_dir = mdir / "tests"
    if autotests and tests_dir.is_dir():
        for tf in sorted(tests_dir.glob("*.rs")):
            if tf.resolve() in explicit_test_paths:
                continue
            t_sources = [tf]
            sib_dir = tests_dir / tf.stem
            if sib_dir.is_dir():
                t_sources.extend(sib_dir.rglob("*.rs"))
            if has_tests(t_sources):
                rel = tf.relative_to(mdir).as_posix()
                expected.append((pkg, rel, tf.stem.replace("-", "_")))
        for tf in sorted(tests_dir.glob("*/main.rs")):
            if tf.resolve() in explicit_test_paths:
                continue
            t_sources = list(tf.parent.rglob("*.rs"))
            if has_tests(t_sources):
                rel = tf.relative_to(mdir).as_posix()
                expected.append((pkg, rel, tf.parent.name.replace("-", "_")))

if not expected:
    print("FAIL\tno workspace test binaries discovered under workspace members")
    sys.exit(1)

# Parse executed binaries from test.log: each `Running <target> (<exe>)` must
# conclude with a `test result: ok.` summary line before the next header.
observed_ok: set[tuple[str, str]] = set()
current_hdr: tuple[str, str] | None = None
for raw_line in test_log.splitlines():
    line = raw_line.rstrip("\r")
    m = RUNNING_RE.match(line)
    if m:
        current_hdr = (m.group(1).strip(), strip_cargo_hash(m.group(2)))
        continue
    if current_hdr is not None and RESULT_OK_RE.match(line):
        observed_ok.add(current_hdr)
        current_hdr = None

rows = []
missing = []
for pkg, target_label, stem in expected:
    # Match exact (target_label, stem), OR (since lib/bin unit tests share
    # `unittests src/lib.rs` across crates) match target_label + exact stem.
    covered = (target_label, stem) in observed_ok
    if not covered and target_label.startswith("tests/"):
        # Cargo can print either `tests/foo.rs` or `tests/foo/main.rs` with stem `foo`.
        covered = any(
            obs_stem == stem and obs_target.startswith("tests/")
            for obs_target, obs_stem in observed_ok
        )
    rows.append((pkg, target_label, stem, "COVERED" if covered else "MISSING"))
    if not covered:
        missing.append((pkg, target_label, stem))

with (work / "binary-coverage.tsv").open("w", encoding="utf-8") as fh:
    fh.write("package\ttarget\tbinary_stem\tstatus\n")
    for pkg, target_label, stem, status in rows:
        fh.write(f"{pkg}\t{target_label}\t{stem}\t{status}\n")

if missing:
    for pkg, target_label, stem in missing:
        print(f"FAIL\tmissing workspace test binary `{pkg}::{target_label}` (stem `{stem}`)")
    sys.exit(1)

print(f"PASS\t{len(rows)}/{len(rows)}")
sys.exit(0)
PY
  BIN_COV_RC=$?
  if [ "$BIN_COV_RC" -eq 0 ]; then
    BIN_SUMMARY="$(awk -F'\t' '$1 == "PASS" { print $2 }' "$WORK/binary-coverage.out")"
    gate_pass "gate_evidence_check::inventory_covers_every_workspace_test_binary — all $BIN_SUMMARY workspace test binaries covered in test.log (witness: $WORK/binary-coverage.tsv)"
  else
    while IFS=$'\t' read -r tag detail; do
      if [ "$tag" = "FAIL" ]; then
        gate_fail "gate-evidence — $detail"
      fi
    done <"$WORK/binary-coverage.out"
    if [ ! -s "$WORK/binary-coverage.out" ]; then
      gate_fail "gate-evidence — workspace binary coverage analyzer failed (exit $BIN_COV_RC); see $WORK/binary-coverage.err"
    fi
  fi
fi

# ---- 3. Source test-inventory & per-crate evidence ratchet ------------------
# Set BASELINE and BASELINE_WHY for the landing that ends in commit $2 of repo
# $1. BASELINE stays empty only for a commit without a parent.
find_baseline() {
  local repo="$1" commit="$2" candidate note
  git -C "$repo" notes --ref=fa-verdict list 2>/dev/null | awk '{ print $2 }' >"$WORK/noted-commits.txt"
  if [ -s "$WORK/noted-commits.txt" ]; then
    git -C "$repo" rev-list --topo-order "$commit" | tail -n +2 \
      | grep -Fx -f "$WORK/noted-commits.txt" >"$WORK/noted-ancestors.txt"
    while IFS= read -r candidate; do
      note="$(git -C "$repo" notes --ref=fa-verdict show "$candidate" 2>/dev/null)"
      if printf '%s\n' "$note" | grep -Fxq 'tree_stable=true' \
        && printf '%s\n' "$note" | grep -Fq '"step":"gate-evidence","status":"PASS"'; then
        BASELINE="$candidate"
        BASELINE_WHY="newest verdict note with gate-evidence PASS"
        return
      fi
    done <"$WORK/noted-ancestors.txt"
  fi
  BASELINE="$(git -C "$repo" merge-base "$commit" refs/remotes/origin/main 2>/dev/null)"
  BASELINE_WHY="merge base with origin/main; no verdict note records gate-evidence PASS"
  if [ -z "$BASELINE" ] || [ "$BASELINE" = "$commit" ]; then
    BASELINE="$(git -C "$repo" rev-parse --verify --quiet "${commit}^")"
    BASELINE_WHY="parent commit; no verdict note records gate-evidence PASS"
  fi
}

COMMIT_MSG_PATH="$WORK/commit-message.txt"
BASELINE=""
BASELINE_WHY="explicit --base-root"
: >"$COMMIT_MSG_PATH"
if [ -z "$BASE_ROOT" ]; then
  if ! LANDING_SHA="$(git -C "$LANDING_REPO" rev-parse --verify --quiet "${LANDING_COMMIT}^{commit}")"; then
    gate_abort_unrun "gate-evidence — no commit $LANDING_COMMIT in $LANDING_REPO, so there is no baseline to compare with"
  fi
  find_baseline "$LANDING_REPO" "$LANDING_SHA"
  if [ -n "$BASELINE" ]; then
    BASE_ROOT="$WORK/base-tree-${BASELINE:0:12}"
    mkdir -p "$BASE_ROOT"
    # tar's status is kept and the rest of the stream drained: macOS tar (bsdtar)
    # exits at the archive's end marker, so without the drain git archive dies of
    # SIGPIPE (141) writing its trailing padding after every file has arrived.
    git -C "$LANDING_REPO" archive "$BASELINE" -- crates 2>"$WORK/base-tree.err" \
      | { tar -x -C "$BASE_ROOT" 2>>"$WORK/base-tree.err"; tar_rc=$?; cat >/dev/null; exit "$tar_rc"; }
    archive_rc=("${PIPESTATUS[@]}")
    if [ "${archive_rc[0]}" -ne 0 ] || [ "${archive_rc[1]}" -ne 0 ] || [ ! -d "$BASE_ROOT/crates" ]; then
      gate_abort_unrun "gate-evidence — cannot read crates/ of baseline ${BASELINE:0:12} ($BASELINE_WHY); see $WORK/base-tree.err"
    fi
    git -C "$LANDING_REPO" log --format=%B "$BASELINE..$LANDING_SHA" >"$COMMIT_MSG_PATH" \
      || gate_abort_unrun "gate-evidence — cannot read the messages of ${BASELINE:0:12}..${LANDING_SHA:0:12}"
    BASELINE_WHY="$BASELINE_WHY; $(git -C "$LANDING_REPO" rev-list --count "$BASELINE..$LANDING_SHA") commit(s) in the landing"
  else
    BASELINE_WHY="none: ${LANDING_SHA:0:12} has no parent"
  fi
elif [ ! -d "$BASE_ROOT/crates" ]; then
  gate_abort_unrun "gate-evidence — baseline tree has no crates/: $BASE_ROOT"
fi
if [ -n "$COMMIT_MSG_FILE" ]; then
  if [ ! -r "$COMMIT_MSG_FILE" ]; then
    gate_abort_unrun "gate-evidence — commit message file is unreadable: $COMMIT_MSG_FILE"
  fi
  cp "$COMMIT_MSG_FILE" "$COMMIT_MSG_PATH"
fi
printf 'gate-evidence: baseline %s (%s)\n' "${BASELINE:0:12}" "$BASELINE_WHY"

python3 -B - "$ROOT" "$BASE_ROOT" "$COMMIT_MSG_PATH" "$WORK" <<'PY' >"$WORK/ratchet.out" 2>"$WORK/ratchet.err"
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
base_arg = sys.argv[2]
base_root = pathlib.Path(base_arg) if base_arg else None
commit_msg = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8", errors="replace")
work = pathlib.Path(sys.argv[4])

TEST_ATTR_RE = re.compile(r"#\[(?:[\w:]+::)?test(?:\([^\)]*\))?\]")
FN_RE = re.compile(r"\bfn\s+([A-Za-z0-9_]+)\s*\(")
ASSERT_RE = re.compile(r"\b(?:assert|assert_eq|assert_ne|matches)!\s*\(")
NEG_NAME_RE = re.compile(
    r"(?:^|_)(?:negative|refuse|refuses|refused|forbid|forbidden|reject|rejected|"
    r"invalid|corrupt|tamper|drift|untrusted|unauthenticated|unauthorized|"
    r"conflict|cycle|overflow|missing|unknown|mismatch|fail|fails|failed|"
    r"cannot|never|without|wrong|bad|duplicate|stale|expired)(?:_|$)"
)
NEG_BODY_RE = re.compile(r"(?:expect_err\s*\(|is_err\s*\(|FA-REF-[0-9]{3})")


NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*(?:::[A-Za-z0-9_]+)*")


def trailers(prefix: str) -> list[list[str]]:
    """The names in each trailer, whole: `fa` is not found in `fa-cli`."""
    return [
        NAME_RE.findall(line.split(":", 1)[1])
        for line in commit_msg.splitlines()
        if line.lower().startswith(prefix.lower())
    ]


retired = {name for names in trailers("Retired-tests:") for name in names}
weakened = trailers("Weakened-tests:")
weakened_all = any(names[:1] == ["all"] for names in weakened)
# `fa-cli::some_test` names its crate as well.
weakened_crates = {name.split("::", 1)[0] for names in weakened for name in names}
IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_]")


def own_body(text: str, start: int):
    """The text of the first `{ ... }` block that opens at or after `start`: a test's own
    body, from its `fn` line to the brace that closes it. Comments, strings, raw and byte
    strings and char literals are skipped, so a brace inside them, or a lone `}` line in a
    raw string, neither opens nor closes the body. None if the block never closes."""
    i, n, depth, opened = start, len(text), 0, None
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
            continue
        if c == "/" and nxt == "*":
            level, i = 1, i + 2
            while i < n and level:
                if text.startswith("/*", i):
                    level, i = level + 1, i + 2
                elif text.startswith("*/", i):
                    level, i = level - 1, i + 2
                else:
                    i += 1
            continue
        if c in "rb" and (i == 0 or not IDENT_CHAR_RE.match(text[i - 1])):
            # r"..", r#".."#, br#".."#; a raw identifier such as r#type is left alone
            k = i + 1 if c == "r" else (i + 2 if nxt == "r" else -1)
            if k > 0:
                h = k
                while h < n and text[h] == "#":
                    h += 1
                if h < n and text[h] == '"':
                    close = text.find('"' + "#" * (h - k), h + 1)
                    i = n if close < 0 else close + 1 + (h - k)
                    continue
            if c == "b" and nxt in "\"'":
                i += 1  # b".." and b'.' are read as a string and a char below
                continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "'":
            if nxt == "\\":
                # the backslash and the character it escapes go together ('\\', '\'',
                # '\n'), then on to the closing quote ('\u{7b}', '\x7d')
                j = i + 3
                while j < n and text[j] != "'":
                    j += 1
                i = j + 1
                continue
            if i + 2 < n and text[i + 2] == "'":
                i += 3  # 'x'
                continue
            i += 1  # a lifetime or a loop label
            continue
        if c == "{":
            if opened is None:
                opened = i
            depth += 1
        elif c == "}" and opened is not None:
            depth -= 1
            if depth == 0:
                return text[opened : i + 1]
        elif c == ";" and opened is None:
            return None  # a declaration without a body
        i += 1
    return None


def scan_tree(tree_root: pathlib.Path):
    crates_dir = tree_root / "crates"
    tests_set = set()
    crate_stats = {}
    if not crates_dir.is_dir():
        return tests_set, crate_stats
    for crate_dir in sorted(p for p in crates_dir.iterdir() if p.is_dir()):
        crate = crate_dir.name
        assert_sites = 0
        neg_tests = 0
        test_count = 0
        for rs in sorted(crate_dir.rglob("*.rs")):
            text = rs.read_text(encoding="utf-8", errors="replace")
            assert_sites += len(ASSERT_RE.findall(text))
            lines = text.splitlines()
            line_starts, offset = [], 0
            for line in text.splitlines(keepends=True):
                line_starts.append(offset)
                offset += len(line)
            i = 0
            while i < len(lines):
                if TEST_ATTR_RE.search(lines[i]):
                    j = i + 1
                    fn_name = None
                    while j < len(lines) and j <= i + 8:
                        m = FN_RE.search(lines[j])
                        if m:
                            fn_name = m.group(1)
                            break
                        j += 1
                    if fn_name:
                        tests_set.add(f"{crate}::{fn_name}")
                        test_count += 1
                        # A test is negative by its name or by a refusal check in its
                        # own body: not by the next test's text, and not only within
                        # its first 60 lines.
                        body = own_body(text, line_starts[j])
                        if body is None:  # never closed: the first 60 lines, as before
                            body = "\n".join(lines[j : min(len(lines), j + 60)])
                        if NEG_NAME_RE.search(fn_name) or NEG_BODY_RE.search(body):
                            neg_tests += 1
                        i = j + 1
                        continue
                i += 1
        crate_stats[crate] = {
            "tests": test_count,
            "negative_tests": neg_tests,
            "assert_sites": assert_sites,
        }
    return tests_set, crate_stats


curr_tests, curr_stats = scan_tree(root)
(work / "source-test-inventory.txt").write_text(
    "".join(f"{t}\n" for t in sorted(curr_tests)),
    encoding="utf-8",
)
with (work / "evidence-ratchet.tsv").open("w", encoding="utf-8") as fh:
    fh.write("crate\ttests\tnegative_tests\tassert_sites\n")
    for crate, st in sorted(curr_stats.items()):
        fh.write(
            f"{crate}\t{st['tests']}\t{st['negative_tests']}\t{st['assert_sites']}\n"
        )

failures = []
if base_root and (base_root / "crates").is_dir():
    base_tests, base_stats = scan_tree(base_root)
    for removed in sorted(base_tests - curr_tests):
        crate_name, short_name = removed.split("::", 1)
        if removed in retired or short_name in retired:
            weakened_crates.add(crate_name)
        else:
            failures.append(
                f"source test `{removed}` was removed without a `Retired-tests:` trailer naming it"
            )
    for crate, bst in sorted(base_stats.items()):
        cst = curr_stats.get(
            crate, {"tests": 0, "negative_tests": 0, "assert_sites": 0}
        )
        for metric in ("negative_tests", "assert_sites"):
            if cst[metric] < bst[metric]:
                if crate not in weakened_crates and not weakened_all:
                    failures.append(
                        f"crate `{crate}` {metric} decreased from {bst[metric]} to {cst[metric]} without a `Weakened-tests:` trailer naming `{crate}`"
                    )

if failures:
    for f in failures:
        print(f"FAIL\t{f}")
    sys.exit(1)
else:
    total_neg = sum(v["negative_tests"] for v in curr_stats.values())
    total_asserts = sum(v["assert_sites"] for v in curr_stats.values())
    print(
        f"PASS\t{len(curr_stats)} crates, {len(curr_tests)} source tests, {total_neg} negative tests, {total_asserts} assert sites"
    )
    sys.exit(0)
PY
RATCHET_RC=$?

if [ "$RATCHET_RC" -eq 0 ]; then
  SUMMARY="$(awk -F'\t' '$1 == "PASS" { print $2 }' "$WORK/ratchet.out")"
  gate_pass "gate-evidence — evidence ratchet & source inventory ($SUMMARY; manifest: $WORK/evidence-ratchet.tsv)"
else
  while IFS=$'\t' read -r tag detail; do
    if [ "$tag" = "FAIL" ]; then
      gate_fail "gate-evidence — $detail"
    fi
  done <"$WORK/ratchet.out"
  if [ ! -s "$WORK/ratchet.out" ]; then
    gate_fail "gate-evidence — ratchet analyzer failed (exit $RATCHET_RC); see $WORK/ratchet.err"
  fi
fi

gate_verdict
