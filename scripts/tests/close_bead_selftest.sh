#!/usr/bin/env bash
# =============================================================================
# scripts/tests/close_bead_selftest.sh — Unit and E2E self-tests for
# scripts/close_bead.sh (bead fa-8jcr)
# =============================================================================
# Acceptance test entry points:
#   scripts/tests/close_bead_selftest.sh::refuses_missing_test
#   scripts/tests/close_bead_selftest.sh::refuses_failed_test
#   scripts/tests/close_bead_selftest.sh::refuses_verdict_without_landing_commit
#   scripts/tests/close_bead_selftest.sh::closes_with_cited_note
#   scripts/tests/close_bead_selftest.sh::unbound_resumed_steps_cannot_authorize_closure
# =============================================================================

set -uo pipefail

source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../lib/gate_verdict.sh
. "$source_root/scripts/lib/gate_verdict.sh"
gate_init "close-bead-selftest"

fail() {
  cd "$source_root" 2>/dev/null || true
  gate_fail "$*"
  exit 1
}

base="${TMPDIR:-/tmp}/fa-close-bead-selftest-$$-${RANDOM:-0}"
mkdir -p "$base/bin" "$base/blocks"
fixture="$base/repo"
mkdir -p "$fixture/scripts/lib" "$fixture/.beads" "$fixture/docs" "$fixture/crates/fa/src"

cp "$source_root/scripts/close_bead.sh" "$fixture/scripts/close_bead.sh"
cp "$source_root/scripts/acceptance_tests.py" "$fixture/scripts/acceptance_tests.py"
cp "$source_root/scripts/local_proof.sh" "$fixture/scripts/local_proof.sh"
cp "$source_root/scripts/local_proof_verify.sh" "$fixture/scripts/local_proof_verify.sh"
cp "$source_root/scripts/lib/gate_verdict.sh" "$fixture/scripts/lib/gate_verdict.sh"
chmod +x "$fixture/scripts/"*.sh

# Stub br binary that updates .beads/issues.jsonl on `br close` and logs `br create`
cat > "$base/bin/stub-br" <<'BR'
#!/usr/bin/env bash
set -eu
sub="${1:-}"
shift || true
if [ "$sub" = "close" ]; then
  bid="$1"
  shift
  reason=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --reason) reason="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  python3 - "$STUB_BEADS_JSONL" "$bid" "$reason" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
bid, reason = sys.argv[2:4]
rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
for r in rows:
    if r.get("id") == bid:
        r["status"] = "closed"
        r["close_reason"] = reason
        r["closed_at"] = "2026-10-25T00:00:00Z"
path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
PY
  exit 0
elif [ "$sub" = "create" ]; then
  printf 'BR_CREATE %s\n' "$*" >> "$STUB_BR_CREATED"
  exit 0
fi
exit 0
BR
chmod +x "$base/bin/stub-br"
export FA_BR_BIN="$base/bin/stub-br"
export STUB_BEADS_JSONL="$fixture/.beads/issues.jsonl"
export STUB_BR_CREATED="$base/br-created.log"
: > "$STUB_BR_CREATED"

# Synthetic check.sh that produces test-list.log and test.log
cat > "$fixture/scripts/check.sh" <<'CHECK'
#!/usr/bin/env bash
# CANONICAL_STEPS: test-list, test
set -eu
tree_hash="$(git rev-parse 'HEAD^{tree}')"
toolchain="$(rustc --version 2>/dev/null || echo 'rustc 1.100.0-nightly')"
log_dir="$CHECK_LOG_DIR"
manifest="$CHECK_STEP_MANIFEST"
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mkdir -p "$log_dir"
: > "$manifest"

if [ "${FAKE_CHECK_MODE:-pass}" = "split-1" ]; then
  printf '  fa_journal::retention::tests::floor_enforced: test\nRemote command finished: exit=0\n[RCH] remote hz2 (1s)\n' > "$log_dir/test-list.log"
  d1="$(sha256sum "$log_dir/test-list.log" | awk '{print $1}')"
  printf '{"step":"test-list","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d1" >> "$manifest"
  printf '  [RCH] worker busy; refusing local fallback\n' > "$log_dir/test.log"
  d2="$(sha256sum "$log_dir/test.log" | awk '{print $1}')"
  printf '{"step":"test","status":"UNRUN","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d2" >> "$manifest"
  printf 'PASS test-list\nUNRUN test\nFAIL check.sh: 1 gate(s) did not run\nQUALITY GATE RED\n'
  printf 'QUALITY GATE RED\n' >&2
  exit 2
fi

printf '  fa_journal::retention::tests::floor_enforced: test\n  fa_journal::retention::tests::cadence_checked: test\n  carried::posts_balance: test\nRemote command finished: exit=0\n[RCH] remote hz2 (1s)\n' > "$log_dir/test-list.log"
cat > "$log_dir/test.log" <<'EOF'
test fa_journal::retention::tests::floor_enforced ... ok
test fa_journal::retention::tests::cadence_checked ... ok
PASS scripts/tests/close_bead_selftest.sh::closes_with_cited_note
test result: ok. 2 passed; 0 failed; 0 ignored
     Running tests/ledger.rs (target/debug/deps/ledger-0123456789abcdef)

running 1 test
test carried::posts_balance ... ok
test result: ok. 1 passed; 0 failed; 0 ignored
Remote command finished: exit=0
[RCH] remote hz2 (1s)
EOF
if [ "${FAKE_CHECK_INVENTORY_SIZE:-3}" -gt 3 ]; then
  python3 -B - "$log_dir" "$FAKE_CHECK_INVENTORY_SIZE" <<'PY'
import pathlib, sys
root, count = pathlib.Path(sys.argv[1]), int(sys.argv[2])
names = [f'inventory::ledger_report_case_{index:05d}' for index in range(count - 3)]
listed = root / 'test-list.log'
listed.write_text(listed.read_text().replace('Remote command finished:',
                  ''.join(f'  {name}: test\n' for name in names) + 'Remote command finished:', 1))
tested = root / 'test.log'
tested.write_text(tested.read_text().replace('test result: ok. 2 passed;',
                  ''.join(f'test {name} ... ok\n' for name in names)
                  + f'test result: ok. {count - 1} passed;', 1))
PY
fi
d_list="$(sha256sum "$log_dir/test-list.log" | awk '{print $1}')"
d_test="$(sha256sum "$log_dir/test.log" | awk '{print $1}')"

{
  printf '{"step":"test-list","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_list"
  printf '{"step":"test","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_test"
} > "$manifest"
printf 'PASS test-list\nPASS test\nALL GATES GREEN\n'
CHECK
chmod +x "$fixture/scripts/check.sh"

# Seed .beads/issues.jsonl in fixture
python3 - "$STUB_BEADS_JSONL" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
beads = [
    {
        "id": "fa-good",
        "status": "in_progress",
        "description": "Implement retention floor.\n\n```acceptance-tests\n# retention unit tests\nfa-journal::retention::tests::floor_enforced\n\nfa-journal::retention::tests::cadence_checked\n```\n",
    },
    {
        "id": "fa-missing-test",
        "status": "in_progress",
        "description": "Bead naming nonexistent test.\n\n```acceptance-tests\nfa-journal::retention::tests::floor_enforced\nfa-journal::retention::tests::does_not_exist\n```\n",
    },
    {
        "id": "fa-failed-test",
        "status": "in_progress",
        "description": "Bead naming a test that failed.\n\n```acceptance-tests\nfa-journal::retention::tests::cadence_checked\n```\n",
    },
    {
        "id": "fa-unlanded",
        "status": "in_progress",
        "description": "Bead landed on another branch.\n\n```acceptance-tests\nfa-journal::retention::tests::floor_enforced\n```\n",
    },
    {
        "id": "fa-doc-only",
        "status": "in_progress",
        "description": "Doc bead.\n\n```acceptance-tests\nnone: pure documentation update\n```\n",
    },
    {
        "id": "fa-code-loophole",
        "status": "in_progress",
        "description": "Code bead trying none loophole.\n\n```acceptance-tests\nnone: trying to skip tests on crates/ edit\n```\n",
    },
    {"id": "fa-no-block", "status": "in_progress", "description": "Code without an acceptance block"},
    {
        "id": "fa-binary-qualified",
        "status": "in_progress",
        "description": "Integration test named with its binary.\n\n```acceptance-tests\nfa-journal::ledger::carried::posts_balance\n```\n",
    },
    {
        "id": "fa-wrong-binary",
        "status": "in_progress",
        "description": "Integration test named with another binary.\n\n```acceptance-tests\nfa-journal::other::carried::posts_balance\n```\n",
    },
]
path.write_text("\n".join(json.dumps(b) for b in beads) + "\n")
PY

cd "$fixture" || fail "cannot cd into $fixture"
git init -q -b main
git config user.name "Close Bead Self-Test"
git config user.email "close-bead@example.invalid"
printf 'pub fn init() {}\n' > crates/fa/src/lib.rs
git add .
git commit -q -m "feat: initial implementation (fa-good, fa-missing-test, fa-failed-test, fa-code-loophole, fa-no-block, fa-binary-qualified, fa-wrong-binary)"

printf '# Guide\n' > docs/guide.md
git add docs/guide.md
git commit -q -m "docs: add guide (fa-doc-only)"
main_commit="$(git rev-parse HEAD)"

# Produce a PASS proof and publish refs/notes/fa-verdict on main_commit
pass_proof="$base/pass-proof"
FAKE_CHECK_MODE=pass bash scripts/local_proof.sh --output "$pass_proof" --publish-note >/dev/null
note_id="$(git notes --ref=fa-verdict list "$main_commit" | awk '{print $1}')"
[ -n "$note_id" ] || fail "setup: missing fa-verdict note on $main_commit"

# Unit tests for acceptance-tests parser (fences, comments, blank lines, duplicate names)
parser_unit_tests() {
  local out
  out="$(bash scripts/close_bead.sh --parse-block fa-good --repository "$fixture")"
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d=={"kind":"tests","items":["fa-journal::retention::tests::floor_enforced","fa-journal::retention::tests::cadence_checked"]}' "$out" \
    || fail "parser_unit_tests: failed to parse fa-good block ($out)"

  printf '```acceptance-tests\nfoo::bar\nfoo::bar\n```\n' > "$base/blocks/dup.md"
  if bash scripts/close_bead.sh --parse-block "$base/blocks/dup.md" --repository "$fixture" 2>/dev/null; then
    fail "parser_unit_tests: accepted duplicate test names"
  fi

  printf '```acceptance-tests\n# only comments\n\n```\n' > "$base/blocks/empty.md"
  if bash scripts/close_bead.sh --parse-block "$base/blocks/empty.md" --repository "$fixture" 2>/dev/null; then
    fail "parser_unit_tests: accepted empty acceptance-tests block"
  fi
  gate_pass "parser_unit_tests (fences, comments, blank lines, duplicate and empty rejection verified)"
}

# 1. Acceptance test: positive — a bead whose listed tests are in a PASS verdict closes and its close_reason cites the note
closes_with_cited_note() {
  local out
  out="$(bash scripts/close_bead.sh fa-good --verdict "$note_id" --repository "$fixture" --reason "all retention tests green" 2>&1)" \
    || fail "closes_with_cited_note: close_bead.sh failed ($out)"
  grep -Fq "CLOSE_BEAD_OK bead=fa-good note_id=$note_id" <<< "$out" \
    || fail "closes_with_cited_note: missing CLOSE_BEAD_OK output ($out)"
  grep -Fq 'decision=ALLOW' <<< "$out" \
    || fail "closes_with_cited_note: missing decision=ALLOW log ($out)"
  python3 - "$STUB_BEADS_JSONL" "${note_id:0:12}" <<'PY' || fail "closes_with_cited_note: close_reason in issues.jsonl did not cite verdict note"
import json, pathlib, sys
rows = {r["id"]: r for r in map(json.loads, pathlib.Path(sys.argv[1]).read_text().splitlines())}
assert rows["fa-good"]["status"] == "closed"
assert f"verdict_note: {sys.argv[2]}" in rows["fa-good"]["close_reason"]
PY
  git add .beads/issues.jsonl
  git commit -q -m "chore(beads): close fa-good"
  gate_pass "closes_with_cited_note (bead fa-good closed with verdict_note=${note_id:0:12} cited in close_reason)"
}

# 1b. cargo prints an integration test without its binary; an acceptance line
# naming the binary that ran it matches, one naming another binary does not.
matches_integration_tests_by_their_binary() {
  local out rc=0
  out="$(bash scripts/close_bead.sh fa-wrong-binary --verdict "$note_id" --repository "$fixture" --reason "should fail" 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] || fail "matches_integration_tests_by_their_binary: a line naming another binary closed ($out)"
  grep -Fq "missing from verdict" <<< "$out" \
    || fail "matches_integration_tests_by_their_binary: expected a missing-test refusal for the wrong binary ($out)"
  out="$(bash scripts/close_bead.sh fa-binary-qualified --verdict "$note_id" --repository "$fixture" --reason "ledger test green" 2>&1)" \
    || fail "matches_integration_tests_by_their_binary: the binary-qualified line was refused ($out)"
  grep -Fq "CLOSE_BEAD_OK bead=fa-binary-qualified" <<< "$out" \
    || fail "matches_integration_tests_by_their_binary: missing CLOSE_BEAD_OK ($out)"
  git add .beads/issues.jsonl
  git commit -q -m "chore(beads): close fa-binary-qualified"
  gate_pass "matches_integration_tests_by_their_binary (crate::<bin>::<path> closes from a Running tests/<bin>.rs section; another binary is refused)"
}

# 2. Acceptance test: planted negative — a bead naming a test that does not exist is refused
refuses_missing_test() {
  local out rc=0
  out="$(bash scripts/close_bead.sh fa-missing-test --verdict "$note_id" --repository "$fixture" --reason "should fail" 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] || fail "refuses_missing_test: close_bead.sh accepted a bead with a missing test"
  grep -Fq "missing from verdict" <<< "$out" \
    || fail "refuses_missing_test: expected missing-test refusal diagnostic ($out)"
  grep -Fq "does_not_exist" <<< "$out" \
    || fail "refuses_missing_test: refusal did not name does_not_exist ($out)"
  python3 - "$STUB_BEADS_JSONL" <<'PY' || fail "refuses_missing_test: bead status changed after refusal"
import json, pathlib, sys
rows = {r["id"]: r for r in map(json.loads, pathlib.Path(sys.argv[1]).read_text().splitlines())}
assert rows["fa-missing-test"]["status"] == "in_progress"
PY
  gate_pass "refuses_missing_test (bead naming nonexistent test refused with exact miss list)"
}

# 3. Acceptance test: planted negative — a bead whose test failed in the verdict is refused
refuses_failed_test() {
  local orig_note
  orig_note="$(git notes --ref=fa-verdict show "$main_commit")"

  python3 - "$main_commit" <<'PY'
import json, subprocess, sys
commit = sys.argv[1]
note = subprocess.check_output(["git", "notes", "--ref=fa-verdict", "show", commit], text=True)
out = []
for line in note.splitlines():
    if line.startswith("step_verdict="):
        rec = json.loads(line.removeprefix("step_verdict="))
        if rec.get("step") == "test":
            w = rec.get("witness", {})
            w["passed_test_names"] = [t for t in w.get("passed_test_names", []) if "cadence_checked" not in t]
            w["failed_test_names"] = ["fa_journal::retention::tests::cadence_checked"]
            rec["witness"] = w
        out.append("step_verdict=" + json.dumps(rec, separators=(",", ":")))
    else:
        out.append(line)
subprocess.run(["git", "notes", "--ref=fa-verdict", "add", "-f", "-m", "\n".join(out) + "\n", commit], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
PY

  local out rc=0
  out="$(bash scripts/close_bead.sh fa-failed-test --verdict "$main_commit" --repository "$fixture" --reason "should fail" 2>&1)" || rc=$?
  printf '%s\n' "$orig_note" | git notes --ref=fa-verdict add -f -F - "$main_commit" 2>/dev/null
  [ "$rc" -ne 0 ] || fail "refuses_failed_test: close_bead.sh accepted a bead whose test FAILED in the verdict ($out)"
  grep -Eq 'FAILED in verdict|note test witness differs from retained log' <<< "$out" \
    || fail "refuses_failed_test: neither failure admission nor retained-result binding refused the forged metadata ($out)"
  gate_pass "refuses_failed_test (forged failure metadata cannot override the retained executed result)"
}

# 4. Acceptance test: planted negative — a verdict on a tree lacking the landing commit is refused
refuses_verdict_without_landing_commit() {
  local current_branch
  current_branch="$(git rev-parse --abbrev-ref HEAD)"
  git checkout -q -b side-branch "$main_commit"
  printf 'pub fn side() {}\n' >> crates/fa/src/lib.rs
  git add crates/fa/src/lib.rs
  git commit -q -m "feat: side branch work (fa-unlanded)"
  local side_sha
  side_sha="$(git rev-parse HEAD)"
  git checkout -q "$current_branch"

  local out rc=0
  out="$(bash scripts/close_bead.sh fa-unlanded --verdict "$pass_proof" --commit "$side_sha" --repository "$fixture" --reason "wrong tree" 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] || fail "refuses_verdict_without_landing_commit: accepted verdict lacking landing commit"
  grep -Fq "does not contain landing commit" <<< "$out" \
    || fail "refuses_verdict_without_landing_commit: unexpected error ($out)"
  gate_pass "refuses_verdict_without_landing_commit (verdict on tree lacking landing commit refused)"
}

# 5. Companion integration test (fa-hlnd.1 / fa-8jcr): tampered reused evidence in a split-run proof
#    is rejected by both local_proof_verify.sh and close_bead.sh.
unbound_resumed_steps_cannot_authorize_closure() {
  local split1="$base/split1"
  set +e
  FAKE_CHECK_MODE=split-1 bash scripts/local_proof.sh --output "$split1" >/dev/null 2>&1
  set -e
  local tampered_source="$base/split1-tampered"
  cp -R "$split1" "$tampered_source"
  printf 'tampered log line\n' >> "$tampered_source/steps/test-list.log"
  if bash scripts/local_proof.sh --output "$base/split2-from-tampered" --resume-from "$tampered_source" >/dev/null 2>&1; then
    fail "unbound_resumed_steps_cannot_authorize_closure: local_proof.sh admitted tampered source proof"
  fi

  local forged="$base/forged-final"
  cp -R "$pass_proof" "$forged"
  printf 'test fa_journal::retention::tests::invented ... ok\n' >> "$forged/steps/test.log"
  (
    cd "$forged" || fail "cannot enter forged proof fixture $forged"
    : > SHA256SUMS
    while IFS= read -r f; do
      sha256sum "$f" >> SHA256SUMS
    done < <(find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort)
  )
  if bash scripts/local_proof_verify.sh --repository "$fixture" "$forged" >/dev/null 2>&1; then
    fail "tampered_reused_evidence_cannot_form_a_valid_final_manifest: verifier accepted forged step log"
  fi
  if bash scripts/close_bead.sh fa-good --verdict "$forged" --repository "$fixture" --reason "forged" >/dev/null 2>&1; then
    fail "unbound_resumed_steps_cannot_authorize_closure: close_bead.sh accepted forged proof bundle"
  fi
  gate_pass "unbound_resumed_steps_cannot_authorize_closure (tampered split-run and forged step logs rejected by local_proof_verify and close_bead)"
}

# 6. Process-closure loophole protection, closure-debt metric, and 30-day regression runner
process_closure_and_regression_checks() {
  bash scripts/close_bead.sh fa-doc-only --verdict "$pass_proof" --repository "$fixture" --reason "docs landed" >/dev/null 2>&1 \
    || fail "process_closure: doc-only bead with none: block should succeed"
  git add .beads/issues.jsonl
  git commit -q -m "chore(beads): close fa-doc-only"

  if bash scripts/close_bead.sh fa-code-loophole --verdict "$pass_proof" --repository "$fixture" --reason "loophole" >/dev/null 2>&1; then
    fail "process_closure: code bead touching crates/ was allowed to use none: loophole"
  fi

  local debt_json
  debt_json="$(bash scripts/close_bead.sh --closure-debt --verdict "$pass_proof" --repository "$fixture" --json)"
  python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["closed_total"]==3 and d["verdict_cited_closures"]==2 and d["process_closures"]==1 and d["closure_debt_count"]==0 and d["zero_debt_verified"], d' "$debt_json" \
    || fail "process_closure: unexpected closure-debt report ($debt_json)"

  bash scripts/close_bead.sh --regression-check --days 30 --verdict "$pass_proof" --repository "$fixture" >/dev/null \
    || fail "regression_check: failed on healthy pass_proof"

  gate_pass "process_closure_and_regression_checks (none: loophole blocked on code commits, closure-debt=0, 30-day regression check green)"
}

# These are producer-generated synthetic proofs, not evidence that Rust ran.
# Every negative invokes the real closure command in dry-run mode and retains
# stdout/stderr plus the untouched fixture graph. Old admission must lose here.
retained_evidence_refusal() {
  local mutation="$1" label="$2" target_bead="${3:-fa-good}"
  local altered="$base/note-$mutation" original_note out rc=0
  original_note="$(git notes --ref=fa-verdict show "$main_commit")"
  cp -R "$pass_proof" "$altered"
  cp "$STUB_BEADS_JSONL" "$altered.graph-before"
  python3 -B - "$altered" "$mutation" "$main_commit" <<'PY' || fail "cannot plant $mutation"
import hashlib, json, pathlib, subprocess, sys
root, mutation, commit = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
note = subprocess.check_output(["git", "notes", "--ref=fa-verdict", "show", commit], text=True)
fields, summaries = {}, []
for line in note.splitlines():
    key, value = line.split("=", 1)
    if key == "step_verdict": summaries.append(json.loads(value))
    else: fields[key] = value
records = [json.loads(line) for line in (root / "step-verdicts.jsonl").read_text().splitlines()]
fields["proof_dir"] = str(root)
if mutation == "step-tree":
    records[0]["tree_hash"] = summaries[0]["tree_hash"] = "0" * 40
elif mutation == "before-commit":
    fields["started_utc"] = "2000-01-01T00:00:00Z"
    manifest = (root / "manifest.txt").read_text().splitlines()
    (root / "manifest.txt").write_text("\n".join("started_utc=" + fields["started_utc"]
        if line.startswith("started_utc=") else line for line in manifest) + "\n")
elif mutation == "step-before-run":
    for key in ("started", "finished"):
        records[0][key] = summaries[0][key] = "2000-01-01T00:00:00Z"
elif mutation == "outside-test":
    with (root / "steps/test-list.log").open("a") as log:
        log.write("test fa_journal::retention::tests::does_not_exist ... ok\n")
    summaries[0]["witness"]["passed_test_names"] = ["fa_journal::retention::tests::does_not_exist"]
elif mutation == "without-test":
    records = records[:1]
    summaries = summaries[:1]
    summaries[0]["witness"]["passed_test_names"] = [
        "fa_journal::retention::tests::floor_enforced", "fa_journal::retention::tests::cadence_checked"]
    (root / "check.stdout.log").write_text("PASS test-list\nALL GATES GREEN\n")
elif mutation == "missing-proof":
    fields["proof_dir"] = str(root / "not-retained")
elif mutation == "checksum-identity":
    fields["proof_sums_sha256"] = "0" * 64
elif mutation == "direct-test-name":
    fields["passed_test"] = "fa_journal::retention::tests::does_not_exist"
elif mutation == "failed-log":
    log = root / "steps/test.log"
    log.write_text(log.read_text().replace("cadence_checked ... ok", "cadence_checked ... FAILED")
        .replace("2 passed; 0 failed", "1 passed; 1 failed"))
    summaries[1]["witness"]["passed_test_names"].remove("fa_journal::retention::tests::cadence_checked")
    summaries[1]["witness"]["failed_test_names"] = ["fa_journal::retention::tests::cadence_checked"]
elif mutation != "mutated-log":
    raise ValueError(mutation)
for record, summary in zip(records, summaries):
    digest = hashlib.sha256((root / "steps" / (record["step"] + ".log")).read_bytes()).hexdigest()
    record["log_digest"] = summary["log_digest"] = summary["witness"]["log_digest"] = digest
lines = [json.dumps(record, separators=(",", ":")) for record in records]
(root / "step-verdicts.jsonl").write_text("\n".join(lines) + "\n")
tools = [line for line in (root / "tools.txt").read_text().splitlines() if not line.startswith("step_verdict=")]
(root / "tools.txt").write_text("\n".join(tools + ["step_verdict=" + line for line in lines]) + "\n")
sums = []
for path in sorted(root.rglob("*")):
    if path.is_file() and path.name != "SHA256SUMS":
        sums.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  ./" + path.relative_to(root).as_posix())
(root / "SHA256SUMS").write_text("\n".join(sums) + "\n")
if mutation != "checksum-identity":
    fields["proof_sums_sha256"] = hashlib.sha256((root / "SHA256SUMS").read_bytes()).hexdigest()
if mutation == "mutated-log":
    with (root / "steps/test.log").open("a") as log: log.write("changed byte\n")
body = "\n".join([key + "=" + value for key, value in fields.items()]
    + ["step_verdict=" + json.dumps(summary, separators=(",", ":")) for summary in summaries]) + "\n"
subprocess.run(["git", "notes", "--ref=fa-verdict", "add", "-f", "-F", "-", commit], input=body, text=True, check=True)
PY
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh "$target_bead" --verdict "$main_commit" \
    --repository "$fixture" --reason "synthetic $mutation control" \
    >"$altered.stdout" 2>"$altered.stderr"
  rc=$?
  printf '%s\n' "$original_note" | git notes --ref=fa-verdict add -f -F - "$main_commit" 2>/dev/null \
    || fail "could not restore original fixture note"
  cmp "$STUB_BEADS_JSONL" "$altered.graph-before" || fail "$label: refusal changed the fixture graph"
  if [ "$rc" -eq 0 ]; then
    gate_fail "$label: original defect admitted $mutation (logs $altered.stdout and .stderr)"
  else
    out="$(cat "$altered.stderr")"
    case "$out" in
      *local-proof-verify:*|*"failed local_proof_verify.sh"*)
        gate_pass "$label (synthetic $mutation refused exit=$rc; graph unchanged)" ;;
      *"FAILED in verdict"*)
        [ "$mutation" = failed-log ] || fail "$label: unrelated failed-test refusal ($out)"
        gate_pass "$label (retained failed test refused exit=$rc; graph unchanged)" ;;
      *) fail "$label: unrelated failure ($out)" ;;
    esac
  fi
}

refuses_note_whose_step_tree_differs_from_commit_tree() {
  retained_evidence_refusal step-tree close_bead_selftest::refuses_note_whose_step_tree_differs_from_commit_tree
}
refuses_note_started_before_its_commit() {
  retained_evidence_refusal before-commit close_bead_selftest::refuses_note_started_before_its_commit
}
refuses_test_names_reported_outside_the_test_step() {
  retained_evidence_refusal outside-test close_bead_selftest::refuses_test_names_reported_outside_the_test_step fa-missing-test
}
refuses_note_without_test_step_for_code_bead() {
  retained_evidence_refusal without-test close_bead_selftest::refuses_note_without_test_step_for_code_bead
}
refuses_bundle_with_mutated_step_log() {
  retained_evidence_refusal mutated-log close_bead_selftest::refuses_bundle_with_mutated_step_log
}
accepts_genuine_full_scope_bundle_with_scraped_test_name() {
  local relocated="$base/relocated-proof"
  cp -R "$pass_proof" "$relocated"
  bash scripts/local_proof_verify.sh --repository "$fixture" --note "$main_commit" "$relocated" \
    >"$base/relocated.stdout" 2>"$base/relocated.stderr" \
    || fail "relocated producer-generated fixture failed verification"
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-good --verdict "$note_id" \
    --repository "$fixture" --reason "scraped fixture tests" >"$base/scraped.stdout" 2>"$base/scraped.stderr" \
    || fail "producer-generated full-scope fixture could not authorize its actual test names"
  gate_pass "close_bead_selftest::accepts_genuine_full_scope_bundle_with_scraped_test_name (producer-generated synthetic fixture; no Rust execution)"
}

refuses_manifest_without_acceptance_block() {
  local out rc=0
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-no-block --manifest "$pass_proof" \
    --repository "$fixture" --reason "manifest cannot bypass acceptance" \
    >"$base/no-block.stdout" 2>"$base/no-block.stderr" || rc=$?
  if [ "$rc" -eq 0 ]; then
    gate_fail "refuses_manifest_without_acceptance_block: manifest bypassed named acceptance"
  else
    out="$(cat "$base/no-block.stderr")"
    case "$out" in
      *"lacks an"*"acceptance-tests"*) gate_pass "refuses_manifest_without_acceptance_block (manifest alias still requires named acceptance)" ;;
      *) fail "refuses_manifest_without_acceptance_block: unrelated refusal ($out)" ;;
    esac
  fi
}

large_verified_note_preserves_acceptance_and_ancestry_checks() {
  local proof="$base/large-closure-proof" proof_commit blob before after rc=0 future_commit
  proof_commit="$(git rev-parse HEAD)"
  before="$(sha256sum "$STUB_BEADS_JSONL" | awk '{print $1}')"
  FAKE_CHECK_MODE=pass FAKE_CHECK_INVENTORY_SIZE=20000 \
    bash scripts/local_proof.sh --output "$proof" --publish-note \
      >"$base/large-closure-produce.stdout" 2>"$base/large-closure-produce.stderr" \
    || fail "large closure fixture could not publish its synthetic proof"
  blob="$(git notes --ref=fa-verdict list "$proof_commit" | awk '{print $1}')"
  python3 -B - "$blob" <<'PY' || fail "large closure fixture lacks its complete inventory"
import hashlib, json, subprocess, sys
body = subprocess.check_output(['git', 'cat-file', 'blob', sys.argv[1]])
assert len(body) > 473204, len(body)
records = [json.loads(line.removeprefix('step_verdict='))
           for line in body.decode('utf-8').splitlines() if line.startswith('step_verdict=')]
witness = next(record['witness'] for record in records if record['step'] == 'test')
names = witness['passed_test_names']
expected = ['fa_journal::retention::tests::floor_enforced',
            'fa_journal::retention::tests::cadence_checked']
expected += [f'inventory::ledger_report_case_{index:05d}' for index in range(19997)]
expected += ['carried::posts_balance', 'scripts/tests/close_bead_selftest.sh::closes_with_cited_note']
assert names == expected and len(set(names)) == 20001
assert witness['passed_tests'] == 20000
print(f'large-closure bytes={len(body)} sha256={hashlib.sha256(body).hexdigest()} inventory={len(names)} synthetic=true')
PY
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-good --verdict "$blob" \
    --commit "$main_commit" --repository "$fixture" --reason "large synthetic inventory" \
    >"$base/large-closure.stdout" 2>"$base/large-closure.stderr" \
    || fail "large verified inventory could not authorize its actual acceptance tests"
  grep -Fq 'CLOSE_BEAD_VERIFIED bead=fa-good' "$base/large-closure.stdout" \
    || fail "large closure positive did not reach the dry-run authorization boundary"

  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-missing-test --verdict "$blob" \
    --commit "$main_commit" --repository "$fixture" --reason "missing large-inventory member" \
    >"$base/large-missing.stdout" 2>"$base/large-missing.stderr" || rc=$?
  [ "$rc" -ne 0 ] || fail "large inventory authorized a test that did not execute"
  grep -Fq 'missing from verdict' "$base/large-missing.stderr" \
    || fail "large missing-test control failed outside the inventory boundary"

  printf '// Work committed after the synthetic proof.\n' >> crates/fa/src/lib.rs
  git add crates/fa/src/lib.rs
  git commit -q -m "test: later fixture source must not inherit earlier proof"
  future_commit="$(git rev-parse HEAD)"
  rc=0
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-good --verdict "$blob" \
    --commit "$future_commit" --repository "$fixture" --reason "future landing" \
    >"$base/large-ancestry.stdout" 2>"$base/large-ancestry.stderr" || rc=$?
  [ "$rc" -ne 0 ] || fail "large inventory authorized a landing outside its source ancestry"
  grep -Fq 'does not contain landing commit' "$base/large-ancestry.stderr" \
    || fail "large ancestry control failed outside the source-commit boundary"
  after="$(sha256sum "$STUB_BEADS_JSONL" | awk '{print $1}')"
  [ "$before" = "$after" ] || fail "large closure dry-run changed fixture Beads"
  gate_pass "close_bead_selftest::large_verified_note_preserves_acceptance_and_ancestry_checks (producer-generated synthetic proof; missing tests and future landing refused; no Rust execution or real Beads mutation)"
}

large_decision_json_streams_without_argv_limit() {
  local blob before after backup="$base/issues.before-huge.jsonl"
  blob="$(git notes --ref=fa-verdict list "$(git log -n 1 --format='%H' HEAD~1)" | awk '{print $1}')"
  cp "$STUB_BEADS_JSONL" "$backup"
  before="$(sha256sum "$STUB_BEADS_JSONL" | awk '{print $1}')"
  python3 - "$STUB_BEADS_JSONL" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
many = "\n".join(f"inventory::ledger_report_case_{i:05d}" for i in range(5000))
rows.append({
    "id": "fa-huge-decision",
    "status": "in_progress",
    "description": f"5000 acceptance items (>200 KiB decision_json).\n\n```acceptance-tests\n{many}\n```\n",
})
path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
PY
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-huge-decision --verdict "$blob" \
    --commit "$main_commit" --repository "$fixture" --reason "streamed decision json" \
    >"$base/huge-decision.stdout" 2>"$base/huge-decision.stderr" \
    || fail "large_decision_json_streams_without_argv_limit: failed ($(cat "$base/huge-decision.stderr"))"
  cp "$backup" "$STUB_BEADS_JSONL"
  after="$(sha256sum "$STUB_BEADS_JSONL" | awk '{print $1}')"
  [ "$before" = "$after" ] || fail "large_decision_json_streams_without_argv_limit: fixture Beads not restored"
  grep -Fq 'CLOSE_BEAD_VERIFIED bead=fa-huge-decision' "$base/huge-decision.stdout" \
    || fail "large_decision_json_streams_without_argv_limit: missing CLOSE_BEAD_VERIFIED"
  if grep -Fq 'Argument list too long' "$base/huge-decision.stderr"; then
    fail "large_decision_json_streams_without_argv_limit: hit argv E2BIG"
  fi
  gate_pass "close_bead_selftest::large_decision_json_streams_without_argv_limit (5000-test ~250 KiB decision_json streamed over stdin without argv limit)"
}

ancestry_grep_does_not_match_child_or_regex_sibling_ids() {
  local rc=0 sibling_proof="$base/sibling-proof"
  python3 - "$STUB_BEADS_JSONL" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
rows.append({
    "id": "fa-0hs4.1",
    "status": "in_progress",
    "description": "Anchored ancestry check.\n\n```acceptance-tests\nfa-journal::retention::tests::floor_enforced\n```\n",
})
path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
PY
  git add .beads/issues.jsonl
  git commit -q -m "fix: sibling and regex lookalikes (fa-0hs4.19, fa-0hs4.1.2, fa-0hs4X1, sub-fa-0hs4.1)"
  FAKE_CHECK_MODE=pass bash scripts/local_proof.sh --output "$sibling_proof" >/dev/null
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-0hs4.1 --verdict "$sibling_proof" \
    --repository "$fixture" --reason "must not match sibling ids" \
    >"$base/ancestry-sibling.stdout" 2>"$base/ancestry-sibling.stderr" || rc=$?
  [ "$rc" -ne 0 ] || fail "ancestry_grep_does_not_match_child_or_regex_sibling_ids: matched fa-0hs4.19 / fa-0hs4X1 for fa-0hs4.1"
  grep -Fq 'no commit mentioning fa-0hs4.1 is reachable' "$base/ancestry-sibling.stderr" \
    || fail "ancestry_grep_does_not_match_child_or_regex_sibling_ids: unexpected error ($(cat "$base/ancestry-sibling.stderr"))"

  git commit -q --allow-empty -m "fix: exact token with trailing period Fixes fa-0hs4.1."
  local exact_proof="$base/exact-ancestry-proof"
  FAKE_CHECK_MODE=pass bash scripts/local_proof.sh --output "$exact_proof" >/dev/null
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-0hs4.1 --verdict "$exact_proof" \
    --repository "$fixture" --reason "exact token matches" \
    >"$base/ancestry-exact.stdout" 2>"$base/ancestry-exact.stderr" \
    || fail "ancestry_grep_does_not_match_child_or_regex_sibling_ids: exact fa-0hs4.1. did not match ($(cat "$base/ancestry-exact.stderr"))"
  gate_pass "close_bead_selftest::ancestry_grep_does_not_match_child_or_regex_sibling_ids (fa-0hs4.19, fa-0hs4.1.2, fa-0hs4X1, sub-fa-0hs4.1 rejected; exact fa-0hs4.1. admitted)"
}

inventory_match_rejects_same_suffix_in_wrong_crate() {
  local pkg_proof="$base/pkg-qualified-proof" rc=0
  cat > "$fixture/scripts/check.sh" <<'CHECK_PKG'
#!/usr/bin/env bash
# CANONICAL_STEPS: test-list, test
set -eu
tree_hash="$(git rev-parse 'HEAD^{tree}')"
toolchain="$(rustc --version 2>/dev/null || echo 'rustc 1.100.0-nightly')"
log_dir="$CHECK_LOG_DIR"
manifest="$CHECK_STEP_MANIFEST"
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mkdir -p "$log_dir"
printf '  tests::shared_suffix: test\nRemote command finished: exit=0\n[RCH] remote hz2 (1s)\n' > "$log_dir/test-list.log"
cat > "$log_dir/test.log" <<'EOF'
==== test job fa-policy.lib: cargo test -p fa-policy --lib (exit 0)
     Running unittests src/lib.rs (target/debug/deps/fa_policy-0123456789abcdef)

running 1 test
test tests::shared_suffix ... ok

test result: ok. 1 passed; 0 failed; 0 ignored
Remote command finished: exit=0
[RCH] remote hz2 (1s)
EOF
d_list="$(sha256sum "$log_dir/test-list.log" | awk '{print $1}')"
d_test="$(sha256sum "$log_dir/test.log" | awk '{print $1}')"
{
  printf '{"step":"test-list","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_list"
  printf '{"step":"test","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_test"
} > "$manifest"
printf 'PASS test-list\nPASS test\nALL GATES GREEN\n'
CHECK_PKG
  chmod +x "$fixture/scripts/check.sh"
  python3 - "$STUB_BEADS_JSONL" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
rows = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
rows.extend([
    {
        "id": "fa-right-crate",
        "status": "in_progress",
        "description": "Right crate.\n\n```acceptance-tests\nfa-policy::tests::shared_suffix\n```\n",
    },
    {
        "id": "fa-wrong-crate",
        "status": "in_progress",
        "description": "Wrong crate.\n\n```acceptance-tests\nfa-journal::tests::shared_suffix\n```\n",
    },
])
path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
PY
  git add scripts/check.sh .beads/issues.jsonl
  git commit -q -m "test: package-qualified fixture (fa-right-crate, fa-wrong-crate)"
  bash scripts/local_proof.sh --output "$pkg_proof" >/dev/null
  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-wrong-crate --verdict "$pkg_proof" \
    --repository "$fixture" --reason "wrong crate must fail" \
    >"$base/wrong-crate.stdout" 2>"$base/wrong-crate.stderr" || rc=$?
  [ "$rc" -ne 0 ] || fail "inventory_match_rejects_same_suffix_in_wrong_crate: fa-policy::tests::shared_suffix satisfied fa-journal::tests::shared_suffix"
  grep -Fq 'missing from verdict' "$base/wrong-crate.stderr" \
    || fail "inventory_match_rejects_same_suffix_in_wrong_crate: unexpected error ($(cat "$base/wrong-crate.stderr"))"

  FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-right-crate --verdict "$pkg_proof" \
    --repository "$fixture" --reason "right crate must pass" \
    >"$base/right-crate.stdout" 2>"$base/right-crate.stderr" \
    || fail "inventory_match_rejects_same_suffix_in_wrong_crate: fa-policy::tests::shared_suffix rejected ($(cat "$base/right-crate.stderr"))"
  gate_pass "close_bead_selftest::inventory_match_rejects_same_suffix_in_wrong_crate (fa-policy::tests::shared_suffix admits fa-policy and refuses fa-journal)"
}

# ---------------------------------------------------------------------------
# fa-r8zg.30 acceptance tests: shared parser, python runner receipts,
# anti-forgery, readiness resolution, and verdict yield without closing.
# ---------------------------------------------------------------------------

closer_and_audit_share_one_acceptance_parser() {
  python3 -B - "$source_root" "$base" <<'PY' || fail "closer_and_audit_share_one_acceptance_parser failed"
import json
import pathlib
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
base = pathlib.Path(sys.argv[2])
sys.path.insert(0, str(root / "scripts"))
import acceptance_tests as at
import release_work_graph as rwg

# Confirm no duplicate parser remains in close_bead.sh, stale_claims.sh, or release_work_graph.py.
for rel in ("scripts/close_bead.sh", "scripts/stale_claims.sh"):
    src = (root / rel).read_text(encoding="utf-8")
    assert "def parse_acceptance_block" not in src, f"duplicate parser still in {rel}"
rwg_src = (root / "scripts/release_work_graph.py").read_text(encoding="utf-8")
assert "from acceptance_tests import" in rwg_src, "release_work_graph.py must import shared parser"

cases = [
    ("qualified", "Desc\n\n```acceptance-tests\nfa-journal::foo::bar\n```\n", "tests"),
    ("unqualified", "Desc\n\n```acceptance-tests\nbare_test_name\n```\n", "invalid"),
    ("duplicate", "Desc\n\n```acceptance-tests\nfa::a\nfa::a\n```\n", "invalid"),
    ("comment_only", "Desc\n\n```acceptance-tests\n# comment\n\n```\n", "invalid"),
    ("none_valid", "Desc\n\n```acceptance-tests\nnone: pure doc update\n```\n", "none"),
    ("mixed_none", "Desc\n\n```acceptance-tests\nnone: doc\nfa::a\n```\n", "invalid"),
    ("unclosed", "Desc\n\n```acceptance-tests\nfa::a\n", "invalid"),
    ("missing", "No fence here.\n", "missing"),
]

audit_repo = base / "parser-parity-repo"
(audit_repo / ".beads").mkdir(parents=True, exist_ok=True)
rows = []
for name, desc, expected in cases:
    md = base / "blocks" / f"parity_{name}.md"
    md.write_text(desc, encoding="utf-8")
    k_shared, _ = at.parse_acceptance_block_safe(desc)
    k_rwg, _ = rwg.parse_acceptance_block(desc)
    k_rwg_norm = "invalid" if k_rwg == "malformed" else k_rwg
    assert k_shared == expected, f"{name}: shared={k_shared} != {expected}"
    assert k_rwg_norm == expected, f"{name}: rwg={k_rwg_norm} != {expected}"
    cp = subprocess.run(
        ["bash", str(root / "scripts/close_bead.sh"), "--parse-block", str(md), "--repository", str(root)],
        capture_output=True, text=True,
    )
    if expected == "invalid":
        assert cp.returncode != 0, f"{name}: close_bead accepted invalid block"
    else:
        assert cp.returncode == 0, f"{name}: close_bead rejected valid block ({cp.stderr})"
        assert json.loads(cp.stdout)["kind"] == expected
    rows.append({"id": f"fa-par-{name}", "status": "open", "title": name, "description": desc})

(audit_repo / ".beads/issues.jsonl").write_text(
    "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8"
)
sp = subprocess.run(
    ["bash", str(root / "scripts/stale_claims.sh"), "--repository", str(audit_repo), "--check-acceptance-blocks", "--json"],
    capture_output=True, text=True,
)
payload = json.loads(sp.stdout)
invalid_ids = {x["id"] for x in payload["invalid_acceptance"]}
missing_ids = {x["id"] for x in payload["missing_acceptance"]}
expected_invalid = {f"fa-par-{n}" for n, _, e in cases if e == "invalid"}
expected_missing = {f"fa-par-{n}" for n, _, e in cases if e == "missing"}
assert invalid_ids == expected_invalid, f"stale_claims invalid={invalid_ids} != {expected_invalid}"
assert missing_ids == expected_missing, f"stale_claims missing={missing_ids} != {expected_missing}"
PY
  gate_pass "close_bead_selftest::closer_and_audit_share_one_acceptance_parser (shared parser verified across close_bead, stale_claims, and release_work_graph)"
}

python_runner_and_forgery_controls() {
  local py_repo="$base/py-runner-repo"
  local py_proof="$base/py-runner-proof"
  mkdir -p "$py_repo/scripts/lib" "$py_repo/scripts/tests" "$py_repo/.beads" \
    "$py_repo/tools/case-fetch" "$py_repo/tools/dashboard/tests" \
    "$py_repo/tools/public-data/tests" "$py_repo/crates/fa-journal/src"
  cp "$source_root/scripts/close_bead.sh" "$py_repo/scripts/close_bead.sh"
  cp "$source_root/scripts/acceptance_tests.py" "$py_repo/scripts/acceptance_tests.py"
  cp "$source_root/scripts/python_tests.py" "$py_repo/scripts/python_tests.py"
  cp "$source_root/scripts/local_proof.sh" "$py_repo/scripts/local_proof.sh"
  cp "$source_root/scripts/local_proof_verify.sh" "$py_repo/scripts/local_proof_verify.sh"
  cp "$source_root/scripts/lib/gate_verdict.sh" "$py_repo/scripts/lib/gate_verdict.sh"
  chmod +x "$py_repo/scripts/"*.sh

  cat > "$py_repo/crates/fa-journal/Cargo.toml" <<'TOML'
[package]
name = "fa-journal"
version = "0.0.1"
TOML
  printf 'pub fn ok() {}\n' > "$py_repo/crates/fa-journal/src/lib.rs"

  local idx=0
  for d in tools/case-fetch tools/dashboard/tests tools/public-data tools/public-data/tests; do
    cat > "$py_repo/$d/test_stub_${idx}.py" <<'PYT'
import unittest
class StubTest(unittest.TestCase):
    def test_ok(self):
        pass
PYT
    idx=$((idx + 1))
  done
  cat > "$py_repo/scripts/tests/test_plaintext_oracle.py" <<'PYT'
import unittest
class ExactControlsTests(unittest.TestCase):
    def test_control(self):
        pass
PYT
  cat > "$py_repo/scripts/tests/test_xbrl_fasb_oracle.py" <<'PYT'
import unittest
class XbrlTests(unittest.TestCase):
    def test_ok(self):
        pass
PYT
  cat > "$py_repo/scripts/tests/test_demo_outcomes.py" <<'PYT'
import os
import sys
import unittest

class DemoOutcomes(unittest.TestCase):
    def test_passed_case(self):
        # Attempt to forge PASS lines for another Python case and for a Rust crate.
        print("PASS demo_outcomes::forged_case")
        sys.stdout.write("PASS fa_journal::forged_rust_test\n")
        os.write(1, b"PASS demo_outcomes::forged_fd1\n")

    def test_skipped_case(self):
        self.skipTest("optional fixture absent")
PYT

  cat > "$py_repo/scripts/check.sh" <<'PYCHECK'
#!/usr/bin/env bash
# CANONICAL_STEPS: public-ledger-unit, test-list, test
set -eu
tree_hash="$(git rev-parse 'HEAD^{tree}')"
toolchain="$(rustc --version 2>/dev/null || echo 'rustc 1.100.0-nightly')"
log_dir="$CHECK_LOG_DIR"
manifest="$CHECK_STEP_MANIFEST"
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mkdir -p "$log_dir"
: > "$manifest"

python3 -B scripts/python_tests.py --jobs 1 > "$log_dir/public-ledger-unit.log" 2>&1
# Also plant a raw column-0 forged Rust crate line to prove the closer
# rejects Rust crate names offered by the Python step.
printf 'PASS fa-journal::rust_offered_by_python\n' >> "$log_dir/public-ledger-unit.log"
d_py="$(sha256sum "$log_dir/public-ledger-unit.log" | awk '{print $1}')"

printf '  fa_journal::demo_rust_case: test\nRemote command finished: exit=0\n[RCH] remote hz2 (1s)\n' > "$log_dir/test-list.log"
cat > "$log_dir/test.log" <<'EOF'
test fa_journal::demo_rust_case ... ok
test result: ok. 1 passed; 0 failed; 0 ignored
Remote command finished: exit=0
[RCH] remote hz2 (1s)
EOF
d_list="$(sha256sum "$log_dir/test-list.log" | awk '{print $1}')"
d_test="$(sha256sum "$log_dir/test.log" | awk '{print $1}')"
{
  printf '{"step":"public-ledger-unit","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"local","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_py"
  printf '{"step":"test-list","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_list"
  printf '{"step":"test","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_test"
} > "$manifest"
printf 'PASS public-ledger-unit\nPASS test-list\nPASS test\nALL GATES GREEN\n'
PYCHECK
  chmod +x "$py_repo/scripts/check.sh"

  python3 -B - "$py_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-py-pass", "status": "in_progress", "description": "Passed python.\n\n```acceptance-tests\ndemo_outcomes::passed_case\n```\n"},
    {"id": "fa-py-pass-file", "status": "in_progress", "description": "Passed python filename.\n\n```acceptance-tests\ntest_demo_outcomes.py::test_passed_case\n```\n"},
    {"id": "fa-py-skip", "status": "in_progress", "description": "Skipped python.\n\n```acceptance-tests\ndemo_outcomes::skipped_case\n```\n"},
    {"id": "fa-py-fail", "status": "in_progress", "description": "Failed python.\n\n```acceptance-tests\ndemo_outcomes::failed_case\n```\n"},
    {"id": "fa-py-forged-print", "status": "in_progress", "description": "Forged stdout.\n\n```acceptance-tests\ndemo_outcomes::forged_case\n```\n"},
    {"id": "fa-py-forged-fd1", "status": "in_progress", "description": "Forged fd1.\n\n```acceptance-tests\ndemo_outcomes::forged_fd1\n```\n"},
    {"id": "fa-py-forged-rust", "status": "in_progress", "description": "Rust offered by python.\n\n```acceptance-tests\nfa-journal::rust_offered_by_python\n```\n"},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY

  (
    cd "$py_repo" || exit 1
    git init -q -b main
    git config user.name "Test Agent"
    git config user.email "test@example.com"
    git add -A
    git commit -q -m "feat: python outcomes (fa-py-pass, fa-py-pass-file, fa-py-skip, fa-py-fail, fa-py-forged-print, fa-py-forged-fd1, fa-py-forged-rust)"
    bash scripts/local_proof.sh --output "$py_proof" >/dev/null
  ) || fail "python_runner_and_forgery_controls: failed to build synthetic proof"

  # 1. Passing Python case from python_tests.py closes its bead (both stem::case and test_stem.py::test_case).
  STUB_BEADS_JSONL="$py_repo/.beads/issues.jsonl" \
    bash "$py_repo/scripts/close_bead.sh" fa-py-pass --verdict "$py_proof" --repository "$py_repo" --reason "python runner passed" \
    >/dev/null 2>&1 || fail "python_case_from_the_runner_closes_its_bead: fa-py-pass refused"
  STUB_BEADS_JSONL="$py_repo/.beads/issues.jsonl" \
    bash "$py_repo/scripts/close_bead.sh" fa-py-pass-file --verdict "$py_proof" --repository "$py_repo" --reason "python filename passed" \
    >/dev/null 2>&1 || fail "python_case_from_the_runner_closes_its_bead: fa-py-pass-file refused"
  gate_pass "close_bead_selftest::python_case_from_the_runner_closes_its_bead (python_tests.py PASS closes stem::case and file::test_case)"

  # 2. Skipped or failed Python case is refused.
  local rc=0
  STUB_BEADS_JSONL="$py_repo/.beads/issues.jsonl" \
    bash "$py_repo/scripts/close_bead.sh" fa-py-skip --verdict "$py_proof" --repository "$py_repo" --reason "should refuse skip" \
    >/dev/null 2>&1 || rc=$?
  [ "$rc" -ne 0 ] || fail "skipped_or_failed_python_case_is_refused: accepted SKIP case"

  # Run real python_tests.py with an actually failing test method and verify:
  # (a) runner emits FAIL demo_outcomes::failed_case and exits 1,
  # (b) close_bead.sh refuses fa-py-fail against the resulting proof.
  cat >> "$py_repo/scripts/tests/test_demo_outcomes.py" <<'PYFAIL'

    def test_failed_case(self):
        self.fail("planted python failure")
PYFAIL
  local py_fail_out="$base/py-fail-runner.out"
  rc=0
  (cd "$py_repo" && python3 -B scripts/python_tests.py --jobs 1 > "$py_fail_out" 2>&1) || rc=$?
  [ "$rc" -eq 1 ] || fail "skipped_or_failed_python_case_is_refused: python_tests.py exited $rc on failing test"
  grep -qx 'FAIL demo_outcomes::failed_case' "$py_fail_out" \
    || fail "skipped_or_failed_python_case_is_refused: missing FAIL line in python_tests.py output"
  if grep -qx 'PASS demo_outcomes::failed_case' "$py_fail_out"; then
    fail "skipped_or_failed_python_case_is_refused: failed test emitted PASS"
  fi
  local py_fail_proof="$base/py-fail-proof"
  cp -R "$py_proof" "$py_fail_proof"
  cp "$py_fail_out" "$py_fail_proof/steps/public-ledger-unit.log"
  rc=0
  STUB_BEADS_JSONL="$py_repo/.beads/issues.jsonl" \
    bash "$py_repo/scripts/close_bead.sh" fa-py-fail --verdict "$py_fail_proof" --repository "$py_repo" --reason "should refuse fail" \
    >/dev/null 2>&1 || rc=$?
  [ "$rc" -ne 0 ] || fail "skipped_or_failed_python_case_is_refused: accepted FAIL case"
  gate_pass "close_bead_selftest::skipped_or_failed_python_case_is_refused (SKIP and FAIL python outcomes refused)"

  # 3. Forged PASS lines (print, os.write fd1, and Rust crate offered by python step) are all refused.
  for forged_bid in fa-py-forged-print fa-py-forged-fd1 fa-py-forged-rust; do
    rc=0
    STUB_BEADS_JSONL="$py_repo/.beads/issues.jsonl" \
      bash "$py_repo/scripts/close_bead.sh" "$forged_bid" --verdict "$py_proof" --repository "$py_repo" --reason "should refuse forged" \
      >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || fail "forged_pass_line_in_test_output_is_refused: accepted $forged_bid"
  done
  gate_pass "close_bead_selftest::forged_pass_line_in_test_output_is_refused (stdout print, fd1 os.write, and Rust name from Python step all refused)"
}

readiness_and_verdict_yield_controls() {
  local rd_repo="$base/readiness-repo"
  local rd_proof="$base/readiness-proof"
  mkdir -p "$rd_repo/scripts/lib" "$rd_repo/scripts/tests" "$rd_repo/.beads" \
    "$rd_repo/crates/fa-alpha/src" "$rd_repo/crates/fa-beta/src"
  cp "$source_root/scripts/close_bead.sh" "$rd_repo/scripts/close_bead.sh"
  cp "$source_root/scripts/acceptance_tests.py" "$rd_repo/scripts/acceptance_tests.py"
  cp "$source_root/scripts/local_proof.sh" "$rd_repo/scripts/local_proof.sh"
  cp "$source_root/scripts/local_proof_verify.sh" "$rd_repo/scripts/local_proof_verify.sh"
  cp "$source_root/scripts/lib/gate_verdict.sh" "$rd_repo/scripts/lib/gate_verdict.sh"
  chmod +x "$rd_repo/scripts/"*.sh

  cat > "$rd_repo/crates/fa-alpha/Cargo.toml" <<'TOML'
[package]
name = "fa-alpha"
version = "0.0.1"
TOML
  cat > "$rd_repo/crates/fa-alpha/src/lib.rs" <<'RS'
#[test]
fn unique_alpha_law() {}
#[test]
fn shared_fn_name() {}
#[test]
#[ignore = "slow soak"]
fn slow_ignored_law() {}
#[ignore]
#[test]
fn ignore_first_law() {}
RS
  cat > "$rd_repo/crates/fa-beta/Cargo.toml" <<'TOML'
[package]
name = "fa-beta"
version = "0.0.1"
TOML
  cat > "$rd_repo/crates/fa-beta/src/lib.rs" <<'RS'
#[test]
fn shared_fn_name() {}
RS
  cat > "$rd_repo/scripts/tests/test_ready_py.py" <<'PYT'
import unittest
class ReadyPy(unittest.TestCase):
    def test_sample(self):
        pass
PYT
  cat > "$rd_repo/scripts/check.sh" <<'RDCHECK'
#!/usr/bin/env bash
# CANONICAL_STEPS: public-ledger-unit, test-list, test
set -eu
tree_hash="$(git rev-parse 'HEAD^{tree}')"
toolchain="$(rustc --version 2>/dev/null || echo 'rustc 1.100.0-nightly')"
log_dir="$CHECK_LOG_DIR"
manifest="$CHECK_STEP_MANIFEST"
stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mkdir -p "$log_dir"
: > "$manifest"
printf 'PASS ready_py::sample\n' > "$log_dir/public-ledger-unit.log"
d_py="$(sha256sum "$log_dir/public-ledger-unit.log" | awk '{print $1}')"
cat > "$log_dir/test-list.log" <<'EOF'
==== test job 1: cargo test -p fa-alpha
  unique_alpha_law: test
  shared_fn_name: test
  slow_ignored_law: test
  ignore_first_law: test
==== test job 2: cargo test -p fa-beta
  shared_fn_name: test
Remote command finished: exit=0
[RCH] remote hz2 (1s)
EOF
cat > "$log_dir/test.log" <<'EOF'
==== test job 1: cargo test -p fa-alpha
test unique_alpha_law ... ok
test shared_fn_name ... ok
test slow_ignored_law ... ignored
test ignore_first_law ... ignored
test result: ok. 2 passed; 0 failed; 2 ignored
==== test job 2: cargo test -p fa-beta
test shared_fn_name ... ok
test result: ok. 1 passed; 0 failed; 0 ignored
Remote command finished: exit=0
[RCH] remote hz2 (1s)
EOF
d_list="$(sha256sum "$log_dir/test-list.log" | awk '{print $1}')"
d_test="$(sha256sum "$log_dir/test.log" | awk '{print $1}')"
{
  printf '{"step":"public-ledger-unit","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"local","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_py"
  printf '{"step":"test-list","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_list"
  printf '{"step":"test","status":"PASS","tree_hash":"%s","toolchain":"%s","worker":"hz2","started":"%s","finished":"%s","duration_secs":0,"log_digest":"%s"}\n' \
    "$tree_hash" "$toolchain" "$stamp" "$stamp" "$d_test"
} > "$manifest"
printf 'PASS public-ledger-unit\nPASS test-list\nPASS test\nALL GATES GREEN\n'
RDCHECK
  chmod +x "$rd_repo/scripts/check.sh"

  python3 -B - "$rd_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-rd-closable", "status": "in_progress", "description": "Closable.\n\n```acceptance-tests\nfa-alpha::unique_alpha_law\nready_py::sample\n```\n"},
    {"id": "fa-rd-refused", "status": "in_progress", "description": "Refused.\n\n```acceptance-tests\nbare_invalid_name\n```\n"},
    {"id": "fa-rd-unresolved", "status": "in_progress", "description": "Wrong crate.\n\n```acceptance-tests\nfa-beta::unique_alpha_law\n```\n"},
    {"id": "fa-rd-ambiguous", "status": "in_progress", "description": "Ambiguous.\n\n```acceptance-tests\nfa-missing::shared_fn_name\n```\n"},
    {"id": "fa-rd-ignored", "status": "in_progress", "description": "Ignored.\n\n```acceptance-tests\nfa-alpha::slow_ignored_law\nfa-alpha::ignore_first_law\n```\n"},
    {"id": "fa-rd-noblock", "status": "open", "description": "No block.\n"},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY

  (
    cd "$rd_repo" || exit 1
    git init -q -b main
    git config user.name "Test Agent"
    git config user.email "test@example.com"
    git add -A
    git commit -q -m "feat: readiness fixture (fa-rd-closable, fa-rd-refused, fa-rd-unresolved, fa-rd-ambiguous)"
    bash scripts/local_proof.sh --output "$rd_proof" >/dev/null
  ) || fail "readiness_and_verdict_yield_controls: failed to build fixture proof"

  local before_sha after_sha rd_src_json rd_src_human rd_list_json rd_verdict_json
  before_sha="$(sha256sum "$rd_repo/.beads/issues.jsonl" | awk '{print $1}')"
  rd_src_json="$(bash "$rd_repo/scripts/close_bead.sh" --readiness --repository "$rd_repo" --json)"
  rd_src_human="$(bash "$rd_repo/scripts/close_bead.sh" --readiness --repository "$rd_repo")"
  rd_list_json="$(bash "$rd_repo/scripts/close_bead.sh" --readiness --test-list "$rd_proof/steps/test-list.log" --repository "$rd_repo" --json)"
  rd_verdict_json="$(bash "$rd_repo/scripts/close_bead.sh" --readiness --verdict "$rd_proof" --repository "$rd_repo" --json)"
  after_sha="$(sha256sum "$rd_repo/.beads/issues.jsonl" | awk '{print $1}')"

  [ "$before_sha" = "$after_sha" ] || fail "readiness_with_a_verdict_lists_closable_beads_and_closes_none: mutated issues.jsonl"

  python3 -B - "$rd_src_json" "$rd_list_json" "$rd_verdict_json" "$rd_src_human" <<'PY' || fail "readiness_and_verdict_yield_controls assertions failed"
import json, sys
src = json.loads(sys.argv[1])
lst = json.loads(sys.argv[2])
vrd = json.loads(sys.argv[3])
human = sys.argv[4]

assert src["rust_inventory_source"] == "source"
assert lst["rust_inventory_source"] == "test_list"
by_id = {b["id"]: b for b in src["beads"]}
assert by_id["fa-rd-closable"]["category"] == "closable"
assert by_id["fa-rd-closable"]["names"][0]["resolution"] == "source_only"
assert by_id["fa-rd-refused"]["category"] == "block_refused"
assert by_id["fa-rd-unresolved"]["category"] == "name_unresolved"
assert by_id["fa-rd-unresolved"]["names"][0]["suggestion"] == "fa-alpha::unique_alpha_law"
assert by_id["fa-rd-ambiguous"]["category"] == "ambiguous_name"
assert len(by_id["fa-rd-ambiguous"]["names"][0]["candidates"]) == 2
assert by_id["fa-rd-ignored"]["category"] == "ignored_test"
assert src["counts"]["ignored_test"] == 1
assert all(n["resolution"] == "ignored" and n["reason"] == "never runs in a counted step" for n in by_id["fa-rd-ignored"]["names"])
assert "ignored_test=1" in human and "never runs in a counted step" in human
assert by_id["fa-rd-noblock"]["category"] == "no_block"

by_id_list = {b["id"]: b for b in lst["beads"]}
assert by_id_list["fa-rd-closable"]["names"][0]["resolution"] == "resolved"
assert by_id_list["fa-rd-ignored"]["category"] == "ignored_test"
assert all(n["resolution"] == "ignored" and n["reason"] == "never runs in a counted step" for n in by_id_list["fa-rd-ignored"]["names"])

yield_ids = [x["id"] for x in vrd["closable_with_verdict"]]
assert yield_ids == ["fa-rd-closable"], f"unexpected yield: {yield_ids}"
assert "close_bead.sh fa-rd-closable --verdict" in vrd["closable_with_verdict"][0]["close_command"]
PY
  gate_pass "close_bead_selftest::readiness_reports_refused_unresolved_and_ambiguous_names (source and test-list modes verified with suggestions and candidates)"

  # Now actually close the closable bead via close_bead.sh + stub-br and confirm status transitions to closed.
  STUB_BEADS_JSONL="$rd_repo/.beads/issues.jsonl" \
    bash "$rd_repo/scripts/close_bead.sh" fa-rd-closable --verdict "$rd_proof" --repository "$rd_repo" --reason "readiness E2E close" \
    >/dev/null 2>&1 || fail "readiness_with_a_verdict_lists_closable_beads_and_closes_none: closing fa-rd-closable failed"
  python3 -B - "$rd_repo/.beads/issues.jsonl" <<'PY' || fail "fa-rd-closable did not close"
import json, pathlib, sys
rows = {json.loads(l)["id"]: json.loads(l) for l in pathlib.Path(sys.argv[1]).read_text().splitlines() if l.strip()}
assert rows["fa-rd-closable"]["status"] == "closed"
assert rows["fa-rd-unresolved"]["status"] == "in_progress"
PY
  gate_pass "close_bead_selftest::readiness_with_a_verdict_lists_closable_beads_and_closes_none (verdict yield prints exact command, mutates nothing, real close succeeds)"
}

readiness_gate_controls() {
  local g_repo="$base/readiness-gate-repo"
  mkdir -p "$g_repo/scripts/lib" "$g_repo/scripts/tests" "$g_repo/.beads" \
    "$g_repo/crates/fa-alpha/src" "$g_repo/crates/fa-beta/src"
  cp "$source_root/scripts/close_bead.sh" "$g_repo/scripts/close_bead.sh"
  cp "$source_root/scripts/acceptance_tests.py" "$g_repo/scripts/acceptance_tests.py"
  cp "$source_root/scripts/lib/gate_verdict.sh" "$g_repo/scripts/lib/gate_verdict.sh"
  chmod +x "$g_repo/scripts/"*.sh

  cat > "$g_repo/crates/fa-alpha/Cargo.toml" <<'TOML'
[package]
name = "fa-alpha"
version = "0.0.1"
TOML
  cat > "$g_repo/crates/fa-alpha/src/lib.rs" <<'RS'
#[test]
fn shared_gate_fn() {}
RS
  cat > "$g_repo/crates/fa-beta/Cargo.toml" <<'TOML'
[package]
name = "fa-beta"
version = "0.0.1"
TOML
  cat > "$g_repo/crates/fa-beta/src/lib.rs" <<'RS'
#[test]
fn shared_gate_fn() {}
RS
  cat > "$g_repo/scripts/tests/test_gate_py.py" <<'PYT'
import unittest
class GatePy(unittest.TestCase):
    def test_existing_case(self):
        pass
PYT

  # Case 1: clean closure with an open bead naming a genuinely unwritten future
  # Python test -> gate PASS (exit 0) and transparently listed in open_future_scripts.
  python3 -B - "$g_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\ngate_py::existing_case\ngate_py::future_unwritten_release_case\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  local out rc=0
  out="$(bash "$g_repo/scripts/close_bead.sh" --readiness --gate --repository "$g_repo" --json)" || rc=$?
  [ "$rc" -eq 0 ] || fail "readiness_gate_controls: open future test unexpectedly failed gate (rc=$rc)"
  python3 -B - "$out" <<'PY' || fail "readiness_gate_controls: open_future_scripts missing"
import json, sys
d = json.loads(sys.argv[1])
assert d["gate_passed"] is True
assert len(d["open_future_scripts"]) == 1
assert d["open_future_scripts"][0]["name"] == "gate_py::future_unwritten_release_case"
PY

  # Case 2: open bead with misspelled Python prefix (target exists under gate_py) -> FAIL (exit 1).
  python3 -B - "$g_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\nwrong_stem::existing_case\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  rc=0
  out="$(bash "$g_repo/scripts/close_bead.sh" --readiness --gate --repository "$g_repo" --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "readiness_gate_controls: misspelled open python test did not fail gate (rc=$rc)"

  # Case 3: in_progress bead naming nonexistent Python test -> FAIL (exit 1).
  python3 -B - "$g_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "in_progress", "description": "Root.\n\n```acceptance-tests\ngate_py::nonexistent_in_progress_case\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  rc=0
  out="$(bash "$g_repo/scripts/close_bead.sh" --readiness --gate --repository "$g_repo" --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "readiness_gate_controls: in_progress nonexistent python test did not fail gate (rc=$rc)"

  # Case 4: ambiguous Rust name in closure -> FAIL (exit 1).
  python3 -B - "$g_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\nfa-missing::shared_gate_fn\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  rc=0
  out="$(bash "$g_repo/scripts/close_bead.sh" --readiness --gate --repository "$g_repo" --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "readiness_gate_controls: ambiguous Rust test did not fail gate (rc=$rc)"

  # Case 5: refused block (bare name) even on open bead -> FAIL (exit 1).
  python3 -B - "$g_repo/.beads/issues.jsonl" <<'PY'
import json, pathlib, sys
rows = [
    {"id": "fa-wwip", "status": "open", "description": "Root.\n\n```acceptance-tests\nbare_invalid_name\n```\n", "dependencies": []},
]
pathlib.Path(sys.argv[1]).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
PY
  rc=0
  out="$(bash "$g_repo/scripts/close_bead.sh" --readiness --gate --repository "$g_repo" --json)" || rc=$?
  [ "$rc" -eq 1 ] || fail "readiness_gate_controls: bare refused name did not fail gate (rc=$rc)"

  gate_pass "close_bead_selftest::readiness_gate_rejects_refused_misspelled_in_progress_and_ambiguous_blocks (all 5 gate controls verified)"
}

parser_unit_tests
closes_with_cited_note
matches_integration_tests_by_their_binary
refuses_note_whose_step_tree_differs_from_commit_tree
refuses_note_started_before_its_commit
refuses_test_names_reported_outside_the_test_step
refuses_note_without_test_step_for_code_bead
refuses_bundle_with_mutated_step_log
retained_evidence_refusal missing-proof refuses_note_without_retained_proof
retained_evidence_refusal checksum-identity refuses_note_with_copied_checksum_identity
retained_evidence_refusal step-before-run refuses_step_started_before_its_proof
retained_evidence_refusal direct-test-name refuses_unbound_direct_test_names fa-missing-test
retained_evidence_refusal failed-log refuses_retained_failed_test fa-failed-test
accepts_genuine_full_scope_bundle_with_scraped_test_name
refuses_manifest_without_acceptance_block
refuses_missing_test
refuses_failed_test
refuses_verdict_without_landing_commit
unbound_resumed_steps_cannot_authorize_closure
process_closure_and_regression_checks
large_verified_note_preserves_acceptance_and_ancestry_checks
large_decision_json_streams_without_argv_limit
ancestry_grep_does_not_match_child_or_regex_sibling_ids
inventory_match_rejects_same_suffix_in_wrong_crate
closer_and_audit_share_one_acceptance_parser
python_runner_and_forgery_controls
readiness_and_verdict_yield_controls
readiness_gate_controls

cd "$source_root" || fail "cannot cd back to $source_root"
gate_verdict
