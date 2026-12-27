#!/usr/bin/env bash
# Retained mutation-sensitive controls for local proof production, verification,
# split-run union, git notes, and bead-close tree attribution (bead fa-u7u).

set -euo pipefail

# Bash 5 on macOS can block writing fixture here-documents before their readers
# start. Use Bash's file-backed redirections for fixture generation. The bounded
# verifier probes below exercise the native mode without this setting.
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  export BASH_COMPAT=5.0
fi

fail() {
  printf 'local-proof-selftest: %s\n' "$*" >&2
  exit 1
}

source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
run_id="$$-${RANDOM:-0}"
base="${TMPDIR:-/tmp}/fa-local-proof-selftest-$run_id"
fixture="$base/repository"
mkdir -p "$fixture/scripts/lib" "$fixture/registries"
cp "$source_root/scripts/local_proof.sh" "$fixture/scripts/local_proof.sh"
cp "$source_root/scripts/local_proof_verify.sh" "$fixture/scripts/local_proof_verify.sh"
cp "$source_root/scripts/close_bead.sh" "$fixture/scripts/close_bead.sh"
cp "$source_root/scripts/acceptance_tests.py" "$fixture/scripts/acceptance_tests.py"
cp "$source_root/scripts/crate_verdicts.py" "$fixture/scripts/crate_verdicts.py"
cp "$source_root/scripts/test_shard_plan.py" "$fixture/scripts/test_shard_plan.py"
cp "$source_root/scripts/lib/gate_verdict.sh" "$fixture/scripts/lib/gate_verdict.sh"
cp "$source_root/registries/scoreboard.toml" "$fixture/registries/scoreboard.toml"

cat > "$fixture/scripts/check.sh" <<'CHECK'
#!/usr/bin/env bash
# CANONICAL_STEPS: check, test-list, test
set -eu
if [ -n "${FAKE_PROOF_CHECK_MARKER:-}" ]; then
  printf 'ran\n' > "$FAKE_PROOF_CHECK_MARKER"
fi
tree_hash="$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
toolchain="$(rustc --version 2>/dev/null || echo unavailable)"
ROOT="$PWD"
LOG_DIR="$CHECK_LOG_DIR"
STEP_MANIFEST="$CHECK_STEP_MANIFEST"
CHECK_TREE_HASH="$tree_hash"
CHECK_TOOLCHAIN="$toolchain"
: >"$STEP_MANIFEST"
. scripts/lib/gate_verdict.sh
CHECK
# Exercise the actual producer helpers, not a stdout-based imitation of reuse.
sed -n '/^hash_file() {/,/^gate_init /{ /^gate_init /!p; }' \
  "$source_root/scripts/check.sh" >> "$fixture/scripts/check.sh"
cat >> "$fixture/scripts/check.sh" <<'CHECK'

emit_step() {
  local step="$1" status="$2"
  printf 'fixture gate %s %s\n' "$step" "$status" >"$LOG_DIR/$step.log"
  if [[ "${FAKE_PROOF_MODE:-}" = compile-controls || "${FAKE_PROOF_MODE:-}" = compile-red-controls || "${FAKE_PROOF_MODE:-}" = genesis-controls ]]; then
    case "$step" in
      check) printf '    Finished dev profile\n' >>"$LOG_DIR/$step.log" ;;
      test-list|test)
        python3 -B - "$step" "${FAKE_PROOF_INVENTORY_SIZE:-2}" "$FAKE_PROOF_MODE" "${FAKE_GENESIS_CASE:-complete}" >>"$LOG_DIR/$step.log" <<'PY'
import sys
step, count, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
if mode == 'genesis-controls':
    # Synthetic transcripts exercise the verifier, never the accounting predicates.
    case = sys.argv[4]
    lab = 'book::tests::every_barrier_crashed_at_every_commit_point_recovers_as_fa_art_lab_02'
    cli = [f'genesis::genesis_observed_gen_{n:02}' for n in range(1, 12) if n != 6]
    if case == 'wrong-producer':
        cli.append(lab)
    if case == 'duplicate-refusal':
        cli.append('genesis::genesis_observed_gen_09')
    groups = [('tests/scoreboard.rs', 'scoreboard', cli)]
    if case not in {'missing-lab', 'wrong-producer'}:
        groups.append(('unittests src/lib.rs', 'fa', [lab]))
    for target, binary, names in groups:
        if step == 'test-list':
            for name in names:
                print(f'{name}: test')
            continue
        print(f'     Running {target} (/fixture/debug/deps/{binary}-hash)')
        failed = ignored = 0
        for name in names:
            outcome = 'ok'
            if case in {'failed-refusal', 'interrupted-refusal'} and name.endswith('_09'):
                outcome = 'FAILED'
                failed += 1
            if case == 'ignored-refusal' and name.endswith('_10'):
                outcome = 'ignored'
                ignored += 1
            print(f'test {name} ... {outcome}')
        if failed and case == 'interrupted-refusal':
            print('---- genesis::genesis_observed_gen_09 stdout ----')
            print('Error: "UNRUN could not launch the refusal probe"')
        verdict = 'FAILED' if failed else 'ok'
        print(f'test result: {verdict}. {len(names) - failed - ignored} passed; {failed} failed; {ignored} ignored')
    sys.exit(0)
assert count >= 2
names = ['sample::one', 'sample::two'] + [
    f'inventory::ledger_report_case_{i:05d}' for i in range(count - 2)
]
if step == 'test-list':
    for name in names:
        print(f'{name}: test')
else:
    failed = int(mode == 'compile-red-controls')
    for i, name in enumerate(names):
        outcome = 'FAILED' if failed and i == count - 1 else 'ok'
        print(f'test {name} ... {outcome}')
    verdict = 'FAILED' if failed else 'ok'
    print(f'test result: {verdict}. {count - failed} passed; {failed} failed; 0 ignored')
PY
        ;;
    esac
    if [ "$status" = FAIL ]; then
      printf 'Remote command finished: exit=101\n' >>"$LOG_DIR/$step.log"
    else
      printf 'Remote command finished: exit=0\n' >>"$LOG_DIR/$step.log"
    fi
    printf '[RCH] remote fixture-worker (1s)\n' >>"$LOG_DIR/$step.log"
  fi
  local stamp
  stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record_step_verdict "$step" "$status" "$stamp" "$stamp" 0 "$LOG_DIR/$step.log"
}

case "${FAKE_PROOF_MODE:-pass}" in
  compile-controls|compile-red-controls|genesis-controls)
    for step in check test-list; do
      emit_step "$step" PASS
      printf 'PASS %s\n' "$step"
    done
    if [[ "$FAKE_PROOF_MODE" = compile-red-controls || "${FAKE_GENESIS_CASE:-}" = failed-refusal || "${FAKE_GENESIS_CASE:-}" = interrupted-refusal ]]; then
      emit_step test FAIL
      printf 'FAIL test\nQUALITY GATE RED\n'
      printf 'QUALITY GATE RED\n' >&2
      exit 7
    fi
    emit_step test PASS
    printf 'PASS test\n'
    printf 'ALL GATES GREEN\n'
    ;;
  pass)
    emit_step "fake-step-1" "PASS"
    printf 'PASS fake-step-1\n'
    printf 'ALL GATES GREEN\n'
    ;;
  split-1)
    emit_step "fake-step-1" "PASS"
    printf 'PASS fake-step-1\n'
    emit_step "fake-step-2" "UNRUN"
    printf 'UNRUN fake-step-2 — worker busy\n'
    printf 'FAIL check.sh: 1 gate(s) did not run\n'
    printf 'QUALITY GATE RED\n'
    printf 'QUALITY GATE RED\n' >&2
    exit 2
    ;;
  split-2)
    if [ "${FAKE_PROOF_COPY_FAILURE:-0}" = 1 ]; then
      mkdir "$LOG_DIR/fake-step-1.log"
    fi
    if try_reuse_step "fake-step-1" "$LOG_DIR/fake-step-1.log"; then
      :
    else
      exit 98
    fi
    emit_step "fake-step-2" "PASS"
    printf 'PASS fake-step-2\n'
    printf 'ALL GATES GREEN\n'
    ;;
  red)
    emit_step "fake-step-1" "FAIL"
    printf 'RED fake gate\n'
    printf 'FAIL fake gate\n'
    printf 'QUALITY GATE RED\n'
    printf 'QUALITY GATE RED\n' >&2
    exit "${FAKE_PROOF_RED_EXIT:-7}"
    ;;
  move)
    emit_step "fake-step-1" "PASS"
    printf 'changed\n' >> tracked.txt
    printf 'PASS fake-step-1\n'
    printf 'ALL GATES GREEN\n'
    ;;
  crate-resume-1|crate-resume-2)
    # Exercise real per-crate receipt persistence and composition across two
    # runs on the same frozen commit using scripts/test_shard_plan.py.
    commit_hash="$(git rev-parse HEAD)"
    script_blob="$(git hash-object scripts/check.sh)"
    host_triple="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' | head -n 1 || true)"
    [ -n "$host_triple" ] || host_triple="unknown"
    store_dir="${CHECK_JOB_RECEIPTS_DIR:?CHECK_JOB_RECEIPTS_DIR required}"
    expected_json="$LOG_DIR/expected-crate-jobs.json"
    pending_file="$LOG_DIR/pending-crate-jobs.txt"
    python3 -B scripts/test_shard_plan.py receipt-run \
      --store-dir "$store_dir" --commit "$commit_hash" --tree "$CHECK_TREE_HASH" \
      --check-script-blob "$script_blob" --toolchain "$CHECK_TOOLCHAIN" \
      --target-triple "$host_triple" >/dev/null
    cat >"$expected_json" <<'JSON'
[
  {"step": "test", "job_label": "crate-alpha.lib", "command": ["rch", "exec", "--", "cargo", "test", "-p", "crate-alpha", "--lib"], "rch_env": {"RCH_REQUIRE_REMOTE": "1"}},
  {"step": "test", "job_label": "crate-beta.lib", "command": ["rch", "exec", "--", "cargo", "test", "-p", "crate-beta", "--lib"], "rch_env": {"RCH_REQUIRE_REMOTE": "1"}}
]
JSON
    if ! try_reuse_step "check" "$LOG_DIR/check.log"; then
      printf '    Finished dev profile\nRemote command finished: exit=0\n[RCH] remote worker-a (1s)\n' >"$LOG_DIR/check.log"
      stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "check" "PASS" "$stamp" "$stamp" 1 "$LOG_DIR/check.log"
      printf 'PASS check\n'
    fi
    if ! try_reuse_step "test-list" "$LOG_DIR/test-list.log"; then
      cat >"$LOG_DIR/test-list.log" <<'LOG'
==== test job crate-alpha: cargo test -p crate-alpha -- --list (exit 0)
alpha::t1: test
==== test job crate-beta: cargo test -p crate-beta -- --list (exit 0)
beta::t2: test
Remote command finished: exit=0
[RCH] remote worker-a (1s)
LOG
      stamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "test-list" "PASS" "$stamp" "$stamp" 1 "$LOG_DIR/test-list.log"
      printf 'PASS test-list\n'
    fi
    python3 -B scripts/test_shard_plan.py receipt-status \
      --store-dir "$store_dir" --step test --commit "$commit_hash" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$host_triple" \
      --check-script-blob "$script_blob" --expected-jobs "$expected_json" \
      --pending-out "$pending_file" >/dev/null || true
    test_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    while IFS= read -r job; do
      [ -n "$job" ] || continue
      if [ "$FAKE_PROOF_MODE" = crate-resume-1 ] && [ "$job" = "crate-beta.lib" ]; then
        # Simulate worker capacity exhaustion on the second crate job.
        continue
      fi
      printf '%s\n' "$job" >>"${FAKE_CRATE_RUN_LOG:?}"
      jlog="$LOG_DIR/$job.log"
      if [ "$job" = "crate-alpha.lib" ]; then
        cat >"$jlog" <<'LOG'
     Running unittests src/lib.rs (target/debug/deps/crate_alpha-0123456789abcdef)
running 1 test
test alpha::t1 ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
Remote command finished: exit=0
[RCH] remote worker-a (1s)
LOG
        jworker="worker-a"
      else
        cat >"$jlog" <<'LOG'
     Running unittests src/lib.rs (target/debug/deps/crate_beta-0123456789abcdef)
running 1 test
test beta::t2 ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
Remote command finished: exit=0
[RCH] remote worker-b (1s)
LOG
        jworker="worker-b"
      fi
      jstamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      python3 -B scripts/test_shard_plan.py receipt-write \
        --store-dir "$store_dir" --step test --job-label "$job" \
        --commit "$commit_hash" --tree "$CHECK_TREE_HASH" \
        --toolchain "$CHECK_TOOLCHAIN" --target-triple "$host_triple" \
        --check-script-blob "$script_blob" \
        --command-json "$(python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps([x["command"] for x in d if x["job_label"]==sys.argv[2]][0]))' "$expected_json" "$job")" \
        --rch-env-json '{"RCH_REQUIRE_REMOTE":"1"}' \
        --status PASS --exit-code 0 --worker "$jworker" \
        --started "$jstamp" --finished "$jstamp" --duration-secs 1 \
        --log-file "$jlog" --visit 1 >/dev/null
    done <"$pending_file"
    if [ "$FAKE_PROOF_MODE" = crate-resume-1 ]; then
      printf 'UNRUN test — crate-beta.lib worker busy\n' >"$LOG_DIR/test.log"
      test_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      record_step_verdict "test" "UNRUN" "$test_started" "$test_finished" 1 "$LOG_DIR/test.log"
      printf 'UNRUN test — crate-beta.lib worker busy\n'
      printf 'FAIL check.sh: 1 gate(s) did not run\nQUALITY GATE RED\n'
      printf 'QUALITY GATE RED\n' >&2
      exit 2
    fi
    python3 -B scripts/test_shard_plan.py receipt-status \
      --store-dir "$store_dir" --step test --commit "$commit_hash" \
      --tree "$CHECK_TREE_HASH" --toolchain "$CHECK_TOOLCHAIN" --target-triple "$host_triple" \
      --check-script-blob "$script_blob" --expected-jobs "$expected_json" \
      --test-list "$LOG_DIR/test-list.log" --write-log "$LOG_DIR/test.log" >/dev/null
    test_finished="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    record_step_verdict "test" "PASS" "$test_started" "$test_finished" 2 "$LOG_DIR/test.log"
    printf 'PASS test\nALL GATES GREEN\n'
    ;;
  *) exit 99 ;;
esac
CHECK
chmod +x "$fixture/scripts/"*.sh

rehash() {
  local proof="$1"
  (
    cd "$proof" || fail "cannot enter proof fixture $proof"
    : > SHA256SUMS
    while IFS= read -r file; do
      if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" >> SHA256SUMS
      else
        shasum -a 256 "$file" >> SHA256SUMS
      fi
    done < <(find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort)
  )
}

expect_red() {
  local proof="$1" reason="$2"
  if bash scripts/local_proof_verify.sh --repository "$fixture" "$proof" \
      >"$proof.verify.stdout" 2>"$proof.verify.stderr"; then
    fail "verifier accepted $reason"
  fi
}

observe_pass_note() {
  local commit="$1" note_file="$2"
  # Read the whole Git response before grep can close its input. Under
  # pipefail, a short read otherwise turns successful publication into 141.
  git notes --ref=fa-verdict show "$commit" >"$note_file" || return $?
  grep -Fxq 'verdict=pass' "$note_file"
}

make_v1_proof() {
  local source="$1" target="$2"
  mkdir "$target"
  local file
  for file in command.txt tools.txt commit-before.txt commit-after.txt \
      status-before.txt status-after.txt check.stdout.log check.stderr.log \
      check-exit.txt; do
    cp "$source/$file" "$target/$file"
  done
  awk -F= '
    $1 == "format_version" { print "format_version=1"; next }
    $1 == "tree" || $1 == "check_script_path" || $1 == "check_script_blob" { next }
    { print }
  ' "$source/manifest.txt" > "$target/manifest.txt"
  rehash "$target"
}

cd "$fixture" || fail "cannot enter repository fixture $fixture"
git init -q -b main
git config user.name "Local Proof Self-Test"
git config user.email "local-proof-selftest@example.invalid"
printf 'stable\n' > tracked.txt
mkdir .beads
cat > .beads/issues.jsonl <<'BEADS'
{"id":"fa-test-1","status":"in_progress","description":"```acceptance-tests\nsample::one\nsample::two\n```"}
BEADS
git add .
git commit -q -m "initial (fa-test-1)"
commit_a="$(git rev-parse HEAD)"

# Dirty worktree refusal
printf 'untracked\n' > dirty.tmp
if FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$base/dirty-attempt" \
    >"$base/dirty-attempt.stdout" 2>"$base/dirty-attempt.stderr"; then
  fail "producer accepted a dirty worktree"
fi
git diff --quiet || fail "dirty-worktree control unexpectedly changed tracked fixture files"
# Move dirty.tmp outside repository rather than deleting
mv dirty.tmp "$base/dirty-moved.tmp"

pass_proof="$base/pass"
FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$pass_proof" --publish-note >/dev/null
bash scripts/local_proof_verify.sh --repository "$fixture" "$pass_proof" >/dev/null
grep -Fxq 'format_version=3' "$pass_proof/manifest.txt" || fail "producer did not emit v3"
observe_pass_note "$commit_a" "$base/pass-note.txt" \
  || fail "--publish-note did not record refs/notes/fa-verdict on commit"
bash scripts/local_proof_verify.sh --repository "$fixture" --note "$commit_a" >/dev/null \
  || fail "local_proof_verify.sh --note did not validate published refs/notes/fa-verdict note"
bash scripts/local_proof_verify.sh --repository "$fixture" "$commit_a" >/dev/null \
  || fail "local_proof_verify.sh commit-arg did not validate published refs/notes/fa-verdict note"

# Split-run positive: Run 1 has 1 PASS + 1 UNRUN; Run 2 resumes from Run 1 and completes fake-step-2 -> PASS
split1_proof="$base/split-1"
set +e
FAKE_PROOF_MODE=split-1 bash scripts/local_proof.sh --output "$split1_proof" >/dev/null
split1_rc=$?
set -e
[ "$split1_rc" -eq 2 ] || fail "split-1 did not exit 2 on UNRUN"
bash scripts/local_proof_verify.sh --repository "$fixture" "$split1_proof" >/dev/null

split2_proof="$base/split-2"
FAKE_PROOF_MODE=split-2 bash scripts/local_proof.sh --output "$split2_proof" --resume-from "$split1_proof" >/dev/null
bash scripts/local_proof_verify.sh --repository "$fixture" "$split2_proof" >/dev/null
bash scripts/local_proof_verify.sh "$split2_proof" >/dev/null
grep -Fxq 'verdict=pass' "$split2_proof/manifest.txt" || fail "split-run union did not produce verdict=pass"
grep -Fq 'PASS fake-step-1 (reused from verified split-run' "$split2_proof/check.stdout.log" \
  || fail "split-run union did not reuse fake-step-1"
python3 -B - "$split1_proof" "$split2_proof" <<'PY'
import hashlib, json, pathlib, sys
prior, current = map(pathlib.Path, sys.argv[1:])
before = json.loads((prior / 'step-verdicts.jsonl').read_text().splitlines()[0])
after = json.loads((current / 'step-verdicts.jsonl').read_text().splitlines()[0])
assert {k: v for k, v in after.items() if k != 'reused_from'} == before
assert after['reused_from']['proof'] == hashlib.sha256((prior / 'SHA256SUMS').read_bytes()).hexdigest()
assert (current / 'steps/fake-step-1.log').read_bytes() == (prior / 'steps/fake-step-1.log').read_bytes()
PY

v1_proof="$base/v1-pass"
make_v1_proof "$pass_proof" "$v1_proof"
bash scripts/local_proof_verify.sh --repository "$fixture" "$v1_proof" >/dev/null
if FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$base/legacy-resume" --resume-from "$v1_proof" \
    >"$base/legacy-resume.stdout" 2>"$base/legacy-resume.stderr"; then
  fail "producer reused legacy proof without retained evidence"
fi
v2_proof="$base/v2-pass"
make_v1_proof "$pass_proof" "$v2_proof"
for file in tree-before.txt tree-after.txt check-script-blob.txt; do
  cp "$pass_proof/$file" "$v2_proof/$file"
done
sed 's/^format_version=3$/format_version=2/' "$pass_proof/manifest.txt" >"$v2_proof/manifest.txt"
rehash "$v2_proof"
bash scripts/local_proof_verify.sh --repository "$fixture" "$v2_proof" >/dev/null
if FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$base/legacy-v2-resume" --resume-from "$v2_proof" \
    >"$base/legacy-v2-resume.stdout" 2>"$base/legacy-v2-resume.stderr"; then
  fail "producer reused v2 proof without retained evidence"
fi

# These are synthetic compiler transcripts testing the evidence validator,
# never evidence that Rust ran. Rehash outer sums and step digests so the
# marker/inventory controls, rather than only checksum mismatch, must reject.
compile_proof="$base/compile-controls"
FAKE_PROOF_MODE=compile-controls bash scripts/local_proof.sh --output "$compile_proof" >/dev/null

# Synthetic transport/validation fixtures, never native accounting evidence.
# Publication uses the real producer's stdin path; note data never becomes argv.
saved_note_blob="$(git notes --ref=fa-verdict list "$commit_a" | awk '{print $1}')"
large_proof="$base/large-compile-controls"
FAKE_PROOF_MODE=compile-controls FAKE_PROOF_INVENTORY_SIZE=20000 \
  bash scripts/local_proof.sh --output "$large_proof" --publish-note >"$base/large-produce.log" 2>&1
large_note_blob="$(git notes --ref=fa-verdict list "$commit_a" | awk '{print $1}')"

large_note_inventory_uses_bounded_input_transport() {
  python3 -B - "$fixture" "$commit_a" "$large_proof" "$large_note_blob" "$base" <<'PY'
import hashlib, json, os, pathlib, re, signal, subprocess, sys

repository, commit, proof, blob, scratch = sys.argv[1:]
root = pathlib.Path(proof)
native_env = os.environ.copy()
native_env.pop('BASH_COMPAT', None)
for label, args in [
    ('note', ['--for-close', '--note', commit]),
    ('relocated', ['--note', commit, proof]),
    ('commit', [commit]),
    ('resume', ['--for-resume', proof]),
]:
    output = pathlib.Path(scratch, f'large-{label}.stdout')
    errors = pathlib.Path(scratch, f'large-{label}.stderr')
    with output.open('wb') as stdout, errors.open('wb') as stderr:
        command = ['bash', 'scripts/local_proof_verify.sh', '--repository', repository, *args]
        child = subprocess.Popen(command, stdout=stdout, stderr=stderr,
                                 start_new_session=True, env=native_env)
        try:
            # Ends a hang, not a slow host: at a load of 230 this took 28 and 34 s.
            rc = child.wait(timeout=600)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            sys.exit(f'large {label} verification timed out after 600s; see {output} and {errors}')
    if rc or 'scope=full' not in output.read_text().splitlines():
        sys.exit(f'large {label} verification did not prove full scope (exit {rc}); see {output} and {errors}')

body = subprocess.check_output(['git', 'cat-file', 'blob', blob])
assert len(body) > 473204, len(body)
records = [json.loads(line.removeprefix('step_verdict='))
           for line in body.decode('utf-8').splitlines() if line.startswith('step_verdict=')]
witness = next(record['witness'] for record in records if record['step'] == 'test')
expected = re.findall(r'^test (\S+) \.\.\. ok$', (root / 'steps/test.log').read_text(), re.M)
assert len(expected) == 20000 and len(set(expected)) == 20000
assert witness['passed_test_names'] == expected
assert witness['passed_tests'] == 20000 and not witness.get('failed_test_names')
print(f'large-note bytes={len(body)} sha256={hashlib.sha256(body).hexdigest()} inventory={len(expected)} synthetic=true')
PY
  observe_pass_note "$commit_a" "$base/large-pass-note.txt" \
    || fail "large published PASS note was unreadable or omitted verdict=pass"
  git cat-file blob "$large_note_blob" >"$base/large-pass-note.expected"
  cmp -s "$base/large-pass-note.expected" "$base/large-pass-note.txt" \
    || fail "large published PASS note was not read to completion"
  printf 'PASS local_proof_selftest::v3_verification_is_bounded_on_supported_shell_lanes\n'
  printf 'PASS local_proof_selftest::large_note_inventory_uses_bounded_input_transport\n'
}

large_note_tampering_retains_strict_validation() {
  python3 -B - "$fixture" "$commit_a" "$large_note_blob" "$base" <<'PY'
import json, os, pathlib, signal, subprocess, sys
repository, commit, blob, base = sys.argv[1:]
original = subprocess.check_output(['git', 'cat-file', 'blob', blob])

def publish(body):
    subprocess.run(['git', 'notes', '--ref=fa-verdict', 'add', '-f', '-F', '-', commit],
                   input=body, check=True)

def refused(label, body):
    publish(body)
    child = subprocess.Popen(['bash', 'scripts/local_proof_verify.sh', '--repository', repository,
                              '--note', commit], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    try:
        out, err = child.communicate(timeout=600)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.communicate()
        raise AssertionError(f'large {label} left the verifier or Git pipe unsettled')
    pathlib.Path(base, f'large-{label}.stdout').write_bytes(out)
    pathlib.Path(base, f'large-{label}.stderr').write_bytes(err)
    assert child.returncode != 0, label
    assert b'Argument list too long' not in err, label

try:
    lines = original.decode('utf-8').splitlines()
    for label in ['step-tree', 'test-name', 'checksum', 'duplicate-json']:
        changed = []
        for line in lines:
            if label == 'checksum' and line.startswith('proof_sums_sha256='):
                line = 'proof_sums_sha256=' + '0' * 64
            elif line.startswith('step_verdict='):
                record = json.loads(line.removeprefix('step_verdict='))
                if record['step'] == 'test':
                    if label == 'step-tree':
                        record['tree_hash'] = '0' * 40
                    elif label == 'test-name':
                        record['witness']['passed_test_names'][0] = 'invented::not_executed'
                    line = 'step_verdict=' + json.dumps(record, separators=(',', ':'))
                    if label == 'duplicate-json':
                        line = line.replace('step_verdict={', 'step_verdict={"step":"test",', 1)
            changed.append(line)
        refused(label, ('\n'.join(changed) + '\n').encode('utf-8'))
    refused('duplicate-note', original + ('commit=' + commit + '\n').encode())
    refused('truncated', original[:-32])
    refused('utf8', original + b'\xff\n')
    refused('malformed-record', original + b'not-a-record\n')
finally:
    publish(original)
PY
  local kind altered
  for kind in log manifest; do
    altered="$base/large-retained-$kind"
    cp -R "$large_proof" "$altered"
    if [ "$kind" = log ]; then
      printf 'test invented::not_executed ... ok\n' >> "$altered/steps/test.log"
    else
      printf 'invented=field\n' >> "$altered/manifest.txt"
    fi
    if bash scripts/local_proof_verify.sh --repository "$fixture" --note "$commit_a" "$altered" \
        >"$base/large-retained-$kind.stdout" 2>"$base/large-retained-$kind.stderr"; then
      fail "large retained $kind mutation passed verification"
    fi
  done
  printf 'PASS local_proof_selftest::large_note_tampering_retains_strict_validation\n'
}

large_red_note_remains_ineligible_for_close() {
  local proof="$base/large-red-controls" rc=0
  FAKE_PROOF_MODE=compile-red-controls FAKE_PROOF_INVENTORY_SIZE=20000 \
    bash scripts/local_proof.sh --output "$proof" --publish-note \
      >"$base/large-red-produce.log" 2>&1 || rc=$?
  [ "$rc" -eq 7 ] || fail "large RED producer lost its original failure exit ($rc)"
  bash scripts/local_proof_verify.sh --repository "$fixture" --note "$commit_a" \
    >"$base/large-red.stdout" 2>"$base/large-red.stderr"
  grep -Fxq 'verdict=red' "$base/large-red.stdout" || fail "large RED note lost its verdict"
  if observe_pass_note "$commit_a" "$base/large-red-note.txt"; then
    fail "large RED note satisfied the PASS observation"
  fi
  grep -Fxq 'verdict=red' "$base/large-red-note.txt" \
    || fail "large RED observation failed before reading the note"
  if bash scripts/local_proof_verify.sh --repository "$fixture" --for-close --note "$commit_a" \
      >"$base/large-red-close.stdout" 2>"$base/large-red-close.stderr"; then
    fail "large RED note authorized closure"
  fi
  grep -Fq 'closure requires a stable PASS proof' "$base/large-red-close.stderr" \
    || fail "large RED closure failed outside its verdict boundary"
  git cat-file blob "$saved_note_blob" | git notes --ref=fa-verdict add -f -F - "$commit_a"
  printf 'PASS local_proof_selftest::large_red_note_remains_ineligible_for_close\n'
}

large_note_inventory_uses_bounded_input_transport
large_note_tampering_retains_strict_validation
large_red_note_remains_ineligible_for_close

for mutation in completion inventory extra duplicate-key contradictory worker uncertain standard-names; do
  altered="$base/compile-$mutation"
  cp -R "$compile_proof" "$altered"
  python3 -B - "$altered" "$mutation" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
mutation = sys.argv[2]
records = [json.loads(line) for line in (root / 'step-verdicts.jsonl').read_text().splitlines()]
path = root / ('steps/check.log' if mutation == 'completion' else 'steps/test.log')
text = path.read_text()
if mutation == 'completion': text = text.replace('Remote command finished: exit=0', 'remote command status unknown')
if mutation == 'inventory': text = text.replace('test sample::two ... ok\n', '')
if mutation == 'extra': text += 'test sample::invented ... ok\n'
if mutation == 'standard-names':
    text += 'test sample::panic - should panic ... ok\ntest sample::ignored ... ignored, fixture reason\n'
    # A doc test's name has spaces (fa-0hs4.2: every workspace run lists some).
    text += 'test crates/x/src/lib.rs - x::Y<A,B>::z (line 3) - compile ... ok\n'
    text = text.replace('2 passed; 0 failed; 0 ignored', '4 passed; 0 failed; 1 ignored')
    listing = root / 'steps/test-list.log'
    listing.write_text(listing.read_text() + 'sample::panic: test\nsample::ignored: test\n'
                       'crates/x/src/lib.rs - x::Y<A,B>::z (line 3) - compile: test\n')
if mutation == 'uncertain': text += 'RCH_SCOPED_COMPLETION_UNCONFIRMED\n'
if mutation == 'contradictory': text += 'test sample::three ... FAILED\n'
if mutation == 'worker': text = text.replace('remote fixture-worker (', 'remote different-worker (')
path.write_text(text)
for record in records:
    record['log_digest'] = hashlib.sha256((root / 'steps' / (record['step'] + '.log')).read_bytes()).hexdigest()
lines = [json.dumps(record, separators=(',', ':')) for record in records]
if mutation == 'duplicate-key': lines[0] = lines[0].replace('"status":"PASS"', '"status":"FAIL","status":"PASS"')
(root / 'step-verdicts.jsonl').write_text('\n'.join(lines) + '\n')
tools = [line for line in (root / 'tools.txt').read_text().splitlines() if not line.startswith('step_verdict=')]
(root / 'tools.txt').write_text('\n'.join(tools + ['step_verdict=' + line for line in lines]) + '\n')
PY
  rehash "$altered"
  if [ "$mutation" = standard-names ]; then
    bash scripts/local_proof_verify.sh --repository "$fixture" --for-close "$altered" \
      >"$base/standard-names.stdout" 2>"$base/standard-names.stderr" \
      || fail "verifier refused standard should-panic and reasoned-ignored test names"
  elif [ "$mutation" = uncertain ]; then
    if bash scripts/local_proof_verify.sh --repository "$fixture" --for-resume "$altered" \
        >"$base/uncertain.stdout" 2>"$base/uncertain.stderr"; then
      fail "resume accepted an uncertain completion for automatic retry"
    fi
  else
    expect_red "$altered" "rehashed $mutation compiler evidence"
  fi
done
if FAKE_PROOF_MODE=split-2 FAKE_PROOF_COPY_FAILURE=1 \
    bash scripts/local_proof.sh --output "$base/copy-failure" --resume-from "$split1_proof" \
    >"$base/copy-failure.stdout" 2>"$base/copy-failure.stderr"; then
  fail "producer ignored reused-log copy failure"
fi
grep -Fq 'evidence copy failed; command was not retried' "$base/copy-failure/check.stdout.log" \
  || fail "copy failure was not explicit"
[ ! -e "$base/copy-failure/steps/fake-step-2.log" ] || fail "producer continued after reused-log copy failure"

# Admission must reject before invoking even a replacement check.sh. Both raw
# checksum corruption and rehashed semantic lies are tested in real processes.
for mutation in tools log missing-log sums toolchain duplicate malformed stdout-only wrong-tree wrong-script; do
  prior="$base/resume-$mutation"
  cp -R "$split1_proof" "$prior"
  python3 -B - "$prior" "$mutation" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
mutation = sys.argv[2]
records = (root / 'step-verdicts.jsonl').read_text().splitlines()
if mutation == 'tools':
    with (root / 'tools.txt').open('a') as file: file.write('tampered=true\n')
elif mutation == 'log':
    with (root / 'steps/fake-step-1.log').open('a') as file: file.write('tampered\n')
elif mutation == 'missing-log':
    (root / 'steps/fake-step-1.log').rename(root / 'steps/retained-missing-log')
elif mutation == 'sums':
    with (root / 'SHA256SUMS').open('a') as file: file.write('bad checksum\n')
elif mutation == 'toolchain':
    altered = []
    for line in records:
        record = json.loads(line)
        record['toolchain'] = 'rustc wrong-toolchain'
        altered.append(json.dumps(record, separators=(',', ':')))
    (root / 'step-verdicts.jsonl').write_text('\n'.join(altered) + '\n')
    tools = (root / 'tools.txt').read_text().splitlines()
    tools = ['rustc=rustc wrong-toolchain' if line.startswith('rustc=') else line for line in tools if not line.startswith('step_verdict=')]
    (root / 'tools.txt').write_text('\n'.join(tools + ['step_verdict=' + line for line in altered]) + '\n')
elif mutation == 'duplicate':
    with (root / 'step-verdicts.jsonl').open('a') as file: file.write(records[0] + '\n')
elif mutation == 'malformed':
    with (root / 'step-verdicts.jsonl').open('a') as file: file.write('{broken\n')
elif mutation == 'stdout-only':
    (root / 'step-verdicts.jsonl').write_text('\n'.join(records[1:]) + '\n')
    tools = (root / 'tools.txt').read_text().splitlines()
    (root / 'tools.txt').write_text('\n'.join(line for line in tools if not line.startswith('step_verdict=' + records[0])) + '\n')
elif mutation in ('wrong-tree', 'wrong-script'):
    key, file = ('tree', 'tree-before.txt') if mutation == 'wrong-tree' else ('check_script_blob', 'check-script-blob.txt')
    lines = (root / 'manifest.txt').read_text().splitlines()
    (root / 'manifest.txt').write_text('\n'.join(key + '=' + '0' * 40 if line.startswith(key + '=') else line for line in lines) + '\n')
    (root / file).write_text('0' * 40 + '\n')
PY
  case "$mutation" in tools|log|sums) ;; *) rehash "$prior" ;; esac
  marker="$base/resume-ran-$mutation"
  if FAKE_PROOF_MODE=pass FAKE_PROOF_CHECK_MARKER="$marker" \
      bash scripts/local_proof.sh --output "$base/resume-output-$mutation" --resume-from "$prior" \
      >"$base/resume-$mutation.stdout" 2>"$base/resume-$mutation.stderr"; then
    fail "producer accepted resume mutation $mutation"
  fi
  [ ! -e "$marker" ] || fail "producer ran check after rejected $mutation evidence"
done

# Final independent verification rejects changed reused logs and changed origin
# identity even when the outer checksum manifest is regenerated by an attacker.
for mutation in reused-log provenance; do
  altered="$base/$mutation"
  cp -R "$split2_proof" "$altered"
  if [ "$mutation" = reused-log ]; then
    printf 'changed reused log\n' >>"$altered/steps/fake-step-1.log"
  else
    python3 -B - "$altered" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
records = [json.loads(line) for line in (root / 'step-verdicts.jsonl').read_text().splitlines()]
records[0]['worker'] = 'invented-worker'
lines = [json.dumps(record, separators=(',', ':')) for record in records]
(root / 'step-verdicts.jsonl').write_text('\n'.join(lines) + '\n')
tools = [line for line in (root / 'tools.txt').read_text().splitlines() if not line.startswith('step_verdict=')]
(root / 'tools.txt').write_text('\n'.join(tools + ['step_verdict=' + line for line in lines]) + '\n')
PY
  fi
  rehash "$altered"
  expect_red "$altered" "$mutation in a reused proof"
done

red_proof="$base/red"
set +e
FAKE_PROOF_MODE=red bash scripts/local_proof.sh --output "$red_proof" >/dev/null
red_exit=$?
set -e
[ "$red_exit" -eq 7 ] || fail "red proof did not preserve check exit 7"
bash scripts/local_proof_verify.sh --repository "$fixture" "$red_proof" >/dev/null

# Split-run negative: a FAIL recorded in red_proof blocks --resume-from
if FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$base/split-from-fail" --resume-from "$red_proof" \
    >"$base/split-from-fail.stdout" 2>"$base/split-from-fail.stderr"; then
  fail "producer allowed --resume-from a proof containing a FAIL step"
fi

# Bead-close tree attribution: manifest for commit_a (tree A) can close fa-test-1,
# but CANNOT close fa-test-2 landed in commit_b (tree B)
FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-test-1 \
  --manifest "$compile_proof" --repository "$fixture" --reason "landed in commit A" >/dev/null

printf 'second tree\n' >> tracked.txt
git add tracked.txt
git commit -q -m "second change (fa-test-2)"
commit_b="$(git rev-parse HEAD)"
missing_note_rc=0
git notes --ref=fa-verdict show "$commit_b" \
  >"$base/missing-note.git.stdout" 2>"$base/missing-note.git.stderr" || missing_note_rc=$?
[ "$missing_note_rc" -ne 0 ] || fail "missing-note fixture unexpectedly has a note"
observed_missing_rc=0
(
  set +x
  observe_pass_note "$commit_b" "$base/missing-note.txt" 2>"$base/missing-note.stderr"
) \
  || observed_missing_rc=$?
[ "$observed_missing_rc" -eq "$missing_note_rc" ] \
  || fail "PASS observation lost the missing-note Git exit"
cmp -s "$base/missing-note.git.stderr" "$base/missing-note.stderr" \
  || fail "PASS observation lost the missing-note Git diagnostic"
printf 'PASS local_proof_selftest::positive_note_observation_does_not_close_the_pipe_early\n'
if FA_CLOSE_BEAD_DRY_RUN=1 bash scripts/close_bead.sh fa-test-2 \
    --manifest "$compile_proof" --commit "$commit_b" --repository "$fixture" --reason "wrong tree" \
    >"$base/close-wrong-tree.stdout" 2>"$base/close-wrong-tree.stderr"; then
  fail "close_bead.sh accepted a manifest from tree A for a bead landed in tree B"
fi
grep -Fq 'does not contain landing commit' "$base/close-wrong-tree.stderr" \
  || fail "wrong-tree closure was not refused at its ancestry boundary"

move_proof="$base/move"
set +e
FAKE_PROOF_MODE=move bash scripts/local_proof.sh --output "$move_proof" >/dev/null
move_exit=$?
set -e
[ "$move_exit" -eq 125 ] || fail "moving tree did not produce void exit 125"
bash scripts/local_proof_verify.sh --repository "$fixture" "$move_proof" >/dev/null

git add tracked.txt
git commit -q -m stabilize-after-movement

# Exercise producer infrastructure failures without compiling or running Rust.
fault_bin="$base/fault-bin"
mkdir "$fault_bin"
LOCAL_PROOF_REAL_GIT="$(command -v git)"
LOCAL_PROOF_REAL_MKDIR="$(command -v mkdir)"
LOCAL_PROOF_REAL_FIND="$(command -v find)"
LOCAL_PROOF_REAL_SORT="$(command -v sort)"
LOCAL_PROOF_REAL_HASH="$(command -v sha256sum || command -v shasum)"
export LOCAL_PROOF_REAL_GIT LOCAL_PROOF_REAL_MKDIR LOCAL_PROOF_REAL_FIND
export LOCAL_PROOF_REAL_SORT LOCAL_PROOF_REAL_HASH

cat > "$fault_bin/git" <<'SHIM'
#!/usr/bin/env bash
set -eu
if [ "${1:-}" = status ]; then
  case "${FAKE_PROOF_FAULT:-}" in
    before-status)
      if [ ! -e "$FAKE_PROOF_CHECK_MARKER" ]; then
        printf 'injected status capture failure\n' >&2
        exit 69
      fi
      ;;
    after-status)
      if [ -e "$FAKE_PROOF_CHECK_MARKER" ]; then
        printf 'injected status capture failure\n' >&2
        exit 69
      fi
      ;;
  esac
fi
exec "$LOCAL_PROOF_REAL_GIT" "$@"
SHIM
cat > "$fault_bin/mkdir" <<'SHIM'
#!/usr/bin/env bash
set -eu
if [ "${FAKE_PROOF_FAULT:-}" = output-claim ]; then
  "$LOCAL_PROOF_REAL_MKDIR" "$@"
  printf 'other-writer-evidence\n' > "$1/manifest.txt"
  printf 'injected output claim failure\n' >&2
  exit 73
fi
exec "$LOCAL_PROOF_REAL_MKDIR" "$@"
SHIM
cat > "$fault_bin/find" <<'SHIM'
#!/usr/bin/env bash
set -eu
if [ "${FAKE_PROOF_FAULT:-}" = inventory-find ]; then
  printf './command.txt\n'
  printf 'injected inventory find failure\n' >&2
  exit 74
fi
exec "$LOCAL_PROOF_REAL_FIND" "$@"
SHIM
cat > "$fault_bin/sort" <<'SHIM'
#!/usr/bin/env bash
set -eu
if [ "${FAKE_PROOF_FAULT:-}" = inventory-sort ]; then
  "$LOCAL_PROOF_REAL_SORT" "$@"
  printf 'injected inventory sort failure\n' >&2
  exit 75
fi
exec "$LOCAL_PROOF_REAL_SORT" "$@"
SHIM
cat > "$fault_bin/$(basename "$LOCAL_PROOF_REAL_HASH")" <<'SHIM'
#!/usr/bin/env bash
set -eu
if [ "${FAKE_PROOF_FAULT:-}" = checksum ]; then
  printf 'injected checksum failure\n' >&2
  exit 76
fi
exec "$LOCAL_PROOF_REAL_HASH" "$@"
SHIM
chmod +x "$fault_bin/"*

expect_producer_abort() {
  local fault="$1" check_ran="$2" diagnostic="$3"
  local proof="$base/fault-$fault" marker="$base/ran-$fault"
  if PATH="$fault_bin:$PATH" FAKE_PROOF_MODE=pass \
      FAKE_PROOF_FAULT="$fault" FAKE_PROOF_CHECK_MARKER="$marker" \
      bash scripts/local_proof.sh --output "$proof" \
      > "$base/$fault.stdout" 2> "$base/$fault.stderr"; then
    fail "producer accepted $fault infrastructure failure"
  fi
  if grep -Eq '^LOCAL_PROOF_(PASS|RED|VOID)$' "$base/$fault.stdout"; then
    fail "producer published a completed proof after $fault"
  fi
  grep -Fq "$diagnostic" "$base/$fault.stderr" \
    || fail "producer lost $fault tool diagnostics"
  if [ "$check_ran" = yes ]; then
    [ -f "$marker" ] || fail "$fault control did not reach check.sh"
  else
    [ ! -e "$marker" ] || fail "producer ran check.sh after $fault"
  fi
  if [ "$fault" = output-claim ]; then
    [ "$(cat "$proof/manifest.txt")" = other-writer-evidence ] \
      || fail "producer overwrote another writer's proof"
    [ ! -e "$proof/commit-before.txt" ] \
      || fail "producer wrote evidence without claiming the directory"
  fi
}

expect_producer_abort before-status no 'injected status capture failure'
expect_producer_abort after-status yes 'injected status capture failure'
expect_producer_abort output-claim no 'injected output claim failure'
expect_producer_abort inventory-find yes 'injected inventory find failure'
expect_producer_abort inventory-sort yes 'injected inventory sort failure'
expect_producer_abort checksum yes 'injected checksum failure'

for code in 125 255; do
  boundary_proof="$base/red-$code"
  if FAKE_PROOF_MODE=red FAKE_PROOF_RED_EXIT="$code" \
      bash scripts/local_proof.sh --output "$boundary_proof" >/dev/null; then
    fail "producer accepted check exit $code"
  else
    boundary_exit=$?
  fi
  [ "$boundary_exit" -eq "$code" ] || fail "producer changed check exit $code"
  grep -Fxq 'verdict=red' "$boundary_proof/manifest.txt" \
    || fail "stable check exit $code was not RED"
  bash scripts/local_proof_verify.sh --repository "$fixture" "$boundary_proof" >/dev/null
done

checksum_tamper="$base/checksum-tamper"
cp -R "$pass_proof" "$checksum_tamper"
printf 'tamper\n' >> "$checksum_tamper/check.stdout.log"
expect_red "$checksum_tamper" "a checksum-invalid proof"

inventory_tamper="$base/inventory-tamper"
cp -R "$pass_proof" "$inventory_tamper"
printf 'extra\n' > "$inventory_tamper/undeclared.txt"
rehash "$inventory_tamper"
expect_red "$inventory_tamper" "a checksum-consistent extra file"

manifest_tamper="$base/manifest-tamper"
cp -R "$pass_proof" "$manifest_tamper"
printf 'commit=%s\n' "$(git rev-parse HEAD)" >> "$manifest_tamper/manifest.txt"
rehash "$manifest_tamper"
expect_red "$manifest_tamper" "a checksum-consistent duplicate manifest key"

tree_tamper="$base/tree-tamper"
cp -R "$pass_proof" "$tree_tamper"
awk -F= '$1 == "tree" { print "tree=0000000000000000000000000000000000000000"; next } { print }' \
  "$pass_proof/manifest.txt" > "$tree_tamper/manifest.txt"
printf '%040d\n' 0 > "$tree_tamper/tree-before.txt"
rehash "$tree_tamper"
expect_red "$tree_tamper" "a checksum-consistent false source tree"

red_contract_tamper="$base/red-contract-tamper"
cp -R "$red_proof" "$red_contract_tamper"
printf 'RED fake gate\nFAIL fake gate\n' > "$red_contract_tamper/check.stdout.log"
: > "$red_contract_tamper/check.stderr.log"
rehash "$red_contract_tamper"
expect_red "$red_contract_tamper" "a red proof without the check.sh reporting contract"

v1_red_proof="$base/v1-red"
make_v1_proof "$red_proof" "$v1_red_proof"
bash scripts/local_proof_verify.sh --repository "$fixture" "$v1_red_proof" >/dev/null
for version in 1 2; do
  if [ "$version" -eq 1 ]; then status_source="$v1_red_proof"; else status_source="$red_proof"; fi
  for code in 00 007 256 999 18446744073709551616; do
    status_tamper="$base/status-v$version-$code"
    cp -R "$status_source" "$status_tamper"
    awk -F= -v code="$code" '
      $1 == "check_exit" { print "check_exit=" code; next }
      { print }
    ' "$status_source/manifest.txt" > "$status_tamper/manifest.txt"
    printf '%s\n' "$code" > "$status_tamper/check-exit.txt"
    rehash "$status_tamper"
    expect_red "$status_tamper" "format-v$version shell status $code"
  done
done

for field in commit-after tree-after; do
  for kind in empty nonhex multiline; do
    snapshot_tamper="$base/$field-$kind"
    cp -R "$move_proof" "$snapshot_tamper"
    case "$kind" in
      empty) printf '' > "$snapshot_tamper/$field.txt" ;;
      nonhex) printf 'not-a-git-object\n' > "$snapshot_tamper/$field.txt" ;;
      multiline)
        cat "$move_proof/$field.txt" > "$snapshot_tamper/$field.txt"
        printf 'extra-line\n' >> "$snapshot_tamper/$field.txt"
        ;;
    esac
    rehash "$snapshot_tamper"
    expect_red "$snapshot_tamper" "a void proof with $kind $field"
  done
done

bash "$source_root/scripts/tests/crate_verdicts_selftest.sh"

# Regression controls for fa-0hs4.22:
# 1) --resume-from with trailing slash preserves canonical sources/<id> layout,
#    and non-UTF-8 bytes in step logs decode identically in producer and verifier.
trailing_split1="$base/split-1-current"
trailing_split1_rc=0
FAKE_PROOF_MODE=split-1 bash scripts/local_proof.sh --output "$trailing_split1" >/dev/null || trailing_split1_rc=$?
[ "$trailing_split1_rc" -eq 2 ] || fail "trailing-slash split-1 setup did not exit 2 ($trailing_split1_rc)"
trailing_source_id="$("$LOCAL_PROOF_REAL_HASH" "$trailing_split1/SHA256SUMS" | awk '{print $1}')"
trailing_resume="$base/split-2-trailing-slash"
FAKE_PROOF_MODE=split-2 bash scripts/local_proof.sh --output "$trailing_resume" --resume-from "$trailing_split1/" \
  >"$base/trailing-resume.stdout" 2>"$base/trailing-resume.stderr" \
  || fail "resume-from with trailing slash failed ($(cat "$base/trailing-resume.stderr"))"
[ -f "$trailing_resume/sources/$trailing_source_id/manifest.txt" ] \
  || fail "trailing-slash resume missing flat sources/<id>/manifest.txt"
[ ! -d "$trailing_resume/sources/$trailing_source_id/$(basename "$trailing_split1")" ] \
  || fail "trailing-slash resume nested basename inside sources/<id>"
bash scripts/local_proof_verify.sh --repository "$fixture" "$trailing_resume" >/dev/null \
  || fail "trailing-slash resumed proof failed verification"

non_utf8_proof="$base/non-utf8-log"
cp -R "$compile_proof" "$non_utf8_proof"
python3 -B - "$non_utf8_proof" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
log_path = root / "steps/check.log"
raw = log_path.read_bytes() + b"\ncompiler stderr raw byte: \xff\xfe\n"
log_path.write_bytes(raw)
records = [json.loads(line) for line in (root / "step-verdicts.jsonl").read_text().splitlines()]
for rec in records:
    if rec["step"] == "check":
        rec["log_digest"] = hashlib.sha256(raw).hexdigest()
lines = [json.dumps(rec, separators=(",", ":")) for rec in records]
(root / "step-verdicts.jsonl").write_text("\n".join(lines) + "\n")
tools = [line for line in (root / "tools.txt").read_text().splitlines() if not line.startswith("step_verdict=")]
(root / "tools.txt").write_text("\n".join(tools + ["step_verdict=" + line for line in lines]) + "\n")
PY
rehash "$non_utf8_proof"
bash scripts/local_proof_verify.sh --repository "$fixture" --for-close "$non_utf8_proof" \
  >"$base/non-utf8.stdout" 2>"$base/non-utf8.stderr" \
  || fail "local_proof_verify.sh failed on step log containing non-UTF-8 bytes"
printf 'PASS local_proof_selftest::resume_from_preserves_flat_sources_and_non_utf8_log_parity\n'

# 2) --push-note failure to a missing origin remote is surfaced (non-zero exit), never swallowed.
push_fail_rc=0
FAKE_PROOF_MODE=pass bash scripts/local_proof.sh --output "$base/push-note-fail" --push-note \
  >"$base/push-note-fail.stdout" 2>"$base/push-note-fail.stderr" || push_fail_rc=$?
[ "$push_fail_rc" -ne 0 ] || fail "local_proof.sh swallowed --push-note failure to missing remote"
grep -Fq 'could not push refs/notes/fa-verdict to origin' "$base/push-note-fail.stderr" \
  || fail "local_proof.sh did not surface push-note diagnostic ($(cat "$base/push-note-fail.stderr"))"
printf 'PASS local_proof_selftest::note_write_failure_is_surfaced_not_swallowed\n'

genesis_control() {
  local control="$1" expected_producer="$2" expected_observer="$3"
  local proof="$base/genesis-$control" producer_rc=0 observer_rc=0
  FAKE_PROOF_MODE=genesis-controls FAKE_GENESIS_CASE="$control" bash scripts/local_proof.sh --output "$proof" \
    >"$base/genesis-$control.producer" 2>&1 || producer_rc=$?
  [ "$producer_rc" -eq "$expected_producer" ] || fail "Genesis $control producer: $producer_rc"
  bash scripts/local_proof_verify.sh --genesis HEAD --repository "$fixture" "$proof" \
    >"$base/genesis-$control.observed" 2>"$base/genesis-$control.verify-stderr" || observer_rc=$?
  [ "$observer_rc" -eq "$expected_observer" ] \
    || fail "Genesis $control observer: $observer_rc ($(cat "$base/genesis-$control.verify-stderr"))"
}

genesis_convergence_counts_proven_required_refusals() {
  genesis_control complete 0 0
  local observed="$base/genesis-complete.observed"
  [ "$(grep -Ec '^genesis_criterion=GEN-[0-9]+ PASS ' "$observed")" -eq 9 ] || fail "Genesis affirmative denominator"
  [ "$(grep -Ec '^genesis_criterion=GEN-(09|10) REFUSED cli ' "$observed")" -eq 2 ] || fail "Genesis required refusal denominator"
  grep -Fxq 'genesis=PASS' "$observed" || fail "Genesis all eleven failed aggregate"
}

genesis_convergence_rejects_unproved_or_incorrect_refusals() {
  genesis_control missing-lab 0 2
  genesis_control wrong-producer 0 2
  genesis_control ignored-refusal 0 2
  genesis_control failed-refusal 7 1
  genesis_control interrupted-refusal 7 2
  genesis_control duplicate-refusal 0 1
  grep -q '^genesis_criterion=GEN-06 UNRUN lab-campaign ' "$base/genesis-missing-lab.observed" || fail "missing lab satisfied Genesis"
  grep -q '^genesis_criterion=GEN-06 UNRUN lab-campaign ' "$base/genesis-wrong-producer.observed" || fail "wrong producer satisfied the lab"
  grep -q '^genesis_criterion=GEN-10 UNRUN cli ' "$base/genesis-ignored-refusal.observed" || fail "ignored refusal satisfied Genesis"
  grep -q '^genesis_criterion=GEN-09 FAIL cli ' "$base/genesis-failed-refusal.observed" || fail "incorrect refusal lost its FAIL"
  grep -q '^genesis_criterion=GEN-09 UNRUN cli ' "$base/genesis-interrupted-refusal.observed" || fail "interrupted refusal lost its UNRUN"
  grep -q '^genesis_criterion=GEN-09 FAIL cli ' "$base/genesis-duplicate-refusal.observed" || fail "duplicated refusal satisfied Genesis"
  if bash scripts/local_proof_verify.sh --genesis "$commit_a" --repository "$fixture" "$base/genesis-complete" \
    >"$base/genesis-stale.observed" 2>"$base/genesis-stale.verify-stderr"; then
    fail "a proof for another candidate satisfied Genesis"
  fi
  grep -q 'Genesis proof tree differs from the requested candidate' "$base/genesis-stale.verify-stderr" \
    || fail "stale Genesis proof did not reach the tree check"
}

genesis_convergence_counts_proven_required_refusals
printf 'PASS genesis_convergence_counts_proven_required_refusals\n'
genesis_convergence_rejects_unproved_or_incorrect_refusals
printf 'PASS genesis_convergence_rejects_unproved_or_incorrect_refusals\n'

# Acceptance test (`fa-0hs4.2`): split per-crate test runs resume without
# re-running already-passed crate jobs and compose into one full-scope verdict
# independently verified by local_proof_verify.sh --for-close; tampering either
# a kept receipt log or the composed test inventory is rejected.
resumed_crate_jobs_compose_one_full_scope_verdict() {
  local receipts_store="$base/crate-resume-receipts"
  local run_log="$base/crate-resume-runs.txt"
  local run1="$base/crate-resume-run1"
  local composed="$base/crate-resume-composed"
  mkdir -p "$receipts_store"
  : >"$run_log"

  local r1_rc=0
  CHECK_JOB_RECEIPTS_DIR="$receipts_store" FAKE_CRATE_RUN_LOG="$run_log" \
    FAKE_PROOF_MODE=crate-resume-1 bash scripts/local_proof.sh \
    --receipts-dir "$receipts_store" --output "$run1" \
    >"$base/crate-resume-1.stdout" 2>"$base/crate-resume-1.stderr" || r1_rc=$?
  [ "$r1_rc" -eq 2 ] || fail "crate-resume-1 did not exit 2 ($r1_rc: $(cat "$base/crate-resume-1.stderr"))"
  [ "$(grep -cx 'crate-alpha.lib' "$run_log" || true)" -eq 1 ] || fail "crate-resume-1 did not run crate-alpha.lib once"
  [ "$(grep -cx 'crate-beta.lib' "$run_log" || true)" -eq 0 ] || fail "crate-resume-1 unexpectedly ran crate-beta.lib"

  CHECK_JOB_RECEIPTS_DIR="$receipts_store" FAKE_CRATE_RUN_LOG="$run_log" \
    FAKE_PROOF_MODE=crate-resume-2 bash scripts/local_proof.sh \
    --receipts-dir "$receipts_store" --output "$composed" --resume-from "$run1" \
    >"$base/crate-resume-2.stdout" 2>"$base/crate-resume-2.stderr" \
    || fail "crate-resume-2 failed ($(cat "$base/crate-resume-2.stderr"))"

  [ "$(grep -cx 'crate-alpha.lib' "$run_log" || true)" -eq 1 ] \
    || fail "crate-resume-2 re-ran already-passed crate-alpha.lib"
  [ "$(grep -cx 'crate-beta.lib' "$run_log" || true)" -eq 1 ] \
    || fail "crate-resume-2 did not run pending crate-beta.lib"

  bash scripts/local_proof_verify.sh --repository "$fixture" --for-close "$composed" \
    >"$base/crate-resume-verify.stdout" 2>"$base/crate-resume-verify.stderr" \
    || fail "composed resumed crate verdict failed --for-close ($(cat "$base/crate-resume-verify.stderr"))"
  grep -Fxq 'scope=full' "$base/crate-resume-verify.stdout" \
    || fail "composed resumed crate verdict did not report scope=full"

  # Planted tamper 1: altering a kept crate receipt log must fail verification even after rehash.
  local tampered_receipt="$base/crate-resume-tampered-receipt"
  cp -R "$composed" "$tampered_receipt"
  local first_log
  first_log="$(find "$tampered_receipt/job-receipts/logs" -type f | head -n 1)"
  [ -n "$first_log" ] || fail "composed proof missing job-receipts/logs"
  printf '\nforged line\n' >>"$first_log"
  rehash "$tampered_receipt"
  if bash scripts/local_proof_verify.sh --repository "$fixture" --for-close "$tampered_receipt" \
    >"$base/crate-resume-tamper1.stdout" 2>"$base/crate-resume-tamper1.stderr"; then
    fail "verifier accepted tampered kept crate receipt log"
  fi

  # Planted tamper 2: dropping one crate's test from composed test.log must fail --for-close.
  local tampered_inv="$base/crate-resume-tampered-inv"
  cp -R "$composed" "$tampered_inv"
  python3 -B - "$tampered_inv" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
log_path = root / "steps/test.log"
filtered = "\n".join(
    line for line in log_path.read_text(encoding="utf-8").splitlines()
    if "beta::t2" not in line
) + "\n"
raw = filtered.encode("utf-8")
log_path.write_bytes(raw)
records = [json.loads(line) for line in (root / "step-verdicts.jsonl").read_text().splitlines()]
for rec in records:
    if rec["step"] == "test":
        rec["log_digest"] = hashlib.sha256(raw).hexdigest()
lines = [json.dumps(rec, separators=(",", ":")) for rec in records]
(root / "step-verdicts.jsonl").write_text("\n".join(lines) + "\n")
tools = [line for line in (root / "tools.txt").read_text().splitlines() if not line.startswith("step_verdict=")]
(root / "tools.txt").write_text("\n".join(tools + ["step_verdict=" + line for line in lines]) + "\n")
PY
  rehash "$tampered_inv"
  if bash scripts/local_proof_verify.sh --repository "$fixture" --for-close "$tampered_inv" \
    >"$base/crate-resume-tamper2.stdout" 2>"$base/crate-resume-tamper2.stderr"; then
    fail "verifier accepted composed test.log missing a crate's test"
  fi
}

resumed_crate_jobs_compose_one_full_scope_verdict
printf 'PASS local_proof_selftest::resumed_crate_jobs_compose_one_full_scope_verdict\n'

printf 'PASS local-proof v3 semantic controls (verified partial reuse, retained provenance, legacy verification, git notes, bead-close attribution, and refusal of unproved per-crate verdicts)\n'
printf 'fixture=%s\n' "$fixture"
printf 'pass_proof=%s\n' "$pass_proof"
printf 'split2_proof=%s\n' "$split2_proof"
printf 'v1_proof=%s\n' "$v1_proof"
printf 'red_proof=%s\n' "$red_proof"
printf 'void_proof=%s\n' "$move_proof"
printf 'tamper_root=%s\n' "$base"
