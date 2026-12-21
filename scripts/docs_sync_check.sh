#!/usr/bin/env bash
# =============================================================================
# scripts/docs_sync_check.sh — G0 README/AGENTS synchronization check (fa-vz7e)
#
# Verifies under scripts/lib/gate_verdict.sh:
#   (a) Every FA-* marker in README.md and AGENTS.md resolves against registries/*.toml
#   (b) Every present-tense `fa ` command above `## TL;DR` in README.md exists in verbs.toml
#   (c) README.md status line (`> **Status (YYYY-MM-DD):`) carries a date within 7 days
#       of the latest verdict note / Verified-at line
#   (d) AGENTS.md's check-sh-steps list equals scripts/check.sh's CANONICAL_STEPS header
#       and every step is invoked in scripts/check.sh
#
# Logs every mismatch with file:line on both sides.
# A default repository check also runs --self-test; fixtures are retained.
# =============================================================================

set -uo pipefail

# Use file-backed here-documents on macOS Bash 5.1 and later. A pipe-backed
# write can stall before the Python evaluator or its fixture reader starts.
if [[ "$OSTYPE" == darwin* ]] && (( BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 1 )); then
  export BASH_COMPAT=5.0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/gate_verdict.sh
source "$ROOT/scripts/lib/gate_verdict.sh"

REQUIRE_FRESH_VERDICT=0
TARGET_ROOT="$ROOT"
RUN_SELFTEST=0
if [ "$#" -eq 0 ]; then
  RUN_SELFTEST=1
else
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --self-test)
        TARGET_ROOT="--self-test"
        shift
        ;;
      --require-fresh-verdict)
        REQUIRE_FRESH_VERDICT=1
        shift
        ;;
      *)
        TARGET_ROOT="$1"
        shift
        ;;
    esac
  done
fi
if [ "$TARGET_ROOT" = --self-test ]; then
  gate_init "docs-sync-selftest"
else
  gate_init "docs-sync"
fi

if ! command -v python3 >/dev/null 2>&1; then
  gate_unrun "docs-sync" "python3 is not installed"
  gate_verdict
  exit $?
fi

if [ "$TARGET_ROOT" = --self-test ]; then
  python3 - "$ROOT" <<'PY'
import os
import pathlib
import subprocess
import sys
import tempfile

source = pathlib.Path(sys.argv[1])
base = pathlib.Path(tempfile.mkdtemp(prefix="fa-docs-sync-selftest-"))
registry = '''[global]
flags = ["--token", "--book"]
switches = ["--json"]
flag_aliases = ["--robot=--json"]
[[verb]]
name = "period"
subcommands = ["close"]
'''
cases = [
    ("plain", "fa period close FY2026-P03", 0, "PASS readme-commands"),
    ("registered-prefix", 'fa --token "controller token" --book ./book --json period close FY2026-P03', 0, "PASS readme-commands"),
    ("inline-alias-prefix", "fa --token=controller.token --robot period close FY2026-P03", 0, "PASS readme-commands"),
    ("inline-comment", "fa period close FY2026-P03 # the document's range", 0, "PASS readme-commands"),
    ("quoted-hash", 'fa --token "controller#1 token" period close FY2026-P03', 0, "PASS readme-commands"),
    ("broken-quote", 'fa --token "broken period close', 1, "malformed command"),
    ("unknown-prefix", "fa --invented t period close", 1, "unregistered verb `--invented`"),
    ("missing-value", "fa --token", 1, "needs a value"),
    ("unknown-verb", "fa --token t invented", 1, "unregistered verb `invented`"),
    ("unknown-subcommand", "fa --token t period teleport", 1, "missing valid subcommand"),
    ("evaluator-failure", "fa period close FY2026-P03", 1, "Python evaluation failed"),
    ("missing-files", "", 2, "missing required file"),
]
failures = 0
for name, command, expected, diagnostic in cases:
    fixture = base / name
    fixture.mkdir()
    if name != "missing-files":
        (fixture / "registries").mkdir()
        (fixture / "scripts").mkdir()
        (fixture / "registries/verbs.toml").write_text(registry)
        (fixture / "scripts/check.sh").write_text("# CANONICAL_STEPS: fmt\n")
        (fixture / "AGENTS.md").write_text("<!-- check-sh-steps: fmt -->\n")
        date = "2026-99-99" if name == "evaluator-failure" else "2026-10-25"
        (fixture / "README.md").write_text(f"> **Status ({date}):** fixture\n```bash\n{command}\n```\n## TL;DR\n")
    result = subprocess.run(["bash", str(source / "scripts/docs_sync_check.sh"), str(fixture)],
                            cwd=source, text=True, capture_output=True)
    (base / (name + ".stdout")).write_text(result.stdout)
    (base / (name + ".stderr")).write_text(result.stderr)
    if result.returncode == expected and diagnostic in result.stdout + result.stderr:
        print(f"PASS docs_sync_selftest::{name} exit={result.returncode}")
    else:
        failures += 1
        print(f"FAIL docs_sync_selftest::{name} expected={expected} actual={result.returncode}; logs={base}")

# Chronological refs/notes/fa-verdict selection control (fa-0hs4.21):
# Ensure an older note on a hex-high commit OID never shadows a newer note on
# a hex-lower commit OID, while genuinely stale notes (>7 days) still fail.
note_fixture = base / "chronological-notes"
note_fixture.mkdir()
(note_fixture / "registries").mkdir()
(note_fixture / "scripts").mkdir()
(note_fixture / "registries/verbs.toml").write_text(registry)
(note_fixture / "scripts/check.sh").write_text("# CANONICAL_STEPS: fmt\n")
(note_fixture / "AGENTS.md").write_text("<!-- check-sh-steps: fmt -->\n")
(note_fixture / "README.md").write_text("> **Status (2026-10-25):** fixture\n## TL;DR\n")
subprocess.run(["git", "init", "-q", "-b", "main"], cwd=note_fixture, check=True)
subprocess.run(["git", "config", "user.name", "Docs Sync Selftest"], cwd=note_fixture, check=True)
subprocess.run(["git", "config", "user.email", "docs-sync@example.invalid"], cwd=note_fixture, check=True)
subprocess.run(["git", "add", "."], cwd=note_fixture, check=True)
subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=note_fixture, check=True)
commits = []
for idx in range(24):
    subprocess.run(
        ["git", "commit", "-q", "--allow-empty", "-m", f"c-{idx}"],
        cwd=note_fixture,
        check=True,
    )
    commits.append(
        subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=note_fixture, text=True).strip()
    )
hex_sorted = sorted(commits)
hex_low, hex_high = hex_sorted[0], hex_sorted[-1]
assert hex_low < hex_high
# Put OLDER note (2026-10-01, 24 days stale) on hex_high (which `git notes list` prints LAST!)
# and NEWER note (2026-10-24, 1 day old) on hex_low.
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
     f"fa-verdict v3\nverdict=pass\ncommit={hex_high}\nfinished_utc=2026-10-01T12:00:00Z\n", hex_high],
    cwd=note_fixture,
    check=True,
)
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
     f"fa-verdict v3\nverdict=pass\ncommit={hex_low}\nfinished_utc=2026-10-24T12:00:00Z\n", hex_low],
    cwd=note_fixture,
    check=True,
)
res_fresh = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
# Now flip hex_low to 2026-10-05 so BOTH notes are >7 days stale vs 2026-10-25 -> must FAIL!
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
     f"fa-verdict v3\nverdict=pass\ncommit={hex_low}\nfinished_utc=2026-10-05T12:00:00Z\n", hex_low],
    cwd=note_fixture,
    check=True,
)
res_stale = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
# Negative control: README claiming `Verified at ...: PASS` while latest verdict note is RED must fail.
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
     f"fa-verdict v3\nverdict=red\ncommit={hex_low}\nfinished_utc=2026-10-25T12:00:00Z\n", hex_low],
    cwd=note_fixture,
    check=True,
)
(note_fixture / "README.md").write_text(
    f"> <!-- fa-verified-status -->Verified at {hex_low[:12]} (2026-10-25): PASS\n"
    "> **Status (2026-10-25):** fixture\n## TL;DR\n"
)
res_false_pass = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
# Negative control (fa-r8zg.7): selftest-only verdict=pass note (no Rust step=test PASS) must fail.
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m",
     f"fa-verdict v3\nverdict=pass\ncommit={hex_low}\ntest_inventory_digest=none\nfinished_utc=2026-10-25T12:00:00Z\n", hex_low],
    cwd=note_fixture,
    check=True,
)
res_selftest_pass = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
# Authentic Rust PASS control + stale-PASS-vs-HEAD-commit-date negative control (fa-r8zg.7).
# Finish after the selftest-only note above. Equal timestamps would let
# random fixture commit hashes select the wrong control on some runs.
env_old = dict(os.environ, GIT_AUTHOR_DATE="2026-10-25T12:00:00Z", GIT_COMMITTER_DATE="2026-10-25T12:00:00Z")
subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "authentic-pass-base"], cwd=note_fixture, env=env_old, check=True)
auth_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=note_fixture, text=True).strip()
auth_note = (
    f"fa-verdict v3\nverdict=pass\ncommit={auth_commit}\n"
    "test_inventory_digest=deadbeef0123456789\n"
    'step_verdict={"step":"test","status":"PASS"}\n'
    "finished_utc=2026-10-25T12:00:01Z\n"
)
subprocess.run(
    ["git", "notes", "--ref=refs/notes/fa-verdict", "add", "-f", "-m", auth_note, auth_commit],
    cwd=note_fixture,
    check=True,
)
(note_fixture / "README.md").write_text(
    f"> <!-- fa-verified-status -->Verified at {auth_commit[:12]} (2026-10-25): PASS\n"
    "> **Status (2026-10-25):** fixture\n## TL;DR\n"
)
res_auth_fresh = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
env_later = dict(os.environ, GIT_AUTHOR_DATE="2026-11-15T12:00:00Z", GIT_COMMITTER_DATE="2026-11-15T12:00:00Z")
subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "advance-head-21d"], cwd=note_fixture, env=env_later, check=True)
res_stale_pass_head = subprocess.run(
    ["bash", str(source / "scripts/docs_sync_check.sh"), str(note_fixture)],
    cwd=source, text=True, capture_output=True
)
if (
    res_fresh.returncode == 0
    and "within 7 days of 2026-10-24 (1d)" in res_fresh.stdout + res_fresh.stderr
    and res_stale.returncode == 1
    and f"refs/notes/fa-verdict({hex_low[:12]})" in res_stale.stdout + res_stale.stderr
    and "FAIL readme-status-date" in res_stale.stdout + res_stale.stderr
    and res_false_pass.returncode == 1
    and "claims PASS while latest refs/notes/fa-verdict" in res_false_pass.stdout + res_false_pass.stderr
    and res_selftest_pass.returncode == 1
    and "lacks an authentic Rust test PASS witness" in res_selftest_pass.stdout + res_selftest_pass.stderr
    and res_auth_fresh.returncode == 0
    and res_stale_pass_head.returncode == 1
    and "behind HEAD commit date" in res_stale_pass_head.stdout + res_stale_pass_head.stderr
):
    print("PASS docs_sync_selftest::chronological-notes exit=0")
else:
    failures += 1
    print(
        "FAIL docs_sync_selftest::chronological-notes "
        f"fresh_rc={res_fresh.returncode} stale_rc={res_stale.returncode} "
        f"false_pass_rc={res_false_pass.returncode} selftest_pass_rc={res_selftest_pass.returncode} "
        f"auth_fresh_rc={res_auth_fresh.returncode} stale_pass_head_rc={res_stale_pass_head.returncode}"
    )

print(f"fixtures={base}")
print(f"cases={len(cases) + 1} failures={failures}")
sys.exit(1 if failures else 0)
PY
  selftest_rc=$?
  if [ "$selftest_rc" -eq 0 ]; then
    gate_pass "docs-sync-selftest" "all registry-prefix and evaluator-failure controls executed"
    gate_pass "docs_sync_check::selftest_hex_high_older_verdict_note_does_not_shadow_newer_note" "chronological fa-verdict note selection verified with stale-note negative control"
  else
    gate_fail "docs-sync-selftest" "controls failed (exit $selftest_rc)"
  fi
  gate_verdict
  exit $?
fi

if [ "$RUN_SELFTEST" -eq 1 ]; then
  bash "$ROOT/scripts/docs_sync_check.sh" --self-test
  selftest_rc=$?
  if [ "$selftest_rc" -ne 0 ]; then
    gate_fail "docs-sync-selftest" "controls failed (exit $selftest_rc)"
  fi
fi

evaluate_docs() {
  python3 - "$TARGET_ROOT" "$REQUIRE_FRESH_VERDICT" <<'PY'
import datetime
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
require_fresh_verdict = len(sys.argv) > 2 and sys.argv[2] == "1"
readme_path = root / "README.md"
agents_path = root / "AGENTS.md"
check_sh_path = root / "scripts" / "check.sh"
reg_dir = root / "registries"

for p in (readme_path, agents_path, check_sh_path, reg_dir / "verbs.toml"):
    if not p.is_file():
        print(f"UNRUN\tdocs-sync\tmissing required file {p}")
        sys.exit(0)

readme_text = readme_path.read_text(encoding="utf-8")
agents_text = agents_path.read_text(encoding="utf-8")
check_sh_text = check_sh_path.read_text(encoding="utf-8")

# (a) Collect all FA-* markers across registries/*.toml
known_markers = set()
for tf in reg_dir.glob("*.toml"):
    tcontent = tf.read_text(encoding="utf-8")
    for m in re.finditer(r'"(FA-[A-Z]+-[0-9]{2,}[A-Za-z0-9_-]*)"', tcontent):
        known_markers.add(m.group(1))

prefixes = (
    "FA-CON-", "FA-INV-", "FA-EVID-", "FA-CAL-", "FA-CFG-", "FA-REF-",
    "FA-THR-", "FA-TB-", "FA-TV-", "FA-PROOF-", "FA-MODEL-", "FA-SLO-", "FA-ART-",
)
marker_re = re.compile(r"\b(FA-[A-Z]+-[0-9]{2,})\b")

marker_mismatches = []
marker_count = 0
for rel_name, doc_text in (("README.md", readme_text), ("AGENTS.md", agents_text)):
    for lineno, line in enumerate(doc_text.splitlines(), 1):
        for m in marker_re.finditer(line):
            tok = m.group(1)
            if any(tok.startswith(p) for p in prefixes):
                marker_count += 1
                if tok not in known_markers:
                    marker_mismatches.append(f"{rel_name}:{lineno}: unresolved marker `{tok}` (not in registries/*.toml)")

if marker_mismatches:
    for msg in marker_mismatches:
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
    print(f"FAIL\tmarkers-resolve\t{marker_mismatches[0]}")
else:
    print(f"PASS\tmarkers-resolve\tall {marker_count} FA-* markers in README.md and AGENTS.md resolve")

# (b) Every `fa ` command in fenced shell blocks above `## TL;DR` in README.md exists in verbs.toml
verbs_text = (reg_dir / "verbs.toml").read_text(encoding="utf-8")
global_match = re.search(r"^\[global\]\s*\n(.*?)(?=^\[|\Z)", verbs_text, re.M | re.S)
global_text = global_match.group(1) if global_match else ""
def global_values(field):
    match = re.search(r"^" + field + r"\s*=\s*\[([^\]]*)\]", global_text, re.M)
    return re.findall(r'"([^"]+)"', match.group(1)) if match else []
global_flags = set(global_values("flags"))
global_switches = set(global_values("switches"))
flag_aliases = dict(value.split("=", 1) for value in global_values("flag_aliases"))
verb_subs = {}
for block in verbs_text.split("[[verb]]")[1:]:
    nm = re.search(r'^\s*name\s*=\s*"([^"]+)"', block, re.M)
    subs_m = re.search(r'^\s*subcommands\s*=\s*\[([^\]]*)\]', block, re.M)
    if nm:
        vname = nm.group(1)
        subs = re.findall(r'"([^"]+)"', subs_m.group(1)) if subs_m else []
        verb_subs[vname] = set(subs)

aliases = {}
for block in verbs_text.split("[[alias]]")[1:]:
    fr = re.search(r'^\s*from\s*=\s*\[([^\]]*)\]', block, re.M)
    to = re.search(r'^\s*to\s*=\s*\[([^\]]*)\]', block, re.M)
    if fr and to:
        from_words = tuple(re.findall(r'"([^"]+)"', fr.group(1)))
        to_words = re.findall(r'"([^"]+)"', to.group(1))
        if from_words:
            aliases[from_words] = to_words

above_tldr = readme_text.split("\n## TL;DR\n")[0]
in_fence = None
pending = ""
pending_line = 0
cmd_mismatches = []
cmd_count = 0

for lineno, raw in enumerate(above_tldr.splitlines(), 1):
    if raw.startswith("```"):
        lang = raw[3:].strip()
        if in_fence is None:
            in_fence = lang in ("", "bash", "sh", "shell", "console")
        else:
            in_fence = None
        pending = ""
        continue
    if in_fence is not True:
        continue
    part = raw.strip()
    if not part or part.startswith("#"):
        continue
    if not pending:
        pending_line = lineno
        joined = part
    else:
        joined = f"{pending} {part}"
    if joined.endswith(chr(92)):
        pending = joined[:-1].rstrip()
        continue
    pending = ""
    if not joined.startswith("fa "):
        continue
    cmd_count += 1
    try:
        words = shlex.split(joined, comments=True)[1:]
    except ValueError as error:
        cmd_mismatches.append(f"README.md:{pending_line}: malformed command `{joined}`: {error}")
        continue
    # The same registry defines global prefixes accepted by the real CLI.
    # Consume only registered options; an unknown prefix still fails below.
    while words:
        name, equals, _value = words[0].partition("=")
        name = flag_aliases.get(name, name)
        if name in global_flags:
            if not equals and len(words) < 2:
                cmd_mismatches.append(f"README.md:{pending_line}: global flag `{name}` needs a value")
                words = []
                break
            words = words[1 if equals else 2:]
        elif name in global_switches:
            if equals:
                cmd_mismatches.append(f"README.md:{pending_line}: global switch `{name}` takes no value")
                words = []
                break
            words = words[1:]
        else:
            break
    if not words:
        continue
    # Expand alias (2-word then 1-word)
    if len(words) >= 2 and (words[0], words[1]) in aliases:
        words = aliases[(words[0], words[1])] + words[2:]
    elif (words[0],) in aliases:
        words = aliases[(words[0],)] + words[1:]
    vname = words[0]
    if vname not in verb_subs:
        cmd_mismatches.append(
            f"README.md:{pending_line}: command `{joined}` uses unregistered verb `{vname}` (not in registries/verbs.toml:1)"
        )
        continue
    subs = verb_subs[vname]
    if subs and (len(words) < 2 or words[1] not in subs):
        cmd_mismatches.append(
            f"README.md:{pending_line}: command `{joined}` missing valid subcommand for `{vname}` (expected one of {sorted(subs)} in registries/verbs.toml:1)"
        )

if cmd_mismatches:
    for msg in cmd_mismatches:
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
    print(f"FAIL\treadme-commands\t{cmd_mismatches[0]}")
else:
    print(f"PASS\treadme-commands\tall {cmd_count} present-tense `fa` commands above `## TL;DR` resolve against verbs.toml")

# (c) README status line date within 7 days of last verdict note / Verified-at line
def rust_test_pass(note):
    """Read the actual test step. Nested diagnostic statuses are unrelated."""
    statuses = []
    for line in note.splitlines():
        if not line.startswith(("step_verdict=", "{")):
            continue
        try:
            step = json.loads(line.removeprefix("step_verdict="))
        except json.JSONDecodeError:
            continue
        if isinstance(step, dict) and step.get("step") == "test":
            statuses.append(step.get("status"))
    return statuses == ["PASS"]


status_line_no = 0
status_date_str = ""
verified_line_no = 0
verified_sha_str = ""
verified_date_str = ""
verified_status_str = ""
for lineno, line in enumerate(readme_text.splitlines(), 1):
    m_st = re.search(r"\*\*Status\s*\((\d{4}-\d{2}-\d{2})\):", line)
    if m_st and not status_date_str:
        status_line_no = lineno
        status_date_str = m_st.group(1)
    m_vf = re.search(r"Verified at ([0-9a-f]+)\s*\((\d{4}-\d{2}-\d{2})\):\s*([A-Za-z]+)", line)
    if m_vf and not verified_date_str:
        verified_line_no = lineno
        verified_sha_str = m_vf.group(1)
        verified_date_str = m_vf.group(2)
        verified_status_str = m_vf.group(3).upper()

if not status_date_str:
    print("LOG\tDOCS_SYNC_MISMATCH README.md:1: missing `> **Status (YYYY-MM-DD):` line")
    print("FAIL\treadme-status-date\tREADME.md:1: missing `> **Status (YYYY-MM-DD):` status line")
else:
    status_dt = datetime.date.fromisoformat(status_date_str)
    ref_dt = datetime.date.fromisoformat(verified_date_str) if verified_date_str else status_dt
    ref_loc = f"README.md:{verified_line_no}" if verified_line_no else "refs/notes/fa-verdict"
    latest_note_verdict = None
    latest_note_commit = None
    latest_note_has_rust_test_pass = False
    latest_note_blocking_step = "unobserved"
    cited_commit = None
    cited_pass = False
    if verified_status_str == "PASS":
        resolved = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", verified_sha_str + "^{commit}"],
            capture_output=True, text=True,
        )
        if resolved.returncode == 0:
            cited_commit = resolved.stdout.strip()
    head_dt = None
    p_head = subprocess.run(
        ["git", "-C", str(root), "show", "-s", "--format=%cs", "HEAD"],
        capture_output=True,
        text=True,
    )
    if p_head.returncode == 0 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", p_head.stdout.strip()):
        head_dt = datetime.date.fromisoformat(p_head.stdout.strip())
    # Also check chronologically latest refs/notes/fa-verdict note date if git repo is available.
    # `git notes list` sorts alphabetically by target commit hex OID, not execution time.
    p = subprocess.run(["git", "-C", str(root), "notes", "--ref=refs/notes/fa-verdict", "list"], capture_output=True, text=True)
    if p.returncode == 0 and p.stdout.strip():
        latest_note = None
        for row in p.stdout.strip().splitlines():
            parts = row.split()
            if len(parts) != 2:
                continue
            commit = parts[1]
            p2 = subprocess.run(["git", "-C", str(root), "notes", "--ref=refs/notes/fa-verdict", "show", commit], capture_output=True, text=True)
            if p2.returncode != 0:
                continue
            m_ts = re.search(r"^finished_utc=(\S+)", p2.stdout, re.M)
            if not m_ts:
                continue
            m_vd = re.search(r"^verdict=(\S+)", p2.stdout, re.M)
            verdict_val = m_vd.group(1).lower() if m_vd else "unknown"
            m_inv = re.search(r"^test_inventory_digest=(\S+)", p2.stdout, re.M)
            inv_val = m_inv.group(1).lower() if m_inv else "none"
            has_rust_test_pass = inv_val != "none" and rust_test_pass(p2.stdout)
            fail_steps = []
            unrun_steps = []
            for sline in p2.stdout.splitlines():
                if not sline.startswith("step_verdict="):
                    continue
                try:
                    srec = json.loads(sline.removeprefix("step_verdict="))
                except json.JSONDecodeError:
                    continue
                if isinstance(srec, dict) and isinstance(srec.get("step"), str):
                    st = srec.get("status")
                    if st == "FAIL":
                        fail_steps.append(srec["step"])
                    elif st == "UNRUN":
                        unrun_steps.append(srec["step"])
            if fail_steps:
                note_blocking_step = ",".join(fail_steps)
            elif unrun_steps:
                note_blocking_step = ",".join(unrun_steps)
            elif verdict_val == "pass":
                note_blocking_step = "none"
            else:
                note_blocking_step = verdict_val
            stamp = m_ts.group(1)
            try:
                when = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                day = when.date()
            except ValueError:
                m_day = re.match(r"^(\d{4}-\d{2}-\d{2})", stamp)
                if not m_day:
                    continue
                day = datetime.date.fromisoformat(m_day.group(1))
                when = datetime.datetime.combine(day, datetime.time.min, tzinfo=datetime.timezone.utc)
            if when.tzinfo is None:
                when = when.replace(tzinfo=datetime.timezone.utc)
            if commit == cited_commit:
                cited_pass = (
                    verdict_val == "pass" and has_rust_test_pass
                    and f"commit={commit}" in p2.stdout.splitlines()
                )
            cand = (when, commit, day, verdict_val, has_rust_test_pass, note_blocking_step)
            if latest_note is None or cand[:2] > latest_note[:2]:
                latest_note = cand
        if latest_note is not None:
            ref_dt = latest_note[2]
            latest_note_commit = latest_note[1]
            ref_loc = f"refs/notes/fa-verdict({latest_note_commit[:12]})"
            latest_note_verdict = latest_note[3]
            latest_note_has_rust_test_pass = latest_note[4]
            latest_note_blocking_step = latest_note[5]
    delta_days = abs((ref_dt - status_dt).days)
    head_drift_days = (head_dt - ref_dt).days if head_dt is not None else 0
    verified_is_ancestor = True
    commits_behind = 0
    anchor_commit = verified_sha_str or (latest_note_commit or "")
    if anchor_commit and head_dt is not None:
        p_anc = subprocess.run(
            ["git", "-C", str(root), "merge-base", "--is-ancestor", anchor_commit, "HEAD"],
            capture_output=True,
            text=True,
        )
        verified_is_ancestor = p_anc.returncode == 0
        if verified_is_ancestor:
            p_cnt = subprocess.run(
                ["git", "-C", str(root), "rev-list", "--count", f"{anchor_commit}..HEAD"],
                capture_output=True,
                text=True,
            )
            if p_cnt.returncode == 0 and p_cnt.stdout.strip().isdigit():
                commits_behind = int(p_cnt.stdout.strip())
    if verified_status_str == "PASS" and latest_note_verdict is None:
        msg = f"README.md:{verified_line_no}: claims PASS with no refs/notes/fa-verdict note present"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif verified_status_str == "PASS" and latest_note_verdict != "pass":
        msg = f"README.md:{verified_line_no}: claims PASS while latest refs/notes/fa-verdict ({ref_loc}) is verdict={latest_note_verdict}"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif verified_status_str == "PASS" and latest_note_verdict == "pass" and not latest_note_has_rust_test_pass:
        msg = f"README.md:{verified_line_no}: claims PASS while latest refs/notes/fa-verdict ({ref_loc}) lacks an authentic Rust test PASS witness"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif verified_status_str == "PASS" and anchor_commit and head_dt is not None and not verified_is_ancestor:
        msg = f"README.md:{verified_line_no}: claims PASS for commit {anchor_commit[:12]} which is not an ancestor of HEAD"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif verified_status_str == "PASS" and not cited_pass:
        msg = f"README.md:{verified_line_no}: cited commit {verified_sha_str} lacks its own matching fa-verdict PASS with a Rust test witness"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif verified_status_str == "PASS" and head_dt is not None and head_drift_days > 7:
        msg = f"README.md:{verified_line_no}: claims PASS from {ref_dt.isoformat()} ({ref_loc}), which is {head_drift_days} days ({commits_behind} commits) behind HEAD commit date {head_dt.isoformat()}; max allowed is 7 days"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    elif require_fresh_verdict and head_dt is not None and head_drift_days > 7:
        msg = (
            f"README.md:{status_line_no}: verdict date {ref_dt.isoformat()} ({ref_loc}) is "
            f"{head_drift_days} days ({commits_behind} commits) behind HEAD commit date "
            f"{head_dt.isoformat()}; max allowed is 7 days"
        )
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-verdict-stale\t{msg}")
    elif delta_days > 7:
        msg = f"README.md:{status_line_no}: Status date {status_date_str} is {delta_days} days from verdict date {ref_dt.isoformat()} ({ref_loc}); max allowed is 7 days"
        print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
        print(f"FAIL\treadme-status-date\t{msg}")
    else:
        if head_dt is not None and head_drift_days > 7:
            print(
                f"LOG\tDOCS_SYNC_STALE_VERDICT status={verified_status_str or 'UNDECLARED'} "
                f"verdict_date={ref_dt.isoformat()} head_date={head_dt.isoformat()} "
                f"drift_days={head_drift_days} commits_behind={commits_behind}"
            )
        print(f"PASS\treadme-status-date\tREADME.md:{status_line_no} status date {status_date_str} is within 7 days of {ref_dt.isoformat()} ({delta_days}d)")

# (d) AGENTS.md list of check.sh steps equals scripts/check.sh CANONICAL_STEPS header
agents_steps_line = 0
agents_steps = []
for lineno, line in enumerate(agents_text.splitlines(), 1):
    m = re.search(r"<!--\s*check-sh-steps:\s*(.*?)-->", line)
    if m:
        agents_steps_line = lineno
        agents_steps = [s.strip() for s in m.group(1).split(",") if s.strip()]
        break

check_steps_line = 0
check_steps = []
for lineno, line in enumerate(check_sh_text.splitlines(), 1):
    m = re.match(r"^#\s*CANONICAL_STEPS:\s*(.+)$", line)
    if m:
        check_steps_line = lineno
        check_steps = [s.strip() for s in m.group(1).split(",") if s.strip()]
        break

if not agents_steps or not check_steps:
    msg = f"AGENTS.md:{agents_steps_line} or scripts/check.sh:{check_steps_line} missing canonical step list"
    print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
    print(f"FAIL\tcheck-steps-sync\t{msg}")
elif agents_steps != check_steps:
    msg = (
        f"AGENTS.md:{agents_steps_line} step list {agents_steps} != "
        f"scripts/check.sh:{check_steps_line} CANONICAL_STEPS {check_steps}"
    )
    print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
    print(f"FAIL\tcheck-steps-sync\t{msg}")
else:
    print(
        f"PASS\tcheck-steps-sync\tAGENTS.md:{agents_steps_line} and scripts/check.sh:{check_steps_line} agree on all {len(check_steps)} steps"
    )

# (e) Work-graph evidence-cycle / release-closure gate and closure-health summary (fa-r8zg.17)
rwg_script = root / "scripts" / "release_work_graph.py"
if (
    rwg_script.is_file()
    and (root / ".beads" / "issues.jsonl").is_file()
    and (root / "registries" / "scoreboard.toml").is_file()
):
    has_head_beads = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD:.beads/issues.jsonl"],
        capture_output=True,
        text=True,
    )
    if has_head_beads.returncode == 0:
        rwg_proc = subprocess.run(
            [sys.executable, "-B", str(rwg_script), "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        rwg_data = {}
        try:
            rwg_data = json.loads(rwg_proc.stdout) if rwg_proc.stdout.strip() else {}
        except json.JSONDecodeError:
            rwg_data = {}
        ch = rwg_data.get("closure_health") or {}
        days_closed = ch.get("days_since_last_closure")
        days_str = str(days_closed) if days_closed is not None else "unknown"
        waiting_str = str(ch.get("live_waiting_on_verdict", "unknown"))
        missing_at_str = str(ch.get("live_missing_acceptance_tests_count", "unknown"))
        blocking_step = locals().get("latest_note_blocking_step", "unobserved")
        print(
            f"LOG\tCLOSURE_HEALTH days_since_last_closure={days_str} "
            f"live_waiting_on_verdict={waiting_str} "
            f"missing_acceptance_tests={missing_at_str} "
            f"blocking_step={blocking_step}"
        )
        if rwg_proc.returncode == 0:
            print(
                f"PASS\twork-graph-evidence\trelease_work_graph.py HEAD PASS "
                f"(days_since_last_closure={days_str}, live_waiting_on_verdict={waiting_str}, "
                f"missing_acceptance_tests={missing_at_str}, blocking_step={blocking_step})"
            )
        elif rwg_proc.returncode == 1:
            reason = rwg_data.get("reason", "unknown")
            cycle = rwg_data.get("cycle")
            extra = f" cycle={' -> '.join(cycle)}" if isinstance(cycle, list) and cycle else ""
            msg = f"release_work_graph.py HEAD failed: reason={reason}{extra}"
            print(f"LOG\tDOCS_SYNC_MISMATCH {msg}")
            print(f"FAIL\twork-graph-evidence\t{msg}")
        else:
            reason = rwg_data.get("reason") or rwg_proc.stderr.strip() or f"exit {rwg_proc.returncode}"
            print(f"UNRUN\twork-graph-evidence\trelease_work_graph.py HEAD unrun: {reason}")
PY
}

EVAL_LINES="$(evaluate_docs)"
eval_rc=$?
if [ "$eval_rc" -ne 0 ]; then
  gate_fail "docs-sync" "Python evaluation failed (exit $eval_rc); no complete evaluation"
  gate_verdict
  exit $?
fi

while IFS=$'\t' read -r kind step detail; do
  [ -z "$kind" ] && continue
  case "$kind" in
    LOG)
      printf '%s\n' "$step"
      ;;
    PASS)
      gate_pass "$step" "$detail"
      ;;
    FAIL)
      gate_fail "$step" "$detail"
      ;;
    UNRUN)
      gate_unrun "$step" "$detail"
      ;;
  esac
done <<< "$EVAL_LINES"

cd "$ROOT" || exit 1
gate_verdict
