#!/usr/bin/env python3
"""Execute and record registries/mutants.toml rows (helper for scripts/mutants_execute.sh).

usage: mutants_ledger.py <root> ids
       mutants_ledger.py <root> run <MUT-id>...
       mutants_ledger.py <run folder> collect <commit> <tree> <exit code> <MUT-id>...
       mutants_ledger.py <new folder> record [--landed-commit <commit>] <run folder>...

ids      every mutant id, in ledger order;
run      apply each named mutant to the source under <root> and run its
         killed_by tests, one cargo call per test. It changes source files, so
         it refuses a Git checkout: <root> is a copy nobody else uses. Each test
         first runs unmutated, because only a test that passes there can judge a
         mutant. Prints one line `MUTANT <json>` per mutant; exit 0 means every
         named mutant has such a line, whatever its verdict;
collect  read <run folder>/job.log, the output of one `run` job on a worker.
         Prints verdict, id and reason per named mutant, tab-separated, and
         keeps them in <run folder>/run.json. Unless the job is known to have
         finished, every mutant is UNRUN;
record   turn finished run folders of scripts/mutants_execute.sh into the
         committed campaign record: kernel_laws.results and kernel_laws.toml in
         <new folder>. It refuses a mutant that is missing, run twice or not
         KILLED, and folders from different commits or toolchains. A mutant is
         judged on a tree, so a campaign may run before its commit lands: with
         --landed-commit the record names that commit of this repository, and is
         refused unless its tree is the one the runs exported. Needs b3sum.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tomllib

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\r")
# One cargo call, build included. A mutant can make a test loop for ever.
CARGO_SECONDS = int(os.environ.get("MUTANTS_CARGO_SECONDS", "3600"))


def fail(why):
    sys.exit(f"mutants_ledger: {why}")


def ledger(root):
    with open(os.path.join(root, "registries/mutants.toml"), "rb") as fh:
        return tomllib.load(fh)["mutant"]


def cargo_args(entry):
    """`crate::lib::mod::tests::name` or `crate::tests/file.rs::name`: cargo's arguments and the test's name."""
    crate, rest = entry.split("::", 1)
    if rest.startswith("tests/"):
        target, name = rest.split("::", 1)
        return ["-p", crate, "--test", target.removeprefix("tests/").removesuffix(".rs")], name
    if rest.startswith("lib::"):
        return ["-p", crate, "--lib"], rest.removeprefix("lib::")
    fail(f"unrecognised killed_by `{entry}`")


def outcome(rc, text, name):
    """What one `cargo test … -- --exact <name>` run says about the test: (state, its line or the reason)."""
    lines = ANSI.sub("", text).splitlines()
    own = re.compile(rf"test {re.escape(name)}(?: - should panic)? \.\.\. (ok|FAILED)")
    said = [(m[1], m[0]) for line in lines if (m := own.fullmatch(line.strip()))]
    if len(said) == 1 and said[0][0] == ("ok" if rc == 0 else "FAILED"):
        return said[0]
    if rc == 0 and not said:
        return "no such test", f"no test is named {name}"
    if any(line.startswith("error") and "could not compile" in line for line in lines):
        return "not compiled", "it does not compile"
    return "unrun", f"cargo exit {rc} without a verdict on the test"


def cargo_test(root, entry):
    args, name = cargo_args(entry)
    command = ["cargo", "test", "--locked", "--config", "profile.dev.debug=false", "--config", "profile.test.debug=false"]
    with subprocess.Popen([*command, *args, "--", "--exact", name], cwd=root, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, start_new_session=True) as cargo:
        try:
            text = cargo.communicate(timeout=CARGO_SECONDS)[0].decode(errors="replace")
            state, said = outcome(cargo.returncode, text, name)
        except subprocess.TimeoutExpired:
            os.killpg(cargo.pid, signal.SIGKILL)  # cargo and the test it started
            text, state, said = "", "unrun", f"no result within {CARGO_SECONDS} s"
    if state != "ok":
        print(f"---- {entry}: {state}", *text.splitlines()[-40:], sep="\n", flush=True)
    return state, said


def judge(root, mutant, baseline):
    """(verdict, reason, kills) of one mutant; its file is as before when this returns."""
    red = [f"{test} ({baseline[test][1]})" for test in mutant["killed_by"] if baseline[test][0] != "ok"]
    if red:
        return "UNRUN", f"not green without the mutation, so it cannot judge it: {', '.join(red)}", []
    path = os.path.join(root, mutant["file"])
    with open(path, encoding="utf-8", newline="") as fh:
        original = fh.read()
    if (count := original.count(mutant["find"])) != 1:
        return "SURVIVED", f"`find` occurs {count} times in {mutant['file']}", []
    kills, survived, unrun = [], [], []
    try:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(original.replace(mutant["find"], mutant["replace"]))
        for test in mutant["killed_by"]:
            state, said = cargo_test(root, test)
            if state == "FAILED":
                kills.append({"test": test, "excerpt": said})
            else:
                (unrun if state == "unrun" else survived).append(f"{test} ({said if state != 'ok' else 'passed'})")
    finally:
        # Written anew, so its time is later than the mutated build and cargo rebuilds it.
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(original)
    if unrun:
        return "UNRUN", f"did not run: {', '.join(unrun)}", kills
    if survived:
        return "SURVIVED", f"not killed by {', '.join(survived)}", kills
    return "KILLED", "", kills


def run(root, ids):
    if os.path.lexists(os.path.join(root, ".git")):
        fail(f"{root} is a Git checkout; mutants run only in a copy (scripts/mutants_execute.sh makes one)")
    rows = {m["id"]: m for m in ledger(root)}
    if not ids or len(set(ids)) != len(ids) or not set(ids) <= set(rows):
        fail(f"name each mutant once, as registries/mutants.toml does: {' '.join(ids)}")
    toolchain = subprocess.run(["rustc", "--version"], cwd=root, capture_output=True, text=True).stdout.strip()
    baseline = {}
    for test in (test for i in ids for test in rows[i]["killed_by"]):
        if test not in baseline:
            baseline[test] = cargo_test(root, test)
    for i in ids:
        verdict, reason, kills = judge(root, rows[i], baseline)
        print("MUTANT", json.dumps({"id": i, "verdict": verdict, "reason": reason, "toolchain": toolchain, "kills": kills}), flush=True)


def collect(folder, commit, tree, rc, ids):
    with open(os.path.join(folder, "job.log"), encoding="utf-8", errors="replace") as fh:
        log = ANSI.sub("", fh.read())
    worker = re.findall(r"Selected worker: (\S+) at ", log)
    finished = re.findall(r"Remote command finished: exit=0 in \d+ms", log)
    said = {}
    if rc == "0" and len(finished) == 1:
        for line in log.splitlines():
            if line.startswith("MUTANT "):
                verdict = json.loads(line.removeprefix("MUTANT "))
                said[verdict["id"]] = verdict
        why = "the job printed no verdict for it"
    else:
        why = f"the job was refused or did not finish (exit {rc})"
    mutants = [said.get(i, {"id": i, "verdict": "UNRUN", "reason": why, "toolchain": "", "kills": []}) for i in ids]
    with open(os.path.join(folder, "run.json"), "x", encoding="utf-8") as fh:
        json.dump({"commit": commit, "tree": tree, "worker": worker[-1] if worker else "unknown",
                   "remote": finished[-1] if finished else "", "mutants": mutants}, fh, indent=1)
    for m in mutants:
        print(m["verdict"], m["id"], m["reason"], sep="\t")


def blake3(text):
    return subprocess.run(["b3sum", "--no-names"], input=text.encode(), capture_output=True, check=True).stdout.decode().strip()


def record(out, runs, landed=None):
    """Same digests as tools/xtask/src/mutants.rs, whose test judges the result."""
    if not runs or not shutil.which("b3sum"):
        fail("record needs at least one run folder, and b3sum on the PATH")
    commits, verdicts, source = set(), {}, None
    for folder in runs:
        with open(os.path.join(folder, "run.json"), encoding="utf-8") as fh:
            run_info = json.load(fh)
        source = source or os.path.join(folder, "src")
        commits.add((run_info["commit"], run_info["tree"]))
        for verdict in run_info["mutants"]:
            if verdict["id"] in verdicts:
                fail(f"{verdict['id']} was run twice; leave one of the folders out")
            verdicts[verdict["id"]] = verdict | {"worker": run_info["worker"], "remote": run_info["remote"]}
    rows = ledger(source)
    bad = [f"{m['id']}: {verdicts[m['id']]['verdict'] if m['id'] in verdicts else 'not run'}"
           for m in rows if verdicts.get(m["id"], {}).get("verdict") != "KILLED"]
    if bad:
        fail(f"not a full campaign: {', '.join(bad)}")
    toolchains = {v["toolchain"] for v in verdicts.values()}
    if len(commits) != 1 or len(toolchains) != 1:
        fail(f"the runs differ in commit or toolchain: {sorted(commits)} {sorted(toolchains)}")
    ((commit, tree),), (toolchain,) = commits, toolchains
    origin = []
    if landed is not None:
        found = subprocess.run(["git", "show", "-s", "--format=%H %T", "--end-of-options", f"{landed}^{{commit}}"],
                               cwd=os.path.dirname(os.path.abspath(__file__)), capture_output=True, text=True)
        landed_commit, _, landed_tree = found.stdout.strip().partition(" ")
        if found.returncode != 0 or landed_tree != tree:
            fail(f"--landed-commit {landed} has tree {landed_tree or 'unknown'}, the runs judged tree {tree}")
        origin = [f"# The runs exported commit {commit}, which has the same tree."]
        commit = landed_commit
    text = lambda value: json.dumps(value, ensure_ascii=False)
    artifact = [
        "# Kernel-law mutation campaign record (fa-0hs4.15): every registries/mutants.toml row",
        "# applied alone by scripts/mutants_execute.sh, each killed_by test green unmutated and",
        "# run alone mutated. Written by scripts/mutants_ledger.py record. A kill proves the named",
        "# tests notice this one mutation at this revision; it does not prove they cover the law.",
        "# Results file: kernel_laws.results.",
        *origin,
        f"commit = {text(commit)}",
        f"tree = {text(tree)}",
        f"toolchain = {text(toolchain)}",
        f"worker = {text(', '.join(sorted({v['worker'] for v in verdicts.values()})))}",
        f"mutants = {len(rows)}",
        f"killed = {len(rows)}",
    ]
    results = []
    for m in rows:
        kills, remote = verdicts[m["id"]]["kills"], verdicts[m["id"]]["remote"]
        row_digest = blake3("".join(f"{part}\n" for part in (
            "fa:mutant-row:v1", m["id"], m["file"], m["find"], m["replace"], m["law"], *m["killed_by"])))
        log_digest = blake3("fa:mutant-kill-log:v1\n" + "".join(f"{k['test']}\n{k['excerpt']}\n{remote}\n" for k in kills))
        results.append(f"{m['id']} KILLED log_digest={log_digest} row_digest={row_digest}\n")
        artifact += ["", "[[mutant]]", f"id = {text(m['id'])}", 'verdict = "KILLED"', f"law = {text(m['law'])}",
                     f"file = {text(m['file'])}", f"row_digest = {text(row_digest)}"]
        for k in kills:
            artifact += ["[[mutant.kill]]", f"test = {text(k['test'])}", f"excerpt = {text(k['excerpt'])}",
                         f"remote = {text(remote)}", f"log_digest = {text(blake3(k['excerpt']))}"]
    os.makedirs(out)
    for name, content in (("kernel_laws.results", "".join(results)), ("kernel_laws.toml", "\n".join(artifact) + "\n")):
        with open(os.path.join(out, name), "x", encoding="utf-8") as fh:
            fh.write(content)


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    root, mode, *rest = argv
    if mode == "ids" and not rest:
        print("\n".join(m["id"] for m in ledger(root)))
    elif mode == "run":
        run(os.path.abspath(root), rest)
    elif mode == "collect" and len(rest) > 3:
        collect(root, *rest[:3], rest[3:])
    elif mode == "record":
        landed = rest[1] if rest[:1] == ["--landed-commit"] and len(rest) > 2 else None
        runs = rest if landed is None else rest[2:]
        if any(folder.startswith("-") for folder in runs):
            sys.exit(__doc__)
        record(root, runs, landed)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
