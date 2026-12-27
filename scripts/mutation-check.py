#!/usr/bin/env python3
"""Run recorded, one-at-a-time mutations. Restoration never uses git.

Words choose the rows whose file or name holds one of them, and --without leaves
out those that hold its word. A word that no row holds is refused. Of the chosen
rows, --shard I/N runs the ones whose place is I-1 modulo N, so the shards 1/N to
N/N run each of them once. It is an error when none is run.

A row is noticed when its test fails, or when the process ends by a signal of
CRASHES while that test runs. Everything else is a problem, and the gate fails.
"""
import argparse
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "scripts/mutations.json"
# Seconds for a build or for the tests before any change, and for the test of one row,
# which a changed library can leave waiting for ever.
LIMIT, ROW_LIMIT = 1200, 120
# The signals by which a process ends through its own fault. Some rows take away what keeps the library from one.
CRASHES = {signal.SIGILL, signal.SIGTRAP, signal.SIGABRT, signal.SIGBUS, signal.SIGSEGV}


def restore(saved):
    index = saved / "index.json"
    if index.exists():
        for relative, snapshot in json.loads(index.read_text()).items():
            (ROOT / relative).write_bytes((saved / snapshot).read_bytes())


def run(command, limit):
    """The status and the output, or None for the status of what did not end in time."""
    process = subprocess.Popen(
        command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    try:
        output, _ = process.communicate(timeout=limit)
        return process.returncode, output
    except BaseException as error:
        process.send_signal(signal.SIGINT)
        output, _ = process.communicate(timeout=60)
        if isinstance(error, subprocess.TimeoutExpired):
            return None, output
        raise


def build():
    return run(["swift", "build", "--build-tests"], LIMIT)


def run_tests(tests, limit):
    """Runs these tests as they are built. `swift test` would plan the build and list all tests once more."""
    if sys.platform == "darwin":
        names = ",".join(f"TrustedRouterTests.{test}" for test in tests)
        return run(["xcrun", "xctest", "-XCTest", names, ".build/debug/TrustedRouterPackageTests.xctest"], limit)
    return run(["swift", "test", "--skip-build", *(part for test in tests for part in ("--filter", test))], limit)


def outcome(test, output):
    """The last that the output says of a test: `started`, `passed` or `failed`. None when it did not run."""
    name = r"[ .]".join(re.escape(part) for part in test.split("/"))
    found = re.findall(rf"Test Case '(?:-\[\w+\.)?{name}\]?' (started|passed|failed)", output)
    return found[-1] if found else None


def ended_by(status, output):
    """The number of the signal that ended the tests, or None. `swift test` itself ends well and names it."""
    if status is not None and status < 0:
        return -status
    named = re.findall(r"unexpected signal code (\d+)", output)
    return int(named[-1]) if named else None


def judge(item):
    """Builds the library with the row's change, and says what its test makes of it."""
    status, output = build()
    if status is None:
        # The tests that lie there are those of another row.
        return f"NOT BUILT within {LIMIT} s", output
    if status != 0:
        return "INVALID mutation (it does not build)", output
    for _ in range(2):
        status, output = run_tests([item["test"]], ROW_LIMIT)
        ended = ended_by(status, output)
        # What did not end, or was ended by something else, has a second try. To say where a test
        # failed, XCTest asks Spotlight for debug symbols, which once in a while takes minutes.
        if status is not None and (ended is None or ended in CRASHES):
            break
    if status is None:
        return f"NOT ENDED within {ROW_LIMIT} s", output
    if ended is not None and ended not in CRASHES:
        return f"INTERRUPTED by signal {ended}", output
    found = outcome(item["test"], output)
    if found == "failed":
        return "NOTICED", output
    if found == "started" and ended is not None:
        return f"NOTICED (signal {ended})", output
    if found == "passed":
        return "SURVIVED", output
    return f"INVALID mutation (its test did not {'end' if found else 'run'})", output


def choose(mutations, words, without, shard):
    """The rows of one shard. A word that no row holds was meant for some, which would be missed."""
    def holds(item, word):
        return word in item["file"] or word in item["name"]

    for word in words if without is None else [*words, without]:
        if not any(holds(item, word) for item in mutations):
            raise SystemExit(f"No mutation holds the word {word!r}")
    chosen = [item for item in mutations if not words or any(holds(item, word) for word in words)]
    chosen = [item for item in chosen if without is None or not holds(item, without)]
    place, shards = shard
    return chosen[place - 1::shards]


def shard(text):
    found = re.fullmatch(r"([1-9]\d*)/([1-9]\d*)", text)
    if not found or int(found[1]) > int(found[2]):
        raise argparse.ArgumentTypeError("a shard is I/N, with I from 1 to N")
    return int(found[1]), int(found[2])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--saved", type=Path)
    parser.add_argument("--restore", type=Path)
    parser.add_argument("--validate-patterns", action="store_true")
    parser.add_argument("--shard", type=shard, default=(1, 1), metavar="I/N")
    parser.add_argument("--without", metavar="WORD")
    parser.add_argument("words", nargs="*", metavar="WORD")
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    started = time.monotonic()
    mutations = json.loads(MANIFEST.read_text())
    originals = {item["file"]: (ROOT / item["file"]).read_bytes() for item in mutations}
    # Validate EVERY pattern before changing anything; count != 1 is always fatal.
    for item in mutations:
        count = originals[item["file"]].count(item["before"].encode())
        if count != 1:
            raise SystemExit(f"STALE {item['name']}: expected one match, got {count}")
    if args.validate_patterns:
        print(f"Validated {len(mutations)} mutation patterns; XCTest NOT executed")
        print(f"Pattern validation wall time: {time.monotonic() - started:.2f}s")
        return

    chosen = choose(mutations, args.words, args.without, args.shard)
    if not chosen:
        raise SystemExit("No mutation is chosen")
    index = {}
    for number, (relative, original) in enumerate(originals.items()):
        snapshot = f"{number}.original"
        (args.saved / snapshot).write_bytes(original)
        index[relative] = snapshot
    (args.saved / "index.json").write_text(json.dumps(index))

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    problems, crashed = [], 0
    try:
        # Every test has to pass, by its name, before anything is changed. One run shows it for all of them.
        tests = sorted({item["test"] for item in chosen})
        status, output = build()
        if status != 0:
            word = "does not build" if status is not None else f"NOT BUILT within {LIMIT} s"
            raise SystemExit(f"BASELINE {word}\n{output}")
        status, output = run_tests(tests, LIMIT)
        failing = [test for test in tests if outcome(test, output) != "passed"]
        if status != 0 or failing:
            raise SystemExit(f"BASELINE FAILED or test not discovered: {failing}\n{output}")
        print(f"{len(tests)} tests pass without a change ({time.monotonic() - started:.2f}s)", flush=True)
        for item in chosen:
            path = ROOT / item["file"]
            original = originals[item["file"]]
            mutation_started = time.monotonic()
            try:
                path.write_bytes(original.replace(item["before"].encode(), item["after"].encode(), 1))
                word, output = judge(item)
            finally:
                path.write_bytes(original)
            line = f"{word} {item['name']} ({time.monotonic() - mutation_started:.2f}s)"
            crashed += word.startswith("NOTICED (")
            if not word.startswith("NOTICED"):
                # The other rows are still of interest, so the end of the run tells of all.
                problems.append(f"{word}: {item['name']} ({item['test']})")
                line += f"\n{output}"
            print(line, flush=True)
        if problems:
            raise SystemExit(f"{len(problems)} of {len(chosen)} mutations:\n" + "\n".join(problems))
        print(f"{len(chosen)} of {len(mutations)} mutations were run, and each was noticed, "
              f"{crashed} by a crash in their test", flush=True)
    finally:
        for relative, original in originals.items():
            (ROOT / relative).write_bytes(original)
        print(f"Mutation wall time: {time.monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    main()
