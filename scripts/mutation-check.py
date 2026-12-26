#!/usr/bin/env python3
"""Run recorded, one-at-a-time mutations. Restoration never uses git.

Words choose the rows whose file or name holds one of them, and --without leaves
out those that hold its word. Of the chosen rows, --shard I/N runs the ones whose
place is I-1 modulo N, so the shards 1/N to N/N run each of them once. It is an
error when none is run.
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


def judge(item):
    """Builds the library with the row's change, and says what its test makes of it."""
    status, output = build()
    if status:
        return "INVALID mutation (it does not build)", output
    status, output = run_tests([item["test"]], ROW_LIMIT)
    if status is None:
        # To say where a test failed, XCTest asks Spotlight for debug symbols, and once in a while
        # that does not answer for minutes. So what did not end has a second try.
        status, output = run_tests([item["test"]], ROW_LIMIT)
    # A change can also end the process while the test runs.
    ended = status is not None and (status < 0 or "unexpected signal" in output)
    found = outcome(item["test"], output)
    if status is None:
        return f"NOT ENDED within {ROW_LIMIT} s", output
    if found == "failed" or (found == "started" and ended):
        return "NOTICED", output
    return ("SURVIVED" if found == "passed" else "INVALID mutation (its test did not run)"), output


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

    def holds(item, word):
        return word in item["file"] or word in item["name"]

    place, shards = args.shard
    chosen = [item for item in mutations if not args.words or any(holds(item, word) for word in args.words)]
    chosen = [item for item in chosen if args.without is None or not holds(item, args.without)][place - 1::shards]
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
    problems = []
    try:
        # Every test has to pass, by its name, before anything is changed. One run shows it for all of them.
        tests = sorted({item["test"] for item in chosen})
        status, output = build()
        if status:
            raise SystemExit(f"BASELINE does not build\n{output}")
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
            if word != "NOTICED":
                # The other rows are still of interest, so the end of the run tells of all.
                problems.append(f"{word}: {item['name']} ({item['test']})")
                line += f"\n{output}"
            print(line, flush=True)
        if problems:
            raise SystemExit(f"{len(problems)} of {len(chosen)} mutations:\n" + "\n".join(problems))
        print(f"{len(chosen)} of {len(mutations)} mutations were run, and each was noticed", flush=True)
    finally:
        for relative, original in originals.items():
            (ROOT / relative).write_bytes(original)
        print(f"Mutation wall time: {time.monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    main()
