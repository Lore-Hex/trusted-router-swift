#!/usr/bin/env python3
"""The gate of single changes itself, with made answers of its commands. It builds nothing."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("mutation_check", ROOT / "scripts/mutation-check.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

BATCHES = "Sources/TrustedRouter/Batches/"
BUILT = (0, "Build complete!")


def said(word, test="testRule"):
    return f"Test Case '-[TrustedRouterTests.UnitTests {test}]' {word}.\n"


STARTED, PASSED, FAILED = said("started"), said("started") + said("passed"), said("started") + said("failed")
FILES = {"rule.swift": b"let rule = true\r\n", "number.swift": b"let number = 1\r\n"}
ROWS = [{"name": name, "file": file, "before": before, "after": after, "test": "UnitTests/testRule"}
        for name, file, before, after in [
            ("the rule", "rule.swift", "true", "false"), ("the number", "number.swift", "1", "2")]]
# Their numbers are not the same on every system.
CRASHES = [int(signal.Signals[name]) for name in ["SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGSEGV"]]
OTHERS = [number for number in range(1, 32) if number not in CRASHES]


class MutationGateTests(unittest.TestCase):
    platform = "darwin"

    def run_gate(self, answers, *words, rows=ROWS[:1]):
        """Runs the gate on made files. Each of its commands gets the next of these answers, a status and an output."""
        with tempfile.TemporaryDirectory() as folder:
            root, saved = Path(folder) / "root", Path(folder) / "saved"
            for made in [root, saved]:
                made.mkdir()
            for name, text in FILES.items():
                (root / name).write_bytes(text)
            manifest = root / "mutations.json"
            manifest.write_text(json.dumps(rows))
            left, self.commands, self.sources = list(answers), [], []

            def sources():
                return {name: (root / name).read_bytes() for name in FILES}

            def run(command, _limit):
                self.commands.append("build" if "build" in command else "test")
                self.sources.append(sources())
                return left.pop(0)

            output, error = io.StringIO(), None
            with patch.object(gate, "ROOT", root), patch.object(gate, "MANIFEST", manifest), \
                    patch.object(gate, "run", run), patch.object(gate.signal, "signal"), \
                    patch.object(gate.sys, "platform", self.platform), \
                    patch.object(gate.sys, "argv", ["mutation-check.py", "--saved", str(saved), *words]), \
                    contextlib.redirect_stdout(output):
                try:
                    gate.main()
                except SystemExit as stopped:
                    error = str(stopped)
            self.assertEqual(sources(), FILES)
            self.assertEqual(left, [])
            self.output = output.getvalue()
            return error

    def judged(self, *answers):
        """What the gate says of the row, when its commands after the ones without a change end like this."""
        error = self.run_gate([BUILT, (0, PASSED), *answers])
        word = re.search(r"^(.*) the rule \(\d+\.\d+s\)$", self.output, re.M).group(1)
        self.assertEqual(error is None, word.startswith("NOTICED"), error)
        if error is not None:
            self.assertEqual(error, f"1 of 1 mutations:\n{word}: the rule (UnitTests/testRule)")
        return word

    def test_a_command_gives_its_status_and_none_when_its_time_runs_out(self):
        python = [sys.executable, "-c"]
        self.assertEqual(gate.run([*python, "print('built'); raise SystemExit(3)"], 60), (3, "built\n"))
        self.assertEqual(gate.run([*python, "import signal; signal.raise_signal(15)"], 60), (-15, ""))
        self.assertIsNone(gate.run([*python, "import time; time.sleep(60)"], 0.2)[0])

    def test_a_build_that_does_not_end_or_fails_runs_no_test(self):
        self.assertEqual(self.judged((None, "")), "NOT BUILT within 1200 s")
        self.assertEqual(self.commands, ["build", "test", "build"])
        self.assertEqual(self.judged((1, "error:")), "INVALID mutation (it does not build)")
        self.assertEqual(self.commands, ["build", "test", "build"])
        self.assertIn("BASELINE NOT BUILT within 1200 s", self.run_gate([(None, "")]))
        self.assertIn("BASELINE does not build", self.run_gate([(1, "")]))

    def test_each_row_is_built_and_run_with_its_own_change_alone(self):
        answers = [BUILT, (0, PASSED), BUILT, (1, FAILED), BUILT, (-5, STARTED)]
        self.assertIsNone(self.run_gate(answers, rows=ROWS))
        self.assertIn("2 of 2 mutations were run, and each was noticed, 1 by a crash in their test\n", self.output)
        self.assertEqual(self.commands, ["build", "test"] * 3)
        first, second = {"rule.swift": b"let rule = false\r\n"}, {"number.swift": b"let number = 2\r\n"}
        self.assertEqual(self.sources, [FILES] * 2 + [{**FILES, **first}] * 2 + [{**FILES, **second}] * 2)
        # A row that is not noticed fails the gate, and the others are still run.
        error = self.run_gate([BUILT, (0, PASSED), BUILT, (0, PASSED), BUILT, (1, FAILED)], rows=ROWS)
        self.assertEqual(error, "1 of 2 mutations:\nSURVIVED: the rule (UnitTests/testRule)")
        self.assertIn("\nNOTICED the number (", self.output)

    def test_nothing_is_changed_unless_every_test_passes_before(self):
        for answer in [(1, FAILED), (None, PASSED), (-15, PASSED), (0, STARTED), (0, "")]:
            self.assertIn("BASELINE FAILED", self.run_gate([BUILT, answer]))
            self.assertEqual(self.sources, [FILES] * 2)

    def test_a_test_that_fails_notices_the_change_and_one_that_passes_does_not(self):
        self.assertEqual(self.judged(BUILT, (1, FAILED)), "NOTICED")
        self.assertIn("1 of 1 mutations were run, and each was noticed, 0 by a crash in their test\n", self.output)
        self.assertEqual(self.judged(BUILT, (0, PASSED)), "SURVIVED")
        self.assertEqual(self.judged(BUILT, (1, "")), "INVALID mutation (its test did not run)")
        self.assertEqual(self.judged(BUILT, (1, STARTED)), "INVALID mutation (its test did not end)")

    def test_a_crash_counts_only_while_the_named_test_runs(self):
        for number in CRASHES:
            self.assertEqual(self.judged(BUILT, (-number, STARTED)), f"NOTICED (signal {number})")
            self.assertIn("each was noticed, 1 by a crash in their test\n", self.output)
            self.assertEqual(self.judged(BUILT, (-number, "")), "INVALID mutation (its test did not run)")
            another = said("started", "testRuleOfAnother")
            self.assertEqual(self.judged(BUILT, (-number, another)), "INVALID mutation (its test did not run)")
            self.assertEqual(self.judged(BUILT, (-number, PASSED + another)), "SURVIVED")

    def test_any_other_signal_has_a_second_try_and_is_a_problem_then(self):
        for number in OTHERS:
            stopped = (-number, STARTED)
            self.assertEqual(self.judged(BUILT, stopped, stopped), f"INTERRUPTED by signal {number}")
            self.assertEqual(self.commands, ["build", "test", "build", "test", "test"])
            self.assertEqual(self.judged(BUILT, stopped, (1, FAILED)), "NOTICED")
            self.assertEqual(self.judged(BUILT, stopped, (0, PASSED)), "SURVIVED")

    def test_a_test_that_does_not_end_has_a_second_try_and_is_a_problem_then(self):
        waiting = (None, STARTED)
        self.assertEqual(self.judged(BUILT, waiting, waiting), "NOT ENDED within 120 s")
        self.assertEqual(self.judged(BUILT, waiting, (0, PASSED)), "SURVIVED")
        self.assertEqual(self.judged(BUILT, waiting, (-5, STARTED)), "NOTICED (signal 5)")

    def test_on_linux_the_signal_is_the_one_that_the_output_names(self):
        def ended(number, output):
            return 1, f"{output}error: Exited with unexpected signal code {number}\n"

        with patch.object(self, "platform", "linux"):
            for number in CRASHES:
                self.assertEqual(self.judged(BUILT, ended(number, STARTED)), f"NOTICED (signal {number})")
                self.assertEqual(self.judged(BUILT, ended(number, "")), "INVALID mutation (its test did not run)")
            for number in OTHERS:
                stopped = ended(number, STARTED)
                self.assertEqual(self.judged(BUILT, stopped, stopped), f"INTERRUPTED by signal {number}")

    def test_a_word_that_no_row_holds_is_refused_before_anything_runs(self):
        for words in [["rule", "typo"], ["typo", "rule"], ["--without", "typo"], ["rule", "--without", "typo"]]:
            self.assertEqual(self.run_gate([], *words), "No mutation holds the word 'typo'")
        self.assertEqual(self.run_gate([], "rule", "--without", "swift"), "No mutation is chosen")

    def test_the_two_workflows_run_every_row_once(self):
        rows = json.loads(gate.MANIFEST.read_text())
        names = [row["name"] for row in rows]
        self.assertEqual(len(set(names)), len(names))
        workflows = ROOT / ".github/workflows"
        batches = (workflows / "batch-mutations.yml").read_text()
        costliest = re.search(r"COSTLIEST: >-\n((?: {8}\S.*\n)+)", batches).group(1).split()
        few, all_shards = [json.loads(found) for found in re.findall(r"'(\[1(?:, \d+)*\])'", batches)]
        self.assertIn(f"|| '{BATCHES}'", batches)
        self.assertIn(f"mutation-check.sh --without {BATCHES}\n", (workflows / "ci.yml").read_text())

        def together(shards, words):
            self.assertEqual(shards, list(range(1, len(shards) + 1)))
            found = [row for shard in shards for row in gate.choose(rows, words, None, (shard, len(shards)))]
            self.assertCountEqual(found, gate.choose(rows, words, None, (1, 1)))
            return [row["name"] for row in found]

        older = [row["name"] for row in gate.choose(rows, [], BATCHES, (1, 1))]
        self.assertCountEqual(older + together(all_shards, [BATCHES]), names)
        self.assertLess(set(together(few, costliest)), set(names) - set(older))


if __name__ == "__main__":
    unittest.main()
