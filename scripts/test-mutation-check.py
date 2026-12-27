#!/usr/bin/env python3
"""The gate of single changes itself, with made answers of its commands. It builds nothing."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shlex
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


def said_on_linux(word):
    return f"Test Case 'UnitTests.testRule' {word} {'at 2026-12-26 12:00' if word == 'started' else '(0.1 seconds)'}\n"


STARTED, PASSED, FAILED = said("started"), said("started") + said("passed"), said("started") + said("failed")
FILES = {"Package.swift": b"// made\n", "Tests/unit.swift": b"// made\n",
         "Sources/rule.swift": b"let rule = true\r\n", "Sources/number.swift": b"let number = 1\r\n"}
FIXTURE = f"{gate.BUILT}/TrustedRouter_TrustedRouterTests.bundle/made/fixture.json"
ROWS = [{"name": name, "file": file, "before": before, "after": after, "test": "UnitTests/testRule"}
        for name, file, before, after in [
            ("the rule", "Sources/rule.swift", "true", "false"), ("the number", "Sources/number.swift", "1", "2")]]
SIGNALS = range(1, 32)


class MutationGateTests(unittest.TestCase):
    platform = "darwin"

    def run_gate(self, answers, *words, rows=ROWS[:1]):
        """Runs the gate on made files. Each of its commands gets the next of these answers: a status, an output, and
        what else happens in the folder meanwhile."""
        with tempfile.TemporaryDirectory() as folder:
            root, saved = Path(folder) / "root", Path(folder) / "saved"
            for made in [saved, root / "Sources", root / "Tests", (root / FIXTURE).parent]:
                made.mkdir(parents=True)
            for name, text in FILES.items():
                (root / name).write_bytes(text)
            manifest = root / "mutations.json"
            manifest.write_text(json.dumps(rows))
            left, self.commands, self.sources = list(answers), [], []

            def sources():
                return {name: (root / name).read_bytes() for name in FILES if (root / name).exists()}

            def run(command, _limit):
                self.commands.append("build" if "build" in command else "test")
                self.sources.append(sources())
                if self.commands[-1] == "build":
                    # What is missing or changed is put back, as by the real one.
                    (root / FIXTURE).write_text("{}")
                status, output, *others = left.pop(0)
                for other in others:
                    other(root)
                return status, output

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
            for row in rows:
                self.assertEqual((root / row["file"]).read_bytes(), FILES[row["file"]])
            self.assertEqual(left, [])
            self.output = output.getvalue()
            return error

    def judged(self, *answers, passed=PASSED):
        """What the gate says of the row, when its commands between the two runs without a change end like this."""
        error = self.run_gate([BUILT, (0, passed), *answers, BUILT, (0, passed)])
        self.commands = self.commands[2:-2]
        word = re.search(r"^(.*) the rule \(\d+\.\d+s\)$", self.output, re.M).group(1)
        self.assertEqual(error is None, word == "NOTICED", error)
        if error is not None:
            self.assertEqual(error, f"1 of 1 mutations:\n{word}: the rule (UnitTests/testRule)")
        return word

    def test_a_command_gives_its_status_and_none_when_its_time_runs_out(self):
        python = [sys.executable, "-c"]
        self.assertEqual(gate.run([*python, "print('built'); raise SystemExit(3)"], 60), (3, "built\n"))
        self.assertEqual(gate.run([*python, "import signal; signal.raise_signal(15)"], 60), (-15, ""))
        # As in the gate's own run: a command that inherits that SIGINT is ignored would not end by it.
        self.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
        self.assertIsNone(gate.run([*python, "import time; time.sleep(60)"], 0.2)[0])

    def test_a_build_that_does_not_end_or_fails_runs_no_test(self):
        self.assertEqual(self.judged((None, "")), "NOT BUILT within 1200 s")
        self.assertEqual(self.commands, ["build"])
        self.assertEqual(self.judged((1, "error:")), "INVALID mutation (it does not build)")
        self.assertEqual(self.commands, ["build"])
        self.assertIn("BASELINE NOT BUILT within 1200 s", self.run_gate([(None, "")]))
        self.assertIn("BASELINE does not build", self.run_gate([(1, "")]))

    def test_each_row_is_built_and_run_with_its_own_change_alone(self):
        unchanged = [BUILT, (0, PASSED)]
        self.assertIsNone(self.run_gate([*unchanged, BUILT, (1, FAILED), BUILT, (1, FAILED), *unchanged], rows=ROWS))
        self.assertIn("2 of 2 mutations were run, and each was noticed\n", self.output)
        self.assertEqual(self.commands, ["build", "test"] * 4)
        first = {**FILES, "Sources/rule.swift": b"let rule = false\r\n"}
        second = {**FILES, "Sources/number.swift": b"let number = 2\r\n"}
        expected = [FILES, first, second, FILES]
        self.assertEqual(self.sources, [files for files in expected for _ in range(2)])
        # A row that is not noticed fails the gate, and the others are still run.
        error = self.run_gate([*unchanged, BUILT, (0, PASSED), BUILT, (1, FAILED), *unchanged], rows=ROWS)
        self.assertEqual(error, "1 of 2 mutations:\nSURVIVED: the rule (UnitTests/testRule)")
        self.assertIn("\nNOTICED the number (", self.output)

    def test_nothing_is_changed_unless_every_test_passes_before(self):
        for answer in [(1, FAILED), (None, PASSED), (-15, PASSED), (0, STARTED), (0, "")]:
            self.assertIn("BASELINE FAILED", self.run_gate([BUILT, answer]))
            self.assertEqual(self.sources, [FILES] * 2)
        error = self.run_gate([BUILT, (0, PASSED, lambda root: (root / FIXTURE).unlink())])
        self.assertEqual(error, "BASELINE without the fixtures that a build puts beside the tests")

    def test_no_result_counts_unless_every_test_passes_after_the_last_row_too(self):
        for last in [[(1, "")], [(None, "")], [BUILT, (1, FAILED)], [BUILT, (None, PASSED)], [BUILT, (-15, PASSED)],
                     [BUILT, (0, STARTED)], [BUILT, (0, "")]]:
            error = self.run_gate([BUILT, (0, PASSED), BUILT, (1, FAILED), *last])
            self.assertTrue(error.startswith("NONE OF THESE RESULTS COUNTS: BASELINE "), error)
            self.assertNotIn("were run, and each was noticed", self.output)

    def test_a_failure_counts_only_when_the_row_alone_has_changed_a_file(self):
        def grown(name):
            def other(root):
                (root / name).parent.mkdir(exist_ok=True)
                with (root / name).open("ab") as file:
                    file.write(b"\n")
            return other

        there = [*FILES, FIXTURE]
        new = ["Package@swift-6.0.swift", "Sources/more.swift", "Tests/made/more.json", f"{FIXTURE}.more"]
        others = [(name, lambda root, name=name: (root / name).unlink()) for name in there]
        for name, other in others + [(name, grown(name)) for name in there + new]:
            word = self.judged(BUILT, (1, FAILED, other))
            self.assertEqual(word, f"INVALID mutation (something else has changed {name})")
            self.assertIn(FAILED, self.output)
        # Just after the first run, or during the row's test. The next row writes the file back, so that every test
        # passes again after the last one.
        other = grown("Sources/number.swift")
        for first, row in [[(0, PASSED, other), (1, FAILED)], [(0, PASSED), (1, FAILED, other)]]:
            error = self.run_gate([BUILT, first, BUILT, row, BUILT, (1, FAILED), BUILT, (0, PASSED)], rows=ROWS)
            word = "INVALID mutation (something else has changed Sources/number.swift)"
            self.assertEqual(error, f"1 of 2 mutations:\n{word}: the rule (UnitTests/testRule)")
            self.assertIn("\nNOTICED the number (", self.output)

    def test_a_test_that_fails_notices_the_change_and_one_that_passes_does_not(self):
        self.assertEqual(self.judged(BUILT, (1, FAILED)), "NOTICED")
        self.assertEqual(self.judged(BUILT, (0, PASSED)), "SURVIVED")
        self.assertEqual(self.judged(BUILT, (1, "")), "INVALID mutation (its test did not run)")
        self.assertEqual(self.judged(BUILT, (1, STARTED)), "INVALID mutation (its test did not end)")

    def test_every_signal_has_a_second_try_and_is_a_problem_then(self):
        # A crash of the named test does not say that the change made it, and neither does one after its end.
        for number in SIGNALS:
            for output in ["", STARTED, STARTED + "Fatal error: no such file\n", PASSED, FAILED]:
                stopped = (-number, output)
                self.assertEqual(self.judged(BUILT, stopped, stopped), f"ENDED by signal {number}")
                self.assertEqual(self.commands, ["build", "test", "test"])
                self.assertIn(output, self.output)
            self.assertEqual(self.judged(BUILT, stopped, (1, FAILED)), "NOTICED")
            self.assertEqual(self.judged(BUILT, stopped, (0, PASSED)), "SURVIVED")

    def test_a_test_that_does_not_end_has_a_second_try_and_is_a_problem_then(self):
        waiting = (None, STARTED)
        self.assertEqual(self.judged(BUILT, waiting, waiting), "NOT ENDED within 120 s")
        self.assertEqual(self.judged(BUILT, waiting, (0, PASSED)), "SURVIVED")
        self.assertEqual(self.judged(BUILT, waiting, (1, FAILED)), "NOTICED")
        self.assertEqual(self.judged(BUILT, waiting, (-5, STARTED)), "ENDED by signal 5")

    def test_on_linux_the_signal_is_the_one_that_swift_test_names(self):
        started = said_on_linux("started")
        passed, failed = started + said_on_linux("passed"), started + said_on_linux("failed")
        with patch.object(self, "platform", "linux"):
            for number in SIGNALS:
                for words in ["Exited with", "Process '/a/b.xctest' exited with"]:
                    stopped = 1, f"{started}error: {words} unexpected signal code {number}\n"
                    word = self.judged(BUILT, stopped, stopped, passed=passed)
                    self.assertEqual(word, f"ENDED by signal {number}")
            self.assertEqual(self.judged(BUILT, (1, failed), passed=passed), "NOTICED")
            self.assertEqual(self.judged(BUILT, (0, passed), passed=passed), "SURVIVED")
        # Elsewhere the status says it, and such words are the tests' own.
        words = "error: Exited with unexpected signal code 5\n"
        self.assertEqual(self.judged(BUILT, (1, words + FAILED)), "NOTICED")

    def test_a_word_that_no_row_holds_is_refused_before_anything_runs(self):
        for words in [["rule", "typo"], ["typo", "rule"], ["--without", "typo"], ["rule", "--without", "typo"],
                      ["--without", "typo", "--without", "number"], ["--without", "number", "--without", "typo"]]:
            self.assertEqual(self.run_gate([], *words, rows=ROWS), "No mutation holds the word 'typo'")
        for words in [["rule", "--without", "swift"], ["--without", "rule", "--without", "number"]]:
            self.assertEqual(self.run_gate([], *words, rows=ROWS), "No mutation is chosen")

    def test_a_shard_is_one_of_as_many_and_is_given_once(self):
        for words in [["1/2", "--shard", "2/2"], ["0/2"], ["3/2"], ["1"], ["1/0"], ["-1/2"], ["a/b"]]:
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.run_gate([], "--shard", *words, rows=ROWS), "2", words)

    def test_rows_cannot_be_chosen_where_none_is_run(self):
        self.assertIsNone(self.run_gate([], "--validate-patterns"))
        for mode in [["--validate-patterns"], ["--restore", "saved"]]:
            for words in [["rule"], ["--without", "rule"], ["--shard", "1/1"]]:
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(self.run_gate([], *mode, *words, rows=ROWS), "2", mode + words)

    def test_the_workflows_run_every_row_once(self):
        # The gate's arguments are the ones in the workflows, filled in as GitHub does it for each job.
        rows = json.loads(gate.MANIFEST.read_text())
        names = [row["name"] for row in rows]
        self.assertEqual(len(set(names)), len(names))

        def commands(name):
            text = (ROOT / ".github/workflows" / name).read_text()
            steps = re.findall(r"^ +run: (?:>-\n)?((?:.+\n)(?: {10,}\S.*\n)*)", text, re.M)
            found = [" ".join(step.split()) for step in steps if "mutation-check.sh" in step]
            self.assertEqual(len(found), text.count("mutation-check.sh"))
            return text, found

        def run_by(command, given):
            for expression, value in given.items():
                command = command.replace("${{ " + expression + " }}", value)
            self.assertNotIn("${{", command)
            words = shlex.split(command.removeprefix("scripts/mutation-check.sh"))
            self.assertLessEqual({word for word in words if word.startswith("-")}, {"--shard", "--without"})
            args = gate.arguments(words)
            return [row["name"] for row in gate.choose(rows, args.words, args.without, args.shard)]

        _, [older] = commands("ci.yml")
        text, [command] = commands("batch-mutations.yml")
        costliest = " ".join(re.search(r"COSTLIEST: >-\n((?: {8}\S.*\n)+)", text).group(1).split())
        is_pull = "github.event_name == 'pull_request' && "
        few, whole = re.search(re.escape(is_pull) + r"'(\[.*?\])' \|\| '(\[.*?\])'", text).groups()

        def run_by_all(shards, words):
            choice = f"{is_pull}env.COSTLIEST || '{BATCHES}'"
            return [name for shard in shards for name in run_by(command, {
                "matrix.shard": str(shard), "strategy.job-total": str(len(shards)), choice: words})]

        self.assertCountEqual(run_by(older, {}) + run_by_all(json.loads(whole), BATCHES), names)
        some = run_by_all(json.loads(few), costliest)
        self.assertCountEqual(some, run_by(f"scripts/mutation-check.sh {costliest}", {}))
        self.assertLess(set(some), set(names) - set(run_by(older, {})))


if __name__ == "__main__":
    unittest.main()
