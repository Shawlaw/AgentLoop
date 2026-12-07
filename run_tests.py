#!/usr/bin/env python3
"""Run the AgentLoop test suite with the standard library test runner.

Usage:
    python run_tests.py                  # discover every test under tests/
    python run_tests.py tests/a01        # only the given tests/ subdirectory
    python run_tests.py tests tests/a02  # several subdirectories

Targets are restricted to the repository test tree: the literal ``tests``
directory or one of its direct children (``tests/<name>``). Anything else --
absolute paths, files, dotted module names, parent traversal or an empty
argument -- is rejected with exit code 2, so a typo cannot silently widen or
empty the selection.

Exit codes:
    0  at least one test body ran and every selected test passed
    1  at least one test failed or errored
    2  invalid target, no tests selected, or no test body actually ran

The runner intentionally depends on nothing outside the standard library.
Some suites import ``jsonschema``; install the pinned contract dependencies
first with ``pip install --require-hashes -r requirements-contract.txt``.
"""

from __future__ import annotations

import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"

EXIT_OK = 0
EXIT_FAILURES = 1
EXIT_NO_TESTS = 2

TARGET_PATTERN = re.compile(r"tests(?:/[A-Za-z0-9_.-]+)?")


class SelectionError(Exception):
    """Raised when a requested target is not a valid test selection."""


class OutcomeResult(unittest.TextTestResult):
    """Count test bodies that reached a real outcome (plain skips do not count)."""

    executed = 0

    def addSuccess(self, test):  # noqa: N802 - unittest API name
        self.executed += 1
        super().addSuccess(test)

    def addFailure(self, test, err):  # noqa: N802
        self.executed += 1
        super().addFailure(test, err)

    def addError(self, test, err):  # noqa: N802
        self.executed += 1
        super().addError(test, err)

    def addExpectedFailure(self, test, err):  # noqa: N802
        self.executed += 1
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):  # noqa: N802
        self.executed += 1
        super().addUnexpectedSuccess(test)

    def addSkip(self, test, reason):  # noqa: N802
        # A skipped subtest means the parent test body did run; a decorated
        # test or a class-level skip never executes a body at all.
        subtest_type = getattr(unittest.case, "_SubTest", None)
        if subtest_type is not None and isinstance(test, subtest_type):
            self.executed += 1
        super().addSkip(test, reason)


def _resolve_target(target: object) -> pathlib.Path:
    if not isinstance(target, str) or not TARGET_PATTERN.fullmatch(target):
        raise SelectionError(
            f"invalid test target {target!r}: expected 'tests' or 'tests/<subdirectory>'"
        )
    path = (ROOT / target).resolve()
    tests_root = TESTS.resolve()
    if path != tests_root and tests_root not in path.parents:
        raise SelectionError(f"invalid test target {target!r}: escapes the tests directory")
    if not path.is_dir():
        raise SelectionError(f"invalid test target {target!r}: directory does not exist")
    return path


def build_suite(targets: list[str]) -> unittest.TestSuite:
    """Discover the requested tests/ subdirectories or raise SelectionError."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for target in targets or ["tests"]:
        path = _resolve_target(target)
        discovered = loader.discover(str(path), top_level_dir=str(ROOT))
        if loader.errors:
            raise SelectionError(f"cannot import tests under {target!r}: {loader.errors[0]}")
        if discovered.countTestCases() == 0:
            raise SelectionError(f"no tests selected for {target!r}")
        suite.addTests(discovered)
    return suite


def run_suite(suite: unittest.TestSuite) -> int:
    """Execute the suite and map the outcome to the documented exit codes."""
    runner = unittest.TextTestRunner(verbosity=2, resultclass=OutcomeResult)
    try:
        result = runner.run(suite)
    except SystemExit as exc:  # a fixture raised SystemExit; unittest only catches Exception
        print(f"ERROR: test fixture raised SystemExit({exc.code!r}) during execution")
        return EXIT_FAILURES
    print(
        "\nran={} failures={} errors={} skipped={} executed={}".format(
            result.testsRun,
            len(result.failures),
            len(result.errors),
            len(result.skipped),
            result.executed,
        )
    )
    if not result.wasSuccessful():
        return EXIT_FAILURES
    if result.executed == 0:
        print("ERROR: no test body ran (empty or fully skipped suite)")
        return EXIT_NO_TESTS
    return EXIT_OK


def main(argv: list[str]) -> int:
    for entry in (SRC, ROOT):
        if str(entry) not in sys.path:
            sys.path.insert(0, str(entry))
    try:
        suite = build_suite(argv)
    except SelectionError as exc:
        print(f"ERROR: {exc}")
        return EXIT_NO_TESTS
    except Exception as exc:  # noqa: BLE001 - selection must fail closed on any error
        try:
            detail = repr(exc)
        except Exception:
            detail = "<unrepresentable exception>"
        print(f"ERROR: invalid test selection: {detail}")
        return EXIT_NO_TESTS
    return run_suite(suite)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

