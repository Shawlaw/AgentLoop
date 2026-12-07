#!/usr/bin/env python3
"""Run the AgentLoop test suite with the standard library test runner.

Usage:
    python run_tests.py                  # discover every test under tests/
    python run_tests.py tests/a01        # only the given tests/ subdirectory
    python run_tests.py tests tests/a02  # several subdirectories

Targets are restricted to the literal ``tests`` directory or one of its
canonical direct children (``tests/<name>`` where ``<name>`` is
``[A-Za-z0-9_]+``). Absolute paths, files, dotted names, ``tests/.`` aliases,
parent traversal, symlinked trees and empty arguments are rejected with exit
code 2, so a typo cannot silently widen or empty the selection.

Exit codes:
    0  at least one test method body ran and every selected test passed
    1  at least one test failed or errored
    2  invalid target, no tests selected, or no test body actually ran

Body counting wraps ``unittest.TestCase._callTestMethod``, so it measures real
method entry rather than result-bookkeeping entries: decorated/class/module
skips and setup skips count zero, while a body that only skips subtests counts
once. The runner intentionally depends on nothing outside the standard library.
Some suites import ``jsonschema``; install the pinned contract dependencies
first with ``pip install --require-hashes -r requirements-contract.txt``.
"""

from __future__ import annotations

import os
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

_CHILD_TARGET = re.compile(r"tests/([A-Za-z0-9_]+)")


class SelectionError(Exception):
    """Raised when a requested target is not a valid test selection."""


def _resolve_target(target: object) -> pathlib.Path:
    tests_root = TESTS.resolve()
    if target == "tests":
        if not tests_root.is_dir():
            raise SelectionError("invalid test target 'tests': directory does not exist")
        return tests_root
    match = _CHILD_TARGET.fullmatch(target) if isinstance(target, str) else None
    if match is None:
        raise SelectionError(
            f"invalid test target {target!r}: expected 'tests' or 'tests/<subdirectory>'"
        )
    name = match.group(1)
    raw = TESTS / name
    if raw.is_symlink():
        raise SelectionError(f"invalid test target {target!r}: symlinked directories are not allowed")
    path = raw.resolve()
    if path.parent != tests_root:
        raise SelectionError(f"invalid test target {target!r}: escapes the tests directory")
    if not path.is_dir():
        raise SelectionError(f"invalid test target {target!r}: directory does not exist")
    return path


def _assert_tree_without_symlinks(path: pathlib.Path) -> None:
    for current, dirnames, filenames in os.walk(path, followlinks=False):
        for name in dirnames + filenames:
            candidate = os.path.join(current, name)
            if os.path.islink(candidate):
                raise SelectionError(f"invalid test tree: symlink {candidate!r} is not allowed")


def build_suite(targets: list[str]) -> unittest.TestSuite:
    """Discover the requested tests/ subdirectories or raise SelectionError."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for target in targets or ["tests"]:
        path = _resolve_target(target)
        _assert_tree_without_symlinks(path)
        try:
            discovered = loader.discover(str(path), top_level_dir=str(ROOT))
        except SystemExit as exc:
            raise SelectionError(
                f"cannot import tests under {target!r}: SystemExit({exc.code!r}) during discovery"
            ) from exc
        if loader.errors:
            raise SelectionError(f"cannot import tests under {target!r}: {loader.errors[0]}")
        if discovered.countTestCases() == 0:
            raise SelectionError(f"no tests selected for {target!r}")
        suite.addTests(discovered)
    return suite


_ORIGINAL_CALL_TEST_METHOD = unittest.TestCase._callTestMethod
_COUNTERS: "list[list[int]]" = []
_PATCHED = False


def _dispatch_call(self, method):  # noqa: ANN001 - unittest hook signature
    if _COUNTERS:
        _COUNTERS[-1][0] += 1
    return _ORIGINAL_CALL_TEST_METHOD(self, method)


def run_suite(suite: unittest.TestSuite) -> int:
    """Execute the suite and map the outcome to the documented exit codes."""
    global _PATCHED
    counter = [0]
    _COUNTERS.append(counter)
    if not _PATCHED:
        unittest.TestCase._callTestMethod = _dispatch_call
        _PATCHED = True
    try:
        try:
            result = unittest.TextTestRunner(verbosity=2).run(suite)
        except SystemExit:
            print("ERROR: test fixture raised SystemExit during execution")
            return EXIT_FAILURES
    finally:
        _COUNTERS.pop()
        if not _COUNTERS:
            unittest.TestCase._callTestMethod = _ORIGINAL_CALL_TEST_METHOD
            _PATCHED = False
    bodies = counter[0]
    print(
        "\nran={} failures={} errors={} skipped={} executed={}".format(
            result.testsRun,
            len(result.failures),
            len(result.errors),
            len(result.skipped),
            bodies,
        )
    )
    if not result.wasSuccessful():
        return EXIT_FAILURES
    if bodies == 0:
        print("ERROR: no test body ran (empty, fully skipped or setup-skipped suite)")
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
    except SystemExit:
        print("ERROR: invalid test selection: SystemExit while selecting tests")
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
    # A suite may import ``run_tests`` to exercise build_suite/run_suite; bind
    # that import to this very module object so the body-count patch and module
    # state are not duplicated by a second copy of the runner.
    sys.modules.setdefault("run_tests", sys.modules[__name__])
    raise SystemExit(main(sys.argv[1:]))
