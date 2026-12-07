#!/usr/bin/env python3
"""Run the AgentLoop test suite with the standard library test runner.

Usage:
    python run_tests.py                  # discover every test under tests/
    python run_tests.py tests/a01        # only the given tests/ subdirectory
    python run_tests.py tests tests/a02  # several subdirectories

Targets are restricted to the literal ``tests`` directory or one of its
canonical direct children (``tests/<name>`` where ``<name>`` is
``[A-Za-z0-9_]+``). Absolute paths, files, dotted names, ``tests/.`` aliases,
parent traversal, symlinked roots/children/trees and empty arguments are
rejected with exit code 2 **before** any discovery, so a typo cannot widen or
empty the selection and an invalid later argument cannot import anything.

Exit codes:
    0  at least one test method body ran and every selected test passed
    1  at least one test failed or errored
    2  invalid target, no tests selected, or no test body actually ran

Body counting instruments the effective ``unittest`` test-execution hooks
(including ``IsolatedAsyncioTestCase``) with an instance marker so each case is
counted once: decorated/class/module/setup skips count zero, a body that only
skips subtests counts once. Fixture ``SystemExit`` is normalized to a failure
without formatting its payload. The runner depends only on the standard
library; some suites import ``jsonschema``, installed via
``pip install --require-hashes -r requirements-contract.txt``.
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


class SafeTextTestResult(unittest.TextTestResult):
    """Never format a fixture ``BaseException`` payload that is not an Exception.

    ``unittest`` records ``SystemExit`` raised from a test fixture as an error
    and its text formatter would stringify the payload; a payload whose
    ``__str__``/``__repr__`` raises could escape the runner. Replace it with a
    constant ``RuntimeError`` before formatting.
    """

    def _sanitize(self, err):  # noqa: ANN001 - unittest exc_info tuple
        value = err[1]
        if isinstance(value, Exception):
            return err
        try:
            raise RuntimeError("test fixture raised a non-Exception BaseException (payload suppressed)")
        except RuntimeError:
            return sys.exc_info()

    def addError(self, test, err):  # noqa: N802
        super().addError(test, self._sanitize(err))

    def addFailure(self, test, err):  # noqa: N802
        super().addFailure(test, self._sanitize(err))


def _resolve_target(target: object) -> pathlib.Path:
    if TESTS.is_symlink():
        raise SelectionError("invalid test tree: the tests directory must not be a symlink")
    initializer = TESTS / "__init__.py"
    if initializer.is_symlink():
        raise SelectionError("invalid test tree: tests/__init__.py must not be a symlink")
    if target == "tests":
        if not TESTS.is_dir():
            raise SelectionError("invalid test target 'tests': directory does not exist")
        return TESTS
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
    if path.parent != TESTS.resolve():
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
    """Validate every target first, then discover; never import on invalid input."""
    requested = targets or ["tests"]
    paths = [_resolve_target(target) for target in requested]
    for path in paths:
        _assert_tree_without_symlinks(path)
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for target, path in zip(requested, paths):
        try:
            discovered = loader.discover(str(path), top_level_dir=str(ROOT))
        except SystemExit:
            raise SelectionError(
                f"cannot import tests under {target!r}: SystemExit during discovery"
            ) from None
        if loader.errors:
            raise SelectionError(f"cannot import tests under {target!r}: {loader.errors[0]}")
        if discovered.countTestCases() == 0:
            raise SelectionError(f"no tests selected for {target!r}")
        suite.addTests(discovered)
    return suite


_COUNTERS: "list[list[int]]" = []
_HOOKS: "list[tuple[type, str, object]]" = []
_MARKER = "_agentloop_body_counted"


def _dispatch_factory(original):  # noqa: ANN001
    def dispatch(self, method):  # noqa: ANN001
        if _COUNTERS and not getattr(self, _MARKER, False):
            _COUNTERS[-1][0] += 1
            setattr(self, _MARKER, True)
        try:
            return original(self, method)
        finally:
            self.__dict__.pop(_MARKER, None)

    return dispatch


def _install_counting() -> None:
    classes = [unittest.TestCase]
    async_case = getattr(unittest, "IsolatedAsyncioTestCase", None)
    if async_case is not None and "_callTestMethod" in async_case.__dict__:
        classes.append(async_case)
    for cls in classes:
        original = cls.__dict__.get("_callTestMethod") or getattr(cls, "_callTestMethod")
        setattr(cls, "_callTestMethod", _dispatch_factory(original))
        _HOOKS.append((cls, "_callTestMethod", original))


def _remove_counting() -> None:
    while _HOOKS:
        cls, name, original = _HOOKS.pop()
        setattr(cls, name, original)


def run_suite(suite: unittest.TestSuite) -> int:
    """Execute the suite and map the outcome to the documented exit codes."""
    counter = [0]
    _COUNTERS.append(counter)
    if not _HOOKS:
        _install_counting()
    try:
        try:
            result = unittest.TextTestRunner(verbosity=2, resultclass=SafeTextTestResult).run(suite)
        except SystemExit:
            print("ERROR: test fixture raised SystemExit during execution")
            return EXIT_FAILURES
    finally:
        _COUNTERS.pop()
        if not _COUNTERS:
            _remove_counting()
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
        except BaseException:
            detail = "<unrepresentable exception>"
        print(f"ERROR: invalid test selection: {detail}")
        return EXIT_NO_TESTS
    return run_suite(suite)


if __name__ == "__main__":
    # A suite may import ``run_tests`` to exercise build_suite/run_suite; bind
    # that import to this very module object so hooks and module state are not
    # duplicated by a second copy of the runner.
    sys.modules.setdefault("run_tests", sys.modules[__name__])
    raise SystemExit(main(sys.argv[1:]))
