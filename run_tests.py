#!/usr/bin/env python3
"""Run the AgentLoop test suite with the standard library test runner.

Usage:
    python run_tests.py                  # discover every test under tests/
    python run_tests.py tests/a01 ...    # only the given directories
    python run_tests.py tests.a01        # dotted module or package names

Exit codes:
    0  at least one test body ran and every selected test passed
    1  at least one test failed or errored
    2  invalid selection, or an execution in which no test body ran

The runner intentionally depends on nothing outside the standard library.
It refuses to report success unless at least one test body actually ran, so
an empty selection, a typo, an unimportable file or a fully skipped suite
cannot produce a green CI job. Some suites import ``jsonschema``; install the
pinned contract dependencies first with
``pip install --require-hashes -r requirements-contract.txt``.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"

EXIT_OK = 0
EXIT_FAILURES = 1
EXIT_NO_TESTS = 2


class EmptySelectionError(Exception):
    """Raised when a target (or the default discovery) selects zero tests."""

    def __init__(self, labels: "list[str] | tuple[str, ...]") -> None:
        self.labels = tuple(labels)
        super().__init__("no tests selected for: " + ", ".join(self.labels))


class InvalidSelectionError(Exception):
    """Raised when a target cannot be imported or resolved at all."""

    def __init__(self, labels: "list[str] | tuple[str, ...]", detail: str = "") -> None:
        self.labels = tuple(labels)
        self.detail = detail
        message = "cannot resolve test target(s): " + ", ".join(self.labels)
        if detail:
            message += f" ({detail})"
        super().__init__(message)


def _iter_cases(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_cases(item)
        else:
            yield item


def _has_failed_test(suite: unittest.TestSuite) -> bool:
    """``unittest`` turns an unimportable name into a ``_FailedTest`` case.

    Discovery can also wrap such a placeholder in nested suites; walk the whole
    tree so an unimportable test module is reported as an invalid selection
    instead of being executed as an ordinary failing test.
    """
    failed_type = getattr(unittest.loader, "_FailedTest", None)
    if failed_type is None:
        return False
    return any(isinstance(case, failed_type) for case in _iter_cases(suite))


def _resolve(target: str) -> pathlib.Path | None:
    path = pathlib.Path(target)
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    return path if path.exists() else None


def _discover(path: pathlib.Path, pattern: str = "test*.py") -> "tuple[unittest.TestSuite, list[str]]":
    """Discover under ``path``; keep repository layout importable when inside ROOT."""
    loader = unittest.TestLoader()
    try:
        path.relative_to(ROOT)
        top_level = str(ROOT)
    except ValueError:
        top_level = str(path.parent if path.is_file() else path)
    suite = loader.discover(str(path.parent if path.is_file() else path), pattern=pattern, top_level_dir=top_level)
    return suite, list(loader.errors)


def _module_name_for_in_tree_file(path: pathlib.Path) -> str:
    relative = path.relative_to(ROOT)
    parts = list(relative.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3]
    return ".".join(parts)


def _assert_spec_origin(module_name: str, path: pathlib.Path) -> None:
    """Reject a module name that resolves to a different file/package.

    ``unittest`` import resolution may prefer a package over the explicitly
    selected module file; the runner must never execute a sibling package just
    because it shares the basename.
    """
    try:
        spec = importlib.util.find_spec(module_name)
    except (ImportError, AttributeError, ValueError) as exc:
        raise InvalidSelectionError([str(path)], f"cannot import {module_name}: {exc!r}") from exc
    if spec is None or spec.origin is None:
        raise InvalidSelectionError([str(path)], f"no module spec for {module_name}")
    origin = pathlib.Path(spec.origin).resolve()
    if origin != path.resolve():
        raise InvalidSelectionError(
            [str(path)], f"module {module_name} resolves to {origin}, not the selected file"
        )


def _load_file(path: pathlib.Path) -> "tuple[unittest.TestSuite, list[str]]":
    """Load exactly one file; never discover siblings or nested packages."""
    loader = unittest.TestLoader()
    if path.is_relative_to(ROOT):
        module_name = _module_name_for_in_tree_file(path)
        _assert_spec_origin(module_name, path)
        return loader.loadTestsFromName(module_name), list(loader.errors)
    module_name = "_agentloop_target_{}".format(abs(hash(str(path))) & 0xFFFFFFFF)
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise InvalidSelectionError([str(path)], "no importable module spec")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return loader.loadTestsFromModule(module), []


def _load_target(target: str) -> "tuple[unittest.TestSuite, list[str]]":
    path = _resolve(target)
    if path is None:
        return unittest.TestLoader().loadTestsFromName(target), []
    if path.is_dir():
        return _discover(path)
    return _load_file(path)


def build_selection(targets: list[str]) -> "tuple[unittest.TestSuite, list[str]]":
    """Load the requested targets and report which ones selected no tests."""
    suite = unittest.TestSuite()
    empty: list[str] = []
    for target in targets:
        if not target.strip():
            raise InvalidSelectionError([repr(target)], "empty test target")
        sub, errors = _load_target(target)
        if errors:
            raise InvalidSelectionError([target], "; ".join(errors[:3]))
        if _has_failed_test(sub):
            raise InvalidSelectionError([target], "target could not be imported")
        if sub.countTestCases() == 0:
            empty.append(target)
        suite.addTests(sub)
    return suite, empty


def select_suite(targets: list[str]) -> unittest.TestSuite:
    """Return the suite for ``targets`` or raise ``EmptySelectionError``."""
    requested = targets or [str(TESTS)]
    suite, empty = build_selection(requested)
    if empty:
        raise EmptySelectionError(empty)
    if suite.countTestCases() == 0:
        raise EmptySelectionError(requested)
    return suite


def main(argv: list[str]) -> int:
    for entry in (SRC, ROOT):
        if str(entry) not in sys.path:
            sys.path.insert(0, str(entry))
    try:
        suite = select_suite(argv)
    except EmptySelectionError as exc:
        print(f"ERROR: {exc}")
        print("refusing to report success for a selection that runs no tests")
        return EXIT_NO_TESTS
    except InvalidSelectionError as exc:
        print(f"ERROR: invalid test selection: {exc}")
        return EXIT_NO_TESTS
    except SystemExit:
        print("ERROR: invalid test selection: target raised SystemExit while being imported")
        return EXIT_NO_TESTS
    except BaseException as exc:  # noqa: BLE001 - selection must fail closed on any import-time error
        print(f"ERROR: invalid test selection: {exc!r}")
        return EXIT_NO_TESTS
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    skipped = len(result.skipped)
    executed = result.testsRun - skipped
    print(
        "\nran={} failures={} errors={} skipped={} executed={}".format(
            result.testsRun, len(result.failures), len(result.errors), skipped, executed
        )
    )
    if result.testsRun == 0 or executed <= 0:
        if not result.wasSuccessful():
            return EXIT_FAILURES
        print("ERROR: test execution completed without running any test body (empty or fully skipped suite)")
        return EXIT_NO_TESTS
    return EXIT_OK if result.wasSuccessful() else EXIT_FAILURES


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
