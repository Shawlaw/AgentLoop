#!/usr/bin/env python3
"""Run the AgentLoop test suite with the standard library test runner.

Usage:
    python run_tests.py                  # discover every test under tests/
    python run_tests.py tests/a01 ...    # only the given directories
    python run_tests.py tests.a01        # dotted module or package names

The runner intentionally depends on nothing outside the standard library.
Some suites import ``jsonschema``; install the pinned contract dependencies
first with ``pip install --require-hashes -r requirements-contract.txt``.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"


def _resolve(target: str) -> pathlib.Path | None:
    path = pathlib.Path(target)
    if not path.is_absolute():
        path = (ROOT / path).resolve()
    return path if path.exists() else None


def build_suite(targets: list[str]) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for target in targets or [str(TESTS)]:
        path = _resolve(target)
        if path is not None and path.is_dir():
            suite.addTests(loader.discover(str(path), top_level_dir=str(ROOT)))
        elif path is not None and path.is_file():
            suite.addTests(loader.discover(str(path.parent), pattern=path.name, top_level_dir=str(ROOT)))
        else:
            suite.addTests(loader.loadTestsFromName(target))
    return suite


def main(argv: list[str]) -> int:
    for entry in (SRC, ROOT):
        if str(entry) not in sys.path:
            sys.path.insert(0, str(entry))
    result = unittest.TextTestRunner(verbosity=2).run(build_suite(argv))
    print(
        "\nran={} failures={} errors={} skipped={}".format(
            result.testsRun, len(result.failures), len(result.errors), len(result.skipped)
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
