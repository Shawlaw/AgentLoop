"""Tests for ``run_tests.py`` (restricted targets and fail-closed execution).

A runner that reports success without running a test body turns a typo or a
fully skipped suite into a green build. These tests bind the exact exit-code
contract: 0 real pass, 1 real failure, 2 invalid/empty/no-body selection.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNNER = ROOT / "run_tests.py"
PYTHON = sys.executable

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run_tests  # noqa: E402
from tests.fixtures import fail_setup_module, outcome_cases, system_exit_setup  # noqa: E402


def run_runner(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(PYTHON), str(RUNNER), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def quiet_run_suite(suite: unittest.TestSuite) -> int:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = run_tests.run_suite(suite)
    return code


class TargetRestrictionTests(unittest.TestCase):
    def test_default_target_selects_repository_suite(self) -> None:
        # Loading the default target must not execute it: running the full
        # suite from inside the suite would recurse.
        suite = run_tests.build_suite([])
        self.assertGreater(suite.countTestCases(), 0)

    def test_unknown_subdirectory_is_rejected(self) -> None:
        result = run_runner("tests/does-not-exist")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("test target", result.stdout.lower())

    def test_absolute_path_is_rejected(self) -> None:
        result = run_runner(str(ROOT / "tests"))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("test target", result.stdout.lower())

    def test_empty_argument_is_rejected(self) -> None:
        result = run_runner("")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("test target", result.stdout.lower())

    def test_dotted_module_name_is_rejected(self) -> None:
        result = run_runner("tests.a01")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_trailing_slash_is_rejected(self) -> None:
        result = run_runner("tests/")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_parent_traversal_is_rejected(self) -> None:
        result = run_runner("tests/..")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_file_target_is_rejected(self) -> None:
        result = run_runner("tests/test_runner.py")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_empty_test_package_is_rejected(self) -> None:
        result = run_runner("tests/_empty")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_fixture_module_without_test_files_is_rejected(self) -> None:
        result = run_runner("tests/fixtures")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_import_failure_is_invalid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            (base / "tests" / "broken").mkdir(parents=True)
            (base / "tests" / "__init__.py").write_text("", encoding="utf-8")
            (base / "tests" / "broken" / "__init__.py").write_text("", encoding="utf-8")
            (base / "tests" / "broken" / "test_broken.py").write_text(
                "import this_module_does_not_exist  # noqa: F401\n", encoding="utf-8"
            )
            original_root, original_tests = run_tests.ROOT, run_tests.TESTS
            run_tests.ROOT = base
            run_tests.TESTS = base / "tests"
            try:
                with self.assertRaises(run_tests.SelectionError):
                    run_tests.build_suite(["tests/broken"])
            finally:
                run_tests.ROOT, run_tests.TESTS = original_root, original_tests

    def test_unrepresentable_selection_error_stays_stable(self) -> None:
        class BadRepr(Exception):
            def __repr__(self) -> str:  # noqa: D401 - deliberate
                raise RuntimeError("repr exploded")

        original_root = run_tests.ROOT
        original_build = run_tests.build_suite

        def boom(_targets):
            raise BadRepr()

        run_tests.build_suite = boom
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                code = run_tests.main([])
        finally:
            run_tests.build_suite = original_build
            run_tests.ROOT = original_root
        self.assertEqual(code, 2)
        self.assertIn("invalid test selection", buffer.getvalue())


class ExecutionOutcomeTests(unittest.TestCase):
    def test_all_decorator_skipped_suite_is_no_tests(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromTestCase(outcome_cases.AllSkipped)), 2)

    def test_passing_test_next_to_skipped_class_is_success(self) -> None:
        loader = unittest.TestLoader()
        suite = unittest.TestSuite(
            [
                loader.loadTestsFromTestCase(outcome_cases.Passing),
                loader.loadTestsFromTestCase(outcome_cases.SkippedClass),
            ]
        )
        self.assertEqual(quiet_run_suite(suite), 0)

    def test_skipped_subtest_still_counts_as_executed(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromTestCase(outcome_cases.SubtestSkip)), 0)

    def test_failing_test_is_failure(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromTestCase(outcome_cases.Failing)), 1)

    def test_failing_module_fixture_is_failure(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromModule(fail_setup_module)), 1)

    def test_system_exit_from_class_fixture_is_failure(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromTestCase(system_exit_setup.SystemExitClass)), 1)

    def test_real_pass_exits_zero(self) -> None:
        loader = unittest.TestLoader()
        self.assertEqual(quiet_run_suite(loader.loadTestsFromTestCase(outcome_cases.Passing)), 0)


if __name__ == "__main__":
    unittest.main()

