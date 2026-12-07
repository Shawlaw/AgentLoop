"""Tests for the fail-closed behaviour of ``run_tests.py``.

A test runner that silently reports success for an empty selection turns a
typo into a green build, so the runner must refuse to run zero tests.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNNER = ROOT / "run_tests.py"
PYTHON = sys.executable

PASSING_TEST = """import unittest


class FixtureTest(unittest.TestCase):
    def test_fixture_passes(self) -> None:
        self.assertEqual(2 + 2, 4)
"""

FAILING_TEST = """import unittest


class FixtureTest(unittest.TestCase):
    def test_fixture_fails(self) -> None:
        self.assertEqual(2 + 2, 5)
"""

CLASS_SKIP_TEST = """import unittest


class ClassSkipFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raise unittest.SkipTest("synthetic class-level skip")

    def test_never_runs(self) -> None:
        self.assertTrue(True)
"""

NESTED_IMPORT_FAILURE = """import this_module_does_not_exist  # noqa: F401
"""

DECORATOR_SKIP_TEST = """import unittest


class AllSkippedFixture(unittest.TestCase):
    @unittest.skip("synthetic skip")
    def test_a(self) -> None:
        self.assertTrue(True)

    @unittest.skip("synthetic skip")
    def test_b(self) -> None:
        self.assertTrue(True)
"""

SYNTAX_ERROR_TEST = """def broken(:
    pass
"""

IMPORT_TIME_SYSTEM_EXIT = """import sys

sys.exit(3)
"""


def write_fixture(path: pathlib.Path, text: str) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def run_runner(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(PYTHON), str(RUNNER), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


def make_empty_package(base: pathlib.Path, name: str = "empty_pkg") -> pathlib.Path:
    package = base / name
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    return package


class EmptySelectionTests(unittest.TestCase):
    def test_empty_explicit_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            package = make_empty_package(pathlib.Path(tmp))
            result = run_runner(str(package))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("no tests selected", result.stdout)
        self.assertNotIn("ran=0 failures=0 errors=0", result.stdout.split("Traceback")[0])

    def test_empty_target_next_to_valid_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            package = make_empty_package(base)
            valid = base / "test_valid_fixture.py"
            valid.write_text(PASSING_TEST, encoding="utf-8")
            result = run_runner(str(valid), str(package))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(str(package), result.stdout)

    def test_unknown_dotted_target_is_rejected(self) -> None:
        result = run_runner("tests.this_package_does_not_exist")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_nonexistent_path_target_is_rejected(self) -> None:
        result = run_runner("tests/does-not-exist")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_empty_string_target_is_rejected(self) -> None:
        # ``pathlib.Path("")`` means the current directory; an accidental empty
        # argument must never widen the selection to the whole repository.
        result = run_runner("")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_class_level_skip_runs_zero_tests_and_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_fixture(pathlib.Path(tmp) / "test_class_skip.py", CLASS_SKIP_TEST)
            result = run_runner(str(target))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("without running any test", result.stdout)

    def test_nested_import_failure_is_invalid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            write_fixture(base / "test_good.py", PASSING_TEST)
            write_fixture(base / "test_bad_import.py", NESTED_IMPORT_FAILURE)
            result = run_runner(str(base))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_explicit_file_does_not_run_same_named_child_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            empty_target = write_fixture(base / "test_target.py", "")
            write_fixture(base / "subpkg" / "__init__.py", "")
            write_fixture(base / "subpkg" / "test_target.py", PASSING_TEST)
            result = run_runner(str(empty_target))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("no tests selected", result.stdout)
        self.assertNotIn("ran=1", result.stdout)

    def test_fully_decorator_skipped_suite_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_fixture(pathlib.Path(tmp) / "test_all_skipped.py", DECORATOR_SKIP_TEST)
            result = run_runner(str(target))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("without running any test body", result.stdout)

    def test_syntax_error_in_explicit_file_is_invalid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_fixture(pathlib.Path(tmp) / "test_syntax_error.py", SYNTAX_ERROR_TEST)
            result = run_runner(str(target))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_system_exit_during_import_is_invalid_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = write_fixture(pathlib.Path(tmp) / "test_import_exit.py", IMPORT_TIME_SYSTEM_EXIT)
            result = run_runner(str(target))
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("invalid test selection", result.stdout)

    def test_module_origin_mismatch_is_rejected(self) -> None:
        # A same-named package would shadow the explicitly selected module file;
        # the runner must refuse instead of running the package's tests.
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            selected = base / "shadowed.py"
            selected.write_text("", encoding="utf-8")
            package = base / "shadowed"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            if str(ROOT) not in sys.path:
                sys.path.insert(0, str(ROOT))
            import run_tests  # noqa: PLC0415
            sys.path.insert(0, str(base))
            try:
                with self.assertRaises(run_tests.InvalidSelectionError):
                    run_tests._assert_spec_origin("shadowed", selected)
            finally:
                sys.path.remove(str(base))
                sys.modules.pop("shadowed", None)

    def test_default_discovery_without_tests_is_rejected(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import run_tests  # noqa: PLC0415 - imported here to use the real module
        original = run_tests.TESTS
        with tempfile.TemporaryDirectory() as tmp:
            run_tests.TESTS = pathlib.Path(tmp)
            try:
                with self.assertRaises(run_tests.EmptySelectionError):
                    run_tests.select_suite([])
            finally:
                run_tests.TESTS = original


class PassingSelectionTests(unittest.TestCase):
    def test_valid_temp_target_runs_its_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            valid = pathlib.Path(tmp) / "test_valid_fixture.py"
            valid.write_text(PASSING_TEST, encoding="utf-8")
            result = run_runner(str(valid))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ran=1 failures=0 errors=0", result.stdout)

    def test_failing_temp_target_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            failing = pathlib.Path(tmp) / "test_failing_fixture.py"
            failing.write_text(FAILING_TEST, encoding="utf-8")
            result = run_runner(str(failing))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ran=1 failures=1 errors=0", result.stdout)

    def test_default_discovery_selects_the_repository_suite(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import run_tests  # noqa: PLC0415
        suite = run_tests.select_suite([])
        self.assertGreater(suite.countTestCases(), 0)


if __name__ == "__main__":
    unittest.main()
