"""Tests for ``run_tests.py``: restricted targets and fail-closed execution.

A runner that reports success without running a test body turns a typo or a
fully skipped suite into a green build. These tests bind the exit-code contract
(0 real pass, 1 real failure, 2 invalid/empty/no-body selection) and run the
rejection cases against an isolated temporary repository so a validation
regression cannot recurse into the live suite.
"""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import shutil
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
from tests.fixtures import (  # noqa: E402
    bad_repr_system_exit,
    fail_setup_module,
    outcome_cases,
    system_exit_setup,
)

SENTINEL_TEST = """import unittest

print("IMPORT-MARKER")


class SentinelTest(unittest.TestCase):
    def test_prints_marker(self) -> None:
        print("SENTINEL-RAN")
"""

IMPORT_FAILURE_TEST = """import this_module_does_not_exist  # noqa: F401
"""

LOAD_TESTS_SYSTEM_EXIT = """import unittest


def load_tests(loader, standard_tests, pattern):
    raise SystemExit(0)
"""


def quiet_run_suite(suite: unittest.TestSuite) -> "tuple[int, str]":
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = run_tests.run_suite(suite)
    return code, buffer.getvalue()


def make_temp_repo(files: "dict[str, str]") -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="agentloop-runner-"))
    shutil.copy2(RUNNER, root / "run_tests.py")
    (root / "tests").mkdir()
    (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        # Every directory between tests/ and the file must be a package so
        # unittest discovery can import the module.
        ancestor = path.parent
        while ancestor != root / "tests":
            (ancestor / "__init__.py").write_text("", encoding="utf-8")
            ancestor = ancestor.parent
    return root


def run_temp_repo(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(PYTHON), str(root / "run_tests.py"), *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


class TargetRestrictionTests(unittest.TestCase):
    def test_target_parser_rejects_aliases_and_escapes(self) -> None:
        for target in (
            "tests/.",
            "tests/..",
            "tests/",
            "tests",
            "",
            " tests",
            "tests/a.b",
            "tests/a-b",
            "tests/sub/dir",
            str(ROOT / "tests"),
            "tests/test_runner.py",
        ):
            if target == "tests":
                continue
            with self.assertRaises(run_tests.SelectionError, msg=target):
                run_tests._resolve_target(target)

    def test_unknown_child_is_rejected(self) -> None:
        with self.assertRaises(run_tests.SelectionError):
            run_tests._resolve_target("tests/does_not_exist_xyz")

    def test_symlinked_child_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tests_dir = pathlib.Path(tmp) / "tests"
            tests_dir.mkdir()
            outside = pathlib.Path(tmp) / "outside"
            outside.mkdir()
            link = tests_dir / "linked"
            try:
                os.symlink(outside, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available in this environment")
            original_tests = run_tests.TESTS
            run_tests.TESTS = tests_dir
            try:
                with self.assertRaises(run_tests.SelectionError):
                    run_tests._resolve_target("tests/linked")
            finally:
                run_tests.TESTS = original_tests

    def test_symlinks_inside_selected_tree_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            package = base / "pkg"
            package.mkdir()
            outside = base / "outside.txt"
            outside.write_text("x", encoding="utf-8")
            link = package / "link.txt"
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available in this environment")
            with self.assertRaises(run_tests.SelectionError):
                run_tests._assert_tree_without_symlinks(package)


class IsolatedCliRejectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = make_temp_repo({"tests/example/test_sentinel.py": SENTINEL_TEST})

    def tearDown(self) -> None:
        shutil.rmtree(self.repo, ignore_errors=True)

    def assert_rejected_without_running(self, *args: str) -> None:
        result = run_temp_repo(self.repo, *args)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertNotIn("SENTINEL-RAN", result.stdout)

    def test_valid_target_runs_the_isolated_suite(self) -> None:
        result = run_temp_repo(self.repo, "tests")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SENTINEL-RAN", result.stdout)
        self.assertIn("executed=1", result.stdout)

    def test_absolute_path_is_rejected(self) -> None:
        self.assert_rejected_without_running(str(self.repo / "tests"))

    def test_trailing_slash_is_rejected(self) -> None:
        self.assert_rejected_without_running("tests/")

    def test_dot_alias_is_rejected(self) -> None:
        self.assert_rejected_without_running("tests/.")

    def test_file_target_is_rejected(self) -> None:
        self.assert_rejected_without_running("tests/example/test_sentinel.py")

    def test_dotted_module_name_is_rejected(self) -> None:
        self.assert_rejected_without_running("tests.example")

    def test_empty_argument_is_rejected(self) -> None:
        self.assert_rejected_without_running("")

    def test_unknown_child_is_rejected(self) -> None:
        self.assert_rejected_without_running("tests/missing")

    def test_import_failure_is_reported_in_isolation(self) -> None:
        repo = make_temp_repo({"tests/broken/test_broken.py": IMPORT_FAILURE_TEST})
        try:
            result = run_temp_repo(repo, "tests/broken")
        finally:
            shutil.rmtree(repo, ignore_errors=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("cannot import tests under", result.stdout)

    def test_selection_system_exit_is_rejected(self) -> None:
        repo = make_temp_repo({"tests/hook/test_hook.py": LOAD_TESTS_SYSTEM_EXIT})
        try:
            result = run_temp_repo(repo, "tests/hook")
        finally:
            shutil.rmtree(repo, ignore_errors=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("SystemExit", result.stdout)

    def test_all_targets_are_validated_before_discovery(self) -> None:
        self.assert_rejected_without_running("tests", "tests/.")
        result = run_temp_repo(self.repo, "tests", "tests/.")
        self.assertNotIn("IMPORT-MARKER", result.stdout + result.stderr)

    def test_symlinked_child_target_is_rejected(self) -> None:
        outside = self.repo / "outside_tests"
        outside.mkdir()
        (outside / "__init__.py").write_text("", encoding="utf-8")
        link = self.repo / "tests" / "linked"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available in this environment")
        self.assert_rejected_without_running("tests/linked")


class ExecutionOutcomeTests(unittest.TestCase):
    def loader(self) -> unittest.TestLoader:
        return unittest.TestLoader()

    def test_passing_body_exits_zero(self) -> None:
        code, output = quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.Passing))
        self.assertEqual(code, 0, output)
        self.assertIn("executed=1", output)

    def test_failing_body_exits_one(self) -> None:
        self.assertEqual(quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.Failing))[0], 1)

    def test_fully_decorated_skipped_suite_exits_two(self) -> None:
        code, output = quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.AllSkipped))
        self.assertEqual(code, 2, output)
        self.assertIn("executed=0", output)

    def test_class_level_skip_exits_two(self) -> None:
        self.assertEqual(quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.SkippedClass))[0], 2)

    def test_setup_skip_exits_two(self) -> None:
        self.assertEqual(quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.SetupSkip))[0], 2)

    def test_passing_test_next_to_skipped_class_exits_zero(self) -> None:
        suite = unittest.TestSuite(
            [
                self.loader().loadTestsFromTestCase(outcome_cases.Passing),
                self.loader().loadTestsFromTestCase(outcome_cases.SkippedClass),
            ]
        )
        self.assertEqual(quiet_run_suite(suite)[0], 0)

    def test_body_with_skipped_subtests_counts_once(self) -> None:
        code, output = quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.SubtestSkipBody))
        self.assertEqual(code, 0, output)
        self.assertIn("executed=1", output)

    def test_failing_module_fixture_exits_one(self) -> None:
        self.assertEqual(quiet_run_suite(self.loader().loadTestsFromModule(fail_setup_module))[0], 1)

    def test_system_exit_from_class_fixture_exits_one(self) -> None:
        self.assertEqual(
            quiet_run_suite(self.loader().loadTestsFromTestCase(system_exit_setup.SystemExitClass))[0], 1
        )

    def test_async_passing_body_counts_once(self) -> None:
        code, output = quiet_run_suite(self.loader().loadTestsFromTestCase(outcome_cases.AsyncPassing))
        self.assertEqual(code, 0, output)
        self.assertIn("executed=1", output)

    def test_per_test_fixture_system_exit_exits_one(self) -> None:
        code, output = quiet_run_suite(
            self.loader().loadTestsFromTestCase(bad_repr_system_exit.SetupSystemExitClass)
        )
        self.assertEqual(code, 1, output)

    def test_system_exit_payload_with_raising_repr_exits_one(self) -> None:
        self.assertEqual(
            quiet_run_suite(
                self.loader().loadTestsFromTestCase(bad_repr_system_exit.BadReprSystemExitClass)
            )[0],
            1,
        )


if __name__ == "__main__":
    unittest.main()
