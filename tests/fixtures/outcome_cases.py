"""Outcome fixtures for the test-runner contract tests.

This module is not discovered as a test module by filename; it is imported by
``tests/test_runner.py`` so each execution outcome can be exercised directly.
"""

from __future__ import annotations

import unittest


class Passing(unittest.TestCase):
    def test_passes(self) -> None:
        self.assertEqual(2 + 2, 4)


class Failing(unittest.TestCase):
    def test_fails(self) -> None:
        self.assertEqual(2 + 2, 5)


class AllSkipped(unittest.TestCase):
    @unittest.skip("synthetic skip")
    def test_a(self) -> None:
        raise AssertionError("must not run")

    @unittest.skip("synthetic skip")
    def test_b(self) -> None:
        raise AssertionError("must not run")


class SkippedClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raise unittest.SkipTest("synthetic class-level skip")

    def test_never_runs(self) -> None:
        raise AssertionError("must not run")


class SubtestSkip(unittest.TestCase):
    def test_body_runs_with_skipped_subtest(self) -> None:
        i = 0
        with self.subTest(i=i):
            if i == 0:
                self.skipTest("synthetic subtest skip")
        self.assertTrue(True)
