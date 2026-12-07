"""Outcome fixtures for the test-runner contract tests.

This module is not named ``test*.py``, so default discovery does not execute
it as a suite; ``tests/test_runner.py`` imports it to exercise specific
execution outcomes.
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


class SetupSkip(unittest.TestCase):
    def setUp(self) -> None:
        self.skipTest("synthetic setup skip")

    def test_body_never_runs(self) -> None:
        raise AssertionError("must not run")


class SubtestSkipBody(unittest.TestCase):
    def test_body_runs_with_skipped_subtests(self) -> None:
        for i in range(2):
            with self.subTest(i=i):
                self.skipTest("synthetic subtest skip")
        self.assertTrue(True)

class AsyncPassing(unittest.IsolatedAsyncioTestCase):
    async def test_async_passes(self) -> None:
        self.assertTrue(True)
