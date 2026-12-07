"""Fixture whose module-level setup fails during execution (not import)."""

from __future__ import annotations

import unittest


def setUpModule() -> None:  # noqa: N802 - unittest fixture name
    raise RuntimeError("synthetic module setup failure")


class ModuleSetupFails(unittest.TestCase):
    def test_body_must_not_pass(self) -> None:
        self.fail("must not run when setUpModule fails")
