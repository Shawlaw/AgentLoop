"""Fixture whose class setup raises ``SystemExit`` (unittest only catches Exception)."""

from __future__ import annotations

import unittest


class SystemExitClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raise SystemExit(0)

    def test_body_must_not_pass(self) -> None:
        self.fail("must not run when setUpClass raises SystemExit")
