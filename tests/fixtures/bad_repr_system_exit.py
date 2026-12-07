"""Fixture whose class setup raises ``SystemExit`` with an unrepr-able payload.

The runner must return the documented failure status without formatting the
payload, so a raising ``__repr__`` cannot escape the handler.
"""

from __future__ import annotations

import unittest


class BadReprPayload:
    def __repr__(self) -> str:
        raise RuntimeError("repr must not be called by the runner")


class BadReprSystemExitClass(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raise SystemExit(BadReprPayload())

    def test_body_must_not_pass(self) -> None:
        self.fail("must not run when setUpClass raises SystemExit")

class SetupSystemExitClass(unittest.TestCase):
    def setUp(self) -> None:
        raise SystemExit(BadReprPayload())

    def test_body_must_not_pass(self) -> None:
        self.fail("must not run when setUp raises SystemExit")
