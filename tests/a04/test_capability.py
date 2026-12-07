"""Capability tests: expiry, revocation, binding, TTL ceiling and budgets."""

from __future__ import annotations

import dataclasses
import unittest
from concurrent.futures import ThreadPoolExecutor

from agent_loop.broker import (
    BrokerReason,
    Capability,
    CapabilityIssuer,
    Refused,
)
from tests.a04.support import (
    CountingIdFactory,
    EPOCH,
    FakeClock,
    issue_capability,
    make_harness,
    make_policy,
)


class _IssuerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = make_policy()
        self.clock = FakeClock()
        self.issuer = CapabilityIssuer(
            self.policy, self.clock, id_factory=CountingIdFactory()
        )

    def issue(self, **kwargs: object) -> Capability:
        values: dict[str, object] = {
            "role": "worker",
            "task_id": "task-0042",
            "session_id": "session-7",
            "revision": "rev-1",
            "ttl_s": 60,
        }
        values.update(kwargs)
        return self.issuer.issue(**values)  # type: ignore[arg-type]


class IssueTests(_IssuerTestCase):
    def test_issue_binds_identity_and_budget(self) -> None:
        capability = self.issue()
        self.assertEqual(capability.role, "worker")
        self.assertEqual(capability.task_id, "task-0042")
        self.assertEqual(capability.session_id, "session-7")
        self.assertEqual(capability.revision, "rev-1")
        self.assertEqual(capability.issued_at, EPOCH)
        self.assertEqual(capability.expires_at, EPOCH + 60)
        self.assertEqual(
            capability.request_budget, self.policy.max_requests_per_capability
        )

    def test_invalid_role_rejected(self) -> None:
        for role in ("admin", "supervisor", "", "Worker"):
            with self.subTest(role=role):
                with self.assertRaises(Refused) as caught:
                    self.issue(role=role)
                self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_invalid_identifiers_rejected(self) -> None:
        for field in ("task_id", "session_id", "revision"):
            with self.subTest(field=field):
                with self.assertRaises(Refused) as caught:
                    self.issue(**{field: "bad value!"})
                self.assertEqual(
                    caught.exception.reason, BrokerReason.CAPABILITY_INVALID
                )

    def test_ttl_zero_rejected(self) -> None:
        with self.assertRaises(Refused) as caught:
            self.issue(ttl_s=0)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_TTL_INVALID)

    def test_ttl_above_policy_ceiling_rejected(self) -> None:
        with self.assertRaises(Refused) as caught:
            self.issue(ttl_s=self.policy.max_capability_ttl_s + 1)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_TTL_INVALID)

    def test_boolean_ttl_rejected(self) -> None:
        with self.assertRaises(Refused) as caught:
            self.issue(ttl_s=True)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_TTL_INVALID)

    def test_registry_limit_enforced(self) -> None:
        issuer = CapabilityIssuer(
            self.policy,
            self.clock,
            id_factory=CountingIdFactory(),
            max_capabilities=2,
        )
        for _ in range(2):
            issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        with self.assertRaises(Refused) as caught:
            issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        self.assertEqual(
            caught.exception.reason, BrokerReason.CAPABILITY_LIMIT_EXCEEDED
        )

    def test_id_collision_rejected(self) -> None:
        issuer = CapabilityIssuer(self.policy, self.clock, id_factory=lambda: "cap_" + "a" * 32)
        issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        with self.assertRaises(Refused) as caught:
            issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_malformed_id_factory_rejected(self) -> None:
        issuer = CapabilityIssuer(self.policy, self.clock, id_factory=lambda: "not-a-capability")
        with self.assertRaises(Refused) as caught:
            issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_non_int_clock_rejected(self) -> None:
        issuer = CapabilityIssuer(self.policy, lambda: "soon")  # type: ignore[arg-type]
        with self.assertRaises(Refused) as caught:
            issuer.issue("worker", "task-0042", "session-7", "rev-1", 60)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)


class CheckTests(_IssuerTestCase):
    def test_valid_capability_checks(self) -> None:
        capability = self.issue()
        self.assertEqual(self.issuer.check(capability, EPOCH + 10), capability)

    def test_unknown_capability_rejected(self) -> None:
        capability = self.issue()
        unknown = dataclasses.replace(capability, capability_id="cap_" + "b" * 32)
        with self.assertRaises(Refused) as caught:
            self.issuer.check(unknown, EPOCH)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_UNKNOWN)

    def test_expired_capability_rejected(self) -> None:
        capability = self.issue(ttl_s=10)
        with self.assertRaises(Refused) as caught:
            self.issuer.check(capability, EPOCH + 10)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_EXPIRED)

    def test_revoked_capability_rejected(self) -> None:
        capability = self.issue()
        self.issuer.revoke(capability.capability_id)
        self.assertTrue(self.issuer.is_revoked(capability.capability_id))
        with self.assertRaises(Refused) as caught:
            self.issuer.check(capability, EPOCH)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_REVOKED)

    def test_revoke_is_idempotent(self) -> None:
        capability = self.issue()
        self.issuer.revoke(capability.capability_id)
        self.issuer.revoke(capability.capability_id)

    def test_revoke_unknown_rejected(self) -> None:
        with self.assertRaises(Refused) as caught:
            self.issuer.revoke("cap_" + "c" * 32)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_UNKNOWN)

    def test_future_issuance_rejected(self) -> None:
        capability = self.issue()
        with self.assertRaises(Refused) as caught:
            self.issuer.check(capability, EPOCH - 1)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_tampered_binding_rejected(self) -> None:
        cases = {
            "revision": "rev-2",
            "role": "reviewer",
            "task_id": "task-9999",
            "session_id": "session-9",
            "expires_at": EPOCH + 9999,
            "request_budget": 999,
        }
        for field, value in cases.items():
            with self.subTest(field=field):
                capability = self.issue()
                tampered = dataclasses.replace(capability, **{field: value})
                with self.assertRaises(Refused) as caught:
                    self.issuer.check(tampered, EPOCH)
                self.assertEqual(
                    caught.exception.reason, BrokerReason.CAPABILITY_MISMATCH
                )

    def test_non_capability_claim_rejected(self) -> None:
        with self.assertRaises(Refused) as caught:
            self.issuer.check({"capability_id": "x"}, EPOCH)  # type: ignore[arg-type]
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_non_int_now_rejected(self) -> None:
        capability = self.issue()
        with self.assertRaises(Refused) as caught:
            self.issuer.check(capability, "now")  # type: ignore[arg-type]
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_INVALID)

    def test_remaining_requests_reports_budget(self) -> None:
        capability = self.issue()
        self.assertEqual(
            self.issuer.remaining_requests(capability.capability_id),
            self.policy.max_requests_per_capability,
        )


class BudgetTests(_IssuerTestCase):
    def test_budget_is_consumed_and_then_exhausted(self) -> None:
        capability = self.issue()
        budget = self.policy.max_requests_per_capability
        for expected_remaining in range(budget - 1, -1, -1):
            self.assertEqual(self.issuer.consume(capability, EPOCH), expected_remaining)
        with self.assertRaises(Refused) as caught:
            self.issuer.consume(capability, EPOCH)
        self.assertEqual(
            caught.exception.reason, BrokerReason.CAPABILITY_BUDGET_EXHAUSTED
        )

    def test_consume_of_revoked_capability_rejected(self) -> None:
        capability = self.issue()
        self.issuer.revoke(capability.capability_id)
        with self.assertRaises(Refused) as caught:
            self.issuer.consume(capability, EPOCH)
        self.assertEqual(caught.exception.reason, BrokerReason.CAPABILITY_REVOKED)

    def test_concurrent_consume_never_overspends(self) -> None:
        harness = make_harness()
        capability = issue_capability(harness)
        budget = harness.policy.max_requests_per_capability

        def spend() -> bool:
            try:
                harness.issuer.consume(capability, EPOCH)
                return True
            except Refused:
                return False

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda _: spend(), range(budget * 4)))
        self.assertEqual(sum(results), budget)
        self.assertEqual(harness.issuer.remaining_requests(capability.capability_id), 0)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
