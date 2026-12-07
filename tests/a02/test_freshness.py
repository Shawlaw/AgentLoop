"""A02 freshness tests: proven revalidation rounds, window binding, 30/60 ceilings."""

from __future__ import annotations

import unittest

from agent_loop.intake.authorization import MemoryLedger, authorize
from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.freshness import (
    MAX_REVALIDATE_AFTER_S,
    MAX_VALIDITY_S,
    AuthorizationWindow,
    FreshnessTracker,
    RoundVerification,
    Watchdog,
    accept,
    is_valid,
    issue_capability,
    remaining,
    remaining_from_receiver_start,
    revalidate_due_at,
    run_round,
    should_accept_late_result,
)

from .helpers import (
    FakeClock,
    ScriptedReader,
    expect_reason,
    expectation_for,
    fingerprint_for,
    make_authorization_record,
    make_body,
    make_bundle,
    make_edited_read,
    make_task,
    make_trusted_config,
)


class Harness:
    """One tracker + protected ledger + verified task bound to one body."""

    def __init__(self) -> None:
        self.clock = FakeClock(0.0)
        self.tracker = FreshnessTracker(self.clock)
        self.trusted = make_trusted_config()
        self.verified, self.fingerprint = make_bundle(trusted=self.trusted)
        self.read = make_edited_read(2, body=make_body())
        self.expected = expectation_for(self.read)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def run(self, reads=None, **kwargs):
        script = reads if reads is not None else [self.read, self.read]
        return run_round(
            self.tracker,
            reader=ScriptedReader(script),
            expected=self.expected,
            ledger=self.ledger,
            verified=self.verified,
            trusted=self.trusted,
            **kwargs,
        )

    def establish(self, *, at: float = 0.0):
        self.clock.set(at)
        outcome = self.run()
        assert outcome.window is not None and outcome.extended
        return outcome.window

    def decision(self, fingerprint=None, *, now=None):
        bound = fingerprint if fingerprint is not None else self.fingerprint
        return authorize(
            self.ledger,
            self.verified,
            bound,
            self.tracker.now() if now is None else now,
            trusted=self.trusted,
        )



class WindowLifecycleTest(unittest.TestCase):
    def test_first_round_establishes_60s_window(self) -> None:
        harness = Harness()
        window = harness.establish()
        self.assertEqual(window.started_at, 0.0)
        self.assertEqual(window.valid_until, MAX_VALIDITY_S)
        self.assertEqual(window.authorization_revision, 1)
        self.assertEqual(window.body_sha256, harness.fingerprint.body_sha256)
        for moment in (0.0, 1.0, 29.0, 59.999):
            with self.subTest(moment=moment):
                self.assertTrue(is_valid(window, moment))
        self.assertFalse(is_valid(window, 60.0))
        self.assertFalse(is_valid(window, 60.1))
        self.assertFalse(is_valid(window, -1.0))

    def test_remaining(self) -> None:
        harness = Harness()
        window = harness.establish()
        self.assertAlmostEqual(remaining(window, 0.0), 60.0)
        self.assertAlmostEqual(remaining(window, 45.0), 15.0)
        self.assertEqual(remaining(window, 60.0), 0.0)
        self.assertEqual(remaining(None, 0.0), 0.0)

    def test_revalidate_due_at_30s(self) -> None:
        harness = Harness()
        harness.clock.set(5.0)
        token = harness.tracker.begin_round()
        self.assertEqual(revalidate_due_at(token), 5.0 + MAX_REVALIDATE_AFTER_S)
        self.assertEqual(harness.tracker.revalidate_due_at(token), 35.0)

    def test_revalidation_schedule_boundaries(self) -> None:
        harness = Harness()
        harness.establish()
        harness.clock.set(29.0)
        self.assertFalse(harness.tracker.revalidation_due())
        self.assertTrue(harness.tracker.is_valid(harness.tracker.current_window(), 29.0))
        harness.clock.set(30.0)
        self.assertTrue(harness.tracker.revalidation_due())
        self.assertTrue(harness.tracker.is_valid(harness.tracker.current_window(), 30.0))
        harness.clock.set(60.0)
        self.assertFalse(harness.tracker.is_valid(harness.tracker.current_window(), 60.0))

    def test_successful_round_extends_window(self) -> None:
        harness = Harness()
        harness.establish(at=0.0)
        harness.clock.set(30.0)
        outcome = harness.run()
        self.assertTrue(outcome.extended)
        assert outcome.window is not None
        self.assertEqual(outcome.window.started_at, 30.0)
        self.assertEqual(outcome.window.valid_until, 90.0)
        self.assertTrue(is_valid(outcome.window, 80.0))
        self.assertFalse(is_valid(outcome.window, 90.0))

    def test_read_failure_does_not_extend(self) -> None:
        harness = Harness()
        original = harness.establish(at=0.0)
        harness.clock.set(30.0)
        outcome = harness.run(reads=[PermissionError("denied"), PermissionError("denied")])
        self.assertFalse(outcome.extended)
        self.assertFalse(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_UNAVAILABLE)
        self.assertIs(outcome.window, original)
        self.assertEqual(harness.tracker.current_window().valid_until, 60.0)
        self.assertFalse(is_valid(harness.tracker.current_window(), 60.0))

    def test_rate_limit_does_not_extend(self) -> None:
        harness = Harness()
        harness.establish()
        harness.clock.set(30.0)
        limited = IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "rate_limited")
        outcome = harness.run(reads=[limited, limited])
        self.assertFalse(outcome.extended)
        self.assertEqual(harness.tracker.current_window().valid_until, 60.0)

    def test_timeout_does_not_extend(self) -> None:
        harness = Harness()
        harness.establish()
        harness.clock.set(30.0)
        outcome = harness.run(reads=[TimeoutError("timeout"), TimeoutError("timeout")])
        self.assertFalse(outcome.extended)
        self.assertEqual(outcome.window.valid_until, 60.0)

    def test_observed_drift_invalidates_immediately(self) -> None:
        harness = Harness()
        harness.establish()
        changed = make_edited_read(2, body=make_body(make_task(title="changed")))
        harness.clock.set(31.0)
        outcome = harness.run(reads=[changed, changed])
        self.assertTrue(outcome.invalidated)
        self.assertIsNone(outcome.window)
        self.assertIsNone(harness.tracker.current_window())
        self.assertIs(outcome.reason, IntakeReason.DIGEST_MISMATCH)
        self.assertFalse(harness.tracker.is_valid(harness.tracker.current_window(), 31.0))

    def test_observed_revocation_invalidates_immediately(self) -> None:
        harness = Harness()
        harness.establish()
        harness.ledger.revoke(harness.record.key, 1, 1.0)
        harness.clock.set(31.0)
        outcome = harness.run()
        self.assertTrue(outcome.invalidated)
        self.assertIsNone(outcome.window)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.assertIsNone(harness.tracker.current_window())

    def test_stale_round_completion_does_not_extend(self) -> None:
        harness = Harness()
        harness.clock.set(0.0)
        first = harness.tracker.begin_round()
        harness.clock.set(10.0)
        second = harness.tracker.begin_round()
        outcome = harness.tracker.complete_round(
            first, failure=IntakeReason.EDIT_HISTORY_UNAVAILABLE
        )
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertIsNone(harness.tracker.current_window())
        outcome = harness.tracker.complete_round(
            second, failure=IntakeReason.EDIT_HISTORY_UNAVAILABLE
        )
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_UNAVAILABLE)

    def test_duplicate_completion_rejected(self) -> None:
        harness = Harness()
        token = harness.tracker.begin_round()
        harness.tracker.complete_round(token, failure=IntakeReason.EDIT_HISTORY_UNAVAILABLE)
        outcome = harness.tracker.complete_round(
            token, failure=IntakeReason.EDIT_HISTORY_UNAVAILABLE
        )
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)

    def test_restart_drops_window(self) -> None:
        harness = Harness()
        harness.establish()
        harness.tracker.restart()
        self.assertIsNone(harness.tracker.current_window())
        self.assertTrue(harness.tracker.revalidation_due())
        outcome = harness.run()
        self.assertTrue(outcome.extended)

    def test_new_process_has_no_window(self) -> None:
        tracker = FreshnessTracker(FakeClock(0.0))
        self.assertIsNone(tracker.current_window())
        self.assertTrue(tracker.revalidation_due())
        self.assertFalse(tracker.is_valid(tracker.current_window(), 0.0))

    def test_completion_mode_guards(self) -> None:
        harness = Harness()
        token = harness.tracker.begin_round()
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.complete_round(token)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.complete_round(
                token, failure=IntakeReason.FRESHNESS_EXPIRED, invalidate=IntakeReason.HISTORY_DRIFT
            )
        with self.assertRaises(TypeError):
            harness.tracker.complete_round("token")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            harness.tracker.complete_round(token, "evidence")  # type: ignore[arg-type]

    def test_clock_failure_is_loud(self) -> None:
        class BadClock:
            def now(self) -> float:
                return float("nan")

        tracker = FreshnessTracker(BadClock())
        with self.assertRaises(ValueError):
            tracker.begin_round()


class RoundEvidenceTest(unittest.TestCase):
    """A02-05: completion accepts only pipeline-minted, timely, bound evidence."""

    def test_round_evidence_cannot_be_hand_assembled(self) -> None:
        harness = Harness()
        decision = harness.decision()
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            RoundVerification(
                round_id=1,
                started_at=0.0,
                completed_at=0.0,
                reader_reads=2,
                fingerprint=harness.fingerprint,
                authorization_revision=1,
                decision=decision,
            )

    def test_cached_evidence_from_previous_round_rejected(self) -> None:
        harness = Harness()
        first = harness.run()
        self.assertTrue(first.extended)
        self.assertIsNotNone(first.evidence)
        harness.clock.set(30.0)
        token = harness.tracker.begin_round()
        outcome = harness.tracker.complete_round(token, first.evidence)
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertEqual(outcome.detail, "evidence_round")
        self.assertEqual(harness.tracker.current_window().valid_until, 60.0)

    def test_late_round_rejected(self) -> None:
        harness = Harness()

        class SlowReader:
            def __init__(self, read, clock, target):
                self._read = read
                self._clock = clock
                self._target = target

            def read(self, repo_full_name, issue_number):
                self._clock.set(self._target)
                return self._read

        outcome = run_round(
            harness.tracker,
            reader=SlowReader(harness.read, harness.clock, MAX_VALIDITY_S + 1),
            expected=harness.expected,
            ledger=harness.ledger,
            verified=harness.verified,
            trusted=harness.trusted,
        )
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertEqual(outcome.detail, "round_not_timely")
        self.assertIsNone(harness.tracker.current_window())

    def _crafted(self, harness, token, **overrides):
        """Test-only construction through the private sentinel.

        This exercises the internal defense-in-depth guards that :func:`run_round`
        cannot reach; ordinary callers cannot build this object at all.
        """

        from agent_loop.intake.freshness import _ROUND_VERIFICATION_TOKEN  # noqa: PLC0415

        decision = overrides.pop("decision", None) or harness.decision()
        values = {
            "round_id": token.round_id,
            "started_at": token.started_at,
            "completed_at": token.started_at,
            "reader_reads": 2,
            "fingerprint": harness.fingerprint,
            "authorization_revision": decision.authorization_revision,
            "decision": decision,
            "_token": _ROUND_VERIFICATION_TOKEN,
        }
        values.update(overrides)
        return RoundVerification(**values)

    def test_consensus_unproven_rejected(self) -> None:
        harness = Harness()
        token = harness.tracker.begin_round()
        outcome = harness.tracker.complete_round(token, self._crafted(harness, token, reader_reads=1))
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertEqual(outcome.detail, "consensus_unproven")
        self.assertIsNone(harness.tracker.current_window())

    def test_denied_decision_evidence_rejected(self) -> None:
        harness = Harness()
        harness.ledger.revoke(harness.record.key, 1, 1.0)
        token = harness.tracker.begin_round()
        denied = harness.decision()
        self.assertFalse(denied.ok)
        outcome = harness.tracker.complete_round(token, self._crafted(harness, token, decision=denied))
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "authorization_mismatch")
        self.assertIsNone(harness.tracker.current_window())

    def test_revision_mismatch_in_evidence_rejected(self) -> None:
        harness = Harness()
        token = harness.tracker.begin_round()
        outcome = harness.tracker.complete_round(
            token, self._crafted(harness, token, authorization_revision=2)
        )
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "authorization_mismatch")
        self.assertIsNone(harness.tracker.current_window())

    def test_fingerprint_not_bound_to_decision_rejected(self) -> None:
        harness = Harness()
        token = harness.tracker.begin_round()
        other = fingerprint_for(make_edited_read(3, body=make_body()))
        outcome = harness.tracker.complete_round(
            token, self._crafted(harness, token, fingerprint=other)
        )
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)


class TrackerWindowBindingTest(unittest.TestCase):
    """A02-04: cached windows die on restart, drift and revision replacement."""

    def test_retained_window_dead_after_restart(self) -> None:
        harness = Harness()
        old = harness.establish()
        harness.tracker.restart()
        for probe, expected in (
            (lambda: harness.tracker.issue_capability("broker", 1, old, 1.0, 10.0), IntakeReason.FRESHNESS_UNVERIFIED),
            (lambda: harness.tracker.accept("broker", 1, old, 1.0), IntakeReason.FRESHNESS_UNVERIFIED),
        ):
            with self.subTest(probe=probe):
                with expect_reason(expected):
                    probe()
        self.assertFalse(harness.tracker.should_accept_late_result(old, 1, 1.0))

    def test_retained_window_dead_after_drift(self) -> None:
        harness = Harness()
        old = harness.establish()
        changed = make_edited_read(2, body=make_body(make_task(title="changed")))
        harness.clock.set(31.0)
        harness.run(reads=[changed, changed])
        self.assertIsNone(harness.tracker.current_window())
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.issue_capability("broker", 1, old, 31.0, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.accept("broker", 1, old, 31.0)
        self.assertFalse(harness.tracker.should_accept_late_result(old, 1, 31.0))

    def test_retained_window_dead_after_revision_replacement(self) -> None:
        harness = Harness()
        old = harness.establish()
        harness.ledger.revoke(harness.record.key, 1, 1.0)
        replacement = make_authorization_record(
            fingerprint=harness.fingerprint,
            task_id=harness.verified.task_id,
            authorization_revision=3,
            issued_at=2.0,
        )
        harness.ledger.append(replacement, 2)
        harness.clock.set(30.0)
        outcome = harness.run()
        self.assertTrue(outcome.extended)
        assert outcome.window is not None
        self.assertEqual(outcome.window.authorization_revision, 3)
        self.assertNotEqual(old, harness.tracker.current_window())
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.issue_capability("broker", 1, old, 31.0, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.accept("broker", 1, old, 31.0)
        self.assertFalse(harness.tracker.should_accept_late_result(old, 1, 31.0))
        self.assertTrue(harness.tracker.should_accept_late_result(outcome.window, 3, 31.0))

    def test_foreign_window_rejected(self) -> None:
        harness = Harness()
        harness.establish()
        foreign = AuthorizationWindow(
            round_id=99,
            started_at=0.0,
            valid_until=60.0,
            fingerprint_sha256=harness.fingerprint.fingerprint_sha256,
            body_sha256=harness.fingerprint.body_sha256,
            edit_ids=harness.fingerprint.edit_ids,
            authorization_revision=1,
        )
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            harness.tracker.accept("broker", 1, foreign, 1.0)
        self.assertFalse(harness.tracker.should_accept_late_result(foreign, 1, 1.0))


class CeilingTest(unittest.TestCase):
    """A02-06: 30 s revalidation and 60 s validity are hard ceilings."""

    def test_config_ceilings(self) -> None:
        clock = FakeClock(0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=MAX_REVALIDATE_AFTER_S + 0.001)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, max_validity_s=MAX_VALIDITY_S + 0.001)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, max_validity_s=0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=-1.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=40.0, max_validity_s=30.0)
        # The documented defaults are exactly at the ceilings.
        tracker = FreshnessTracker(clock)
        self.assertEqual(tracker.current_window(), None)
        with self.assertRaises(TypeError):
            FreshnessTracker(object())  # type: ignore[arg-type]

    def test_external_window_over_ceiling_rejected(self) -> None:
        fingerprint = fingerprint_for(make_edited_read(2, body=make_body()))
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            AuthorizationWindow(
                round_id=1,
                started_at=0.0,
                valid_until=MAX_VALIDITY_S + 1,
                fingerprint_sha256=fingerprint.fingerprint_sha256,
                body_sha256=fingerprint.body_sha256,
                edit_ids=fingerprint.edit_ids,
                authorization_revision=1,
            )
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            AuthorizationWindow(
                round_id=1,
                started_at=10.0,
                valid_until=10.0,
                fingerprint_sha256=fingerprint.fingerprint_sha256,
                body_sha256=fingerprint.body_sha256,
                edit_ids=fingerprint.edit_ids,
                authorization_revision=1,
            )


class CapabilityTest(unittest.TestCase):
    def setUp(self) -> None:
        harness = Harness()
        self.window = harness.establish()

    def test_ttl_capped_by_remaining_validity(self) -> None:
        capability = issue_capability("broker", 1, self.window, 0.0, 600.0)
        self.assertEqual(capability.expires_at, 60.0)
        capability = issue_capability("broker", 1, self.window, 50.0, 600.0)
        self.assertEqual(capability.expires_at, 60.0)
        short = issue_capability("publisher", 1, self.window, 0.0, 5.0)
        self.assertEqual(short.expires_at, 5.0)

    def test_capability_fields(self) -> None:
        capability = issue_capability("broker", 1, self.window, 10.0, 30.0)
        self.assertEqual(capability.role, "broker")
        self.assertEqual(capability.authorization_revision, 1)
        self.assertEqual(capability.round_id, self.window.round_id)
        self.assertEqual(capability.fingerprint_sha256, self.window.fingerprint_sha256)
        self.assertAlmostEqual(capability.ttl, 30.0)

    def test_revision_mismatch_revoked(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            issue_capability("broker", 2, self.window, 0.0, 10.0)

    def test_unbound_window_cannot_issue(self) -> None:
        unbound = AuthorizationWindow(
            round_id=1,
            started_at=0.0,
            valid_until=60.0,
            fingerprint_sha256=self.window.fingerprint_sha256,
            body_sha256=self.window.body_sha256,
            edit_ids=self.window.edit_ids,
            authorization_revision=None,
        )
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            issue_capability("broker", 1, unbound, 0.0, 10.0)

    def test_expired_window(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            issue_capability("broker", 1, self.window, 60.0, 10.0)

    def test_missing_window(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            issue_capability("broker", 1, None, 0.0, 10.0)

    def test_invalid_ttl(self) -> None:
        for ttl in (0.0, -1.0, float("nan"), "10"):
            with self.subTest(ttl=ttl):
                with expect_reason(IntakeReason.CAPABILITY_INVALID):
                    issue_capability("broker", 1, self.window, 0.0, ttl)  # type: ignore[arg-type]

    def test_invalid_revision_and_role(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            issue_capability("broker", 0, self.window, 0.0, 10.0)
        for role in ("", "Broker", "bro ker", "1broker"):
            with self.subTest(role=role):
                with expect_reason(IntakeReason.CAPABILITY_INVALID):
                    issue_capability(role, 1, self.window, 0.0, 10.0)

    def test_accept(self) -> None:
        self.assertAlmostEqual(accept("broker", 1, self.window, 0.0), 60.0)
        self.assertAlmostEqual(accept("broker", 1, self.window, 30.0), 30.0)
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            accept("broker", 1, self.window, 60.0)
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            accept("broker", 2, self.window, 0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            accept("broker", 1, None, 0.0)
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            accept("Broker", 1, self.window, 0.0)

    def test_late_results(self) -> None:
        self.assertTrue(should_accept_late_result(self.window, 1, 59.0))
        self.assertFalse(should_accept_late_result(self.window, 1, 60.0))
        self.assertFalse(should_accept_late_result(self.window, 2, 10.0))
        self.assertFalse(should_accept_late_result(None, 1, 10.0))
        self.assertFalse(should_accept_late_result(self.window, "1", 10.0))  # type: ignore[arg-type]


class WatchdogTest(unittest.TestCase):
    def test_no_deadline_means_stop(self) -> None:
        watchdog = Watchdog(None, FakeClock(0.0))
        self.assertTrue(watchdog.must_stop())
        self.assertEqual(watchdog.remaining(), 0.0)
        self.assertIsNone(watchdog.deadline)

    def test_deadline_expiry(self) -> None:
        clock = FakeClock(1_000.0)
        watchdog = Watchdog(1_060.0, clock)
        self.assertFalse(watchdog.must_stop())
        self.assertAlmostEqual(watchdog.remaining(), 60.0)
        clock.set(1_059.999)
        self.assertFalse(watchdog.must_stop())
        clock.set(1_060.0)
        self.assertTrue(watchdog.must_stop())
        self.assertEqual(watchdog.remaining(), 0.0)

    def test_rearm(self) -> None:
        clock = FakeClock(0.0)
        watchdog = Watchdog(10.0, clock)
        clock.set(10.0)
        self.assertTrue(watchdog.must_stop())
        watchdog.arm(20.0)
        self.assertFalse(watchdog.must_stop())
        self.assertEqual(watchdog.deadline, 20.0)

    def test_invalid_deadline(self) -> None:
        watchdog = Watchdog(None, FakeClock(0.0))
        for deadline in (float("nan"), float("inf"), "10"):
            with self.subTest(deadline=deadline):
                with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
                    watchdog.arm(deadline)  # type: ignore[arg-type]
        self.assertIsNone(watchdog.deadline)

    def test_failed_revalidation_stops_at_deadline(self) -> None:
        harness = Harness()
        window = harness.establish()
        watchdog = Watchdog(window.valid_until, harness.clock)
        harness.clock.set(30.0)
        harness.run(reads=[PermissionError("denied"), PermissionError("denied")])
        harness.clock.set(59.999)
        self.assertFalse(watchdog.must_stop())
        harness.clock.set(60.0)
        self.assertTrue(watchdog.must_stop())


class ReceiverStartTest(unittest.TestCase):
    def test_conservative_remaining_from_request_start(self) -> None:
        self.assertEqual(remaining_from_receiver_start(1_600.0, 1_550.0), 50.0)

    def test_slow_response_cannot_extend_deadline(self) -> None:
        request_started = 1_550.0
        sender_valid_until = 1_600.0
        response_arrived = 1_590.0
        conservative = remaining_from_receiver_start(sender_valid_until, request_started)
        receiver_deadline = request_started + conservative
        self.assertEqual(receiver_deadline, sender_valid_until)
        self.assertLess(receiver_deadline, response_arrived + 50.0)

    def test_expired_transfer(self) -> None:
        self.assertEqual(remaining_from_receiver_start(1_500.0, 1_550.0), 0.0)

    def test_invalid_inputs(self) -> None:
        for valid_until, started in ((float("nan"), 0.0), (0.0, float("inf")), ("x", 0.0), (0.0, None)):
            with self.subTest(valid_until=valid_until, started=started):
                with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
                    remaining_from_receiver_start(valid_until, started)  # type: ignore[arg-type]


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
