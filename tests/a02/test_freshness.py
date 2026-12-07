"""A02 freshness tests: 30 s revalidation, 60 s expiry, capabilities, watchdog."""

from __future__ import annotations

import unittest

from agent_loop.intake.errors import IntakeReason
from agent_loop.intake.freshness import (
    DEFAULT_MAX_VALIDITY_S,
    DEFAULT_REVALIDATE_AFTER_S,
    AuthorizationWindow,
    FreshnessTracker,
    Watchdog,
    accept,
    is_valid,
    issue_capability,
    remaining,
    remaining_from_receiver_start,
    revalidate_due_at,
    should_accept_late_result,
)

from .helpers import FakeClock, expect_reason, fingerprint_for, make_edited_read


class _BadClock:
    def now(self) -> float:
        return float("nan")


def _window(
    *,
    started_at: float = 0.0,
    valid_until: float = 60.0,
    revision: int | None = 1,
) -> AuthorizationWindow:
    fingerprint = fingerprint_for(make_edited_read(2))
    return AuthorizationWindow(
        round_id=1,
        started_at=started_at,
        valid_until=valid_until,
        fingerprint_sha256=fingerprint.fingerprint_sha256,
        body_sha256=fingerprint.body_sha256,
        edit_ids=fingerprint.edit_ids,
        authorization_revision=revision,
    )


class WindowLifecycleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock(0.0)
        self.tracker = FreshnessTracker(self.clock)
        self.fingerprint = fingerprint_for(make_edited_read(2))

    def _establish(self, *, started_at: float = 0.0) -> AuthorizationWindow:
        self.clock.set(started_at)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, self.fingerprint, True, authorization_revision=1)
        self.assertTrue(outcome.extended)
        assert outcome.window is not None
        return outcome.window

    def test_first_success_establishes_60s_window(self) -> None:
        window = self._establish()
        self.assertEqual(window.started_at, 0.0)
        self.assertEqual(window.valid_until, DEFAULT_MAX_VALIDITY_S)
        self.assertEqual(window.authorization_revision, 1)
        self.assertEqual(window.body_sha256, self.fingerprint.body_sha256)
        for moment in (0.0, 1.0, 29.0, 59.999):
            with self.subTest(moment=moment):
                self.assertTrue(is_valid(window, moment))
        self.assertFalse(is_valid(window, 60.0))
        self.assertFalse(is_valid(window, 60.1))
        self.assertFalse(is_valid(window, -1.0))  # clock went backwards

    def test_remaining(self) -> None:
        window = self._establish()
        self.assertAlmostEqual(remaining(window, 0.0), 60.0)
        self.assertAlmostEqual(remaining(window, 45.0), 15.0)
        self.assertEqual(remaining(window, 60.0), 0.0)
        self.assertEqual(remaining(None, 0.0), 0.0)

    def test_revalidate_due_at_30s(self) -> None:
        self.clock.set(5.0)
        token = self.tracker.begin_round()
        self.assertEqual(revalidate_due_at(token), 5.0 + DEFAULT_REVALIDATE_AFTER_S)
        self.assertEqual(self.tracker.revalidate_due_at(token), 35.0)

    def test_revalidation_schedule_and_expiry_boundaries(self) -> None:
        self._establish()
        self.clock.set(29.0)
        self.assertFalse(self.tracker.revalidation_due())
        self.assertTrue(self.tracker.is_valid(self.tracker.current_window(), 29.0))
        self.clock.set(30.0)
        self.assertTrue(self.tracker.revalidation_due())
        self.assertTrue(self.tracker.is_valid(self.tracker.current_window(), 30.0))
        self.clock.set(60.0)
        self.assertFalse(self.tracker.is_valid(self.tracker.current_window(), 60.0))

    def test_successful_revalidation_extends_window(self) -> None:
        first = self._establish(started_at=0.0)
        self.clock.set(30.0)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, self.fingerprint, True, authorization_revision=1)
        self.assertTrue(outcome.extended)
        second = outcome.window
        assert second is not None
        self.assertEqual(second.started_at, 30.0)
        self.assertEqual(second.valid_until, 90.0)
        self.assertNotEqual(first.fingerprint_sha256, "")
        self.assertTrue(is_valid(second, 80.0))
        self.assertFalse(is_valid(second, 90.0))

    def test_failed_revalidation_does_not_extend(self) -> None:
        window = self._establish(started_at=0.0)
        self.clock.set(30.0)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, self.fingerprint, False)
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertEqual(outcome.detail, "revalidation_failed")
        self.assertIs(outcome.window, window)
        self.assertEqual(self.tracker.current_window().valid_until, 60.0)
        self.assertFalse(is_valid(self.tracker.current_window(), 60.0))

    def test_timeout_and_rate_limit_are_failures(self) -> None:
        self._establish()
        for label in ("timeout", "rate_limited"):
            with self.subTest(label=label):
                self.clock.set(30.0)
                token = self.tracker.begin_round()
                outcome = self.tracker.complete_round(token, self.fingerprint, False)
                self.assertFalse(outcome.extended)
                self.assertEqual(self.tracker.current_window().valid_until, 60.0)

    def test_fingerprint_change_revokes_immediately(self) -> None:
        self._establish()
        changed = fingerprint_for(make_edited_read(3))
        self.clock.set(31.0)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, changed, True, authorization_revision=1)
        self.assertTrue(outcome.fingerprint_changed)
        self.assertIsNone(outcome.window)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertIsNone(self.tracker.current_window())
        self.assertFalse(self.tracker.is_valid(self.tracker.current_window(), 31.0))
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            outcome.require_extended()

    def test_new_fingerprint_can_be_established_after_change(self) -> None:
        self._establish()
        changed = fingerprint_for(make_edited_read(3))
        self.clock.set(31.0)
        token = self.tracker.begin_round()
        self.tracker.complete_round(token, changed, True, authorization_revision=2)
        self.clock.set(40.0)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, changed, True, authorization_revision=2)
        self.assertTrue(outcome.extended)
        self.assertEqual(outcome.window.fingerprint_sha256, changed.fingerprint_sha256)

    def test_stale_round_completion_does_not_extend(self) -> None:
        self.clock.set(0.0)
        first = self.tracker.begin_round()
        self.clock.set(10.0)
        second = self.tracker.begin_round()
        outcome = self.tracker.complete_round(first, self.fingerprint, True, authorization_revision=1)
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertIsNone(self.tracker.current_window())
        outcome = self.tracker.complete_round(second, self.fingerprint, True, authorization_revision=1)
        self.assertTrue(outcome.extended)
        self.assertEqual(outcome.window.started_at, 10.0)

    def test_duplicate_completion_rejected(self) -> None:
        token = self.tracker.begin_round()
        self.tracker.complete_round(token, self.fingerprint, True, authorization_revision=1)
        outcome = self.tracker.complete_round(token, self.fingerprint, True, authorization_revision=1)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)

    def test_restart_drops_window(self) -> None:
        self._establish()
        self.tracker.restart()
        self.assertIsNone(self.tracker.current_window())
        self.assertTrue(self.tracker.revalidation_due())
        token = self.tracker.begin_round()
        self.tracker.complete_round(token, self.fingerprint, True, authorization_revision=1)
        self.assertIsNotNone(self.tracker.current_window())

    def test_new_process_has_no_window(self) -> None:
        tracker = FreshnessTracker(FakeClock(0.0))
        self.assertIsNone(tracker.current_window())
        self.assertTrue(tracker.revalidation_due())
        self.assertFalse(tracker.is_valid(tracker.current_window(), 0.0))

    def test_completion_type_guards(self) -> None:
        token = self.tracker.begin_round()
        with self.assertRaises(TypeError):
            self.tracker.complete_round("token", self.fingerprint, True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            self.tracker.complete_round(token, self.fingerprint, "yes")  # type: ignore[arg-type]

    def test_clock_failure_is_loud(self) -> None:
        tracker = FreshnessTracker(_BadClock())
        with self.assertRaises(ValueError):
            tracker.begin_round()

    def test_invalid_configuration(self) -> None:
        clock = FakeClock(0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=40.0, max_validity_s=30.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, max_validity_s=0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=-1.0)
        with self.assertRaises(TypeError):
            FreshnessTracker(object())  # type: ignore[arg-type]

    def test_verification_without_fingerprint_drops_window(self) -> None:
        self._establish()
        self.clock.set(31.0)
        token = self.tracker.begin_round()
        outcome = self.tracker.complete_round(token, None, True)  # type: ignore[arg-type]
        self.assertIsNone(outcome.window)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertIsNone(self.tracker.current_window())


class CapabilityTest(unittest.TestCase):
    def test_ttl_capped_by_remaining_validity(self) -> None:
        window = _window()
        capability = issue_capability("broker", 1, window, 0.0, 600.0)
        self.assertEqual(capability.expires_at, 60.0)
        self.assertAlmostEqual(capability.ttl, 60.0)
        capability = issue_capability("broker", 1, window, 50.0, 600.0)
        self.assertEqual(capability.expires_at, 60.0)
        self.assertAlmostEqual(capability.ttl, 10.0)
        short = issue_capability("publisher", 1, window, 0.0, 5.0)
        self.assertEqual(short.expires_at, 5.0)

    def test_capability_fields(self) -> None:
        window = _window()
        capability = issue_capability("broker", 1, window, 10.0, 30.0)
        self.assertEqual(capability.role, "broker")
        self.assertEqual(capability.authorization_revision, 1)
        self.assertEqual(capability.round_id, window.round_id)
        self.assertEqual(capability.fingerprint_sha256, window.fingerprint_sha256)

    def test_revision_mismatch_revoked(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            issue_capability("broker", 2, _window(), 0.0, 10.0)

    def test_unbound_window_cannot_issue(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            issue_capability("broker", 1, _window(revision=None), 0.0, 10.0)

    def test_expired_window(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            issue_capability("broker", 1, _window(), 60.0, 10.0)

    def test_missing_window(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            issue_capability("broker", 1, None, 0.0, 10.0)

    def test_invalid_ttl(self) -> None:
        for ttl in (0.0, -1.0, float("nan"), "10"):
            with self.subTest(ttl=ttl):
                with expect_reason(IntakeReason.CAPABILITY_INVALID):
                    issue_capability("broker", 1, _window(), 0.0, ttl)  # type: ignore[arg-type]

    def test_invalid_revision_and_role(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            issue_capability("broker", 0, _window(), 0.0, 10.0)
        for role in ("", "Broker", "bro ker", "1broker"):
            with self.subTest(role=role):
                with expect_reason(IntakeReason.CAPABILITY_INVALID):
                    issue_capability(role, 1, _window(), 0.0, 10.0)

    def test_accept(self) -> None:
        window = _window()
        self.assertAlmostEqual(accept("broker", 1, window, 0.0), 60.0)
        self.assertAlmostEqual(accept("broker", 1, window, 30.0), 30.0)
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            accept("broker", 1, window, 60.0)
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            accept("broker", 2, window, 0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            accept("broker", 1, None, 0.0)
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            accept("Broker", 1, window, 0.0)

    def test_late_results(self) -> None:
        window = _window()
        self.assertTrue(should_accept_late_result(window, 1, 59.0))
        self.assertFalse(should_accept_late_result(window, 1, 60.0))
        self.assertFalse(should_accept_late_result(window, 2, 10.0))
        self.assertFalse(should_accept_late_result(None, 1, 10.0))
        self.assertFalse(should_accept_late_result(_window(revision=None), 1, 10.0))
        self.assertFalse(should_accept_late_result(window, "1", 10.0))  # type: ignore[arg-type]

    def test_tracker_delegates(self) -> None:
        tracker = FreshnessTracker(FakeClock(0.0))
        window = _window()
        capability = tracker.issue_capability("broker", 1, window, 0.0, 10.0)
        self.assertEqual(capability.expires_at, 10.0)
        self.assertAlmostEqual(tracker.accept("broker", 1, window, 0.0), 60.0)
        self.assertTrue(tracker.should_accept_late_result(window, 1, 0.0))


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
        clock = FakeClock(0.0)
        tracker = FreshnessTracker(clock)
        fingerprint = fingerprint_for(make_edited_read(2))
        token = tracker.begin_round()
        outcome = tracker.complete_round(token, fingerprint, True, authorization_revision=1)
        window = outcome.window
        assert window is not None
        watchdog = Watchdog(window.valid_until, clock)
        clock.set(30.0)
        token = tracker.begin_round()
        tracker.complete_round(token, fingerprint, False)
        clock.set(59.999)
        self.assertFalse(watchdog.must_stop())
        clock.set(60.0)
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
        # Anchoring on arrival would have pushed the deadline to 1_640.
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
