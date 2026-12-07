"""A02 freshness tests: tracker-internal rounds, injected clock, fixed diagnostics."""

from __future__ import annotations

import inspect
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event, current_thread
from types import SimpleNamespace
from unittest.mock import patch

from agent_loop.intake.authorization import MemoryLedger
from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.fingerprint import (
    HistoryFingerprint,
    IssueHistoryRead,
    read_consensus,
)
from agent_loop.intake.freshness import (
    MAX_REVALIDATE_AFTER_S,
    MAX_VALIDITY_S,
    AuthorizationWindow,
    Capability,
    FreshnessTracker,
    RoundOutcome,
    RoundToken,
    RoundVerification,
    Watchdog,
    _mint_capability,
    capability_deadline,
    remaining_from_receiver_start,
    result_is_timely,
    revalidate_due_at,
    run_round,
    window_is_valid,
    window_remaining,
)
from agent_loop.intake.identity import IssueMetadata, trusted_config_fingerprint

from .helpers import (
    ISSUE_NUMBER,
    NODE_ID,
    REPO_ID,
    expect_reason,
    expectation_for,
    fingerprint_for,
    make_authorization_record,
    make_body,
    make_bundle,
    make_edited_read,
    make_issue_metadata,
    make_trusted_config,
)


class FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self._now = now

    def now(self) -> float:
        return self._now

    def advance(self, delta: float) -> None:
        self._now += delta

    def set(self, value: float) -> None:
        self._now = value


class TriggerClock(FakeClock):
    """Fake clock that runs an armed callback once, at a chosen ``now()`` call."""

    def __init__(self, now: float = 0.0) -> None:
        super().__init__(now)
        self._callback = None
        self._fire_at: int | None = None
        self.calls = 0
        self.fired = 0

    def arm(self, callback, fire_at: int) -> None:  # noqa: ANN001
        self._callback = callback
        self._fire_at = fire_at

    def now(self) -> float:
        self.calls += 1
        value = super().now()
        callback = self._callback
        if callback is not None and self._fire_at is not None and self.calls >= self._fire_at:
            self._callback = None
            self._fire_at = None
            self.fired += 1
            callback()
        return value


class StaticReader:
    def __init__(self, read) -> None:  # noqa: ANN001
        self._read = read
        self.calls = 0

    def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
        self.calls += 1
        return self._read


class ScriptedReader:
    """Returns scripted outcomes in order, repeating the last one."""

    def __init__(self, outcomes) -> None:  # noqa: ANN001
        self._outcomes = list(outcomes)
        self.calls = 0

    def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
        index = min(self.calls, len(self._outcomes) - 1)
        self.calls += 1
        outcome = self._outcomes[index]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class AdvancingReader(StaticReader):
    def __init__(self, read, clock: FakeClock, seconds_per_read: float) -> None:  # noqa: ANN001
        super().__init__(read)
        self._clock = clock
        self._seconds = seconds_per_read

    def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
        self._clock.advance(self._seconds)
        return self._read


class StaticIssueReader:
    def __init__(self, meta) -> None:  # noqa: ANN001
        self._meta = meta

    def read_issue(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
        return self._meta


class ScriptedIssueReader:
    def __init__(self, outcomes) -> None:  # noqa: ANN001
        self._outcomes = list(outcomes)
        self.calls = 0

    def read_issue(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
        index = min(self.calls, len(self._outcomes) - 1)
        self.calls += 1
        outcome = self._outcomes[index]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class Harness:
    def __init__(self, *, clock: FakeClock | None = None) -> None:
        self.clock = clock if clock is not None else FakeClock()
        self.config = make_trusted_config()
        self.tracker = FreshnessTracker(self.clock)
        self.meta = make_issue_metadata()
        self.issue_reader = StaticIssueReader(self.meta)
        self.read = make_edited_read(2, body=make_body())
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint,
            task_id=self.verified.task_id,
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def round(self, reader=None, issue_reader=None, ledger=None, **kwargs):  # noqa: ANN001, ANN003, ANN201
        return run_round(
            self.tracker,
            reader=reader if reader is not None else StaticReader(self.read),
            expected=expectation_for(self.read),
            ledger=ledger if ledger is not None else self.ledger,
            verified=self.verified,
            trusted=self.config,
            issue_reader=issue_reader if issue_reader is not None else self.issue_reader,
            **kwargs,
        )


class RoundLifecycleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def test_successful_round_establishes_window(self) -> None:
        outcome = self.h.round()
        self.assertTrue(outcome.extended)
        self.assertFalse(outcome.invalidated)
        window = outcome.require_extended()
        self.assertEqual(window.round_id, 1)
        self.assertEqual(window.started_at, 0.0)
        self.assertEqual(window.valid_until, MAX_VALIDITY_S)
        self.assertEqual(window.authorization_revision, 1)
        self.assertEqual(window.fingerprint_sha256, self.h.fingerprint.fingerprint_sha256)
        self.assertEqual(window.policy_fingerprint, trusted_config_fingerprint(self.h.config))
        self.assertIs(self.h.tracker.current_window(), window)

    def test_revalidation_due_at_thirty_seconds(self) -> None:
        self.h.round()
        self.assertFalse(self.h.tracker.revalidation_due())
        self.h.clock.advance(29.9)
        self.assertFalse(self.h.tracker.revalidation_due())
        self.h.clock.advance(0.2)
        self.assertTrue(self.h.tracker.revalidation_due())

    def test_window_expires_at_sixty_seconds(self) -> None:
        window = self.h.round().window
        self.assertIsNotNone(window)
        self.assertTrue(window_is_valid(window, 59.999))
        self.assertFalse(window_is_valid(window, 60.0))
        self.assertEqual(window_remaining(window, 59.5), 0.5)
        self.assertEqual(window_remaining(window, 60.0), 0.0)

    def test_drift_against_active_window_invalidates_before_second_read(self) -> None:
        self.h.round()
        changed = make_edited_read(2, body=b"changed body")
        reader = ScriptedReader([changed, changed])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        # The very first validated observation disagreed with the window version:
        # no second read was requested, so no later timeout can hide it.
        self.assertEqual(reader.calls, 1)
        self.assertIsNone(self.h.tracker.current_window())

    def test_changed_first_observation_then_timeout_preserves_drift(self) -> None:
        self.h.round()
        changed = make_edited_read(2, body=b"changed body")
        reader = ScriptedReader([changed, TimeoutError("slow"), TimeoutError("slow")])
        outcome = self.h.round(reader=reader)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertEqual(reader.calls, 1)
        self.assertIsNone(self.h.tracker.current_window())

    def test_drift_never_hidden_by_later_stable_retry(self) -> None:
        self.h.round()
        changed = make_edited_read(2, body=b"changed body")
        reader = ScriptedReader([changed, self.h.read, self.h.read])
        outcome = self.h.round(reader=reader)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertEqual(reader.calls, 1)

    def test_two_read_disagreement_drift_without_window(self) -> None:
        reader = ScriptedReader([self.h.read, make_edited_read(2, body=b"other")])
        outcome = self.h.round(reader=reader)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertEqual(reader.calls, 2)

    def test_authorization_revocation_cannot_be_cached(self) -> None:
        self.h.round()
        self.h.ledger.revoke(self.h.record.key, 1, 1.0)
        outcome = self.h.round()
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.assertIsNone(self.h.tracker.current_window())

    def test_completion_clock_failure_after_revocation_clears_window(self) -> None:
        clock = TriggerClock()
        h = Harness(clock=clock)
        self.assertTrue(h.round().extended)
        capability = h.tracker.issue_capability("worker", 1, 30.0)
        clock.advance(1.0)
        h.ledger.revoke(h.record.key, 1, 1.0)

        def fail_clock() -> None:
            raise RuntimeError("CANARY-COMPLETION-CLOCK")

        clock.arm(fail_clock, fire_at=clock.calls + 3)
        outcome = h.round()

        self.assertEqual(clock.fired, 1)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertEqual(outcome.detail, "completion_clock_failed")
        self.assertTrue(outcome.invalidated)
        self.assertIsNone(outcome.window)
        self.assertIsNone(h.tracker.current_window())
        self.assertFalse(h.tracker.should_accept_late_result(capability))
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            h.tracker.accept("worker", 1)
        self.assertIs(h.round().reason, IntakeReason.AUTHORIZATION_REVOKED)

    def test_nonfinite_completion_clock_after_metadata_failure_clears_window(self) -> None:
        h = Harness()
        self.assertTrue(h.round().extended)
        with patch.object(h.clock, "now", side_effect=[0.0, float("nan")]):
            outcome = h.round(issue_reader=ScriptedIssueReader([ValueError("bad metadata")]))

        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_UNVERIFIED)
        self.assertEqual(outcome.detail, "completion_clock_failed")
        self.assertTrue(outcome.invalidated)
        self.assertIsNone(h.tracker.current_window())
        self.assertTrue(h.round().extended)

    def test_completion_clock_failure_preserves_newer_round(self) -> None:
        clock = TriggerClock()
        h = Harness(clock=clock)
        self.assertTrue(h.round().extended)
        newer_windows = []

        def renew_then_fail() -> None:
            h.tracker.restart()
            newer_windows.append(h.round().require_extended())
            raise RuntimeError("stale clock read failed")

        clock.arm(renew_then_fail, fire_at=clock.calls + 2)
        outcome = h.round(reader=ScriptedReader([PermissionError("denied")]))

        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertFalse(outcome.invalidated)
        self.assertIs(outcome.window, newer_windows[0])
        self.assertIs(h.tracker.current_window(), newer_windows[0])
        self.assertGreater(h.tracker.accept("worker", 1), 0.0)

    def test_extended_edit_history_invalidates_before_second_round_read(self) -> None:
        self.assertTrue(self.h.round().extended)
        changed = make_edited_read(3, body=make_body())
        self.assertEqual(changed.body_sha256, self.h.read.body_sha256)
        self.assertEqual(changed.edit_ids_in_order[:-1], self.h.read.edit_ids_in_order)
        reader = ScriptedReader([changed, TimeoutError("slow")])

        outcome = self.h.round(reader=reader)

        self.assertEqual(reader.calls, 1)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertTrue(outcome.invalidated)
        self.assertIsNone(self.h.tracker.current_window())

    def test_transient_timeout_keeps_window_unrenewed(self) -> None:
        window = self.h.round().window
        self.h.clock.advance(10.0)
        reader = ScriptedReader([TimeoutError("slow")])
        outcome = self.h.round(reader=reader)
        self.assertFalse(outcome.extended)
        self.assertFalse(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_UNAVAILABLE)
        self.assertIs(self.h.tracker.current_window(), window)

    def test_transient_rate_limit_keeps_window(self) -> None:
        window = self.h.round().window
        self.h.clock.advance(10.0)
        reader = ScriptedReader(
            [IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "rate limited")]
        )
        outcome = self.h.round(reader=reader)
        self.assertFalse(outcome.invalidated)
        self.assertIs(self.h.tracker.current_window(), window)

    def test_transient_retries_invalidate_window_after_policy_change(self) -> None:
        self.assertTrue(self.h.round().extended)
        capability = self.h.tracker.issue_capability("worker", 1, 30.0)
        self.h.config = replace(self.h.config, maintainer_actor_ids=frozenset({12345}))
        reader = ScriptedReader([TimeoutError("slow")])

        outcome = self.h.round(reader=reader)

        self.assertEqual(reader.calls, 2)
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_STALE)
        self.assertIsNone(self.h.tracker.current_window())
        self.assertFalse(self.h.tracker.should_accept_late_result(capability))
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.accept("worker", 1)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.issue_capability("worker", 1, 10.0)

    def test_permission_loss_invalidates(self) -> None:
        window = self.h.round().window
        self.assertIsNotNone(window)
        reader = ScriptedReader([PermissionError("denied")])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_FORBIDDEN)
        self.assertIsNone(self.h.tracker.current_window())

    def test_malformed_history_invalidates(self) -> None:
        import dataclasses

        invalid = make_edited_read(2, body=make_body())
        bad_pages = tuple(
            dataclasses.replace(page, has_next_page=1) for page in invalid.pages
        )
        invalid = dataclasses.replace(invalid, pages=bad_pages)
        reader = ScriptedReader([invalid])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_INCONSISTENT)

    def test_out_of_range_timestamp_invalidates_and_clears_window(self) -> None:
        window = self.h.round().window
        self.assertIsNotNone(window)
        overflow = make_edited_read(2, body=make_body(), created_at="0001-01-01T00:00:00+14:00")
        reader = ScriptedReader([overflow])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_INCONSISTENT)
        self.assertIsNone(self.h.tracker.current_window())

    def test_issue_closed_between_rounds_invalidates(self) -> None:
        window = self.h.round().window
        self.assertIsNotNone(window)
        closed = make_issue_metadata(state="closed")
        outcome = self.h.round(issue_reader=StaticIssueReader(closed))
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.ISSUE_NOT_OPEN)
        self.assertIsNone(self.h.tracker.current_window())

    def test_issue_metadata_failure_invalidates(self) -> None:
        window = self.h.round().window
        self.assertIsNotNone(window)
        outcome = self.h.round(
            issue_reader=ScriptedIssueReader([RuntimeError("SECRET-CANARY")])
        )
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertEqual(outcome.detail, "issue_metadata_mismatch")
        self.assertNotIn("SECRET-CANARY", repr(outcome))
        self.assertIsNone(self.h.tracker.current_window())

    def test_issue_metadata_for_another_node_invalidates(self) -> None:
        outcome = self.h.round(
            issue_reader=StaticIssueReader(make_issue_metadata(node_id="I_kwDOOtherNode"))
        )
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertIsNone(self.h.tracker.current_window())

    def test_issue_author_change_invalidates(self) -> None:
        outcome = self.h.round(
            issue_reader=StaticIssueReader(
                make_issue_metadata(actor_id=12345, login="random-user")
            )
        )
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHOR_NOT_TRUSTED)
        self.assertIsNone(self.h.tracker.current_window())

    def test_no_window_authority_operations_reject(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.issue_capability("worker", 1, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.accept("worker", 1)
        self.assertFalse(self.h.tracker.should_accept_late_result(1))
        self.assertTrue(self.h.tracker.revalidation_due())

    def test_round_is_not_reentrant(self) -> None:
        captured: list[IntakeError] = []

        class ReentrantReader:
            def __init__(self, harness: Harness) -> None:
                self._h = harness

            def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
                try:
                    self._h.tracker.run_round(
                        reader=StaticReader(self._h.read),
                        expected=expectation_for(self._h.read),
                        ledger=self._h.ledger,
                        verified=self._h.verified,
                        trusted=self._h.config,
                        issue_reader=self._h.issue_reader,
                    )
                except IntakeError as exc:
                    captured.append(exc)
                return self._h.read

        outcome = self.h.round(reader=ReentrantReader(self.h))
        self.assertTrue(captured)
        for error in captured:
            self.assertIs(error.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        # The nested attempt is rejected before touching state; the outer round
        # itself still completes normally.
        self.assertTrue(outcome.extended)
        self.assertIsNotNone(self.h.tracker.current_window())


class RestartDuringRoundTest(unittest.TestCase):
    """A02-R4-01: a restart cancels the in-flight round; completion state is
    only ever updated for the currently pending token and generation."""

    def setUp(self) -> None:
        self.h = Harness()

    def test_restart_during_read_cancels_round(self) -> None:
        harness = self.h

        class RestartingReader(StaticReader):
            def __init__(self) -> None:
                super().__init__(harness.read)
                self._restarted = False

            def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
                if not self._restarted:
                    self._restarted = True
                    harness.tracker.restart()
                return super().read(repo_full_name, issue_number)

        outcome = self.h.round(reader=RestartingReader())
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertEqual(outcome.detail, "round_cancelled")
        self.assertIsNone(outcome.window)
        self.assertIsNone(self.h.tracker.current_window())

    def test_restart_during_read_cannot_overwrite_newer_round(self) -> None:
        harness = self.h
        nested: list[RoundOutcome] = []

        class RestartThenNewRoundReader(StaticReader):
            def __init__(self) -> None:
                super().__init__(harness.read)
                self._done = False

            def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
                if not self._done:
                    self._done = True
                    harness.tracker.restart()
                    nested.append(
                        run_round(
                            harness.tracker,
                            reader=StaticReader(harness.read),
                            expected=expectation_for(harness.read),
                            ledger=harness.ledger,
                            verified=harness.verified,
                            trusted=harness.config,
                            issue_reader=harness.issue_reader,
                        )
                    )
                return super().read(repo_full_name, issue_number)

        outcome = self.h.round(reader=RestartThenNewRoundReader())
        self.assertEqual(len(nested), 1)
        self.assertTrue(nested[0].extended)
        new_window = nested[0].window
        self.assertIsNotNone(new_window)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertEqual(outcome.detail, "round_cancelled")
        # The pre-restart round must not overwrite the newer window.
        self.assertIs(self.h.tracker.current_window(), new_window)
        self.assertTrue(self.h.tracker.accept("worker", 1) > 0)

    def test_incomplete_issue_metadata_clears_window_and_releases_round(self) -> None:
        self.assertTrue(self.h.round().extended)
        incomplete = object.__new__(IssueMetadata)
        outcome = self.h.round(issue_reader=StaticIssueReader(incomplete))
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertIsNone(self.h.tracker.current_window())
        # The tracker is not stuck busy: a normal round succeeds again.
        self.assertTrue(self.h.round().extended)

    def test_malformed_paths_in_round_invalidate(self) -> None:
        self.assertTrue(self.h.round().extended)
        outcome = self.h.round(paths=None)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.SCOPE_DENIED)
        self.assertIsNone(self.h.tracker.current_window())


class RestartDuringCompletionTest(unittest.TestCase):
    """A02-R5-01: restart/new-round interleaving during completion is atomic."""

    def test_restart_during_completion_cancels_round(self) -> None:
        # now() calls: begin_round (1), authorize (2), completion (3).  The
        # restart fires exactly on the completion clock read.
        clock = TriggerClock()
        h = Harness(clock=clock)
        clock.arm(h.tracker.restart, fire_at=3)

        outcome = h.round()
        self.assertEqual(clock.fired, 1)
        self.assertFalse(outcome.extended)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertEqual(outcome.detail, "round_cancelled")
        self.assertIsNone(outcome.window)
        self.assertIsNone(h.tracker.current_window())

    def test_newer_round_during_completion_cannot_be_overwritten(self) -> None:
        h = Harness()
        nested: list[RoundOutcome] = []

        class NewRoundIssueReader(StaticIssueReader):
            def read_issue(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
                h.tracker.restart()
                nested.append(
                    run_round(
                        h.tracker,
                        reader=StaticReader(h.read),
                        expected=expectation_for(h.read),
                        ledger=h.ledger,
                        verified=h.verified,
                        trusted=h.config,
                        issue_reader=h.issue_reader,
                    )
                )
                return super().read_issue(repo_full_name, issue_number)

        outcome = h.round(issue_reader=NewRoundIssueReader(h.meta))
        self.assertEqual(len(nested), 1)
        self.assertTrue(nested[0].extended)
        newer_window = nested[0].window
        self.assertIsNotNone(newer_window)
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertEqual(outcome.detail, "round_cancelled")
        self.assertIs(h.tracker.current_window(), newer_window)
        self.assertTrue(h.tracker.accept("worker", 1) > 0)


class ConcurrentCompletionTest(unittest.TestCase):
    def _race_at_token_consumption(self, *, renew: bool) -> None:
        h = Harness()
        at_transition = Event()
        contention_observed = Event()
        allow_completion = Event()
        allow_newer_read = Event()
        completing_thread = None

        class PausedTracker(FreshnessTracker):
            @property
            def _pending(self):  # noqa: ANN201
                return self.pending_token

            @_pending.setter
            def _pending(self, token):  # noqa: ANN001
                if token is None and current_thread() is completing_thread:
                    at_transition.set()
                    if not allow_completion.wait(5):
                        raise AssertionError("completion was not released")
                self.pending_token = token

        class PendingRoundReader(StaticReader):
            def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
                contention_observed.set()
                if not allow_newer_read.wait(5):
                    raise AssertionError("newer reader was not released")
                return super().read(repo_full_name, issue_number)

        tracker = h.tracker = PausedTracker(h.clock)
        lock = getattr(tracker, "_state_lock", None)
        if lock is not None:
            class ObservedLock:
                def __enter__(self):  # noqa: ANN204
                    if not lock.acquire(blocking=False):
                        contention_observed.set()
                        lock.acquire()

                def __exit__(self, *exc):  # noqa: ANN002, ANN204
                    lock.release()

            tracker._state_lock = ObservedLock()

        def complete():  # noqa: ANN202
            nonlocal completing_thread
            completing_thread = current_thread()
            return h.round()

        def restart_or_renew() -> RoundOutcome | None:
            try:
                tracker.restart()
                if renew:
                    return h.round(reader=PendingRoundReader(h.read))
                return None
            finally:
                # For a restart without a lock, signal after it changes state.
                contention_observed.set()

        with ThreadPoolExecutor(max_workers=2) as executor:
            old = executor.submit(complete)
            try:
                try:
                    self.assertTrue(at_transition.wait(5), "round never reached token consumption")
                    newer = executor.submit(restart_or_renew)
                    self.assertTrue(contention_observed.wait(5), "contender never reached transition")
                finally:
                    allow_completion.set()
                old.result(timeout=5)
            finally:
                allow_newer_read.set()
            outcome = newer.result(timeout=5)

        if renew:
            self.assertTrue(outcome.extended, outcome.detail)
            self.assertIs(tracker.current_window(), outcome.window)
        else:
            self.assertIsNone(tracker.current_window())

    def test_restart_at_token_consumption_cannot_restore_window(self) -> None:
        self._race_at_token_consumption(renew=False)

    def test_newer_round_reservation_at_token_consumption_is_preserved(self) -> None:
        self._race_at_token_consumption(renew=True)


class BackendBoundaryTest(unittest.TestCase):
    """A02-R5-02: backend method lookup happens inside translation boundaries."""

    def setUp(self) -> None:
        self.h = Harness()
        self.assertTrue(self.h.round().extended)

    def _assert_invalidated(self, outcome, reason) -> None:  # noqa: ANN001
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, reason)
        self.assertIsNone(self.h.tracker.current_window())

    def test_missing_ledger_method_invalidates(self) -> None:
        outcome = self.h.round(ledger=object())
        self._assert_invalidated(outcome, IntakeReason.AUTHORIZATION_INVALID)

    def test_ledger_lookup_exception_invalidates(self) -> None:
        canary = "CANARY-LEDGER-R6"

        class BadLedger:
            def __getattr__(self, name: str):
                raise RuntimeError(canary)

        outcome = self.h.round(ledger=BadLedger())
        self._assert_invalidated(outcome, IntakeReason.AUTHORIZATION_INVALID)
        self.assertNotIn(canary, repr(outcome))

    def test_missing_issue_reader_method_invalidates(self) -> None:
        outcome = self.h.round(issue_reader=object())
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)

    def test_issue_reader_lookup_exception_invalidates(self) -> None:
        canary = "CANARY-ISSUE-R6"

        class BadIssueReader:
            def __getattr__(self, name: str):
                raise RuntimeError(canary)

        outcome = self.h.round(issue_reader=BadIssueReader())
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertNotIn(canary, repr(outcome))

    def test_malformed_metadata_numeric_types_invalidates(self) -> None:
        meta = make_issue_metadata()
        object.__setattr__(meta, "repo_id", float(REPO_ID))
        outcome = self.h.round(issue_reader=StaticIssueReader(meta))
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertEqual(outcome.detail, "issue_metadata_mismatch")
        self.assertTrue(self.h.round().extended)

    def test_malformed_metadata_bool_id_invalidates(self) -> None:
        meta = make_issue_metadata()
        object.__setattr__(meta, "issue_id", True)
        outcome = self.h.round(issue_reader=StaticIssueReader(meta))
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)

    def test_malformed_metadata_actor_invalidates(self) -> None:
        meta = make_issue_metadata()
        object.__setattr__(meta.author, "actor_id", float(meta.author.actor_id))
        outcome = self.h.round(issue_reader=StaticIssueReader(meta))
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertTrue(self.h.round().extended)

    def test_wrong_type_metadata_actor_invalidates(self) -> None:
        meta = make_issue_metadata()
        actor = SimpleNamespace(actor_id=meta.author.actor_id, login=meta.author.login)
        object.__setattr__(meta, "author", actor)
        outcome = self.h.round(issue_reader=StaticIssueReader(meta))
        self._assert_invalidated(outcome, IntakeReason.ISSUE_METADATA_INVALID)
        self.assertTrue(self.h.round().extended)


class LateResultShapeTest(unittest.TestCase):
    """A02-R5-04: late-result evidence needs exact field types."""

    def setUp(self) -> None:
        self.h = Harness()
        self.assertTrue(self.h.round().extended)

    def test_wrong_type_or_incomplete_evidence_rejected(self) -> None:
        import dataclasses

        capability = self.h.tracker.issue_capability("worker", 1, 30.0)
        self.assertTrue(self.h.tracker.should_accept_late_result(capability))
        altered = (
            dataclasses.replace(capability, authorization_revision=1.0),
            dataclasses.replace(capability, authorization_revision=True),
            dataclasses.replace(capability, round_id=float(capability.round_id)),
            dataclasses.replace(capability, round_id=True),
            dataclasses.replace(capability, issued_at=int(capability.issued_at)),
            dataclasses.replace(
                capability, capability_id=capability.capability_id + "\n"
            ),
        )
        for evidence in altered:
            with self.subTest(evidence=evidence):
                self.assertFalse(self.h.tracker.should_accept_late_result(evidence))
        incomplete = object.__new__(Capability)
        self.assertFalse(self.h.tracker.should_accept_late_result(incomplete))


class DeadlineTest(unittest.TestCase):
    def test_exact_deadline_rejected(self) -> None:
        h = Harness()
        reader = AdvancingReader(h.read, h.clock, 30.0)
        outcome = h.round(reader=reader)
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "round_not_timely")
        self.assertIsNone(h.tracker.current_window())

    def test_just_before_deadline_accepted(self) -> None:
        h = Harness()
        reader = AdvancingReader(h.read, h.clock, 29.999)
        outcome = h.round(reader=reader)
        self.assertTrue(outcome.extended)
        self.assertLess(outcome.completed_at, MAX_VALIDITY_S)

    def test_fractional_start_constructs_window_and_expires_exclusively(self) -> None:
        h = Harness(clock=FakeClock(4.4))
        outcome = h.round()
        self.assertTrue(outcome.extended)
        window = outcome.window
        self.assertIsNotNone(window)
        self.assertEqual(window.started_at, 4.4)
        # The represented deadline is exactly the same start+ceiling expression.
        self.assertEqual(window.valid_until, window.started_at + MAX_VALIDITY_S)
        self.assertFalse(window_is_valid(window, window.valid_until))
        self.assertTrue(window_is_valid(window, window.valid_until - 0.001))

    def test_deadline_is_exclusive_boundary(self) -> None:
        token = RoundToken(round_id=1, started_at=0.0, tracker_nonce="x")
        self.assertFalse(window_is_valid(None, 0.0))
        self.assertEqual(revalidate_due_at(token), MAX_REVALIDATE_AFTER_S)

    def test_transient_failure_does_not_extend(self) -> None:
        h = Harness()
        window = h.round().window
        h.clock.advance(20.0)
        h.round(reader=ScriptedReader([TimeoutError("slow")]))
        self.assertIs(h.tracker.current_window(), window)
        h.clock.advance(40.0)
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            h.tracker.accept("worker", 1)

    def test_config_ceilings(self) -> None:
        clock = FakeClock()
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=MAX_REVALIDATE_AFTER_S + 0.01)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, max_validity_s=MAX_VALIDITY_S + 0.01)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, revalidate_after_s=31.0, max_validity_s=30.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            FreshnessTracker(clock, max_validity_s=0.0)

    def test_external_oversized_window_rejected(self) -> None:
        for kwargs in (
            {"started_at": 0.0, "valid_until": MAX_VALIDITY_S + 1.0},
            {"started_at": 10.0, "valid_until": 10.0},
        ):
            with self.subTest(**kwargs):
                with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
                    AuthorizationWindow(
                        round_id=1,
                        fingerprint_sha256="0" * 64,
                        node_id="I_kwDOExampleNode",
                        repo_id=4242,
                        issue_number=7,
                        body_sha256="0" * 64,
                        edit_ids=(),
                        authorization_revision=1,
                        policy_fingerprint="0" * 64,
                        **kwargs,
                    )


class AuthorityOperationsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.window = self.h.round().window
        self.assertIsNotNone(self.window)

    def test_capability_uses_clock_and_remaining_validity(self) -> None:
        capability = self.h.tracker.issue_capability("worker", 1, 30.0)
        self.assertIsInstance(capability, Capability)
        self.assertEqual(capability.expires_at, 30.0)
        self.h.clock.advance(20.0)
        later = self.h.tracker.issue_capability("worker", 1, 30.0)
        self.assertEqual(later.issued_at, 20.0)
        self.assertEqual(later.expires_at, 50.0)
        capped = self.h.tracker.issue_capability("worker", 1, 1_000.0)
        self.assertEqual(capped.expires_at, MAX_VALIDITY_S)

    def test_capability_rejects_wrong_revision_and_expiry(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            self.h.tracker.issue_capability("worker", 2, 10.0)
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            self.h.tracker.issue_capability("Worker!", 1, 10.0)
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            self.h.tracker.issue_capability("worker", 1, 0.0)
        self.h.clock.set(MAX_VALIDITY_S)
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            self.h.tracker.issue_capability("worker", 1, 10.0)

    def test_capability_rejects_role_with_trailing_newline(self) -> None:
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            self.h.tracker.issue_capability("worker\n", 1, 10.0)
        with expect_reason(IntakeReason.CAPABILITY_INVALID):
            self.h.tracker.accept("worker\n", 1)

    def test_exact_expiry_is_dead(self) -> None:
        self.h.clock.set(59.999)
        self.h.tracker.accept("worker", 1)
        self.h.clock.set(MAX_VALIDITY_S)
        with expect_reason(IntakeReason.FRESHNESS_EXPIRED):
            self.h.tracker.accept("worker", 1)

    def test_accept_binds_revision(self) -> None:
        self.assertEqual(self.h.tracker.accept("worker", 1), MAX_VALIDITY_S)
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            self.h.tracker.accept("worker", 2)

    def test_late_result_requires_issued_capability_evidence(self) -> None:
        capability = self.h.tracker.issue_capability("worker", 1, 30.0)
        self.assertTrue(self.h.tracker.should_accept_late_result(capability))
        forged = Capability(
            role="worker",
            authorization_revision=1,
            round_id=capability.round_id,
            fingerprint_sha256=capability.fingerprint_sha256,
            issued_at=capability.issued_at,
            expires_at=capability.expires_at,
            capability_id="0" * 32,
        )
        self.assertFalse(self.h.tracker.should_accept_late_result(forged))
        self.assertFalse(self.h.tracker.should_accept_late_result(capability.capability_id))
        self.assertFalse(self.h.tracker.should_accept_late_result(1))
        self.h.clock.set(capability.expires_at)
        self.assertFalse(self.h.tracker.should_accept_late_result(capability))

    def test_late_result_rejected_after_same_revision_renewal(self) -> None:
        window_one = self.window
        old_capability = self.h.tracker.issue_capability("worker", 1, 50.0)
        self.assertTrue(self.h.tracker.should_accept_late_result(old_capability))
        self.h.clock.advance(5.0)
        renewed = self.h.round()
        self.assertTrue(renewed.extended)
        self.assertNotEqual(renewed.window.round_id, window_one.round_id)
        # Same revision, same body, but the capability belongs to the previous
        # window: a result dispatched under it must not be accepted.
        self.assertFalse(self.h.tracker.should_accept_late_result(old_capability))
        fresh = self.h.tracker.issue_capability("worker", 1, 50.0)
        self.assertTrue(self.h.tracker.should_accept_late_result(fresh))

    def test_expired_capability_rejected_while_window_still_valid(self) -> None:
        self.h.clock.advance(5.0)
        self.assertTrue(self.h.round().extended)
        capability = self.h.tracker.issue_capability("worker", 1, 5.0)
        self.assertTrue(self.h.tracker.should_accept_late_result(capability))
        self.h.clock.set(capability.expires_at)
        self.assertFalse(self.h.tracker.should_accept_late_result(capability))
        self.assertTrue(self.h.tracker.accept("worker", 1) > 0)

    def test_no_timestamp_window_token_or_decision_parameters(self) -> None:
        for method in (
            self.h.tracker.issue_capability,
            self.h.tracker.accept,
            self.h.tracker.should_accept_late_result,
            self.h.tracker.run_round,
            run_round,
        ):
            parameters = inspect.signature(method).parameters
            for forbidden in (
                "now",
                "timestamp",
                "window",
                "at",
                "token",
                "fingerprint",
                "decision",
                "reader_reads",
                "issue_meta",
            ):
                self.assertNotIn(forbidden, parameters, msg=getattr(method, "__name__", str(method)))

    def test_restart_drops_window_until_new_round(self) -> None:
        self.h.tracker.restart()
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.issue_capability("worker", 1, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.accept("worker", 1)
        self.assertFalse(self.h.tracker.should_accept_late_result(1))
        self.assertTrue(self.h.tracker.revalidation_due())
        outcome = self.h.round()
        self.assertTrue(outcome.extended)

    def test_unbound_window_cannot_issue_capability(self) -> None:
        unbound = AuthorizationWindow(
            round_id=1,
            started_at=0.0,
            valid_until=10.0,
            fingerprint_sha256="0" * 64,
            node_id="I_kwDOExampleNode",
            repo_id=4242,
            issue_number=7,
            body_sha256="0" * 64,
            edit_ids=(),
            authorization_revision=None,
            policy_fingerprint="0" * 64,
        )
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            _mint_capability("worker", 1, unbound, 0.0, 5.0)

    def test_pure_helpers(self) -> None:
        self.assertEqual(capability_deadline(self.window, 0.0, 10.0), 10.0)
        self.assertTrue(result_is_timely(self.window, 1, 0.0))
        self.assertFalse(result_is_timely(self.window, 2, 0.0))
        self.assertFalse(result_is_timely(None, 1, 0.0))


class ClockDuringAuthorityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = TriggerClock()
        self.h = Harness(clock=self.clock)
        self.window = self.h.round().window
        self.assertIsNotNone(self.window)
        self.tracker = self.h.tracker
        self.clock.advance(5.0)

    def _arm(self, callback) -> None:  # noqa: ANN001
        self.clock.arm(callback, fire_at=self.clock.calls + 1)

    def _renew(self) -> None:
        self.assertTrue(self.h.round().extended)
        self.assertIsNot(self.tracker.current_window(), self.window)

    def test_issue_capability_drops_authority_after_clock_restart(self) -> None:
        self._arm(self.tracker.restart)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.tracker.issue_capability("worker", 1, 10.0)

    def test_issue_capability_uses_replacement_during_clock_read(self) -> None:
        self._arm(self._renew)
        capability = self.tracker.issue_capability("worker", 1, 10.0)
        self.assertEqual(capability.round_id, self.tracker.current_window().round_id)
        self.assertTrue(self.tracker.should_accept_late_result(capability))

    def test_accept_drops_authority_after_clock_restart(self) -> None:
        self._arm(self.tracker.restart)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.tracker.accept("worker", 1)

    def test_accept_uses_replacement_during_clock_read(self) -> None:
        self._arm(self._renew)
        self.assertEqual(self.tracker.accept("worker", 1), MAX_VALIDITY_S)

    def test_late_result_rejected_after_clock_restart(self) -> None:
        capability = self.tracker.issue_capability("worker", 1, 10.0)
        self._arm(self.tracker.restart)
        self.assertFalse(self.tracker.should_accept_late_result(capability))
        self.assertEqual(self.clock.fired, 1)

    def test_late_result_rejected_after_replacement_during_clock_read(self) -> None:
        capability = self.tracker.issue_capability("worker", 1, 10.0)
        self._arm(self._renew)
        self.assertFalse(self.tracker.should_accept_late_result(capability))
        self.assertEqual(self.clock.fired, 1)


class InternalEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def test_no_public_completion_api(self) -> None:
        for name in ("complete_round", "begin_round", "pending_round", "_complete_round"):
            self.assertFalse(
                hasattr(FreshnessTracker, name),
                msg=f"caller-facing completion API {name} still exists",
            )

    def test_module_round_requires_protected_issue_reader(self) -> None:
        parameters = inspect.signature(run_round).parameters
        self.assertIn("issue_reader", parameters)
        self.assertIn("verified", parameters)
        self.assertIn("trusted", parameters)
        self.assertIn("ledger", parameters)

    def test_evidence_is_tracker_minted_and_bound(self) -> None:
        outcome = self.h.round()
        evidence = outcome.evidence
        self.assertIsInstance(evidence, RoundVerification)
        self.assertEqual(evidence.round_id, 1)
        self.assertEqual(evidence.reader_reads, 2)
        self.assertEqual(evidence.authorization_revision, 1)
        self.assertEqual(evidence.completed_at, 0.0)
        self.assertEqual(evidence.fingerprint_sha256, self.h.fingerprint.fingerprint_sha256)
        self.assertEqual(evidence.policy_fingerprint, trusted_config_fingerprint(self.h.config))
        with self.assertRaises(TypeError):
            RoundVerification()  # type: ignore[call-arg]
        import copy

        with self.assertRaises(TypeError):
            copy.copy(outcome.evidence)
        with self.assertRaises(TypeError):
            copy.deepcopy(outcome.evidence)

    def test_evidence_binds_tracker_instance(self) -> None:
        first = self.h.round()
        other_tracker = FreshnessTracker(FakeClock())
        other = Harness()
        other.tracker = other_tracker
        second = other.round()
        self.assertNotEqual(
            first.evidence.tracker_nonce, second.evidence.tracker_nonce
        )
        self.assertEqual(first.evidence.tracker_nonce, self.h.tracker._nonce)

    def test_issue_metadata_invalid_state_rejected(self) -> None:
        with expect_reason(IntakeReason.ISSUE_METADATA_INVALID):
            make_issue_metadata(state="archived")

    def test_cached_allow_after_revoke_cannot_renew(self) -> None:
        first = self.h.round()
        self.assertTrue(first.extended)
        self.h.ledger.revoke(self.h.record.key, 1, 1.0)
        second = self.h.round()
        self.assertFalse(second.extended)
        self.assertIs(second.reason, IntakeReason.AUTHORIZATION_REVOKED)
        self.assertIsNone(self.h.tracker.current_window())

    def test_hand_built_decision_has_no_entry_point(self) -> None:
        # There is no API accepting an AuthorizationDecision: the tracker only
        # accepts its own round inputs.
        for name in dir(self.h.tracker):
            if name.startswith("_"):
                continue
            attribute = getattr(self.h.tracker, name)
            if callable(attribute):
                parameters = inspect.signature(attribute).parameters
                self.assertNotIn("decision", parameters, msg=name)
                self.assertNotIn("fingerprint", parameters, msg=name)
                self.assertNotIn("reader_reads", parameters, msg=name)


class DiagnosticsCanaryTest(unittest.TestCase):
    CANARY = "CANARY-SECRET-5f1c"

    def setUp(self) -> None:
        self.h = Harness()

    def test_reader_detail_is_translated_to_fixed_identifier(self) -> None:
        reader = ScriptedReader(
            [IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, self.CANARY)]
        )
        outcome = self.h.round(reader=reader)
        self.assertEqual(outcome.detail, "transient_read_failure")
        self.assertNotIn(self.CANARY, repr(outcome))

    def test_unknown_reader_exception_translated(self) -> None:
        reader = ScriptedReader([RuntimeError(self.CANARY)])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "invalidated_edit_history_inconsistent")
        self.assertNotIn(self.CANARY, repr(outcome))

    def test_require_extended_error_has_no_untrusted_text(self) -> None:
        reader = ScriptedReader([PermissionError(self.CANARY)])
        outcome = self.h.round(reader=reader)
        with self.assertRaises(IntakeError) as ctx:
            outcome.require_extended()
        self.assertNotIn(self.CANARY, str(ctx.exception))
        self.assertNotIn(self.CANARY, repr(ctx.exception))
        self.assertNotIn(self.CANARY, str(ctx.exception.as_dict()))

    def test_raw_ledger_exception_translated(self) -> None:
        canary = self.CANARY

        class ExplodingLedger(MemoryLedger):
            def latest(self, key):  # noqa: ANN001
                raise RuntimeError(canary)

        self.assertTrue(self.h.round().extended)
        outcome = self.h.round(ledger=ExplodingLedger())
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_INVALID)
        self.assertEqual(outcome.detail, "invalidated_authorization_invalid")
        self.assertNotIn(canary, repr(outcome))
        self.assertIsNone(self.h.tracker.current_window())
        with self.assertRaises(IntakeError) as ctx:
            outcome.require_extended()
        self.assertNotIn(canary, str(ctx.exception))
        self.assertNotIn(canary, repr(ctx.exception))


class WatchdogTest(unittest.TestCase):
    def test_no_deadline_must_stop(self) -> None:
        clock = FakeClock()
        watchdog = Watchdog(None, clock)
        self.assertTrue(watchdog.must_stop())
        self.assertEqual(watchdog.remaining(), 0.0)

    def test_deadline_counts_down(self) -> None:
        clock = FakeClock()
        watchdog = Watchdog(10.0, clock)
        self.assertFalse(watchdog.must_stop())
        self.assertEqual(watchdog.remaining(), 10.0)
        clock.advance(10.0)
        self.assertTrue(watchdog.must_stop())
        self.assertEqual(watchdog.remaining(), 0.0)

    def test_rearm(self) -> None:
        clock = FakeClock()
        watchdog = Watchdog(None, clock)
        watchdog.arm(5.0)
        self.assertEqual(watchdog.deadline, 5.0)
        clock.advance(3.0)
        self.assertEqual(watchdog.remaining(), 2.0)

    def test_invalid_deadline(self) -> None:
        clock = FakeClock()
        watchdog = Watchdog(None, clock)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            watchdog.arm(float("inf"))


class ReceiverStartTest(unittest.TestCase):
    def test_remaining_anchored_to_receiver_start(self) -> None:
        self.assertEqual(remaining_from_receiver_start(60.0, 10.0), 50.0)
        self.assertEqual(remaining_from_receiver_start(60.0, 60.0), 0.0)
        self.assertEqual(remaining_from_receiver_start(60.0, 70.0), 0.0)

    def test_invalid_inputs(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            remaining_from_receiver_start(float("nan"), 0.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            remaining_from_receiver_start(60.0, float("inf"))

    def test_revalidate_ceiling(self) -> None:
        token = RoundToken(round_id=1, started_at=5.0, tracker_nonce="nonce")
        self.assertEqual(revalidate_due_at(token), 35.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            revalidate_due_at(token, MAX_REVALIDATE_AFTER_S + 1.0)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
