"""A02 freshness tests: tracker-owned windows, proven rounds, injected clock."""

from __future__ import annotations

import inspect
import unittest

from agent_loop.intake.authorization import (
    AuthorizationDecision,
    AuthorizationRecord,
    MemoryLedger,
)
from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.fingerprint import read_consensus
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

from .helpers import (
    ISSUE_NUMBER,
    REPO_FULL_NAME,
    REPO_ID,
    expect_reason,
    expectation_for,
    fingerprint_for,
    make_authorization_record,
    make_body,
    make_bundle,
    make_edited_read,
    make_issue_metadata,
    make_task,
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


class StaticReader:
    def __init__(self, read) -> None:  # noqa: ANN001
        self._read = read

    def read(self, repo_full_name: str, issue_number: int):  # noqa: ANN201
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


class Harness:
    def __init__(self, *, clock: FakeClock | None = None) -> None:
        self.clock = clock if clock is not None else FakeClock()
        self.config = make_trusted_config()
        self.tracker = FreshnessTracker(self.clock)
        self.meta = make_issue_metadata()
        self.verified, self.fingerprint = make_bundle(trusted=self.config)
        self.record = make_authorization_record(
            fingerprint=self.fingerprint, task_id=self.verified.task_id
        )
        self.ledger = MemoryLedger()
        self.ledger.append(self.record, None)

    def read(self, **kwargs):  # noqa: ANN003, ANN201
        return make_edited_read(2, body=make_body(), **kwargs)

    def round(self, reader=None, **kwargs):  # noqa: ANN001, ANN003, ANN201
        return run_round(
            self.tracker,
            reader=reader if reader is not None else StaticReader(self.read()),
            expected=expectation_for(self.read()),
            ledger=self.ledger,
            verified=self.verified,
            issue_meta=self.meta,
            trusted=self.config,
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
        self.assertIs(self.h.tracker.current_window(), window)
        self.assertEqual(self.h.tracker.now(), 0.0)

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

    def test_drift_invalidates_immediately(self) -> None:
        self.h.round()
        # First read agrees with the ledger, second read observes another version:
        # the double read itself detects the change.
        reader = ScriptedReader([self.h.read(), make_edited_read(2, body=b"changed body")])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertIsNone(self.h.tracker.current_window())

    def test_authorization_revocation_invalidates(self) -> None:
        self.h.round()
        self.h.ledger.revoke(self.h.record.key, 1, 1.0)
        outcome = self.h.round()
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_REVOKED)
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
        # A truthy non-bool pagination flag is malformed history.
        bad_pages = tuple(
            dataclasses.replace(page, has_next_page=1) for page in invalid.pages
        )
        invalid = dataclasses.replace(invalid, pages=bad_pages)
        reader = ScriptedReader([invalid])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.EDIT_HISTORY_INCONSISTENT)

    def test_drift_is_immediate_and_not_retried(self) -> None:
        first = make_edited_read(2, body=make_body())
        different = make_edited_read(2, body=b"other body")
        reader = ScriptedReader([first, different, TimeoutError("later")])
        with self.assertRaises(IntakeError) as ctx:
            read_consensus(reader, expectation_for(first), max_attempts=2)
        self.assertIs(ctx.exception.reason, IntakeReason.HISTORY_DRIFT)
        # Two reads proved the change; no retry may obscure it.
        self.assertEqual(reader.calls, 2)

    def test_drift_preserved_in_round_outcome(self) -> None:
        first = make_edited_read(2, body=make_body())
        different = make_edited_read(2, body=b"other body")
        reader = ScriptedReader([first, different, TimeoutError("later")])
        outcome = self.h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.HISTORY_DRIFT)
        self.assertIsNone(self.h.tracker.current_window())

    def test_no_window_authority_operations_reject(self) -> None:
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.issue_capability("worker", 1, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.accept("worker", 1)
        self.assertFalse(self.h.tracker.should_accept_late_result(1))
        self.assertTrue(self.h.tracker.revalidation_due())


class DeadlineTest(unittest.TestCase):
    def test_exact_deadline_rejected(self) -> None:
        h = Harness()
        # Two reads, 30 s each: completion exactly at started_at + 60 -> stale.
        reader = AdvancingReader(h.read(), h.clock, 30.0)
        outcome = h.round(reader=reader)
        self.assertFalse(outcome.extended)
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "round_not_timely")
        self.assertIsNone(h.tracker.current_window())

    def test_just_before_deadline_accepted(self) -> None:
        h = Harness()
        reader = AdvancingReader(h.read(), h.clock, 29.999)
        outcome = h.round(reader=reader)
        self.assertTrue(outcome.extended)
        self.assertLess(outcome.completed_at, MAX_VALIDITY_S)

    def test_deadline_is_exclusive_at_boundary(self) -> None:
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
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            AuthorizationWindow(
                round_id=1,
                started_at=0.0,
                valid_until=MAX_VALIDITY_S + 1.0,
                fingerprint_sha256="0" * 64,
                body_sha256="0" * 64,
                edit_ids=(),
                authorization_revision=1,
            )
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            AuthorizationWindow(
                round_id=1,
                started_at=10.0,
                valid_until=10.0,
                fingerprint_sha256="0" * 64,
                body_sha256="0" * 64,
                edit_ids=(),
                authorization_revision=1,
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
        self.assertEqual(later.ttl, 30.0)
        # Requested TTL longer than remaining validity is capped.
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

    def test_late_result_binding_and_expiry(self) -> None:
        self.assertTrue(self.h.tracker.should_accept_late_result(1))
        self.assertFalse(self.h.tracker.should_accept_late_result(2))
        self.h.clock.set(MAX_VALIDITY_S)
        self.assertFalse(self.h.tracker.should_accept_late_result(1))

    def test_no_timestamp_or_window_parameters(self) -> None:
        for method in (
            self.h.tracker.issue_capability,
            self.h.tracker.accept,
            self.h.tracker.should_accept_late_result,
            self.h.tracker.complete_round,
        ):
            parameters = inspect.signature(method).parameters
            for forbidden in ("now", "timestamp", "window", "at"):
                self.assertNotIn(forbidden, parameters, msg=method.__name__)

    def test_restart_drops_window_until_new_round(self) -> None:
        self.h.tracker.restart()
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.issue_capability("worker", 1, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            self.h.tracker.accept("worker", 1)
        self.assertFalse(self.h.tracker.should_accept_late_result(1))
        self.assertTrue(self.h.tracker.revalidation_due())

    def test_unbound_window_cannot_issue_capability(self) -> None:
        unbound = AuthorizationWindow(
            round_id=1,
            started_at=0.0,
            valid_until=10.0,
            fingerprint_sha256="0" * 64,
            body_sha256="0" * 64,
            edit_ids=(),
            authorization_revision=None,
        )
        with expect_reason(IntakeReason.CAPABILITY_REVOKED):
            _mint_capability("worker", 1, unbound, 0.0, 5.0)

    def test_pure_helpers(self) -> None:
        self.assertEqual(capability_deadline(self.window, 0.0, 10.0), 10.0)
        self.assertTrue(result_is_timely(self.window, 1, 0.0))
        self.assertFalse(result_is_timely(self.window, 2, 0.0))
        self.assertFalse(result_is_timely(None, 1, 0.0))


class RoundProofTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()

    def test_evidence_minted_by_tracker(self) -> None:
        outcome = self.h.round()
        evidence = outcome.evidence
        self.assertIsInstance(evidence, RoundVerification)
        self.assertEqual(evidence.round_id, 1)
        self.assertEqual(evidence.reader_reads, 2)
        self.assertEqual(evidence.authorization_revision, 1)
        self.assertEqual(evidence.completed_at, 0.0)
        self.assertEqual(evidence.fingerprint_sha256, self.h.fingerprint.fingerprint_sha256)

    def test_hand_assembled_evidence_rejected(self) -> None:
        with self.assertRaises(TypeError):
            RoundVerification()  # type: ignore[call-arg]
        outcome = self.h.round()
        import copy

        with self.assertRaises(TypeError):
            copy.copy(outcome.evidence)
        with self.assertRaises(TypeError):
            copy.deepcopy(outcome.evidence)

    def test_single_double_read_proof_required(self) -> None:
        token = self.h.tracker.begin_round()
        decision = self._decision()
        outcome = self.h.tracker.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=1,
            decision=decision,
        )
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "consensus_unproven")
        self.assertIsNone(self.h.tracker.current_window())

    def test_bare_ok_decision_rejected(self) -> None:
        token = self.h.tracker.begin_round()
        record = make_authorization_record(
            fingerprint=fingerprint_for(make_edited_read(2, body=b"other")),
            task_id=self.h.verified.task_id,
        )
        fake = AuthorizationDecision(
            ok=True, reason=None, detail="", authorization_revision=1, record=record
        )
        outcome = self.h.tracker.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=fake,
        )
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "authorization_mismatch")

    def test_wrong_type_decision_rejected(self) -> None:
        token = self.h.tracker.begin_round()
        with self.assertRaises(TypeError):
            self.h.tracker.complete_round(
                token,
                fingerprint=self.h.fingerprint,
                reader_reads=2,
                decision=True,  # type: ignore[arg-type]
            )

    def _decision(self) -> AuthorizationDecision:
        from agent_loop.intake.authorization import authorize

        return authorize(
            self.h.ledger,
            verified=self.h.verified,
            fingerprint=self.h.fingerprint,
            issue_meta=self.h.meta,
            trusted=self.h.config,
            now=0.0,
        )


class TrackerBindingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.h = Harness()
        self.other_clock = FakeClock()
        self.other = FreshnessTracker(self.other_clock)

    def test_cross_tracker_replay_rejected(self) -> None:
        token = self.h.tracker.begin_round()
        # Both trackers observe the same clock and the same round number, so
        # only the tracker nonce distinguishes the two rounds.
        self.other.begin_round()
        decision = self._decision()
        outcome = self.other.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=decision,
        )
        self.assertEqual(outcome.detail, "stale_round")
        self.assertIs(outcome.reason, IntakeReason.FRESHNESS_ROUND_INVALID)
        self.assertFalse(outcome.extended)
        self.assertIsNone(self.other.current_window())

    def test_duplicate_consumption_rejected(self) -> None:
        outcome = self.h.round()
        window = outcome.window
        token = RoundToken(round_id=1, started_at=0.0, tracker_nonce=self.h.tracker._nonce)
        replay = self.h.tracker.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=self._decision(),
        )
        self.assertEqual(replay.detail, "stale_round")
        self.assertIs(self.h.tracker.current_window(), window)

    def test_begin_round_twice_orphans_first_token(self) -> None:
        first = self.h.tracker.begin_round()
        self.h.tracker.begin_round()
        outcome = self.h.tracker.complete_round(
            first,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=self._decision(),
        )
        self.assertEqual(outcome.detail, "stale_round")

    def test_restart_invalidates_pending_round(self) -> None:
        token = self.h.tracker.begin_round()
        self.h.tracker.restart()
        outcome = self.h.tracker.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=self._decision(),
        )
        self.assertEqual(outcome.detail, "stale_round")

    def test_completion_after_round_deadline_rejected(self) -> None:
        token = self.h.tracker.begin_round()
        self.h.clock.set(MAX_VALIDITY_S)
        outcome = self.h.tracker.complete_round(
            token,
            fingerprint=self.h.fingerprint,
            reader_reads=2,
            decision=self._decision(),
        )
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "round_not_timely")

    def _decision(self) -> AuthorizationDecision:
        from agent_loop.intake.authorization import authorize

        return authorize(
            self.h.ledger,
            verified=self.h.verified,
            fingerprint=self.h.fingerprint,
            issue_meta=self.h.meta,
            trusted=self.h.config,
            now=0.0,
        )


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
        self.assertNotIn(self.CANARY, str(outcome.detail))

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

    def test_ledger_detail_translated(self) -> None:
        class LeakyLedger(MemoryLedger):
            def latest(self, key):  # noqa: ANN001
                raise IntakeError(IntakeReason.AUTHORIZATION_INVALID, self_canary)

        self_canary = self.CANARY
        outcome = self.h.round()
        leaky = LeakyLedger()
        self.h.ledger = leaky
        outcome = run_round(
            self.h.tracker,
            reader=StaticReader(self.h.read()),
            expected=expectation_for(self.h.read()),
            ledger=leaky,
            verified=self.h.verified,
            issue_meta=self.h.meta,
            trusted=self.h.config,
        )
        self.assertTrue(outcome.invalidated)
        self.assertEqual(outcome.detail, "invalidated_authorization_invalid")
        self.assertNotIn(self.CANARY, repr(outcome))


class InvalidationAuthorityOpsTest(unittest.TestCase):
    def test_drift_invalidates_and_all_ops_reject(self) -> None:
        h = Harness()
        h.round()
        reader = ScriptedReader(
            [make_edited_read(2, body=make_body()), make_edited_read(2, body=b"other")]
        )
        outcome = h.round(reader=reader)
        self.assertTrue(outcome.invalidated)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            h.tracker.issue_capability("worker", 1, 10.0)
        with expect_reason(IntakeReason.FRESHNESS_UNVERIFIED):
            h.tracker.accept("worker", 1)
        self.assertFalse(h.tracker.should_accept_late_result(1))

    def test_raw_ledger_exception_translated(self) -> None:
        h = Harness()

        class ExplodingLedger(MemoryLedger):
            def latest(self, key):  # noqa: ANN001
                raise RuntimeError(DiagnosticsCanaryTest.CANARY)

        exploding = ExplodingLedger()
        outcome = run_round(
            h.tracker,
            reader=StaticReader(h.read()),
            expected=expectation_for(h.read()),
            ledger=exploding,
            verified=h.verified,
            issue_meta=h.meta,
            trusted=h.config,
        )
        self.assertTrue(outcome.invalidated)
        self.assertIs(outcome.reason, IntakeReason.AUTHORIZATION_MISSING)
        self.assertEqual(outcome.detail, "invalidated_authorization_missing")
        self.assertNotIn(DiagnosticsCanaryTest.CANARY, repr(outcome))
        with self.assertRaises(IntakeError) as ctx:
            outcome.require_extended()
        self.assertNotIn(DiagnosticsCanaryTest.CANARY, str(ctx.exception))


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
