"""A02 fingerprint tests: double-read consensus, pagination and edit history."""

from __future__ import annotations

import unittest
from dataclasses import replace

from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.fingerprint import (
    EditRecord,
    VersionBinding,
    HistoryExpectation,
    IssueHistoryRead,
    MAX_EDITS,
    canonical_timestamp,
    parse_utc_timestamp,
    read_consensus,
)

from .helpers import (
    DEFAULT_BODY,
    NODE_ID,
    REPO_FULL_NAME,
    ScriptedReader,
    expect_reason,
    expectation_for,
    fingerprint_for,
    fixture_read,
    make_body,
    make_edited_read,
    make_read,
    timestamp,
)


class ConsensusTest(unittest.TestCase):
    def test_unedited_read(self) -> None:
        read = make_read(edits=())
        fingerprint = fingerprint_for(read)
        self.assertEqual(fingerprint.total_count, 0)
        self.assertEqual(fingerprint.edit_ids, ())
        self.assertEqual(fingerprint.deleted_flags, ())
        self.assertIsNone(fingerprint.last_edited_at)
        self.assertFalse(fingerprint.includes_created_edit)
        self.assertEqual(fingerprint.body_sha256, read.body_sha256)
        self.assertEqual(fingerprint.node_id, NODE_ID)
        self.assertEqual(fingerprint.repo_id, read.repo_id)
        self.assertEqual(fingerprint.issue_number, read.issue_number)

    def test_edited_read_preserves_api_order(self) -> None:
        read = make_edited_read(3)
        fingerprint = fingerprint_for(read)
        self.assertEqual(fingerprint.edit_ids, ("edit-1", "edit-2", "edit-3"))
        self.assertEqual(fingerprint.total_count, 3)
        self.assertEqual(fingerprint.deleted_flags, (False, False, False))
        self.assertTrue(fingerprint.includes_created_edit)
        self.assertTrue(fingerprint.has_edits)

    def test_fixture_two_pages(self) -> None:
        read = fixture_read("history_two_pages.json")
        self.assertEqual(read.page_count, 2)
        self.assertEqual([page.edit_count for page in read.pages], [2, 1])
        fingerprint = fingerprint_for(read)
        self.assertEqual(fingerprint.edit_ids, ("edit-1", "edit-2", "edit-3"))

    def test_fixture_single_page(self) -> None:
        self.assertEqual(fingerprint_for(fixture_read("history_single_page.json")).edit_ids, ("edit-1",))

    def test_fixture_unedited(self) -> None:
        fingerprint = fingerprint_for(fixture_read("history_unedited.json"))
        self.assertEqual(fingerprint.total_count, 0)

    def test_fingerprint_stable(self) -> None:
        read = make_edited_read(2, page_count=2)
        self.assertEqual(fingerprint_for(read).fingerprint_sha256, fingerprint_for(read).fingerprint_sha256)

    def test_fingerprint_sensitive_to_body(self) -> None:
        first = fingerprint_for(make_edited_read(2, body=b"alpha"))
        second = fingerprint_for(make_edited_read(2, body=b"beta"))
        self.assertNotEqual(first.body_sha256, second.body_sha256)
        self.assertNotEqual(first.fingerprint_sha256, second.fingerprint_sha256)

    def test_fingerprint_sensitive_to_edit_history(self) -> None:
        two_edits = fingerprint_for(make_edited_read(2))
        three_edits = fingerprint_for(make_edited_read(3))
        self.assertNotEqual(two_edits.edit_ids, three_edits.edit_ids)
        self.assertNotEqual(two_edits.fingerprint_sha256, three_edits.fingerprint_sha256)

    def test_edit_and_revert_keeps_body_but_changes_version(self) -> None:
        before = fingerprint_for(make_edited_read(2, body=DEFAULT_BODY))
        # Same body bytes, one more edit: the classic edit-then-revert attack
        # leaves the body digest identical but moves the edit history.
        after = fingerprint_for(make_edited_read(3, body=DEFAULT_BODY))
        self.assertEqual(before.body_sha256, after.body_sha256)
        self.assertNotEqual(before.edit_ids, after.edit_ids)
        self.assertNotEqual(before.fingerprint_sha256, after.fingerprint_sha256)

    def test_canonical_timestamp_normalization(self) -> None:
        utc_read = make_read(
            created_at="2026-12-01T10:00:00Z",
            edits=[("edit-1", "2026-12-01T10:00:00Z"), ("edit-2", "2026-12-02T11:30:00Z")],
        )
        offset_read = make_read(
            created_at="2026-12-01T18:00:00+08:00",
            edits=[("edit-1", "2026-12-01T18:00:00+08:00"), ("edit-2", "2026-12-02T19:30:00+08:00")],
        )
        self.assertEqual(fingerprint_for(utc_read).fingerprint_sha256, fingerprint_for(offset_read).fingerprint_sha256)

    def test_reader_receives_repo_and_issue(self) -> None:
        read = make_edited_read(1)
        reader = RecordingReader(read)
        fingerprint = read_consensus(reader, expectation_for(read))
        self.assertEqual(fingerprint.edit_ids, ("edit-1",))
        self.assertEqual(reader.args, [(REPO_FULL_NAME, read.issue_number)] * 2)

    def test_drift_rejected_immediately_without_retry(self) -> None:
        first = make_edited_read(1)
        second = make_edited_read(1, body=b"changed body")
        reader = ScriptedReader([first, second, first, second])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(first), max_attempts=2)
        # The disagreement is authoritative on its own: no retry may hide it.
        self.assertEqual(reader.calls, 2)

    def test_drift_never_hidden_by_later_stable_reads(self) -> None:
        first = make_edited_read(1)
        changed = make_edited_read(1, body=b"changed body")
        stable = make_edited_read(2)
        reader = ScriptedReader([first, changed, stable, stable])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(stable), max_attempts=2)
        self.assertEqual(reader.calls, 2)

    def test_transient_retried_then_exhausted(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader([TimeoutError("slow"), TimeoutError("slow")])
        with expect_reason(IntakeReason.EDIT_HISTORY_UNAVAILABLE):
            read_consensus(reader, expectation_for(read), max_attempts=2)
        self.assertEqual(reader.calls, 2)

    def test_transient_then_ok(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader([TimeoutError("rate limited"), read, read])
        fingerprint = read_consensus(reader, expectation_for(read), max_attempts=2)
        self.assertEqual(fingerprint.total_count, 1)
        self.assertEqual(reader.calls, 3)

    def test_permission_loss_not_retried(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader([PermissionError("denied"), read, read])
        with expect_reason(IntakeReason.EDIT_HISTORY_FORBIDDEN):
            read_consensus(reader, expectation_for(read), max_attempts=2)
        self.assertEqual(reader.calls, 1)

    def test_unknown_reader_exception_not_retried(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader([RuntimeError("boom"), read, read])
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            read_consensus(reader, expectation_for(read), max_attempts=2)
        self.assertEqual(reader.calls, 1)

    def test_reader_error_detail_is_sanitized(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader(
            [IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "CANARY-SECRET")]
        )
        with self.assertRaises(IntakeError) as ctx:
            read_consensus(reader, expectation_for(read), max_attempts=1)
        self.assertIs(ctx.exception.reason, IntakeReason.EDIT_HISTORY_UNAVAILABLE)
        self.assertEqual(ctx.exception.detail, "reader_transient")
        self.assertNotIn("CANARY-SECRET", str(ctx.exception))

    def test_reader_raises_intake_error_passthrough(self) -> None:
        read = make_edited_read(1)
        error = IntakeError(IntakeReason.EDIT_HISTORY_UNAVAILABLE, "graphql_forbidden")
        reader = ScriptedReader([error, error])
        with expect_reason(IntakeReason.EDIT_HISTORY_UNAVAILABLE):
            read_consensus(reader, expectation_for(read), max_attempts=2)

    def test_invalid_max_attempts(self) -> None:
        read = make_edited_read(1)
        for value in (0, -1, True, 1.5, "2"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    read_consensus(ScriptedReader([read, read]), expectation_for(read), max_attempts=value)  # type: ignore[arg-type]

    def test_reader_wrong_type(self) -> None:
        read = make_edited_read(1)
        reader = ScriptedReader(["not a read", "not a read"])  # type: ignore[list-item]
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            read_consensus(reader, expectation_for(read), max_attempts=1)


class ReadValidationTest(unittest.TestCase):
    def _validate(self, read: IssueHistoryRead, expected_reason: IntakeReason = IntakeReason.EDIT_HISTORY_INCONSISTENT) -> None:
        reader = ScriptedReader([read, read])
        with expect_reason(expected_reason):
            read_consensus(reader, expectation_for(read))

    def test_duplicate_edit_id(self) -> None:
        read = make_read(edits=[("edit-1", timestamp(0.0)), ("edit-1", timestamp(1.0))])
        self._validate(read)

    def test_missing_edit_vs_total_count(self) -> None:
        read = make_edited_read(2)
        self._validate(replace(read, total_count=3))

    def test_zero_total_with_edits(self) -> None:
        read = make_edited_read(1)
        self._validate(replace(read, total_count=0))

    def test_deleted_edit(self) -> None:
        read = make_read(edits=[("edit-1", timestamp(0.0)), ("edit-2", timestamp(1.0), True)])
        self.assertEqual(read.deleted_edit_ids, ("edit-2",))
        self._validate(read)

    def test_body_changed_mid_read(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[1] = replace(pages[1], body_sha256="0" * 64)
        self._validate(replace(read, pages=tuple(pages)))

    def test_truncated_history(self) -> None:
        read = make_edited_read(2, page_count=2)
        truncated = replace(
            read,
            page_count=1,
            pages=(replace(read.pages[0], has_next_page=True, end_cursor="cursor-1"),),
        )
        self._validate(truncated)

    def test_cursor_gap_between_pages(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[1] = replace(pages[1], start_cursor="unexpected")
        self._validate(replace(read, pages=tuple(pages)))

    def test_missing_middle_page(self) -> None:
        read = make_edited_read(3, page_count=3)
        pages = (read.pages[0], read.pages[2])
        self._validate(replace(read, page_count=2, pages=pages))

    def test_page_index_mismatch(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[1] = replace(pages[1], page_index=0)
        self._validate(replace(read, pages=tuple(pages)))

    def test_page_identity_mismatch(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[0] = replace(pages[0], repo_id=1)
        self._validate(replace(read, pages=tuple(pages)))

    def test_page_last_edited_mismatch(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[0] = replace(pages[0], last_edited_at=None)
        self._validate(replace(read, pages=tuple(pages)))

    def test_page_edit_count_total_mismatch(self) -> None:
        read = make_edited_read(2, page_count=1)
        pages = (replace(read.pages[0], edit_count=1),)
        self._validate(replace(read, pages=pages))

    def test_page_count_mismatch(self) -> None:
        read = make_edited_read(2)
        self._validate(replace(read, page_count=2))

    def test_first_page_has_start_cursor(self) -> None:
        read = make_edited_read(1)
        self._validate(replace(read, pages=(replace(read.pages[0], start_cursor="cursor-0"),)))

    def test_last_edited_not_aligned_with_last_edit(self) -> None:
        read = make_edited_read(2)
        pages = tuple(replace(page, last_edited_at=timestamp(0.5)) for page in read.pages)
        self._validate(replace(read, last_edited_at=timestamp(0.5), pages=pages))

    def test_includes_created_edit_false_with_edits(self) -> None:
        self._validate(replace(make_edited_read(2), includes_created_edit=False))

    def test_created_edit_not_at_created_at(self) -> None:
        read = make_read(edits=[("edit-1", timestamp(5.0))], created_at=timestamp(0.0))
        self._validate(read)

    def test_empty_history_with_last_edited(self) -> None:
        read = make_read(edits=())
        pages = tuple(replace(page, last_edited_at=timestamp(0.0)) for page in read.pages)
        self._validate(replace(read, last_edited_at=timestamp(0.0), pages=pages))

    def test_empty_history_with_created_edit_flag(self) -> None:
        self._validate(replace(make_read(edits=()), includes_created_edit=True))

    def test_edit_order_violation(self) -> None:
        read = make_read(
            edits=[
                ("edit-1", timestamp(0.0)),
                ("edit-2", timestamp(3.0)),
                ("edit-3", timestamp(1.0)),
            ]
        )
        self._validate(read)

    def test_naive_timestamp(self) -> None:
        self._validate(replace(make_edited_read(1), created_at="2026-12-01T10:00:00"))

    def test_invalid_body_digest(self) -> None:
        self._validate(replace(make_edited_read(1), body_sha256="not-a-digest"))

    def test_repository_mismatch(self) -> None:
        read = make_edited_read(1)
        expected = replace(expectation_for(read), repo_id=1)
        with expect_reason(IntakeReason.REPOSITORY_MISMATCH):
            read_consensus(ScriptedReader([read, read]), expected)

    def test_issue_number_mismatch(self) -> None:
        read = make_edited_read(1)
        expected = replace(expectation_for(read), issue_number=99)
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(ScriptedReader([read, read]), expected)

    def test_node_id_mismatch(self) -> None:
        read = make_edited_read(1)
        expected = replace(expectation_for(read), node_id="I_other")
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(ScriptedReader([read, read]), expected)

    def test_page_chain_not_final(self) -> None:
        read = make_edited_read(2)
        pages = (replace(read.pages[0], has_next_page=True, end_cursor="cursor-1"),)
        self._validate(replace(read, pages=pages))

    def test_cursor_required_when_has_next_page(self) -> None:
        read = make_edited_read(2, page_count=2)
        pages = list(read.pages)
        pages[0] = replace(pages[0], end_cursor=None)
        self._validate(replace(read, pages=tuple(pages)))

    def test_history_size_bound(self) -> None:
        read = make_edited_read(1)
        self._validate(replace(read, total_count=MAX_EDITS + 1))


class LargeHistoryTest(unittest.TestCase):
    def test_maximum_supported_history(self) -> None:
        read = make_edited_read(MAX_EDITS)
        fingerprint = fingerprint_for(read)
        self.assertEqual(len(fingerprint.edit_ids), MAX_EDITS)
        self.assertEqual(fingerprint.total_count, MAX_EDITS)
        self.assertEqual(fingerprint.edit_ids[0], "edit-1")


class KnownPrefixTest(unittest.TestCase):
    def test_prefix_extension_accepted(self) -> None:
        read = make_edited_read(3)
        expected = expectation_for(read, known_prefix=("edit-1", "edit-2"))
        fingerprint = read_consensus(ScriptedReader([read, read]), expected)
        self.assertEqual(fingerprint.edit_ids, ("edit-1", "edit-2", "edit-3"))

    def test_rewritten_prefix_rejected(self) -> None:
        read = make_edited_read(3)
        expected = expectation_for(read, known_prefix=("edit-1", "edit-X"))
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(ScriptedReader([read, read]), expected)

    def test_history_shorter_than_known_rejected(self) -> None:
        read = make_edited_read(1)
        expected = expectation_for(read, known_prefix=("edit-1", "edit-2"))
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(ScriptedReader([read, read]), expected)

    def test_history_rewritten_same_length_rejected(self) -> None:
        read = make_edited_read(2)
        rewritten = replace(
            read,
            edits=(
                read.edits[0],
                EditRecord(
                    edit_id="edit-forged", edited_at=read.edits[1].edited_at, deleted=False
                ),
            ),
        )
        expected = expectation_for(rewritten, known_prefix=("edit-1", "edit-2"))
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(ScriptedReader([rewritten, rewritten]), expected)


class MutableBufferReader:
    """Reader that reuses one list buffer and mutates it during the second read.

    The first observation is internally valid and the second one is valid too,
    but a lazy comparison (key captured after the second call) would see the
    same mutated buffer twice and wrongly accept the drift.
    """

    def __init__(self, base: IssueHistoryRead) -> None:
        self._base = base
        self._edits = list(base.edits)
        self._pages = list(base.pages)
        self.calls = 0

    def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
        self.calls += 1
        if self.calls == 2:
            self._pages[-1] = replace(
                self._pages[-1], end_cursor="cursor-after-mutation"
            )
        return replace(self._base, edits=self._edits, pages=self._pages)


class MutableBufferTest(unittest.TestCase):
    """A02-07: the first read must be snapshotted before the second call."""

    def test_reused_buffer_mutation_rejected(self) -> None:
        base = make_edited_read(2)
        reader = MutableBufferReader(base)
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(base), max_attempts=1)
        self.assertEqual(reader.calls, 2)

    def test_stable_buffer_still_accepted(self) -> None:
        base = make_edited_read(2)
        reader = ScriptedReader([base, base])
        fingerprint = read_consensus(reader, expectation_for(base))
        self.assertEqual(fingerprint.edit_ids, ("edit-1", "edit-2"))

    def test_edit_record_requires_deletion_evidence(self) -> None:
        class LazyReader:
            def __init__(self, base: IssueHistoryRead) -> None:
                self._base = base

            def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
                # A reader that omits the deletion flag must not be able to
                # rely on a "not deleted" default.
                EditRecord(edit_id="edit-1", edited_at=timestamp(0.0))  # type: ignore[call-arg]
                return self._base

        base = make_edited_read(1)
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            read_consensus(LazyReader(base), expectation_for(base), max_attempts=1)

    def test_first_observation_snapshot_immune_to_later_mutation(self) -> None:
        # The reader mutates the *first* observation's backing lists while
        # returning an independent, still-original second observation.  The
        # comparison keys agree; only an immutable snapshot of the first read can
        # keep the fingerprint identical to the validated observation.
        base = make_edited_read(2)
        mutable_edits = list(base.edits)
        mutable_pages = list(base.pages)

        class MutatingReader:
            def __init__(self) -> None:
                self.calls = 0

            def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
                self.calls += 1
                if self.calls == 1:
                    return replace(base, edits=mutable_edits, pages=mutable_pages)
                # Mutate the first observation's backing collections, then return
                # an independent read with the original values.
                mutable_edits.pop()
                mutable_edits.append(EditRecord(edit_id="edit-evil", edited_at=base.edits[-1].edited_at, deleted=False))
                mutable_pages[-1] = replace(mutable_pages[-1], end_cursor="cursor-evil")
                return base

        reader = MutatingReader()
        fingerprint = read_consensus(reader, expectation_for(base), max_attempts=1)
        self.assertEqual(reader.calls, 2)
        self.assertEqual(fingerprint.edit_ids, ("edit-1", "edit-2"))
        self.assertEqual(fingerprint.fingerprint_sha256, fingerprint_for(base).fingerprint_sha256)


class PaginationStrictnessTest(unittest.TestCase):
    """A02-08: explicit flags, deviating cursors and page metadata are mandatory."""

    def _reject(self, read: IssueHistoryRead) -> None:
        with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
            read_consensus(ScriptedReader([read, read]), expectation_for(read))

    def test_missing_has_next_page_flag_rejected(self) -> None:
        read = make_edited_read(2)
        page = read.pages[0]
        broken = replace(read, pages=(replace(page, has_next_page=None),))  # type: ignore[arg-type]
        self._reject(broken)

    def test_missing_page_counts_rejected(self) -> None:
        read = make_edited_read(2)
        page = read.pages[0]
        for field in ("edit_count", "total_count"):
            with self.subTest(field=field):
                self._reject(replace(read, pages=(replace(page, **{field: None}),)))

    def test_repeated_continuation_cursor_rejected(self) -> None:
        read = make_edited_read(4, page_count=4)
        pages = list(read.pages)
        pages[2] = replace(pages[2], end_cursor="cursor-1")
        pages[3] = replace(pages[3], start_cursor="cursor-1")
        self._reject(replace(read, pages=tuple(pages)))

    def test_stalled_continuation_cursor_rejected(self) -> None:
        read = make_edited_read(3, page_count=3)
        pages = list(read.pages)
        pages[1] = replace(pages[1], end_cursor=pages[1].start_cursor)
        pages[2] = replace(pages[2], start_cursor=pages[1].start_cursor)
        self._reject(replace(read, pages=tuple(pages)))

    def test_empty_continuation_page_rejected(self) -> None:
        # Page counts still add up to total_count, so only the "a continuation
        # page must prove progress" rule catches this.
        read = make_edited_read(3, page_count=2)
        broken = replace(
            read,
            pages=(replace(read.pages[0], edit_count=3), replace(read.pages[1], edit_count=0)),
        )
        self._reject(broken)

    def test_page_created_at_mismatch_rejected(self) -> None:
        read = make_edited_read(2)
        page = replace(read.pages[0], created_at="2020-01-01T00:00:00Z")
        self._reject(replace(read, pages=(page,)))

    def test_page_identity_types_rejected(self) -> None:
        read = make_edited_read(2)
        for field, value in (("repo_id", True), ("repo_id", "1"), ("issue_number", False), ("page_index", True)):
            with self.subTest(field=field, value=value):
                self._reject(replace(read, pages=(replace(read.pages[0], **{field: value}),)))

    def test_page_identity_value_mismatch_rejected(self) -> None:
        read = make_edited_read(2)
        for field, value in (("repo_id", read.repo_id + 1), ("issue_number", read.issue_number + 1)):
            with self.subTest(field=field):
                self._reject(replace(read, pages=(replace(read.pages[0], **{field: value}),)))

    def test_read_level_bool_identity_rejected(self) -> None:
        # A bool Issue number equals 1 numerically; only the read-level integer
        # type check catches it (the page repeats the same value and agrees).
        read = make_edited_read(2)
        forged = replace(
            read, issue_number=True, pages=(replace(read.pages[0], issue_number=1),)
        )
        self._reject(forged)

    def test_page_level_bool_identity_rejected(self) -> None:
        # Issue number 1 and a page Issue number of True compare equal; only the
        # page-level integer type check catches the boolean.
        read = replace(make_edited_read(2), issue_number=1)
        forged = replace(read, pages=(replace(read.pages[0], issue_number=True),))
        self._reject(forged)

    def test_empty_history_with_extra_pages_rejected(self) -> None:
        read = make_read(edits=[])
        two_pages = (
            read.pages[0],
            replace(read.pages[0], page_index=1, start_cursor="cursor-1", edit_count=0),
        )
        self._reject(replace(read, page_count=2, pages=two_pages))


class ActiveVersionTest(unittest.TestCase):
    """A02-R3-04: each observation is compared with the active window version."""

    def setUp(self) -> None:
        self.base = make_edited_read(2)
        self.binding = VersionBinding(
            self.base.node_id,
            self.base.repo_id,
            self.base.issue_number,
            self.base.body_sha256,
            self.base.edit_ids_in_order,
        )

    def test_unchanged_version_accepted(self) -> None:
        fingerprint = read_consensus(
            ScriptedReader([self.base, self.base]),
            expectation_for(self.base),
            active=self.binding,
        )
        self.assertEqual(fingerprint.fingerprint_sha256, fingerprint_for(self.base).fingerprint_sha256)

    def test_changed_body_detected_on_first_observation(self) -> None:
        changed = make_edited_read(2, body=b"changed body")
        reader = ScriptedReader([changed, changed])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(changed), active=self.binding)
        # The first validated observation already disagreed; no second read.
        self.assertEqual(reader.calls, 1)

    def test_extended_edit_history_detected_on_first_observation(self) -> None:
        changed = make_edited_read(3, body=DEFAULT_BODY)
        self.assertEqual(changed.body_sha256, self.binding.body_sha256)
        self.assertEqual(changed.edit_ids_in_order[:-1], self.binding.edit_ids)
        reader = ScriptedReader([changed, TimeoutError("slow")])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(self.base), active=self.binding)
        self.assertEqual(reader.calls, 1)

    def test_drift_not_lost_after_timeout(self) -> None:
        changed = make_edited_read(2, body=b"changed body")
        reader = ScriptedReader([changed, TimeoutError("slow")])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(
                reader, expectation_for(changed), max_attempts=2, active=self.binding
            )
        self.assertEqual(reader.calls, 1)

    def _node_changed(self) -> "IssueHistoryRead":
        read = self.base
        pages = tuple(replace(page, node_id="I_kwDOOtherNode") for page in read.pages)
        return replace(read, node_id="I_kwDOOtherNode", pages=pages)

    def test_node_change_detected_on_first_observation(self) -> None:
        changed = self._node_changed()
        reader = ScriptedReader([changed, changed])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(reader, expectation_for(changed), active=self.binding)
        self.assertEqual(reader.calls, 1)

    def test_node_change_then_timeout_preserves_drift(self) -> None:
        changed = self._node_changed()
        reader = ScriptedReader([changed, TimeoutError("slow")])
        with expect_reason(IntakeReason.HISTORY_DRIFT):
            read_consensus(
                reader, expectation_for(changed), max_attempts=2, active=self.binding
            )
        self.assertEqual(reader.calls, 1)

    def test_binding_validation(self) -> None:
        with self.assertRaises(IntakeError):
            VersionBinding("", 1, 1, "not-a-digest", ())
        with self.assertRaises(IntakeError):
            VersionBinding("node", 1, 1, "0" * 64, ("bad\nid",))
        with self.assertRaises(IntakeError):
            VersionBinding("node", True, 1, "0" * 64, ())

    def test_binding_type_rejected(self) -> None:
        with self.assertRaises(TypeError):
            read_consensus(
                ScriptedReader([self.base, self.base]),
                expectation_for(self.base),
                active="binding",  # type: ignore[arg-type]
            )


class TimestampHelperTest(unittest.TestCase):
    def test_parse_utc(self) -> None:
        parsed = parse_utc_timestamp("2026-12-01T18:00:00+08:00")
        self.assertEqual(canonical_timestamp(parsed), "2026-12-01T10:00:00Z")

    def test_parse_with_microseconds_and_z(self) -> None:
        parsed = parse_utc_timestamp("2026-12-01T10:00:00.250000Z")
        self.assertEqual(canonical_timestamp(parsed), "2026-12-01T10:00:00.250000Z")

    def test_utc_conversion_overflow_mapped_to_history_reason(self) -> None:
        # Away from UTC by +14h, the minimum year underflows when converted to
        # UTC: this must be a fixed history diagnostic, never OverflowError.
        with self.assertRaises(IntakeError) as ctx:
            parse_utc_timestamp("0001-01-01T00:00:00+14:00")
        self.assertIs(ctx.exception.reason, IntakeReason.EDIT_HISTORY_INCONSISTENT)
        self.assertEqual(ctx.exception.detail, "timestamp")

    def test_overflow_in_read_is_consistent_rejection(self) -> None:
        read = make_edited_read(2, created_at="0001-01-01T00:00:00+14:00")
        with self.assertRaises(IntakeError) as ctx:
            read_consensus(
                ScriptedReader([read, read]), expectation_for(read), max_attempts=1
            )
        self.assertIs(ctx.exception.reason, IntakeReason.EDIT_HISTORY_INCONSISTENT)
        self.assertEqual(ctx.exception.detail, "created_at")

    def test_naive_and_invalid_rejected(self) -> None:
        for value in ("2026-12-01T10:00:00", "2026-12-01", "2026-13-01T10:00:00Z", "", None, 1):
            with self.subTest(value=value):
                with expect_reason(IntakeReason.EDIT_HISTORY_INCONSISTENT):
                    parse_utc_timestamp(value)

    def test_canonical_requires_aware_datetime(self) -> None:
        with self.assertRaises(TypeError):
            canonical_timestamp("2026-12-01T10:00:00Z")  # type: ignore[arg-type]


class RecordingReader:
    """Reader that records call arguments and always returns the same read."""

    def __init__(self, read: IssueHistoryRead) -> None:
        self._read = read
        self.args: list[tuple[str, int]] = []

    def read(self, repo_full_name: str, issue_number: int) -> IssueHistoryRead:
        self.args.append((repo_full_name, issue_number))
        return self._read


class ExpectationHelperTest(unittest.TestCase):
    def test_expectation_carries_read_identity(self) -> None:
        read = make_edited_read(1)
        expected = expectation_for(read, known_prefix=("edit-1",), node_id=NODE_ID)
        self.assertEqual(expected.repo_id, read.repo_id)
        self.assertEqual(expected.issue_number, read.issue_number)
        self.assertEqual(expected.known_prefix_edit_ids, ("edit-1",))
        self.assertEqual(expected.repo_full_name, REPO_FULL_NAME)
        self.assertIsInstance(expected, HistoryExpectation)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
