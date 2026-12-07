"""Usage snapshot parsing and quota classification tests (test_usage.py)."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

from agent_loop.providers.opencode_go import (
    ConfigInvalid,
    DecisionKind,
    ProtocolViolation,
    QuotaDecision,
    QuotaPolicy,
    ReasonCode,
    UsageSnapshot,
    UsageWindow,
    classify,
)

from . import support

NOW = support.FIXED_NOW
FIVE_RESET = "2026-12-07T13:00:00Z"
WEEKLY_RESET = "2026-12-10T00:00:00Z"
MONTHLY_RESET = "2027-01-01T00:00:00Z"


class UsageParsingTests(unittest.TestCase):
    def test_parses_three_windows(self) -> None:
        snapshot = UsageSnapshot.parse(json.dumps(support.usage_object()).encode("utf-8"))
        self.assertEqual([window.kind for window in snapshot.windows], ["five_hour", "weekly", "monthly"])
        five = snapshot.get("five_hour")
        self.assertIsNotNone(five)
        assert five is not None
        self.assertEqual((five.remaining, five.limit), (10, 100))
        self.assertEqual(five.reset_at.isoformat(), "2026-12-07T13:00:00+00:00")
        self.assertFalse(snapshot.any_exhausted)
        self.assertEqual(set(snapshot.by_kind), {"five_hour", "weekly", "monthly"})

    def test_accepts_input_in_any_order_and_sorts(self) -> None:
        windows = [
            support.window("monthly", 9000, 10000, MONTHLY_RESET),
            support.window("five_hour", 10, 100, FIVE_RESET),
            support.window("weekly", 500, 2000, WEEKLY_RESET),
        ]
        snapshot = UsageSnapshot.parse(json.dumps(support.usage_object(windows)))
        self.assertEqual([window.kind for window in snapshot.windows], ["five_hour", "weekly", "monthly"])

    def test_str_and_bytes_payloads_are_equivalent(self) -> None:
        text = json.dumps(support.usage_object())
        self.assertEqual(UsageSnapshot.parse(text), UsageSnapshot.parse(text.encode("utf-8")))

    def test_exhausted_window_is_flagged(self) -> None:
        snapshot = support.usage_snapshot(
            [
                support.window("five_hour", 0, 100, FIVE_RESET),
                support.window("weekly", 500, 2000, WEEKLY_RESET),
                support.window("monthly", 9000, 10000, MONTHLY_RESET),
            ]
        )
        self.assertTrue(snapshot.any_exhausted)
        five = snapshot.get("five_hour")
        assert five is not None
        self.assertTrue(five.exhausted)

    def test_rejects_malformed_json(self) -> None:
        for payload in (
            "not json",
            "[]",
            '{"windows": []}',
            '{"windows": "nope"}',
            '{"windows": [], "extra": 1}',
            '{"windows": [{"kind": "five_hour"}]}',
            b"\xef\xbb\xbf" + json.dumps(support.usage_object()).encode("utf-8"),
            b"\xff\xfe\x00",
            '{"windows": NaN}',
            '{"windows": [{"kind": "five_hour", "remaining": 1e309, "limit": 2, "reset_at": "2026-12-07T13:00:00Z"}]}',
            '{"windows": [{"kind": "five_hour", "remaining": 1, "limit": 2, "reset_at": "x"}]}',
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ProtocolViolation) as caught:
                    UsageSnapshot.parse(payload)
                self.assertIs(caught.exception.reason, ReasonCode.PROTOCOL_VIOLATION)

    def test_rejects_duplicate_json_keys(self) -> None:
        windows = support.usage_object()["windows"]
        duplicated = (
            '{"windows": ' + json.dumps(windows) + ', "windows": ' + json.dumps(windows) + "}"
        )
        with self.assertRaises(ProtocolViolation) as caught:
            UsageSnapshot.parse(duplicated)
        self.assertIn("duplicate", caught.exception.detail)

    def test_rejects_too_large_payload(self) -> None:
        with self.assertRaises(ProtocolViolation) as caught:
            UsageSnapshot.parse(json.dumps(support.usage_object()), max_bytes=8)
        self.assertIn("too_large", caught.exception.detail)

    def test_rejects_bad_window_contents(self) -> None:
        cases = [
            [support.window("hourly")],
            [support.window("five_hour"), support.window("five_hour")],
            [support.window("five_hour")] * 4,
            [],
            [{"kind": "five_hour", "remaining": 10, "limit": 100}],
            [{"kind": "five_hour", "remaining": 10, "limit": 100, "reset_at": FIVE_RESET, "extra": 1}],
            [support.window("five_hour", 11, 10)],
            [support.window("five_hour", -1, 100)],
            [support.window("five_hour", 10, 0)],
            [support.window("five_hour", True, 100)],  # type: ignore[arg-type]
            [support.window("five_hour", 10.5, 100)],  # type: ignore[arg-type]
            [support.window("five_hour", 10, 100, "2026-12-07T13:00:00")],
            [support.window("five_hour", 10, 100, "tomorrow")],
            [support.window("five_hour", 10, 100, "2026-12-07T13:00:00+25:00")],
            [support.window("five_hour", 10, 100, FIVE_RESET), support.window("weekly", 1, 2, FIVE_RESET)],
            [support.window("five_hour", 10, 100, WEEKLY_RESET), support.window("weekly", 1, 2, FIVE_RESET)],
        ]
        for windows in cases:
            with self.subTest(windows=windows):
                with self.assertRaises(ProtocolViolation):
                    UsageSnapshot.parse(json.dumps(support.usage_object(windows)))

    def test_datetime_boundary_overflow_reset_is_rejected(self) -> None:
        # Shape-valid timestamp whose UTC normalization would overflow.
        payload = json.dumps(
            support.usage_object(
                [support.window("five_hour", 1, 2, "9999-12-31T23:59:59-23:59")]
            )
        )
        with self.assertRaises(ProtocolViolation) as caught:
            UsageSnapshot.parse(payload)
        self.assertIn("reset_at", caught.exception.detail)

    def test_reset_with_out_of_range_offset_minutes_is_rejected(self) -> None:
        for offset in ("+00:60", "-00:60"):
            with self.subTest(offset=offset):
                window = support.window(reset_at=f"2026-12-07T13:00:00{offset}")
                payload = support.json_bytes(support.usage_object([window]))
                with self.assertRaises(ProtocolViolation) as caught:
                    UsageSnapshot.parse(payload)
                self.assertEqual(caught.exception.detail, "usage.reset_at")

    def test_from_object_requires_mapping(self) -> None:
        with self.assertRaises(ProtocolViolation):
            UsageSnapshot.from_object([])  # type: ignore[arg-type]

    def test_window_direct_construction_is_validated(self) -> None:
        with self.assertRaises(ConfigInvalid):
            UsageWindow(kind="hourly", remaining=1, limit=2, reset_at=support.FIXED_NOW)
        with self.assertRaises(ConfigInvalid):
            UsageWindow(kind="five_hour", remaining=1, limit=2, reset_at="2026-12-07T13:00:00Z")  # type: ignore[arg-type]


class QuotaPolicyTests(unittest.TestCase):
    def test_defaults(self) -> None:
        policy = QuotaPolicy()
        self.assertEqual(policy.bounded_backoff_s, 60.0)
        self.assertEqual(policy.max_retry_after_s, 86400.0)
        self.assertTrue(policy.success_requires_usage)

    def test_rejects_out_of_range_policies(self) -> None:
        for overrides in (
            {"bounded_backoff_s": 0.5},
            {"bounded_backoff_s": 4000.0},
            {"max_retry_after_s": 30.0},
            {"max_retry_after_s": 700000.0},
            {"bounded_backoff_s": 7200.0, "max_retry_after_s": 3600.0},
            {"bounded_backoff_s": True},
            {"success_requires_usage": "yes"},
            {"bounded_backoff_s": 10**400},
            {"max_retry_after_s": 10**400},
            {"bounded_backoff_s": float("inf")},
            {"max_retry_after_s": float("nan")},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(ConfigInvalid) as caught:
                    QuotaPolicy(**overrides)  # type: ignore[arg-type]
                self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)


class ClassifyTests(unittest.TestCase):
    def decide(
        self,
        status: int | None,
        headers: dict[str, str] | None = None,
        usage: UsageSnapshot | None = None,
        policy: QuotaPolicy | None = None,
    ) -> QuotaDecision:
        return classify(status, headers or {}, usage, NOW, policy or QuotaPolicy())

    def test_auth_blocked_for_401_and_403(self) -> None:
        for status in (401, 403):
            with self.subTest(status=status):
                decision = self.decide(status)
                self.assertIs(decision.kind, DecisionKind.AUTH_BLOCKED)
                self.assertIsNone(decision.retry_at)
                self.assertFalse(decision.requires_manual_check)

    def test_rate_limited_with_retry_after_seconds(self) -> None:
        decision = self.decide(429, {"retry-after": "120"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=120))
        self.assertFalse(decision.requires_manual_check)

    def test_rate_limited_with_retry_after_http_date(self) -> None:
        decision = self.decide(429, {"Retry-After": "Mon, 07 Dec 2026 12:05:00 GMT"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(minutes=5))
        self.assertFalse(decision.requires_manual_check)

    def test_retry_after_unicode_digits_require_manual_check(self) -> None:
        for raw in ("\u0661\u0662", "Mon, 07 Dec 2026 12:0\u0665:00 GMT"):
            with self.subTest(raw=raw):
                decision = classify(429, {"Retry-After": raw}, None, NOW, QuotaPolicy())
                self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
                self.assertTrue(decision.requires_manual_check)
                self.assertEqual(decision.reason, "rate_limited_no_reset")
                self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))

    def test_classify_bounds_header_count_before_and_during_iteration(self) -> None:
        class NonIterableHeaders(dict):
            def items(self):
                raise AssertionError("oversized header mapping must not be iterated")

        class UnderreportedHeaders(dict):
            def __len__(self):
                return 0

        entries = {f"x-test-{index}": "v" for index in range(65)}
        for headers in (NonIterableHeaders(entries), UnderreportedHeaders(entries)):
            with self.subTest(mapping_type=type(headers).__name__):
                with self.assertRaises(ConfigInvalid) as caught:
                    classify(429, headers, None, NOW, QuotaPolicy())
                self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
                self.assertEqual(caught.exception.detail, "classify.headers:count")

    def test_classify_bounds_raw_header_lengths_before_normalization(self) -> None:
        class UnnormalizableName(str):
            def lower(self) -> str:
                raise AssertionError("header must be rejected before lower()")

        cases = (
            (UnnormalizableName("X" * 129), "v", "classify.headers:name_length"),
            (UnnormalizableName("Retry-After"), "1" * 4097, "classify.headers:value_length"),
        )
        for name, value, detail in cases:
            with self.subTest(detail=detail):
                with self.assertRaises(ConfigInvalid) as caught:
                    classify(429, {name: value}, None, NOW, QuotaPolicy())
                self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
                self.assertEqual(caught.exception.detail, detail)

    def test_retry_after_zero_retries_immediately(self) -> None:
        decision = self.decide(429, {"retry-after": "0"})
        self.assertEqual(decision.retry_at, NOW)
        self.assertFalse(decision.requires_manual_check)

    def test_rate_limited_without_trusted_reset_requires_manual_check(self) -> None:
        for headers in ({}, {"retry-after": "soon"}, {"retry-after": "-5"}, {"retry-after": "1.5"}):
            with self.subTest(headers=headers):
                decision = self.decide(429, headers)
                self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
                self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
                self.assertTrue(decision.requires_manual_check)
                self.assertEqual(decision.reason, "rate_limited_no_reset")

    def test_naive_http_date_is_untrusted(self) -> None:
        decision = self.decide(429, {"retry-after": "Mon, 07 Dec 2026 12:05:00"})
        self.assertTrue(decision.requires_manual_check)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))

    def test_extreme_retry_after_is_capped_and_manual(self) -> None:
        decision = self.decide(429, {"retry-after": "1000000"})
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=86400))
        self.assertTrue(decision.requires_manual_check)
        self.assertEqual(decision.reason, "retry_after_clamped")

    def test_usage_resets_are_trusted_candidates(self) -> None:
        decision = self.decide(429, usage=support.usage_snapshot())
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(days=24, hours=12))
        self.assertFalse(decision.requires_manual_check)

    def test_exhausted_usage_is_quota_exhausted(self) -> None:
        usage = support.usage_snapshot(
            [
                support.window("five_hour", 0, 100, FIVE_RESET),
                support.window("weekly", 500, 2000, WEEKLY_RESET),
                support.window("monthly", 9000, 10000, MONTHLY_RESET),
            ]
        )
        decision = self.decide(429, usage=usage)
        self.assertIs(decision.kind, DecisionKind.QUOTA_EXHAUSTED)
        self.assertEqual(decision.retry_at, NOW + timedelta(days=24, hours=12))
        self.assertFalse(decision.requires_manual_check)

    def test_exhausted_usage_uses_latest_of_header_and_reset(self) -> None:
        usage = support.usage_snapshot(
            [
                support.window("five_hour", 0, 100, FIVE_RESET),
                support.window("weekly", 500, 2000, WEEKLY_RESET),
                support.window("monthly", 9000, 10000, MONTHLY_RESET),
            ]
        )
        decision = self.decide(429, {"retry-after": "30"}, usage=usage)
        self.assertIs(decision.kind, DecisionKind.QUOTA_EXHAUSTED)
        self.assertEqual(decision.retry_at, NOW + timedelta(days=24, hours=12))

    def test_past_resets_are_not_trusted(self) -> None:
        usage = support.usage_snapshot(
            [
                support.window("five_hour", 5, 100, "2026-12-07T11:00:00Z"),
                support.window("weekly", 500, 2000, "2026-12-07T11:30:00Z"),
                support.window("monthly", 9000, 10000, "2026-12-07T11:45:00Z"),
            ]
        )
        decision = self.decide(429, usage=usage)
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
        self.assertTrue(decision.requires_manual_check)
        self.assertEqual(decision.reason, "rate_limited_no_reset")

    def test_expired_http_date_is_not_trusted(self) -> None:
        decision = self.decide(429, {"retry-after": "Mon, 07 Dec 2026 11:00:00 GMT"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
        self.assertTrue(decision.requires_manual_check)

    def test_http_date_equal_to_now_is_not_trusted(self) -> None:
        decision = self.decide(429, {"retry-after": "Mon, 07 Dec 2026 12:00:00 GMT"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
        self.assertTrue(decision.requires_manual_check)

    def test_http_date_boundary_offset_is_untrusted_without_overflow(self) -> None:
        # Obsolete/offset form and a datetime-boundary date must not raise
        # OverflowError out of a provider 429.
        for value in (
            "Mon, 07 Dec 9999 23:59:59 -2359",
            "Fri, 31 Dec 9999 23:59:59 GMT",
        ):
            with self.subTest(value=value):
                decision = self.decide(429, {"retry-after": value})
                self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
                if value.endswith("GMT"):
                    self.assertEqual(decision.retry_at, NOW + timedelta(seconds=86400))
                    self.assertTrue(decision.requires_manual_check)
                else:
                    self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
                    self.assertTrue(decision.requires_manual_check)

    def test_expired_usage_with_exhausted_quota_requires_manual(self) -> None:
        usage = support.usage_snapshot(
            [
                support.window("five_hour", 0, 100, "2026-12-07T11:00:00Z"),
                support.window("weekly", 0, 2000, "2026-12-07T11:30:00Z"),
                support.window("monthly", 0, 10000, "2026-12-07T11:45:00Z"),
            ]
        )
        decision = self.decide(429, usage=usage)
        self.assertIs(decision.kind, DecisionKind.QUOTA_EXHAUSTED)
        self.assertIsNone(decision.retry_at)
        self.assertTrue(decision.requires_manual_check)

    def test_transient_upstream(self) -> None:
        for status in (500, 502, 503, 599):
            with self.subTest(status=status):
                decision = self.decide(status)
                self.assertIs(decision.kind, DecisionKind.TRANSIENT)
                self.assertIsNone(decision.retry_at)
                self.assertFalse(decision.requires_manual_check)
                self.assertEqual(decision.reason, f"status:{status}")

    def test_http_date_weekday_must_match_calendar(self) -> None:
        # 2026-12-07 is a Monday; other spellings/calendar-invalid dates are
        # untrusted and must fall back to bounded backoff + manual review.
        for value in (
            "Tue, 07 Dec 2026 13:00:00 GMT",
            "Xyz, 07 Dec 2026 13:00:00 GMT",
            "Mon, 32 Dec 2026 13:00:00 GMT",
            "Mon, 31 Feb 2026 13:00:00 GMT",
        ):
            with self.subTest(value=value):
                decision = self.decide(429, {"retry-after": value})
                self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
                self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
                self.assertTrue(decision.requires_manual_check)

    def test_valid_weekday_http_date_is_trusted(self) -> None:
        decision = self.decide(429, {"retry-after": "Mon, 07 Dec 2026 13:00:00 GMT"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(hours=1))
        self.assertFalse(decision.requires_manual_check)

    def test_http_date_literal_year_is_not_expanded(self) -> None:
        # Literal year 0026 is expired; email-style parsing would expand it to
        # 2026 and wrongly trust it as a future reset.
        decision = self.decide(429, {"retry-after": "Mon, 07 Dec 0026 13:00:00 GMT"})
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, NOW + timedelta(seconds=60))
        self.assertTrue(decision.requires_manual_check)

    def test_boundary_clock_backoff_overflow_is_unscheduled_manual(self) -> None:
        max_now = datetime.max.replace(tzinfo=timezone.utc)
        for headers in ({}, {"retry-after": "60"}):
            with self.subTest(headers=headers):
                decision = classify(429, headers, None, max_now, QuotaPolicy())
                self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
                self.assertIsNone(decision.retry_at)
                self.assertTrue(decision.requires_manual_check)
                self.assertEqual(decision.reason, "rate_limited_no_reset")

    def test_numeric_zero_retry_now_is_representable_at_boundary(self) -> None:
        max_now = datetime.max.replace(tzinfo=timezone.utc)
        decision = classify(429, {"retry-after": "0"}, None, max_now, QuotaPolicy())
        self.assertIs(decision.kind, DecisionKind.RATE_LIMITED)
        self.assertEqual(decision.retry_at, max_now)
        self.assertFalse(decision.requires_manual_check)

    def test_timeout_is_unknown_and_manual(self) -> None:
        decision = self.decide(None)
        self.assertIs(decision.kind, DecisionKind.UNKNOWN)
        self.assertTrue(decision.requires_manual_check)
        self.assertIsNone(decision.retry_at)
        self.assertEqual(decision.reason, "POSSIBLY_BILLED_TIMEOUT")

    def test_unknown_status_is_unknown_and_manual(self) -> None:
        decision = self.decide(418)
        self.assertIs(decision.kind, DecisionKind.UNKNOWN)
        self.assertTrue(decision.requires_manual_check)
        self.assertEqual(decision.reason, "status:418")

    def test_other_success_status_is_unknown(self) -> None:
        decision = self.decide(201, usage=support.usage_snapshot())
        self.assertIs(decision.kind, DecisionKind.UNKNOWN)
        self.assertTrue(decision.requires_manual_check)

    def test_success_requires_usage_by_default(self) -> None:
        decision = self.decide(200)
        self.assertIs(decision.kind, DecisionKind.UNKNOWN)
        self.assertEqual(decision.reason, "usage.missing")
        self.assertTrue(decision.requires_manual_check)

    def test_success_with_usage_is_ok(self) -> None:
        decision = self.decide(200, usage=support.usage_snapshot())
        self.assertIs(decision.kind, DecisionKind.OK)
        self.assertIsNone(decision.retry_at)
        self.assertEqual(decision.reason, "ok")

    def test_success_without_usage_stays_unknown_even_if_policy_disables_it(self) -> None:
        for policy in (QuotaPolicy(), QuotaPolicy(success_requires_usage=False)):
            with self.subTest(success_requires_usage=policy.success_requires_usage):
                decision = self.decide(200, policy=policy)
                self.assertIs(decision.kind, DecisionKind.UNKNOWN)
                self.assertEqual(decision.reason, "usage.missing")
                self.assertTrue(decision.requires_manual_check)

    def test_invalid_classify_inputs_are_rejected(self) -> None:
        policy = QuotaPolicy()
        cases = (
            (99, {}, None, NOW, policy, "classify.status"),
            (
                200, {}, support.usage_snapshot(), NOW.replace(tzinfo=None), policy,
                "classify.now:naive",
            ),
            (200, "headers", None, NOW, policy, "classify.headers"),
            (200, {}, "usage", NOW, policy, "classify.usage"),
            (200, {}, None, NOW, "policy", "classify.policy"),
            (
                429, {"Retry-After": "1", "retry-after": "2"}, None, NOW, policy,
                "classify.headers:duplicate",
            ),
        )
        for status, headers, usage, now, quota_policy, detail in cases:
            with self.subTest(detail=detail):
                with self.assertRaises(ConfigInvalid) as caught:
                    classify(status, headers, usage, now, quota_policy)  # type: ignore[arg-type]
                self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
                self.assertEqual(caught.exception.detail, detail)

    def test_classify_clock_with_out_of_range_utc_offset_is_stable(self) -> None:
        moment = NOW.replace(tzinfo=support.OutOfRangeTimezone())
        with self.assertRaises(ConfigInvalid) as caught:
            classify(429, {}, None, moment, QuotaPolicy())
        self.assertEqual(caught.exception.detail, "classify.now:range")

    def test_decision_is_frozen(self) -> None:
        decision = self.decide(200, usage=support.usage_snapshot())
        with self.assertRaises(Exception):
            decision.kind = DecisionKind.AUTH_BLOCKED  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main()
