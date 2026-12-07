"""Broker policy tests: narrow origins, routes, models and hard limits."""

from __future__ import annotations

import unittest

from agent_loop.broker import (
    ALLOWED_METHODS,
    BrokerPolicy,
    BrokerReason,
    Refused,
    RouteRule,
    caller_origin,
    canonical_origin,
)
from tests.a04.support import make_policy


def _reason(callable_, *args: object, **kwargs: object) -> BrokerReason:
    try:
        callable_(*args, **kwargs)
    except Refused as exc:
        return exc.reason
    raise AssertionError("expected a Refused")


class ValidPolicyTests(unittest.TestCase):
    def test_valid_policy_passes(self) -> None:
        policy = make_policy()
        policy.validate()

    def test_policy_is_frozen(self) -> None:
        import dataclasses

        policy = make_policy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.max_request_bytes = 1  # type: ignore[misc]

    def test_allowed_methods_are_get_and_post(self) -> None:
        self.assertEqual(ALLOWED_METHODS, frozenset({"GET", "POST"}))


class OriginTests(unittest.TestCase):
    def test_http_origin_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"http://provider.invalid"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.HTTPS_REQUIRED)

    def test_wildcard_origin_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"https://*.provider.invalid"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_origin_with_path_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"https://provider.invalid/v1"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_trailing_slash_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"https://provider.invalid/"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_userinfo_rejected(self) -> None:
        scheme, userinfo, host = "https://", "user:credential", "@provider.invalid"
        policy = make_policy(allowed_origins=frozenset({scheme + userinfo + host}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_uppercase_host_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"https://Provider.Invalid"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_empty_origin_allowlist_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset())
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_ipv6_origin_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({"https://[::1]:8443"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_canonical_origin_accepts_explicit_port(self) -> None:
        self.assertEqual(
            canonical_origin("https://provider.invalid:8443"),
            "https://provider.invalid:8443",
        )
        self.assertEqual(
            canonical_origin("https://provider.invalid"), "https://provider.invalid"
        )

    def test_canonical_origin_rejects_plain_http(self) -> None:
        self.assertEqual(
            _reason(canonical_origin, "http://provider.invalid"), BrokerReason.HTTPS_REQUIRED
        )


class ModelTests(unittest.TestCase):
    def test_empty_model_allowlist_rejected(self) -> None:
        policy = make_policy(model_allowlist=frozenset())
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_wildcard_model_rejected(self) -> None:
        policy = make_policy(model_allowlist=frozenset({"*"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_malformed_model_rejected(self) -> None:
        policy = make_policy(model_allowlist=frozenset({"bad model!"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)


class RouteTests(unittest.TestCase):
    def test_empty_route_allowlist_rejected(self) -> None:
        policy = make_policy(allowed_routes=())
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_relay_route_rejected(self) -> None:
        for pattern in ("/*", "/**", "/*/*", "/v1/*/*/*"):
            with self.subTest(pattern=pattern):
                policy = make_policy(allowed_routes=(RouteRule("POST", pattern),))
                self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_route_with_query_rejected(self) -> None:
        policy = make_policy(allowed_routes=(RouteRule("POST", "/v1/x?y=1"),))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_bad_route_method_rejected(self) -> None:
        policy = make_policy(allowed_routes=(RouteRule("DELETE", "/v1/models"),))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_duplicate_route_rejected(self) -> None:
        policy = make_policy(
            allowed_routes=(
                RouteRule("GET", "/v1/models"),
                RouteRule("GET", "/v1/models"),
            )
        )
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_single_segment_wildcard_matches(self) -> None:
        rule = RouteRule("GET", "/v1/tasks/*/status")
        self.assertTrue(rule.matches("GET", "/v1/tasks/42/status"))
        self.assertFalse(rule.matches("GET", "/v1/tasks/42/extra/status"))
        self.assertFalse(rule.matches("POST", "/v1/tasks/42/status"))

    def test_exact_route_matching(self) -> None:
        rule = RouteRule("POST", "/v1/chat/completions")
        self.assertTrue(rule.matches("POST", "/v1/chat/completions"))
        self.assertFalse(rule.matches("POST", "/v1/chat/completions/extra"))
        self.assertFalse(rule.matches("GET", "/v1/chat/completions"))

    def test_wildcard_does_not_cross_segments(self) -> None:
        rule = RouteRule("GET", "/v1/models/*")
        self.assertTrue(rule.matches("GET", "/v1/models/a04"))
        self.assertFalse(rule.matches("GET", "/v1/models/a/b"))


class RouteGrammarTests(unittest.TestCase):
    """Route patterns share the single strict path grammar."""

    def test_encoded_separator_in_route_rejected(self) -> None:
        for pattern in ("/v1/chat%2Fcompletions", "/v1/..%2fsecrets", "/v1/%2e%2e/x"):
            with self.subTest(pattern=pattern):
                policy = make_policy(allowed_routes=(RouteRule("POST", pattern),))
                self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_dot_segment_in_route_rejected(self) -> None:
        policy = make_policy(allowed_routes=(RouteRule("POST", "/v1/../secrets"),))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_non_ascii_route_rejected(self) -> None:
        policy = make_policy(allowed_routes=(RouteRule("POST", "/v1/селёдка"),))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_trailing_slash_route_rejected(self) -> None:
        policy = make_policy(allowed_routes=(RouteRule("POST", "/v1/chat/"),))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)


class CallerOriginTests(unittest.TestCase):
    """Caller origins fail with caller-facing reasons, never POLICY_INVALID."""

    def test_valid_https_origin_passes(self) -> None:
        self.assertEqual(caller_origin("https://provider.invalid"), "https://provider.invalid")
        self.assertEqual(
            caller_origin("https://provider.invalid:8443"), "https://provider.invalid:8443"
        )

    def test_http_origin_rejected_as_caller_violation(self) -> None:
        self.assertEqual(
            _reason(caller_origin, "http://provider.invalid"), BrokerReason.HTTPS_REQUIRED
        )

    def test_wildcard_origin_is_not_policy_invalid(self) -> None:
        self.assertEqual(
            _reason(caller_origin, "https://*.provider.invalid"),
            BrokerReason.ORIGIN_NOT_ALLOWED,
        )

    def test_origin_with_path_is_a_caller_violation(self) -> None:
        self.assertEqual(
            _reason(caller_origin, "https://provider.invalid/v1"),
            BrokerReason.ORIGIN_NOT_ALLOWED,
        )

    def test_non_canonical_origin_is_a_caller_violation(self) -> None:
        self.assertEqual(
            _reason(caller_origin, "https://Provider.Invalid"),
            BrokerReason.ORIGIN_NOT_ALLOWED,
        )

    def test_origin_never_raises_policy_invalid(self) -> None:
        userinfo_origin = "https://user:" + "credential" + "@provider.invalid"
        for origin in (
            "",
            "not-a-url",
            "ftp://provider.invalid",
            userinfo_origin,
            "https://[::1]:8443",
            "https://provider.invalid?x=1",
        ):
            with self.subTest(origin=origin):
                reason = _reason(caller_origin, origin)
                self.assertNotEqual(reason, BrokerReason.POLICY_INVALID)
                self.assertIn(
                    reason,
                    {BrokerReason.ORIGIN_NOT_ALLOWED, BrokerReason.HTTPS_REQUIRED},
                )


class LimitTests(unittest.TestCase):
    def test_oversized_limits_rejected(self) -> None:
        cases = {
            "max_requests_per_capability": 10**6,
            "max_request_bytes": 64 << 20,
            "max_response_bytes": 512 << 20,
            "request_timeout_s": 10**4,
            "max_capability_ttl_s": 10**6,
        }
        for name, value in cases.items():
            with self.subTest(limit=name):
                policy = make_policy(**{name: value})
                self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_zero_limits_rejected(self) -> None:
        for name in (
            "max_requests_per_capability",
            "max_request_bytes",
            "max_response_bytes",
            "request_timeout_s",
        ):
            with self.subTest(limit=name):
                policy = make_policy(**{name: 0})
                self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_boolean_limit_rejected(self) -> None:
        policy = make_policy(max_request_bytes=True)
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_redirects_must_stay_disabled(self) -> None:
        policy = make_policy(allow_redirects=True)
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_tls_verification_must_stay_enabled(self) -> None:
        policy = make_policy(tls_verify=False)
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_policy_requires_frozensets(self) -> None:
        policy = make_policy(allowed_origins={"https://provider.invalid"})
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_route_lookup_helpers(self) -> None:
        policy = make_policy()
        self.assertIsNotNone(policy.route_for("POST", "/v1/chat/completions"))
        self.assertIsNone(policy.route_for("DELETE", "/v1/chat/completions"))
        self.assertTrue(policy.method_allowed_for_path("/v1/models"))
        self.assertFalse(policy.method_allowed_for_path("/v2/models"))


class AllowlistTypeSafetyTests(unittest.TestCase):
    """Allowlist members are strings and model ids are whole-string matches."""

    def test_model_with_terminal_newline_rejected(self) -> None:
        policy = make_policy(model_allowlist=frozenset({"a04-model\n"}))
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_non_string_model_member_rejected_without_stringification(self) -> None:
        policy = make_policy(model_allowlist=frozenset({7}))  # type: ignore[arg-type]
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_non_string_origin_member_rejected(self) -> None:
        policy = make_policy(allowed_origins=frozenset({7}))  # type: ignore[arg-type]
        self.assertEqual(_reason(policy.validate), BrokerReason.POLICY_INVALID)

    def test_valid_model_still_matches(self) -> None:
        policy = make_policy(model_allowlist=frozenset({"a04-model"}))
        policy.validate()
        self.assertIn("a04-model", policy.model_allowlist)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
