"""Pin schema, allowlist and limit tests (A01 brief: test_config.py)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from agent_loop.providers.opencode_go import (
    MAX_MODELS,
    MAX_PIN_BYTES,
    ConfigInvalid,
    LiveExecutionBlocked,
    ModelNotAllowed,
    PinStatus,
    ProviderPin,
    ReasonCode,
    default_pin_path,
    load_default_pin,
    load_pin,
    parse_pin_json,
)

from . import support


class ProviderPinTests(unittest.TestCase):
    def assert_config_invalid(self, mapping: dict[str, object], detail_fragment: str | None = None) -> None:
        with self.assertRaises(ConfigInvalid) as caught:
            ProviderPin.from_mapping(mapping)
        self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)
        if detail_fragment is not None:
            self.assertIn(detail_fragment, caught.exception.detail)

    def test_valid_mapping_builds_verified_pin(self) -> None:
        pin = support.verified_pin()
        self.assertIs(pin.status, PinStatus.VERIFIED)
        self.assertTrue(pin.is_verified)
        self.assertEqual(pin.cli_version, support.SYNTHETIC_CLI_VERSION)
        self.assertEqual(pin.cli_sha256, support.SYNTHETIC_SHA256)
        self.assertEqual(pin.model_allowlist, (support.MODEL,))
        self.assertEqual(pin.allowed_origins, (support.ORIGIN,))
        self.assertEqual(pin.primary_origin, support.ORIGIN)
        self.assertIsNone(pin.require_verified())
        self.assertEqual(pin.require_model(support.MODEL), support.MODEL)
        self.assertIsNone(pin.reason)

    def test_unverified_pin_blocks_live_execution(self) -> None:
        pin = support.unverified_pin()
        self.assertIs(pin.status, PinStatus.UNVERIFIED)
        with self.assertRaises(LiveExecutionBlocked) as caught:
            pin.require_verified()
        self.assertIs(caught.exception.reason, ReasonCode.PIN_UNVERIFIED)

    def test_unverified_pin_requires_blocking_reason(self) -> None:
        self.assert_config_invalid(support.pin_mapping(status="UNVERIFIED", cli_version=None, cli_sha256=None))

    def test_unverified_pin_rejects_version(self) -> None:
        self.assert_config_invalid(
            support.pin_mapping(
                status="UNVERIFIED",
                reason="blocked",
                cli_version=support.SYNTHETIC_CLI_VERSION,
                cli_sha256=None,
            )
        )

    def test_unverified_pin_rejects_sha(self) -> None:
        self.assert_config_invalid(
            support.pin_mapping(
                status="UNVERIFIED",
                reason="blocked",
                cli_version=None,
                cli_sha256=support.SYNTHETIC_SHA256,
            )
        )

    def test_verified_pin_rejects_reason(self) -> None:
        self.assert_config_invalid(support.pin_mapping(reason="should not be here"))

    def test_verified_pin_requires_version_and_sha(self) -> None:
        self.assert_config_invalid(support.pin_mapping(cli_version=None))
        self.assert_config_invalid(support.pin_mapping(cli_sha256=None))

    def test_rejects_duplicate_keys_from_pairs(self) -> None:
        pairs = list(support.pin_mapping().items())
        pairs.append(("status", "VERIFIED"))
        with self.assertRaises(ConfigInvalid) as caught:
            ProviderPin.from_mapping(pairs)
        self.assertIn("duplicate", caught.exception.detail)

    def test_rejects_duplicate_keys_in_json(self) -> None:
        text = json.dumps(support.pin_mapping())
        needle = '"cli_version": ' + json.dumps(support.SYNTHETIC_CLI_VERSION)
        self.assertIn(needle, text)
        duplicated = text.replace(needle, needle + ", " + needle)
        with self.assertRaises(ConfigInvalid) as caught:
            parse_pin_json(duplicated)
        self.assertIn("duplicate", caught.exception.detail)

    def test_rejects_unknown_key(self) -> None:
        mapping = support.pin_mapping()
        mapping["api_key"] = support.CANARY_API_KEY
        self.assert_config_invalid(mapping, "unknown_key")

    def test_rejects_missing_key(self) -> None:
        mapping = support.pin_mapping()
        del mapping["cli_source"]
        self.assert_config_invalid(mapping, "missing_key")

    def test_rejects_invalid_sha_values(self) -> None:
        for bad in ("0" * 63, "0" * 65, "g" * 64, "ABC", "A" * 64, 123, True, ""):
            with self.subTest(bad=bad):
                self.assert_config_invalid(support.pin_mapping(cli_sha256=bad))

    def test_rejects_empty_or_malformed_model_allowlist(self) -> None:
        for bad in ([], "opencode-go/mock-model", ["mock-model"], ["opencode-go/"], ["opencode-go/a b"], 42):
            with self.subTest(bad=bad):
                self.assert_config_invalid(support.pin_mapping(model_allowlist=bad))

    def test_rejects_duplicate_and_oversized_model_allowlist(self) -> None:
        self.assert_config_invalid(support.pin_mapping(model_allowlist=[support.MODEL, support.MODEL]))
        too_many = [f"opencode-go/model-{index}" for index in range(MAX_MODELS + 1)]
        self.assert_config_invalid(support.pin_mapping(model_allowlist=too_many))
        self.assert_config_invalid(support.pin_mapping(model_allowlist={support.MODEL: 1}))
        self.assert_config_invalid(support.pin_mapping(allowed_origins={support.ORIGIN: 1}))

    def test_model_allowlist_shape_accepts_multiple_entries(self) -> None:
        pin = support.verified_pin(model_allowlist=[support.MODEL, support.OTHER_MODEL])
        self.assertEqual(pin.model_allowlist, (support.MODEL, support.OTHER_MODEL))

    def test_rejects_non_https_cli_source(self) -> None:
        for bad in (
            "http://example.invalid/releases",
            "file:///tmp/opencode",
            "https://user:pass@example.invalid/x",
            "https://example.invalid/x#fragment",
            "https:///missing-host",
            "example.invalid/x",
        ):
            with self.subTest(bad=bad):
                self.assert_config_invalid(support.pin_mapping(cli_source=bad))

    def test_rejects_bad_origins(self) -> None:
        for bad in (
            ["http://broker.test.invalid"],
            ["https://broker.test.invalid/path"],
            ["https://broker.test.invalid/"],
            ["https://broker.test.invalid:0"],
            ["https://broker.test.invalid:70000"],
            ["https://-bad.test.invalid"],
            ["https://broker.test.invalid", "https://broker.test.invalid"],
            [],
            "https://broker.test.invalid",
            [42],
        ):
            with self.subTest(bad=bad):
                self.assert_config_invalid(support.pin_mapping(allowed_origins=bad))

    def test_origin_with_port_is_accepted(self) -> None:
        pin = support.verified_pin(allowed_origins=["https://broker.test.invalid:8443"])
        self.assertEqual(pin.allowed_origins, ("https://broker.test.invalid:8443",))

    def test_rejects_non_ascii_and_non_canonical_ports(self) -> None:
        for origin in (
            "https://broker.test.invalid:\u0664\u0664\u0663",  # Arabic-Indic digits
            "https://broker.test.invalid:\u00b2",  # superscript two (isdigit, not int)
            "https://broker.test.invalid:0443",
            "https://broker.test.invalid:",
            "https://broker.test.invalid:abc",
        ):
            with self.subTest(origin=origin):
                self.assert_config_invalid(support.pin_mapping(allowed_origins=[origin]))

    def test_rejects_invalid_cli_source_ports(self) -> None:
        for source in (
            "https://example.invalid:0/releases",
            "https://example.invalid:70000/releases",
            "https://example.invalid:/releases",
            "https://example.invalid:\u0664\u0664\u0663/releases",
            "https://example.invalid:0443/releases",
        ):
            with self.subTest(source=source):
                self.assert_config_invalid(support.pin_mapping(cli_source=source))

    def test_huge_numeric_timeouts_are_config_errors(self) -> None:
        for overrides in (
            {"connect_timeout_s": 10**400},
            {"max_total_s": 10**400},
        ):
            with self.subTest(overrides=overrides):
                self.assert_config_invalid(support.pin_mapping(**overrides))

    def test_rejects_out_of_range_numbers(self) -> None:
        cases: list[dict[str, object]] = [
            {"connect_timeout_s": 0.05},
            {"connect_timeout_s": 60.5},
            {"connect_timeout_s": True},
            {"connect_timeout_s": "5"},
            {"connect_timeout_s": float("nan")},
            {"connect_timeout_s": float("inf")},
            {"max_total_s": 0.5},
            {"max_total_s": 4000.0},
            {"connect_timeout_s": 40.0, "max_total_s": 30.0},
            {"max_request_bytes": 0},
            {"max_request_bytes": 4 * 1024 * 1024 + 1},
            {"max_request_bytes": True},
            {"max_request_bytes": 1.5},
            {"max_response_bytes": 0},
            {"max_response_bytes": 16 * 1024 * 1024 + 1},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                self.assert_config_invalid(support.pin_mapping(**overrides))

    def test_accepts_boundary_limits(self) -> None:
        pin = support.verified_pin(
            connect_timeout_s=0.1,
            max_total_s=1.0,
            max_request_bytes=1,
            max_response_bytes=1,
        )
        self.assertEqual(pin.connect_timeout_s, 0.1)
        self.assertEqual(pin.max_total_s, 1.0)
        self.assertEqual(pin.max_request_bytes, 1)

    def test_rejects_unknown_status(self) -> None:
        for bad in ("PENDING", "verified", "", None, 1):
            with self.subTest(bad=bad):
                self.assert_config_invalid(support.pin_mapping(status=bad))

    def test_rejects_require_model_miss(self) -> None:
        pin = support.verified_pin()
        with self.assertRaises(ModelNotAllowed) as caught:
            pin.require_model(support.OTHER_MODEL)
        self.assertIs(caught.exception.reason, ReasonCode.MODEL_NOT_ALLOWED)
        with self.assertRaises(ModelNotAllowed):
            pin.require_model("mock-model")

    def test_direct_constructor_is_validated(self) -> None:
        with self.assertRaises(ConfigInvalid):
            ProviderPin(
                status="PENDING",
                reason=None,
                cli_version=None,
                cli_sha256=None,
                cli_source="https://example.invalid/releases",
                model_allowlist=(support.MODEL,),
                allowed_origins=(support.ORIGIN,),
                connect_timeout_s=5.0,
                max_total_s=30.0,
                max_request_bytes=1024,
                max_response_bytes=1024,
            )

    def test_to_mapping_round_trip(self) -> None:
        pin = support.verified_pin()
        self.assertEqual(ProviderPin.from_mapping(pin.to_mapping()), pin)

    def test_from_mapping_rejects_non_pairs(self) -> None:
        for bad in ([1, 2], "text", 42, [("status", "VERIFIED")]):
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigInvalid):
                    ProviderPin.from_mapping(bad)  # type: ignore[arg-type]


class PinFileTests(unittest.TestCase):
    def test_packaged_pin_is_unverified_and_honest(self) -> None:
        pin = load_default_pin()
        self.assertIs(pin.status, PinStatus.UNVERIFIED)
        self.assertIsNone(pin.cli_version)
        self.assertIsNone(pin.cli_sha256)
        self.assertIsNotNone(pin.reason)
        self.assertGreater(len(pin.reason or ""), 0)
        self.assertTrue(pin.allowed_origins[0].startswith("https://"))
        with self.assertRaises(LiveExecutionBlocked):
            pin.require_verified()

    def test_packaged_pin_path_exists(self) -> None:
        self.assertTrue(default_pin_path().is_file())

    def test_load_pin_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ConfigInvalid) as caught:
                load_pin(pathlib.Path(tmp) / "absent.json")
        self.assertIs(caught.exception.reason, ReasonCode.CONFIG_INVALID)

    def test_load_pin_rejects_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "PIN.json"
            text = json.dumps(support.pin_mapping())
            needle = '"cli_source": "https://example.invalid/opencode/releases"'
            path.write_text(text.replace(needle, needle + ", " + needle), encoding="utf-8")
            with self.assertRaises(ConfigInvalid) as caught:
                load_pin(path)
        self.assertIn("duplicate", caught.exception.detail)

    def test_load_pin_rejects_non_object_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "PIN.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ConfigInvalid):
                load_pin(path)

    def test_load_pin_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "PIN.json"
            path.write_bytes(b"a" * (MAX_PIN_BYTES + 1))
            with self.assertRaises(ConfigInvalid) as caught:
                load_pin(path)
        self.assertIn("too_large", caught.exception.detail)

    def test_load_pin_reads_valid_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "PIN.json"
            path.write_text(json.dumps(support.pin_mapping()), encoding="utf-8")
            pin = load_pin(path)
        self.assertEqual(pin, support.verified_pin())


if __name__ == "__main__":
    unittest.main()
