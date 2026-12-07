"""A02 schema tests: frozen contract loading, verification and validation."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from agent_loop.intake.errors import IntakeError, IntakeReason
from agent_loop.intake.schemas import (
    SUPPORTED_SCHEMA_VERSION,
    contract_dir_default,
    load_contract_schemas,
    validate_state,
    validate_task,
    validate_verdict,
    verify_contract_integrity,
)
from agent_loop.intake.strictjson import sha256_hex

from .helpers import contract_fixture_json, expect_reason, make_task


def _rewrite_checksum(directory: Path, name: str) -> None:
    checksums = directory / "SHA256SUMS"
    digest = sha256_hex((directory / name).read_bytes())
    lines: list[str] = []
    for line in checksums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        _, _, existing_name = line.partition("  ")
        lines.append(f"{digest}  {name}" if existing_name == name else line)
    checksums.write_text("\n".join(lines) + "\n", encoding="utf-8")


class ContractFixtureTest(unittest.TestCase):
    def test_task_fixture_valid(self) -> None:
        validate_task(contract_fixture_json("task.valid.json"))

    def test_state_fixture_valid(self) -> None:
        validate_state(contract_fixture_json("state.valid.json"))

    def test_verdict_fixture_valid(self) -> None:
        validate_verdict(contract_fixture_json("verdict.valid.json"))

    def test_task_invalid_fixture_rejected(self) -> None:
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(contract_fixture_json("task.invalid.json"))

    def test_verdict_invalid_fixture_rejected(self) -> None:
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_verdict(contract_fixture_json("verdict.invalid.json"))

    def test_helpers_task_is_schema_valid(self) -> None:
        validate_task(make_task())
        validate_task(make_task(from_sha=None))


class TaskRejectTest(unittest.TestCase):
    def _task(self, mutate) -> dict:
        task = make_task()
        mutate(task)
        return task

    def test_unknown_schema_version(self) -> None:
        task = self._task(lambda item: item.update(schema_version="2.0.0"))
        with expect_reason(IntakeReason.SCHEMA_UNKNOWN_VERSION):
            validate_task(task)

    def test_missing_schema_version(self) -> None:
        task = self._task(lambda item: item.pop("schema_version"))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_non_string_schema_version(self) -> None:
        task = self._task(lambda item: item.update(schema_version=1))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_extra_property(self) -> None:
        task = self._task(lambda item: item.update(allow_merge=True))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_malformed_compare_url(self) -> None:
        task = self._task(lambda item: item["upstream"].update(compare_url="not a uri"))
        error = None
        try:
            validate_task(task)
        except Exception as exc:  # noqa: BLE001 - assert reason and location
            error = exc
        self.assertIsNotNone(error)
        self.assertEqual(error.reason, IntakeReason.SCHEMA_INVALID)
        self.assertIn("compare_url", error.detail)

    def test_relative_compare_url_rejected(self) -> None:
        task = self._task(lambda item: item["upstream"].update(compare_url="/relative/path"))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_bad_repository_pattern(self) -> None:
        task = self._task(lambda item: item.update(repository="Example"))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_upstream_source_without_upstream(self) -> None:
        def mutate(task: dict) -> None:
            task.pop("upstream")

        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(self._task(mutate))

    def test_upstream_type_without_upstream(self) -> None:
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(make_task(source="maintainer", include_upstream=False))

    def test_uppercase_sha_rejected(self) -> None:
        task = self._task(lambda item: item["upstream"].update(to_sha="B" * 40))
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_task(task)

    def test_non_object(self) -> None:
        for value in ([], "task", 1, None):
            with self.subTest(value=value):
                with expect_reason(IntakeReason.SCHEMA_INVALID):
                    validate_task(value)

    def test_maintainer_task_without_upstream_valid(self) -> None:
        validate_task(
            make_task(
                source="maintainer",
                task_type="feature",
                include_upstream=False,
                task_id=make_task()["task_id"],
            )
        )


class StateRejectTest(unittest.TestCase):
    def test_bad_datetime_format(self) -> None:
        state = contract_fixture_json("state.valid.json")
        state["lease_until"] = "2026-13-07T10:00:00Z"
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_state(state)

    def test_naive_datetime_rejected(self) -> None:
        state = contract_fixture_json("state.valid.json")
        state["next_eligible_at"] = "2026-12-07T09:00:00"
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_state(state)

    def test_bad_state_value(self) -> None:
        state = contract_fixture_json("state.valid.json")
        state["state"] = "UNKNOWN"
        with expect_reason(IntakeReason.SCHEMA_INVALID):
            validate_state(state)

    def test_unknown_version(self) -> None:
        state = contract_fixture_json("state.valid.json")
        state["schema_version"] = "1.1.0"
        with expect_reason(IntakeReason.SCHEMA_UNKNOWN_VERSION):
            validate_state(state)


class UriFormatTest(unittest.TestCase):
    """A02-12: RFC 3986 components are validated, not just ``urlsplit`` success."""

    def _task_with_url(self, url: str) -> dict:
        task = make_task()
        task["upstream"]["compare_url"] = url
        return task

    def test_valid_uris_accepted(self) -> None:
        for url in (
            contract_fixture_json("task.valid.json")["upstream"]["compare_url"],
            "https://example.com/a?b=1#c",
            "https://example.com:443/path",
            "ssh://git@example.com:22/x",
            "urn:isbn:0451450523",
            "mailto:user@example.com",
            "https://127.0.0.1:8080/x",
            "https://[2001:db8::1]/x",
            "https://example.com/%7Euser",
        ):
            with self.subTest(url=url):
                validate_task(self._task_with_url(url))

    def test_malformed_uris_rejected(self) -> None:
        for url in (
            "https://example.com:99999/x",
            "https://example.com:abc/x",
            "https://example.com:/x",
            "https://example.com/<x>",
            "https://example.com/|",
            "https://example.com/%zz",
            "https://example.com/%2",
            "https://example.com/a b",
            "https://example.com/a\\b",
            "https://[zz]/x",
            "https://[2001:db8::1/x",
            "https:///path",
            "//example.com/x",
            "not a uri",
            "/relative/path",
            "https://example.com/\u5408\u6210",
            "https://exa<ml>.com/x",
            "https://example.com/x#frag ment",
        ):
            with self.subTest(url=url):
                with expect_reason(IntakeReason.SCHEMA_INVALID):
                    validate_task(self._task_with_url(url))


class DiagnosticCanaryTest(unittest.TestCase):
    """A02-13: diagnostics never interpolate untrusted values."""

    def test_unknown_version_canary_not_interpolated(self) -> None:
        canary = "CANARY-9a2e11d4"
        task = make_task()
        task["schema_version"] = canary
        error = None
        try:
            validate_task(task)
        except IntakeError as exc:
            error = exc
        self.assertIsNotNone(error)
        self.assertIs(error.reason, IntakeReason.SCHEMA_UNKNOWN_VERSION)
        self.assertNotIn(canary, str(error))
        self.assertNotIn(canary, repr(error))
        self.assertNotIn(canary, error.detail)
        self.assertNotIn(canary, str(error.as_dict()))

    def test_rejected_value_canary_not_interpolated(self) -> None:
        canary = "CANARY-5c7d0e18"
        task = make_task()
        task["upstream"]["compare_url"] = f"https://example.com/<{canary}>"
        error = None
        try:
            validate_task(task)
        except IntakeError as exc:
            error = exc
        self.assertIsNotNone(error)
        self.assertIs(error.reason, IntakeReason.SCHEMA_INVALID)
        self.assertNotIn(canary, str(error))
        self.assertNotIn(canary, repr(error))
        self.assertNotIn(canary, error.detail)


class ContractLoadingTest(unittest.TestCase):
    def test_default_directory_is_pinned_snapshot(self) -> None:
        directory = contract_dir_default()
        self.assertTrue((directory / "task.schema.json").is_file())
        self.assertTrue((directory / "SHA256SUMS").is_file())

    def test_integrity_verifies_three_schemas(self) -> None:
        self.assertEqual(
            verify_contract_integrity(),
            ("task.schema.json", "state.schema.json", "verdict.schema.json"),
        )

    def test_loaded_schemas_report_supported_version(self) -> None:
        schemas = load_contract_schemas()
        self.assertEqual(schemas.task["properties"]["schema_version"]["const"], SUPPORTED_SCHEMA_VERSION)
        self.assertIs(schemas.schema_for("verdict"), schemas.verdict)

    def test_missing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with expect_reason(IntakeReason.SCHEMA_UNAVAILABLE):
                load_contract_schemas(Path(temporary) / "absent")

    def test_missing_checksums(self) -> None:
        with _copied_contracts() as directory:
            (directory / "SHA256SUMS").unlink()
            with expect_reason(IntakeReason.SCHEMA_UNAVAILABLE):
                load_contract_schemas(directory)

    def test_missing_schema_file(self) -> None:
        with _copied_contracts() as directory:
            (directory / "verdict.schema.json").unlink()
            with expect_reason(IntakeReason.SCHEMA_UNAVAILABLE):
                load_contract_schemas(directory)

    def test_tampered_schema_detected(self) -> None:
        with _copied_contracts() as directory:
            path = directory / "state.schema.json"
            path.write_bytes(path.read_bytes() + b"\n")
            with expect_reason(IntakeReason.SCHEMA_INVALID):
                load_contract_schemas(directory)

    def test_unchecked_format_rejected(self) -> None:
        with _copied_contracts() as directory:
            path = directory / "task.schema.json"
            schema = json.loads(path.read_text(encoding="utf-8"))
            schema["properties"]["title"]["format"] = "synthetic-unknown-format"
            path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
            _rewrite_checksum(directory, "task.schema.json")
            error = None
            try:
                load_contract_schemas(directory)
            except Exception as exc:  # noqa: BLE001 - assert reason and detail
                error = exc
            self.assertIsNotNone(error)
            self.assertEqual(error.reason, IntakeReason.SCHEMA_INVALID)
            self.assertIn("format_unchecked", error.detail)


class _copied_contracts:
    """Context manager copying the frozen snapshot to a throwaway directory."""

    def __enter__(self) -> Path:
        self._temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self._temporary.name) / "v1"
        shutil.copytree(contract_dir_default(), self.directory)
        return self.directory

    def __exit__(self, *exc_info: object) -> None:
        self._temporary.cleanup()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class UriRawValidationTest(unittest.TestCase):
    """A02-12: the original URI string is validated before urlsplit."""

    def _check(self, value: str) -> bool:
        from agent_loop.intake.schemas import _check_uri

        return _check_uri(value)

    def test_control_and_whitespace_prefix_rejected(self) -> None:
        for value in (
            "\x00https://example.com/x",
            "\x01https://example.com/x",
            " https://example.com/x",
            "\thttps://example.com/x",
            "\nhttps://example.com/x",
            "https://example.com/x\n",
            "https://example.com/x\x00",
        ):
            with self.subTest(value=repr(value)):
                self.assertFalse(self._check(value))

    def test_unicode_digit_port_rejected(self) -> None:
        for value in (
            "https://example.com:\u0661\u0662\u0663/x",
            "https://example.com:１２/x",
            "https://example.com:1\u0662/x",
        ):
            with self.subTest(value=value):
                self.assertFalse(self._check(value))

    def test_ascii_port_still_accepted(self) -> None:
        self.assertTrue(self._check("https://example.com:443/x"))
        self.assertTrue(self._check("https://example.com:0/x"))
        self.assertTrue(self._check("https://example.com:65535/x"))

    def test_port_component_accepts_ascii_digits_only(self) -> None:
        from agent_loop.intake.schemas import _check_port

        for port in ("0", "80", "443", "65535"):
            with self.subTest(port=port):
                self.assertTrue(_check_port(port))
        for port in (
            "",
            "65536",
            "999999",
            "١٢٣",
            "１２",
            "-1",
            "+80",
            " 80",
            "80 ",
            "80a",
        ):
            with self.subTest(port=port):
                self.assertFalse(_check_port(port))

    def test_non_ascii_rejected(self) -> None:
        self.assertFalse(self._check("https://example.com/\u00e9"))
        self.assertFalse(self._check("https://例え.example.com/x"))


class ManifestIntegrityTest(unittest.TestCase):
    """A02-14: loaders read each schema once and reject ambiguous manifests."""

    def test_schemas_are_read_exactly_once(self) -> None:
        import pathlib
        from unittest import mock

        from agent_loop.intake import schemas as schemas_module

        real_read_bytes = pathlib.Path.read_bytes
        counts: dict[str, int] = {}

        def counting_read_bytes(self):  # noqa: ANN001, ANN202
            counts[self.name] = counts.get(self.name, 0) + 1
            return real_read_bytes(self)

        with mock.patch.object(pathlib.Path, "read_bytes", counting_read_bytes):
            schemas_module.load_contract_schemas()
        for name in schemas_module.SCHEMA_FILES.values():
            self.assertEqual(counts.get(name), 1, msg=name)

    def test_duplicate_manifest_entry_rejected(self) -> None:
        import pathlib
        import shutil
        import tempfile

        from agent_loop.intake import schemas as schemas_module

        source = schemas_module.contract_dir_default()
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            for name in list(schemas_module.SCHEMA_FILES.values()) + ["SHA256SUMS"]:
                shutil.copy2(source / name, target / name)
            manifest = (target / "SHA256SUMS").read_text(encoding="utf-8")
            first_line = manifest.splitlines()[0]
            (target / "SHA256SUMS").write_text(manifest + first_line + "\n", encoding="utf-8")
            with expect_reason(IntakeReason.SCHEMA_INVALID):
                schemas_module.verify_contract_integrity(target)
            with expect_reason(IntakeReason.SCHEMA_INVALID):
                schemas_module.load_contract_schemas(target)

    def test_duplicate_manifest_with_other_digest_rejected(self) -> None:
        import pathlib
        import shutil
        import tempfile

        from agent_loop.intake import schemas as schemas_module

        source = schemas_module.contract_dir_default()
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            for name in list(schemas_module.SCHEMA_FILES.values()) + ["SHA256SUMS"]:
                shutil.copy2(source / name, target / name)
            manifest = (target / "SHA256SUMS").read_text(encoding="utf-8")
            first_name = manifest.splitlines()[0].split()[-1]
            (target / "SHA256SUMS").write_text(
                manifest + f"{'0' * 64}  {first_name}\n", encoding="utf-8"
            )
            with expect_reason(IntakeReason.SCHEMA_INVALID):
                schemas_module.verify_contract_integrity(target)
