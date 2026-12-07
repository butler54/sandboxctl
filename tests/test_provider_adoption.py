"""Non-destructive adoption of pre-2.x gateway providers (#357).

A gateway provider created before the versioned identity-label scheme carries
no label, so reconciliation used to demand its deletion — which the gateway
refuses while running sandboxes pin it, blocking every new create. These
tests cover the replacement behavior:

* a pinned provider is never deleted or replaced;
* a pinned provider whose live identity matches the request is adopted
  (verified against the live gateway, recorded locally) and reused in place;
* a pinned provider that cannot be verified gets a new versioned identity for
  the new sandbox while the old sandboxes keep the old provider;
* unpinned providers keep the verified delete/recreate behavior;
* ``sandboxctl setup --adopt-providers`` records trust for matching providers
  and reports mismatches without deleting anything.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from sandboxctl import openshell as osh
from sandboxctl.config import CustomProviderConfig, OpencodeConfig, SandboxctlConfig
from sandboxctl.create import setup_providers
from sandboxctl.models import Profile, SandboxConfig
from sandboxctl.openshell import (
    _PROVIDER_IDENTITY_LABEL,
    ProviderIdentity,
    ProviderPinnedError,
    SandboxError,
    provider_create,
    verify_provider_identity,
    verify_provider_reuse,
)
from sandboxctl.provider_adoption import (
    AdoptionRecordError,
    adoption_context,
    attached_sandboxes,
    record,
    trusted_digest,
)
from sandboxctl.provider_profiles import custom_provider_profile


def _credential_for(service: str, account: str) -> str | None:
    """Keychain stub: only the custom provider's service has a key."""
    return "sk-test" if service == "sandboxctl-example-api-key" else None


def _provider_yaml(endpoints: list[dict]) -> str:
    return yaml.safe_dump({"id": "example", "endpoints": endpoints}, sort_keys=False)


_MATCHING_ENDPOINTS = [{"host": "api.example.com", "port": 443, "protocol": "rest"}]


def _custom_provider_identity(env_var: str = "EXAMPLE_KEY") -> ProviderIdentity:
    profile = custom_provider_profile("example", "Example", "https://api.example.com/v1", env_var)
    return osh.provider_identity_from_profile("example", (env_var,), profile)


def _existing_provider(identity: ProviderIdentity, *, labels: dict | None = None) -> dict:
    entry = {
        "name": "example",
        "type": identity.provider_type,
        "credential_keys": list(identity.credential_keys),
        "config_keys": [],
    }
    if labels is not None:
        entry["labels"] = labels
    return entry


def _cli_result(returncode: int = 0, stdout: str = "", stderr: str = "") -> MagicMock:
    return MagicMock(returncode=returncode, stdout=stdout, stderr=stderr)


class TestAdoptionStore:
    """The local trusted-identity record (#357)."""

    def test_record_and_lookup_roundtrip(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, None, "github", "digest-1", attached_sandboxes=["aicoe", "fw"])

        assert trusted_digest(config, None, "github") == "digest-1"
        assert attached_sandboxes(config, None, "github") == ["aicoe", "fw"]
        # Gateway-scoped: another gateway has no record yet.
        assert trusted_digest(config, "other-gw", "github") is None

    def test_records_are_scoped_per_gateway(self, tmp_path: Path) -> None:
        """Trust never bleeds across gateways (#357 review)."""
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, "gw-a", "github", "digest-a")
        record(config, "gw-b", "github", "digest-b")

        assert trusted_digest(config, "gw-a", "github") == "digest-a"
        assert trusted_digest(config, "gw-b", "github") == "digest-b"
        assert trusted_digest(config, "gw-c", "github") is None

    def test_active_gateway_resolves_to_its_real_name(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A None (active) gateway is keyed by its resolved name, not a shared bucket."""
        config = SandboxctlConfig(config_dir=tmp_path)
        monkeypatch.setenv("OPENSHELL_GATEWAY", "prod")
        record(config, None, "github", "digest-prod")

        # Resolves through the same key on read ...
        assert trusted_digest(config, None, "github") == "digest-prod"
        assert trusted_digest(config, "prod", "github") == "digest-prod"
        # ... and does not leak to any other gateway.
        assert trusted_digest(config, "staging", "github") is None
        monkeypatch.setenv("OPENSHELL_GATEWAY", "staging")
        assert trusted_digest(config, None, "github") is None

    def test_unresolvable_active_gateway_uses_collision_proof_sentinel(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without a resolvable active name, a dunder sentinel buckets the record."""
        config = SandboxctlConfig(config_dir=tmp_path)
        monkeypatch.delenv("OPENSHELL_GATEWAY", raising=False)
        monkeypatch.setattr("sandboxctl.gateways.active_gateway_name", lambda: None)
        record(config, None, "github", "digest-x")

        assert trusted_digest(config, "__active__", "github") == "digest-x"
        # The sentinel cannot collide with a real gateway name.
        assert trusted_digest(config, "real-gw", "github") is None

    def test_missing_record_reads_as_none(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        assert trusted_digest(config, None, "github") is None

    def test_damaged_store_fails_closed(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        (tmp_path / "provider_adoption.json").write_text("{not json")
        with pytest.raises(AdoptionRecordError, match="cannot be read"):
            trusted_digest(config, None, "github")

    def test_wrong_schema_fails_closed(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        (tmp_path / "provider_adoption.json").write_text(json.dumps({"version": 99, "gateways": {}}))
        with pytest.raises(AdoptionRecordError, match="unrecognized schema"):
            trusted_digest(config, None, "github")

    def test_writes_are_atomic_and_leave_no_temp_files(self, tmp_path: Path) -> None:
        """The store is swapped in atomically; no partial files remain behind."""
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, None, "github", "digest-1")
        record(config, None, "enmaas", "digest-2")

        leftovers = [p.name for p in tmp_path.iterdir() if p.name != "provider_adoption.json"]
        assert leftovers == []
        # The store itself always parses — never a torn write.
        payload = json.loads((tmp_path / "provider_adoption.json").read_text())
        assert payload["version"] == 1

    def test_unwritable_store_fails_closed(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        store = tmp_path / "provider_adoption.json"
        store.write_text("blocked")
        store.chmod(0o444)
        # Root ignores mode bits; only assert the failure when they apply.
        if store.stat().st_mode & 0o222:
            with pytest.raises(AdoptionRecordError, match="could not be written"):
                record(config, None, "github", "digest")


class TestVerifyProviderReuseAdoption:
    """openshell-level adoption, pin detection, and preserved replacement."""

    def test_matching_pre_label_provider_is_adopted_and_reused(self, tmp_path: Path) -> None:
        """A pre-2.x provider without a label is adopted, not deleted (#357)."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)  # no labels: pre-2.x provider
        adoption = adoption_context(SandboxctlConfig(config_dir=tmp_path), None)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml(_MATCHING_ENDPOINTS)),
            ) as mock_run,
        ):
            assert verify_provider_reuse("example", identity, adoption=adoption) is True

        # No delete was attempted; the live profile export verified endpoints.
        assert not any("delete" in call.args[0] for call in mock_run.call_args_list)
        assert any("profile" in call.args[0] and "export" in call.args[0] for call in mock_run.call_args_list)
        # The verified identity was recorded for later operations.
        assert trusted_digest(SandboxctlConfig(config_dir=tmp_path), None, "example") == identity.digest()

    def test_adopted_record_does_not_short_circuit_live_verification(self, tmp_path: Path) -> None:
        """A previously recorded digest never replaces live verification.

        The local record is not gateway-written state, so trusting it without
        re-reading the gateway would be weaker than label trust: every
        verification re-checks the live profile and only then re-records.
        """
        identity = _custom_provider_identity()
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, None, "example", "stale-or-forged-digest")
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml(_MATCHING_ENDPOINTS)),
            ) as mock_run,
        ):
            assert verify_provider_reuse("example", identity, adoption=adoption_context(config, None)) is True
        # The live profile export still happened ...
        assert any("export" in call.args[0] for call in mock_run.call_args_list)
        # ... and the record was refreshed with the verified digest.
        assert trusted_digest(config, None, "example") == identity.digest()

    def test_stale_local_record_cannot_force_reuse(self, tmp_path: Path) -> None:
        """A recorded digest matching the request does not override a live mismatch."""
        identity = _custom_provider_identity()
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, None, "example", identity.digest())  # matches the request ...
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                # ... but the live gateway profile serves different endpoints.
                return_value=_cli_result(stdout=_provider_yaml([{"host": "other.example.com", "port": 443}])),
            ),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["sb1"]),
        ):
            with pytest.raises(ProviderPinnedError):
                verify_provider_reuse("example", identity, adoption=adoption_context(config, None))

    def test_unmanaged_profile_provider_adopts_on_field_identity(self, tmp_path: Path) -> None:
        """anthropic-direct (no managed profile, no endpoints) adopts on fields.

        A plan whose provider type comes from an upstream profile sandboxctl
        does not manage asserts no endpoints, so adoption verifies the live
        field identity (type + credential/config references) only.
        """
        identity = ProviderIdentity(provider_type="anthropic", credential_keys=("ANTHROPIC_API_KEY",))
        assert identity.endpoints == ()
        existing = {
            "name": "anthropic-direct",
            "type": "anthropic",
            "credential_keys": ["ANTHROPIC_API_KEY"],
            "config_keys": [],
        }
        config = SandboxctlConfig(config_dir=tmp_path)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell._run") as mock_run,
        ):
            assert verify_provider_reuse("anthropic-direct", identity, adoption=adoption_context(config, None)) is True
        # No profile export was needed: there are no endpoints to compare.
        mock_run.assert_not_called()
        assert trusted_digest(config, None, "anthropic-direct") == identity.digest()

    def test_mismatched_pinned_provider_never_deleted(self, tmp_path: Path) -> None:
        """An attached provider that cannot be verified raises, never deletes (#357)."""
        identity = _custom_provider_identity()
        # Live profile serves different endpoints: the provider cannot be adopted.
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml([{"host": "other.example.com", "port": 443}])),
            ) as mock_run,
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["aicoe", "fw"]) as mock_attached,
        ):
            with pytest.raises(ProviderPinnedError, match="aicoe, fw"):
                verify_provider_reuse(
                    "example", identity, adoption=adoption_context(SandboxctlConfig(config_dir=tmp_path), None)
                )

        mock_attached.assert_called_once_with("example", gateway=None)
        assert not any("delete" in call.args[0] for call in mock_run.call_args_list)

    def test_label_mismatch_on_pinned_provider_raises_pinned_error(self) -> None:
        """A labelled provider whose recorded identity differs is a genuine conflict."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity, labels={_PROVIDER_IDENTITY_LABEL: "obsolete-digest"})
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["sb1"]),
        ):
            with pytest.raises(ProviderPinnedError, match="NOT deleted or modified"):
                verify_provider_reuse("example", identity)
        # No adoption context: the pinned (not unlabelled) path was taken.

    def test_delete_refusal_names_pinned_sandboxes(self) -> None:
        """A gateway delete refusal naming sandboxes surfaces as ProviderPinnedError."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity, labels={_PROVIDER_IDENTITY_LABEL: "obsolete-digest"})
        refusal = "Error: provider 'example' is attached to sandbox(es): aicoe, coco, docs"
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            # The attachment pre-check itself fails (unknown), then the delete
            # is refused: the parsed refusal must drive the pinned error.
            patch(
                "sandboxctl.openshell.provider_attached_sandboxes",
                side_effect=SandboxError("sandbox list failed"),
            ),
            patch("sandboxctl.openshell._run", return_value=_cli_result(returncode=1, stderr=refusal)),
        ):
            with pytest.raises(ProviderPinnedError, match="aicoe, coco, docs"):
                verify_provider_reuse("example", identity)

    def test_unattached_mismatched_provider_still_replaced(self) -> None:
        """Unattached providers keep the verified delete/recreate behavior (#357 preserved)."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity, labels={_PROVIDER_IDENTITY_LABEL: "obsolete-digest"})
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", side_effect=[existing, None]),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=[]),
            patch("sandboxctl.openshell._run", return_value=_cli_result()) as mock_run,
        ):
            assert verify_provider_reuse("example", identity) is False

        assert mock_run.call_args.args[0] == ["openshell", "provider", "delete", "example"]

    def test_unattached_pre_label_provider_with_live_mismatch_is_replaced(self, tmp_path: Path) -> None:
        """An unlabelled provider that cannot be adopted is replaced when unpinned."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", side_effect=[existing, None]),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml([{"host": "other.example.com", "port": 443}])),
            ) as mock_run,
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=[]),
        ):
            assert (
                verify_provider_reuse(
                    "example", identity, adoption=adoption_context(SandboxctlConfig(config_dir=tmp_path), None)
                )
                is False
            )

        assert any("delete" in call.args[0] for call in mock_run.call_args_list)

    def test_missing_credential_reference_cannot_adopt(self, tmp_path: Path) -> None:
        """A provider with unreadable credential references is not adopted."""
        identity = _custom_provider_identity()
        existing = {
            "name": "example",
            "type": identity.provider_type,
            "credential_keys": "not-a-list",
            "config_keys": [],
        }
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["sb1"]),
        ):
            with pytest.raises(ProviderPinnedError):
                verify_provider_reuse(
                    "example", identity, adoption=adoption_context(SandboxctlConfig(config_dir=tmp_path), None)
                )


class TestProviderAttachedSandboxes:
    """Attachment reads use the gateway's paginated JSON contracts (#357 review).

    The expected payload shapes are captured as doc-derived fixtures under
    ``tests/data/openshell/`` (see that directory's README).
    """

    _FIXTURES = Path(__file__).parent / "data" / "openshell"

    def _page(self, name: str) -> str:
        return (self._FIXTURES / name).read_text()

    def test_reads_attachment_from_gateway_reads(self) -> None:
        """Attachment is derived from sandbox list + per-sandbox provider lists."""
        sandboxes = ["aicoe", "coco", "docs"]
        responses = [
            _cli_result(stdout=self._page("sandbox_list_page1.json").replace('"page-2"', '""')),
            *[_cli_result(stdout=self._page("sandbox_provider_list.json")) for _ in sandboxes],
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            assert osh.provider_attached_sandboxes("github") == sandboxes
        assert mock_run.call_args_list[0].args[0] == [
            "openshell",
            "sandbox",
            "list",
            "--output",
            "json",
            "--page-size",
            "100",
        ]
        assert mock_run.call_args_list[1].args[0] == [
            "openshell",
            "sandbox",
            "provider",
            "list",
            "aicoe",
            "--output",
            "json",
            "--page-size",
            "100",
        ]

    def test_sandbox_list_is_paginated(self) -> None:
        """Every page of the sandbox list is read (fixture-driven)."""
        page1 = self._page("sandbox_list_page1.json")
        page2 = self._page("sandbox_list_page2.json")
        provider_page = self._page("sandbox_provider_list.json")
        responses = [
            _cli_result(stdout=page1),
            _cli_result(stdout=page2),
            *[_cli_result(stdout=provider_page) for _ in range(5)],
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            attached = osh.provider_attached_sandboxes("github")
        assert attached == ["aicoe", "coco", "docs", "fw", "sandboxctl"]
        # Page 2 was requested with the continuation token from page 1.
        assert mock_run.call_args_list[1].args[0][-2:] == ["--page-token", "page-2"]

    def test_unexpected_shapes_fail_closed(self) -> None:
        """Unexpected-but-valid JSON must not silently read as "unattached"."""
        bad_payloads = [
            '{"boxes": []}',  # wrong collection key
            '{"sandboxes": {}}',  # collection is not a list
            '{"sandboxes": ["aicoe"]}',  # entries are not objects
            '"[]"',  # not an object
        ]
        for payload in bad_payloads:
            with patch("sandboxctl.openshell._run", return_value=_cli_result(stdout=payload)):
                with pytest.raises(SandboxError, match="unexpected payload"):
                    osh.provider_attached_sandboxes("github")

    def test_entry_without_name_fails_closed(self) -> None:
        payload = json.dumps({"sandboxes": [{"phase": "Ready"}], "next_page_token": ""})
        with patch("sandboxctl.openshell._run", return_value=_cli_result(stdout=payload)):
            with pytest.raises(SandboxError, match="without a name"):
                osh.provider_attached_sandboxes("github")

    def test_non_terminating_pagination_fails_closed(self) -> None:
        payload = json.dumps({"sandboxes": [], "next_page_token": "forever"})
        with patch("sandboxctl.openshell._run", return_value=_cli_result(stdout=payload)):
            with pytest.raises(SandboxError, match="pagination did not terminate"):
                osh.provider_attached_sandboxes("github")

    def test_unreadable_sandbox_fails_loud(self) -> None:
        with patch("sandboxctl.openshell._run", return_value=_cli_result(returncode=1, stderr="boom")):
            with pytest.raises(SandboxError, match="sandbox list failed"):
                osh.provider_attached_sandboxes("github")

    def test_delete_refusal_message_is_scanned_from_both_streams(self) -> None:
        """A refusal naming sandboxes is recognized from stdout or stderr."""
        refusal = (self._FIXTURES / "provider_delete_refusal.txt").read_text().strip()
        for stderr_text, stdout_text in ((refusal, "unrelated stdout"), ("", refusal)):
            assert osh._parse_attached_sandboxes(f"{stdout_text}\n{stderr_text}") == [
                "aicoe",
                "coco",
                "docs",
                "fw",
                "osac",
                "sandboxctl",
            ]


class TestProviderCreateAdoption:
    def test_already_exists_with_matching_live_identity_is_adopted(self, tmp_path: Path) -> None:
        """provider_create's already-exists race adopts a matching pre-label provider."""
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)
        responses = [
            _cli_result(),  # delete-first (refused by the gateway for pinned providers)
            _cli_result(returncode=1, stderr="provider already exists"),
            _cli_result(stdout=_provider_yaml(_MATCHING_ENDPOINTS)),  # live profile export
            _cli_result(),  # credential update
        ]
        config = SandboxctlConfig(config_dir=tmp_path)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell._run", side_effect=responses) as mock_run,
        ):
            provider_create(
                "example",
                "example",
                "EXAMPLE_KEY=sk-test",
                identity=identity,
                adoption=adoption_context(config, None),
            )

        assert any("update" in call.args[0] for call in mock_run.call_args_list)
        assert trusted_digest(config, None, "example") == identity.digest()


class TestVerifyProviderIdentity:
    def test_reports_problems_without_raising_or_mutating(self, tmp_path: Path) -> None:
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml([{"host": "other.example.com", "port": 443}])),
            ),
        ):
            verified, problems = verify_provider_identity(
                "example", identity, adoption=adoption_context(SandboxctlConfig(config_dir=tmp_path), None)
            )

        assert verified is False
        assert any("do not match the requested" in problem for problem in problems)

    def test_absent_provider_reports_missing(self) -> None:
        identity = _custom_provider_identity()
        with patch("sandboxctl.openshell._lookup_existing_provider", return_value=None):
            verified, problems = verify_provider_identity("example", identity)
        assert verified is False
        assert problems == ["the provider does not exist on the gateway"]


class TestSetupProvidersAdoption:
    """create-path behavior: reuse, versioned fallback, and preserved replacement."""

    def _config(self, tmp_path: Path) -> SandboxctlConfig:
        return SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                }
            ),
        )

    def test_adopted_provider_is_reused_without_recreate(self, tmp_path: Path) -> None:
        """A verified (adopted) provider is reused in place: no delete/recreate."""
        config = self._config(tmp_path)
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=True) as mock_verify,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_update_credential") as mock_update,
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
        ):
            providers = setup_providers(config)

        assert providers == ["example"]
        mock_verify.assert_called_once()
        # Reuse pushes the current credential value; it never recreates.
        mock_create.assert_not_called()
        mock_update.assert_called_once_with("example", "EXAMPLE_KEY=sk-test", gateway=None)
        mock_import.assert_called_once()

    def test_pinned_mismatched_custom_provider_gets_versioned_fallback(self, tmp_path: Path) -> None:
        """A pinned, unverifiable custom provider is left untouched; a new
        versioned identity is registered for the new sandbox (#357)."""
        config = self._config(tmp_path)
        pinned = ProviderPinnedError(
            "example", ["aicoe", "fw"], "Its identity could not be verified against this request."
        )
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", side_effect=[pinned, False]) as mock_verify,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_update_credential") as mock_update,
            patch("sandboxctl.create.osh.provider_profile_import"),
        ):
            providers = setup_providers(config)

        # Two verifications: the canonical name (pinned) and the fallback.
        assert [call.args[0] for call in mock_verify.call_args_list] == ["example", providers[0]]
        fallback_name = providers[0]
        assert fallback_name != "example"
        assert fallback_name.startswith("example-pin-v")
        # The fallback provider is created under its versioned identity...
        mock_create.assert_called_once()
        assert mock_create.call_args.args[0] == fallback_name
        assert mock_create.call_args.args[1] == fallback_name
        assert mock_create.call_args.args[2] == "EXAMPLE_KEY=sk-test"
        # ...and the pinned provider was never touched.
        mock_update.assert_not_called()
        # The fallback profile was rendered under the new id.
        rendered = yaml.safe_load((tmp_path / "providers" / f"{fallback_name}.yaml").read_text())
        assert rendered["id"] == fallback_name
        assert rendered["endpoints"][0]["host"] == "api.example.com"

    def test_fallback_name_is_deterministic(self, tmp_path: Path) -> None:
        """Repeated creates converge on the same fallback identity."""
        names = []
        for _ in range(2):
            config = self._config(tmp_path)
            pinned = ProviderPinnedError("example", ["aicoe"], "mismatch")
            with (
                patch("sandboxctl.create.get_credential", side_effect=_credential_for),
                patch("sandboxctl.create.osh.verify_provider_reuse", side_effect=[pinned, False]),
                patch("sandboxctl.create.osh.provider_create"),
                patch("sandboxctl.create.osh.provider_profile_import"),
            ):
                names.append(setup_providers(config)[0])
        assert names[0] == names[1]

    def test_pinned_builtin_provider_fails_closed_with_guidance(self, tmp_path: Path) -> None:
        """Built-in provider identities cannot be renamed: guidance, no deletion."""
        config = MagicMock(
            vertex_project_id="",
            keychain_github="sandboxctl-github-token",
            config_dir=tmp_path,
        )
        pinned = ProviderPinnedError("github", ["aicoe"], "Its identity could not be verified.")
        with (
            patch("sandboxctl.create.get_credential", return_value="token"),
            patch("sandboxctl.create.osh.verify_provider_reuse", side_effect=pinned),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_delete") as mock_delete,
        ):
            with pytest.raises(SandboxError, match="left untouched"):
                setup_providers(config)

        mock_create.assert_not_called()
        mock_delete.assert_not_called()

    def test_unattached_provider_keeps_delete_and_recreate(self, tmp_path: Path) -> None:
        """An absent/unpinned provider is created under the canonical name as before."""
        config = self._config(tmp_path)
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_profile_import"),
        ):
            providers = setup_providers(config)

        assert providers == ["example"]
        mock_create.assert_called_once()
        assert mock_create.call_args.args[0] == "example"


class TestCreateSandboxWithAdoption:
    """End-to-end create with a pinned provider: the sandbox is still created."""

    def _profile_and_config(self, tmp_path: Path) -> tuple[Profile, SandboxctlConfig]:
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                }
            ),
        )
        return profile, config

    @contextmanager
    def _create_patches(self, tmp_path: Path) -> Iterator[None]:
        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.stage_skills", return_value=0),
            patch("sandboxctl.create.stage_agents", return_value=0),
            patch("sandboxctl.create.stage_claude_settings"),
            patch("sandboxctl.create.stage_claude_state"),
            patch("sandboxctl.create.stage_opencode_config", return_value=False),
            patch("sandboxctl.create.stage_opencode_plugins", return_value=0),
            patch("sandboxctl.create.stage_opencode_agents", return_value=0),
            patch("sandboxctl.create.stage_opencode_commands", return_value=0),
            patch("sandboxctl.create.stage_credentials", return_value=[]),
            patch("sandboxctl.create.prepare_policy_for_apply", return_value=tmp_path / "policy.yaml"),
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            yield

    def test_create_reuses_adopted_provider_and_creates_sandbox(self, tmp_path: Path) -> None:
        """The #357 shape: a matching pre-2.x provider is reused, the sandbox is created."""
        from sandboxctl.create import create_sandbox
        from sandboxctl.policy import lookup_opencode_provider_attachments

        profile, config = self._profile_and_config(tmp_path)
        with (
            self._create_patches(tmp_path),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=True),
            patch("sandboxctl.create.osh.provider_update_credential"),
            patch("sandboxctl.create.osh.provider_create") as mock_provider_create,
            patch("sandboxctl.create.osh.sandbox_create") as mock_sandbox_create,
        ):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        mock_sandbox_create.assert_called_once()
        assert mock_sandbox_create.call_args.kwargs["providers"] == ["example"]
        # Reused in place — no provider recreation.
        mock_provider_create.assert_not_called()
        assert lookup_opencode_provider_attachments(config, "test") == {
            "example": ("https://api.example.com/v1", "EXAMPLE_KEY")
        }

    def test_create_with_pinned_provider_registers_fallback_and_records_attachment(self, tmp_path: Path) -> None:
        """A pinned custom provider still yields a created sandbox with a versioned
        provider, and the attachment record stays keyed by the configured id."""
        from sandboxctl.create import create_sandbox
        from sandboxctl.policy import lookup_opencode_provider_attachments

        profile, config = self._profile_and_config(tmp_path)
        pinned = ProviderPinnedError("example", ["aicoe"], "Its identity could not be verified.")
        with (
            self._create_patches(tmp_path),
            patch("sandboxctl.create.osh.verify_provider_reuse", side_effect=[pinned, False]),
            patch("sandboxctl.create.osh.sandbox_create") as mock_sandbox_create,
        ):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        providers = mock_sandbox_create.call_args.kwargs["providers"]
        assert len(providers) == 1
        assert providers[0].startswith("example-pin-v")
        # The attachment record maps the configured provider id to the
        # identity the gateway actually attached (the versioned fallback).
        attachments = lookup_opencode_provider_attachments(config, "test")
        assert attachments == {"example": ("https://api.example.com/v1", "EXAMPLE_KEY")}


class TestAdoptionCommand:
    """``sandboxctl setup --adopt-providers`` (#357)."""

    def _config(self, tmp_path: Path) -> SandboxctlConfig:
        return SandboxctlConfig(
            config_dir=tmp_path,
            keychain_github="sandboxctl-github-token",
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                }
            ),
        )

    @contextmanager
    def _plan_patches(self) -> Iterator[None]:
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=[]),
        ):
            yield

    def test_adopts_matching_providers_and_records_trust(self, tmp_path: Path) -> None:
        from sandboxctl.setup_cmd import run_provider_adoption

        config = self._config(tmp_path)
        identity = _custom_provider_identity()
        github_identity = osh.provider_identity_from_profile("github", ("GITHUB_TOKEN",), None)
        existing = {
            "example": _existing_provider(identity),
            "github": {"name": "github", "type": "github", "credential_keys": ["GITHUB_TOKEN"], "config_keys": []},
        }
        github_profile = yaml.safe_dump(
            {"id": "github", "endpoints": github_identity.endpoints and [] or []} or {"id": "github", "endpoints": []}
        )
        with (
            self._plan_patches(),
            patch(
                "sandboxctl.openshell._lookup_existing_provider",
                side_effect=lambda name, gateway=None: existing.get(name),
            ),
            patch(
                "sandboxctl.openshell._run",
                side_effect=lambda cmd, **kwargs: _cli_result(
                    stdout=(_provider_yaml(_MATCHING_ENDPOINTS) if "example" in cmd else github_profile)
                ),
            ),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["aicoe"]),
        ):
            failures = run_provider_adoption(config)

        assert failures == 0
        assert trusted_digest(config, None, "example") == identity.digest()
        assert attached_sandboxes(config, None, "example") == ["aicoe"]

    def test_reports_mismatch_without_deleting(self, tmp_path: Path) -> None:
        from sandboxctl.setup_cmd import run_provider_adoption

        config = self._config(tmp_path)
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)
        with (
            self._plan_patches(),
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml([{"host": "other.example.com", "port": 443}])),
            ) as mock_run,
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=["aicoe"]),
        ):
            failures = run_provider_adoption(config)

        assert failures >= 1
        assert trusted_digest(config, None, "example") is None
        # Nothing was deleted — only reads happened.
        assert not any("delete" in call.args[0] for call in mock_run.call_args_list)

    def test_absent_provider_is_reported_not_failed(self, tmp_path: Path) -> None:
        from sandboxctl.setup_cmd import run_provider_adoption

        config = self._config(tmp_path)
        with (
            self._plan_patches(),
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=None),
        ):
            failures = run_provider_adoption(config)

        assert failures == 0
        assert trusted_digest(config, None, "example") is None

    def test_cli_dispatches_adoption_flag(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        config = self._config(tmp_path)
        runner = CliRunner()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.setup_cmd.run_provider_adoption", return_value=0) as mock_adoption,
        ):
            result = runner.invoke(app, ["setup", "--adopt-providers"])

        assert result.exit_code == 0
        mock_adoption.assert_called_once_with(config, None)

    def test_cli_adoption_failure_exits_nonzero(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        config = self._config(tmp_path)
        runner = CliRunner()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.setup_cmd.run_provider_adoption", return_value=2),
        ):
            result = runner.invoke(app, ["setup", "--adopt-providers"])

        assert result.exit_code == 1


class TestAdoptionCommandRobustness:
    """Idempotency, broken profiles, and the command-boundary error handling."""

    def _config(self, tmp_path: Path) -> SandboxctlConfig:
        return SandboxctlConfig(
            config_dir=tmp_path,
            keychain_github="sandboxctl-github-token",
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                }
            ),
        )

    def test_adoption_is_idempotent(self, tmp_path: Path) -> None:
        """Re-running adoption re-verifies live and records the same trust."""
        from sandboxctl.setup_cmd import _adoption_candidate_plans, run_provider_adoption

        config = self._config(tmp_path)
        identity = _custom_provider_identity()
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=[]),
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml(_MATCHING_ENDPOINTS)),
            ) as mock_run,
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=[]),
        ):
            first = run_provider_adoption(config)
            exports_before = sum(1 for call in mock_run.call_args_list if "export" in call.args[0])
            second = run_provider_adoption(config)
            exports_after = sum(1 for call in mock_run.call_args_list if "export" in call.args[0])

        assert first == 0 and second == 0
        # The second run re-verified live (no short-circuit) ...
        assert exports_after > exports_before
        # ... and recorded the same digest, not a duplicate entry.
        plans, _errors = _adoption_candidate_plans(config)
        assert trusted_digest(config, None, "example") == identity.digest()
        store = json.loads((tmp_path / "provider_adoption.json").read_text())
        gateway_buckets = store["gateways"]
        assert sum(1 for bucket in gateway_buckets.values() for key in bucket if key == "example") == 1

    def test_broken_profile_counts_as_failure(self, tmp_path: Path) -> None:
        """A profile that cannot be planned is reported, never 'complete'."""
        from sandboxctl.setup_cmd import run_provider_adoption

        config = self._config(tmp_path)
        with (
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch(
                "sandboxctl.setup_cmd.list_profiles",
                return_value=["aicoe", "network"],
            ),
            patch(
                "sandboxctl.setup_cmd.load_profile",
                side_effect=RuntimeError("unreadable profile"),
            ),
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=None),
        ):
            failures = run_provider_adoption(config)

        assert failures == 2

    def test_damaged_store_surfaces_cleanly_at_the_cli_boundary(self, tmp_path: Path) -> None:
        """A damaged adoption store exits 1 with a clean message, not a traceback."""
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        config = self._config(tmp_path)
        (tmp_path / "provider_adoption.json").write_text("{torn write")
        identity = _custom_provider_identity()
        runner = CliRunner()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.create.get_credential", side_effect=_credential_for),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=[]),
            # The gateway side is healthy: the live verification succeeds and
            # only the damaged local store fails.
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=_existing_provider(identity)),
            patch(
                "sandboxctl.openshell._run",
                return_value=_cli_result(stdout=_provider_yaml(_MATCHING_ENDPOINTS)),
            ),
        ):
            result = runner.invoke(app, ["setup", "--adopt-providers"])

        assert result.exit_code == 1
        assert "cannot be read" in result.output
        assert "Traceback" not in result.output
