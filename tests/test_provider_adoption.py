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

    def test_adopted_record_short_circuits_live_verification(self, tmp_path: Path) -> None:
        """A previously adopted provider verifies without re-reading the profile."""
        identity = _custom_provider_identity()
        config = SandboxctlConfig(config_dir=tmp_path)
        record(config, None, "example", identity.digest())
        existing = _existing_provider(identity)
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell._run") as mock_run,
        ):
            assert verify_provider_reuse("example", identity, adoption=adoption_context(config, None)) is True
        mock_run.assert_not_called()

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
    def test_reads_attachment_from_gateway_reads(self) -> None:
        """Attachment is derived from sandbox list + per-sandbox provider lists."""
        responses = [
            _cli_result(stdout=json.dumps({"sandboxes": [{"name": "aicoe"}, {"name": "docs"}]})),
            _cli_result(stdout=json.dumps({"providers": [{"name": "example"}]})),
            _cli_result(stdout=json.dumps({"providers": []})),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            assert osh.provider_attached_sandboxes("example") == ["aicoe"]
        assert mock_run.call_args_list[0].args[0] == ["openshell", "sandbox", "list", "--output", "json"]
        assert mock_run.call_args_list[1].args[0] == [
            "openshell",
            "sandbox",
            "provider",
            "list",
            "aicoe",
            "--output",
            "json",
        ]

    def test_unreadable_sandbox_fails_loud(self) -> None:
        with patch("sandboxctl.openshell._run", return_value=_cli_result(returncode=1, stderr="boom")):
            with pytest.raises(SandboxError, match="sandbox list failed"):
                osh.provider_attached_sandboxes("example")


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
            patch("sandboxctl.create.osh.update_local_ssh_config"),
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
