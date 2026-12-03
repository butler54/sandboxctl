"""Tests for the policy command group and sandbox/profile association store."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl import gateways
from sandboxctl.associations import AssociationStoreError
from sandboxctl.cli import app
from sandboxctl.config import GatewayEntry, SandboxctlConfig
from sandboxctl.open_cmd import open_sandbox
from sandboxctl.policy import (
    ProviderAttachmentStateError,
    fix_policy_drift,
    lookup_opencode_provider_attachments,
    lookup_policy_agent,
    lookup_policy_association,
    policy_drift_state,
    record_policy_association,
    remove_policy_association,
    resolve_policy_profile,
    sandbox_policy_drift_state,
)

runner = CliRunner()

_DRIFTED = json.dumps({"policy": {"network_policies": {}}})
_CURRENT = json.dumps({"policy": {"network_policies": {"example": {"binaries": [{"path": "/usr/bin/curl"}]}}}})
_EMPTY_FULL = json.dumps({"policy": {"network_policies": {}}})


def _config_with_policy(tmp_path: Path) -> SandboxctlConfig:
    profiles = tmp_path / "profiles" / "dev"
    profiles.mkdir(parents=True)
    (tmp_path / "profiles" / "dev.toml").write_text("[sandbox]\n")
    (profiles / "policy.yaml").write_text("network_policies:\n  example: {binaries: [/usr/bin/curl]}\n")
    return SandboxctlConfig(config_dir=tmp_path, profiles_dir=tmp_path / "profiles")


class TestAssociationStore:
    def test_round_trip_and_remove(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "box", "dev")
        assert lookup_policy_association(config, "box") == "dev"
        remove_policy_association(config, "box")
        assert lookup_policy_association(config, "box") is None
        assert lookup_policy_agent(config, "box") is None

    def test_agent_identity_round_trip_and_remove(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "box", "dev", "pi")
        assert lookup_policy_association(config, "box") == "dev"
        assert lookup_policy_agent(config, "box") == "pi"

        # A repair re-association replaces the recorded identity.
        record_policy_association(config, "box", "dev", "opencode")
        assert lookup_policy_agent(config, "box") == "opencode"

        remove_policy_association(config, "box")
        assert lookup_policy_agent(config, "box") is None

    def test_legacy_association_has_no_agent_identity(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "box", "dev")
        assert lookup_policy_agent(config, "box") is None

    def test_provider_attachments_round_trip_and_remove(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        attachments = {
            "gateway": ("https://api.example/v1", "GATEWAY_KEY"),
            "second": ("https://second.example/v1", "SECOND_KEY"),
        }
        record_policy_association(
            config,
            "box",
            "dev",
            "opencode",
            opencode_provider_attachments=attachments,
        )
        assert lookup_opencode_provider_attachments(config, "box") == attachments

        # Repair/sync paths that do not pass attachments preserve the record.
        record_policy_association(config, "box", "dev", "opencode")
        assert lookup_opencode_provider_attachments(config, "box") == attachments

        remove_policy_association(config, "box")
        assert lookup_opencode_provider_attachments(config, "box") is None

    def test_provider_attachments_absent_is_none_not_empty(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "box", "dev")
        assert lookup_opencode_provider_attachments(config, "box") is None

    def test_corrupt_provider_attachments_fail_closed(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text(json.dumps({"sandboxes": {"box": {"profile": "dev", "opencode_provider_attachments": "{}x"}}}))

        with pytest.raises(ProviderAttachmentStateError, match="not valid JSON"):
            lookup_opencode_provider_attachments(config, "box")

    def test_unversioned_provider_attachments_are_untrusted(self, tmp_path: Path) -> None:
        """Older writers could record a profile-overridden endpoint."""
        config = _config_with_policy(tmp_path)
        legacy = json.dumps({"gateway": {"baseURL": "https://api.example/v1", "env": "GATEWAY_KEY"}})
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps({"sandboxes": {"box": {"profile": "dev", "opencode_provider_attachments": legacy}}})
        )

        with pytest.raises(ProviderAttachmentStateError, match="untrusted schema"):
            lookup_opencode_provider_attachments(config, "box")

    def test_unknown_attachment_schema_version_is_untrusted(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        future = json.dumps({"version": 99, "providers": {}})
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps({"sandboxes": {"box": {"profile": "dev", "opencode_provider_attachments": future}}})
        )

        with pytest.raises(ProviderAttachmentStateError, match="untrusted schema"):
            lookup_opencode_provider_attachments(config, "box")

    def test_versioned_record_without_provider_map_is_untrusted(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps(
                {
                    "sandboxes": {
                        "box": {
                            "profile": "dev",
                            "opencode_provider_attachments": json.dumps({"version": 2}),
                        }
                    }
                }
            )
        )

        with pytest.raises(ProviderAttachmentStateError, match="provider map"):
            lookup_opencode_provider_attachments(config, "box")

    def test_missing_file_reads_empty(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        assert lookup_policy_association(config, "box") is None
        assert resolve_policy_profile("box", config) is None

    def test_corrupt_file_fails_closed_and_preserves_bytes(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text("not json {")
        before = store.read_bytes()

        with pytest.raises(AssociationStoreError, match="not valid JSON"):
            lookup_policy_association(config, "box")
        # A write must refuse and leave the damaged store byte-identical.
        with pytest.raises(AssociationStoreError):
            record_policy_association(config, "box", "dev")
        assert store.read_bytes() == before
        assert not [p for p in tmp_path.iterdir() if p.name.startswith(".sandboxes-")]

    def test_corrupt_file_never_falls_back_to_name_profile(self, tmp_path: Path) -> None:
        """A damaged store must not resolve to the same-named profile."""
        config = _config_with_policy(tmp_path)
        (tmp_path / "sandboxes.json").write_text("not json {")
        with pytest.raises(AssociationStoreError):
            resolve_policy_profile("dev", config)

    @pytest.mark.parametrize(
        "contents",
        [
            "[]",
            '{"sandboxes": []}',
            '{"other": {}}',
            '{"sandboxes": {"box": "dev"}}',
            '{"sandboxes": {"box": {"profile": 3}}}',
        ],
    )
    def test_invalid_schema_fails_closed(self, tmp_path: Path, contents: str) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text(contents)

        with pytest.raises(AssociationStoreError):
            lookup_policy_association(config, "box")
        with pytest.raises(AssociationStoreError):
            record_policy_association(config, "box", "dev")
        assert store.read_text() == contents

    def test_read_error_fails_closed(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text('{"sandboxes": {"box": {"profile": "dev"}}}')
        before = store.read_bytes()
        store.chmod(0o000)
        try:
            if os.access(store, os.R_OK):
                pytest.skip("running with permission to read mode-000 files")
            with pytest.raises(AssociationStoreError, match="could not be read"):
                lookup_policy_association(config, "box")
        finally:
            store.chmod(0o600)
        assert store.read_bytes() == before

    def test_unreadable_store_refuses_policy_write(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config_with_policy(tmp_path)
        store = tmp_path / "sandboxes.json"
        store.write_text('{"sandboxes": {"box": {"profile": "dev"}}}')
        before = store.read_bytes()

        def _deny(self: Path, *args: object, **kwargs: object) -> str:
            raise PermissionError("permission denied")

        monkeypatch.setattr(Path, "read_text", _deny)
        with pytest.raises(AssociationStoreError, match="could not be read"):
            record_policy_association(config, "box", "other")
        monkeypatch.undo()
        assert store.read_bytes() == before

    def test_remove_unknown_name_is_a_noop(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        remove_policy_association(config, "ghost")
        assert not (tmp_path / "sandboxes.json").exists()


class TestResolvePolicyProfile:
    def test_association_wins(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "prod.toml").write_text("[sandbox]\n")
        record_policy_association(config, "prod", "dev")
        assert resolve_policy_profile("prod", config) == "dev"

    def test_name_as_profile_fallback(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        assert resolve_policy_profile("dev", config) == "dev"

    def test_none_otherwise(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        assert resolve_policy_profile("nope", config) is None


class TestPolicyDriftState:
    def test_current(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT):
            state = policy_drift_state("dev", "dev", config)
        assert state.status == "current"
        assert not state.hot_reloadable

    def test_network_drift(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED):
            state = policy_drift_state("dev", "dev", config)
        assert state.status == "network-drift"
        assert state.hot_reloadable
        assert state.rendered is not None
        assert "differs" in state.details

    def test_filesystem_drift(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies: {}\nfilesystem_policy: {read_only: [/usr]}\n"
        )
        active = json.dumps({"policy": {"network_policies": {}, "filesystem_policy": {"read_only": ["/bin"]}}})
        with patch("sandboxctl.policy.osh.policy_get_base", return_value=active):
            state = policy_drift_state("dev", "dev", config)
        assert state.status == "filesystem-drift"
        assert not state.hot_reloadable

    def test_unknown_when_active_policy_unreadable(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with patch("sandboxctl.policy.osh.policy_get_base", return_value="not json {"):
            state = policy_drift_state("dev", "dev", config)
        assert state.status == "unknown"
        assert "could not retrieve the active base policy" in state.details

    def test_unknown_when_policy_file_missing(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").unlink()
        state = policy_drift_state("dev", "dev", config)
        assert state.status == "unknown"
        assert "profile policy not found" in state.details

    def test_unknown_when_profile_unloadable(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        state = policy_drift_state("dev", "ghost", config)
        assert state.status == "unknown"
        assert "could not load profile" in state.details

    def test_no_profile(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        state = sandbox_policy_drift_state("nope", config)
        assert state.status == "no-profile"


class TestFixPolicyDrift:
    def test_reload_and_verify_success(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=[_DRIFTED, _CURRENT]),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=_EMPTY_FULL),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert result.success
        assert "reloaded" in result.details
        policy_set.assert_called_once()

    def test_verification_mismatch_fails(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=_EMPTY_FULL),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert not result.success
        assert result.details == "policy reload verification failed"
        policy_set.assert_called_once()

    def test_filesystem_drift_refuses_reload(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies: {}\nfilesystem_policy: {read_only: [/usr]}\n"
        )
        active = json.dumps({"policy": {"network_policies": {}, "filesystem_policy": {"read_only": ["/bin"]}}})
        with (
            patch("sandboxctl.policy.osh.policy_get_base", return_value=active),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert not result.success
        assert "recreation required" in result.details
        policy_set.assert_not_called()


class TestPolicyShowCommand:
    def test_show_network_drift(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            result = runner.invoke(app, ["policy", "show", "dev"])
        assert result.exit_code == 0
        assert "network-drift" in result.output
        assert "added: example" in result.output

    def test_show_current(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            result = runner.invoke(app, ["policy", "show", "dev"])
        assert result.exit_code == 0
        assert "current" in result.output

    def test_show_no_profile_is_informational(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with patch("sandboxctl.cli.load_config", return_value=config):
            result = runner.invoke(app, ["policy", "show", "nope"])
        assert result.exit_code == 0
        assert "no associated profile" in result.output


class TestPolicySyncCommand:
    def test_sync_dry_run_does_not_mutate(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--dry-run"])
        assert result.exit_code == 0
        assert "dry run" in result.output
        assert "added: example" in result.output
        policy_set.assert_not_called()

    def test_sync_yes_reloads_and_echoes_result(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=[_DRIFTED, _DRIFTED, _CURRENT]),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=_EMPTY_FULL),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--yes"])
        assert result.exit_code == 0
        assert "reloaded" in result.output
        policy_set.assert_called_once()

    def test_sync_confirm_abort_does_not_mutate(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev"], input="n\n")
        assert result.exit_code == 1
        policy_set.assert_not_called()

    def test_sync_current_is_a_noop(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--yes"])
        assert result.exit_code == 0
        assert "nothing to do" in result.output
        policy_set.assert_not_called()

    def test_sync_filesystem_drift_refuses(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies: {}\nfilesystem_policy: {read_only: [/usr]}\n"
        )
        active = json.dumps({"policy": {"network_policies": {}, "filesystem_policy": {"read_only": ["/bin"]}}})
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=active),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--yes"])
        assert result.exit_code == 1
        assert "restart dev" in result.output
        policy_set.assert_not_called()

    def test_sync_no_profile_errors(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with patch("sandboxctl.cli.load_config", return_value=config):
            result = runner.invoke(app, ["policy", "sync", "nope", "--yes"])
        assert result.exit_code == 1
        assert "no associated profile" in result.output

    def test_sync_with_profile_leaves_legacy_identity_unset(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            result = runner.invoke(app, ["policy", "sync", "custom", "--profile", "dev", "--yes"])
        assert result.exit_code == 0
        assert lookup_policy_association(config, "custom") == "dev"
        # A legacy association is not an agent repair: the mutable profile
        # must not be persisted as an authoritative identity.
        assert lookup_policy_agent(config, "custom") is None
        assert "agent identity remains unset" in result.output
        assert "--repair-agent" in result.output

    def test_sync_with_profile_preserves_recorded_agent_identity(self, tmp_path: Path) -> None:
        """policy sync is not an agent repair: an edited profile must not
        relabel an existing sandbox."""
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "custom", "dev", "pi")
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            result = runner.invoke(app, ["policy", "sync", "custom", "--profile", "dev", "--yes"])

        assert result.exit_code == 0
        assert lookup_policy_agent(config, "custom") == "pi"
        assert "recorded agent identity 'pi' preserved" in result.output
        assert "--repair-agent" in result.output

    def test_sync_repair_agent_explicitly_changes_recorded_identity(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "custom", "dev", "pi")
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            result = runner.invoke(
                app,
                ["policy", "sync", "custom", "--profile", "dev", "--repair-agent", "--yes"],
            )

        assert result.exit_code == 0
        assert lookup_policy_agent(config, "custom") == "opencode"

    def test_sync_dry_run_keeps_all_associations_and_previews_both_flags(self, tmp_path: Path) -> None:
        """R7: a dry run writes neither half; its rerun hint repeats both flags."""
        config = _config_with_policy(tmp_path)
        # A second profile makes the requested --profile differ from the
        # recorded one, so any write would be visible.
        alt = tmp_path / "profiles" / "alt"
        alt.mkdir()
        (tmp_path / "profiles" / "alt.toml").write_text("[sandbox]\n")
        (alt / "policy.yaml").write_text("network_policies:\n  example: {binaries: [/usr/bin/curl]}\n")
        config.gateways["local"] = GatewayEntry()
        config.gateways["k8s-prod"] = GatewayEntry()
        store = tmp_path / "sandboxes.json"
        # Hand-written formatting: any association write would reformat it and
        # break the byte comparison even when the values happened to match.
        store.write_text('{\n  "sandboxes": {\n    "custom": {"profile": "dev", "gateway": "local"}\n  }\n}\n')
        before = store.read_bytes()

        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            result = runner.invoke(
                app,
                [
                    "policy",
                    "sync",
                    "custom",
                    "--profile",
                    "alt",
                    "--gateway",
                    "k8s-prod",
                    "--dry-run",
                ],
            )

        assert result.exit_code == 0
        assert "sandboxctl policy sync custom --profile alt --gateway k8s-prod" in result.output
        assert "profile association would be recorded (alt)" in result.output
        assert store.read_bytes() == before
        assert lookup_policy_association(config, "custom") == "dev"
        assert gateways.lookup_gateway_association(config, "custom") == "local"

    def test_sync_dry_run_quotes_rerun_command_when_gateway_key_has_spaces(self, tmp_path: Path) -> None:
        """R8: the rerun hint must stay copy-pasteable when a gateway key has spaces."""
        config = _config_with_policy(tmp_path)
        config.gateways["k8s prod"] = GatewayEntry()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            result = runner.invoke(
                app,
                ["policy", "sync", "dev", "--gateway", "k8s prod", "--dry-run"],
            )

        assert result.exit_code == 0
        expected = "Run without --dry-run to apply: sandboxctl policy sync dev --gateway 'k8s prod'"
        assert expected in result.output
        # The suggested command must round-trip back to the same arguments.
        hint = next(line for line in result.output.splitlines() if "Run without --dry-run" in line)
        rerun = hint.split(":", 1)[1].strip()
        assert shlex.split(rerun) == [
            "sandboxctl",
            "policy",
            "sync",
            "dev",
            "--gateway",
            "k8s prod",
        ]

    def test_sync_with_gateway_restores_both_associations(self, tmp_path: Path) -> None:
        """R5: recovery must restore the gateway half, not just the profile."""
        config = _config_with_policy(tmp_path)
        config.gateways["k8s-prod"] = GatewayEntry()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            result = runner.invoke(
                app,
                [
                    "policy",
                    "sync",
                    "custom",
                    "--profile",
                    "dev",
                    "--gateway",
                    "k8s-prod",
                    "--yes",
                ],
            )
        assert result.exit_code == 0
        assert "gateway association recorded (k8s-prod)" in result.output
        assert lookup_policy_association(config, "custom") == "dev"
        assert gateways.lookup_gateway_association(config, "custom") == "k8s-prod"

    def test_sync_dry_run_with_gateway_queries_it_without_persisting(self, tmp_path: Path) -> None:
        """A dry run may preview a gateway but must not reroute later operations."""
        config = _config_with_policy(tmp_path)
        config.gateways["local"] = GatewayEntry()
        config.gateways["k8s-prod"] = GatewayEntry()
        gateways.record_gateway_association(config, "custom", "local")
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED) as policy_get_base,
        ):
            result = runner.invoke(
                app,
                [
                    "policy",
                    "sync",
                    "custom",
                    "--profile",
                    "dev",
                    "--gateway",
                    "k8s-prod",
                    "--dry-run",
                ],
            )
        assert result.exit_code == 0
        assert "dry run" in result.output
        # Both the drift check and the rule summary read the previewed gateway.
        assert policy_get_base.call_count == 2
        assert all(c.kwargs == {"gateway": "k8s-prod"} for c in policy_get_base.call_args_list)
        assert all(c.args == ("custom",) for c in policy_get_base.call_args_list)
        # The original association still routes subsequent operations.
        assert gateways.lookup_gateway_association(config, "custom") == "local"

    def test_sync_dry_run_with_gateway_persists_nothing(self, tmp_path: Path) -> None:
        """With no explicit --profile, a gateway dry run makes no store write at all."""
        config = _config_with_policy(tmp_path)
        config.gateways["k8s-prod"] = GatewayEntry()
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--gateway", "k8s-prod", "--dry-run"])
        assert result.exit_code == 0
        assert "dry run" in result.output
        assert not (tmp_path / "sandboxes.json").exists()
        assert gateways.lookup_gateway_association(config, "dev") is None

    @pytest.mark.parametrize("dry_run", [True, False])
    def test_sync_unknown_gateway_is_rejected_before_persisting(self, tmp_path: Path, dry_run: bool) -> None:
        config = _config_with_policy(tmp_path)
        config.gateways["local"] = GatewayEntry()
        gateways.record_gateway_association(config, "custom", "local")
        store = tmp_path / "sandboxes.json"
        before = store.read_bytes()
        args = ["policy", "sync", "custom", "--gateway", "missing", "--yes"]
        if dry_run:
            args.append("--dry-run")
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base") as policy_get_base,
        ):
            result = runner.invoke(app, args)
        assert result.exit_code == 1
        assert "not configured" in result.output
        policy_get_base.assert_not_called()
        assert store.read_bytes() == before
        assert gateways.lookup_gateway_association(config, "custom") == "local"


class TestLifecycleIntegration:
    def test_list_shows_policy_column(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        sandboxes = [{"name": "dev", "created": "today", "phase": "Running"}]
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.openshell.sandbox_list", return_value=sandboxes),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            result = runner.invoke(app, ["list"])
        assert result.exit_code == 0
        assert "Policy" in result.output
        assert "network-drift" in result.output

    def test_list_survives_gateway_error_for_one_sandbox(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        sandboxes = [{"name": "dev", "created": "today", "phase": "Running"}]
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.openshell.sandbox_list", return_value=sandboxes),
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=RuntimeError("boom")),
        ):
            result = runner.invoke(app, ["list"])
        assert result.exit_code == 0
        assert "dev" in result.output
        assert "unknown" in result.output

    def test_delete_removes_association(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        record_policy_association(config, "dev", "dev")
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.context.backup_claude_context", return_value=None),
        ):
            result = runner.invoke(app, ["delete", "dev"], input="y\n")
        assert result.exit_code == 0
        assert lookup_policy_association(config, "dev") is None

    def test_record_failure_does_not_fail_delete(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.context.backup_claude_context", return_value=None),
            patch("sandboxctl.policy.remove_policy_association", side_effect=OSError("disk full")),
        ):
            result = runner.invoke(app, ["delete", "dev"], input="y\n")
        assert result.exit_code == 0

    def test_open_warns_on_network_drift(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        config = _config_with_policy(tmp_path)
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect"),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
        ):
            open_sandbox("dev", config, mode="shell")
        out = capsys.readouterr().out
        assert "WARNING: profile policy differs from this sandbox" in out
        assert "sandboxctl policy sync dev" in out

    def test_open_warns_on_filesystem_drift(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies: {}\nfilesystem_policy: {read_only: [/usr]}\n"
        )
        active = json.dumps({"policy": {"network_policies": {}, "filesystem_policy": {"read_only": ["/bin"]}}})
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect"),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=active),
        ):
            open_sandbox("dev", config, mode="shell")
        out = capsys.readouterr().out
        assert "WARNING: profile filesystem policy differs" in out
        assert "sandboxctl restart dev" in out

    def test_open_silent_when_current(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        config = _config_with_policy(tmp_path)
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect"),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_CURRENT),
        ):
            open_sandbox("dev", config, mode="shell")
        out = capsys.readouterr().out
        assert "WARNING" not in out

    def test_open_never_fails_on_drift_errors(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as connect,
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=RuntimeError("boom")),
        ):
            open_sandbox("dev", config, mode="shell")
        connect.assert_called_once_with("dev")


class TestPolicySyncProviderOverlap:
    """#218: policy sync must reject hand-authored rules overlapping composed _provider_* rules."""

    _OVERLAPPING = json.dumps(
        {
            "policy": {
                "network_policies": {
                    "_provider_matilda": {
                        "endpoints": [
                            {
                                "host": "matilda.example.com",
                                "port": 443,
                                "protocol": "rest",
                                "enforcement": "enforce",
                            }
                        ]
                    }
                }
            }
        }
    )

    def test_sync_rejects_overlapping_hand_authored_rule(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies:\n  matilda: {host: matilda.example.com, port: 443}\n"
        )
        with (
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=self._OVERLAPPING),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert not result.success
        assert "_provider_matilda" in result.details
        assert "'matilda'" in result.details
        assert re.search(r"matilda\.example\.com:443", result.details)
        policy_set.assert_not_called()

    def test_sync_command_reports_rejection(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies:\n  matilda: {host: matilda.example.com, port: 443}\n"
        )
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=self._OVERLAPPING),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--yes"])
        assert result.exit_code == 1
        assert re.search(r"matilda\.example\.com:443", result.output)
        assert "_provider_matilda" in result.output
        policy_set.assert_not_called()

    def test_sync_without_overlap_reloads(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies:\n  other: {host: other.example.com, port: 443}\n"
        )
        # render_policy normalizes L4 endpoint rules with the OpenShell 0.1
        # compatibility default, so the expected active policy carries it too.
        desired = json.dumps(
            {
                "policy": {
                    "network_policies": {
                        "other": {
                            "host": "other.example.com",
                            "port": 443,
                            "allow_uninspected_credentials": True,
                        }
                    }
                }
            }
        )
        with (
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=[_DRIFTED, desired, desired]),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=self._OVERLAPPING),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert result.success
        policy_set.assert_called_once()

    @pytest.mark.parametrize(
        "full_output",
        ["", "   \n", "not json {", "{}", json.dumps({"policy": {}}), json.dumps({"policy": {"network_policies": []}})],
    )
    def test_sync_fails_closed_when_effective_policy_unreadable(self, tmp_path: Path, full_output: str) -> None:
        """M3: an unreadable effective policy must refuse sync, not proceed empty."""
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=full_output),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert not result.success
        assert "refused" in result.details
        assert "effective policy" in result.details
        assert "policy get --full" in result.details
        policy_set.assert_not_called()

    def test_sync_command_fails_closed_when_effective_policy_unreadable(self, tmp_path: Path) -> None:
        """M3: the CLI surfaces the actionable refusal and exits non-zero."""
        config = _config_with_policy(tmp_path)
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=""),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = runner.invoke(app, ["policy", "sync", "dev", "--yes"])
        assert result.exit_code == 1
        assert "refused" in result.output
        assert "policy get --full" in result.output
        policy_set.assert_not_called()

    def test_sync_rejects_hand_authored_rule_covered_by_wildcard_provider_host(self, tmp_path: Path) -> None:
        """M3: composed provider glob hosts are matched, not compared as literals."""
        config = _config_with_policy(tmp_path)
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies:\n  vertex: {host: us-central1-aiplatform.googleapis.com, port: 443}\n"
        )
        wildcard_full = json.dumps(
            {
                "policy": {
                    "network_policies": {
                        "_provider_vertex-claude": {
                            "endpoints": [
                                {
                                    "host": "*-aiplatform.googleapis.com",
                                    "port": 443,
                                    "protocol": "rest",
                                    "enforcement": "enforce",
                                }
                            ]
                        }
                    }
                }
            }
        )
        with (
            patch("sandboxctl.policy.osh.policy_get_base", return_value=_DRIFTED),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=wildcard_full),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert not result.success
        assert "_provider_vertex-claude" in result.details
        assert re.search(r"us-central1-aiplatform\.googleapis\.com:443", result.details)
        policy_set.assert_not_called()


class TestPolicySyncRedundantStanza:
    """#357: a hand-authored stanza identical to the composed rule warns, not blocks."""

    def test_sync_with_redundant_stanza_reloads_with_warning(self, tmp_path: Path) -> None:
        config = _config_with_policy(tmp_path)
        endpoint = {
            "host": "matilda.example.com",
            "port": 443,
            "protocol": "rest",
            "enforcement": "enforce",
        }
        (tmp_path / "profiles" / "dev" / "policy.yaml").write_text(
            "network_policies:\n"
            "  matilda:\n"
            "    endpoints:\n"
            "      - host: matilda.example.com\n"
            "        port: 443\n"
            "        protocol: rest\n"
            "        enforcement: enforce\n"
        )
        composed_full = json.dumps({"policy": {"network_policies": {"_provider_matilda": {"endpoints": [endpoint]}}}})
        # The post-reload active policy: exactly the rendered profile policy.
        desired = json.dumps({"policy": {"network_policies": {"matilda": {"endpoints": [endpoint]}}}})
        with (
            patch("sandboxctl.policy.osh.policy_get_base", side_effect=[_DRIFTED, desired, desired]),
            patch("sandboxctl.policy.osh.policy_get_full", return_value=composed_full),
            patch("sandboxctl.policy.osh.policy_set") as policy_set,
        ):
            result = fix_policy_drift("dev", config)
        assert result.success
        policy_set.assert_called_once()
        assert "redundant" in result.details
        assert "_provider_matilda" in result.details
