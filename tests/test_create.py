"""Tests for sandbox creation module."""

from __future__ import annotations

import base64
import json
import re
import subprocess
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest
import yaml

from sandboxctl.associations import AssociationStoreError
from sandboxctl.config import CustomProviderConfig, GatewayEntry, OpencodeConfig
from sandboxctl.create import (
    ProviderPlan,
    _auth_entry_fingerprint,
    _inject_opencode_auth_content,
    _inject_opencode_config_content,
    _refresh_opencode_configuration,
    _remove_opencode_auth_entry,
    clone_repos,
    create_sandbox,
    generate_workspace,
    post_launch_setup,
    resolve_build_context,
    setup_providers,
    stage_agents,
    stage_claude_settings,
    stage_claude_state,
    stage_credentials,
    stage_opencode_agents,
    stage_opencode_commands,
    stage_opencode_config,
    stage_opencode_plugins,
    stage_skills,
)
from sandboxctl.models import Profile, SandboxConfig, SshHostConfig, WorkspaceConfig
from sandboxctl.openshell import SandboxError, SshAliasAmbiguityError


@pytest.fixture(autouse=True)
def _benign_exec_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default success outcome for osh.sandbox_exec_pipe_result.

    Failure-loud injections (OPENCODE_CONFIG_CONTENT, auth.json) check the
    exec outcome; tests that don't care get a benign success so unpatched
    calls never reach a real gateway. Tests may override with their own
    patch — nested patches take precedence.
    """
    from sandboxctl import openshell as osh

    ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
    monkeypatch.setattr(osh, "sandbox_exec_pipe_result", MagicMock(return_value=ok))
    # create preflights local SSH ambiguity by reading the user's real
    # ~/.config/openshell/ssh_config. Keep the unit suite deterministic; tests
    # that exercise ambiguity patch this explicitly.
    monkeypatch.setattr(osh, "ssh_alias_ambiguity", MagicMock(return_value=None))


class TestStageSkills:
    def test_copies_skills(self, tmp_path: Path) -> None:
        skills_src = tmp_path / "home" / ".claude" / "skills"
        skills_src.mkdir(parents=True)
        (skills_src / "my-skill").mkdir()
        (skills_src / "my-skill" / "SKILL.md").write_text("skill content")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_skills(stage_dir)

        assert count == 1
        assert (stage_dir / ".claude" / "skills" / "my-skill" / "SKILL.md").exists()

    def test_no_skills_dir(self, tmp_path: Path) -> None:
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_skills(stage_dir)

        assert count == 0

    def test_allowlist_stages_only_selected(self, tmp_path: Path) -> None:
        """A non-empty allowlist stages only the named skills (#118)."""
        skills_src = tmp_path / "home" / ".claude" / "skills"
        skills_src.mkdir(parents=True)
        for skill in ("wanted", "unwanted", "also-unwanted"):
            (skills_src / skill).mkdir()
            (skills_src / skill / "SKILL.md").write_text("x")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_skills(stage_dir, ["wanted"])

        assert count == 1
        assert (stage_dir / ".claude" / "skills" / "wanted" / "SKILL.md").exists()
        assert not (stage_dir / ".claude" / "skills" / "unwanted").exists()

    def test_empty_allowlist_stages_all(self, tmp_path: Path) -> None:
        """An empty allowlist preserves the stage-all default (#118)."""
        skills_src = tmp_path / "home" / ".claude" / "skills"
        skills_src.mkdir(parents=True)
        for skill in ("a", "b"):
            (skills_src / skill).mkdir()
            (skills_src / skill / "SKILL.md").write_text("x")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_skills(stage_dir, [])

        assert count == 2


class TestStageAgents:
    def test_copies_agents(self, tmp_path: Path) -> None:
        agents_src = tmp_path / "home" / ".claude" / "agents"
        agents_src.mkdir(parents=True)
        (agents_src / "my-agent.md").write_text("agent definition")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_agents(stage_dir)

        assert count == 1
        assert (stage_dir / ".claude" / "agents" / "my-agent.md").exists()

    def test_no_agents_dir(self, tmp_path: Path) -> None:
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_agents(stage_dir)

        assert count == 0

    def test_allowlist_stages_only_selected(self, tmp_path: Path) -> None:
        """A non-empty allowlist stages only the named agents (#119)."""
        agents_src = tmp_path / "home" / ".claude" / "agents"
        agents_src.mkdir(parents=True)
        for agent in ("keep.md", "drop.md"):
            (agents_src / agent).write_text("agent")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
            count = stage_agents(stage_dir, ["keep.md"])

        assert count == 1
        assert (stage_dir / ".claude" / "agents" / "keep.md").exists()
        assert not (stage_dir / ".claude" / "agents" / "drop.md").exists()


class TestStageClaudeSettings:
    def test_generates_settings_from_profile(self, tmp_path: Path) -> None:
        profile = Profile(
            name="test",
            sandbox=SandboxConfig(model="claude-opus-4-20250514"),
            workspace=WorkspaceConfig(theme="Cobalt2"),
        )
        config = MagicMock(default_model="claude-sonnet-4-20250514", default_theme="dark")

        stage_claude_settings(tmp_path, profile, config)

        settings_path = tmp_path / ".claude" / "settings.json"
        assert settings_path.exists()
        data = json.loads(settings_path.read_text())
        assert data["model"] == "claude-opus-4-20250514"
        assert data["theme"] == "Cobalt2"

    def test_falls_back_to_config_defaults(self, tmp_path: Path) -> None:
        profile = Profile(name="test")
        config = MagicMock(default_model="claude-sonnet-4-20250514", default_theme="dark")

        stage_claude_settings(tmp_path, profile, config)

        data = json.loads((tmp_path / ".claude" / "settings.json").read_text())
        assert data["model"] == "claude-sonnet-4-20250514"
        assert data["theme"] == "dark"


class TestStageClaudeState:
    def test_generates_state_file(self, tmp_path: Path) -> None:
        stage_claude_state(tmp_path)

        state_path = tmp_path / ".claude.json"
        assert state_path.exists()
        data = json.loads(state_path.read_text())
        assert data["hasCompletedOnboarding"] is True
        assert data["autoUpdates"] is False


class TestStageCredentials:
    def test_stages_ssh_key(self, tmp_path: Path) -> None:
        ssh_key = tmp_path / "key"
        ssh_key.write_text("private")
        ssh_key_pub = tmp_path / "key.pub"
        ssh_key_pub.write_text("public")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        config = MagicMock(ssh_key=ssh_key)
        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
            staged = stage_credentials(stage_dir, config)

        assert "SSH key" in staged
        assert (stage_dir / ".ssh" / "id_ed25519").exists()
        assert (stage_dir / ".ssh" / "id_ed25519.pub").exists()

    def test_stages_ssh_config(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "config").write_text("Host *\n")

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        config = MagicMock(ssh_key=MagicMock(exists=MagicMock(return_value=False)))
        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_credentials(stage_dir, config)

        assert "SSH config" in staged
        assert (stage_dir / ".ssh" / "config").exists()

    def test_nothing_to_stage(self, tmp_path: Path) -> None:
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        config = MagicMock(ssh_key=MagicMock(exists=MagicMock(return_value=False)))
        with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
            staged = stage_credentials(stage_dir, config)

        assert staged == []


class TestResolveBuildContext:
    def test_image_returns_string(self) -> None:
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/sandbox:latest"))
        config = MagicMock()
        result, cleanup = resolve_build_context(profile, config)
        assert result == "ghcr.io/org/sandbox:latest"
        assert cleanup is None

    def test_containerfile_image_ref_detected(self) -> None:
        profile = Profile(name="test", sandbox=SandboxConfig(containerfile="ghcr.io/org/sandbox:latest"))
        config = MagicMock()
        result, cleanup = resolve_build_context(profile, config)
        assert result == "ghcr.io/org/sandbox:latest"
        assert cleanup is None

    def test_default_containerfile(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        (profiles_dir / "test").mkdir(parents=True)
        (profiles_dir / "test" / "Containerfile").write_text("FROM ubuntu")

        profile = Profile(name="test")
        config = MagicMock(profiles_dir=profiles_dir, config_dir=tmp_path)

        result, cleanup = resolve_build_context(profile, config)
        assert result == profiles_dir / "test"
        assert cleanup is None

    def test_missing_containerfile(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(parents=True)

        profile = Profile(name="test")
        config = MagicMock(profiles_dir=profiles_dir, config_dir=tmp_path)

        with pytest.raises(FileNotFoundError, match="Containerfile not found"):
            resolve_build_context(profile, config)

    def test_custom_containerfile(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        (profiles_dir / "test").mkdir(parents=True)
        (profiles_dir / "test" / "Custom.containerfile").write_text("FROM fedora")
        (profiles_dir / "test" / "extra.sh").write_text("#!/bin/bash")

        profile = Profile(name="test", sandbox=SandboxConfig(containerfile="Custom.containerfile"))
        config = MagicMock(profiles_dir=profiles_dir, config_dir=tmp_path)

        result, cleanup = resolve_build_context(profile, config)
        assert isinstance(result, Path)
        assert cleanup is not None
        assert (result / "Dockerfile").is_symlink()


class TestGenerateProviderYaml:
    def test_vertex_provider(self, tmp_path: Path) -> None:
        config = MagicMock(
            vertex_project_id="my-project",
            config_dir=tmp_path,
        )
        with (
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.osh.settings_set"),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
        ):
            providers = setup_providers(config)
        assert "vertex-claude" in providers
        mock_import.assert_called_once()
        yaml_path = mock_import.call_args[0][0]
        assert mock_import.call_args[0][1] == "google-vertex-ai"
        mock_create.assert_called_once_with(
            "vertex-claude", "google-vertex-ai", from_gcloud_adc=True, gateway=None, identity=ANY
        )

        # The OpenShell 0.1 profile supplies the ADC credential schema before
        # sandboxctl creates the provider from it.
        assert yaml_path.exists()
        yaml_content = yaml_path.read_text()
        assert "id: google-vertex-ai" in yaml_content
        assert "gcloud_adc_token" in yaml_content
        assert "*-aiplatform.googleapis.com" in yaml_content

    def test_vertex_provider_yaml_replaces_legacy_profile(self, tmp_path: Path) -> None:
        """OpenShell 0.1 profile replaces the legacy non-ADC Vertex profile."""
        from sandboxctl.create import _ensure_vertex_provider_yaml

        providers_dir = tmp_path / "providers"
        providers_dir.mkdir(parents=True)
        stale = providers_dir / "google-vertex-ai.yaml"
        stale.write_text("id: vertex-claude\nendpoints: []\n")

        _ensure_vertex_provider_yaml(tmp_path)

        assert "id: google-vertex-ai" in stale.read_text()
        assert "gcloud_adc_token" in stale.read_text()

    def test_anthropic_direct_provider(self, tmp_path: Path) -> None:
        config = MagicMock(vertex_project_id="", keychain_github="sandboxctl-github-token", config_dir=tmp_path)

        def credential_for(service: str, account: str) -> str | None:
            if account == "anthropic-api-key":
                return "sk-test"
            return None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            providers = setup_providers(config)
        assert "anthropic-direct" in providers
        mock_create.assert_called_once_with(
            "anthropic-direct", "anthropic", "ANTHROPIC_API_KEY=sk-test", gateway=None, identity=ANY
        )

    def test_github_provider_rehydrated_from_keychain(self, tmp_path: Path) -> None:
        config = MagicMock(vertex_project_id="", keychain_github="sandboxctl-github-token", config_dir=tmp_path)
        with (
            patch("sandboxctl.create.get_credential", return_value="token"),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
        ):
            providers = setup_providers(config)

        assert providers[0] == "github"
        profile_path = mock_import.call_args[0][0]
        assert mock_import.call_args[0][1] == "github"
        assert "id: github" in profile_path.read_text()
        mock_create.assert_any_call("github", "github", "GITHUB_TOKEN=token", gateway=None, identity=ANY)

    def test_provider_profile_inherits_rendered_policy_enforcement(self, tmp_path: Path) -> None:
        policy = tmp_path / "policy.yaml"
        policy.write_text(
            """\
network_policies:
  github:
    endpoints:
      - host: api.github.com
        port: 443
        enforcement: audit
      - host: api.github.com
        port: 443
        path: /graphql
        enforcement: audit
  git:
    host: github.com
    port: 443
    enforcement: audit
"""
        )
        config = MagicMock(vertex_project_id="", keychain_github="sandboxctl-github-token", config_dir=tmp_path)
        with (
            patch("sandboxctl.create.get_credential", return_value="token"),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_create"),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
        ):
            setup_providers(config, policy)

        profile = yaml.safe_load(mock_import.call_args[0][0].read_text())
        assert [endpoint["enforcement"] for endpoint in profile["endpoints"]] == ["audit", "audit", "audit"]

    def test_provider_profile_preserves_synced_keys_when_policy_silent(self, tmp_path: Path) -> None:
        """A create whose policy omits an endpoint must not strip synced keys.

        Provider profiles are global but the sync is per-create: without
        carry-over, creating a profile that never mentions the provider's
        host:port resets tls/allow_uninspected_credentials to the template
        defaults, and the gateway's startup endpoint-ambiguity preflight then
        rejects sandboxes whose stored policies still declare the synced
        values (observed in the wild: network profile synced tls: skip,
        a later osac create wiped it, gateway crash-looped).
        """
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        tls_policy = tmp_path / "policy-tls.yaml"
        tls_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: enforce
        tls: skip
        allow_uninspected_credentials: true
"""
        )
        silent_policy = tmp_path / "policy-silent.yaml"
        silent_policy.write_text(
            "network_policies:\n  unifi:\n    endpoints:\n      - host: unifi.ui.com\n        port: 443\n"
        )

        # First create (network-like profile): syncs tls keys into the profile.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, tls_policy)
        synced = yaml.safe_load(path.read_text())["endpoints"][0]
        assert synced["tls"] == "skip"
        assert synced["allow_uninspected_credentials"] is True

        # Second create (osac-like profile): policy silent about the endpoint.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, silent_policy)
        carried = yaml.safe_load(path.read_text())["endpoints"][0]
        assert carried["tls"] == "skip", "silent policy must not strip synced tls"
        assert carried["allow_uninspected_credentials"] is True
        assert carried["enforcement"] == "enforce"

    def test_provider_profile_merges_carried_and_declared_keys(self, tmp_path: Path) -> None:
        """A partially-silent policy must not drop previously synced keys.

        Regression: when the policy declared the endpoint but set only one
        key (e.g. enforcement), the carry-over was skipped entirely and
        previously synced tls/allow_uninspected_credentials were reset to
        template defaults — reintroducing the endpoint-ambiguity gateway
        crash loop #241 fixed. Declared keys must win; silent keys carry.
        """
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        tls_policy = tmp_path / "policy-tls.yaml"
        tls_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: enforce
        tls: skip
        allow_uninspected_credentials: true
"""
        )
        partial_policy = tmp_path / "policy-partial.yaml"
        partial_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: audit
"""
        )

        # First create: syncs tls/allow_uninspected_credentials into the profile.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, tls_policy)
        synced = yaml.safe_load(path.read_text())["endpoints"][0]
        assert synced["tls"] == "skip"
        assert synced["allow_uninspected_credentials"] is True

        # Second create: policy declares the endpoint but only sets enforcement.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, partial_policy)
        merged = yaml.safe_load(path.read_text())["endpoints"][0]
        assert merged["enforcement"] == "audit", "declared key must win"
        assert merged["tls"] == "skip", "silent key must carry over"
        assert merged["allow_uninspected_credentials"] is True

    def test_provider_profile_silent_policy_keeps_carried_audit_enforcement(self, tmp_path: Path) -> None:
        """A silent policy must not force enforcement back to the template default.

        ``enforcement`` is deliberately in the carry set (gateway-ambiguity
        preflight, #241): if an earlier create synced ``enforcement: audit``
        into the managed profile, a later create whose policy is silent about
        the endpoint keeps ``audit`` rather than resetting to the template's
        ``enforce``. This is a fail-weaker default shift by design — pinned
        here so any change to it is a conscious decision, not drift.
        """
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        audit_policy = tmp_path / "policy-audit.yaml"
        audit_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: audit
"""
        )
        silent_policy = tmp_path / "policy-silent.yaml"
        silent_policy.write_text(
            "network_policies:\n  unifi:\n    endpoints:\n      - host: unifi.ui.com\n        port: 443\n"
        )

        # First create: policy declares enforcement: audit for the endpoint.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, audit_policy)
        synced = yaml.safe_load(path.read_text())["endpoints"][0]
        assert synced["enforcement"] == "audit"

        # Second create: policy silent about the endpoint — carried audit persists.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, silent_policy)
        carried = yaml.safe_load(path.read_text())["endpoints"][0]
        assert carried["enforcement"] == "audit", "silent policy must keep carried audit"

    def test_provider_profile_declared_enforce_overrides_carried_audit(self, tmp_path: Path) -> None:
        """An explicit policy declaration must win over a carried weaker value.

        Carried settings only fill in for keys the policy is silent about;
        when the policy declares ``enforcement: enforce`` the declared value
        overrides a previously carried ``audit``.
        """
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        audit_policy = tmp_path / "policy-audit.yaml"
        audit_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: audit
"""
        )
        enforce_policy = tmp_path / "policy-enforce.yaml"
        enforce_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: enforce
"""
        )

        # First create: policy declares enforcement: audit.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, audit_policy)
        synced = yaml.safe_load(path.read_text())["endpoints"][0]
        assert synced["enforcement"] == "audit"

        # Second create: policy explicitly declares enforce — declared wins.
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, enforce_policy)
        merged = yaml.safe_load(path.read_text())["endpoints"][0]
        assert merged["enforcement"] == "enforce", "declared enforcement must override carried audit"

    def test_provider_profile_declared_tls_overrides_carried_tls(self, tmp_path: Path) -> None:
        """When policy declares tls, its value wins over the carried one."""
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        tls_policy = tmp_path / "policy-tls.yaml"
        tls_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: enforce
        tls: skip
"""
        )
        tls_flip_policy = tmp_path / "policy-flip.yaml"
        tls_flip_policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        tls: strict
"""
        )

        _ensure_provider_yaml(tmp_path, "example", provider_yaml, tls_policy)
        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, tls_flip_policy)
        merged = yaml.safe_load(path.read_text())["endpoints"][0]
        assert merged["tls"] == "strict", "declared tls must override carried tls"

    def test_provider_profile_without_existing_profile_uses_policy_only(self, tmp_path: Path) -> None:
        """No existing provider profile to carry from: policy settings apply as before."""
        from sandboxctl.create import _ensure_provider_yaml

        provider_yaml = """\
id: example
description: Custom OpenAI-compatible provider (sandboxctl-managed)
endpoints:
  - host: api.example.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""
        policy = tmp_path / "policy.yaml"
        policy.write_text(
            """\
network_policies:
  example:
    endpoints:
      - host: api.example.com
        port: 443
        enforcement: audit
"""
        )

        path = _ensure_provider_yaml(tmp_path, "example", provider_yaml, policy)
        endpoint = yaml.safe_load(path.read_text())["endpoints"][0]
        assert endpoint["enforcement"] == "audit"
        assert "tls" not in endpoint
        assert "allow_uninspected_credentials" not in endpoint

    def test_github_provider_skipped_without_keychain_token(self, tmp_path: Path) -> None:
        config = MagicMock(vertex_project_id="", keychain_github="sandboxctl-github-token", config_dir=tmp_path)
        with (
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            providers = setup_providers(config)

        assert providers == []
        mock_create.assert_not_called()

    def test_reserved_custom_provider_rejected_before_provider_mutation(self, tmp_path: Path) -> None:
        """A custom ``github`` provider must not replace the built-in one."""
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network_policies: {}\n")
        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            vertex_region="global",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
            keychain_github="sandboxctl-github-token",
        )
        config.opencode = OpencodeConfig(
            custom_providers={
                "github": CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                )
            }
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.get_credential", return_value="token"),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_provider_create,
            patch("sandboxctl.create.osh.settings_set") as mock_settings,
            patch("sandboxctl.create.osh.sandbox_create") as mock_sandbox_create,
            pytest.raises(SandboxError, match="reserved built-in gateway provider"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_import.assert_not_called()
        mock_provider_create.assert_not_called()
        mock_settings.assert_not_called()
        mock_sandbox_create.assert_not_called()
        # The built-in GitHub profile was never (over)written.
        assert not (tmp_path / "providers" / "github.yaml").exists()


class TestOpencodeConfigInjection:
    """Upsert semantics + auth.json + per-model context limits."""

    @staticmethod
    def _assert_valid_bash(script: str) -> None:
        """The injected script must be valid bash.

        A regression (2026-11-20) shipped an unclosed brace group: the shell
        aborted with 'syntax error: unexpected end of file' while the
        stdout-only exec helper silently discarded the failure — the
        injection reported success and did nothing.
        """
        import subprocess

        result = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True, check=False)
        assert result.returncode == 0, f"invalid bash script: {result.stderr}"

    def test_config_content_upserts_instead_of_skip(self) -> None:
        """Re-injection must replace an existing export, not skip-if-present.

        The old grep guard meant a regenerated patch (new models, provider
        changes) never reached running sandboxes — same failure mode as the
        rotated-credential bug fixed in c967321.
        """
        ok = MagicMock(exit_code=0, stdout="OpenCode config content: configured\n", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec:
            _inject_opencode_config_content("mybox", {"model": "x"})
        script = mock_exec.call_args[0][1]
        self._assert_valid_bash(script)
        assert r"sed -i '/^[[:space:]]*export[[:space:]]\+OPENCODE_CONFIG_CONTENT=/d'" in script
        assert "grep -q OPENCODE_CONFIG_CONTENT" not in script
        assert "OPENCODE_CONFIG_CONTENT" in script
        # The %s placeholder survives the outer printf: the transport uses
        # %%s so the written rc line is `printf %s <b64> | base64 -d`.
        assert "printf %%s" in script
        assert "printf %s " not in script

    def test_config_content_injection_failure_is_loud(self) -> None:
        """A failing injection must raise, not silently do nothing."""
        bad = MagicMock(exit_code=2, stdout="", stderr="bash: line 2: syntax error: unexpected end of file")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=bad):
            with pytest.raises(SandboxError, match="injection failed"):
                _inject_opencode_config_content("mybox", {"model": "x"})

    def test_config_content_append_failure_not_masked(self, tmp_path: Path) -> None:
        """A failed append to .bashrc must fail the script (no masking echo).

        The old form chained with `;` and ended in a success echo, so only
        the echo's status was observed and a failed `printf >> .bashrc`
        reported success. The `&&` chain now skips the echo on failure.
        """
        ok = MagicMock(exit_code=0, stdout="OpenCode config content: configured\n", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec:
            _inject_opencode_config_content("mybox", {"model": "x"})
        script = mock_exec.call_args[0][1]

        # Missing .bashrc is tolerated: sed failure does not fail the script.
        rc_path = tmp_path / ".bashrc"
        localized = script.replace("/sandbox/.bashrc", str(rc_path))
        result = subprocess.run(["bash", "-c", localized], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert rc_path.read_text().startswith("export OPENCODE_CONFIG_CONTENT=")
        # The rc line round-trips with a literal `printf %s` placeholder.
        assert "printf %s " in rc_path.read_text()

        # An unwritable target (append fails) must fail the whole script.
        blocked = tmp_path / "blocked"
        blocked.mkdir()
        blocked_rc = blocked / ".bashrc"
        blocked_rc.mkdir()  # a directory: `>>` cannot append to it
        failing = script.replace("/sandbox/.bashrc", str(blocked_rc))
        result = subprocess.run(["bash", "-c", failing], capture_output=True, text=True)
        assert result.returncode != 0
        assert "configured" not in result.stdout

    def test_config_content_round_trips_hostile_json(self, tmp_path: Path) -> None:
        """JSON with quotes/metachars must source cleanly and round-trip exactly.

        The old single-quoted form was terminated early by any single quote
        in the payload: sourcing .bashrc failed with ``unexpected EOF`` and
        every subsequent export line was silently skipped. Regression test
        executed in real bash, mirroring the TestUpsertBashrcExport style
        in tests/test_credentials.py.
        """
        patch_obj = {
            "description": "Reviewer — don't nitpick",
            "double": 'a "quoted" value',
            "dollar": "$HOME ${VAR} $(id)",
            "backtick": "back`tick` `id`",
            "backslash": "back\\slash and % percent",
            "unicode": "unicode-é中",
        }
        ok = MagicMock(exit_code=0, stdout="OpenCode config content: configured\n", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec:
            _inject_opencode_config_content("mybox", patch_obj)
        script = mock_exec.call_args[0][1]

        # The JSON payload never appears literally in the transport script.
        payload = json.dumps(patch_obj)
        assert payload not in script
        assert "don't" not in script

        # A subsequent export line must still source after the config line —
        # this is exactly what the old quoting bug broke.
        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("export OPENCODE_PERMISSION=plan\n")
        localized = script.replace("/sandbox/.bashrc", str(rc_path))
        result = subprocess.run(["bash", "-c", localized], check=True, capture_output=True, text=True)
        assert "configured" in result.stdout

        source_result = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; printf "%s" "$OPENCODE_CONFIG_CONTENT"; printf "\\n%s" "$OPENCODE_PERMISSION"',
                "_",
                str(rc_path),
            ],
            capture_output=True,
            text=True,
        )
        assert source_result.returncode == 0, source_result.stderr
        assert source_result.stderr == ""
        lines = source_result.stdout.split("\n")
        assert json.loads(lines[0]) == patch_obj
        assert lines[1] == "plan"
        # The plaintext JSON is never written to the profile.
        assert payload not in rc_path.read_text()

    def test_config_content_round_trip_replaces_existing_export(self, tmp_path: Path) -> None:
        """Upsert: a stale decode-at-source export line is replaced, not duplicated."""
        ok = MagicMock(exit_code=0, stdout="OpenCode config content: configured\n", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec:
            _inject_opencode_config_content("mybox", {"model": "first"})
            _inject_opencode_config_content("mybox", {"model": "second"})
        script = mock_exec.call_args[0][1]

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("")
        localized = script.replace("/sandbox/.bashrc", str(rc_path))
        for _ in range(2):
            subprocess.run(["bash", "-c", localized], check=True, capture_output=True, text=True)

        contents = rc_path.read_text()
        assert contents.count("export OPENCODE_CONFIG_CONTENT=") == 1
        source_result = subprocess.run(
            ["bash", "-c", 'source "$1"; printf "%s" "$OPENCODE_CONFIG_CONTENT"', "_", str(rc_path)],
            capture_output=True,
            text=True,
        )
        assert source_result.returncode == 0, source_result.stderr
        assert json.loads(source_result.stdout) == {"model": "second"}

    def test_auth_content_writes_auth_json(self) -> None:
        """opencode reads ~/.local/share/opencode/auth.json, not an env var."""
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        absent = MagicMock(exit_code=1, stdout="", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(absent, ok)
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "k"}})
        script = mock_exec.call_args[0][1]
        self._assert_valid_bash(script)
        assert "/sandbox/.local/share/opencode/auth.json" in script
        assert "chmod 600" in script
        # auth.json is replaced atomically (temp + rename), never truncated in
        # place: a failed write leaves the previous store intact.
        assert 'atmp="${auth}.tmp.$$"' in script
        assert '> "$atmp"' in script
        assert 'mv "$atmp" "$auth"' in script
        assert "> /sandbox/.local/share/opencode/auth.json" not in script
        # Ownership is recorded for later verified revocation.
        assert ".sandboxctl-managed-auth" in script
        # Legacy dead env-var export from older sandboxctl versions is removed.
        assert "sed -i '/^export OPENCODE_AUTH_CONTENT=/d'" in script

    @staticmethod
    def _auth_exec_side_effect(
        read_outcome: MagicMock, write_outcome: MagicMock, read_error: Exception | None = None
    ) -> Callable:
        """Route auth.json/registry reads vs the combined write to outcomes."""
        auth_marker = "opencode/auth.json"
        registry_marker = ".sandboxctl-managed-auth"

        def _exec(name: str, script: str, **kwargs: object) -> MagicMock:
            if registry_marker in script and "cat " in script:
                return MagicMock(
                    exit_code=0,
                    stdout="__SCTL_AUTH_REGISTRY_MISSING__\n",
                    stderr="",
                )
            if auth_marker in script and "cat " in script:
                if read_error is not None:
                    raise read_error
                return read_outcome
            return write_outcome

        return _exec

    @staticmethod
    def _decoded_auth_payload(script: str) -> dict:
        """Extract the JSON auth payload from the atomic write script.

        The script now writes two base64 blobs (ownership registry first,
        auth.json second); select the one that decodes to a JSON object.
        """
        blobs = re.findall(r"printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d >", script)
        for blob in blobs:
            try:
                payload = json.loads(base64.b64decode(blob))
            except ValueError:
                continue
            if isinstance(payload, dict):
                return payload
        msg = f"no JSON auth payload found in script: {script[:200]}"
        raise AssertionError(msg)

    def test_auth_content_preserves_existing_providers(self) -> None:
        """A user's `opencode auth login` entries must survive re-injection.

        auth.json is the sandbox's real opencode credential store; overwriting
        it on every `doctor --fix` silently dropped credentials the user added
        for other providers.
        """
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        existing = json.dumps({"other-provider": {"type": "api", "key": "x"}})
        read = MagicMock(exit_code=0, stdout=existing, stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(read, ok)
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "k"}})
        script = mock_exec.call_args[0][1]
        self._assert_valid_bash(script)
        assert self._decoded_auth_payload(script) == {
            "opencode-go": {"type": "api", "key": "k"},
            "other-provider": {"type": "api", "key": "x"},
        }

    def test_auth_content_new_value_wins_on_conflict(self) -> None:
        """Conflicting providers are replaced; other keys survive."""
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        existing = json.dumps(
            {
                "opencode-go": {"type": "api", "key": "stale"},
                "other-provider": {"type": "api", "key": "x"},
            }
        )
        read = MagicMock(exit_code=0, stdout=existing, stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(read, ok)
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "fresh"}})
        assert self._decoded_auth_payload(mock_exec.call_args[0][1]) == {
            "opencode-go": {"type": "api", "key": "fresh"},
            "other-provider": {"type": "api", "key": "x"},
        }

    def test_auth_content_absent_file_writes_new_dict(self) -> None:
        """cat rc != 0 with empty stdout: no existing file, write the new dict."""
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        absent = MagicMock(exit_code=1, stdout="", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(absent, ok)
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "k"}})
        assert self._decoded_auth_payload(mock_exec.call_args[0][1]) == {"opencode-go": {"type": "api", "key": "k"}}

    @pytest.mark.parametrize(
        "existing",
        ["not json at all ", '["a", "list"]'],
        ids=["invalid", "non-object"],
    )
    def test_auth_content_refuses_overwrite_when_existing_unreadable(self, existing: str) -> None:
        """Unparseable/non-object existing auth.json: refuse to overwrite it.

        The old best-effort read swallowed every failure to {}, after which
        the injection overwrote auth.json with only the new entries — a
        transient read failure destroyed the user's stored credentials.
        """
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        read = MagicMock(exit_code=0, stdout=existing, stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(read, ok)
            with pytest.raises(SandboxError, match="refusing to overwrite"):
                _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "k"}})
        # No write script was executed: only the read call happened.
        assert mock_exec.call_count == 1
        assert 'cat "$f"' in mock_exec.call_args[0][1]
        # The unusable content is never echoed into the error path.
        assert existing.strip() not in str(mock_exec.call_args)

    def test_auth_content_read_failure_preserves_file(self) -> None:
        """An exec/transport failure while reading must not clobber auth.json."""
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(MagicMock(), ok, read_error=RuntimeError("boom"))
            with pytest.raises(SandboxError, match="refusing to overwrite"):
                _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "k"}})
        assert mock_exec.call_count == 1
        assert 'cat "$f"' in mock_exec.call_args[0][1]

    def test_auth_content_secrets_not_in_transport_script(self) -> None:
        """Plaintext credentials must never appear in the script (base64 only)."""
        ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
        secret = "sk-super-secret-value"
        existing = json.dumps({"other-provider": {"type": "api", "key": "another-secret"}})
        read = MagicMock(exit_code=0, stdout=existing, stderr="")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            mock_exec.side_effect = self._auth_exec_side_effect(read, ok)
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": secret}})
        script = mock_exec.call_args[0][1]
        assert secret not in script
        assert "another-secret" not in script
        assert json.dumps({"opencode-go": {"type": "api", "key": secret}}) not in script

    @staticmethod
    def _real_auth_exec(root: Path) -> Callable:
        """Run generated auth scripts against temporary files with real bash."""

        def _exec(_name: str, script: str, **_kwargs: object) -> MagicMock:
            result = subprocess.run(
                ["bash", "-c", script.replace("/sandbox", str(root))],
                capture_output=True,
                text=True,
            )
            return MagicMock(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)

        return _exec

    def test_auth_removal_deletes_only_verified_managed_entry(self, tmp_path: Path) -> None:
        """The entry sandboxctl injected is removed; other providers survive."""
        auth_path = tmp_path / ".local/share/opencode/auth.json"
        registry_path = tmp_path / ".local/share/opencode/.sandboxctl-managed-auth"
        exec_real = self._real_auth_exec(tmp_path)
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_real):
            _inject_opencode_auth_content("mybox", {"opencode-go": {"type": "api", "key": "go-secret"}})
        data = json.loads(auth_path.read_text())
        data["anthropic"] = {"type": "api", "key": "user-anthropic"}
        auth_path.write_text(json.dumps(data))

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_real):
            removal = _remove_opencode_auth_entry("mybox", "opencode-go")

        assert removal.status == "removed"
        assert json.loads(auth_path.read_text()) == {"anthropic": {"type": "api", "key": "user-anthropic"}}
        assert registry_path.read_text() == ""

    def test_auth_removal_preserves_user_created_entry(self, tmp_path: Path) -> None:
        """An `opencode auth login` entry is not sandboxctl's to delete."""
        auth_dir = tmp_path / ".local/share/opencode"
        auth_dir.mkdir(parents=True)
        auth_path = auth_dir / "auth.json"
        registry_path = auth_dir / ".sandboxctl-managed-auth"
        original = {"opencode-go": {"type": "api", "key": "user-created"}}
        auth_path.write_text(json.dumps(original))
        registry_path.write_text("")

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._real_auth_exec(tmp_path)):
            removal = _remove_opencode_auth_entry("mybox", "opencode-go")

        assert removal.status == "not-managed"
        assert "not created by sandboxctl" in removal.detail
        assert json.loads(auth_path.read_text()) == original

    def test_auth_removal_without_registry_reports_ownership_unknown(self, tmp_path: Path) -> None:
        """Pre-upgrade managed entries cannot be proven and are not deleted."""
        auth_dir = tmp_path / ".local/share/opencode"
        auth_dir.mkdir(parents=True)
        auth_path = auth_dir / "auth.json"
        original = {"opencode-go": {"type": "api", "key": "legacy"}}
        auth_path.write_text(json.dumps(original))

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._real_auth_exec(tmp_path)):
            removal = _remove_opencode_auth_entry("mybox", "opencode-go")

        assert removal.status == "ownership-unknown"
        assert "not removed" in removal.detail
        assert json.loads(auth_path.read_text()) == original

    def test_auth_removal_of_edited_entry_is_preserved(self, tmp_path: Path) -> None:
        """A later user edit changes the value fingerprint and blocks removal."""
        auth_dir = tmp_path / ".local/share/opencode"
        auth_dir.mkdir(parents=True)
        auth_path = auth_dir / "auth.json"
        registry_path = auth_dir / ".sandboxctl-managed-auth"
        original = {"opencode-go": {"type": "api", "key": "edited-by-user"}}
        auth_path.write_text(json.dumps(original))
        registry_path.write_text(f"opencode-go {_auth_entry_fingerprint({'type': 'api', 'key': 'original'})}\n")

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._real_auth_exec(tmp_path)):
            removal = _remove_opencode_auth_entry("mybox", "opencode-go")

        assert removal.status == "edited"
        assert "left in place" in removal.detail
        assert json.loads(auth_path.read_text()) == original

    def test_auth_write_failure_leaves_auth_json_intact(self, tmp_path: Path) -> None:
        """Atomic replacement: a failed write never truncates the store."""
        auth_dir = tmp_path / ".local/share/opencode"
        auth_dir.mkdir(parents=True)
        auth_path = auth_dir / "auth.json"
        registry_path = auth_dir / ".sandboxctl-managed-auth"
        original = {
            "opencode-go": {"type": "api", "key": "go-secret"},
            "anthropic": {"type": "api", "key": "user-anthropic"},
        }
        auth_path.write_text(json.dumps(original))
        registry_path.write_text(f"opencode-go {_auth_entry_fingerprint(original['opencode-go'])}\n")
        auth_dir.chmod(0o500)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._real_auth_exec(tmp_path)):
                with pytest.raises(SandboxError, match="revocation failed"):
                    _remove_opencode_auth_entry("mybox", "opencode-go")
        finally:
            auth_dir.chmod(0o700)
        assert json.loads(auth_path.read_text()) == original
        assert not list(auth_dir.glob("*.tmp.*"))

    def test_custom_provider_models_carry_context_limits(self) -> None:
        """Configured context_windows land as per-model limits in the patch."""
        provider = CustomProviderConfig(
            base_url="https://api.example.com/v1",
            display_name="Example",
            models=["m-1m", "m-std"],
            api_key_env="EXAMPLE_KEY",
            context_windows={"m-1m": 1000000},
        )
        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.go = False
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value={"example": provider}),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            _refresh_opencode_configuration("mybox", config, None)

        # Find the OPENCODE_CONFIG_CONTENT injection and decode its payload.
        config_scripts = [
            call.args[1] for call in mock_exec.call_args_list if "OPENCODE_CONFIG_CONTENT" in call.args[1]
        ]
        assert config_scripts, "OPENCODE_CONFIG_CONTENT was not injected"
        import re as _re

        b64 = _re.search(r"printf %%s ([A-Za-z0-9+/=]+) \| base64 -d", config_scripts[0]).group(1)
        patch_dict = json.loads(base64.b64decode(b64))
        models = patch_dict["provider"]["example"]["models"]
        assert models["m-1m"] == {"limit": {"context": 1000000}}
        assert models["m-std"] == {}

    def test_profile_fragment_non_identity_override_is_allowed(self) -> None:
        """A fragment may refine metadata but not the managed identity.

        ``name`` and model limits are non-identity settings; the generated
        ``baseURL``/``apiKey`` remain sandboxctl-owned.
        """
        from sandboxctl.models import OpencodeProfileConfig

        provider = CustomProviderConfig(
            base_url="https://api.example.com/v1",
            display_name="Example",
            models=["m-1m"],
            api_key_env="EXAMPLE_KEY",
        )
        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.go = False
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={
                    "provider": {
                        "example": {
                            "name": "Profile Override",
                            "models": {"m-1m": {"limit": {"context": 1000000}}},
                            "options": {"apiKey": "{env:EXAMPLE_KEY}"},
                        }
                    }
                }
            ),
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value={"example": provider}),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            _refresh_opencode_configuration("mybox", config, profile)

        config_scripts = [
            call.args[1] for call in mock_exec.call_args_list if "OPENCODE_CONFIG_CONTENT" in call.args[1]
        ]
        assert config_scripts, "OPENCODE_CONFIG_CONTENT was not injected"
        import re as _re

        b64 = _re.search(r"printf %%s ([A-Za-z0-9+/=]+) \| base64 -d", config_scripts[0]).group(1)
        block = json.loads(base64.b64decode(b64))["provider"]["example"]
        # Non-identity overrides survive the deep merge...
        assert block["name"] == "Profile Override"
        assert block["models"]["m-1m"] == {"limit": {"context": 1000000}}
        # ...while the managed identity stays exactly as declared/generated.
        assert block["options"]["apiKey"] == "{env:EXAMPLE_KEY}"
        assert block["npm"] == "@ai-sdk/openai-compatible"
        assert block["options"]["baseURL"] == "https://api.example.com/v1"

    def _cross_provider_override_config(
        self, override: dict
    ) -> tuple[MagicMock, Profile, dict[str, CustomProviderConfig]]:
        from sandboxctl.models import OpencodeProfileConfig

        alpha = CustomProviderConfig(
            base_url="https://alpha.example.com/v1",
            display_name="Alpha",
            models=["m"],
            api_key_env="ALPHA_KEY",
        )
        beta = CustomProviderConfig(
            base_url="https://beta.example.com/v1",
            display_name="Beta",
            models=["m"],
            api_key_env="BETA_KEY",
        )
        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.go = False
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(config={"provider": override}),
        )
        return config, profile, {"alpha": alpha, "beta": beta}

    def test_profile_fragment_cross_provider_credential_is_rejected(self) -> None:
        """A fragment may not point one provider at another provider's key."""
        config, profile, providers = self._cross_provider_override_config(
            {"alpha": {"options": {"apiKey": "{env:BETA_KEY}"}}}
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="apiKey/credential reference.*'alpha'"):
                _refresh_opencode_configuration("mybox", config, profile)

        # Fail before any secret or config write.
        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_cross_provider_endpoint_is_rejected(self) -> None:
        """A fragment may not route one provider through another's endpoint."""
        config, profile, providers = self._cross_provider_override_config(
            {"alpha": {"options": {"baseURL": "https://beta.example.com/v1"}}}
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="baseURL/endpoint.*'alpha'.*https://beta.example.com/v1"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_openai_credential_is_rejected(self) -> None:
        """A managed provider may not borrow an OpenAI account's key."""
        config, profile, providers = self._cross_provider_override_config(
            {"alpha": {"options": {"apiKey": "{env:OPENAI_API_KEY}"}}}
        )
        config.opencode.openai_accounts = ["work"]
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="cannot borrow another provider's or account's credential"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_own_endpoint_move_is_rejected(self) -> None:
        """Even a same-provider endpoint move is refused, not just cross-owner."""
        config, profile, providers = self._cross_provider_override_config(
            {"alpha": {"options": {"baseURL": "https://moved.example.com/v1"}}}
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="baseURL/endpoint.*'alpha'.*moved.example.com"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_trailing_slash_variant_is_rejected(self) -> None:
        """A trailing-slash variant cannot smuggle another provider's endpoint."""
        config, profile, providers = self._cross_provider_override_config(
            {"alpha": {"options": {"baseURL": "https://beta.example.com/v1/"}}}
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="baseURL/endpoint.*beta.example.com/v1/"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_new_provider_cannot_alias_managed_identity(self) -> None:
        """A new provider block may not reuse a managed endpoint or key."""
        config, profile, providers = self._cross_provider_override_config(
            {
                "alias": {
                    "options": {
                        "baseURL": "https://alpha.example.com/v1/",
                        "apiKey": "{env:ALPHA_KEY}",
                    }
                }
            }
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value=providers),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="provider 'alias' uses the endpoint of managed provider"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_new_provider_with_own_identity_is_allowed(self) -> None:
        """A genuinely separate provider block is not blocked by ownership."""
        from sandboxctl.create import _assert_opencode_merged_provider_ownership

        config, profile, providers = self._cross_provider_override_config(
            {
                "alias": {
                    "options": {
                        "baseURL": "https://alias.example.com/v1",
                        "apiKey": "{env:ALIAS_KEY}",
                    }
                }
            }
        )
        with patch("sandboxctl.create.resolved_custom_providers", return_value=providers):
            _assert_opencode_merged_provider_ownership("mybox", config, profile)

    def test_attachment_identity_uses_declared_managed_identity(self) -> None:
        """Registration, injection, and attachments share the declared identity."""
        from sandboxctl.create import (
            _assert_opencode_provider_transition_safe,
            _planned_opencode_attachment_identity,
        )
        from sandboxctl.models import OpencodeProfileConfig

        alpha = CustomProviderConfig(
            base_url="https://alpha.example.com/v1",
            api_key_env="ALPHA_KEY",
        )
        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.enabled_providers = []
        config.opencode.disabled_providers = []
        profile = Profile(
            name="test",
            opencode=OpencodeProfileConfig(
                config={
                    "provider": {
                        "alpha": {
                            "options": {
                                "baseURL": "https://moved.example.com/v1",
                                "apiKey": "{env:ROTATED_ALPHA_KEY}",
                            }
                        }
                    }
                }
            ),
        )
        with patch("sandboxctl.create.resolved_custom_providers", return_value={"alpha": alpha}):
            planned = _planned_opencode_attachment_identity(config, profile)

        # The managed identity is always the declared one; the fragment is
        # rejected before this path in create/doctor, never recorded here.
        assert planned == {"alpha": ("https://alpha.example.com/v1", "ALPHA_KEY")}
        # An identical set is same-endpoint key rotation and remains live-safe.
        _assert_opencode_provider_transition_safe(
            "mybox",
            {"alpha": ("https://alpha.example.com/v1", "ALPHA_KEY")},
            planned,
        )

    def test_profile_fragment_same_endpoint_trailing_slash_is_normalized(self) -> None:
        """A canonical-equal endpoint is accepted and pinned to the declared value."""
        from sandboxctl.models import OpencodeProfileConfig

        provider = CustomProviderConfig(
            base_url="https://api.example.com/v1",
            api_key_env="EXAMPLE_KEY",
        )
        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.go = False
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={"provider": {"example": {"options": {"baseURL": "https://api.example.com/v1/"}}}}
            ),
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value={"example": provider}),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            _refresh_opencode_configuration("mybox", config, profile)

        config_scripts = [
            call.args[1] for call in mock_exec.call_args_list if "OPENCODE_CONFIG_CONTENT" in call.args[1]
        ]
        assert config_scripts, "OPENCODE_CONFIG_CONTENT was not injected"
        import re as _re

        b64 = _re.search(r"printf %%s ([A-Za-z0-9+/=]+) \| base64 -d", config_scripts[0]).group(1)
        block = json.loads(base64.b64decode(b64))["provider"]["example"]
        assert block["options"]["baseURL"] == "https://api.example.com/v1"
        assert block["options"]["apiKey"] == "{env:EXAMPLE_KEY}"

    def test_profile_fragment_managed_openai_account_identity_is_rejected(self) -> None:
        """Generated OpenAI account blocks are managed identities too."""
        from sandboxctl.models import OpencodeProfileConfig

        config = MagicMock()
        config.opencode.openai_accounts = ["work"]
        config.opencode.go = False
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={"provider": {"openai-work": {"options": {"apiKey": "{env:ALPHA_KEY}"}}}}
            ),
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value={}),
            patch("sandboxctl.create.get_credential", return_value="sk-test") as get_credential,
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
        ):
            with pytest.raises(SandboxError, match="apiKey/credential reference.*openai-work"):
                _refresh_opencode_configuration("mybox", config, profile)

        get_credential.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in call.args[1] for call in mock_exec.call_args_list)

    def test_profile_fragment_mlflow_plugins_are_filtered(self) -> None:
        """A [opencode.config] fragment cannot reintroduce the v1 @mlflow plugin."""
        from sandboxctl.models import OpencodeProfileConfig

        config = MagicMock()
        config.opencode.openai_accounts = []
        config.opencode.go = False
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={
                    "plugin": ["@mlflow/opencode", "keep-v1"],
                    "plugins": ["@mlflow/opencode", "keep-v2"],
                    "model": "enmaas/rits/test",
                }
            ),
        )
        ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
        with (
            patch("sandboxctl.create.resolved_custom_providers", return_value={}),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec,
            patch("sandboxctl.create.Path.home", return_value=Path("/nonexistent-home")),
        ):
            _refresh_opencode_configuration("mybox", config, profile)

        config_scripts = [
            call.args[1] for call in mock_exec.call_args_list if "OPENCODE_CONFIG_CONTENT" in call.args[1]
        ]
        assert config_scripts, "OPENCODE_CONFIG_CONTENT was not injected"
        import re as _re

        b64 = _re.search(r"printf %%s ([A-Za-z0-9+/=]+) \| base64 -d", config_scripts[0]).group(1)
        patch_obj = json.loads(base64.b64decode(b64))
        assert patch_obj["plugin"] == ["keep-v1"]
        assert patch_obj["plugins"] == ["keep-v2"]
        # Unrelated fragment keys still merge normally.
        assert patch_obj["model"] == "enmaas/rits/test"


class TestPostLaunchSetup:
    def _make_config(self, tmp_path: Path, vertex: bool = False, gitlab: bool = False) -> MagicMock:
        config = MagicMock(
            vertex_project_id="my-project" if vertex else "",
            vertex_region="us-central1" if vertex else "global",
            providers=MagicMock(vertex_region="us-central1" if vertex else "global"),
            ca_bundle=None,
            ca_paths=[],
            keychain_gitlab="sandboxctl-gitlab-token",
            opencode=MagicMock(openai_accounts=[], go=False),
        )
        return config

    def test_ssh_deprecated_warns_and_emits_no_config(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """#198: [ssh] blocks warn and are ignored — no ProxyCommand writes."""
        config = self._make_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            ssh={"node01.example.com": SshHostConfig(user="root", proxy_host="bastion.example.com")},
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "[ssh]" in captured.err
        assert "deprecated" in captured.err
        assert "~/.ssh/config" in captured.err
        # No ssh config emission whatsoever
        scripts = [str(c) for c in mock_pipe.call_args_list]
        assert not any("ProxyCommand" in s for s in scripts)
        assert not any("nc -X" in s for s in scripts)
        assert not any("/sandbox/.ssh/config" in s for s in scripts)

    def test_no_ssh_deprecation_warning_without_ssh_section(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        assert "deprecated" not in capsys.readouterr().err

    def test_ssh_key_chmod_failure_warns(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """004 FR-002: a failed chmod 600 on the sandbox SSH key is surfaced."""
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe",
                return_value="failed",
            ),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "chmod 600" in captured.out

    def test_ssh_key_chmod_success_is_silent(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """No warning when the chmod probe reports ok."""
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe",
                return_value="ok",
            ),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        assert "WARNING" not in capsys.readouterr().out

    def test_vertex_env_vars_injected(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path, vertex=True)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        vertex_calls = [c for c in mock_pipe.call_args_list if "CLAUDE_CODE_USE_VERTEX" in str(c)]
        assert len(vertex_calls) == 1
        script = vertex_calls[0][0][1]
        assert "CLAUDE_CODE_USE_VERTEX=1" in script
        assert "CLOUD_ML_REGION=us-central1" in script
        assert "ANTHROPIC_VERTEX_PROJECT_ID=my-project" in script

    def test_no_vertex_env_vars_when_not_configured(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path, vertex=False)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        vertex_calls = [c for c in mock_pipe.call_args_list if "CLAUDE_CODE_USE_VERTEX" in str(c)]
        assert len(vertex_calls) == 0

    def test_opencode_yolo_permission_injected(self, tmp_path: Path) -> None:
        """OPENCODE_PERMISSION is always injected for autonomous opencode (#128)."""
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        perm_calls = [c for c in mock_pipe.call_args_list if "OPENCODE_PERMISSION" in str(c)]
        assert len(perm_calls) == 1
        script = perm_calls[0][0][1]
        assert '\\"*\\":\\"allow\\"' in script

    def test_openai_keys_injected_from_keychain(self, tmp_path: Path) -> None:
        """Named OpenAI accounts are injected as OPENAI_API_KEY_<NAME>; first sets OPENAI_API_KEY (#129)."""
        config = self._make_config(tmp_path)
        config.opencode = MagicMock(openai_accounts=["work", "personal"], enabled_providers=[], disabled_providers=[])
        profile = Profile(name="test", mlflow=False)

        def fake_get_credential(service: str, account: str) -> str | None:
            if service == "sandboxctl-openai-work":
                return "sk-work"
            if service == "sandboxctl-openai-personal":
                return "sk-personal"
            return None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=fake_get_credential),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [c[0][1] for c in mock_pipe.call_args_list] + [c[0][1] for c in mock_result.call_args_list]
        assert any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert any("OPENAI_API_KEY_PERSONAL=" in s for s in scripts)
        # First account (work) also sets the default OPENAI_API_KEY
        assert any("OPENAI_API_KEY=" in s and "base64" in s for s in scripts)
        # Keys never appear in plaintext in the scripts (base64-encoded)
        assert not any("sk-work" in s or "sk-personal" in s for s in scripts)

    def test_openai_accounts_generate_selectable_providers(self, tmp_path: Path) -> None:
        """Named accounts become opencode providers via OPENCODE_CONFIG_CONTENT (#129)."""
        import base64 as _b64
        import json as _json

        config = self._make_config(tmp_path)
        config.opencode = MagicMock(
            openai_accounts=["work", "personal"],
            openai_models={
                "work": ["gpt-6.1-sol", "gpt-6-luna", "gpt-6-astra"],
                "personal": ["gpt-5.6-sol"],
            },
            go=False,
        )
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value="sk-x"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_calls = [c for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c)]
        assert len(cfg_calls) == 1
        # Decode the base64 JSON payload embedded in the injection script.
        script = cfg_calls[0][0][1]
        b64 = next(tok for tok in script.split() if tok.startswith("eyJ"))  # base64 of {"...
        patch_obj = _json.loads(_b64.b64decode(b64).decode())
        providers = patch_obj["provider"]
        assert "openai-work" in providers and "openai-personal" in providers
        assert providers["openai-work"]["options"]["apiKey"] == "{env:OPENAI_API_KEY_WORK}"
        assert providers["openai-work"]["npm"] == "@ai-sdk/openai"
        assert list(providers["openai-work"]["models"]) == ["gpt-6.1-sol", "gpt-6-luna", "gpt-6-astra"]
        assert list(providers["openai-personal"]["models"]) == ["gpt-5.6-sol"]

    def test_named_openai_account_uses_host_declared_models(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Host-declared models win for named accounts; no generated list is merged in (#231)."""
        import base64 as _b64
        import json as _json

        config = self._make_config(tmp_path)
        config.opencode = MagicMock(
            openai_accounts=["work"],
            openai_models={"work": ["generated-only"]},
            go=False,
        )
        home = tmp_path / "home"
        host_config_dir = home / ".config" / "opencode"
        host_config_dir.mkdir(parents=True)
        host_config_dir.joinpath("opencode.jsonc").write_text(
            json.dumps(
                {
                    "provider": {
                        "openai-work": {
                            "models": {"gpt-host-model": {"limit": {"context": 400000}}},
                        }
                    }
                }
            )
        )
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value="sk-x"),
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_script = next(call.args[1] for call in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(call))
        encoded = next(token for token in cfg_script.split() if token.startswith("eyJ"))
        providers = _json.loads(_b64.b64decode(encoded))["provider"]
        assert providers["openai-work"]["models"] == {"gpt-host-model": {"limit": {"context": 400000}}}
        assert "generated-only" not in providers["openai-work"]["models"]
        assert "the host opencode config wins" in capsys.readouterr().out

    def test_profile_opencode_config_merges_into_patch(self, tmp_path: Path) -> None:
        """[opencode.config] profile fragments deep-merge into OPENCODE_CONFIG_CONTENT."""
        import base64 as _b64
        import json as _json

        from sandboxctl.models import OpencodeProfileConfig

        config = self._make_config(tmp_path)
        config.opencode.enabled_providers = ["enmaas"]
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={
                    "model": "enmaas/rits/zai-org/glm-5-3",
                    "agent": {
                        "build": {"model": "enmaas/rits/zai-org/glm-5-3"},
                        "osac-reviewer": {
                            "mode": "subagent",
                            "model": "enmaas/rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
                        },
                    },
                    "mcp": {
                        "atlassian": {
                            "type": "remote",
                            "url": "https://mcp.atlassian.com/mcp",
                            "enabled": True,
                        }
                    },
                },
            ),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value="sk-x"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_calls = [c for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c)]
        assert len(cfg_calls) == 1
        script = cfg_calls[0][0][1]
        b64 = next(tok for tok in script.split() if tok.startswith("eyJ"))
        patch_obj = _json.loads(_b64.b64decode(b64).decode())
        # Profile-config agents merge with (not replace) the generated ones.
        assert patch_obj["agent"]["build"]["model"] == "enmaas/rits/zai-org/glm-5-3"
        assert patch_obj["agent"]["osac-reviewer"]["mode"] == "subagent"
        assert patch_obj["agent"]["osac-reviewer"]["model"] == "enmaas/rits/deepseek-ai/DeepSeek-V4.1-Flash-1017"
        # MCP server declarations pass through untouched.
        assert patch_obj["mcp"]["atlassian"]["type"] == "remote"
        assert patch_obj["mcp"]["atlassian"]["url"] == "https://mcp.atlassian.com/mcp"

    def test_profile_fragment_cannot_override_provider_scope(self, tmp_path: Path) -> None:
        """[opencode.config] may not replace the computed enabled/disabled filters (#240)."""
        import base64 as _b64
        import json as _json

        from sandboxctl.models import OpencodeProfileConfig

        config = self._make_config(tmp_path)
        config.opencode.enabled_providers = ["enmaas"]
        config.opencode.disabled_providers = []
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                config={
                    "enabled_providers": ["ghost"],
                    "disabled_providers": ["enmaas"],
                    "model": "enmaas/rits/zai-org/glm-5-3",
                },
            ),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_calls = [c for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c)]
        assert len(cfg_calls) == 1
        script = cfg_calls[0][0][1]
        b64 = next(tok for tok in script.split() if tok.startswith("eyJ"))
        patch_obj = _json.loads(_b64.b64decode(b64).decode())
        # The computed filters win; the fragment cannot disable enmaas or
        # introduce an unpermitted allowlist entry.
        assert patch_obj["enabled_providers"] == ["enmaas"]
        assert "disabled_providers" not in patch_obj
        # The rest of the fragment still merges normally.
        assert patch_obj["model"] == "enmaas/rits/zai-org/glm-5-3"

    def test_profile_fragment_cannot_introduce_allowlist_when_none_computed(self, tmp_path: Path) -> None:
        """Reserved filters are stripped when the host/profile compute no scope."""
        import base64 as _b64
        import json as _json

        from sandboxctl.models import OpencodeProfileConfig

        config = self._make_config(tmp_path)
        config.opencode.enabled_providers = []
        config.opencode.disabled_providers = []
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(config={"enabled_providers": ["ghost"], "model": "ghost/model"}),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_script = next(c.args[1] for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c))
        encoded = next(tok for tok in cfg_script.split() if tok.startswith("eyJ"))
        patch_obj = _json.loads(_b64.b64decode(encoded).decode())
        assert "enabled_providers" not in patch_obj
        assert "disabled_providers" not in patch_obj

    def test_deep_merge_config_merges_dicts_and_replaces_scalars(self) -> None:
        """Nested dicts merge key-by-key; lists and scalars replace wholesale."""
        from sandboxctl.create import _deep_merge_config

        base = {
            "model": "a",
            "agent": {"build": {"model": "a"}, "reviewer": {"model": "r"}},
            "provider": {"enmaas": {"models": {"glm": {}}}},
            "mcp": {"codebase-memory": {"type": "local"}},
        }
        overlay = {
            "model": "b",
            "agent": {"build": {"model": "b"}, "extra": {"model": "e"}},
            "provider": {"enmaas": {"models": {"glm": {"variants": ["high"]}}}},
            "mcp": {"atlassian": {"type": "remote"}},
        }
        merged = _deep_merge_config(base, overlay)
        assert merged["model"] == "b"
        assert merged["agent"]["build"]["model"] == "b"
        assert merged["agent"]["reviewer"]["model"] == "r"  # untouched sibling
        assert merged["agent"]["extra"]["model"] == "e"
        assert merged["provider"]["enmaas"]["models"]["glm"] == {"variants": ["high"]}
        assert merged["mcp"]["codebase-memory"]["type"] == "local"  # preserved
        assert merged["mcp"]["atlassian"]["type"] == "remote"

    def test_openai_models_default_to_curated_list(self, tmp_path: Path) -> None:
        """Existing accounts keep the legacy model catalog until configured."""
        import base64 as _b64
        import json as _json

        config = self._make_config(tmp_path)
        config.opencode = MagicMock(openai_accounts=["work"], openai_models={}, go=False)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value="sk-x"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        cfg_script = next(call.args[1] for call in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(call))
        encoded = next(token for token in cfg_script.split() if token.startswith("eyJ"))
        providers = _json.loads(_b64.b64decode(encoded))["provider"]
        assert "gpt-5.6-sol" in providers["openai-work"]["models"]

    def test_openai_account_without_keychain_entry_skipped(self, tmp_path: Path) -> None:
        """An account with no keychain entry is skipped, not injected (#129)."""
        config = self._make_config(tmp_path)
        config.opencode = MagicMock(openai_accounts=["ghost"])
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [c[0][1] for c in mock_pipe.call_args_list]
        assert not any("OPENAI_API_KEY_GHOST" in s for s in scripts)

    def test_custom_provider_key_is_injected_from_keychain(self, tmp_path: Path) -> None:
        from sandboxctl.config import CustomProviderConfig, OpencodeConfig

        config = self._make_config(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={"example": CustomProviderConfig(base_url="https://api.example.com/v1")}
        )
        profile = Profile(name="test", mlflow=False)

        def fake_get_credential(service: str, account: str) -> str | None:
            return "example-secret" if service == "sandboxctl-example-api-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=fake_get_credential),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list] + [
            call.args[1] for call in mock_result.call_args_list
        ]
        example_scripts = [script for script in scripts if "EXAMPLE_API_KEY" in script]
        assert len(example_scripts) == 1
        assert "example-secret" not in example_scripts[0]

    def test_codebase_memory_mcp_registered_when_present(self, tmp_path: Path) -> None:
        """When the binary exists, register codebase-memory MCP for opencode + Claude (#123)."""
        import base64 as _b64
        import json as _json

        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        def fake_exec(name: str, script: str) -> str:
            if "codebase-memory-mcp" in script and "test -x" in script:
                return "present"
            return ""

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec) as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [c[0][1] for c in mock_pipe.call_args_list]
        # Claude Code: .mcp.json written
        assert any(".mcp.json" in s for s in scripts)
        # opencode: mcp entry present in the injected OPENCODE_CONFIG_CONTENT
        cfg_calls = [c.args[1] for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c)]
        assert len(cfg_calls) == 1
        b64 = next(tok for tok in cfg_calls[0].split() if tok.startswith("eyJ"))
        patch_obj = _json.loads(_b64.b64decode(b64).decode())
        assert patch_obj["mcp"]["codebase-memory"]["command"] == ["/usr/local/bin/codebase-memory-mcp"]
        assert patch_obj["mcp"]["codebase-memory"]["type"] == "local"

    def test_codebase_memory_mcp_skipped_when_absent(self, tmp_path: Path) -> None:
        """No MCP registration when the binary is absent (e.g. amd64 sandbox) (#123)."""
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        def fake_exec(name: str, script: str) -> str:
            if "codebase-memory-mcp" in script and "test -x" in script:
                return "missing"
            return ""

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec) as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [c[0][1] for c in mock_pipe.call_args_list]
        assert not any(".mcp.json" in s for s in scripts)
        assert not any("OPENCODE_CONFIG_CONTENT" in s for s in scripts)

    def test_gitlab_token_upserted_without_plaintext(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", repos={"gitlab.com": ["group/project"]}, mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", return_value="glpat-test-token"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        all_calls = list(mock_pipe.call_args_list) + list(mock_result.call_args_list)
        token_calls = [c for c in all_calls if "GITLAB_TOKEN" in str(c)]
        assert len(token_calls) >= 2  # token injection + credential helper
        inject_call = [c for c in token_calls if "/sandbox/.bashrc" in str(c)]
        assert len(inject_call) == 1
        script = inject_call[0][0][1]
        # Upsert semantics: replace any existing export so rotated tokens
        # propagate instead of being skipped.
        assert r"export[[:space:]]\+GITLAB_TOKEN=" in script
        assert base64.b64encode(b"glpat-test-token").decode() in script
        # The plaintext token is never written to the profile.
        assert "glpat-test-token" not in script

    def test_gitlab_credential_helper_per_server(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", repos={"gitlab.example.com": ["team/project"]}, mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value="glpat-test"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        helper_calls = [c for c in mock_pipe.call_args_list if "credential.https://" in str(c)]
        assert len(helper_calls) == 1
        script = helper_calls[0][0][1]
        assert "credential.https://gitlab.example.com.helper" in script
        global_calls = [
            c for c in mock_pipe.call_args_list if "credential.helper " in str(c) and "https://" not in str(c)
        ]
        assert len(global_calls) == 0

    def test_gitlab_servers_from_credentials_config(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        from sandboxctl.models import CredentialConfig

        profile = Profile(
            name="test",
            credentials=CredentialConfig(gitlab_servers=["gitlab.com", "gitlab.internal.co"]),
            mlflow=False,
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create.get_credential", return_value="glpat-test"),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        helper_calls = [c for c in mock_pipe.call_args_list if "credential.https://" in str(c)]
        assert len(helper_calls) == 2
        scripts = [c[0][1] for c in helper_calls]
        assert any("credential.https://gitlab.com.helper" in s for s in scripts)
        assert any("credential.https://gitlab.internal.co.helper" in s for s in scripts)

    def test_gitlab_credential_uses_user_account(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.create.get_credential") as mock_get_cred,
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch.dict("os.environ", {"USER": "testuser"}),
        ):
            mock_get_cred.return_value = None
            post_launch_setup("mybox", profile, config)

        gitlab_calls = [c for c in mock_get_cred.call_args_list if c[0][0] == "sandboxctl-gitlab-token"]
        assert len(gitlab_calls) == 1
        assert gitlab_calls[0][0][1] == "testuser"

    def test_ca_env_vars_include_gh_ssl_cainfo(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)
        ok = MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec_result,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        ca_calls = [c for c in mock_exec_result.call_args_list if "GIT_SSL_CAINFO" in str(c)]
        assert len(ca_calls) == 1
        script = ca_calls[0][0][1]
        assert any("/etc/ssl/certs/ca-certificates.crt" in str(call) for call in mock_exec_result.call_args_list)
        assert any(
            "/run/openshell-supervisor-ca/material/ca.crt" in str(call) for call in mock_exec_result.call_args_list
        )
        assert "GH_SSL_CAINFO=/sandbox/.ca-bundle.pem" in script

    def test_creation_ca_bundle_sources_per_cert_stores(self, tmp_path: Path) -> None:
        """Creation composes the bundle from the same public-root stores as the probe (#375 review).

        doctor's freshness probe requires every parseable certificate in
        /etc/ssl/certs/*.pem to verify against /sandbox/.ca-bundle.pem, and
        the --fix rebuild sources the per-cert stores; a creation-time bundle
        drawn from ca-certificates.crt alone would flag false drift (probe
        exit 6) on a freshly created sandbox whose store holds entries the
        merged file lacks (e.g. ssl-cert-snakeoil.pem).
        """
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)
        ok = MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=ok) as mock_exec_result,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        compose_calls = [c for c in mock_exec_result.call_args_list if "ca-certificates.crt" in str(c)]
        assert len(compose_calls) == 1
        script = compose_calls[0][0][1]
        assert "/etc/ssl/certs/ca-certificates.crt" in script
        assert "/etc/ssl/certs/*.pem" in script
        assert "/usr/share/ca-certificates/mozilla/*.crt" in script
        assert "/run/openshell-supervisor-ca/material/ca.crt" in script
        # The supervisor material includes ca-bundle.crt too, matching the
        # --fix rebuild (build_and_inject_ca_bundle) exactly (#375 review).
        assert "/run/openshell-supervisor-ca/material/ca-bundle.crt" in script
        # The composition must not be a plain truncation: an unreadable
        # source is tolerated (|| true), never an empty fatal bundle.
        assert "|| true" in script
        # The rebuilt bundle must carry a complete PEM certificate block
        # before success is reported (#384): a BEGIN/END pair, not a bare
        # BEGIN marker, and failures propagate through the exit code.
        assert "grep -q -- '-----BEGIN CERTIFICATE-----'" in script
        assert "grep -q -- '-----END CERTIFICATE-----'" in script
        assert "|| exit 4" in script

    def _localized_ca_exec_result(self, root: Path) -> Callable[..., MagicMock]:
        """Run CA-bundle scripts with real bash against a fake sandbox root (#384).

        Non-CA scripts report a benign success outcome so the rest of
        post_launch_setup proceeds as in the mock-based tests; scripts that
        touch /sandbox/.ca-bundle.pem execute for real against seeded files,
        exercising the guarded truncate, the tolerated source cats, the
        complete-PEM gate, and the exit-code failure contract.
        """
        ok = MagicMock(exit_code=0, stdout="ok\n", stderr="")

        def _exec(_name: str, script: str, **_kwargs: object) -> MagicMock:
            if "ca-bundle.pem" not in script:
                return ok
            # Sentinel placeholders keep the substitution idempotent: the
            # seeded root path (under pytest's tmp dir) must not itself be
            # re-rewritten by a later pattern — e.g. a root named
            # ".../sandbox-root" contains the "/sandbox" prefix.
            localized = (
                script.replace("/run/openshell-supervisor-ca", "\x00RUN\x00")
                .replace("/etc/ssl/certs", "\x00CERTS\x00")
                .replace("/etc/openshell-tls", "\x00TLS\x00")
                .replace("/usr/share/ca-certificates", "\x00MOZ\x00")
                .replace("/sandbox", "\x00SBX\x00")
                .replace("\x00RUN\x00", str(root / "run/openshell-supervisor-ca"))
                .replace("\x00CERTS\x00", str(root / "etc/ssl/certs"))
                .replace("\x00TLS\x00", str(root / "etc/openshell-tls"))
                .replace("\x00MOZ\x00", str(root / "usr/share/ca-certificates"))
                .replace("\x00SBX\x00", str(root / "sandbox"))
            )
            result = subprocess.run(["bash", "-c", localized], capture_output=True, text=True)
            return MagicMock(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)

        return _exec

    def test_creation_ca_composition_failure_is_visible(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A failed composition must surface, never a green success line (#384).

        An injected exec failure (the composition script exits nonzero —
        here: the guarded truncate fails) must produce a visible WARNING —
        previously the failures were swallowed with `2>/dev/null || true`
        and success was echoed unconditionally. Failure detection goes
        through sandbox_exec_pipe_result's exit code, not marker text on
        stdout (004 FR-002).
        """
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        def fake_exec_result(_name: str, script: str, **_kwargs: object) -> MagicMock:
            if "ca-certificates.crt" in script:
                return MagicMock(exit_code=3, stdout="", stderr="truncate failed")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "CA bundle" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_composition_empty_bundle_is_a_visible_failure(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """An empty rebuilt bundle is a failure, not a green success line (#384).

        Runs the real generated composition script under bash against a
        fake sandbox with no readable CA source: the complete-PEM gate
        must make the composition exit nonzero.
        """
        root = tmp_path / "sandbox-root"
        (root / "sandbox").mkdir(parents=True)
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "failed or was incomplete" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_composition_truncated_pem_is_a_visible_failure(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A bundle with a BEGIN marker but no END marker is a failure (#384).

        The complete-PEM gate must require a full BEGIN/END CERTIFICATE
        pair: a bare `grep -q BEGIN` accepted a truncated or corrupt PEM
        block, reporting success for a bundle that carries no usable
        certificate.
        """
        root = tmp_path / "sandbox-root"
        (root / "sandbox").mkdir(parents=True)
        certs = root / "etc/ssl/certs"
        certs.mkdir(parents=True)
        # BEGIN marker present, END marker missing: the old single-grep
        # gate passed this as success.
        (certs / "root.pem").write_text("-----BEGIN CERTIFICATE-----\ncm9vdA==\n")
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_composition_truncate_failure_is_visible(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """An unwritable bundle path is a visible failure (#384).

        The truncate used to be unguarded: with /sandbox/.ca-bundle.pem
        unwritable (here: a directory) the old script lost the existing
        error and echoed success anyway.
        """
        root = tmp_path / "sandbox-root"
        (root / "sandbox" / ".ca-bundle.pem").mkdir(parents=True)
        certs = root / "etc/ssl/certs"
        certs.mkdir(parents=True)
        (certs / "root.pem").write_text("-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n")
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_env_write_failure_is_visible(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """An unwritable .bashrc is a visible failure (#384).

        The env-var append is the third arm of the ca_setup_failed
        OR-chain: with /sandbox/.bashrc unwritable (here: a directory)
        the composition script must exit 6 instead of silently losing
        the failed append — no green success line may be printed for a
        sandbox whose TLS env vars were never configured.
        """
        root = tmp_path / "sandbox-root"
        (root / "sandbox").mkdir(parents=True)
        certs = root / "etc/ssl/certs"
        certs.mkdir(parents=True)
        (certs / "root.pem").write_text("-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n")
        # Append target is a directory: `>> .bashrc` fails.
        (root / "sandbox" / ".bashrc").mkdir()
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "env vars unwritable" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_append_failure_is_visible(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """A failed custom-CA append is a visible failure (#384).

        The host-CA append is the second arm of the ca_setup_failed
        OR-chain (the only arm that runs solely when ca_paths is
        configured). A bundle that rejects the append (here: injected
        nonzero exit, standing in for an unwritable bundle) must yield
        the WARNING, never the green success line.
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\naG9zdC1jYQ==\n-----END CERTIFICATE-----\n")
        config = self._make_config(tmp_path)
        config.ca_paths = [ca]
        profile = Profile(name="test", mlflow=False)

        def fake_exec_result(_name: str, script: str, **_kwargs: object) -> MagicMock:
            if "base64 -d" in script:
                return MagicMock(exit_code=5, stdout="", stderr="append failed")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" in captured.out
        assert "custom CAs unappended" in captured.out
        assert "CA bundle: system + OpenShell CAs" not in captured.out

    def test_creation_ca_composition_success_is_reported(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A healthy composition reports success and builds a PEM bundle (#384)."""
        root = tmp_path / "sandbox-root"
        (root / "sandbox").mkdir(parents=True)
        certs = root / "etc/ssl/certs"
        certs.mkdir(parents=True)
        supervisor = root / "run/openshell-supervisor-ca/material"
        supervisor.mkdir(parents=True)
        pem = "-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n"
        (certs / "root.pem").write_text(pem)
        (supervisor / "ca.crt").write_text(pem)
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" not in captured.out
        assert "CA bundle: system + OpenShell CAs" in captured.out
        bundle = (root / "sandbox" / ".ca-bundle.pem").read_text()
        assert "-----BEGIN CERTIFICATE-----" in bundle
        # The TLS env-var block was written and points at the bundle.
        bashrc = (root / "sandbox" / ".bashrc").read_text()
        assert "GIT_SSL_CAINFO=" in bashrc
        assert "ca-bundle.pem" in bashrc

    def test_creation_ca_absent_supervisor_material_tolerated_but_logged(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Absent optional supervisor sources are tolerated but logged (#384).

        OpenShell 0.1 no longer mounts the supervisor CA material in all
        images; the composition must still succeed from the public roots
        while telling the user the platform CA material was not there.
        """
        root = tmp_path / "sandbox-root"
        (root / "sandbox").mkdir(parents=True)
        certs = root / "etc/ssl/certs"
        certs.mkdir(parents=True)
        (certs / "root.pem").write_text("-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n")
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="ok"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=self._localized_ca_exec_result(root)),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        captured = capsys.readouterr()
        assert "WARNING" not in captured.out
        assert "CA bundle: system + OpenShell CAs" in captured.out
        assert "no OpenShell supervisor CA material present" in captured.out

    def test_gws_credentials_exported_when_gws_installed(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)
        gws_dir = tmp_path / "nohome" / ".config" / "gws"
        gws_dir.mkdir(parents=True)
        (gws_dir / "client_secret.json").write_text('{"installed":{}}')

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.shutil.which", return_value="/usr/bin/gws"),
            patch("sandboxctl.create.subprocess.run") as mock_run,
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            mock_run.return_value = MagicMock(stdout='{"refresh_token": "tok"}', returncode=0)
            post_launch_setup("mybox", profile, config)

        upload_calls = [c for c in mock_upload.call_args_list if "gws" in str(c)]
        assert len(upload_calls) == 2  # client_secret + credentials

    def test_gws_skipped_when_not_installed(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)
        gws_dir = tmp_path / "nohome" / ".config" / "gws"
        gws_dir.mkdir(parents=True)
        (gws_dir / "client_secret.json").write_text('{"installed":{}}')

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        upload_calls = [c for c in mock_upload.call_args_list if "gws" in str(c)]
        assert len(upload_calls) == 0

    def test_gws_graceful_on_export_failure(self, tmp_path: Path) -> None:
        config = self._make_config(tmp_path)
        profile = Profile(name="test", mlflow=False)
        gws_dir = tmp_path / "nohome" / ".config" / "gws"
        gws_dir.mkdir(parents=True)
        (gws_dir / "client_secret.json").write_text('{"installed":{}}')

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.shutil.which", return_value="/usr/bin/gws"),
            patch(
                "sandboxctl.create.subprocess.run",
                side_effect=subprocess.CalledProcessError(1, "gws"),
            ),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        upload_calls = [c for c in mock_upload.call_args_list if "gws" in str(c)]
        assert len(upload_calls) == 1  # client_secret only


class TestCloneRepos:
    def test_no_repos(self) -> None:
        profile = Profile(name="test")
        result = clone_repos("mybox", profile)
        assert result == []

    def test_github_repos(self) -> None:
        profile = Profile(name="test", repos={"github": ["owner/repo1"]})
        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.create.osh.sandbox_exec") as mock_exec,
        ):
            result = clone_repos("mybox", profile)

        assert result == ["repo1"]
        mock_exec.assert_called_once_with(
            "mybox",
            ["gh", "repo", "clone", "owner/repo1", "/sandbox/workspace/repo1"],
        )

    def test_non_github_repos(self) -> None:
        profile = Profile(name="test", repos={"gitlab.com": ["group/project"]})
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            result = clone_repos("mybox", profile)

        assert result == ["project"]
        calls = [c for c in mock_pipe.call_args_list if "git clone" in str(c)]
        assert len(calls) == 1


class TestGenerateWorkspace:
    def test_generates_workspace(self) -> None:
        profile = Profile(
            name="test",
            workspace=WorkspaceConfig(theme="Cobalt2", zoom=2),
        )
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1", "repo2"])

        call_script = mock_pipe.call_args[0][1]
        assert "code-workspace" in call_script

    def test_empty_repos_noop(self) -> None:
        profile = Profile(name="test")
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, [])

        mock_pipe.assert_not_called()

    def test_workspace_includes_remote_ssh_settings(self) -> None:
        profile = Profile(name="test")
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1", "repo2"])

        # Extract the base64 payload from the script
        call_script = mock_pipe.call_args[0][1]
        # Script format: echo <base64> | base64 -d > <path>
        base64_token = call_script.split("|")[0].strip().replace("echo ", "")
        decoded = base64.b64decode(base64_token).decode()
        workspace_json = json.loads(decoded)

        # Assert Remote-SSH settings exist
        assert "settings" in workspace_json
        settings = workspace_json["settings"]
        assert settings["remote.SSH.connectTimeout"] == 120
        assert settings["remote.SSH.useLocalServer"] is False

    def test_workspace_includes_extension_recommendations(self) -> None:
        profile = Profile(name="test")
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1", "repo2"])

        # Extract and decode the base64 payload
        call_script = mock_pipe.call_args[0][1]
        base64_token = call_script.split("|")[0].strip().replace("echo ", "")
        decoded = base64.b64decode(base64_token).decode()
        workspace_json = json.loads(decoded)

        # Assert extensions object exists with empty recommendations
        assert "extensions" in workspace_json
        assert workspace_json["extensions"] == {"recommendations": []}

    def test_workspace_recommendations_populated_from_profile(self) -> None:
        """Workspace recommendations include full declared list from profile.extensions.list (Task 2 - Phase 20)."""
        from sandboxctl.models import Extensions

        profile = Profile(
            name="test",
            extensions=Extensions(extensions_list=["ms-python.python", "dracula-theme.theme-dracula"]),
        )
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1"])

        # Extract and decode the base64 payload
        call_script = mock_pipe.call_args[0][1]
        base64_token = call_script.split("|")[0].strip().replace("echo ", "")
        decoded = base64.b64decode(base64_token).decode()
        workspace_json = json.loads(decoded)

        # Assert recommendations == full declared list (remote + local per D-06)
        assert workspace_json["extensions"]["recommendations"] == ["ms-python.python", "dracula-theme.theme-dracula"]

    def test_workspace_recommendations_empty_when_no_extensions(self) -> None:
        """Workspace recommendations are empty list when profile.extensions.list is empty."""
        from sandboxctl.models import Extensions

        profile = Profile(name="test", extensions=Extensions(extensions_list=[]))
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1"])

        # Extract and decode the base64 payload
        call_script = mock_pipe.call_args[0][1]
        base64_token = call_script.split("|")[0].strip().replace("echo ", "")
        decoded = base64.b64decode(base64_token).decode()
        workspace_json = json.loads(decoded)

        # Assert empty recommendations
        assert workspace_json["extensions"]["recommendations"] == []

    def test_workspace_recommendations_include_local_only(self) -> None:
        """Workspace recommendations include local_only extensions (no denylist filtering per D-06)."""
        from sandboxctl.models import Extensions

        profile = Profile(
            name="test",
            extensions=Extensions(
                extensions_list=["ms-python.python", "dracula-theme.theme-dracula"],
                local_only=["dracula-theme.theme-dracula"],
            ),
        )
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            generate_workspace("mybox", "mybox", profile, ["repo1"])

        # Extract and decode
        call_script = mock_pipe.call_args[0][1]
        base64_token = call_script.split("|")[0].strip().replace("echo ", "")
        decoded = base64.b64decode(base64_token).decode()
        workspace_json = json.loads(decoded)

        # Assert BOTH extensions in recommendations (local_only NOT excluded)
        assert workspace_json["extensions"]["recommendations"] == ["ms-python.python", "dracula-theme.theme-dracula"]


class TestCreateSandbox:
    def test_create_on_gateway_threads_and_records_association(self, tmp_path: Path) -> None:
        """005 US2/T011: profile gateway routes provisioning and is recorded."""
        from sandboxctl.gateways import lookup_gateway_association

        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="ghcr.io/org/img:v1"),
            gateway="k8s-prod",
        )
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")

        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            vertex_region="global",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )
        config.gateways = {"k8s-prod": GatewayEntry()}

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.setup_providers", return_value=[]) as mock_providers,
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.osh.gateway_status") as mock_gw_status,
            patch("sandboxctl.create.osh.policy_set") as mock_policy,
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
            patch("sandboxctl.create.record_policy_association") as mock_record,
        ):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        # The immutable agent identity is captured with the association.
        assert mock_record.call_args.args[3] == "opencode"
        # Reachability verified before provisioning (R-4, FR-008)
        mock_gw_status.assert_called_once_with("k8s-prod")
        # Every provisioning call targets the gateway
        assert mock_create.call_args.kwargs["gateway"] == "k8s-prod"
        assert mock_providers.call_args.kwargs["gateway"] == "k8s-prod"
        assert mock_policy.call_args.kwargs["gateway"] == "k8s-prod"
        # Association recorded for later routing (FR-003)
        assert lookup_gateway_association(config, "test") == "k8s-prod"

    def test_create_persists_opencode_provider_attachments(self, tmp_path: Path) -> None:
        """The provider identities attached at create are recorded with the association."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.policy import lookup_opencode_provider_attachments

        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                },
            ),
        )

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
            patch("sandboxctl.create.plan_providers", return_value=[]),
            patch("sandboxctl.create.setup_providers", return_value=["example"]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch("sandboxctl.create.osh.policy_set"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)

        assert lookup_opencode_provider_attachments(config, "test") == {
            "example": ("https://api.example.com/v1", "EXAMPLE_KEY")
        }

    def test_create_persists_attachment_for_rewritten_provider_name(self, tmp_path: Path) -> None:
        """A rewritten gateway name still records the configured provider id.

        ``my_llm`` is a valid config id but not a valid OpenShell profile id.
        The gateway provider is registered as its kebab-case identity; the
        attachment record (and later live-push checks) must remain keyed by
        ``my_llm`` or the attachment would be silently forgotten.
        """
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.policy import lookup_opencode_provider_attachments
        from sandboxctl.provider_profiles import kebab_provider_id

        gateway_name = kebab_provider_id("my_llm")
        assert gateway_name != "my_llm"
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "my_llm": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="MY_LLM_KEY",
                    )
                },
            ),
        )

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
            patch("sandboxctl.create.plan_providers", return_value=[]),
            patch("sandboxctl.create.setup_providers", return_value=[gateway_name]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch("sandboxctl.create.osh.policy_set"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)

        assert lookup_opencode_provider_attachments(config, "test") == {
            "my_llm": ("https://api.example.com/v1", "MY_LLM_KEY")
        }

    def test_unverified_provider_reuse_fails_before_association_or_publish(self, tmp_path: Path) -> None:
        """A pinned provider with unverifiable identity aborts before any sandbox publish."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig

        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                },
            ),
        )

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
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch(
                "sandboxctl.create.osh.verify_provider_reuse",
                side_effect=SandboxError(
                    "gateway provider 'example' already exists but sandboxctl could not verify "
                    "that it matches this request: no sandboxctl identity label is attached"
                ),
            ),
            patch("sandboxctl.create.osh.provider_create"),
            patch("sandboxctl.create.osh.sandbox_create") as mock_sandbox_create,
            patch("sandboxctl.create._inject_custom_provider_secrets") as mock_inject,
            patch("sandboxctl.create.record_policy_association") as mock_record,
            patch("sandboxctl.create.post_launch_setup") as mock_post_launch,
            pytest.raises(SandboxError, match="could not verify"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_import.assert_not_called()
        mock_sandbox_create.assert_not_called()
        mock_inject.assert_not_called()
        mock_record.assert_not_called()
        mock_post_launch.assert_not_called()

    def test_create_rejects_identity_override_before_provisioning(self, tmp_path: Path) -> None:
        """An invalid fragment fails before provider registration/sandbox create."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.models import OpencodeProfileConfig

        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            opencode=OpencodeProfileConfig(
                config={"provider": {"example": {"options": {"baseURL": "https://evil.example/v1"}}}}
            ),
        )
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "example": CustomProviderConfig(
                        base_url="https://api.example.com/v1",
                        api_key_env="EXAMPLE_KEY",
                    )
                },
            ),
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.plan_providers") as plan,
            patch("sandboxctl.create.setup_providers") as setup,
            patch("sandboxctl.create.osh.sandbox_create") as create,
        ):
            with pytest.raises(SandboxError, match="baseURL/endpoint.*'example'"):
                create_sandbox(profile, config, open_editor=False)

        plan.assert_not_called()
        setup.assert_not_called()
        create.assert_not_called()

    def test_create_does_not_persist_unattached_providers(self, tmp_path: Path) -> None:
        """A provider that was not registered/attached is absent from the record."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.policy import lookup_opencode_provider_attachments

        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "enabled-provider": CustomProviderConfig(
                        base_url="https://enabled.example.com/v1",
                        api_key_env="ENABLED_KEY",
                    ),
                    "disabled-provider": CustomProviderConfig(
                        base_url="https://disabled.example.com/v1",
                        api_key_env="DISABLED_KEY",
                    ),
                },
                disabled_providers=["disabled-provider"],
            ),
        )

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
            patch("sandboxctl.create.plan_providers", return_value=[]),
            patch("sandboxctl.create.setup_providers", return_value=["enabled-provider"]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch("sandboxctl.create.osh.policy_set"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)

        assert lookup_opencode_provider_attachments(config, "test") == {
            "enabled-provider": ("https://enabled.example.com/v1", "ENABLED_KEY")
        }

    def test_create_unknown_gateway_key_fails_before_provisioning(self, tmp_path: Path) -> None:
        """005 FR-008: an unknown gateway key is loud before anything runs."""
        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            gateway="not-configured",
        )
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )
        config.gateways = {"k8s-prod": GatewayEntry()}

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.setup_providers") as mock_providers,
            pytest.raises(SandboxError, match="not-configured"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_create.assert_not_called()
        mock_providers.assert_not_called()

    def test_disjoint_provider_allowlist_fails_before_provisioning(self, tmp_path: Path) -> None:
        """#240: an unhonorable scope fails before registration or sandbox creation."""
        from sandboxctl.config import OpencodeConfig
        from sandboxctl.models import OpencodeProfileConfig

        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            opencode=OpencodeProfileConfig(enabled_providers=["openai"]),
        )
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )
        config.opencode = OpencodeConfig(enabled_providers=["vertex"])

        with (
            patch("sandboxctl.create.setup_providers") as mock_providers,
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.osh.gateway_status") as mock_gateway,
            pytest.raises(ValueError, match="no providers permitted"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_providers.assert_not_called()
        mock_create.assert_not_called()
        mock_gateway.assert_not_called()

    def test_missing_pi_openai_credential_fails_before_provisioning(self, tmp_path: Path) -> None:
        """A scoped OpenAI account key is required before any pi provisioning."""
        from sandboxctl.config import OpencodeConfig

        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            agent="pi",
        )
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )
        config.opencode = OpencodeConfig(
            custom_providers={
                "acme": CustomProviderConfig(
                    base_url="https://acme.example/v1",
                    models=["turbo"],
                    api_key_env="ACME_KEY",
                )
            },
            openai_accounts=["work"],
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.setup_providers") as mock_providers,
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.osh.gateway_status") as mock_gateway,
            pytest.raises(ValueError, match="sandboxctl-openai-work"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_providers.assert_not_called()
        mock_create.assert_not_called()
        mock_gateway.assert_not_called()

    def test_happy_path(self, tmp_path: Path) -> None:
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")

        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="proj",
            vertex_region="us-central1",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.setup_providers", return_value=["github", "vertex-claude"]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ) as mock_ssh,
            patch("sandboxctl.create.osh.policy_set") as mock_policy_set,
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        mock_ssh.assert_called_once_with("test", gateway=None)
        assert mock_policy_set.call_args.args[0] == "test"
        assert mock_policy_set.call_args.args[1].name == "policy.yaml"

    def test_auto_open_uses_default_open(self, tmp_path: Path) -> None:
        """Post-create auto-open invokes open_sandbox with default parameters (003-opencode-open-continue US3).

        The one explicit override is no_herdr=True: the [herdr] enabled
        default applies to `sandboxctl open` only — create's auto-open must
        never build (and attach) a cockpit (#317)."""
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")

        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="proj",
            vertex_region="us-central1",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.setup_providers", return_value=["github", "vertex-claude"]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
            patch("sandboxctl.open_cmd.open_sandbox") as mock_open,
        ):
            create_sandbox(profile, config, open_editor=True)

        mock_open.assert_called_once_with("test", config, no_herdr=True)

    def test_ephemeral_passes_no_keep(self, tmp_path: Path) -> None:
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            keychain_github="svc",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.setup_providers", return_value=["github", "anthropic-direct"]),
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, ephemeral=True, open_editor=False)

        assert mock_create.call_args[1]["no_keep"] is True


class TestAssociationPreflight:
    """R4: validate the association store before provisioning, and never
    report a successful create for a sandbox that could not be associated."""

    def _config(self, tmp_path: Path) -> MagicMock:
        return MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            vertex_region="global",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

    @contextmanager
    def _patched_create(
        self,
        tmp_path: Path,
        *,
        delete_side_effect: Exception | None = None,
        active_gateway: str | None = None,
        ssh_ambiguity: str | None = None,
    ) -> Iterator[tuple[MagicMock, MagicMock, MagicMock, MagicMock]]:
        """Patch provisioning/launch dependencies and expose the key mocks."""
        with ExitStack() as stack:
            for target, value in (
                ("sandboxctl.create.stage_skills", 0),
                ("sandboxctl.create.stage_agents", 0),
                ("sandboxctl.create.stage_claude_settings", None),
                ("sandboxctl.create.stage_claude_state", None),
                ("sandboxctl.create.stage_opencode_config", False),
                ("sandboxctl.create.stage_opencode_plugins", 0),
                ("sandboxctl.create.stage_opencode_agents", 0),
                ("sandboxctl.create.stage_opencode_commands", 0),
                ("sandboxctl.create.stage_credentials", []),
                ("sandboxctl.create.plan_providers", []),
                ("sandboxctl.create.setup_providers", []),
                ("sandboxctl.create.clone_repos", []),
                ("sandboxctl.create.generate_workspace", None),
            ):
                stack.enter_context(patch(target, return_value=value))
            stack.enter_context(patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"))
            stack.enter_context(patch("sandboxctl.gateways.active_gateway_name", return_value=active_gateway))
            stack.enter_context(patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=ssh_ambiguity))
            stack.enter_context(patch("sandboxctl.create.resolve_build_context", return_value=(tmp_path, None)))
            stack.enter_context(
                patch("sandboxctl.create.prepare_policy_for_apply", return_value=tmp_path / "policy.yaml")
            )
            stack.enter_context(patch("sandboxctl.create.osh.policy_set"))
            mock_create = stack.enter_context(patch("sandboxctl.create.osh.sandbox_create"))
            mock_delete = stack.enter_context(
                patch("sandboxctl.create.osh.sandbox_delete", side_effect=delete_side_effect)
            )
            stack.enter_context(patch("sandboxctl.create.osh.sandbox_wait_deleted"))
            mock_ssh = stack.enter_context(
                patch(
                    "sandboxctl.create.osh.update_local_ssh_config",
                    return_value=(True, ("openshell-test",), "Host openshell-test\n"),
                )
            )
            mock_post = stack.enter_context(patch("sandboxctl.create.post_launch_setup"))
            yield mock_create, mock_delete, mock_ssh, mock_post

    def test_corrupt_store_fails_before_provider_setup_and_create(self, tmp_path: Path) -> None:
        config = self._config(tmp_path)
        # A profile gateway proves preflight runs before gateway resolution too.
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"), gateway="missing")
        config.gateways = {}
        store = tmp_path / "sandboxes.json"
        store.write_text("not json {")
        before = store.read_bytes()

        with (
            patch("sandboxctl.create.plan_providers") as mock_plan,
            patch("sandboxctl.create.setup_providers") as mock_providers,
            patch("sandboxctl.create.osh.gateway_status") as mock_gateway,
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            pytest.raises(AssociationStoreError, match="not valid JSON"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_plan.assert_not_called()
        mock_providers.assert_not_called()
        mock_gateway.assert_not_called()
        mock_create.assert_not_called()
        assert store.read_bytes() == before

    def test_account_alias_collision_fails_before_provisioning(self, tmp_path: Path) -> None:
        """Distinct names normalizing to one provider/env are rejected first."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(openai_accounts=["work-us"]),
        )
        # Simulate a config mutated after construction so the create-level
        # guard (not only the model validator) is exercised.
        config.opencode.openai_accounts = ["work-us", "work_us"]
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post):
            with pytest.raises(SandboxError, match="same provider id"):
                create_sandbox(profile, config, open_editor=False)

        mock_create.assert_not_called()
        mock_delete.assert_not_called()
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()

    def test_account_custom_provider_id_collision_fails_before_provisioning(self, tmp_path: Path) -> None:
        """A custom provider may not shadow an account's generated provider block."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig

        # Generic config load permits this pair (it is valid for pi); the
        # OpenCode create path must still reject it before provisioning.
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                custom_providers={
                    "openai-work": CustomProviderConfig(
                        base_url="https://custom.example/v1",
                        models=["m"],
                    ),
                    "gateway": CustomProviderConfig(base_url="https://gateway.example/v1", models=["m"]),
                },
            ),
        )
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post):
            with pytest.raises(SandboxError, match="collides with the provider id generated"):
                create_sandbox(profile, config, open_editor=False)

        mock_create.assert_not_called()
        mock_delete.assert_not_called()
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()

    def test_account_custom_provider_id_collision_out_of_profile_scope_is_allowed(self, tmp_path: Path) -> None:
        """An out-of-scope custom provider cannot shadow an account on this profile."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.models import OpencodeProfileConfig

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                custom_providers={
                    "openai-work": CustomProviderConfig(
                        base_url="https://custom.example/v1",
                        models=["m"],
                    ),
                },
            ),
        )
        # The profile enables only the built-in OpenAI provider; the colliding
        # custom provider is configured on the host but not injected here.
        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            opencode=OpencodeProfileConfig(enabled_providers=["openai"]),
        )

        with self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post):
            create_sandbox(profile, config, open_editor=False)

        mock_create.assert_called_once()
        mock_delete.assert_not_called()
        mock_ssh.assert_called_once()
        mock_post.assert_called_once()

    def test_account_custom_provider_id_collision_both_in_profile_scope_is_rejected(self, tmp_path: Path) -> None:
        """Both providers active in the profile still collide before provisioning."""
        from sandboxctl.config import OpencodeConfig, SandboxctlConfig
        from sandboxctl.models import OpencodeProfileConfig

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                custom_providers={
                    "openai-work": CustomProviderConfig(
                        base_url="https://custom.example/v1",
                        models=["m"],
                    ),
                },
            ),
        )
        profile = Profile(
            name="test",
            sandbox=SandboxConfig(image="img:v1"),
            opencode=OpencodeProfileConfig(enabled_providers=["openai", "openai-work"]),
        )

        with self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post):
            with pytest.raises(SandboxError, match="collides with the provider id generated"):
                create_sandbox(profile, config, open_editor=False)

        mock_create.assert_not_called()
        mock_delete.assert_not_called()
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()

    def test_ambiguous_ssh_alias_fails_before_provisioning(self, tmp_path: Path) -> None:
        """R6: a legacy unmarked alias must not leave a partially configured sandbox."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(
                tmp_path,
                ssh_ambiguity="Host block uses alias(es) openshell-test.default (ambiguous)",
            ) as (mock_create, mock_delete, mock_ssh, mock_post),
            pytest.raises(SandboxError, match="SSH alias for sandbox 'test' is ambiguous") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        # No provisioning side effects at all: the alias is checked read-only
        # before gateway resolution, provider setup, or sandbox creation.
        mock_create.assert_not_called()
        mock_delete.assert_not_called()
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()
        message = str(excinfo.value)
        assert "~/.config/openshell/ssh_config" in message
        assert "doctor <that-sandbox> --fix" in message
        assert "doctor --all --fix" not in message
        assert "remove it if stale" in message
        assert "sandboxctl-managed-sandbox: <name>" in message
        assert "sandboxctl create --profile test --name test" in message

    def test_unambiguous_ssh_alias_proceeds(self, tmp_path: Path) -> None:
        """A safe (or absent) alias does not block normal creation."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with self._patched_create(tmp_path, ssh_ambiguity=None) as (
            mock_create,
            _mock_delete,
            mock_ssh,
            mock_post,
        ):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        mock_create.assert_called_once()
        mock_ssh.assert_called_once_with("test", gateway=None)
        mock_post.assert_called_once()

    def test_post_create_ambiguity_still_finishes_setup(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """R6: a late ambiguity warns, but setup/repo cloning are not skipped."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(tmp_path) as (mock_create, _mock_delete, mock_ssh, mock_post),
            patch("sandboxctl.create.clone_repos", return_value=[]) as mock_clone,
            patch("sandboxctl.create.generate_workspace") as mock_workspace,
        ):
            mock_ssh.side_effect = SshAliasAmbiguityError("test", "legacy unmarked dotted alias")
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        mock_create.assert_called_once()
        mock_post.assert_called_once()
        mock_clone.assert_called_once()
        mock_workspace.assert_called_once()
        output = capsys.readouterr().out
        assert "SSH config not updated" in output
        assert "fully configured" in output
        assert "sandboxctl open test" in output

    def test_post_create_ssh_setup_failure_still_finishes_setup(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A new SandboxError path (e.g. ssh-config failure) must not strand create."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(tmp_path) as (mock_create, _mock_delete, mock_ssh, mock_post),
            patch("sandboxctl.create.clone_repos", return_value=[]) as mock_clone,
            patch("sandboxctl.create.generate_workspace") as mock_workspace,
            patch("sandboxctl.open_cmd.open_sandbox") as mock_open,
        ):
            mock_ssh.side_effect = SandboxError("sandbox ssh-config failed (exit 1)")
            name = create_sandbox(profile, config, open_editor=True)

        assert name == "test"
        mock_create.assert_called_once()
        mock_post.assert_called_once()
        mock_clone.assert_called_once()
        mock_workspace.assert_called_once()
        mock_open.assert_not_called()
        output = capsys.readouterr().out
        assert "SSH config not updated" in output
        assert "sandbox ssh-config failed" in output
        assert f"sandboxctl doctor {name} --fix" in output

    def test_post_create_config_io_failure_still_finishes_setup(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A raw filesystem failure must not strand a partially configured create."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(tmp_path) as (mock_create, _mock_delete, mock_ssh, mock_post),
            patch("sandboxctl.create.clone_repos", return_value=[]) as mock_clone,
            patch("sandboxctl.create.generate_workspace") as mock_workspace,
            patch("sandboxctl.open_cmd.open_sandbox") as mock_open,
        ):
            mock_ssh.side_effect = OSError("disk full")
            name = create_sandbox(profile, config, open_editor=True)

        assert name == "test"
        mock_create.assert_called_once()
        mock_post.assert_called_once()
        mock_clone.assert_called_once()
        mock_workspace.assert_called_once()
        mock_open.assert_not_called()
        output = capsys.readouterr().out
        assert "SSH config not updated" in output
        assert "disk full" in output
        assert f"sandboxctl doctor {name} --fix" in output

    def test_association_write_failure_cleans_up_created_sandbox(self, tmp_path: Path) -> None:
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_create.assert_called_once()
        mock_delete.assert_called_once_with("test", gateway=None, resolve_association=False)
        message = str(excinfo.value)
        assert "sandbox 'test'" in message
        assert "was deleted" in message
        assert "sandboxctl create --profile test --name test" in message
        # No post-create setup runs after the association failure.
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()

    def test_gateway_association_write_failure_cleans_up_created_sandbox(self, tmp_path: Path) -> None:
        config = self._config(tmp_path)
        config.gateways = {"k8s-prod": GatewayEntry()}
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"), gateway="k8s-prod")

        with (
            self._patched_create(tmp_path) as (mock_create, mock_delete, mock_ssh, mock_post),
            patch("sandboxctl.create.osh.gateway_status"),
            patch(
                "sandboxctl.gateways.record_gateway_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the gateway association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_create.assert_called_once()
        mock_delete.assert_called_once_with("test", gateway="k8s-prod", resolve_association=False)
        message = str(excinfo.value)
        assert "sandbox 'test'" in message
        assert "was deleted" in message
        mock_ssh.assert_not_called()
        mock_post.assert_not_called()

    def test_association_write_failure_reports_recovery_when_cleanup_fails(self, tmp_path: Path) -> None:
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))

        with (
            self._patched_create(
                tmp_path,
                delete_side_effect=SandboxError("delete failed"),
            ) as (_mock_create, mock_delete, _mock_ssh, _mock_post),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_delete.assert_called_once_with("test", gateway=None, resolve_association=False)
        message = str(excinfo.value)
        assert "sandbox 'test' still exists" in message
        assert "automatic cleanup failed" in message
        assert "sandboxctl policy sync test --profile test" in message

    def test_cleanup_targets_creation_gateway_not_same_name_association(self, tmp_path: Path) -> None:
        """R5: cleanup must not re-resolve a stale association on another gateway."""
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        store = tmp_path / "sandboxes.json"
        original = {"sandboxes": {"test": {"gateway": "gw-a"}}}
        store.write_text(json.dumps(original))

        with (
            self._patched_create(tmp_path, active_gateway="gw-b") as (
                _mock_create,
                mock_delete,
                _mock_ssh,
                _mock_post,
            ),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association"),
        ):
            create_sandbox(profile, config, open_editor=False)

        # Creation targeted gw-b (the active gateway); cleanup must target it
        # explicitly instead of resolving test→gw-a from the store.
        mock_delete.assert_called_once_with("test", gateway="gw-b", resolve_association=False)
        # No gateway association was written by this create, so gw-a's record
        # (and sandbox) must be left untouched.
        assert json.loads(store.read_text()) == original

    def test_cleanup_failure_on_active_gateway_restores_concrete_key(self, tmp_path: Path) -> None:
        """R6: recovery must restore the gateway half for an active-gateway create."""
        config = self._config(tmp_path)
        config.gateways = {"gw-b": GatewayEntry()}
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        store = tmp_path / "sandboxes.json"
        store.write_text(json.dumps({"sandboxes": {"test": {"gateway": "gw-a"}}}))

        with (
            self._patched_create(
                tmp_path,
                active_gateway="gw-b",
                delete_side_effect=SandboxError("delete failed"),
            ) as (_mock_create, mock_delete, _mock_ssh, _mock_post),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_delete.assert_called_once_with("test", gateway="gw-b", resolve_association=False)
        message = str(excinfo.value)
        # The active gateway is also a configured key, so recovery names it
        # explicitly: sync records the profile *and* repoints the stale gw-a
        # association at the gateway that actually hosts the sandbox.
        assert "sandboxctl policy sync test --profile test --gateway gw-b" in message
        assert "profile and gateway associations" in message

    def test_cleanup_failure_active_gateway_without_key_gives_reset_guidance(self, tmp_path: Path) -> None:
        """An unconfigured active gateway must not be recorded as a bogus key."""
        config = self._config(tmp_path)
        config.gateways = {}
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        store = tmp_path / "sandboxes.json"
        store.write_text(json.dumps({"sandboxes": {"test": {"gateway": "gw-a"}}}))

        with (
            self._patched_create(
                tmp_path,
                active_gateway="gw-active",
                delete_side_effect=SandboxError("delete failed"),
            ) as (_mock_create, _mock_delete, _mock_ssh, _mock_post),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        message = str(excinfo.value)
        assert "sandboxctl policy sync test --profile test'" in message
        assert "remove any stale 'gateway' entry for 'test' from" in message
        assert "follows the active gateway 'gw-active'" in message
        assert str(store) in message
        # R7: the stale gateway must be reset before sync, otherwise sync
        # resolves it and reloads that gateway's same-named sandbox policy.
        reset_index = message.index("remove any stale 'gateway' entry")
        sync_index = message.index("sandboxctl policy sync test --profile test")
        assert reset_index < sync_index
        assert "and only then restore its profile association" in message
        assert "Reset the gateway first" in message
        # Never suggest recording a raw active name that is not a key.
        assert "--gateway gw-active" not in message

    def test_gateway_association_recovery_restores_gateway(self, tmp_path: Path) -> None:
        """A failed gateway association reports a command that restores both halves."""
        config = self._config(tmp_path)
        config.gateways = {"k8s-prod": GatewayEntry()}
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"), gateway="k8s-prod")

        with (
            self._patched_create(tmp_path, delete_side_effect=SandboxError("delete failed")) as (
                _mock_create,
                mock_delete,
                _mock_ssh,
                _mock_post,
            ),
            patch("sandboxctl.create.osh.gateway_status"),
            patch(
                "sandboxctl.gateways.record_gateway_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the gateway association") as excinfo,
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_delete.assert_called_once_with("test", gateway="k8s-prod", resolve_association=False)
        message = str(excinfo.value)
        assert "sandboxctl policy sync test --profile test --gateway k8s-prod" in message

    def test_cleanup_restores_previous_same_name_gateway_association(self, tmp_path: Path) -> None:
        """Replacing a stale same-name association must not erase it on cleanup."""
        config = self._config(tmp_path)
        config.gateways = {"gw-b": GatewayEntry()}
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"), gateway="gw-b")
        store = tmp_path / "sandboxes.json"
        store.write_text(json.dumps({"sandboxes": {"test": {"gateway": "gw-a", "profile": "dev"}}}))

        with (
            self._patched_create(tmp_path) as (_mock_create, mock_delete, _mock_ssh, _mock_post),
            patch("sandboxctl.create.osh.gateway_status"),
            patch(
                "sandboxctl.create.record_policy_association",
                side_effect=AssociationStoreError("store became unwritable"),
            ),
            pytest.raises(SandboxError, match="could not record the profile association"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_delete.assert_called_once_with("test", gateway="gw-b", resolve_association=False)
        sandboxes = json.loads(store.read_text())["sandboxes"]
        assert sandboxes["test"] == {"gateway": "gw-a", "profile": "dev"}

    def test_valid_store_preserves_existing_associations(self, tmp_path: Path) -> None:
        config = self._config(tmp_path)
        profile = Profile(name="test", sandbox=SandboxConfig(image="img:v1"))
        store = tmp_path / "sandboxes.json"
        store.write_text(json.dumps({"sandboxes": {"existing": {"profile": "dev"}}}))

        with self._patched_create(tmp_path) as (_mock_create, mock_delete, _mock_ssh, _mock_post):
            name = create_sandbox(profile, config, open_editor=False)

        assert name == "test"
        mock_delete.assert_not_called()
        sandboxes = json.loads(store.read_text())["sandboxes"]
        assert sandboxes["existing"] == {"profile": "dev"}
        assert sandboxes["test"]["profile"] == "test"
        assert sandboxes["test"]["agent"] == "opencode"
        # No custom providers were configured, but the empty set is still
        # recorded: it proves no provider was attached at create, so a later
        # provider addition must be refused as a live transition. The record
        # is versioned so older, unverified records are never trusted.
        attachments = json.loads(sandboxes["test"]["opencode_provider_attachments"])
        assert attachments == {"version": 2, "providers": {}}


def test_create_injects_mlflow_uri() -> None:
    """Create validates MLflow is up and injects MLFLOW_TRACKING_URI into sandbox."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import MlflowConfig, SandboxctlConfig
    from sandboxctl.create import post_launch_setup
    from sandboxctl.models import Profile

    # Scenario 1: managed mode, healthy server → injection proceeds
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        mlflow_cfg = MlflowConfig(managed=True, port=5050, tracking_uri="http://localhost:5050")
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=True) as mock_health,
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            # Mock Path.home to return a non-existent path
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            post_launch_setup("test-sandbox", profile, config)

            # Health check was called
            mock_health.assert_called_once_with("http://localhost:5050")

            # Injection script upserts (sed-delete + append) the
            # host-gateway hostname, base64-transported like other secrets
            all_calls = list(mock_exec.call_args_list) + list(mock_result.call_args_list)
            injection_calls = [c for c in all_calls if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 1
            script = injection_calls[0][0][1]
            assert "export[[:space:]]\\+MLFLOW_TRACKING_URI=" in script
            encoded = base64.b64encode(b"http://host.openshell.internal:5050").decode()
            assert f"printf %s {encoded} | base64 -d" in script

    # Scenario 2: managed mode, down-then-recovered → start called, injection proceeds
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        mlflow_cfg = MlflowConfig(managed=True, port=5050, tracking_uri="http://localhost:5050", data_dir=Path(tmpdir))
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=False) as mock_health,
            patch("sandboxctl.create.mlflow_cmd.wait_for_mlflow_health", return_value=True) as mock_wait,
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            post_launch_setup("test-sandbox", profile, config)

            # Initial check down → start → retry loop succeeded
            assert mock_health.call_count == 1
            mock_wait.assert_called_once()
            mock_start.assert_called_once_with(Path(tmpdir), 5050)

            # Injection still happened
            all_calls = list(mock_exec.call_args_list) + list(mock_result.call_args_list)
            injection_calls = [c for c in all_calls if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 1

    # Scenario 3: managed mode, stays down → create fails (fail-closed)
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        mlflow_cfg = MlflowConfig(managed=True, port=5050, tracking_uri="http://localhost:5050", data_dir=Path(tmpdir))
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=False),
            patch("sandboxctl.create.mlflow_cmd.wait_for_mlflow_health", return_value=False),
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container"),
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            with pytest.raises(RuntimeError, match="MLflow tracking server is not responding"):
                post_launch_setup("test-sandbox", profile, config)

            # No injection happened
            injection_calls = [c for c in mock_exec.call_args_list if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 0

    # Scenario 4: opt-out (profile.mlflow=False) → no health check, no injection
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        mlflow_cfg = MlflowConfig(managed=True, port=5050)
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health") as mock_health,
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            post_launch_setup("test-sandbox", profile, config)

            # No health check or start
            mock_health.assert_not_called()
            mock_start.assert_not_called()

            # No injection
            injection_calls = [c for c in mock_exec.call_args_list if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 0

    # Scenario 5: external mode (managed=False) → health check only, no start, user URI injected
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        external_uri = "https://mlflow.example.com"
        mlflow_cfg = MlflowConfig(managed=False, tracking_uri=external_uri)
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=True) as mock_health,
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            post_launch_setup("test-sandbox", profile, config)

            # Health check on user URI
            mock_health.assert_called_once_with(external_uri)
            # No start call
            mock_start.assert_not_called()

            # Injection with user URI (base64-transported upsert)
            all_calls = list(mock_exec.call_args_list) + list(mock_result.call_args_list)
            injection_calls = [c for c in all_calls if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 1
            script = injection_calls[0][0][1]
            encoded = base64.b64encode(external_uri.encode()).decode()
            assert f"printf %s {encoded} | base64 -d" in script

    # Scenario 6: external mode, down → create fails
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        external_uri = "https://mlflow.example.com"
        mlflow_cfg = MlflowConfig(managed=False, tracking_uri=external_uri)
        config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True)

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=False),
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home") as mock_home,
        ):
            mock_home.return_value = Path(tmpdir) / "nonexistent"
            with pytest.raises(RuntimeError, match="External MLflow server .* is not reachable"):
                post_launch_setup("test-sandbox", profile, config)

            # No start
            mock_start.assert_not_called()
            # No injection
            injection_calls = [c for c in mock_exec.call_args_list if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 0


def test_mlflow_upsert_rewrites_changed_uri() -> None:
    """Create with a changed managed port rewrites the export line (no duplicates)."""
    import tempfile
    from unittest.mock import patch

    from sandboxctl.config import MlflowConfig, SandboxctlConfig
    from sandboxctl.create import post_launch_setup
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        profile = Profile(name="test", mlflow=True)

        def _run(port: int) -> str:
            mlflow_cfg = MlflowConfig(managed=True, port=port, tracking_uri=f"http://localhost:{port}")
            config = SandboxctlConfig(config_dir=config_dir, mlflow=mlflow_cfg)
            with (
                patch("sandboxctl.create.mlflow_cmd.check_mlflow_health", return_value=True),
                patch("sandboxctl.create.mlflow_cmd.start_mlflow_container"),
                patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
                patch(
                    "sandboxctl.openshell.sandbox_exec_pipe_result",
                    return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
                ) as mock_result,
                patch("sandboxctl.openshell.sandbox_upload"),
                patch("sandboxctl.context.restore_claude_context", return_value=False),
                patch("sandboxctl.create.get_credential", return_value=None),
                patch("sandboxctl.create.shutil.which", return_value=None),
                patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nonexistent"),
            ):
                post_launch_setup("test-sandbox", profile, config)
            all_calls = list(mock_exec.call_args_list) + list(mock_result.call_args_list)
            injection_calls = [c for c in all_calls if "MLFLOW_TRACKING_URI" in str(c)]
            assert len(injection_calls) == 1
            return injection_calls[0][0][1]

        # First create: port 5050
        script_first = _run(5050)
        # Upsert semantics: delete any existing export line, then append the
        # new value — a changed port propagates instead of being skipped by
        # a stale "skip if present" guard, and duplicates are impossible.
        assert r"sed '/^[[:space:]]*export[[:space:]]\+MLFLOW_TRACKING_URI=/d'" in script_first
        assert "grep -q MLFLOW_TRACKING_URI" not in script_first
        encoded_first = base64.b64encode(b"http://host.openshell.internal:5050").decode()
        assert f"printf %s {encoded_first} | base64 -d" in script_first

        # Second create with a changed port: the script rewrites the line
        script_second = _run(5051)
        encoded_second = base64.b64encode(b"http://host.openshell.internal:5051").decode()
        assert f"printf %s {encoded_second} | base64 -d" in script_second
        assert f"printf %s {encoded_first} | base64 -d" not in script_second


def test_pi_mlflow_notice_no_injection(capsys: pytest.CaptureFixture[str]) -> None:
    """pi + mlflow=True: notice emitted, no health check, nothing injected."""
    import tempfile
    from unittest.mock import patch

    from sandboxctl.config import MlflowConfig, SandboxctlConfig
    from sandboxctl.create import post_launch_setup
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        mlflow_cfg = MlflowConfig(managed=True, port=5050)
        config = SandboxctlConfig(config_dir=Path(tmpdir), mlflow=mlflow_cfg)
        profile = Profile(name="test", mlflow=True, agent="pi")

        with (
            patch("sandboxctl.create.mlflow_cmd.check_mlflow_health") as mock_health,
            patch("sandboxctl.create.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nonexistent"),
        ):
            post_launch_setup("test-sandbox", profile, config)

        # No health check, no start, no MLFLOW_TRACKING_URI in any exec script
        mock_health.assert_not_called()
        mock_start.assert_not_called()
        assert not [c for c in mock_exec.call_args_list if "MLFLOW_TRACKING_URI" in str(c)]
        # Notice emitted exactly once
        assert capsys.readouterr().out.count("MLflow tracking requires opencode; skipping for pi agent") == 1


def test_stage_opencode_config_strips_mlflow_plugins(tmp_path: Path) -> None:
    """@mlflow entries are removed from both v1 plugin and v2 plugins arrays."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("config.json").write_text(
        json.dumps(
            {
                "plugin": ["@mlflow/opencode", "keep-me"],
                "plugins": ["@mlflow/opencode"],
                "theme": "dark",
            }
        )
    )

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = json.loads((stage_dir / ".config" / "opencode" / "config.json").read_text())
    assert staged["plugin"] == ["keep-me"]
    assert staged["plugins"] == []
    assert staged["theme"] == "dark"


def test_stage_opencode_config_strips_mlflow_entries_structurally_from_jsonc(tmp_path: Path) -> None:
    """JSONC is parsed structurally: only plugin arrays change, unrelated values survive."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("opencode.jsonc").write_text(
        "{\n"
        "  // mlflow tracing; comment commas, } and ] must not matter\n"
        '  "name": "@mlflow/opencode",\n'
        '  "plugins": ["@mlflow/opencode", "other",],\n'
        '  "plugin": ["@mlflow/opencode",],\n'
        '  "note": "commas, braces } and brackets ] survive",\n'
        '  "pattern": ",}",\n'
        "}\n"
    )

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = json.loads((stage_dir / ".config" / "opencode" / "opencode.jsonc").read_text())
    assert staged["plugins"] == ["other"]
    assert staged["plugin"] == []
    # The unrelated "@mlflow/opencode" VALUE is not a plugin entry and is kept.
    assert staged["name"] == "@mlflow/opencode"
    assert staged["note"] == "commas, braces } and brackets ] survive"
    assert staged["pattern"] == ",}"


def test_stage_opencode_config_strips_unicode_escaped_mlflow_plugins(tmp_path: Path) -> None:
    """A \\u0040-escaped @mlflow entry is decoded and removed, not copied through."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    # Raw JSON: the package name is escaped, so a literal "@mlflow/" text
    # check misses it. JSON decoding resolves it to "@mlflow/opencode".
    host_config_dir.joinpath("config.json").write_text(
        "{\n"
        '  "plugin": ["\\u0040mlflow/opencode", "keep-v1"],\n'
        '  "plugins": ["\\u0040mlflow/opencode", "keep-v2"],\n'
        '  "agent": {"build": {"plugins": ["\\u0040mlflow/other", "keep-agent"]}},\n'
        '  "theme": "dark"\n'
        "}\n"
    )

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = json.loads((stage_dir / ".config" / "opencode" / "config.json").read_text())
    assert staged["plugin"] == ["keep-v1"]
    assert staged["plugins"] == ["keep-v2"]
    assert staged["agent"]["build"]["plugins"] == ["keep-agent"]
    assert staged["theme"] == "dark"


def test_stage_opencode_config_strips_mixed_escaped_and_literal_mlflow_plugins(tmp_path: Path) -> None:
    """Mixed escaped/literal arrays lose every @mlflow entry and keep the rest."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("opencode.jsonc").write_text(
        "{\n"
        "  // mixed spellings of the same package\n"
        '  "plugin": ["@mlflow/opencode", "\\u0040mlflow/opencode", "keep",],\n'
        '  "plugins": ["\\u0040mlflow/opencode", "@mlflow/opencode", "other"],\n'
        "}\n"
    )

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = json.loads((stage_dir / ".config" / "opencode" / "opencode.jsonc").read_text())
    assert staged["plugin"] == ["keep"]
    assert staged["plugins"] == ["other"]


def test_stage_opencode_config_malformed_escaped_jsonc_warns_and_stages_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unparseable JSONC with an escaped entry still warns and is never mangled."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    original = '{\n  "plugins": ["\\u0040mlflow/opencode",\n  "broken":\n}\n'
    host_config_dir.joinpath("opencode.jsonc").write_text(original)

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    assert (stage_dir / ".config" / "opencode" / "opencode.jsonc").read_text() == original
    assert "could not parse opencode.jsonc as JSONC" in capsys.readouterr().out


def test_stage_opencode_config_strips_mlflow_plugins_even_when_mlflow_enabled(tmp_path: Path) -> None:
    """The pinned opencode image is v2: @mlflow entries are always stripped."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("config.json").write_text(json.dumps({"plugins": ["@mlflow/opencode", "keep"]}))

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = json.loads((stage_dir / ".config" / "opencode" / "config.json").read_text())
    assert staged["plugins"] == ["keep"]


def test_stage_opencode_config_malformed_jsonc_warns_and_stages_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unparseable JSONC is staged verbatim with a warning, never mangled."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    original = '{\n  "plugins": ["@mlflow/opencode",\n  "broken":\n}\n'
    host_config_dir.joinpath("opencode.jsonc").write_text(original)

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    assert (stage_dir / ".config" / "opencode" / "opencode.jsonc").read_text() == original
    assert "could not parse opencode.jsonc as JSONC" in capsys.readouterr().out


def test_stage_opencode_config_leaves_non_mlflow_jsonc_untouched(tmp_path: Path) -> None:
    """mlflow=false with no @mlflow entries: file copied byte-for-byte."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    original = '{\n  // comment\n  "plugins": ["other"],\n}\n'
    host_config_dir.joinpath("opencode.jsonc").write_text(original)

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    assert (stage_dir / ".config" / "opencode" / "opencode.jsonc").read_text() == original


def test_stage_opencode_plugins_skips_mlflow_dirs(tmp_path: Path) -> None:
    """@mlflow* plugin directories are never staged for the pinned v2 image."""
    plugins_src = tmp_path / "home" / ".config" / "opencode" / "plugins"
    plugins_src.mkdir(parents=True)
    (plugins_src / "@mlflow").mkdir()
    (plugins_src / "@mlflow" / "opencode.js").write_text("// mlflow")
    (plugins_src / "myplugin").mkdir()
    (plugins_src / "myplugin" / "index.js").write_text("// plugin")

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        count = stage_opencode_plugins(stage_dir)

    assert count == 1
    assert not (stage_dir / ".config" / "opencode" / "plugins" / "@mlflow").exists()
    assert (stage_dir / ".config" / "opencode" / "plugins" / "myplugin" / "index.js").exists()


def test_git_identity_injected_from_config() -> None:
    """Git identity is set inside the sandbox when [identity] is configured (#80)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import IdentityConfig, SandboxctlConfig
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(
            config_dir=Path(tmpdir),
            identity=IdentityConfig(user_name="Alice Dev", user_email="alice@example.com"),
        )
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        identity_calls = [c for c in mock_exec.call_args_list if "user.name" in str(c)]
        assert len(identity_calls) == 1
        script = identity_calls[0][0][1]
        assert "Alice Dev" in script
        assert "alice@example.com" in script
        assert "gpg.format ssh" in script
        assert "commit.gpgsign true" in script


def test_git_identity_skipped_when_not_configured() -> None:
    """Git identity block is skipped when [identity] is empty (#80)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(config_dir=Path(tmpdir))  # no identity
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        identity_calls = [c for c in mock_exec.call_args_list if "user.name" in str(c)]
        assert len(identity_calls) == 0


def test_gsd_model_profile_written_when_set() -> None:
    """GSD defaults.json is written with model_profile when [gsd] sets one (#81)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import GsdConfig, Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(config_dir=Path(tmpdir))
        profile = Profile(name="test", mlflow=False, gsd=GsdConfig(enabled=True, model_profile="quality"))

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        gsd_calls = [c for c in mock_exec.call_args_list if "defaults.json" in str(c)]
        assert len(gsd_calls) == 1
        script = gsd_calls[0][0][1]
        assert "quality" in script
        assert "model_profile" in script
        assert "/sandbox/.gsd/defaults.json" in script


def test_gsd_model_profile_skipped_when_not_set() -> None:
    """No defaults.json write when gsd.model_profile is empty (#81)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(config_dir=Path(tmpdir))
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        gsd_calls = [c for c in mock_exec.call_args_list if "defaults.json" in str(c)]
        assert len(gsd_calls) == 0


def test_gsd_auto_installs_when_missing() -> None:
    """GSD is installed via npx when enabled and not present in the sandbox (#82)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import GsdConfig, Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(config_dir=Path(tmpdir))
        profile = Profile(name="test", mlflow=False, gsd=GsdConfig(enabled=True))

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            # Simulate GSD not present: 'missing' returned for gsd-core check
            def exec_side_effect(name: str, script: str) -> str:
                if "gsd-core" in script and "echo 'present'" in script:
                    return "missing"
                return ""

            mock_exec.side_effect = exec_side_effect

            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        npx_calls = [c for c in mock_exec.call_args_list if "npx" in str(c)]
        assert len(npx_calls) == 1
        assert "@opengsd/gsd-core@latest" in str(npx_calls[0])


def test_gsd_skipped_when_disabled() -> None:
    """GSD install and model_profile write are skipped when gsd.enabled=False (default, #111)."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import Profile

    with tempfile.TemporaryDirectory() as tmpdir:
        config = SandboxctlConfig(config_dir=Path(tmpdir))
        profile = Profile(name="test", mlflow=False)  # gsd.enabled defaults to False

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_exec,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.shutil.which", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=Path(tmpdir) / "nohome"),
        ):
            from sandboxctl.create import post_launch_setup

            post_launch_setup("mybox", profile, config)

        all_scripts = [str(c) for c in mock_exec.call_args_list]
        assert not any("gsd-core" in s for s in all_scripts), "GSD check ran despite gsd.enabled=False"
        assert not any("@opengsd/gsd-core" in s for s in all_scripts), "GSD install ran despite gsd.enabled=False"
        assert not any("defaults.json" in s for s in all_scripts), "GSD defaults.json written despite gsd.enabled=False"


# ── OpenCode staging tests (#112) ────────────────────────────────────────────


def test_stage_opencode_config_copies_host_file(tmp_path: Path) -> None:
    """stage_opencode_config copies host config.json when it exists."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("config.json").write_text('{"providers":[]}')

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    staged = stage_dir / ".config" / "opencode" / "config.json"
    assert staged.exists()
    assert staged.read_text() == '{"providers":[]}'


def test_stage_opencode_config_copies_jsonc_file(tmp_path: Path) -> None:
    """stage_opencode_config picks up opencode.jsonc (real-world convention, #115)."""
    from sandboxctl.config import SandboxctlConfig

    host_config_dir = tmp_path / "home" / ".config" / "opencode"
    host_config_dir.mkdir(parents=True)
    host_config_dir.joinpath("opencode.jsonc").write_text('{"provider":{}}')

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        result = stage_opencode_config(stage_dir, config)

    assert result is True
    assert (stage_dir / ".config" / "opencode" / "opencode.jsonc").exists()


def test_stage_opencode_config_returns_false_when_no_host_file(tmp_path: Path) -> None:
    """stage_opencode_config returns False when no host config exists (no generated baseline)."""
    from sandboxctl.config import SandboxctlConfig

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    config = SandboxctlConfig(config_dir=tmp_path / "sandboxctl")

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
        result = stage_opencode_config(stage_dir, config)

    assert result is False
    # No config file should be generated — Vertex auth is via env vars, not a config file
    assert not (stage_dir / ".config" / "opencode").exists()


def test_stage_opencode_plugins_stages_from_host(tmp_path: Path) -> None:
    """stage_opencode_plugins copies plugins from host when present."""

    plugins_src = tmp_path / "home" / ".config" / "opencode" / "plugins"
    plugins_src.mkdir(parents=True)
    (plugins_src / "myplugin").mkdir()
    (plugins_src / "myplugin" / "index.js").write_text("// plugin")

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        count = stage_opencode_plugins(stage_dir)

    assert count == 1
    assert (stage_dir / ".config" / "opencode" / "plugins" / "myplugin" / "index.js").exists()


def test_stage_opencode_plugins_returns_zero_when_absent(tmp_path: Path) -> None:
    """stage_opencode_plugins returns 0 when no host plugins directory."""

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
        count = stage_opencode_plugins(stage_dir)

    assert count == 0


def test_stage_opencode_agents_from_agent_dir(tmp_path: Path) -> None:
    """stage_opencode_agents copies host ~/.config/opencode/agent/*.md (#124)."""
    agents_src = tmp_path / "home" / ".config" / "opencode" / "agent"
    agents_src.mkdir(parents=True)
    (agents_src / "reviewer.md").write_text("---\n---\nreviewer")
    (agents_src / "planner.md").write_text("---\n---\nplanner")

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        count = stage_opencode_agents(stage_dir)

    assert count == 2
    assert (stage_dir / ".config" / "opencode" / "agent" / "reviewer.md").exists()


def test_stage_opencode_agents_from_agents_dir(tmp_path: Path) -> None:
    """stage_opencode_agents also accepts the plural 'agents' directory name (#124)."""
    agents_src = tmp_path / "home" / ".config" / "opencode" / "agents"
    agents_src.mkdir(parents=True)
    (agents_src / "solo.md").write_text("agent")

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        count = stage_opencode_agents(stage_dir)

    assert count == 1
    assert (stage_dir / ".config" / "opencode" / "agents" / "solo.md").exists()


def test_stage_opencode_agents_returns_zero_when_absent(tmp_path: Path) -> None:
    """stage_opencode_agents returns 0 when no host agent directory (#124)."""
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
        count = stage_opencode_agents(stage_dir)

    assert count == 0


def test_stage_opencode_commands_copies_both_supported_directories(tmp_path: Path) -> None:
    opencode_dir = tmp_path / "home" / ".config" / "opencode"
    (opencode_dir / "command").mkdir(parents=True)
    (opencode_dir / "commands" / "nested").mkdir(parents=True)
    (opencode_dir / "command" / "one.md").write_text("one")
    (opencode_dir / "commands" / "nested" / "two.md").write_text("two")

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        count = stage_opencode_commands(stage_dir)

    assert count == 2
    assert (stage_dir / ".config" / "opencode" / "command" / "one.md").exists()
    assert (stage_dir / ".config" / "opencode" / "commands" / "nested" / "two.md").exists()


def test_stage_opencode_commands_returns_zero_when_absent(tmp_path: Path) -> None:
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()

    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"):
        assert stage_opencode_commands(stage_dir) == 0


def test_stage_opencode_commands_rejects_symlinks(tmp_path: Path) -> None:
    commands_dir = tmp_path / "home" / ".config" / "opencode" / "commands"
    commands_dir.mkdir(parents=True)
    target = tmp_path / "private.md"
    target.write_text("private")
    (commands_dir / "linked.md").symlink_to(target)

    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    with patch("sandboxctl.create.Path.home", return_value=tmp_path / "home"):
        with pytest.raises(ValueError, match="contains a symlink"):
            stage_opencode_commands(stage_dir)


def test_create_reports_resolved_opencode_models(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from sandboxctl.config import OpencodeConfig, SandboxctlConfig

    config = SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(
            openai_accounts=["work"],
            openai_models={"work": ["gpt-6.1-sol", "gpt-6-luna", "gpt-6-sol", "gpt-6-astra"]},
        ),
    )
    profile = Profile(name="test", mlflow=False)
    with (
        patch("sandboxctl.create.stage_skills", return_value=0),
        patch("sandboxctl.create.stage_agents", return_value=0),
        patch("sandboxctl.create.stage_opencode_config", return_value=False),
        patch("sandboxctl.create.stage_opencode_plugins", return_value=0),
        patch("sandboxctl.create.stage_opencode_agents", return_value=0),
        patch("sandboxctl.create.stage_opencode_commands", return_value=0),
        patch("sandboxctl.create.stage_credentials", return_value=[]),
        patch("sandboxctl.create.resolve_build_context", return_value=(tmp_path, None)),
        patch("sandboxctl.create.prepare_policy_for_apply", return_value=tmp_path),
        patch("sandboxctl.create.setup_providers", return_value=[]),
        patch("sandboxctl.openshell.sandbox_create"),
        patch("sandboxctl.openshell.policy_set"),
        patch(
            "sandboxctl.openshell.update_local_ssh_config",
            return_value=(True, ("openshell-test",), "Host openshell-test\n"),
        ),
        patch("sandboxctl.create.post_launch_setup"),
        patch("sandboxctl.create.clone_repos", return_value=[]),
        patch("sandboxctl.create.generate_workspace"),
    ):
        create_sandbox(profile, config, open_editor=False)

    output = capsys.readouterr().out
    assert "Model:" in output
    assert "OpenCode configured accounts: work" in output
    # Model/build/plan overrides are retired (#203 item 3): the staged host
    # opencode config is the single source for provider models (#231).
    assert "OpenCode model:" not in output
    assert "OpenCode plan model:" not in output
    assert "OpenCode build model:" not in output


class TestProviderOverlapRejection:
    """#218: hand-authored rules overlapping composed _provider_* rules fail closed at create."""

    def _environment(
        self,
        tmp_path: Path,
        policy_text: str,
        provider_id: str = "matilda",
        provider_host: str = "matilda.example.com",
    ) -> tuple[Profile, MagicMock]:
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text(policy_text)
        # The sandboxctl-managed provider profile setup_providers would write.
        providers_dir = tmp_path / "providers"
        providers_dir.mkdir(exist_ok=True)
        (providers_dir / f"{provider_id}.yaml").write_text(
            yaml.safe_dump(
                {
                    "id": provider_id,
                    "endpoints": [
                        {
                            "host": provider_host,
                            "port": 443,
                            "protocol": "rest",
                            "access": "read-write",
                            "enforcement": "enforce",
                        }
                    ],
                }
            )
        )
        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            vertex_region="global",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )
        return profile, config

    def _plans(self, config: MagicMock, providers: list[str]) -> list[ProviderPlan]:
        """Build the provider plan the real planner would have rendered."""
        plans: list[ProviderPlan] = []
        for name in providers:
            if name == "anthropic-direct":
                plans.append(ProviderPlan(name=name, create_type="anthropic"))
                continue
            profile_id = "google-vertex-ai" if name == "vertex-claude" else name
            candidates = [
                config.config_dir / "providers" / f"{name}.yaml",
                config.config_dir / "providers" / f"{profile_id}.yaml",
            ]
            path = next(candidate for candidate in candidates if candidate.exists())
            plans.append(
                ProviderPlan(
                    name=name,
                    create_type=profile_id,
                    profile_id=profile_id,
                    yaml_path=path,
                    rendered=path.read_text(),
                )
            )
        return plans

    def _run_create(self, profile: Profile, config: MagicMock, providers: list[str]) -> MagicMock:
        with (
            patch("sandboxctl.create.Path.home", return_value=config.config_dir / "nohome"),
            patch("sandboxctl.create.plan_providers", return_value=self._plans(config, providers)),
            patch("sandboxctl.create.setup_providers", return_value=providers),
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.osh.policy_set"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)
        return mock_create

    def test_incident2_l4_hand_authored_rule_overlapping_composed_rest_rule_rejected(self, tmp_path: Path) -> None:
        """Incident 2 (#218): L4 rule, metadata absent-vs-present, must fail closed."""
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n"
            "  matilda:\n"
            "    host: matilda.example.com\n"
            "    port: 443\n"
            "    allow_uninspected_credentials: true\n",
        )
        with pytest.raises(SandboxError, match="matilda.example.com:443") as excinfo:
            self._run_create(profile, config, ["matilda"])
        assert "_provider_matilda" in str(excinfo.value)
        assert "'matilda'" in str(excinfo.value)
        assert "remove" in str(excinfo.value)

    def test_incident2_rejection_happens_before_sandbox_create(self, tmp_path: Path) -> None:
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n  matilda: {host: matilda.example.com, port: 443}\n",
        )
        with (
            patch("sandboxctl.create.Path.home", return_value=config.config_dir / "nohome"),
            patch("sandboxctl.create.plan_providers", return_value=self._plans(config, ["matilda"])),
            patch("sandboxctl.create.setup_providers", return_value=["matilda"]),
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
        ):
            with pytest.raises(SandboxError, match="overlaps composed provider rule"):
                create_sandbox(profile, config, open_editor=False)
        mock_create.assert_not_called()

    def test_incident1_enforcement_mismatch_overlapping_composed_rule_rejected(self, tmp_path: Path) -> None:
        """Incident 1 (#218): already caught upstream; assert our actionable error."""
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n"
            "  enmaas:\n"
            "    host: api.enmaas.devshift.net\n"
            "    port: 443\n"
            "    protocol: rest\n"
            "    enforcement: audit\n",
            provider_id="enmaas",
            provider_host="api.enmaas.devshift.net",
        )
        with pytest.raises(SandboxError) as excinfo:
            self._run_create(profile, config, ["enmaas"])
        message = str(excinfo.value)
        assert "_provider_enmaas" in message
        assert "'enmaas'" in message
        assert re.search(r"api\.enmaas\.devshift\.net:443", message)

    def test_no_overlap_creates_normally(self, tmp_path: Path) -> None:
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n  other: {host: other.example.com, port: 443}\n",
        )
        mock_create = self._run_create(profile, config, ["matilda"])
        mock_create.assert_called_once()

    def test_two_hand_authored_overlapping_rules_are_not_rejected(self, tmp_path: Path) -> None:
        """No composed rule involved: gateway behavior is unchanged (#218 out of scope)."""
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n"
            "  one: {host: other.example.com, port: 443}\n"
            "  two:\n"
            "    endpoints:\n"
            "      - {host: other.example.com, port: 443, protocol: rest}\n",
        )
        mock_create = self._run_create(profile, config, ["matilda"])
        mock_create.assert_called_once()

    def test_wildcard_provider_host_overlap_rejected(self, tmp_path: Path) -> None:
        """A composed provider glob host covers a literal hand-authored endpoint.

        The Vertex profile's ``*-aiplatform.googleapis.com`` endpoint is a
        pattern, so exact (host, port) set intersection would miss a
        hand-authored regional endpoint and let the create proceed.
        """
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n  vertex: {host: us-central1-aiplatform.googleapis.com, port: 443}\n",
            provider_id="vertex-claude",
            provider_host="*-aiplatform.googleapis.com",
        )
        with pytest.raises(SandboxError, match=r"us-central1-aiplatform\.googleapis\.com:443") as excinfo:
            self._run_create(profile, config, ["vertex-claude"])
        assert "_provider_vertex-claude" in str(excinfo.value)

    def test_invalid_overlap_has_zero_provider_side_effects(self, tmp_path: Path) -> None:
        """H7: a rejected create must not import/update global provider state.

        Uses the real planner (no mocked setup_providers): the overlap guard
        must run against the in-memory plan before any profile import,
        provider create, or gateway settings write.
        """
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network_policies:\n  api: {host: api.github.com, port: 443}\n")
        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            vertex_region="global",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
            keychain_github="sandboxctl-github-token",
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.get_credential", return_value="token"),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_provider_create,
            patch("sandboxctl.create.osh.settings_set") as mock_settings,
            patch("sandboxctl.create.osh.sandbox_create") as mock_sandbox_create,
            pytest.raises(SandboxError, match=r"api\.github\.com:443"),
        ):
            create_sandbox(profile, config, open_editor=False)

        mock_import.assert_not_called()
        mock_provider_create.assert_not_called()
        mock_settings.assert_not_called()
        mock_sandbox_create.assert_not_called()
        assert not (tmp_path / "providers" / "github.yaml").exists()

    def test_endpoint_list_shape_also_detected(self, tmp_path: Path) -> None:
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n"
            "  matilda:\n"
            "    endpoints:\n"
            "      - {host: matilda.example.com, port: 443, protocol: rest}\n",
        )
        with pytest.raises(SandboxError, match="matilda.example.com:443"):
            self._run_create(profile, config, ["matilda"])

    def test_vertex_claude_resolves_managed_google_vertex_profile(self, tmp_path: Path) -> None:
        """vertex-claude's composed rule reads the google-vertex-ai managed profile."""
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n  vertex: {host: aiplatform.googleapis.com, port: 443}\n",
        )
        providers_dir = config.config_dir / "providers"
        (providers_dir / "google-vertex-ai.yaml").write_text(
            yaml.safe_dump({"endpoints": [{"host": "aiplatform.googleapis.com", "port": 443, "protocol": "rest"}]})
        )
        with pytest.raises(SandboxError, match="aiplatform.googleapis.com:443") as excinfo:
            self._run_create(profile, config, ["vertex-claude"])
        assert "_provider_vertex-claude" in str(excinfo.value)

    def test_unmanaged_anthropic_direct_provider_is_skipped(self, tmp_path: Path) -> None:
        """anthropic-direct uses an upstream profile sandboxctl cannot inspect: no false rejection."""
        profile, config = self._environment(
            tmp_path,
            "network_policies:\n  claude: {host: api.anthropic.com, port: 443}\n",
        )
        mock_create = self._run_create(profile, config, ["anthropic-direct"])
        mock_create.assert_called_once()
