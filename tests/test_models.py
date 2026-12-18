"""Tests for Pydantic models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sandboxctl.models import (
    SSH_DEPRECATION_MESSAGE,
    ClaudeSettings,
    ClaudeState,
    CredentialConfig,
    Profile,
    SandboxConfig,
    SshHostConfig,
)


def test_github_credential_mode_parsing() -> None:
    """[credentials] github accepts booleans (back-compat) and modes (#391)."""
    assert CredentialConfig().github == "read"
    assert CredentialConfig(github=True).github == "read"
    assert CredentialConfig(github=False).github == "off"
    assert CredentialConfig(github="read").github == "read"
    assert CredentialConfig(github="merge").github == "merge"
    assert CredentialConfig(github="MERGE").github == "merge"


def test_github_credential_mode_accepts_legacy_string_literals() -> None:
    """Pydantic v2 previously coerced "true"/"false" strings to bool; keep
    accepting them so previously-loading profiles do not fail on upgrade
    (#397 review)."""
    assert CredentialConfig(github="true").github == "read"
    assert CredentialConfig(github="false").github == "off"
    assert CredentialConfig(github="TRUE").github == "read"
    assert CredentialConfig(github=" False ").github == "off"


def test_github_credential_mode_rejects_unknown_values() -> None:
    """An unknown mode fails loudly with an actionable message listing every
    accepted value (#397 review)."""
    with pytest.raises(ValidationError, match='must be true/false or "read"/"merge"/"off"'):
        CredentialConfig(github="write")  # type: ignore[arg-type]


def test_github_enabled_compatibility_accessor() -> None:
    """github_enabled restores the pre-mode boolean semantics (#397 review):
    the mode string "off" is truthy, so legacy truthiness checks on the
    field itself would treat disabled profiles as enabled."""
    assert CredentialConfig().github_enabled is True
    assert CredentialConfig(github=True).github_enabled is True
    assert CredentialConfig(github="read").github_enabled is True
    assert CredentialConfig(github="merge").github_enabled is True
    assert CredentialConfig(github=False).github_enabled is False
    assert CredentialConfig(github="off").github_enabled is False
    # The exact trap the accessor exists for:
    assert bool(CredentialConfig(github="off").github) is True


def test_profile_defaults() -> None:
    """Profile with only name uses sensible defaults."""
    p = Profile(name="test")
    assert p.sandbox.containerfile == "Containerfile"
    assert p.workspace.zoom == -1
    assert p.repos == {}
    assert p.ssh == {}


def test_profile_with_repos() -> None:
    """Profile with repos parses correctly."""
    p = Profile(
        name="dev",
        repos={"github": ["owner/repo1", "owner/repo2"], "gitlab.com": ["group/project"]},
    )
    assert len(p.repos["github"]) == 2
    assert "gitlab.com" in p.repos


def test_profile_extra_fields_ignored() -> None:
    """Unknown fields in profile sections are silently ignored."""
    sc = SandboxConfig(containerfile="Custom", unknown_field="value")  # type: ignore[call-arg]
    assert sc.containerfile == "Custom"


def test_claude_settings_defaults() -> None:
    """Claude settings have empty defaults (filled from config at runtime)."""
    cs = ClaudeSettings()
    assert cs.theme == ""
    assert cs.model == ""
    assert cs.permissions.defaultMode == "bypassPermissions"


def test_claude_state_defaults() -> None:
    """Claude state skips onboarding by default."""
    state = ClaudeState()
    assert state.hasCompletedOnboarding is True
    assert state.autoUpdates is False


def test_ssh_host_config() -> None:
    """SSH host config with proxy."""
    ssh = SshHostConfig(user="admin", proxy_host="gateway:3128")
    assert ssh.user == "admin"
    assert ssh.proxy_host == "gateway:3128"


def test_profile_ssh_section_still_parses() -> None:
    """Deprecation-not-removal contract (#198): [ssh] keeps parsing.

    Profiles with [ssh] blocks must load unchanged so existing profile
    files don't break; the block is ignored at create time, not rejected
    at parse time.
    """
    p = Profile(
        name="legacy",
        ssh={
            "bastion.example.com": SshHostConfig(user="admin"),
            "node01.example.com": SshHostConfig(user="root", proxy_host="bastion.example.com"),
        },
    )
    assert p.ssh["node01.example.com"].user == "root"
    assert p.ssh["node01.example.com"].proxy_host == "bastion.example.com"
    assert p.ssh["bastion.example.com"].user == "admin"


def test_ssh_deprecation_message_names_replacement() -> None:
    """The shared message names the migration path and future removal."""
    assert "deprecated" in SSH_DEPRECATION_MESSAGE
    assert "~/.ssh/config" in SSH_DEPRECATION_MESSAGE
    assert "policy" in SSH_DEPRECATION_MESSAGE


class TestSandboxConfigImage:
    def test_image_field_default_empty(self) -> None:
        sc = SandboxConfig()
        assert sc.image == ""

    def test_image_and_default_containerfile_ok(self) -> None:
        sc = SandboxConfig(image="ghcr.io/org/sandbox:latest")
        assert sc.image == "ghcr.io/org/sandbox:latest"
        assert sc.containerfile == "Containerfile"

    def test_image_and_custom_containerfile_fails(self) -> None:
        with pytest.raises(ValidationError, match="mutually exclusive"):
            SandboxConfig(image="ghcr.io/org/sandbox:latest", containerfile="Custom.containerfile")


class TestWorkspaceConfigTerminalApp:
    """Tests for WorkspaceConfig.terminal_app field."""

    def test_terminal_app_default_empty(self) -> None:
        """Default terminal_app is empty string (auto-detect)."""
        from sandboxctl.models import WorkspaceConfig

        wc = WorkspaceConfig()
        assert wc.terminal_app == ""

    def test_terminal_app_accepts_iterm(self) -> None:
        """Accepts 'iTerm' as terminal_app."""
        from sandboxctl.models import WorkspaceConfig

        wc = WorkspaceConfig(terminal_app="iTerm")
        assert wc.terminal_app == "iTerm"

    def test_terminal_app_accepts_terminal(self) -> None:
        """Accepts 'Terminal' as terminal_app."""
        from sandboxctl.models import WorkspaceConfig

        wc = WorkspaceConfig(terminal_app="Terminal")
        assert wc.terminal_app == "Terminal"
