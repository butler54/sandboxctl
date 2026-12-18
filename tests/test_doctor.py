"""Tests for the doctor module: credential checks, fix operations, and orchestration."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl.cli import app
from sandboxctl.config import CustomProviderConfig, OpencodeConfig, SandboxctlConfig, TlsConfig, load_config
from sandboxctl.doctor import (
    ALL_CHECKS,
    CABundleCheck,
    CheckResult,
    CustomProvidersCheck,
    FixResult,
    GCloudADCCheck,
    GitHubPATCheck,
    GitLabPATCheck,
    GWSCredentialCheck,
    MCPOAuthCheck,
    RemoteMcpStatus,
    SSHKeyCheck,
    _pre_gate_ca_resync,
    build_and_inject_ca_bundle,
    check_host_credentials,
    check_inbound_ssh,
    check_profile_readiness,
    check_remote_mcp_auth,
    fix_inbound_ssh,
    fix_sandbox_credentials,
    live_sandbox_names,
    remote_mcp_servers_from_fragment,
)
from sandboxctl.models import CredentialConfig, OpencodeProfileConfig, Profile
from sandboxctl.openshell import SandboxError, SshAliasAmbiguityError

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


runner = CliRunner()

_MANAGED_KH = "/home/test/.config/openshell/known_hosts/openshell/openshell-mybox"

_PINNED_SNIPPET = (
    "Host openshell-mybox\n"
    "  HostName 127.0.0.1\n"
    "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name mybox "
    f"--known-hosts {_MANAGED_KH}\n"
    "  StrictHostKeyChecking yes\n"
    "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-mybox\n"
)


@pytest.fixture(autouse=True)
def _default_strict_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the effective-config probe offline unless a test overrides it."""
    from sandboxctl import openshell as osh

    monkeypatch.setattr(osh, "strict_probe_ssh_alias", MagicMock(return_value=(True, "strict probe verified")))
    monkeypatch.setattr(
        osh,
        "ssh_effective_settings",
        MagicMock(
            return_value={
                "hostname": "127.0.0.1",
                "port": "22",
                "user": "test",
                "proxycommand": "none",
                "userknownhostsfile": "/home/test/.config/openshell/known_hosts/openshell/openshell-mybox",
                "stricthostkeychecking": "true",
            }
        ),
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_config(**overrides: object) -> MagicMock:
    """Build a MagicMock that behaves like SandboxctlConfig."""
    cfg = MagicMock()
    cfg.keychain_github = overrides.get("keychain_github", "sandboxctl-github-token")
    cfg.keychain_gitlab = overrides.get("keychain_gitlab", "sandboxctl-gitlab-token")
    cfg.ssh_key = overrides.get("ssh_key", Path("/home/testuser/.ssh/sandboxctl_ed25519"))
    cfg.ca_bundle = overrides.get("ca_bundle", None)
    cfg.ca_paths = overrides.get("ca_paths", [])
    return cfg


# =========================================================================
# TestCheckResult
# =========================================================================


class TestCheckResult:
    def test_check_result_passed(self) -> None:
        r = CheckResult(passed=True, name="test-check", details="all good")
        assert r.passed is True
        assert r.name == "test-check"
        assert r.details == "all good"
        assert r.fix_hint is None

    def test_check_result_failed_with_hint(self) -> None:
        r = CheckResult(
            passed=False,
            name="test-check",
            details="missing credential",
            fix_hint="Run: sandboxctl setup",
        )
        assert r.passed is False
        assert r.fix_hint is not None
        assert "setup" in r.fix_hint


# =========================================================================
# TestGitHubPATCheck
# =========================================================================


class TestGitHubPATCheck:
    def test_no_token_stored(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with patch("sandboxctl.doctor.get_credential", return_value=None):
            result = chk.check(cfg)
        assert result.passed is False
        assert result.fix_hint is not None
        assert "setup" in result.fix_hint.lower()

    def test_token_valid(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="ghp_testtoken"),
            patch("sandboxctl.http_utils.validate_github_token", return_value="testuser"),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "testuser" in result.details

    def test_token_expired(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="ghp_expired"),
            patch("sandboxctl.http_utils.validate_github_token", return_value=None),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "expired" in result.fix_hint.lower()

    def test_token_validation_failed(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="ghp_token"),
            patch("sandboxctl.http_utils.validate_github_token", return_value=None),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "failed" in result.details.lower()

    def test_fix_injects_token(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="ghp_mytoken"),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe") as mock_pipe,
        ):
            result = chk.fix("mybox", cfg)
        assert result.success is True
        mock_pipe.assert_called_once()
        script = mock_pipe.call_args[0][1]
        # Token is base64-encoded, not raw in the script
        encoded_token = base64.b64encode(b"ghp_mytoken").decode()
        assert encoded_token in script
        assert "base64 -d" in script
        assert "gh auth login --with-token" in script

    def test_fix_no_token(self) -> None:
        cfg = _make_config()
        chk = GitHubPATCheck()
        with patch("sandboxctl.doctor.get_credential", return_value=None):
            result = chk.fix("mybox", cfg)
        assert result.success is False

    def test_required_by_default(self) -> None:
        chk = GitHubPATCheck()
        cred_config = CredentialConfig()
        assert chk.required_by(cred_config) is True

    def test_not_required_when_disabled(self) -> None:
        chk = GitHubPATCheck()
        cred_config = CredentialConfig(github=False)
        assert chk.required_by(cred_config) is False


# =========================================================================
# TestGitLabPATCheck
# =========================================================================


class TestGitLabPATCheck:
    """Scoped three-role GitLab credential checks (#392).

    Uses a real SandboxctlConfig against a temp dir so the keychain service
    naming (``gitlab_read_service(server)`` etc.) and the expiry metadata
    file behave exactly as in production.
    """

    @staticmethod
    def _real_config(tmp_path: Path, **overrides: object) -> SandboxctlConfig:
        return SandboxctlConfig(config_dir=tmp_path, **overrides)

    def test_no_token_stored(self, tmp_path: Path) -> None:
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "setup" in result.fix_hint.lower()

    def test_token_present_no_servers(self, tmp_path: Path) -> None:
        """Legacy token exists but no servers configured in profiles."""
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-test"),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "no gitlab servers" in result.details.lower()

    def test_read_pat_valid(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            "sandboxctl-gitlab-project-gitlab-example-com-repo1": "gpat-proj",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_project_token",
                return_value=GitLabTokenStatus(ok=True),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "1 server" in result.details
        assert "read PAT valid" in result.details
        assert "bootstrap PAT present" in result.details
        assert "project token valid" in result.details

    def test_read_pat_invalid(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []
        stored = {"sandboxctl-gitlab-read-gitlab-example-com": "glpat-bad"}

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=False, message="401 Unauthorized"),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "expired" in result.fix_hint.lower() or "scope" in result.fix_hint.lower()

    def test_legacy_token_still_validated_with_migration_note(self, tmp_path: Path) -> None:
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []

        def fake_get(service: str, account: str) -> str | None:
            return "glpat-legacy" if service == "sandboxctl-gitlab-token" else None

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "legacy token valid" in result.details
        assert "migrate" in result.details

    def test_legacy_token_invalid_fails(self, tmp_path: Path) -> None:
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []

        def fake_get(service: str, account: str) -> str | None:
            return "glpat-legacy" if service == "sandboxctl-gitlab-token" else None

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=False),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "invalid or expired" in result.details

    def test_missing_read_pat_fails(self, tmp_path: Path) -> None:
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "no read PAT stored" in result.details

    def test_bootstrap_invalid_fails(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-bad-boot",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=False, message="401 Unauthorized"),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "bootstrap PAT invalid" in result.details

    def test_no_bootstrap_is_info_level_manual_mode(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []
        stored = {"sandboxctl-gitlab-read-gitlab-example-com": "glpat-read"}

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "manual mode" in result.details
        assert "manual project token not stored yet" in result.details

    def test_project_token_expired_fails(self, tmp_path: Path) -> None:
        from datetime import date, timedelta

        from sandboxctl.credentials import record_credential_expiry
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        record_credential_expiry(
            cfg.config_dir,
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj",
            (date.today() - timedelta(days=3)).isoformat(),
        )
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["group/proj"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj": "gpat-expired",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_project_token",
                return_value=GitLabTokenStatus(ok=True),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "project token expired" in result.details

    def test_project_token_expiring_soon_warns(self, tmp_path: Path) -> None:
        from datetime import date, timedelta

        from sandboxctl.credentials import record_credential_expiry
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        record_credential_expiry(
            cfg.config_dir,
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj",
            (date.today() + timedelta(days=5)).isoformat(),
        )
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["group/proj"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj": "gpat-soon",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_project_token",
                return_value=GitLabTokenStatus(ok=True),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "warning" in result.details
        assert "expires in 5 day" in result.details

    def test_project_token_missing_with_bootstrap_warns(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["group/proj"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "project token missing" in result.details

    def test_profile_scoped_servers(self, tmp_path: Path) -> None:
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.scoped.com": []}
        profile.credentials.gitlab_servers = []
        stored = {"sandboxctl-gitlab-read-gitlab-scoped-com": "glpat-read"}

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["other"]),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
        ):
            result = chk.check(cfg, profile=profile)
        assert result.passed is True
        assert "Validated 1 server(s)" in result.details
        assert "read PAT valid" in result.details

    def test_required_by_checks_flag(self) -> None:
        chk = GitLabPATCheck()
        assert chk.required_by(CredentialConfig(gitlab=True)) is True
        assert chk.required_by(CredentialConfig()) is False

    def test_fix_injects_env_var(self) -> None:
        cfg = _make_config()
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-test"),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg)
        assert result.success is True
        script = mock_exec.call_args.args[1]
        # Upsert semantics: an existing export is replaced, not skipped, so
        # rotated tokens propagate to running sandboxes.
        assert r"sed '/^[[:space:]]*export[[:space:]]\+GITLAB_TOKEN=/d'" in script
        assert base64.b64encode(b"glpat-test").decode() in script
        # The plaintext token never appears in the transport script.
        assert "glpat-test" not in script

    def test_fix_replaces_rotated_credential(self) -> None:
        """A second fix with a rotated token must replace the stale export."""
        cfg = _make_config()
        with (
            patch("sandboxctl.doctor.get_credential", side_effect=["glpat-old", "glpat-new"]),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            first = GitLabPATCheck().fix("mybox", cfg)
            second = GitLabPATCheck().fix("mybox", cfg)
        scripts = [call.args[1] for call in mock_exec.call_args_list]
        assert first.success is True
        assert second.success is True
        assert len(scripts) == 2
        assert base64.b64encode(b"glpat-old").decode() in scripts[0]
        assert base64.b64encode(b"glpat-new").decode() in scripts[1]
        # Both scripts replace rather than skip an existing export.
        for script in scripts:
            assert r"sed '/^[[:space:]]*export[[:space:]]\+GITLAB_TOKEN=/d'" in script

    def test_fix_stages_read_pat_never_bootstrap(self, tmp_path: Path) -> None:
        """Acceptance 5: the bootstrap PAT is never staged into a sandbox.

        With scoped credentials stored, ``fix()`` must stage the read PAT as
        ``GITLAB_TOKEN`` and never touch the host-only bootstrap PAT.
        """
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        all_scripts = " ".join(call.args[1] for call in mock_exec.call_args_list)
        assert base64.b64encode(b"glpat-read").decode() in all_scripts
        assert base64.b64encode(b"glpat-boot").decode() not in all_scripts
        assert "glpat-boot" not in all_scripts

    def test_fix_helper_script_is_shell_quoted(self, tmp_path: Path) -> None:
        """The credential-helper command must be a valid, quoted shell command.

        Guards the regression where the helper value lost its opening quote:
        bash then aborts with a syntax error before ``git config`` runs, and
        the sandbox silently ends up without a credential helper.
        """
        import subprocess

        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-read"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        helper_calls = [call for call in mock_exec.call_args_list if "credential.https://" in call.args[1]]
        assert helper_calls, "expected a credential-helper command to run"
        for call in helper_calls:
            script = call.args[1]
            assert (
                "git config --global credential.https://gitlab.example.com.helper "
                '\'!f() { echo "username=oauth2"; echo "password=$GITLAB_TOKEN"; }; f\'' in script
            )
            # The command must parse as a shell command (bash -n).
            subprocess.run(["bash", "-n", "-c", script], check=True)

    def test_fix_multi_server_stages_per_server_tokens(self, tmp_path: Path) -> None:
        """Each server's helper must echo only that server's own credential."""
        import base64 as b64

        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.a.example.com": [], "gitlab.b.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-a-example-com": "glpat-a",
            "sandboxctl-gitlab-read-gitlab-b-example-com": "glpat-b",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        scripts = [call.args[1] for call in mock_exec.call_args_list]
        helper_scripts = [s for s in scripts if "credential.https://" in s]
        assert len(helper_scripts) == 2
        # Each helper echoes its own server's env var, never a shared token.
        for script in helper_scripts:
            assert "password=$GITLAB_TOKEN_" in script
        helpers = "\n".join(helper_scripts)
        assert "gitlab.a.example.com.helper" in helpers
        assert "gitlab.b.example.com.helper" in helpers
        exports = [s for s in scripts if "GITLAB_TOKEN=" in s or "GITLAB_TOKEN_" in s]
        joined = "\n".join(exports)
        assert b64.b64encode(b"glpat-a").decode() in joined
        assert b64.b64encode(b"glpat-b").decode() in joined

    def test_fix_invalid_read_pat_falls_back_to_valid_legacy(self, tmp_path: Path) -> None:
        """An invalid read PAT must not be staged; a valid legacy token may."""
        import base64 as b64

        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-stale",
            "sandboxctl-gitlab-token": "glpat-legacy",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        def fake_read_pat(server: str, token: str) -> GitLabTokenStatus:
            if token == "glpat-stale":
                return GitLabTokenStatus(ok=False, message="401")
            return GitLabTokenStatus(ok=True, login="tester")

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_read_pat", side_effect=fake_read_pat),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        scripts = "\n".join(call.args[1] for call in mock_exec.call_args_list)
        assert b64.b64encode(b"glpat-legacy").decode() in scripts
        assert b64.b64encode(b"glpat-stale").decode() not in scripts
        assert "legacy account-wide token staged for gitlab.example.com" in result.details

    def test_fix_no_servers_legacy_staging_warns(self, tmp_path: Path) -> None:
        """With no declared servers the legacy token cannot be validated
        against any instance — staging it must carry a loud
        over-scope/migration warning instead of reading as a clean fix."""
        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-legacy"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.doctor.upsert_bashrc_export") as mock_upsert,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        mock_upsert.assert_called_once_with("mybox", "GITLAB_TOKEN", "glpat-legacy")
        assert "inherently over-scoped" in result.details
        assert "migrate to a scoped read PAT" in result.details

    def test_fix_helper_configuration_failure_fails_closed(self, tmp_path: Path) -> None:
        """A non-zero exit from the credential-helper git config must fail the
        fix — never silently leave the sandbox without a helper."""
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {"sandboxctl-gitlab-read-gitlab-example-com": "glpat-read"}

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        def fake_exec(sandbox: str, script: str) -> MagicMock:
            # The bashrc upsert succeeds; only the credential-helper
            # git config command fails.
            if "credential.https://" in script:
                return MagicMock(exit_code=1, stdout="", stderr="bash: syntax error")
            return MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr="")

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "credential helper configuration failed" in result.details
        assert "exit 1" in result.details
        helper_calls = [c for c in mock_exec.call_args_list if "credential.https://" in c.args[1]]
        assert helper_calls

    def test_fix_no_valid_credential_fails(self, tmp_path: Path) -> None:
        """Neither a read PAT nor a valid legacy token → aggregate failure."""
        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "no valid GitLab credential" in result.details

    def test_fix_invalid_read_pat_and_invalid_legacy_fails(self, tmp_path: Path) -> None:
        """An invalid read PAT with an invalid legacy token stages nothing."""
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-stale",
            "sandboxctl-gitlab-token": "glpat-legacy",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=False, message="401 Unauthorized"),
            ),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=False),
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "no valid GitLab credential to stage" in result.details

    def test_check_unreadable_expiry_warns(self, tmp_path: Path) -> None:
        """A corrupt (non-ISO) recorded expiry is a warning with the re-record
        remediation — the token itself may still be valid."""
        from sandboxctl.credentials import record_credential_expiry
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        record_credential_expiry(
            cfg.config_dir,
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj",
            "someday",
        )
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["group/proj"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj": "gpat-valid",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_project_token",
                return_value=GitLabTokenStatus(ok=True),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "recorded expiry is unreadable" in result.details
        assert "re-run 'sandboxctl setup'" in result.details

    def test_check_corrupt_meta_file_warns_and_treats_invalid(self, tmp_path: Path) -> None:
        """A corrupt metadata *file* must not silently read as MISSING —
        doctor warns about the file and treats recorded expiries as
        INVALID (rotate to re-record), so expiry-driven rotation stays
        alive instead of being silently disabled."""
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        (cfg.config_dir / "credentials-meta.json").write_text("{not json")
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["group/proj"]}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
            "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproj": "gpat-valid",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.http_utils.validate_gitlab_project_token",
                return_value=GitLabTokenStatus(ok=True),
            ),
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "credentials-meta.json is present but unreadable" in result.details
        assert "recorded expiry is unreadable" in result.details
        assert "re-run 'sandboxctl setup'" in result.details

    def test_fix_sanitizes_env_var_for_server_with_port(self, tmp_path: Path) -> None:
        """A server reference containing characters outside [A-Za-z0-9_]
        (e.g. a port) must yield a valid env var name instead of aborting
        staging with a cryptic error, and a URL-form server must produce a
        git config key that matches real URLs."""
        import base64 as b64

        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.example.com:8443": [], "https://gitlab.other.com/": []}
        profile.credentials.gitlab_servers = []
        stored = {
            "sandboxctl-gitlab-read-gitlab-example-com:8443": "glpat-port",
            "sandboxctl-gitlab-read-gitlab-other-com": "glpat-url",
        }

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        scripts = "\n".join(call.args[1] for call in mock_exec.call_args_list)
        # Ported server: sanitized env var and host:port helper key.
        assert "GITLAB_TOKEN_GITLAB_EXAMPLE_COM_8443" in scripts
        assert "credential.https://gitlab.example.com:8443.helper" in scripts
        # URL-form server: bare-host helper key that matches real URLs.
        assert "credential.https://gitlab.other.com.helper" in scripts
        assert b64.b64encode(b"glpat-port").decode() in scripts

    def test_check_server_key_collision_fails_closed(self, tmp_path: Path) -> None:
        """gitlab.com and gitlab-com would share a keychain service and env
        var — the check must reject the configuration, not cross tokens."""
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.com": [], "gitlab-com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "map to the same" in result.details
        assert "keychain service" in result.details
        assert "non-colliding" in (result.fix_hint or "")

    def test_fix_server_key_collision_fails_closed(self, tmp_path: Path) -> None:
        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.com": [], "gitlab-com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-x"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "map to the same" in result.details
        mock_exec.assert_not_called()

    def test_env_suffix_collision_fails_closed(self, tmp_path: Path) -> None:
        """gitlab.example.com and gitlab_example_com stay distinct keychain
        services but collapse onto one staged GITLAB_TOKEN_* env var — the
        check must reject them instead of crossing credentials."""
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": [], "gitlab_example_com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
        ):
            result = chk.check(cfg)
        assert result.passed is False
        assert "staged env var" in result.details
        assert "GITLAB_EXAMPLE_COM" in result.details

    def test_fix_env_suffix_collision_fails_closed(self, tmp_path: Path) -> None:
        """Case variants (GITLAB.Com vs gitlab.com) share an env-var suffix —
        fix() must refuse to stage rather than overwrite one with the other."""
        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"GITLAB.Com": [], "gitlab.com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-x"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "staged env var" in result.details
        mock_exec.assert_not_called()

    def test_fix_rejects_server_host_with_shell_metas(self, tmp_path: Path) -> None:
        """A [repos] key with shell metacharacters must fail closed — the
        host is interpolated into a sandbox-executed git config command, so
        anything outside a strict hostname[:port] charset is refused."""
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab.com; touch /tmp/pwned": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-read"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch("sandboxctl.doctor.upsert_bashrc_export") as mock_upsert,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is False
        assert "not a valid hostname" in result.details
        mock_upsert.assert_not_called()
        mock_exec.assert_not_called()

    def test_fix_accepts_underscore_host(self, tmp_path: Path) -> None:
        """Underscore hosts (internal-DNS spellings like gitlab_example_com)
        are shell-safe — an underscore cannot enable command injection — so
        they must stay stageable; only genuinely colliding server pairs are
        rejected, by the collision gate, not by the staging charset."""
        from sandboxctl.http_utils import GitLabTokenStatus

        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"gitlab_example_com": []}
        profile.credentials.gitlab_servers = []
        with (
            patch("sandboxctl.doctor.get_credential", return_value="glpat-read"),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch(
                "sandboxctl.http_utils.validate_gitlab_read_pat",
                return_value=GitLabTokenStatus(ok=True, login="tester"),
            ),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        scripts = "\n".join(call.args[1] for call in mock_exec.call_args_list)
        assert "credential.https://gitlab_example_com.helper" in scripts

    def test_check_normalizes_url_form_server_for_legacy_validation(self, tmp_path: Path) -> None:
        """A URL-form server reference must not break legacy-token
        validation (https://https://...) — the host is normalized first."""
        cfg = self._real_config(tmp_path)
        chk = GitLabPATCheck()
        profile = MagicMock()
        profile.repos = {"https://gitlab.example.com/": []}
        profile.credentials.gitlab_servers = []

        def fake_get(service: str, account: str) -> str | None:
            return "glpat-legacy" if service == "sandboxctl-gitlab-token" else None

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
        ):
            result = chk.check(cfg)
        assert result.passed is True
        assert "legacy token valid" in result.details
        mock_validate.assert_called_once_with("gitlab.example.com", "glpat-legacy")

    def test_fix_normalizes_url_form_server_for_legacy_validation(self, tmp_path: Path) -> None:
        """fix() must validate the legacy token against the bare host too —
        otherwise a valid legacy token is reported as unusable."""
        cfg = self._real_config(tmp_path)
        profile = MagicMock()
        profile.repos = {"https://gitlab.example.com/": []}
        profile.credentials.gitlab_servers = []

        def fake_get(service: str, account: str) -> str | None:
            return "glpat-legacy" if service == "sandboxctl-gitlab-token" else None

        with (
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.doctor.list_profiles", return_value=["dev"]),
            patch("sandboxctl.doctor.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="ok", stderr=""),
            ) as mock_exec,
        ):
            result = GitLabPATCheck().fix("mybox", cfg, profile=profile)
        assert result.success is True
        mock_validate.assert_called_once_with("gitlab.example.com", "glpat-legacy")
        helper_scripts = [c.args[1] for c in mock_exec.call_args_list if "credential.https://" in c.args[1]]
        assert helper_scripts
        assert "credential.https://gitlab.example.com.helper" in helper_scripts[0]


# =========================================================================
# TestGCloudADCCheck
# =========================================================================


class TestGCloudADCCheck:
    def test_no_adc_file(self, tmp_path: Path) -> None:
        chk = GCloudADCCheck()
        chk._ADC_PATH = tmp_path / "nonexistent.json"
        cfg = _make_config()
        result = chk.check(cfg)
        assert result.passed is False
        assert "not found" in result.details.lower()
        assert "login" in result.fix_hint.lower()

    def test_adc_valid(self, tmp_path: Path) -> None:
        adc_file = tmp_path / "adc.json"
        adc_file.write_text('{"type": "authorized_user"}')
        chk = GCloudADCCheck()
        chk._ADC_PATH = adc_file
        cfg = _make_config()
        mock_proc = MagicMock(returncode=0, stdout="ya29.token\n", stderr="")
        with patch("sandboxctl.doctor.subprocess.run", return_value=mock_proc):
            result = chk.check(cfg)
        assert result.passed is True
        assert "valid" in result.details.lower()

    def test_adc_token_invalid(self, tmp_path: Path) -> None:
        adc_file = tmp_path / "adc.json"
        adc_file.write_text('{"type": "authorized_user"}')
        chk = GCloudADCCheck()
        chk._ADC_PATH = adc_file
        cfg = _make_config()
        mock_proc = MagicMock(returncode=1, stdout="", stderr="invalid grant")
        with patch("sandboxctl.doctor.subprocess.run", return_value=mock_proc):
            result = chk.check(cfg)
        assert result.passed is False
        assert "login" in result.fix_hint.lower()

    def test_gcloud_missing(self, tmp_path: Path) -> None:
        adc_file = tmp_path / "adc.json"
        adc_file.write_text('{"type": "authorized_user"}')
        chk = GCloudADCCheck()
        chk._ADC_PATH = adc_file
        cfg = _make_config()
        with patch("sandboxctl.doctor.subprocess.run", side_effect=FileNotFoundError):
            result = chk.check(cfg)
        assert result.passed is False
        assert "not found" in result.details.lower()

    def test_required_by_checks_flag(self) -> None:
        chk = GCloudADCCheck()
        assert chk.required_by(CredentialConfig(gcloud_adc=True)) is True
        assert chk.required_by(CredentialConfig()) is False


# =========================================================================
# TestGWSCredentialCheck
# =========================================================================


class TestGWSCredentialCheck:
    def test_no_client_secret(self, tmp_path: Path) -> None:
        chk = GWSCredentialCheck()
        chk._GWS_DIR = tmp_path / "gws"
        chk._GWS_DIR.mkdir()
        cfg = _make_config()
        result = chk.check(cfg)
        assert result.passed is False
        assert "client_secret" in result.details.lower()

    def test_valid_credentials(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.json").write_text(json.dumps({"refresh_token": "rt_123"}))
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        result = chk.check(cfg)
        assert result.passed is True
        assert "refresh_token" in result.details.lower()

    def test_no_refresh_token(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.json").write_text(json.dumps({"access_token": "at_only"}))
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        result = chk.check(cfg)
        assert result.passed is False
        assert "refresh_token" in result.details.lower()

    def test_no_credentials_file(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        result = chk.check(cfg)
        assert result.passed is False
        assert "no credentials" in result.details.lower()

    def test_credentials_enc_valid(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.enc").write_bytes(b"encrypted-data")
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        mock_proc = MagicMock(stdout='{"refresh_token": "rt_123"}')
        with patch("sandboxctl.doctor.subprocess.run", return_value=mock_proc):
            result = chk.check(cfg)
        assert result.passed is True
        assert "credentials.enc" in result.details.lower()

    def test_credentials_enc_no_refresh_token(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.enc").write_bytes(b"encrypted-data")
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        mock_proc = MagicMock(stdout='{"access_token": "at_only"}')
        with patch("sandboxctl.doctor.subprocess.run", return_value=mock_proc):
            result = chk.check(cfg)
        assert result.passed is False
        assert "refresh_token" in result.details.lower()

    def test_credentials_enc_gws_not_found(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.enc").write_bytes(b"encrypted-data")
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        with patch("sandboxctl.doctor.subprocess.run", side_effect=FileNotFoundError):
            result = chk.check(cfg)
        assert result.passed is False
        assert "gws cli not found" in result.details.lower()

    def test_required_by_checks_flag(self) -> None:
        chk = GWSCredentialCheck()
        assert chk.required_by(CredentialConfig(gws=True)) is True
        assert chk.required_by(CredentialConfig()) is False

    def test_fix_bootstraps_token_cache(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.json").write_text(
            json.dumps({"refresh_token": "rt_123", "client_id": "cid", "client_secret": "cs"})
        )
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        exec_calls: list[str] = []
        with (
            patch("sandboxctl.doctor.shutil.which", return_value=None),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe", side_effect=lambda _n, s: exec_calls.append(s)),
            patch("sandboxctl.doctor.osh.sandbox_upload"),
        ):
            result = chk.fix("test-sandbox", cfg)
        assert result.success is True
        assert "token cache" in result.details.lower()
        token_cache_calls = [c for c in exec_calls if "token_cache.json" in c]
        assert len(token_cache_calls) == 1
        assert "oauth2.googleapis.com/token" in token_cache_calls[0]

    def test_fix_token_cache_failure_non_blocking(self, tmp_path: Path) -> None:
        gws_dir = tmp_path / "gws"
        gws_dir.mkdir()
        (gws_dir / "client_secret.json").write_text('{"installed": {}}')
        (gws_dir / "credentials.json").write_text(
            json.dumps({"refresh_token": "rt_123", "client_id": "cid", "client_secret": "cs"})
        )
        chk = GWSCredentialCheck()
        chk._GWS_DIR = gws_dir
        cfg = _make_config()
        call_count = 0

        def mock_exec(name: str, script: str) -> None:
            nonlocal call_count
            call_count += 1
            if "token_cache.json" in script:
                msg = "exec failed"
                raise RuntimeError(msg)

        with (
            patch("sandboxctl.doctor.shutil.which", return_value=None),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe", side_effect=mock_exec),
            patch("sandboxctl.doctor.osh.sandbox_upload"),
        ):
            result = chk.fix("test-sandbox", cfg)
        assert result.success is True


# =========================================================================
# TestSSHKeyCheck
# =========================================================================


class TestSSHKeyCheck:
    def test_key_exists(self, tmp_path: Path) -> None:
        key = tmp_path / "id_ed25519"
        key.write_text("private key content")
        pub = tmp_path / "id_ed25519.pub"
        pub.write_text("public key content")
        cfg = _make_config(ssh_key=key)
        chk = SSHKeyCheck()
        result = chk.check(cfg)
        assert result.passed is True

    def test_key_missing(self, tmp_path: Path) -> None:
        key = tmp_path / "nonexistent_key"
        cfg = _make_config(ssh_key=key)
        chk = SSHKeyCheck()
        result = chk.check(cfg)
        assert result.passed is False
        assert "not found" in result.details.lower()

    def test_pub_key_missing(self, tmp_path: Path) -> None:
        key = tmp_path / "id_ed25519"
        key.write_text("private key content")
        cfg = _make_config(ssh_key=key)
        chk = SSHKeyCheck()
        result = chk.check(cfg)
        assert result.passed is False
        assert "public" in result.details.lower()

    def test_fix_uploads_key(self, tmp_path: Path) -> None:
        key = tmp_path / "id_ed25519"
        key.write_text("private key content")
        pub = tmp_path / "id_ed25519.pub"
        pub.write_text("public key content")
        cfg = _make_config(ssh_key=key)
        chk = SSHKeyCheck()
        with (
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.doctor.osh.sandbox_upload") as mock_upload,
        ):
            result = chk.fix("mybox", cfg)
        assert result.success is True
        assert mock_upload.call_count >= 1
        mock_pipe.assert_called()

    def test_fix_no_key(self, tmp_path: Path) -> None:
        key = tmp_path / "nonexistent_key"
        cfg = _make_config(ssh_key=key)
        chk = SSHKeyCheck()
        result = chk.fix("mybox", cfg)
        assert result.success is False

    def test_required_by_checks_flag(self) -> None:
        chk = SSHKeyCheck()
        assert chk.required_by(CredentialConfig()) is True
        assert chk.required_by(CredentialConfig(ssh_key=False)) is False


# =========================================================================
# TestCABundleCheck
# =========================================================================


class TestCABundleCheck:
    def test_no_ca_configured(self) -> None:
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        result = chk.check(cfg)
        assert result.passed is True
        assert "no custom" in result.details.lower() or "default" in result.details.lower()

    def test_ca_file_exists(self, tmp_path: Path) -> None:
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        chk = CABundleCheck()
        result = chk.check(cfg)
        assert result.passed is True
        assert "1" in result.details

    def test_ca_file_missing(self, tmp_path: Path) -> None:
        missing_ca = tmp_path / "nonexistent-ca.pem"
        cfg = _make_config(ca_paths=[missing_ca])
        chk = CABundleCheck()
        result = chk.check(cfg)
        assert result.passed is False
        assert "missing" in result.details.lower()

    def test_ca_bundle_exists(self, tmp_path: Path) -> None:
        bundle = tmp_path / "ca-bundle.pem"
        bundle.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_bundle=bundle)
        chk = CABundleCheck()
        result = chk.check(cfg)
        assert result.passed is True

    def test_ca_bundle_missing(self, tmp_path: Path) -> None:
        missing_bundle = tmp_path / "missing-bundle.pem"
        cfg = _make_config(ca_bundle=missing_bundle)
        chk = CABundleCheck()
        result = chk.check(cfg)
        assert result.passed is False

    def test_required_always(self) -> None:
        chk = CABundleCheck()
        assert chk.required_by(CredentialConfig()) is True
        assert chk.required_by(CredentialConfig(github=False, ssh_key=False)) is True

    def test_ca_fix_includes_gh_ssl_cainfo(self, tmp_path: Path) -> None:
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=0, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_pipe:
            result = chk.fix("mybox", cfg)
        assert result.success is True
        script = mock_pipe.call_args[0][1]
        assert "/etc/ssl/certs/ca-certificates.crt" in script
        assert "/run/openshell-supervisor-ca/material/ca.crt" in script
        assert "GH_SSL_CAINFO=/sandbox/.ca-bundle.pem" in script

    def test_ca_fix_sources_public_roots_from_surviving_stores(self, tmp_path: Path) -> None:
        """The rebuild keeps the Mozilla public roots after a rotation (#374).

        The supervisor replaces /etc/ssl/certs/ca-certificates.crt inside
        existing sandboxes with an internal-only bundle, so the rebuild must
        source public roots from the per-cert stores it does not replace.
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=0, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_pipe:
            result = chk.fix("mybox", cfg)
        assert result.success is True
        script = mock_pipe.call_args[0][1]
        assert "/etc/ssl/certs/ca-certificates.crt" in script
        assert "/etc/ssl/certs/*.pem" in script
        assert "/usr/share/ca-certificates/mozilla/*.crt" in script
        assert "/run/openshell-supervisor-ca/material/ca.crt" in script

    def test_ca_fix_platform_only_resync_defers_host_material(self, tmp_path: Path) -> None:
        """include_host_cas=False omits host CA data and the .bashrc mutation."""
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        outcome = MagicMock(exit_code=0, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_pipe:
            result = build_and_inject_ca_bundle("mybox", cfg, include_host_cas=False)
        assert result.success is True
        script = mock_pipe.call_args[0][1]
        assert "/run/openshell-supervisor-ca/material/ca.crt" in script
        # The host CA file is not base64-embedded and .bashrc is untouched.
        assert "base64 -d" not in script
        assert "GIT_SSL_CAINFO" not in script
        assert ".bashrc" not in script

    def test_ca_fix_reports_in_sandbox_failure(self, tmp_path: Path) -> None:
        """A failed injection must surface, never report success (#374 review).

        The rebuild script truncates the bundle first; if the sandbox cannot
        write it (read-only mount, full disk) the result must be a failed
        FixResult instead of a green "bundle built".
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        outcome = MagicMock(exit_code=3, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = build_and_inject_ca_bundle("mybox", cfg)
        assert result.success is False
        assert "failed inside the sandbox" in result.details
        assert "could not truncate" in result.details

    def test_ca_fix_reports_empty_rebuild_as_failure(self, tmp_path: Path) -> None:
        """A rebuilt bundle with no certificates is a failure, not success."""
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        outcome = MagicMock(exit_code=4, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = build_and_inject_ca_bundle("mybox", cfg, include_host_cas=False)
        assert result.success is False
        assert "empty" in result.details

    def test_ca_fix_env_block_is_idempotent(self, tmp_path: Path) -> None:
        """The TLS env-var block is guarded so re-running the re-sync is safe."""
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = _make_config(ca_paths=[ca])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=0, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_pipe:
            first = chk.fix("mybox", cfg)
            second = chk.fix("mybox", cfg)
        assert first.success is True
        assert second.success is True
        script = mock_pipe.call_args[0][1]
        assert "grep -q GIT_SSL_CAINFO /sandbox/.bashrc" in script

    def test_check_sandbox_freshness_reports_stale_bundle(self, tmp_path: Path) -> None:
        """A supervisor CA the bundle does not trust is reported as drift (#374)."""
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=1, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_probe:
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is False
        assert "stale" in result.details.lower()
        assert "supervisor CA" in result.details
        assert result.fix_hint == "Run: sandboxctl doctor mybox --fix"
        script = mock_probe.call_args[0][1]
        assert "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script
        assert "/run/openshell-supervisor-ca/material/ca.crt" in script
        # The probe also verifies public-root presence by identity (#374 follow-up).
        assert "/etc/ssl/certs/*.pem" in script
        assert "openssl verify -no_check_time" in script

    def test_probe_script_gates_on_no_check_time_support(self) -> None:
        """A build lacking -no_check_time must degrade to indeterminate, not drift (#375 review).

        The per-cert public-root loop records any `openssl verify` failure as
        missing roots; on a build that rejects the flag every store cert
        would fail with 'unknown option' and fake confirmed drift (exit 6),
        triggering the destructive platform-only rebuild. The probe therefore
        gates on the flag before the per-cert loop and exits 5 (indeterminate)
        when unsupported. The gate sits *after* the supervisor-CA branch:
        that verify uses only -CAfile, so a flag-less build still confirms
        supervisor-CA drift (exit 1) instead of degrading to exit 5.
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=5, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_probe:
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "-no_check_time" in result.details
        script = mock_probe.call_args[0][1]
        assert "openssl verify -help 2>&1 | grep -q no_check_time || exit 5" in script
        # The gate runs before the per-cert loop can record false drift.
        assert script.index("openssl verify -help") < script.index("for f in /etc/ssl/certs/*.pem")
        # The gate also runs after the supervisor-CA verify, which needs no
        # flag: a flag-less build still reports a stale supervisor CA via
        # exit 1 instead of an all-indeterminate probe.
        assert script.index("openssl verify -help") > script.index("openssl verify -CAfile /sandbox/.ca-bundle.pem")

    def test_probe_script_runs_roots_check_without_supervisor_ca(self) -> None:
        """A missing supervisor CA must not short-circuit the public-root check (#375 review).

        The #374 follow-up scenario is repairable root loss with no supervisor
        CA present: the probe records the absence (sup_missing) instead of
        exiting early, so the roots loop still runs and exit 6 remains a
        confirmed-drift signal the pre-gate rebuild can act on.
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=6, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome) as mock_probe:
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is False
        assert result.fix_hint == "Run: sandboxctl doctor mybox --fix"
        script = mock_probe.call_args[0][1]
        # The supervisor-CA absence is recorded, never a short-circuit exit.
        assert "[ -r /run/openshell-supervisor-ca/material/ca.crt ] || sup_missing=1" in script
        assert "[ -r /run/openshell-supervisor-ca/material/ca.crt ] || exit 3" not in script
        # The roots loop runs after the supervisor-CA branch, and exit 3 is
        # reached only once the roots have verified present.
        assert script.index("for f in /etc/ssl/certs/*.pem") < script.index("|| exit 3")

    def test_check_sandbox_freshness_reports_missing_public_roots(self) -> None:
        """A bundle without the sandbox's public roots is drift (#374 follow-up).

        A re-sync that trusts a replaced /etc/ssl/certs/ca-certificates.crt
        verifies the supervisor CA yet drops the ~120 public roots; the
        probe must not render that state green.
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=6, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is False
        assert "public CA roots" in result.details
        assert result.fix_hint == "Run: sandboxctl doctor mybox --fix"

    def test_check_sandbox_freshness_reports_missing_bundle(self) -> None:
        """A missing sandbox trust bundle is drift: egress TLS cannot work."""
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=4, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is False
        assert "missing" in result.details.lower()
        assert result.fix_hint == "Run: sandboxctl doctor mybox --fix"

    def test_check_sandbox_freshness_current_bundle_passes(self) -> None:
        """A bundle trusting the live supervisor CA passes with a note."""
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=0, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert "supervisor CA is trusted by the bundle" in result.details

    def test_check_sandbox_freshness_no_supervisor_ca_is_indeterminate(self) -> None:
        """No supervisor CA inside the sandbox is benign but unverifiable.

        The public roots are still verified on this path (exit 3 is reached
        only after the roots loop found no missing root), so the report says
        so instead of implying the whole probe was skipped (#375 review).
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=3, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "no OpenShell supervisor CA is present" in result.details
        assert "public roots" in result.details
        assert "were verified present" in result.details

    def test_check_sandbox_freshness_missing_openssl_is_indeterminate(self) -> None:
        """A sandbox without usable openssl renders as indeterminate, never as a pass.

        Exit 5 covers both a missing binary and a verify command that lacks
        -no_check_time: neither may be acted on as confirmed drift (#375
        review).
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=5, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "openssl unavailable inside the sandbox" in result.details
        assert "-no_check_time" in result.details

    def test_check_sandbox_freshness_empty_public_root_store_is_indeterminate(self) -> None:
        """An empty/unreadable per-cert store cannot verify roots: `?`, not ✓.

        A count-style control would pass vacuously here (#374 review);
        the identity-based probe reports it as indeterminate instead.
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=7, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "per-cert public-root store" in result.details

    def test_check_sandbox_freshness_unexpected_exit_code_is_indeterminate(self) -> None:
        """An undocumented probe exit code is inconclusive, never rotation drift.

        Only exit code 1 may claim the bundle is stale; anything outside the
        documented set must not assert supervisor-CA distrust (#374 review).
        """
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        outcome = MagicMock(exit_code=9, stdout="", stderr="")
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", return_value=outcome):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "unexpected code 9" in result.details

    def test_check_sandbox_freshness_unreachable_sandbox_stays_green(self) -> None:
        """A probe failure must not crash the read-only doctor report."""
        cfg = _make_config(ca_bundle=None, ca_paths=[])
        chk = CABundleCheck()
        with patch(
            "sandboxctl.doctor.osh.sandbox_exec_pipe_result",
            side_effect=SandboxError("sandbox unreachable"),
        ):
            result = chk.check_sandbox_freshness(cfg, "mybox")
        assert result.passed is True
        assert result.indeterminate is True
        assert "could not be probed" in result.details

    def test_check_host_failure_returned_before_probe(self, tmp_path: Path) -> None:
        """A host-side CA file failure wins; the sandbox probe never runs."""
        missing_ca = tmp_path / "nonexistent-ca.pem"
        cfg = _make_config(ca_paths=[missing_ca])
        chk = CABundleCheck()
        with patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result") as mock_probe:
            result = chk.check_sandbox_freshness(cfg, "mybox")
        mock_probe.assert_not_called()
        assert result.passed is False
        assert "Missing CA files" in result.details


# =========================================================================
# TestMCPOAuthCheck
# =========================================================================


class TestMCPOAuthCheck:
    def test_no_servers_configured(self) -> None:
        cfg = _make_config()
        chk = MCPOAuthCheck()
        with patch("sandboxctl.doctor.list_profiles", return_value=[]):
            result = chk.check(cfg)
        assert result.passed is True
        assert "no mcp servers" in result.details.lower()

    def test_required_by_checks_mcp_servers(self) -> None:
        chk = MCPOAuthCheck()
        assert chk.required_by(CredentialConfig()) is False
        from sandboxctl.models import McpServerConfig

        cred = CredentialConfig(mcp=McpServerConfig(servers=["atlassian"]))
        assert chk.required_by(cred) is True


# =========================================================================
# TestOrchestration
# =========================================================================


class TestMlflowCheck:
    """MlflowCheck (#194): opencode-only MLflow server validation."""

    def _config(
        self, tmp_path: Path, *, managed: bool = True, tracking_uri: str = "http://localhost:5050"
    ) -> SandboxctlConfig:
        from sandboxctl.config import MlflowConfig, SandboxctlConfig

        return SandboxctlConfig(
            config_dir=tmp_path,
            profiles_dir=tmp_path / "profiles",
            mlflow=MlflowConfig(managed=managed, tracking_uri=tracking_uri, port=5050),
        )

    def _write_profile(self, tmp_path: Path, body: str) -> None:
        profiles = tmp_path / "profiles"
        profiles.mkdir(exist_ok=True)
        (profiles / "dev.toml").write_text(body)

    def test_passes_when_not_enabled(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import MlflowCheck

        self._write_profile(tmp_path, "mlflow = false\n\n[sandbox]\n")
        result = MlflowCheck().check(self._config(tmp_path))

        assert result.passed is True
        assert "Not enabled" in result.details

    def test_warns_managed_down(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import MlflowCheck

        self._write_profile(tmp_path, "mlflow = true\n\n[sandbox]\n")
        with patch("sandboxctl.mlflow_cmd.is_mlflow_running", return_value=False):
            result = MlflowCheck().check(self._config(tmp_path))

        assert result.passed is False
        assert "down" in result.details
        assert result.fix_hint == "Run: sandboxctl mlflow start"

    def test_passes_managed_running(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import MlflowCheck

        self._write_profile(tmp_path, "mlflow = true\n\n[sandbox]\n")
        with patch("sandboxctl.mlflow_cmd.is_mlflow_running", return_value=True):
            result = MlflowCheck().check(self._config(tmp_path))

        assert result.passed is True

    def test_warns_external_unreachable(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import MlflowCheck

        self._write_profile(tmp_path, "mlflow = true\n\n[sandbox]\n")
        with patch("sandboxctl.mlflow_cmd.check_mlflow_health", return_value=False):
            result = MlflowCheck().check(
                self._config(tmp_path, managed=False, tracking_uri="https://mlflow.example.com")
            )

        assert result.passed is False
        assert "not reachable" in result.details

    def test_warns_pi_profile_with_mlflow(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import MlflowCheck

        self._write_profile(tmp_path, 'agent = "pi"\nmlflow = true\n\n[sandbox]\n')
        result = MlflowCheck().check(self._config(tmp_path))

        assert result.passed is False
        assert "requires opencode" in result.details
        assert "pi" in result.details

    def test_not_required_for_profile_readiness(self) -> None:
        from sandboxctl.doctor import MlflowCheck

        assert MlflowCheck().required_by(CredentialConfig()) is False


class TestOrchestration:
    def test_check_host_credentials_runs_all(self) -> None:
        """Verify check_host_credentials returns results for all 6 checks."""
        cfg = _make_config()
        with (
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
        ):
            results = check_host_credentials(cfg)
        assert len(results) == len(ALL_CHECKS)
        names = {r.name for r in results}
        expected_names = {chk.check_name for chk in ALL_CHECKS}
        assert names == expected_names

    def test_fix_sandbox_unhealthy_aborts(self) -> None:
        """When diagnose returns unhealthy, fix returns pre-flight failure."""
        cfg = _make_config()
        health_report = MagicMock(
            healthy=False,
            recovery_action="container_missing_needs_recreate",
            details=["Container: missing"],
        )
        with patch("sandboxctl.doctor.diagnose", return_value=health_report):
            results = fix_sandbox_credentials("mybox", cfg)
        assert len(results) == 1
        assert results[0].success is False
        assert "pre-flight" in results[0].name

    def test_fix_sandbox_preflight_diagnoses_strictly(self) -> None:
        """A failed SSH repair must not let credentials trust a permissive route."""
        cfg = _make_config()
        health_report = MagicMock(
            healthy=False,
            recovery_action="container_missing_needs_recreate",
            details=["Container: missing"],
        )
        with patch("sandboxctl.doctor.diagnose", return_value=health_report) as mock_diagnose:
            fix_sandbox_credentials("mybox", cfg)
        mock_diagnose.assert_called_once_with("mybox", auto_recover=True, strict_ssh=True)

    def test_fix_sandbox_healthy_runs_all(self) -> None:
        """When sandbox is healthy, all checks run their fix method."""
        cfg = _make_config()
        health_report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.doctor.get_credential", return_value=None),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe"),
            patch("sandboxctl.doctor.osh.sandbox_upload"),
            patch(
                "sandboxctl.doctor.osh.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="", stderr=""),
            ),
            patch("sandboxctl.doctor.list_profiles", return_value=[]),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
        ):
            results = fix_sandbox_credentials("mybox", cfg)
        # All credential checks plus the opencode-config re-injection step.
        assert len(results) == len(ALL_CHECKS) + 1
        assert results[-1].name == "opencode config"

    def test_fix_sandbox_best_effort(self) -> None:
        """One fix succeeds, another raises — both are returned."""
        cfg = _make_config()
        health_report = MagicMock(healthy=True)

        # Use only two checks to keep it simple
        ok_check = MagicMock()
        ok_check.check_name = "ok-check"
        ok_check.fix.return_value = FixResult(success=True, name="ok-check", details="done")

        fail_check = MagicMock()
        fail_check.check_name = "fail-check"
        fail_check.fix.side_effect = RuntimeError("injection error")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="", stderr=""),
            ),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[ok_check, fail_check])

        # The unconditional CA-bundle re-sync (#374), the two checks, plus
        # the opencode-config re-injection step.
        assert len(results) == 4
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is True
        assert results[2].success is False
        assert "injection error" in results[2].details

    def test_fix_resyncs_ca_bundle_before_provider_gate(self, tmp_path: Path) -> None:
        """The ambient CA re-sync runs even when the provider gate refuses (#374).

        Sandboxes created before the provider-attachment-record feature always
        fail the fail-closed provider identity gate; their trust bundle must
        still be refreshed so gateway-inspected TLS egress keeps working —
        and it must run exactly once, not again in the check loop. The
        pre-gate re-sync is platform-only: host CA sources and the .bashrc
        env-var block stay deferred while the gate refuses.
        """
        provider = CustomProviderConfig(
            base_url="https://gateway.example/v1",
            models=["m"],
            api_key_env="GATEWAY_KEY",
            keychain_service="sandboxctl-gateway-key",
        )
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        profile = Profile(name="mybox", agent="opencode")
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # The freshness probe sees a stale bundle: the pre-gate
                # re-sync must run.
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CABundleCheck(), CustomProvidersCheck()])

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        # The re-sync executed exactly once (skipped in the check loop).
        ca_scripts = [s for s in scripts if "/etc/ssl/certs/ca-certificates.crt" in s]
        assert len(ca_scripts) == 1
        # The pre-gate re-sync is platform-only: no .bashrc mutation and no
        # host CA material may reach a sandbox the gate refuses.
        assert not any("GIT_SSL_CAINFO" in s for s in scripts)
        assert not any("bashrc" in s for s in ca_scripts)
        # No config publish escaped the failed gate.
        assert not any(
            "OPENCODE_CONFIG_CONTENT" in s and "sandboxctl-opencode-identity-probe" not in s for s in scripts
        )

    def test_fix_skips_ca_resync_when_bundle_healthy(self, tmp_path: Path) -> None:
        """A healthy bundle is left untouched by the pre-gate re-sync (#374 review).

        The platform-only rebuild truncates /sandbox/.ca-bundle.pem; for a
        sandbox the provider gates always refuse (pre-attachment-record
        sandboxes) that would permanently strip the host CA material carried
        since creation while .bashrc keeps pointing the TLS env vars at the
        bundle. A bundle that verifies the live supervisor CA and the
        public roots must therefore not be rebuilt.
        """
        provider = CustomProviderConfig(
            base_url="https://gateway.example/v1",
            models=["m"],
            api_key_env="GATEWAY_KEY",
            keychain_service="sandboxctl-gateway-key",
        )
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        profile = Profile(name="mybox", agent="opencode")
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CABundleCheck(), CustomProvidersCheck()])

        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert "left untouched" in results[0].details
        # No rebuild ran: only the read-only probe touched the bundle.
        assert not any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)
        assert not any("ca-bundle.pem" in s and "openssl verify" not in s for s in scripts)

    def test_fix_pre_gate_resync_reports_host_ca_removal(self, tmp_path: Path) -> None:
        """When drift forces a platform-only rebuild, the removal is reported (#374 review).

        Host CA sources are configured and the bundle is stale and verifiably
        carries the host CA material, so the rebuild drops
        previously-present host CA material; the result must say so instead
        of implying a plain deferral.
        """
        provider = CustomProviderConfig(
            base_url="https://gateway.example/v1",
            models=["m"],
            api_key_env="GATEWAY_KEY",
            keychain_service="sandboxctl-gateway-key",
        )
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\naG9zdC1jYQ==\n-----END CERTIFICATE-----\n")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
            tls=TlsConfig(ca_paths=[ca]),
        )
        profile = Profile(name="mybox", agent="opencode")
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            if script.startswith("cat /sandbox/.ca-bundle.pem"):
                # The live bundle carries the host CA material (appended
                # verbatim at sandbox creation).
                return ca.read_text()
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CABundleCheck(), CustomProvidersCheck()])

        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert "deferred until the provider gates pass" in results[0].details
        assert "removed the host CA contents" in results[0].details

    def test_fix_resyncs_ca_bundle_fully_after_gates_pass(self, tmp_path: Path) -> None:
        """Once all fail-closed gates pass, the full CA re-sync runs (#374 review).

        The pre-gate pass is platform-only; the post-gate rebuild must add
        the host-configured ca_bundle/ca_paths contents and the
        /sandbox/.bashrc TLS env-var block, and the reported CA result must
        reflect the full injection rather than the pre-gate one.
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n...")
        cfg = SandboxctlConfig(config_dir=tmp_path, tls=TlsConfig(ca_paths=[ca]))
        profile = Profile(name="mybox", agent="opencode")
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # Stale bundle: the pre-gate platform-only rebuild runs.
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CABundleCheck()])

        assert results[0].name == "CA bundle"
        assert results[0].success is True
        # The reported result reflects the final (full) injection.
        assert "1 host CA source" in results[0].details
        assert "env vars set" in results[0].details
        # The rebuild ran twice: platform-only before the gates, then the
        # full injection after they passed.
        ca_scripts = [s for s in scripts if "/etc/ssl/certs/ca-certificates.crt" in s]
        assert len(ca_scripts) == 2
        pre_gate, post_gate = ca_scripts
        assert "base64 -d" not in pre_gate
        assert "GIT_SSL_CAINFO" not in pre_gate
        assert "base64 -d" in post_gate
        assert "GIT_SSL_CAINFO=/sandbox/.ca-bundle.pem" in post_gate

    def test_fix_pre_gate_resync_skips_rebuild_on_indeterminate_probe(self, tmp_path: Path) -> None:
        """Indeterminate probe states leave the bundle untouched (#375 review).

        The pre-gate rebuild truncates /sandbox/.ca-bundle.pem, so it may
        run only on confirmed drift (probe exit 1/4/6). The indeterminate
        codes (3 = no supervisor CA, 5 = openssl unavailable, 7 = unreadable
        per-cert store) and unexpected codes are rendered '?' by the
        read-only report — --fix must not act on them as drift either, or a
        gate-refused sandbox loses host CA material that may be healthy.
        """
        cfg = SandboxctlConfig(config_dir=tmp_path)
        scripts: list[str] = []
        for probe_exit in (3, 5, 7, 9):
            scripts.clear()

            def fake_exec(_name: str, script: str) -> str:
                scripts.append(script)
                return "opencode"

            outcome = MagicMock(exit_code=probe_exit, stdout="", stderr="")
            with (
                patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
                patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=outcome),
            ):
                result = _pre_gate_ca_resync("mybox", cfg)

            assert result.success is True
            assert "left untouched" in result.details
            assert "could not be verified" in result.details
            # No rebuild ran: only the read-only probe touched the sandbox.
            assert not any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)
            assert not any("ca-bundle.pem" in s and "openssl verify" not in s for s in scripts)

    def test_fix_pre_gate_resync_skips_rebuild_when_probe_raises(self, tmp_path: Path) -> None:
        """A failed probe leaves the bundle untouched (#375 review).

        An unreachable probe must not trigger the destructive platform-only
        rebuild: unverifiable state must not strip the host CA contents the
        bundle may carry.
        """
        cfg = SandboxctlConfig(config_dir=tmp_path)
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=RuntimeError("gateway down"),
            ),
        ):
            result = _pre_gate_ca_resync("mybox", cfg)

        assert result.success is True
        assert "left untouched" in result.details
        assert "could not be verified" in result.details
        assert not any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)

    def test_fix_pre_gate_resync_rebuilds_on_missing_roots_without_supervisor_ca(self, tmp_path: Path) -> None:
        """Root loss is repaired even when the supervisor CA is absent (#375 review).

        The #374 maintainer-follow-up scenario (supervisor replaced the
        merged roots file) is repairable root loss, and it can occur on a
        sandbox with no supervisor CA present: the probe runs the
        public-root check independently of the supervisor-CA presence, so
        exit 6 must trigger the platform-only rebuild — which tolerates a
        missing supervisor CA — instead of being masked by the absence.
        """
        cfg = SandboxctlConfig(config_dir=tmp_path)
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # Confirmed drift (missing public roots) even though the
                # supervisor CA is absent: the rebuild must still run.
                return MagicMock(exit_code=6, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
        ):
            result = _pre_gate_ca_resync("mybox", cfg)

        assert result.success is True
        assert "deferred until the provider gates pass" in result.details
        # The roots-driven rebuild ran despite the missing supervisor CA.
        assert any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)

    def test_fix_pre_gate_resync_no_removal_note_when_bundle_lacks_host_cas(self, tmp_path: Path) -> None:
        """No removal is claimed when the bundle never carried the host CAs (#375 review).

        ca_paths configured after sandbox creation never reached the
        bundle; the drift repair must not report a removal that never
        happened, nor direct the user to "recover" material that was never
        installed.
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\naG9zdC1jYQ==\n-----END CERTIFICATE-----\n")
        cfg = SandboxctlConfig(config_dir=tmp_path, tls=TlsConfig(ca_paths=[ca]))
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            if script.startswith("cat /sandbox/.ca-bundle.pem"):
                # The live bundle carries a platform root only — the host
                # CA was configured after sandbox creation.
                return "-----BEGIN CERTIFICATE-----\ncGxhdGZvcm0=\n-----END CERTIFICATE-----\n"
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # Confirmed drift (stale supervisor CA): the rebuild runs.
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
        ):
            result = _pre_gate_ca_resync("mybox", cfg)

        assert result.success is True
        # The rebuild ran (platform-only) but no removal is claimed.
        assert any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)
        assert "deferred until the provider gates pass" in result.details
        assert "removed the host CA contents" not in result.details
        assert "recreate the sandbox" not in result.details

    def test_fix_pre_gate_resync_reports_removal_when_bundle_carries_subset_of_grown_host_cas(
        self, tmp_path: Path
    ) -> None:
        """A grown host CA set does not suppress the removal note (#375 review).

        The bundle carries the host material from sandbox creation, but a
        new ca_paths entry was configured afterwards: an all-or-nothing
        containment check would report False and suppress the removal note
        even though the rebuild demonstrably strips previously-present
        material. The check must trigger on any intersection.
        """
        old_ca = tmp_path / "old-ca.pem"
        old_ca.write_text("-----BEGIN CERTIFICATE-----\nb2xkLWhvc3QtY2E=\n-----END CERTIFICATE-----\n")
        new_ca = tmp_path / "new-ca.pem"
        new_ca.write_text("-----BEGIN CERTIFICATE-----\nbmV3LWhvc3QtY2E=\n-----END CERTIFICATE-----\n")
        cfg = SandboxctlConfig(config_dir=tmp_path, tls=TlsConfig(ca_paths=[old_ca, new_ca]))
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            if script.startswith("cat /sandbox/.ca-bundle.pem"):
                # The live bundle carries only the older host CA (appended
                # verbatim at sandbox creation); new-ca.pem was configured
                # afterwards.
                return old_ca.read_text()
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # Confirmed drift (stale supervisor CA): the rebuild runs.
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
        ):
            result = _pre_gate_ca_resync("mybox", cfg)

        assert result.success is True
        assert any("/etc/ssl/certs/ca-certificates.crt" in s for s in scripts)
        # The rebuild strips previously-present host CA material: the
        # removal note must still be emitted.
        assert "removed the host CA contents" in result.details

    def test_fix_pre_gate_resync_hedged_removal_note_when_host_material_unverifiable(self, tmp_path: Path) -> None:
        """An unverifiable pre-rebuild bundle gets a hedged note, not a claim (#375 review).

        The host CA material holds no parseable PEM certificate block, so
        whether the bundle carried it cannot be established; the result must
        hedge instead of asserting a removal.
        """
        ca = tmp_path / "custom-ca.pem"
        ca.write_text("not-a-pem-certificate\n")
        cfg = SandboxctlConfig(config_dir=tmp_path, tls=TlsConfig(ca_paths=[ca]))

        def fake_exec(_name: str, script: str) -> str:
            return "opencode"

        def fake_exec_result(_name: str, script: str) -> MagicMock:
            if "openssl verify -CAfile /sandbox/.ca-bundle.pem" in script:
                # Confirmed drift (stale supervisor CA): the rebuild runs.
                return MagicMock(exit_code=1, stdout="", stderr="")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec_result),
        ):
            result = _pre_gate_ca_resync("mybox", cfg)

        assert result.success is True
        assert "could not be verified" in result.details
        assert "if it did, they were removed" in result.details
        assert "removed the host CA contents" not in result.details

    def _capture_reinjected_patch(self, tmp_dir: Path, sandbox: str) -> tuple[dict | None, list[str], list[FixResult]]:
        """Run the real re-injection path and decode the injected patch.

        Returns the decoded OPENCODE_CONFIG_CONTENT JSON object (None when
        nothing was injected), the list of exec scripts that were run, and
        the fix results.
        """

        def exec_result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")
            return MagicMock(exit_code=0, stdout="configured\n", stderr="")

        health_report = MagicMock(healthy=True)
        cfg = load_config(config_dir=tmp_dir)
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_result) as mock_exec,
            patch("sandboxctl.create.get_credential", return_value=None),
        ):
            results = fix_sandbox_credentials(sandbox, cfg, checks=[])

        scripts = [call.args[1] for call in mock_exec.call_args_list]
        config_scripts = [
            s for s in scripts if "OPENCODE_CONFIG_CONTENT=" in s and "sandboxctl-opencode-identity-probe" not in s
        ]
        if not config_scripts:
            return None, scripts, results
        b64 = re.search(r"printf %%s ([A-Za-z0-9+/=]+) \| base64 -d", config_scripts[0]).group(1)
        patch_obj = json.loads(base64.b64decode(b64))
        return patch_obj, scripts, results

    def test_fix_sandbox_reinjects_opencode_config(self, tmp_path: Path) -> None:
        """doctor --fix re-pushes a regenerated OPENCODE_CONFIG_CONTENT.

        The sandbox name doubles as the profile name (the historical
        convention), so the profile's [opencode.config] fragment and the
        host-configured model must both land in the re-injected patch.
        """
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "mybox.toml").write_text(
            '[opencode.config]\nmodel = "anthropic/claude-x"\n\n[opencode.config.agent.reviewer]\nmode = "subagent"\n'
        )
        patch_obj, _, results = self._capture_reinjected_patch(tmp_path, "mybox")

        assert results[-1].success is True
        assert results[-1].name == "opencode config"
        assert "re-injected" in results[-1].details
        # The profile fragment (model + reviewer agent) is present — a
        # host-only patch with no profile settings is the regression this guards.
        assert patch_obj["model"] == "anthropic/claude-x"
        assert patch_obj["agent"]["reviewer"]["mode"] == "subagent"

    def test_fix_sandbox_reinjects_opencode_config_via_association(self, tmp_path: Path) -> None:
        """A --name sandbox resolves its profile through the association store.

        The sandbox name differs from the profile name; the re-injected
        OPENCODE_CONFIG_CONTENT must carry the associated profile's
        [opencode.config] fragment, not a host-config-only patch.
        """
        from sandboxctl.policy import record_policy_association

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "proj.toml").write_text(
            '[opencode.config]\nmodel = "anthropic/claude-x"\n\n[opencode.config.agent.reviewer]\nmode = "subagent"\n'
        )
        cfg = load_config(config_dir=tmp_path)
        record_policy_association(cfg, "box1", "proj")

        patch_obj, _, results = self._capture_reinjected_patch(tmp_path, "box1")

        assert results[-1].success is True
        assert results[-1].name == "opencode config"
        assert patch_obj["model"] == "anthropic/claude-x"
        assert patch_obj["agent"]["reviewer"]["mode"] == "subagent"

    def test_fix_sandbox_reinjection_skipped_without_resolvable_profile(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """No resolvable profile ⇒ the live config is never clobbered."""
        (tmp_path / "profiles").mkdir()

        with caplog.at_level(logging.WARNING, logger="sandboxctl.doctor"):
            patch_obj, scripts, results = self._capture_reinjected_patch(tmp_path, "orphan")

        # Nothing was re-injected: the live OPENCODE_CONFIG_CONTENT is intact.
        assert patch_obj is None
        assert not any("OPENCODE_CONFIG_CONTENT" in s for s in scripts)
        result = results[-1]
        assert result.name == "opencode config"
        assert result.success is False
        assert "left untouched" in result.details
        assert "no profile" in result.details

    def test_fix_sandbox_logs_broken_profile_during_reinjection(self, caplog: pytest.LogCaptureFixture) -> None:
        """A profile that resolves but fails to load is logged, never clobbered."""
        cfg = _make_config()
        health_report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", side_effect=ValueError("bad fragment")),
            caplog.at_level(logging.WARNING, logger="sandboxctl.doctor"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert "bad fragment" in caplog.text
        assert "mybox" in caplog.text
        # Re-injection must NOT proceed: a fragment-free patch would REPLACE
        # the sandbox's live OPENCODE_CONFIG_CONTENT (upsert), silently
        # dropping the profile's [opencode.config] settings.
        mock_refresh.assert_not_called()
        assert results[-1].name == "opencode config"
        assert results[-1].success is False
        assert "left untouched" in results[-1].details

    def test_fix_sandbox_profile_resolution_error_fails_safe(self, tmp_path: Path) -> None:
        """An exception while resolving the profile is surfaced, never clobbered."""
        cfg = load_config(config_dir=tmp_path)
        health_report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec,
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.policy.resolve_policy_profile", side_effect=RuntimeError("association store unreadable")),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        # Nothing was re-injected: the live OPENCODE_CONFIG_CONTENT is intact.
        scripts = [call.args[1] for call in mock_exec.call_args_list]
        assert not any("OPENCODE_CONFIG_CONTENT" in s for s in scripts)
        result = results[-1]
        assert result.name == "opencode config"
        assert result.success is False
        assert "could not be resolved" in result.details
        assert "left untouched" in result.details


# =========================================================================
# Provider credential scope reconciliation (H2/H3)
# =========================================================================

_PROVIDER_CONFIG = """\
[opencode]
openai_accounts = ["alpha", "beta"]

[opencode.custom_providers.enmaas]
base_url = "https://enmaas.example.com/v1"
models = ["glm"]
api_key_env = "ENMAAS_KEY"
keychain_service = "sandboxctl-enmaas-api-key"

[opencode.custom_providers.my-llm]
base_url = "https://llm.example.com/v1"
models = ["llm-1"]
api_key_env = "MY_LLM_API_KEY"
keychain_service = "sandboxctl-my-llm-api-key"
"""

_PROVIDER_EXPORTS = [
    'export ENMAAS_KEY="$(old)"',
    'export MY_LLM_API_KEY="$(old)"',
    'export OPENAI_API_KEY_ALPHA="$(old)"',
    'export OPENAI_API_KEY="$(old)"',
    'export OPENAI_API_KEY_BETA="$(old)"',
    "export UNRELATED=keep-me",
]


def _write_provider_config(tmp_path: Path, profile_body: str = "[opencode]\n") -> SandboxctlConfig:
    """Write a provider-heavy host config and a ``mybox`` profile.

    The sandbox is modelled as one created from this profile: the provider
    identities the gateway would have attached are persisted, so doctor's
    live-transition guard compares against them rather than treating the
    (absent) live patch as a first push.
    """
    from sandboxctl.create import _planned_opencode_attachment_identity
    from sandboxctl.policy import record_policy_association
    from sandboxctl.profile import load_profile

    (tmp_path / "config.toml").write_text(_PROVIDER_CONFIG)
    profiles = tmp_path / "profiles"
    profiles.mkdir(exist_ok=True)
    (profiles / "mybox.toml").write_text(profile_body)
    cfg = load_config(config_dir=tmp_path)
    profile = load_profile("mybox", cfg)
    record_policy_association(
        cfg,
        "mybox",
        "mybox",
        "opencode",
        opencode_provider_attachments=_planned_opencode_attachment_identity(cfg, profile),
    )
    return cfg


def _isolated_env() -> dict[str, str]:
    """Environment without the caller's live OPENCODE_CONFIG_CONTENT.

    The probe sources the sandbox profile; inheriting the test runner's own
    overlay would make a "missing live config" look populated.
    """
    env = dict(os.environ)
    env.pop("OPENCODE_CONFIG_CONTENT", None)
    return env


def _localized_exec(root: Path) -> Callable[..., MagicMock]:
    """Run generated sandbox scripts with real bash under ``root``."""

    def _exec(_name: str, script: str, **_kwargs: object) -> MagicMock:
        result = subprocess.run(
            ["bash", "-c", script.replace("/sandbox", str(root))],
            capture_output=True,
            text=True,
            env=_isolated_env(),
        )
        return MagicMock(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)

    return _exec


def _seed_opencode_auth(root: Path, auth: dict, *, managed: dict | None = None, registry: bool = True) -> Path:
    """Create auth.json (and optionally an ownership registry) under ``root``."""
    from sandboxctl.create import _auth_entry_fingerprint

    auth_dir = root / ".local/share/opencode"
    auth_dir.mkdir(parents=True)
    auth_path = auth_dir / "auth.json"
    auth_path.write_text(json.dumps(auth))
    if registry:
        lines = [f"{provider} {_auth_entry_fingerprint(entry)}" for provider, entry in (managed or {}).items()]
        (auth_dir / ".sandboxctl-managed-auth").write_text("\n".join(lines) + ("\n" if lines else ""))
    return auth_path


class _FakeBashrcSandbox:
    """Run generated scripts with real bash against temporary sandbox files.

    ``managed`` seeds the ownership registry with the exact-line fingerprint
    of the corresponding initial line, so removal semantics (exact-line
    matching, unknown ownership, idempotence) are exercised by the real
    generated shell instead of a hand-written interpreter.
    """

    def __init__(self, lines: list[str], managed: set[str] | None = None) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="sctl-fake-bashrc-"))
        self.rc = self.root / ".bashrc"
        self.registry = self.root / ".sandboxctl-managed-exports"
        self.rc.write_text("\n".join(lines) + ("\n" if lines else ""))
        entries: list[str] = []
        for variable in sorted(managed or set()):
            for line in lines:
                if re.match(rf"^\s*export\s+{re.escape(variable)}=", line):
                    entries.append(f"{variable} {hashlib.sha256(line.encode()).hexdigest()}")
                    break
        if entries:
            self.registry.write_text("\n".join(entries) + "\n")

    @property
    def lines(self) -> list[str]:
        return self.rc.read_text().splitlines()

    def _localize(self, script: str) -> str:
        return script.replace("/sandbox/.bashrc", str(self.rc)).replace(
            "/sandbox/.sandboxctl-managed-exports", str(self.registry)
        )

    def _run(self, script: str) -> MagicMock:
        result = subprocess.run(
            ["bash", "-c", self._localize(script)],
            capture_output=True,
            text=True,
            env=_isolated_env(),
        )
        return MagicMock(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)

    def exec(self, _name: str, script: str) -> str:
        if "test -f /sandbox/.pi/agent/models.json" in script:
            return "opencode"
        return ""

    def exec_result(self, _name: str, script: str) -> MagicMock:
        if "sandboxctl-opencode-identity-probe" in script:
            return self._run(script)
        if "managed-exports" in script or "bashrc export" in script or "bashrc=/sandbox/.bashrc" in script:
            return self._run(script)
        if ".sandboxctl-managed-auth" in script and "cat " in script:
            return MagicMock(exit_code=0, stdout="__SCTL_AUTH_REGISTRY_MISSING__\n", stderr="")
        # auth.json read: report an empty store unless a test overrides.
        if "auth.json" in script and "cat " in script:
            return MagicMock(exit_code=0, stdout="{}", stderr="")
        return MagicMock(exit_code=0, stdout="configured\n", stderr="")

    def exported(self) -> set[str]:
        names: set[str] = set()
        for line in self.lines:
            match = re.match(r"^\s*export\s+([A-Za-z0-9_]+)=", line)
            if match:
                names.add(match.group(1))
        return names


class TestProviderCredentialReconcile:
    def test_missing_provider_credential_aborts_before_mutation(self, tmp_path: Path) -> None:
        """An attached provider with no key must not get a config push."""
        from sandboxctl.policy import record_policy_association

        alpha = CustomProviderConfig(
            base_url="https://alpha.example/v1",
            models=["m"],
            api_key_env="ALPHA_KEY",
            keychain_service="alpha-key",
        )
        beta = CustomProviderConfig(
            base_url="https://beta.example/v1",
            models=["m"],
            api_key_env="BETA_KEY",
            keychain_service="beta-key",
        )
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"alpha": alpha, "beta": beta}),
        )
        profile = Profile(
            name="mybox",
            opencode=OpencodeProfileConfig(enabled_providers=["alpha", "beta"]),
        )
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={
                "alpha": (alpha.base_url, "ALPHA_KEY"),
                "beta": (beta.base_url, "BETA_KEY"),
            },
        )
        check = MagicMock()
        check.check_name = "Custom providers"
        check.requires_resolved_profile = True
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        def credential(service: str, _account: str) -> str | None:
            return "old-alpha-secret" if service == "alpha-key" else None

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", side_effect=credential),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr=""),
            ),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT" in script for script in scripts)
        # The pre-gate CA re-sync (#374) is platform-only: it must not write
        # the TLS env-var block or any other host material to .bashrc when
        # the gate refuses, and no provider credential script may appear.
        assert not any("GIT_SSL_CAINFO" in s for s in scripts)
        assert not any("BETA_KEY" in s or "bashrc" in s for s in scripts)
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "Custom providers"
        assert results[1].success is False

    def test_partial_injection_aborts_before_config_push_and_revocation(self, tmp_path: Path) -> None:
        """A failed provider injection must not push config or revoke old keys."""
        from sandboxctl.policy import record_policy_association

        alpha = CustomProviderConfig(
            base_url="https://alpha.example/v1",
            models=["m"],
            api_key_env="ALPHA_KEY",
            keychain_service="alpha-key",
        )
        beta = CustomProviderConfig(
            base_url="https://beta.example/v1",
            models=["m"],
            api_key_env="BETA_KEY",
            keychain_service="beta-key",
        )
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"alpha": alpha, "beta": beta}),
        )
        profile = Profile(
            name="mybox",
            opencode=OpencodeProfileConfig(enabled_providers=["alpha", "beta"]),
        )
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={
                "alpha": (alpha.base_url, "ALPHA_KEY"),
                "beta": (beta.base_url, "BETA_KEY"),
            },
        )

        def inject(_name: str, variable: str, _value: str) -> None:
            if variable == "BETA_KEY":
                raise RuntimeError("injection transport failed")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.doctor.upsert_bashrc_export", side_effect=inject),
            patch("sandboxctl.doctor.remove_bashrc_exports") as revoke,
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr=""),
            ),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.create._refresh_opencode_configuration") as refresh,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        revoke.assert_not_called()
        refresh.assert_not_called()
        assert results[-1].name == "Provider credentials"
        assert results[-1].success is False
        assert "no agent config was pushed" in results[-1].details
        custom_result = next(r for r in results if r.name == "Custom providers")
        assert custom_result.success is False
        assert "Injection failed" in custom_result.details

    def test_shared_env_across_configured_providers_is_rejected_before_mutation(self, tmp_path: Path) -> None:
        """Configured reuse is refused even when only one provider is enabled."""
        alpha = CustomProviderConfig(
            base_url="https://alpha.example/v1",
            models=["m"],
            api_key_env="SHARED_KEY",
            keychain_service="alpha-key",
        )
        beta = CustomProviderConfig(
            base_url="https://beta.example/v1",
            models=["m"],
            api_key_env="SHARED_KEY",
            keychain_service="beta-key",
        )
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"alpha": alpha, "beta": beta}),
        )
        profile = Profile(
            name="mybox",
            opencode=OpencodeProfileConfig(enabled_providers=["beta"]),
        )
        scripts: list[str] = []

        def fake_exec(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr=""),
            ),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        # The pre-gate CA re-sync (#374) is platform-only: it must not write
        # the TLS env-var block or any other host material to .bashrc when
        # the gate refuses, and no provider credential script may appear.
        assert not any("GIT_SSL_CAINFO" in s for s in scripts)
        assert not any("SHARED_KEY" in s or "bashrc" in s for s in scripts)
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider credential isolation"
        assert results[1].success is False
        assert "reused by configured providers" in results[1].details

    def test_unresolved_profile_never_injects_provider_secrets(self, tmp_path: Path) -> None:
        """H2: unknown scope must not fall back to injecting every provider key."""
        cfg = _write_provider_config(tmp_path)
        scripts: list[str] = []

        def capture(_name: str, script: str) -> str:
            scripts.append(script)
            return "opencode" if "test -f /sandbox/.pi" in script else ""

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=capture),
            patch(
                "sandboxctl.policy.resolve_policy_profile",
                side_effect=RuntimeError("association store unreadable"),
            ),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        protocol_scripts = [s for s in scripts if "OPENCODE_CONFIG_CONTENT" in s]
        assert protocol_scripts == []
        for script in scripts:
            assert "ENMAAS_KEY" not in script
            assert "MY_LLM_API_KEY" not in script
            assert "OPENAI_API_KEY" not in script
            assert base64.b64encode(b"sk-provider-secret").decode() not in script

        provider_result = next(r for r in results if r.name == "Custom providers")
        assert provider_result.success is False
        assert "Skipped provider credential injection" in provider_result.details
        assert "could not be resolved" in provider_result.details

        config_result = results[-1]
        assert config_result.name == "opencode config"
        assert config_result.success is False
        assert "left untouched" in config_result.details

    def test_narrowed_profile_revokes_out_of_scope_exports_and_is_idempotent(self, tmp_path: Path) -> None:
        """H3: dropping providers removes their old exports, retains the rest."""
        cfg = _write_provider_config(
            tmp_path,
            '[opencode]\nenabled_providers = ["enmaas", "openai-alpha"]\n',
        )
        sandbox = _FakeBashrcSandbox(
            _PROVIDER_EXPORTS,
            managed={
                "ENMAAS_KEY",
                "MY_LLM_API_KEY",
                "OPENAI_API_KEY_ALPHA",
                "OPENAI_API_KEY",
                "OPENAI_API_KEY_BETA",
            },
        )

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            first = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])
            after_first = set(sandbox.lines)
            second = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        # The first account's two aliases are reconciled independently:
        # openai-alpha is enabled, the built-in openai provider is not.
        assert sandbox.exported() == {
            "ENMAAS_KEY",
            "OPENAI_API_KEY_ALPHA",
            "UNRELATED",
        }
        assert "export UNRELATED=keep-me" in sandbox.lines
        assert set(sandbox.lines) == after_first  # second run changes nothing

        custom_result = next(r for r in first if r.name == "Custom providers")
        assert custom_result.success is True
        assert "MY_LLM_API_KEY" not in custom_result.details

        reconcile = next(r for r in first if r.name == "Provider credentials")
        assert reconcile.success is True
        assert "OPENAI_API_KEY_BETA" in reconcile.details
        assert "OPENAI_API_KEY" in reconcile.details
        assert "MY_LLM_API_KEY" in reconcile.details
        assert "ENMAAS_KEY" not in reconcile.details
        # The second run dispatches the same idempotent reconciliation.
        assert any(r.name == "Provider credentials" for r in second)

    def test_first_account_aliases_reconcile_independently(self, tmp_path: Path) -> None:
        """Disabling built-in openai must revoke OPENAI_API_KEY while keeping
        the first account's openai-<name> export."""
        cfg = _write_provider_config(tmp_path, '[opencode]\ndisabled_providers = ["openai"]\n')
        sandbox = _FakeBashrcSandbox(
            _PROVIDER_EXPORTS,
            managed={"OPENAI_API_KEY", "OPENAI_API_KEY_ALPHA", "OPENAI_API_KEY_BETA"},
        )

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        assert "OPENAI_API_KEY" not in sandbox.exported()
        assert "OPENAI_API_KEY_ALPHA" in sandbox.exported()
        reconcile = next(r for r in results if r.name == "Provider credentials")
        assert "OPENAI_API_KEY" in reconcile.details
        assert "OPENAI_API_KEY_ALPHA" not in reconcile.details

    def test_user_owned_export_is_not_revoked_without_registry_ownership(self, tmp_path: Path) -> None:
        """A configured variable name alone never authorizes deletion."""
        cfg = _write_provider_config(
            tmp_path,
            '[opencode]\nenabled_providers = ["enmaas", "openai-alpha"]\n',
        )
        sandbox = _FakeBashrcSandbox(_PROVIDER_EXPORTS, managed=set())

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        # CustomProvidersCheck upserts its in-scope key; out-of-scope names
        # that were never recorded as managed stay untouched.
        assert "MY_LLM_API_KEY" in sandbox.exported()
        assert "OPENAI_API_KEY_BETA" in sandbox.exported()
        assert "OPENAI_API_KEY" in sandbox.exported()

    def test_legacy_export_without_registry_fails_visibly(self, tmp_path: Path) -> None:
        """Narrowing a pre-upgrade sandbox must not claim a removal it could
        not verify; the secret stays with an explicit warning."""
        cfg = _write_provider_config(
            tmp_path,
            '[opencode]\nenabled_providers = ["enmaas", "openai-alpha"]\n',
        )
        sandbox = _FakeBashrcSandbox(_PROVIDER_EXPORTS, managed=set())

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        reconcile = next(r for r in results if r.name == "Provider credentials")
        assert reconcile.success is False
        assert "not removed" in reconcile.details
        assert "ownership" in reconcile.details
        assert "OPENAI_API_KEY_BETA" in sandbox.exported()
        assert "OPENAI_API_KEY" in sandbox.exported()

    def test_unreadable_registry_fails_visibly(self, tmp_path: Path) -> None:
        """A registry read failure is a visible failure, not a no-op success."""
        cfg = _write_provider_config(
            tmp_path,
            '[opencode]\nenabled_providers = ["enmaas", "openai-alpha"]\n',
        )
        sandbox = _FakeBashrcSandbox(
            _PROVIDER_EXPORTS,
            managed={"OPENAI_API_KEY", "OPENAI_API_KEY_BETA"},
        )
        sandbox.registry.chmod(0)
        try:
            with (
                patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
                patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
                patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
                patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
                patch("sandboxctl.create._refresh_opencode_configuration"),
            ):
                results = fix_sandbox_credentials("mybox", cfg, checks=[])
        finally:
            sandbox.registry.chmod(0o600)

        reconcile = next(r for r in results if r.name == "Provider credentials")
        assert reconcile.success is False
        assert "not readable" in reconcile.details
        assert "OPENAI_API_KEY_BETA" in sandbox.exported()

    def test_revoked_go_credential_is_removed_from_auth_json(self, tmp_path: Path) -> None:
        """go = false removes only the verified managed opencode-go entry."""
        cfg = _write_provider_config(tmp_path)
        auth = {
            "opencode-go": {"type": "api", "key": "go-secret"},
            "anthropic": {"type": "api", "key": "user-anthropic"},
        }
        auth_path = _seed_opencode_auth(tmp_path, auth, managed={"opencode-go": auth["opencode-go"]})

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_localized_exec(tmp_path)),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert json.loads(auth_path.read_text()) == {"anthropic": {"type": "api", "key": "user-anthropic"}}
        go_result = next(r for r in results if r.name == "OpenCode Go")
        assert go_result.success is True
        assert "removed verified managed opencode-go" in go_result.details

    def test_user_created_go_credential_is_preserved_and_reported(self, tmp_path: Path) -> None:
        """An `opencode auth login` entry is not sandboxctl's to remove."""
        cfg = _write_provider_config(tmp_path)
        auth = {"opencode-go": {"type": "api", "key": "user-created"}}
        auth_path = _seed_opencode_auth(tmp_path, auth, registry=True)

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_localized_exec(tmp_path)),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert json.loads(auth_path.read_text()) == auth
        go_result = next(r for r in results if r.name == "OpenCode Go")
        assert go_result.success is True
        assert "not created by sandboxctl" in go_result.details
        assert "not removed" in go_result.details

    def test_legacy_go_credential_without_registry_fails_visibly(self, tmp_path: Path) -> None:
        """Pre-upgrade ownership cannot be proven: leave the secret, no false success."""
        cfg = _write_provider_config(tmp_path)
        auth = {"opencode-go": {"type": "api", "key": "legacy"}}
        auth_path = _seed_opencode_auth(tmp_path, auth, registry=False)

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_localized_exec(tmp_path)),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert json.loads(auth_path.read_text()) == auth
        go_result = next(r for r in results if r.name == "OpenCode Go")
        assert go_result.success is False
        assert "ownership of opencode-go is unknown" in go_result.details
        assert "not removed" in go_result.details

    def test_edited_go_credential_is_not_deleted(self, tmp_path: Path) -> None:
        """A later user edit changes the fingerprint and blocks revocation."""
        cfg = _write_provider_config(tmp_path)
        auth = {"opencode-go": {"type": "api", "key": "edited"}}
        auth_path = _seed_opencode_auth(tmp_path, auth, managed={"opencode-go": {"type": "api", "key": "original"}})

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_localized_exec(tmp_path)),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert json.loads(auth_path.read_text()) == auth
        go_result = next(r for r in results if r.name == "OpenCode Go")
        assert go_result.success is False
        assert "modified after sandboxctl created it" in go_result.details

    def test_in_scope_go_credential_is_preserved(self, tmp_path: Path) -> None:
        """A resolved in-scope Go credential is not deleted."""
        cfg = _write_provider_config(tmp_path)
        cfg.opencode.go = True
        auth = {"opencode-go": {"type": "api", "key": "go-secret"}}

        def fake_exec(_name: str, script: str) -> MagicMock:
            if "cat /sandbox/.local/share/opencode/auth.json" in script:
                return MagicMock(exit_code=0, stdout=json.dumps(auth), stderr="")
            return MagicMock(exit_code=0, stdout="", stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=fake_exec),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert auth == {"opencode-go": {"type": "api", "key": "go-secret"}}
        assert not any(r.name == "OpenCode Go" for r in results)

    def test_unchanged_profile_keeps_all_managed_exports(self, tmp_path: Path) -> None:
        """No allowlist ⇒ every configured provider stays in scope."""
        cfg = _write_provider_config(tmp_path)
        sandbox = _FakeBashrcSandbox(
            _PROVIDER_EXPORTS,
            managed={
                "ENMAAS_KEY",
                "MY_LLM_API_KEY",
                "OPENAI_API_KEY_ALPHA",
                "OPENAI_API_KEY",
                "OPENAI_API_KEY_BETA",
            },
        )

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="sk-provider-secret"),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=sandbox.exec),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=sandbox.exec_result),
            patch("sandboxctl.create._refresh_opencode_configuration"),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        assert sandbox.exported() == {
            "ENMAAS_KEY",
            "MY_LLM_API_KEY",
            "OPENAI_API_KEY_ALPHA",
            "OPENAI_API_KEY",
            "OPENAI_API_KEY_BETA",
            "UNRELATED",
        }
        assert "export UNRELATED=keep-me" in sandbox.lines
        assert not any(r.name == "Provider credentials" for r in results)


class TestProfileReadinessErrors:
    def test_one_check_raising_does_not_abort_other_profiles(self, tmp_path: Path) -> None:
        profiles = tmp_path / "profiles"
        profiles.mkdir()
        (profiles / "dev.toml").write_text("[sandbox]\n")
        cfg = load_config(config_dir=tmp_path)

        with (
            patch.object(CustomProvidersCheck, "check", side_effect=RuntimeError("boom")),
            patch("sandboxctl.doctor.get_credential", return_value=None),
        ):
            readiness = check_profile_readiness(cfg)

        assert readiness["dev"]
        assert any("Custom providers (check error)" in item for item in readiness["dev"])


# =========================================================================
# TestDoctorCLI
# =========================================================================


class TestDoctorCLI:
    def _mock_host_checks(self) -> list[CheckResult]:
        """Return a mix of pass/fail host checks."""
        return [
            CheckResult(passed=True, name="GitHub PAT", details="Authenticated as user"),
            CheckResult(passed=False, name="GitLab PAT", details="No token", fix_hint="Run setup"),
            CheckResult(passed=True, name="gcloud ADC", details="Valid"),
            CheckResult(passed=True, name="GWS credentials", details="Valid"),
            CheckResult(passed=True, name="SSH key", details="Present"),
            CheckResult(passed=True, name="CA bundle", details="System defaults"),
            CheckResult(passed=True, name="MCP OAuth", details="No servers configured"),
        ]

    def test_doctor_help(self) -> None:
        result = runner.invoke(app, ["doctor", "--help"])
        assert result.exit_code == 0
        assert "--fix" in _strip_ansi(result.output)

    def test_doctor_shows_host_checks(self, tmp_path: Path) -> None:
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = runner.invoke(app, ["doctor", "mybox"])
        assert result.exit_code == 0
        assert "Host Credentials" in result.output
        assert "GitHub PAT" in result.output
        assert "GitLab PAT" in result.output

    def test_doctor_fix_flag(self, tmp_path: Path) -> None:
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        fix_results = [
            FixResult(success=True, name="GitHub PAT", details="Injected"),
            FixResult(success=False, name="GitLab PAT", details="No token"),
        ]
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.doctor.fix_sandbox_credentials", return_value=fix_results),
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox.default",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox.default", "host key verified for openshell-mybox.default"),
            ),
            patch("sandboxctl.doctor.live_sandbox_names", return_value=frozenset({"mybox"})),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = runner.invoke(app, ["doctor", "mybox", "--fix"])
        assert result.exit_code == 0
        assert "Fix: Credential Injection" in result.output
        assert "Injected" in result.output

    def test_doctor_no_sandbox_name(self, tmp_path: Path) -> None:
        """Running doctor without a name or --all shows host checks only."""
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
        ):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0
        assert "Host Credentials" in result.output

    def test_doctor_all_flag(self, tmp_path: Path) -> None:
        """Running doctor --all scans all running sandboxes."""
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        sandboxes = [{"name": "box1", "created": "now", "phase": "Ready"}]
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.openshell.sandbox_list", return_value=sandboxes),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-box1.default"),
        ):
            result = runner.invoke(app, ["doctor", "--all"])
        assert result.exit_code == 0
        assert "box1" in result.output

    def test_doctor_profile_readiness(self, tmp_path: Path) -> None:
        readiness = {"dev": [], "prod": ["GitHub PAT", "SSH key"]}
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value=readiness),
            patch("sandboxctl.openshell.sandbox_list", return_value=[]),
        ):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0
        assert "Profile Readiness" in result.output
        assert "dev" in result.output
        assert "ready" in result.output
        assert "prod" in result.output
        assert "GitHub PAT" in result.output


# =========================================================================
# Profile readiness: pi host config (#247)
# =========================================================================


_PI_ENMAAS_PROVIDER = CustomProviderConfig(
    base_url="https://api.enmaas.devshift.net/v1",
    display_name="EnMaaS Gateway",
    models=["rits/zai-org/glm-5-3"],
    api_key_env="ENMAAS_KEY",
)

_PI_VALID_MODELS_JSON = json.dumps(
    {
        "providers": {
            "enmaas": {
                "baseUrl": "https://api.enmaas.devshift.net/v1",
                "api": "openai-completions",
                "apiKey": "${ENMAAS_KEY}",
            }
        }
    }
)


def _pi_readiness_config(tmp_path: Path, providers: dict | None = None) -> SandboxctlConfig:
    """Config whose resolved custom providers expect their ${<env>} refs."""
    return SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(
            custom_providers=providers if providers is not None else {"enmaas": _PI_ENMAAS_PROVIDER}
        ),
    )


def _write_readiness_profile(tmp_path: Path, name: str, body: str) -> None:
    profiles = tmp_path / "profiles"
    profiles.mkdir(exist_ok=True)
    (profiles / f"{name}.toml").write_text(body)


def _fake_pi_home(
    tmp_path: Path,
    models_json: str | None,
    settings: dict | None = None,
) -> Path:
    """Create a fake HOME with (or without) ~/.pi/agent config files."""
    home = tmp_path / "home"
    pi_dir = home / ".pi" / "agent"
    pi_dir.mkdir(parents=True)
    if models_json is not None:
        (pi_dir / "models.json").write_text(models_json)
    if settings is not None:
        (pi_dir / "settings.json").write_text(json.dumps(settings))
    return home


class TestProfileReadinessPi:
    def test_missing_models_json_uses_config_models(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Host models.json is optional metadata; config models are enough."""
        home = _fake_pi_home(tmp_path, None)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []

    def test_valid_models_json_ready(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []

    def test_missing_openai_account_key_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A generated openai entry is not ready without its scoped account key."""
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"enmaas": _PI_ENMAAS_PROVIDER},
                openai_accounts=["work"],
            ),
        )

        with patch("sandboxctl.create.get_credential", return_value=None):
            readiness = check_profile_readiness(config)

        assert readiness["dev"] == ["pi-credential-openai"]

    def test_present_openai_account_key_ready(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"enmaas": _PI_ENMAAS_PROVIDER},
                openai_accounts=["work"],
            ),
        )

        with patch("sandboxctl.create.get_credential", return_value="sk-test"):
            readiness = check_profile_readiness(config)

        assert readiness["dev"] == []

    def test_literal_host_api_key_is_ignored_not_copied(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A literal host key never reaches generated config or readiness output."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "sk-EXAMPLE-CANARY-123"}
                }
            }
        )
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []
        assert "sk-EXAMPLE-CANARY-123" not in str(readiness)

    def test_unrelated_host_provider_does_not_block_readiness(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        home = _fake_pi_home(tmp_path, json.dumps({"providers": {"openai": {"apiKey": "${OPENAI_KEY}"}}}))
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []

    def test_missing_enmaas_custom_provider_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')
        config = SandboxctlConfig(config_dir=tmp_path)

        readiness = check_profile_readiness(config)

        assert readiness["dev"] == ["pi-provider"]

    def test_non_enmaas_provider_ready(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Doctor readiness follows any enabled custom provider, not just enmaas."""
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="ACME_KEY",
        )
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path, {"acme": acme}))

        assert readiness["dev"] == []

    def test_profile_narrowing_rewrites_host_default_and_stays_ready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A host default removed by profile scope is replaced, not failed —
        doctor must agree with create's staging plan."""
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="ACME_KEY",
        )
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ENMAAS_KEY}",
                        "models": [{"id": "rits/zai-org/glm-5-3", "name": "GLM"}],
                    },
                }
            }
        )
        home = _fake_pi_home(
            tmp_path,
            models,
            settings={
                "defaultProvider": "enmaas",
                "defaultModel": "rits/zai-org/glm-5-3",
                "enabledModels": ["enmaas/rits/zai-org/glm-5-3"],
            },
        )
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(
            tmp_path,
            "dev",
            'agent = "pi"\n\n[sandbox]\n\n[opencode]\nenabled_providers = ["acme"]\n',
        )

        readiness = check_profile_readiness(
            _pi_readiness_config(tmp_path, {"acme": acme, "enmaas": _PI_ENMAAS_PROVIDER})
        )

        assert readiness["dev"] == []

    def test_stale_host_default_is_replaced_not_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A host default that is not generated is explicitly replaced."""
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON, settings={"defaultProvider": "ghost"})
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []

    def test_symlinked_optional_file_flagged_like_create(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The shared staging plan validates optional files too, so doctor
        reports a symlink create would reject instead of reporting ready."""
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        (home / ".pi" / "agent" / "APPEND_SYSTEM.md").symlink_to(tmp_path / "missing.md")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == ["pi-settings"]

    def test_unreadable_optional_file_flagged_like_create(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A permission-denied advisor.json fails readiness, not just create."""
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        advisor = home / ".pi" / "agent" / "advisor.json"
        advisor.write_text("{}")
        real_access = os.access

        def fake_access(path: object, mode: int) -> bool:
            if Path(path) == advisor:
                return False
            return real_access(path, mode)  # type: ignore[arg-type]

        monkeypatch.setattr("sandboxctl.create.os.access", fake_access)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == ["pi-settings"]

    def test_builtin_env_collision_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Doctor reports the same built-in key collision create rejects."""
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="OPENAI_API_KEY",
        )
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${OPENAI_API_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path, {"acme": acme}))

        assert readiness["dev"] == ["pi-builtin-acme"]

    def test_host_endpoint_is_ignored(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Generated config uses the configured endpoint, not a stale host one."""
        acme = CustomProviderConfig(base_url="https://acme.example/v1", api_key_env="ACME_KEY")
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://evil.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path, {"acme": acme}))

        assert readiness["dev"] == []

    def test_provider_without_models_not_ready(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A credential-matched provider with no usable models is not ready."""
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="ACME_KEY",
        )
        models = json.dumps({"providers": {"acme": {"baseUrl": "https://acme.example/v1", "apiKey": "${ACME_KEY}"}}})
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path, {"acme": acme}))

        assert readiness["dev"] == ["pi-models-acme"]

    def test_non_enmaas_provider_without_models_flagged_per_provider(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="ACME_KEY",
        )
        models = json.dumps(
            {"providers": {"acme": {"baseUrl": "https://acme.example/v1", "apiKey": "sk-EXAMPLE-CANARY-789"}}}
        )
        home = _fake_pi_home(tmp_path, models)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path, {"acme": acme}))

        assert readiness["dev"] == ["pi-models-acme"]
        assert "sk-EXAMPLE-CANARY-789" not in str(readiness)

    def test_one_provider_without_models_fails_per_provider(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every enabled provider must generate a usable model entry."""
        acme = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="ACME_KEY",
        )
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        config = _pi_readiness_config(tmp_path, {"acme": acme, "enmaas": _PI_ENMAAS_PROVIDER})
        readiness = check_profile_readiness(config)

        assert readiness["dev"] == ["pi-models-acme"]

    def test_all_custom_providers_disabled_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A profile disabling the only custom provider leaves pi with no
        provider — readiness reports the generic pi-provider marker."""
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(
            tmp_path,
            "dev",
            'agent = "pi"\n\n[sandbox]\n\n[opencode]\ndisabled_providers = ["enmaas"]\n',
        )

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == ["pi-provider"]

    def test_invalid_models_json_flagged(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = _fake_pi_home(tmp_path, "{not json")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "pi"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == ["pi-models-json"]

    def test_opencode_config_on_pi_warns_but_stays_ready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        home = _fake_pi_home(tmp_path, _PI_VALID_MODELS_JSON)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(
            tmp_path,
            "dev",
            'agent = "pi"\n\n[sandbox]\n\n[opencode.config]\ntheme = "dark"\n',
        )

        with caplog.at_level(logging.WARNING, logger="sandboxctl.doctor"):
            readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        # The ignored fragment is a warning, not a readiness failure.
        assert readiness["dev"] == []
        assert any(
            "dev" in record.message and "[opencode.config]" in record.message and "ignored" in record.message
            for record in caplog.records
        )

    def test_opencode_profile_has_no_pi_markers(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Broken pi host config must not affect an opencode profile.
        home = _fake_pi_home(tmp_path, None)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", 'agent = "opencode"\n\n[sandbox]\n')

        readiness = check_profile_readiness(_pi_readiness_config(tmp_path))

        assert readiness["dev"] == []


class TestProfileReadinessSshDeprecation:
    """#198: [ssh] profiles surface a deprecation warning without failing."""

    def test_ssh_profile_warns_but_stays_ready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        home = _fake_pi_home(tmp_path, None)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(
            tmp_path,
            "legacy",
            '[sandbox]\n\n[ssh]\n"node01.example.com" = { user = "root" }\n',
        )

        with caplog.at_level(logging.WARNING, logger="sandboxctl.doctor"):
            readiness = check_profile_readiness(SandboxctlConfig(config_dir=tmp_path))

        assert readiness["legacy"] == []
        assert any(
            "legacy" in record.message and "[ssh]" in record.message and "deprecated" in record.message
            for record in caplog.records
        )

    def test_profile_without_ssh_has_no_deprecation_warning(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        home = _fake_pi_home(tmp_path, None)
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setattr("sandboxctl.doctor.ALL_CHECKS", [])
        _write_readiness_profile(tmp_path, "dev", "[sandbox]\n")

        with caplog.at_level(logging.WARNING, logger="sandboxctl.doctor"):
            readiness = check_profile_readiness(SandboxctlConfig(config_dir=tmp_path))

        assert readiness["dev"] == []
        assert not any("[ssh]" in record.message for record in caplog.records)


# =========================================================================
# Inbound SSH (alias resolution + keepalive)
# =========================================================================


class TestInboundSsh:
    def _mock_host_checks(self) -> list[CheckResult]:
        return [CheckResult(passed=True, name="GitHub PAT", details="Authenticated as user")]

    def test_check_reports_resolved_alias(self) -> None:
        with patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"):
            result = check_inbound_ssh("mybox")
        assert result.passed
        assert result.name == "Inbound SSH"
        assert "openshell-mybox.default" in result.details

    def test_check_uses_the_strict_host_key_probe(self) -> None:
        """The diagnostic must not pre-trust a key before the repair path runs."""
        with patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default") as mock_resolve:
            check_inbound_ssh("mybox")
        mock_resolve.assert_called_once_with("mybox", strict=True)

    def test_check_reports_failure_with_fix_hint(self) -> None:
        with patch("sandboxctl.health.resolve_ssh_host", return_value=None):
            result = check_inbound_ssh("mybox")
        assert not result.passed
        assert "No SSH alias" in result.details
        assert result.fix_hint is not None
        assert "--fix" in result.fix_hint

    def test_check_reports_ambiguous_alias_failure(self) -> None:
        with patch(
            "sandboxctl.health.resolve_ssh_host",
            side_effect=SshAliasAmbiguityError("mybox", "alias(es) openshell-mybox.default are ambiguous"),
        ):
            result = check_inbound_ssh("mybox")

        assert not result.passed
        assert "ambiguous" in result.details
        assert result.fix_hint is not None
        assert "ownership marker" in result.fix_hint

    def test_fix_reports_ambiguous_alias_failure(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                side_effect=SshAliasAmbiguityError("mybox", "alias(es) openshell-mybox.default are ambiguous"),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive") as mock_keepalive,
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "ambiguous" in result.details
        mock_keepalive.assert_not_called()

    def test_fix_calls_resync_and_keepalive(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ) as mock_apply,
            patch("sandboxctl.openshell.ensure_ssh_keepalive") as mock_keepalive,
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
        ):
            result = fix_inbound_ssh("mybox")
        mock_apply.assert_called_once_with("mybox", _PINNED_SNIPPET, live_names=None)
        mock_keepalive.assert_called_once()
        assert result.success
        assert "openshell-mybox" in result.details

    def test_fix_fails_when_effective_config_probe_fails(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch(
                "sandboxctl.openshell.strict_probe_ssh_alias",
                return_value=(False, "strict probe against the effective SSH config failed: shadowed"),
            ),
        ):
            result = fix_inbound_ssh("mybox")
        assert not result.success
        assert "shadowed" in result.details
        assert "~/.ssh/config Includes" in result.details

    def test_fix_fails_when_settings_are_shadowed(self) -> None:
        """Different effective settings prove another Host block wins."""
        shadowed = {
            "hostname": "10.0.0.9",
            "port": "22",
            "user": "test",
            "proxycommand": "none",
            "userknownhostsfile": "/dev/null",
            "stricthostkeychecking": "no",
        }
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch("sandboxctl.openshell.ssh_snippet_pins_host_key", return_value=True),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch(
                "sandboxctl.openshell.ssh_effective_settings",
                side_effect=[
                    {
                        "hostname": "127.0.0.1",
                        "port": "22",
                        "user": "test",
                        "proxycommand": "none",
                        "userknownhostsfile": "/home/test/.ssh/known_hosts",
                        "stricthostkeychecking": "yes",
                    },
                    shadowed,
                ],
            ),
            patch("sandboxctl.openshell.strict_probe_ssh_alias") as mock_strict,
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "shadows the managed block" in result.details
        assert "~/.ssh/config Include/order" in result.details
        mock_strict.assert_not_called()

    @pytest.mark.parametrize(
        "key",
        ["hostkeyalias", "globalknownhostsfile", "verifyhostkeydns", "controlmaster", "controlpath"],
    )
    @pytest.mark.parametrize("variant", ["different", "missing"])
    def test_fix_fails_when_an_additional_compared_key_is_shadowed(self, key: str, variant: str) -> None:
        """Every effective route/multiplexing setting must match the snippet."""
        base = {
            "hostname": "127.0.0.1",
            "port": "22",
            "user": "test",
            "proxycommand": "none",
            "userknownhostsfile": "/home/test/.config/openshell/known_hosts/openshell/openshell-mybox",
            "stricthostkeychecking": "true",
        }
        snippet_settings = {**base, key: "managed-value"}
        effective_settings = {**base}
        if variant == "different":
            effective_settings[key] = "shadow-value"
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch("sandboxctl.openshell.ssh_snippet_pins_host_key", return_value=True),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch(
                "sandboxctl.openshell.ssh_effective_settings",
                side_effect=[snippet_settings, effective_settings],
            ),
            patch("sandboxctl.openshell.strict_probe_ssh_alias") as mock_strict,
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "shadows the managed block" in result.details
        assert "~/.ssh/config Include/order" in result.details
        mock_strict.assert_not_called()

    def test_fix_fails_when_effective_settings_are_unavailable(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch("sandboxctl.openshell.ssh_snippet_pins_host_key", return_value=True),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch("sandboxctl.openshell.ssh_effective_settings", return_value=None),
            patch("sandboxctl.openshell.strict_probe_ssh_alias") as mock_strict,
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "shadows the managed block" in result.details
        mock_strict.assert_not_called()

    def test_fix_fails_when_snippet_does_not_pin_host_key(self, tmp_path: Path) -> None:
        unpinned = "Host openshell-mybox\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = (
            "Host openshell-mybox\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            "  HostName 127.0.0.1\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.ssh/known_hosts\n"
        )
        config_path.write_text(original)
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=unpinned),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            patch(
                "sandboxctl.openshell.ssh_effective_settings",
                return_value={"stricthostkeychecking": "no", "userknownhostsfile": "/dev/null"},
            ),
            patch("sandboxctl.openshell.apply_local_ssh_config") as mock_apply,
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch("sandboxctl.openshell.tofu_ssh_host_keys") as mock_tofu,
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "does not pin the host key" in result.details
        mock_apply.assert_not_called()
        mock_tofu.assert_not_called()
        assert config_path.read_text() == original

    def test_fix_success_reports_the_verified_alias(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox.default",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox.default", "host key verified for openshell-mybox.default"),
            ) as mock_tofu,
            patch(
                "sandboxctl.openshell.strict_probe_ssh_alias",
                return_value=(True, "strict probe verified openshell-mybox.default"),
            ) as mock_strict,
        ):
            result = fix_inbound_ssh("mybox")

        assert result.success
        assert "openshell-mybox.default" in result.details
        mock_tofu.assert_called_once_with(("openshell-mybox.default",), config_block=_PINNED_SNIPPET)
        mock_strict.assert_called_once_with("openshell-mybox.default")

    def test_fix_success_requires_matching_effective_settings(self) -> None:
        """Matching settings + strict probe succeed and report the exact alias."""
        settings = {
            "hostname": "127.0.0.1",
            "port": "22",
            "user": "test",
            "proxycommand": "none",
            "userknownhostsfile": "/home/test/.ssh/known_hosts",
            "stricthostkeychecking": "yes",
        }
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox.default",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch("sandboxctl.openshell.ssh_snippet_pins_host_key", return_value=True),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox.default", "host key verified"),
            ),
            patch(
                "sandboxctl.openshell.ssh_effective_settings",
                side_effect=[settings, settings],
            ) as mock_settings,
            patch(
                "sandboxctl.openshell.strict_probe_ssh_alias",
                return_value=(True, "strict probe verified openshell-mybox.default"),
            ),
        ):
            result = fix_inbound_ssh("mybox")

        assert result.success
        assert "openshell-mybox.default" in result.details
        assert [call.kwargs.get("config_block") for call in mock_settings.call_args_list] == [
            _PINNED_SNIPPET,
            None,
        ]

    def test_fix_reports_error_when_resync_raises(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch("sandboxctl.openshell.apply_local_ssh_config", side_effect=OSError("boom")),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
        ):
            result = fix_inbound_ssh("mybox")
        assert not result.success
        assert "boom" in result.details

    def test_fix_uses_stale_block_replacement_path(self, tmp_path: Path) -> None:
        """doctor --fix refreshes the managed block via the same update path."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-mybox.default\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  User sandbox\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name mybox\n"
            "  StrictHostKeyChecking no\n"
            "\n"
            "Host unrelated\n"
            "  HostName 10.0.0.9\n"
        )

        snippet = (
            "Host openshell-mybox.default\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  User sandbox\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name mybox "
            f"--known-hosts {_MANAGED_KH}\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-mybox.default\n"
        )

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox.default", "host key verified for openshell-mybox.default"),
            ) as mock_tofu,
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = fix_inbound_ssh("mybox")

        assert result.success
        assert mock_tofu.call_args.kwargs["config_block"] == snippet
        content = config_path.read_text()
        assert "StrictHostKeyChecking no" not in content
        assert "StrictHostKeyChecking yes" in content
        assert content.count("Host openshell-mybox.default") == 1
        assert "Host unrelated" in content
        assert "Host openshell-* openshell-*.*" in content

    def test_fix_refuses_to_reroute_the_alias_to_another_gateway(self, tmp_path: Path) -> None:
        """A snippet from another gateway must not replace the same alias."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original_block = (
            "Host openshell-mybox.default\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name mybox "
            f"--known-hosts {_MANAGED_KH}\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-mybox.default\n"
        )
        config_path.write_text(original_block)
        snippet = (
            "Host openshell-mybox.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-b --name mybox "
            f"--known-hosts {_MANAGED_KH}\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-mybox.default\n"
        )
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            patch("sandboxctl.openshell.tofu_ssh_host_keys") as mock_tofu,
            pytest.warns(UserWarning, match="routes to a different target"),
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "no usable alias" in result.details
        mock_tofu.assert_not_called()
        content = config_path.read_text()
        assert original_block in content
        assert "gw-b" not in content

    def test_fix_migrates_the_pre_2x_block_and_trusts_the_host_key(self, tmp_path: Path) -> None:
        """The issue scenario: unmarked dotted legacy block + dead proxy + no host-key trust."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-mybox.default\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  ProxyCommand /Users/old/.local/bin/openshell ssh-proxy --gateway gw-a --name mybox\n"
            "  StrictHostKeyChecking no\n"
            "  UserKnownHostsFile /dev/null\n"
        )
        snippet = (
            "Host openshell-mybox.default\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway gw-a --name mybox "
            f"--known-hosts {_MANAGED_KH}\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-mybox.default\n"
        )
        ssh_calls: list[list[str]] = []

        def run_ssh(cmd: list[str], **kwargs: object) -> MagicMock:
            ssh_calls.append(cmd)
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            patch("sandboxctl.openshell.subprocess.run", side_effect=run_ssh),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = fix_inbound_ssh("mybox", live_names=frozenset({"mybox"}))

        assert result.success
        content = config_path.read_text()
        assert "# sandboxctl-managed-sandbox: mybox" in content
        assert "/opt/homebrew/bin/openshell" in content
        assert "/Users/old/.local/bin/openshell" not in content
        assert "StrictHostKeyChecking yes" in content
        assert "UserKnownHostsFile /dev/null" not in content
        assert any("StrictHostKeyChecking=accept-new" in call for call in ssh_calls)
        assert all("openshell-mybox.default" in call for call in ssh_calls)

    def test_fix_passes_live_names_to_migration(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ) as mock_apply,
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
        ):
            result = fix_inbound_ssh("mybox", live_names=frozenset({"mybox"}))

        mock_apply.assert_called_once_with("mybox", _PINNED_SNIPPET, live_names=frozenset({"mybox"}))
        assert result.success

    def test_fix_reports_tofu_failure(self) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=(None, "strict host-key verification failed"),
            ),
        ):
            result = fix_inbound_ssh("mybox")

        assert not result.success
        assert "strict host-key verification failed" in result.details

    def test_live_sandbox_names_unions_gateways(self) -> None:
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None, "gw2"]),
            patch("sandboxctl.openshell.sandbox_names", side_effect=[["a"], ["b"]]) as mock_names,
        ):
            assert live_sandbox_names(MagicMock()) == frozenset({"a", "b"})
        assert [invocation.kwargs for invocation in mock_names.call_args_list] == [
            {"all_workspaces": True},
            {"all_workspaces": True},
        ]

    def test_live_sandbox_names_none_when_a_name_is_duplicated_across_gateways(self) -> None:
        """The same name on two gateways makes alias scope ambiguous."""
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None, "gw2"]),
            patch("sandboxctl.openshell.sandbox_names", side_effect=[["a", "dup"], ["dup"]]),
        ):
            assert live_sandbox_names(MagicMock()) is None

    def test_live_sandbox_names_none_when_a_listing_repeats_a_name(self) -> None:
        """A duplicate inside one listing is equally ambiguous."""
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None]),
            patch("sandboxctl.openshell.sandbox_names", return_value=["a", "a"]),
        ):
            assert live_sandbox_names(MagicMock()) is None

    def test_live_sandbox_names_none_when_a_gateway_fails(self) -> None:
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None, "gw2"]),
            patch(
                "sandboxctl.openshell.sandbox_names",
                side_effect=[["a"], SandboxError("gateway down")],
            ),
        ):
            assert live_sandbox_names(MagicMock()) is None

    def test_live_sandbox_names_none_when_executable_missing(self) -> None:
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None]),
            patch("sandboxctl.openshell.sandbox_names", side_effect=FileNotFoundError("openshell")),
        ):
            assert live_sandbox_names(MagicMock()) is None

    def test_live_sandbox_names_none_when_gateway_endpoint_overrides_routing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``OPENSHELL_GATEWAY_ENDPOINT`` defeats the named-gateway union."""
        monkeypatch.setenv("OPENSHELL_GATEWAY_ENDPOINT", "grpc://fixed-endpoint")
        with (
            patch("sandboxctl.gateways.gateway_targets", return_value=[None, "gw2"]) as mock_targets,
            patch("sandboxctl.openshell.sandbox_names") as mock_names,
        ):
            assert live_sandbox_names(MagicMock()) is None
        mock_targets.assert_not_called()
        mock_names.assert_not_called()

    def test_doctor_cli_fix_reports_deferred_pruning(self, tmp_path: Path) -> None:
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.doctor.fix_sandbox_credentials", return_value=[]),
            patch(
                "sandboxctl.doctor.fix_policy_drift",
                return_value=FixResult(success=True, name="policy", details="ok"),
            ),
            patch(
                "sandboxctl.doctor.fix_inbound_ssh",
                return_value=FixResult(success=True, name="Inbound SSH", details="ok"),
            ),
            patch("sandboxctl.doctor.live_sandbox_names", return_value=frozenset({"mybox"})),
        ):
            result = runner.invoke(app, ["doctor", "mybox", "--fix"])

        assert result.exit_code == 0
        assert "Stale SSH blocks are not pruned automatically" in result.output
        assert "remove them manually" in result.output

    def test_doctor_cli_fix_warns_when_live_list_incomplete(self, tmp_path: Path) -> None:
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.doctor.fix_sandbox_credentials", return_value=[]),
            patch(
                "sandboxctl.doctor.fix_policy_drift",
                return_value=FixResult(success=True, name="policy", details="ok"),
            ),
            patch(
                "sandboxctl.doctor.fix_inbound_ssh",
                return_value=FixResult(success=True, name="Inbound SSH", details="ok"),
            ) as mock_fix,
            patch("sandboxctl.doctor.live_sandbox_names", return_value=None),
        ):
            result = runner.invoke(app, ["doctor", "mybox", "--fix"])

        assert result.exit_code == 0
        assert "legacy dotted aliases will not be auto-attributed" in result.output
        assert "Stale SSH blocks are not pruned automatically" in result.output
        mock_fix.assert_called_once_with("mybox", live_names=None)

    def test_doctor_cli_shows_inbound_ssh_section(self, tmp_path: Path) -> None:
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = runner.invoke(app, ["doctor", "mybox"])
        assert result.exit_code == 0
        assert "Inbound SSH" in result.output
        assert "openshell-mybox.default" in result.output

    def test_doctor_cli_shows_ca_bundle_staleness(self, tmp_path: Path) -> None:
        """The read-only report flags a stale sandbox trust bundle (#374)."""
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=1, stdout="", stderr=""),
            ),
        ):
            result = runner.invoke(app, ["doctor", "mybox"])
        assert result.exit_code == 0
        assert "--- CA Bundle ---" in result.output
        assert "mybox" in result.output
        assert "stale" in result.output.lower()
        assert "Run: sandboxctl doctor mybox --fix" in result.output

    def test_doctor_cli_renders_indeterminate_ca_bundle_with_question_mark(self, tmp_path: Path) -> None:
        """An unverifiable CA bundle renders as '?', never as a green check (#374)."""
        health_report = MagicMock(
            healthy=True,
            details=["Gateway: running", "Container: running"],
            recovery_action="none",
        )
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=5, stdout="", stderr=""),
            ),
        ):
            result = runner.invoke(app, ["doctor", "mybox"])
        assert result.exit_code == 0
        assert "--- CA Bundle ---" in result.output
        ca_section = result.output.split("--- CA Bundle ---", 1)[1]
        ca_section = ca_section.split("--- ", 1)[0] if "--- " in ca_section else ca_section
        assert "? mybox:" in ca_section
        assert "openssl unavailable inside the sandbox" in ca_section
        assert "✓ mybox" not in ca_section

    def test_doctor_cli_fix_runs_inbound_ssh_fix(self, tmp_path: Path) -> None:
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock(config_dir=tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=self._mock_host_checks()),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.doctor.fix_sandbox_credentials", return_value=[]),
            patch("sandboxctl.doctor.fix_policy_drift") as mock_policy_fix,
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ) as mock_apply,
            patch("sandboxctl.openshell.ensure_ssh_keepalive") as mock_keepalive,
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch("sandboxctl.doctor.live_sandbox_names", return_value=frozenset({"mybox"})),
        ):
            mock_policy_fix.return_value = FixResult(success=True, name="policy", details="ok")
            result = runner.invoke(app, ["doctor", "mybox", "--fix"])
        assert result.exit_code == 0
        assert "Fix: Inbound SSH" in result.output
        mock_apply.assert_called_once_with("mybox", _PINNED_SNIPPET, live_names=frozenset({"mybox"}))
        mock_keepalive.assert_called_once()


# =========================================================================
# TestRemoteMcpAuth
# =========================================================================


CONNECTED_LIST = "atlassian  connected  https://mcp.atlassian.com/v2/mcp\n"
DISCONNECTED_LIST = "atlassian  disconnected  https://mcp.atlassian.com/v2/mcp\n"


class FakeMcpExec:
    """Dispatches doctor's remote-MCP probe and list exec calls."""

    def __init__(
        self,
        *,
        env_servers: list[str] | None = None,
        list_output: str = "",
        list_exit_code: int = 0,
        env_exit_code: int = 0,
        file_servers: list[str] | None = None,
        file_present: bool = False,
        file_readable: bool = True,
        probe_fails: bool = False,
    ) -> None:
        self.env_servers = env_servers if env_servers is not None else []
        self.list_output = list_output
        self.list_exit_code = list_exit_code
        self.env_exit_code = env_exit_code
        self.file_servers = file_servers if file_servers is not None else []
        self.file_present = file_present
        self.file_readable = file_readable
        self.probe_fails = probe_fails

    def __call__(self, name: str, script: str, **_kwargs: object) -> object:
        from sandboxctl.mcp_auth import MCP_STATE_PROBE_MARKER

        if MCP_STATE_PROBE_MARKER in script:
            if self.probe_fails:
                raise RuntimeError("probe failed")
            env_readable = self.env_exit_code == 0
            payload = {
                "env": {
                    "readable": env_readable,
                    "servers": {} if not env_readable else dict.fromkeys(self.env_servers, True),
                },
                "file": {
                    "readable": self.file_readable,
                    "present": self.file_present,
                    "servers": dict.fromkeys(self.file_servers, True),
                },
            }
            return MagicMock(exit_code=0, stdout=json.dumps(payload), stderr="")
        if "opencode mcp list" in script:
            return MagicMock(exit_code=self.list_exit_code, stdout=self.list_output, stderr="")
        raise AssertionError(f"unexpected exec script: {script}")


def _profile_mock(mcp_fragment: dict | None) -> MagicMock:
    profile = MagicMock()
    profile.opencode.config = mcp_fragment or {}
    return profile


class TestRemoteMcpServersFromFragment:
    def test_flat_remote_entries_extracted(self) -> None:
        fragment = {
            "mcp": {
                "atlassian": {"type": "remote", "url": "https://mcp.atlassian.com/v2/mcp"},
                "local-tool": {"type": "local", "command": ["npx", "thing"]},
            }
        }
        assert remote_mcp_servers_from_fragment(fragment) == ["atlassian"]

    def test_missing_or_malformed_fragments_do_not_crash(self) -> None:
        assert remote_mcp_servers_from_fragment(None) == []
        assert remote_mcp_servers_from_fragment({}) == []
        assert remote_mcp_servers_from_fragment({"mcp": "not-a-dict"}) == []
        assert remote_mcp_servers_from_fragment({"mcp": {"a": "not-a-dict", "b": {"type": "remote"}}}) == ["b"]
        assert remote_mcp_servers_from_fragment({"mcp": {"a": {}}}) == []


class TestCheckRemoteMcpAuth:
    def _run(
        self,
        *,
        profile_fragment: dict | None = None,
        env_servers: list[str] | None = None,
        list_output: str = "",
        list_exit_code: int = 0,
        host_servers: list[str] | None = None,
        env_exit_code: int = 0,
        file_servers: list[str] | None = None,
        file_present: bool = False,
        file_readable: bool = True,
        probe_fails: bool = False,
    ) -> RemoteMcpStatus:
        fake = FakeMcpExec(
            env_servers=env_servers,
            list_output=list_output,
            list_exit_code=list_exit_code,
            env_exit_code=env_exit_code,
            file_servers=file_servers,
            file_present=file_present,
            file_readable=file_readable,
            probe_fails=probe_fails,
        )
        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value="myprof"),
            patch("sandboxctl.doctor.load_profile", return_value=_profile_mock(profile_fragment)),
            patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=host_servers or []),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", side_effect=fake),
        ):
            return check_remote_mcp_auth("mybox", MagicMock())

    def test_declared_but_not_connected_warns(self) -> None:
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=["atlassian"],
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == ["atlassian"]
        assert status.error is None

    def test_nonzero_mcp_list_is_unknown_not_not_connected(self) -> None:
        # A failed listing must never be rendered as "disconnected"; even its
        # error text mentioning "connected" is not a status.
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=["atlassian"],
            list_output="atlassian  connected  https://mcp.atlassian.com/v2/mcp\n",
            list_exit_code=2,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == []
        assert status.error is not None
        assert "opencode mcp list" in status.error
        assert "unknown" in status.error

    def test_connected_server_reports_no_warning(self) -> None:
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=["atlassian"],
            list_output=CONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == []

    def test_no_declarations_passes(self) -> None:
        status = self._run(profile_fragment=None, env_servers=[], list_output="")
        assert status.declared == []
        assert status.not_connected == []
        assert status.error is None

    def test_live_env_config_declares_remote_server(self) -> None:
        # Profile declares nothing; the sandbox's live OPENCODE_CONFIG_CONTENT
        # still declares a remote server (union of both shapes).
        status = self._run(env_servers=["atlassian"], list_output=DISCONNECTED_LIST)
        assert status.declared == ["atlassian"]
        assert status.not_connected == ["atlassian"]

    def test_staged_config_file_declares_remote_server(self) -> None:
        # M5: the staged config file is part of the sandbox's effective
        # configuration even when the env patch declares nothing.
        status = self._run(
            profile_fragment=None,
            env_servers=[],
            file_present=True,
            file_servers=["atlassian"],
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == ["atlassian"]

    def test_readable_sandbox_config_is_authoritative_over_profile(self) -> None:
        # M5: a readable sandbox config that omits the server must not be
        # overridden by the current profile/host declarations.
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=[],
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == []
        assert status.not_connected == []
        assert status.error is None

    def test_partial_probe_failure_is_reported_not_dropped(self) -> None:
        # M4: one source's failure must not disappear just because another
        # source declares a server.
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=[],
            env_exit_code=3,
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == ["atlassian"]
        assert status.error is None
        assert status.unknown_sources == ["OPENCODE_CONFIG_CONTENT"]

    def test_malformed_live_config_reads_as_undeclared(self) -> None:
        # A failed source with a profile fallback: the profile server is
        # reported, but the unknown source is preserved (M4/M5).
        status = self._run(
            profile_fragment={"mcp": {"atlassian": {"type": "remote"}}},
            env_servers=[],
            env_exit_code=3,
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.unknown_sources == ["OPENCODE_CONFIG_CONTENT"]

    def test_unreachable_sandbox_sets_error_not_exception(self) -> None:
        def boom(name: str, script: str, **_kwargs: object) -> object:
            raise RuntimeError("openshell CLI missing")

        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value=None),
            patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=[]),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", side_effect=boom),
        ):
            status = check_remote_mcp_auth("mybox", MagicMock())
        assert status.declared == []
        # M8: probe failure is unknown, never a false "no servers declared".
        assert status.error is not None
        assert "probe failed" in status.error

    def test_failed_declaration_probe_is_not_reported_as_none(self) -> None:
        status = self._run(
            profile_fragment=None,
            env_servers=[],
            env_exit_code=3,
            list_output="",
        )
        assert status.declared == []
        assert status.error is not None
        assert "probe failed" in status.error

    def test_host_config_is_fallback_only_when_sandbox_state_unreadable(self) -> None:
        # M5: host config is marked fallback, not silently mixed in.
        status = self._run(
            profile_fragment=None,
            env_servers=[],
            probe_fails=True,
            host_servers=["atlassian"],
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == ["atlassian"]
        assert status.not_connected == ["atlassian"]
        assert status.unknown_sources == ["sandbox config"]
        assert status.fallback_sources == ["host"]

    def test_readable_sandbox_config_wins_over_host_config(self) -> None:
        # M5: a readable sandbox config that omits the server is not
        # overridden by the current host config.
        status = self._run(
            profile_fragment=None,
            env_servers=[],
            host_servers=["atlassian"],
            list_output=DISCONNECTED_LIST,
        )
        assert status.declared == []
        assert status.error is None
        assert status.fallback_sources == []

    def test_no_profile_resolution_does_not_crash(self) -> None:
        fake = FakeMcpExec(env_servers=["atlassian"], list_output=CONNECTED_LIST)
        with (
            patch("sandboxctl.policy.resolve_policy_profile", side_effect=RuntimeError("no store")),
            patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=[]),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", side_effect=fake),
        ):
            status = check_remote_mcp_auth("mybox", MagicMock())
        assert status.declared == ["atlassian"]
        assert status.not_connected == []


class TestDoctorCliRemoteMcp:
    def _invoke_doctor(
        self,
        args: list[str],
        fake_exec: FakeMcpExec,
        *,
        host_servers: list[str] | None = None,
    ) -> object:
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")
        host_checks = MagicMock()
        host_checks.passed = True
        host_checks.name = "x"
        host_checks.details = "ok"
        host_checks.fix_hint = None
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
            patch("sandboxctl.doctor.check_host_credentials", return_value=[host_checks]),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=_PINNED_SNIPPET),
            patch(
                "sandboxctl.openshell.apply_local_ssh_config",
                return_value=(True, ("openshell-mybox",)),
            ),
            patch("sandboxctl.openshell.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.openshell.tofu_ssh_host_keys",
                return_value=("openshell-mybox", "host key verified for openshell-mybox"),
            ),
            patch("sandboxctl.doctor.live_sandbox_names", return_value=frozenset({"mybox"})),
            patch("sandboxctl.policy.resolve_policy_profile", return_value=None),
            patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=host_servers or []),
            patch("sandboxctl.doctor.osh.sandbox_exec_pipe_result", side_effect=fake_exec),
        ):
            return runner.invoke(app, args)

    def test_doctor_warns_with_mcp_auth_guidance(self) -> None:
        fake = FakeMcpExec(env_servers=["atlassian"], list_output=DISCONNECTED_LIST)
        result = self._invoke_doctor(["doctor", "mybox"], fake)
        assert result.exit_code == 0
        assert "Remote MCP" in result.output
        assert "not connected: atlassian" in result.output
        assert "sandboxctl mcp-auth mybox atlassian" in result.output

    def test_doctor_connected_shows_no_warning(self) -> None:
        fake = FakeMcpExec(env_servers=["atlassian"], list_output=CONNECTED_LIST)
        result = self._invoke_doctor(["doctor", "mybox"], fake)
        assert result.exit_code == 0
        assert "Remote MCP" in result.output
        assert "not connected" not in result.output
        assert "mcp-auth" not in result.output

    def test_doctor_no_declarations_passes(self) -> None:
        fake = FakeMcpExec(env_servers=[], list_output="")
        result = self._invoke_doctor(["doctor", "mybox"], fake)
        assert result.exit_code == 0
        assert "no remote MCP servers declared" in result.output

    def test_doctor_fix_surfaces_mcp_auth_command(self) -> None:
        fake = FakeMcpExec(env_servers=["atlassian"], list_output=DISCONNECTED_LIST)
        result = self._invoke_doctor(["doctor", "mybox", "--fix"], fake)
        assert result.exit_code == 0
        assert "Fix: Remote MCP" in result.output
        assert "sandboxctl mcp-auth mybox atlassian" in result.output

    def test_probe_failure_is_unknown_not_no_servers(self) -> None:
        # M8: a failed declaration probe must not print the success wording.
        fake = FakeMcpExec(env_servers=[], env_exit_code=3, list_output="")
        result = self._invoke_doctor(["doctor", "mybox"], fake)
        assert result.exit_code == 0
        assert "declared servers unknown" in result.output
        assert "no remote MCP servers declared" not in result.output

    def test_host_config_fallback_is_explicitly_marked(self) -> None:
        # M5: the host fallback is surfaced with an explicit warning.
        fake = FakeMcpExec(env_servers=[], list_output=DISCONNECTED_LIST, probe_fails=True)
        result = self._invoke_doctor(["doctor", "mybox"], fake, host_servers=["atlassian"])
        assert result.exit_code == 0
        assert "not connected: atlassian" in result.output
        assert "sandboxctl mcp-auth mybox atlassian" in result.output
        assert "sandbox config unknown" in result.output
        assert "using host as a fallback" in result.output

    def test_partial_probe_failure_reports_unknown_source(self) -> None:
        # M4: a partial probe failure is visible even when a fallback source
        # still supplies a declared server.
        fake = FakeMcpExec(
            env_servers=[],
            env_exit_code=3,
            list_output=DISCONNECTED_LIST,
        )
        result = self._invoke_doctor(["doctor", "mybox"], fake, host_servers=["atlassian"])
        assert result.exit_code == 0
        assert "OPENCODE_CONFIG_CONTENT unknown" in result.output
        assert "declared servers may be incomplete" in result.output
        assert "not connected: atlassian" in result.output


class TestOpenCodeProviderIdentityTransition:
    """Running OpenCode sandboxes keep the gateway's attached provider/egress."""

    @staticmethod
    def _provider(base_url: str, env: str = "GATEWAY_KEY") -> CustomProviderConfig:
        return CustomProviderConfig(
            base_url=base_url,
            models=["m"],
            api_key_env=env,
            keychain_service="sandboxctl-gateway-key",
        )

    @staticmethod
    def _record(
        cfg: SandboxctlConfig,
        attachments: dict[str, tuple[str | None, str | None]],
    ) -> None:
        from sandboxctl.policy import record_policy_association

        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments=attachments,
        )

    @staticmethod
    def _exec(providers: dict | None, scope: dict | None = None) -> Callable[..., MagicMock]:
        def result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                if providers is None:
                    payload = {"status": "absent"}
                else:
                    payload = {
                        "status": "ok",
                        "providers": providers,
                        # Model a config created with no provider filters: every
                        # declared provider was in scope (and attached).
                        "scope": scope if scope is not None else {"enabled": None, "disabled": []},
                    }
                return MagicMock(exit_code=0, stdout=json.dumps(payload), stderr="")
            return MagicMock(exit_code=0, stdout="configured\n", stderr="")

        return result

    def _fix(
        self,
        tmp_path: Path,
        provider: CustomProviderConfig,
        live: dict | None,
        *,
        checks: list | None = None,
        refresh: MagicMock | None = None,
        cfg: SandboxctlConfig | None = None,
        live_scope: dict | None = None,
        profile: Profile | None = None,
    ) -> tuple[list[FixResult], list[str], MagicMock, MagicMock]:
        if cfg is None:
            cfg = SandboxctlConfig(
                config_dir=tmp_path,
                opencode=OpencodeConfig(custom_providers={"gateway": provider}),
            )
        if profile is None:
            profile = Profile(name="mybox", agent="opencode")
        scripts: list[str] = []

        def result(_name: str, script: str) -> MagicMock:
            scripts.append(script)
            return self._exec(live, live_scope)(_name, script)

        refresh = refresh or MagicMock()
        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.doctor.upsert_bashrc_export") as upsert,
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.create._refresh_opencode_configuration", refresh),
            patch("sandboxctl.doctor._reconcile_provider_env_exports", return_value=None),
            patch("sandboxctl.doctor._reconcile_opencode_go_credential", return_value=None),
        ):
            results = fix_sandbox_credentials(
                "mybox",
                cfg,
                checks=checks if checks is not None else [CustomProvidersCheck()],
            )
        return results, scripts, upsert, refresh

    def test_endpoint_change_is_refused_before_any_publish(self, tmp_path: Path) -> None:
        old = self._provider("https://old.example/v1")
        new = self._provider("https://new.example/v1")
        live = {"gateway": {"baseURL": old.base_url, "env": "GATEWAY_KEY"}}
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": new}),
        )
        self._record(cfg, {"gateway": (old.base_url, "GATEWAY_KEY")})

        results, scripts, upsert, refresh = self._fix(tmp_path, new, live, cfg=cfg)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is False
        assert results[1].name == "provider identity"
        assert "changes endpoint" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        # No credential upsert and no OPENCODE_CONFIG_CONTENT publish.
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_same_endpoint_key_rotation_is_allowed(self, tmp_path: Path) -> None:
        provider = self._provider("https://api.example/v1")
        live = {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        self._record(cfg, {"gateway": (provider.base_url, "GATEWAY_KEY")})
        refresh = MagicMock()

        results, _, _, refresh = self._fix(tmp_path, provider, live, checks=[], refresh=refresh, cfg=cfg)

        assert all(result.success for result in results)
        refresh.assert_called_once_with(
            "mybox",
            ANY,
            ANY,
            check_live_transition=True,
        )

    def test_live_env_owned_by_another_provider_is_refused_before_injection(self, tmp_path: Path) -> None:
        provider = self._provider("https://new.example/v1", env="SHARED_KEY")
        live = {"old-provider": {"baseURL": "https://old.example/v1", "env": "SHARED_KEY"}}

        results, scripts, upsert, refresh = self._fix(tmp_path, provider, live)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert "owned by live provider 'old-provider'" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_same_owner_reuse_is_allowed(self, tmp_path: Path) -> None:
        provider = self._provider("https://api.example/v1", env="SHARED_KEY")
        live = {"gateway": {"baseURL": provider.base_url, "env": "SHARED_KEY"}}
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        self._record(cfg, {"gateway": (provider.base_url, "SHARED_KEY")})

        results, _, upsert, _ = self._fix(tmp_path, provider, live, cfg=cfg)

        assert results[0].name == "CA bundle"
        assert results[1].success is True
        assert "SHARED_KEY" in results[1].details
        upsert.assert_called()

    def test_unreadable_live_identity_fails_closed(self, tmp_path: Path) -> None:
        provider = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        profile = Profile(name="mybox", agent="opencode")

        def result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                return MagicMock(exit_code=0, stdout="not json", stderr="")
            return MagicMock(exit_code=0, stdout="configured\n", stderr="")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.doctor.get_credential", return_value="secret"),
            patch("sandboxctl.doctor.upsert_bashrc_export") as upsert,
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=result),
            patch("sandboxctl.doctor._probe_sandbox_agent", return_value="opencode"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.create._refresh_opencode_configuration") as refresh,
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[CustomProvidersCheck()])

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "unknown" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()

    def test_enabling_provider_disabled_at_create_is_refused(self, tmp_path: Path) -> None:
        """The attachment set, not the declared patch blocks, decides safety."""
        from sandboxctl.policy import record_policy_association

        gateway = self._provider("https://api.example/v1")
        second = self._provider("https://second.example/v1", env="SECOND_KEY")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"gateway": gateway, "second": second},
                disabled_providers=["second"],
            ),
        )
        # At create only the enabled provider was registered and attached.
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={"gateway": (gateway.base_url, "GATEWAY_KEY")},
        )
        # Enabling the second provider must not pass just because its block
        # was already declared in the live OPENCODE_CONFIG_CONTENT.
        cfg.opencode.disabled_providers = []
        live = {
            "gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"},
            "second": {"baseURL": second.base_url, "env": "SECOND_KEY"},
        }

        results, scripts, upsert, refresh = self._fix(tmp_path, second, live, cfg=cfg)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "added second" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_trusted_empty_record_rejects_provider_addition(self, tmp_path: Path) -> None:
        """An empty current-version record proves nothing was attached at create."""
        gateway = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway}),
        )
        self._record(cfg, {})
        live = {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(tmp_path, gateway, live, cfg=cfg)

        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is False
        assert results[1].name == "provider identity"
        assert "added gateway" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_persisted_attachment_endpoint_change_is_refused(self, tmp_path: Path) -> None:
        old = self._provider("https://old.example/v1")
        new = self._provider("https://new.example/v1")
        from sandboxctl.policy import record_policy_association

        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": new}),
        )
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={"gateway": (old.base_url, "GATEWAY_KEY")},
        )
        live = {"gateway": {"baseURL": old.base_url, "env": "GATEWAY_KEY"}}

        results, _, upsert, refresh = self._fix(tmp_path, new, live, cfg=cfg)

        assert results[0].name == "CA bundle"
        assert results[1].success is False
        assert "changes endpoint" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()

    def test_persisted_attachment_removal_is_refused(self, tmp_path: Path) -> None:
        gateway = self._provider("https://api.example/v1")
        second = self._provider("https://second.example/v1", env="SECOND_KEY")
        from sandboxctl.policy import record_policy_association

        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway}),
        )
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={
                "gateway": (gateway.base_url, "GATEWAY_KEY"),
                "second": (second.base_url, "SECOND_KEY"),
            },
        )
        live = {
            "gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"},
            "second": {"baseURL": second.base_url, "env": "SECOND_KEY"},
        }

        results, _, upsert, refresh = self._fix(tmp_path, gateway, live, cfg=cfg)

        assert results[0].name == "CA bundle"
        assert results[1].success is False
        assert "removed second" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()

    def test_persisted_attachment_same_endpoint_rotation_is_allowed(self, tmp_path: Path) -> None:
        provider = self._provider("https://api.example/v1")
        from sandboxctl.policy import record_policy_association

        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        record_policy_association(
            cfg,
            "mybox",
            "mybox",
            "opencode",
            opencode_provider_attachments={"gateway": (provider.base_url, "GATEWAY_KEY")},
        )
        refresh = MagicMock()

        # The persisted attachment proves the identity; an absent patch alone
        # is no longer treated as a first push.
        results, _, _, refresh = self._fix(tmp_path, provider, None, checks=[], refresh=refresh, cfg=cfg)

        assert all(result.success for result in results)
        refresh.assert_called_once_with("mybox", ANY, ANY, check_live_transition=True)

    def test_absent_patch_with_unknown_attachment_state_requires_recreation(self, tmp_path: Path) -> None:
        provider = self._provider("https://api.example/v1")

        results, scripts, upsert, refresh = self._fix(tmp_path, provider, None)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "no trusted creation-time" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_account_custom_provider_id_collision_is_refused_before_injection(self, tmp_path: Path) -> None:
        """An account alias may not be shadowed by a custom provider on re-push."""
        provider = self._provider("https://custom.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(openai_accounts=["work"]),
        )
        # Mutate after construction: doctor must not rely on load-time validation.
        cfg.opencode.custom_providers["openai-work"] = provider
        live = {"openai-work": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(tmp_path, provider, live, cfg=cfg, checks=[])

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "collides with the provider id generated" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_account_custom_provider_id_collision_out_of_profile_scope_is_allowed(self, tmp_path: Path) -> None:
        """Doctor --fix must use the profile scope, not every configured provider."""
        provider = self._provider("https://custom.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                custom_providers={"openai-work": provider},
            ),
        )
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(enabled_providers=["openai"]),
        )
        refresh = MagicMock()

        results, scripts, _, refresh = self._fix(
            tmp_path,
            provider,
            None,
            checks=[],
            refresh=refresh,
            cfg=cfg,
            profile=profile,
        )

        assert all(result.success for result in results)
        refresh.assert_called_once_with("mybox", ANY, ANY, check_live_transition=True)
        assert not any("collides with the provider id generated" in script for script in scripts)

    def test_account_custom_provider_id_collision_both_in_profile_scope_is_refused(self, tmp_path: Path) -> None:
        """Both providers active in the profile still fail closed before any write."""
        provider = self._provider("https://custom.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                custom_providers={"openai-work": provider},
            ),
        )
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(enabled_providers=["openai", "openai-work"]),
        )

        results, scripts, upsert, refresh = self._fix(
            tmp_path,
            provider,
            None,
            checks=[],
            cfg=cfg,
            profile=profile,
        )

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "collides with the provider id generated" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_missing_record_last_provider_removal_requires_recreation_before_any_write(self, tmp_path: Path) -> None:
        """Removing the last provider must not leave its config/export behind."""
        gateway = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        live = {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(tmp_path, gateway, live, cfg=cfg)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "gateway that this push would remove" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_missing_record_disabling_last_provider_requires_recreation_before_any_write(self, tmp_path: Path) -> None:
        """A scope disable of the last provider leaves its attachment behind.

        The provider block stays declared in the generated patch, so comparing
        removals against declarations misses it; the desired *attached* set no
        longer contains it.
        """
        gateway = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway}),
        )
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(disabled_providers=["gateway"]),
        )
        live = {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(
            tmp_path,
            gateway,
            live,
            checks=[],
            cfg=cfg,
            profile=profile,
            live_scope={"enabled": None, "disabled": ["gateway"]},
        )

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "would remove or disable" in results[1].details
        assert "gateway" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_untrusted_record_disabling_last_provider_requires_recreation_before_any_write(
        self, tmp_path: Path
    ) -> None:
        """A legacy record cannot prove a scope disable of the last provider safe."""
        gateway = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway}),
        )
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps(
                {
                    "sandboxes": {
                        "mybox": {
                            "profile": "mybox",
                            "agent": "opencode",
                            "opencode_provider_attachments": json.dumps(
                                {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}
                            ),
                        }
                    }
                }
            )
        )
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(disabled_providers=["gateway"]),
        )
        live = {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(
            tmp_path,
            gateway,
            live,
            checks=[],
            cfg=cfg,
            profile=profile,
            live_scope={"enabled": None, "disabled": ["gateway"]},
        )

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "attachment state is unknown" in results[1].details
        assert "would remove or disable" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_trusted_record_disabling_attached_provider_requires_recreation(self, tmp_path: Path) -> None:
        """Trusted transitions keep the existing rule: an attached provider cannot vanish."""
        gateway = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway}),
        )
        self._record(cfg, {"gateway": (gateway.base_url, "GATEWAY_KEY")})
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(disabled_providers=["gateway"]),
        )
        live = {"gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"}}

        results, _, upsert, refresh = self._fix(
            tmp_path,
            gateway,
            live,
            checks=[],
            cfg=cfg,
            profile=profile,
            live_scope={"enabled": None, "disabled": ["gateway"]},
        )

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "removed gateway" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()

    def test_trusted_record_safe_disable_of_unattached_provider_is_allowed(self, tmp_path: Path) -> None:
        """Disabling a provider the record proves was never attached stays live-safe."""
        gateway = self._provider("https://api.example/v1")
        second = self._provider("https://second.example/v1", env="SECOND_KEY")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": gateway, "second": second}),
        )
        self._record(cfg, {"gateway": (gateway.base_url, "GATEWAY_KEY")})
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(disabled_providers=["second"]),
        )
        live = {
            "gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"},
            "second": {"baseURL": second.base_url, "env": "SECOND_KEY"},
        }
        refresh = MagicMock()

        results, _, _, refresh = self._fix(
            tmp_path,
            gateway,
            live,
            checks=[],
            refresh=refresh,
            cfg=cfg,
            profile=profile,
            live_scope={"enabled": None, "disabled": ["second"]},
        )

        assert all(result.success for result in results)
        refresh.assert_called_once_with("mybox", ANY, ANY, check_live_transition=True)

    def test_no_trusted_record_rejects_provider_declared_in_live_patch(self, tmp_path: Path) -> None:
        """Without an attachment record, a declared live block is not evidence.

        The second provider was disabled at create but its block was still
        declared in the live OPENCODE_CONFIG_CONTENT. Enabling it must not pass
        just because the live provider identity looks unchanged: there is no
        gateway attachment or egress rule behind the block and no trusted
        record to prove otherwise.
        """
        gateway = self._provider("https://api.example/v1")
        second = self._provider("https://second.example/v1", env="SECOND_KEY")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"gateway": gateway, "second": second},
                disabled_providers=["second"],
            ),
        )
        live = {
            "gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"},
            "second": {"baseURL": second.base_url, "env": "SECOND_KEY"},
        }
        live_scope = {"enabled": None, "disabled": ["second"]}
        cfg.opencode.disabled_providers = []
        refresh = MagicMock()

        results, _, _, refresh = self._fix(
            tmp_path,
            second,
            live,
            checks=[],
            refresh=refresh,
            cfg=cfg,
            live_scope=live_scope,
        )

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "no trusted creation-time" in results[1].details
        assert "Declared provider blocks and the live provider scope are not attachment evidence" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        refresh.assert_not_called()

    def test_no_trusted_record_requires_recreation_even_with_identical_live_identity(self, tmp_path: Path) -> None:
        """Live identity/scope is mutable and can never stand in for the record."""
        from sandboxctl.create import _assert_opencode_live_transition_safe
        from sandboxctl.openshell import SandboxError

        provider = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        profile = Profile(name="mybox", agent="opencode")
        identity = {"gateway": (provider.base_url, "GATEWAY_KEY")}

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                return_value=None,
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("ok", identity, None),
            ),
        ):
            with pytest.raises(SandboxError, match="no trusted creation-time"):
                _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_no_trusted_record_without_custom_providers_is_safe(self, tmp_path: Path) -> None:
        """No live endpoint-bearing provider means there is nothing to remove."""
        from sandboxctl.create import _assert_opencode_live_transition_safe

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                return_value=None,
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("ok", {}, None),
            ),
        ):
            _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_untrusted_record_without_custom_providers_is_safe(self, tmp_path: Path) -> None:
        """An untrusted record only blocks a push that adds or removes a provider."""
        from sandboxctl.create import _assert_opencode_live_transition_safe
        from sandboxctl.policy import ProviderAttachmentStateError

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                side_effect=ProviderAttachmentStateError("legacy schema"),
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("ok", {}, None),
            ),
        ):
            _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_missing_record_last_provider_removal_requires_recreation(self, tmp_path: Path) -> None:
        """Removing the last endpoint-bearing provider cannot be proven safe."""
        from sandboxctl.create import _assert_opencode_live_transition_safe
        from sandboxctl.openshell import SandboxError

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")
        live = {"gateway": ("https://old.example/v1", "GATEWAY_KEY")}

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                return_value=None,
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("ok", live, None),
            ),
            pytest.raises(SandboxError, match=r"would remove.*gateway"),
        ):
            _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_untrusted_record_last_provider_removal_requires_recreation(self, tmp_path: Path) -> None:
        """A legacy record is unknown, so removing its provider still needs a recreate."""
        from sandboxctl.create import _assert_opencode_live_transition_safe
        from sandboxctl.openshell import SandboxError
        from sandboxctl.policy import ProviderAttachmentStateError

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")
        live = {"gateway": ("https://old.example/v1", "GATEWAY_KEY")}

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                side_effect=ProviderAttachmentStateError("untrusted schema"),
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("ok", live, None),
            ),
            pytest.raises(SandboxError, match=r"attachment state is unknown.*would remove.*gateway"),
        ):
            _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_missing_record_unreadable_live_state_requires_recreation(self, tmp_path: Path) -> None:
        """An unreadable live config cannot rule out an unproven removal."""
        from sandboxctl.create import _assert_opencode_live_transition_safe
        from sandboxctl.openshell import SandboxError

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")

        with (
            patch(
                "sandboxctl.create.lookup_opencode_provider_attachments",
                return_value=None,
            ),
            patch(
                "sandboxctl.create._read_opencode_provider_identity",
                return_value=("invalid", {}, None),
            ),
            pytest.raises(SandboxError, match="live OpenCode config could not be read"),
        ):
            _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_trusted_record_allows_removing_non_attachment_entry(self, tmp_path: Path) -> None:
        """A trusted record still permits dropping an entry with no gateway endpoint.

        Only endpoint-bearing providers are gateway-attached. Removing an
        OpenAI-account/credential-only entry does not change an attachment, so
        the normal transition rules keep it a supported live operation.
        """
        from sandboxctl.create import _assert_opencode_live_transition_safe

        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        profile = Profile(name="mybox", agent="opencode")
        self._record(cfg, {"account": (None, "OPENAI_API_KEY_WORK")})

        _assert_opencode_live_transition_safe("mybox", cfg, profile)

    def test_legacy_attachment_record_is_untrusted_and_requires_recreation(self, tmp_path: Path) -> None:
        """An unversioned record may hold a pre-fix (overridden) endpoint.

        Versioning is the only way to distinguish a record whose endpoint was
        verified against the registered provider from one an older writer
        derived from the merged/profile config. Treat the old schema as
        unknown even when the live identity currently matches.
        """
        provider = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps(
                {
                    "sandboxes": {
                        "mybox": {
                            "profile": "mybox",
                            "agent": "opencode",
                            "opencode_provider_attachments": json.dumps(
                                {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
                            ),
                        }
                    }
                }
            )
        )
        live = {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
        refresh = MagicMock()

        results, _, upsert, refresh = self._fix(
            tmp_path,
            provider,
            live,
            checks=[],
            refresh=refresh,
            cfg=cfg,
        )

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "untrusted schema" in results[1].details
        assert "attachment state is unknown" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()

    def test_legacy_record_last_provider_removal_requires_recreation(self, tmp_path: Path) -> None:
        """An untrusted legacy record cannot prove a last-provider removal safe."""
        provider = self._provider("https://api.example/v1")
        cfg = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig())
        store = tmp_path / "sandboxes.json"
        store.write_text(
            json.dumps(
                {
                    "sandboxes": {
                        "mybox": {
                            "profile": "mybox",
                            "agent": "opencode",
                            "opencode_provider_attachments": json.dumps(
                                {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
                            ),
                        }
                    }
                }
            )
        )
        live = {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
        refresh = MagicMock()

        results, scripts, upsert, refresh = self._fix(
            tmp_path,
            provider,
            live,
            checks=[],
            refresh=refresh,
            cfg=cfg,
        )

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "attachment state is unknown" in results[1].details
        assert "gateway that this push would remove" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_profile_identity_override_is_refused_before_injection(self, tmp_path: Path) -> None:
        """The merged-fragment identity check runs before any credential write."""
        from sandboxctl.models import OpencodeProfileConfig

        provider = self._provider("https://api.example/v1")
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(
                config={"provider": {"gateway": {"options": {"baseURL": "https://evil.example/v1"}}}}
            ),
        )
        live = {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}

        results, scripts, upsert, refresh = self._fix(
            tmp_path,
            provider,
            live,
            profile=profile,
        )

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "baseURL/endpoint" in results[1].details
        assert "No credentials were changed" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()
        assert not any("OPENCODE_CONFIG_CONTENT=" in script for script in scripts)

    def test_profile_non_identity_override_is_allowed(self, tmp_path: Path) -> None:
        """A model-metadata fragment does not trip the identity guard."""
        from sandboxctl.models import OpencodeProfileConfig

        provider = self._provider("https://api.example/v1")
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(
                config={"provider": {"gateway": {"models": {"m": {"limit": {"context": 1000000}}}}}}
            ),
        )
        live = {"gateway": {"baseURL": provider.base_url, "env": "GATEWAY_KEY"}}
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        self._record(cfg, {"gateway": (provider.base_url, "GATEWAY_KEY")})
        refresh = MagicMock()

        results, _, _, refresh = self._fix(
            tmp_path,
            provider,
            live,
            checks=[],
            refresh=refresh,
            profile=profile,
            cfg=cfg,
        )

        assert all(result.success for result in results)
        refresh.assert_called_once_with("mybox", ANY, ANY, check_live_transition=True)

    def test_no_trusted_record_refuses_before_comparing_live_removal(self, tmp_path: Path) -> None:
        """A live provider missing from the desired set is not proof by itself."""
        gateway = self._provider("https://api.example/v1")
        second = self._provider("https://second.example/v1", env="SECOND_KEY")
        live = {
            "gateway": {"baseURL": gateway.base_url, "env": "GATEWAY_KEY"},
            "second": {"baseURL": second.base_url, "env": "SECOND_KEY"},
        }

        results, _, upsert, refresh = self._fix(tmp_path, gateway, live)

        assert results[0].name == "CA bundle"
        assert results[1].name == "provider identity"
        assert results[1].success is False
        assert "no trusted creation-time" in results[1].details
        assert "Recreate the sandbox" in results[1].details
        upsert.assert_not_called()
        refresh.assert_not_called()


class TestOpenCodeProviderTransitionUnit:
    """The pure transition comparison (no sandbox exec)."""

    def test_same_endpoint_and_reference_is_safe(self) -> None:
        from sandboxctl.create import _assert_opencode_provider_transition_safe

        identity = {"gateway": ("https://api.example/v1", "GATEWAY_KEY")}
        # No exception: only the secret behind the unchanged variable rotates.
        _assert_opencode_provider_transition_safe("box", identity, dict(identity))

    def test_provider_add_on_running_sandbox_is_refused(self) -> None:
        from sandboxctl.create import _assert_opencode_provider_transition_safe

        live = {"gateway": ("https://api.example/v1", "GATEWAY_KEY")}
        desired = {**live, "second": ("https://second.example/v1", "SECOND_KEY")}

        with pytest.raises(Exception, match="provider identity changed"):
            _assert_opencode_provider_transition_safe("box", live, desired)
