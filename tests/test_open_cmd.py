"""Tests for open_cmd module."""

from __future__ import annotations

import base64
import re
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer

from sandboxctl.health import (
    ComputeState,
    ContainerState,
    GatewayApiState,
    GatewayState,
    HealthReport,
)
from sandboxctl.open_cmd import (
    _OPENCODE_SERVER_BACKOFF,
    _opencode_probe_script,
    _opencode_server_healthy,
    _OpenCodeProbe,
    _redact_server_log,
    missing_sandbox_guidance,
    open_sandbox,
)
from sandboxctl.openshell import ExecOutcome, SshAliasAmbiguityError, ssh_alias_ambiguity

# Assembled at runtime so secret scanners do not flag a literal test credential.
_TEST_SERVER_PASSWORD = "unit-" + "test-" + "only"


@pytest.fixture(autouse=True)
def _clear_herdr_runtime_switches(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ambient herdr runtime switches must not flip open-mode tests (#317).

    ``SANDBOXCTL_HERDR_ENABLED`` / ``SANDBOXCTL_NO_HERDR`` exported in the
    invoking shell would silently change which opens build a cockpit; the
    resolver reads them straight from the environment, so scrub both.
    """
    monkeypatch.delenv("SANDBOXCTL_NO_HERDR", raising=False)
    monkeypatch.delenv("SANDBOXCTL_HERDR_ENABLED", raising=False)


def _probe(status: int | None, *, authenticated: bool = False) -> _OpenCodeProbe:
    """Build a probe result for tests."""
    return _OpenCodeProbe(status=status, authenticated=authenticated)


class TestOpenSandboxHealth:
    def test_unhealthy_exits(self) -> None:
        report = MagicMock(healthy=False, details=["Container: stopped"], recovery_action="container_recovery_failed")
        config = MagicMock()

        with (
            pytest.raises((SystemExit, RuntimeError)),
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
        ):
            open_sandbox("mybox", config)

    def test_healthy_proceeds(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
        ):
            open_sandbox("mybox", config, mode="claude")


class TestOpenShellMode:
    def test_shell_calls_connect(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_connect.assert_called_once_with("mybox")


class TestOpenClaudeMode:
    def test_resumes_session_with_continue_flag(self) -> None:
        """Claude mode tries claude --continue first to resume an existing session."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude")

        mock_exec.assert_called_once_with("mybox", "cd /sandbox && claude --continue")

    def test_claude_mode_prints_deprecation_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Claude mode emits a deprecation notice before launching (legacy path)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude")

        mock_exec.assert_called_once_with("mybox", "cd /sandbox && claude --continue")
        out = capsys.readouterr().out
        assert "deprecated" in out.lower()
        assert "legacy" in out.lower()

    def test_falls_back_to_fresh_session_when_continue_fails(self) -> None:
        """When claude --continue returns non-zero, falls back to a fresh claude session."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        exec_results = iter([1, 0])

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", side_effect=exec_results) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude")

        assert mock_exec.call_count == 2
        first_cmd = mock_exec.call_args_list[0][0][1]
        second_cmd = mock_exec.call_args_list[1][0][1]
        assert "--continue" in first_cmd
        assert "--continue" not in second_cmd

    def test_new_session_skips_continue_flag(self) -> None:
        """new_session=True skips the claude --continue resume attempt (FR-005)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude", new_session=True)

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "claude" in cmd
        assert "--continue" not in cmd

    def test_uses_default_repo_when_set(self) -> None:
        """Claude mode cds into profile.sandbox.default_repo before launching."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = "my-project"

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude")

        cmd = mock_exec.call_args[0][1]
        assert "my-project" in cmd
        assert "--continue" in cmd


class TestOpenCodeMode:
    def test_vscode_not_found(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value=None),
        ):
            open_sandbox("mybox", config, mode="code")

    def test_vscode_with_workspace(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        assert mock_run.called
        args = mock_run.call_args[0][0]
        assert "--remote" in args

    def test_vscode_no_workspace(self) -> None:
        """No workspace file: use the validated alias directly, not OpenShell's editor path."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="no"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        mock_connect.assert_not_called()
        launch_args = mock_run.call_args[0][0]
        assert launch_args == [
            "/usr/bin/code",
            "--remote",
            "ssh-remote+openshell-mybox.default",
            "/sandbox",
        ]


class TestVSCodeNoWorkspaceSshOwnership:
    """No-workspace VS Code launch must not leave an unmarked managed SSH block."""

    def test_launch_uses_validated_alias_and_preserves_managed_marker(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        marked_block = (
            "Host openshell-mybox.default\n  # sandboxctl-managed-sandbox: mybox\n  HostName 127.0.0.1\n  Port 2222\n"
        )
        config_path.write_text(marked_block)
        report = MagicMock(healthy=True, details=[], recovery_action="none", ssh_alias_ambiguity=None)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="no"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            open_sandbox("mybox", config, mode="code")

        # The OpenShell editor path (which rewrites ssh_config unmarked) is skipped.
        mock_connect.assert_not_called()
        assert mock_run.call_args[0][0][2] == "ssh-remote+openshell-mybox.default"

        # Ownership is intact and a subsequent open still resolves the alias.
        assert config_path.read_text() == marked_block
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            assert ssh_alias_ambiguity("mybox") is None
        assert "ambiguous" not in capsys.readouterr().out

    def test_mismatched_unrelated_replacement_not_restamped_and_guides(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """An unmarked block mixing another Host must not be silently claimed."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        replaced = "Host openshell-mybox.default unrelated\n  HostName 10.0.0.9\n  Port 9999\n"
        config_path.write_text(replaced)

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            reason = ssh_alias_ambiguity("mybox")
        assert reason is not None
        assert "ambiguous" in reason
        # Detection is read-only; the block is not re-stamped or rewritten.
        assert config_path.read_text() == replaced
        assert "sandboxctl-managed-sandbox" not in config_path.read_text()

        report = MagicMock(healthy=True, details=[], recovery_action="none", ssh_alias_ambiguity=None)
        config = MagicMock()
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.open_cmd.resolve_ssh_host",
                side_effect=SshAliasAmbiguityError("mybox", reason),
            ),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="code")

        mock_connect.assert_not_called()
        mock_run.assert_not_called()
        assert config_path.read_text() == replaced
        out = capsys.readouterr().out
        assert "ambiguous" in out
        assert "sandboxctl-managed-sandbox" in out
        assert "explicit SSH alias of your own" in out


class TestClaudeContinueHardening:
    """Tests for Claude reconnect fallback when exec returns non-zero."""

    def test_reconnects_via_shell_when_both_exec_attempts_fail(self) -> None:
        """When both --continue and fresh session return non-zero, falls back to sandbox_connect."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=1),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="claude")

        mock_connect.assert_called_once_with("mybox")


class TestKeepaliveWiring:
    """Tests for ensure_ssh_keepalive() wiring into open_sandbox()."""

    def test_open_calls_ensure_keepalive_before_vscode(self) -> None:
        """open_sandbox calls ensure_ssh_keepalive before launching VS Code."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
        ):
            open_sandbox("mybox", config, mode="code")

        mock_keepalive.assert_called_once()

    def test_open_calls_ensure_keepalive_in_both_mode(self) -> None:
        """open_sandbox calls ensure_ssh_keepalive in both mode."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
        ):
            open_sandbox("mybox", config, mode="both")

        mock_keepalive.assert_called_once()

    def test_diagnose_still_runs_before_keepalive(self) -> None:
        """Diagnose with auto_recover=True runs before ensure_ssh_keepalive (layer 2 before layer 1)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        mock_calls: list[str] = []

        def track_diagnose(*args: object, **kwargs: object) -> MagicMock:
            mock_calls.append("diagnose")
            return report

        def track_keepalive() -> None:
            mock_calls.append("keepalive")

        with (
            patch("sandboxctl.open_cmd.diagnose", side_effect=track_diagnose),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", side_effect=track_keepalive),
        ):
            open_sandbox("mybox", config, mode="code")

        # Diagnose runs first (layer 2: container recovery), then keepalive (layer 1: SSH resilience)
        assert mock_calls == ["diagnose", "keepalive"]


class TestBothMode:
    """Mode 'both' (--code) opens VS Code AND runs OpenCode in current terminal."""

    def test_both_mode_opens_vscode_and_runs_opencode(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="both")

        # VS Code launched via subprocess
        vscode_calls = [c for c in mock_run.call_args_list if "--remote" in str(c)]
        assert len(vscode_calls) >= 1
        # OpenCode (not Claude) launched inline
        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode" in cmd
        assert "claude" not in cmd

    def test_both_mode_opencode_half_resumes_by_default(self) -> None:
        """Mode 'both' OpenCode half resumes via 'opencode -c' by default (data-model matrix)."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="both")

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode -c" in cmd

    def test_both_mode_opencode_half_honors_new_session(self) -> None:
        """Mode 'both' OpenCode half honors new_session=True with plain 'opencode'."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="both", new_session=True)

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode" in cmd
        assert "opencode -c" not in cmd

    def test_both_mode_pi_profile_launches_pi_not_opencode(self) -> None:
        """Mode 'both' on a pi profile launches VS Code + pi, not OpenCode (#247)."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="both")

        # VS Code launched via subprocess
        vscode_calls = [c for c in mock_run.call_args_list if "--remote" in str(c)]
        assert len(vscode_calls) >= 1
        # pi (not OpenCode) launched inline
        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "pi" in cmd
        assert "opencode" not in cmd

    def test_both_mode_pi_profile_resumes_by_default(self) -> None:
        """Mode 'both' pi half resumes via 'pi --continue' by default."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="both")

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "--continue" in cmd
        assert "PI_OFFLINE=1 PI_TELEMETRY=0 pi" in cmd


class TestShellQuoting:
    """default_repo is interpolated into `cd ... && agent` — must be shell-quoted."""

    def _run_mode(self, mode: str, default_repo: str) -> str:
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = default_repo
        if mode == "both":
            profile.agent = "pi"

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.open_cmd.subprocess.run"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode=mode)

        return mock_exec.call_args[0][1]

    def test_opencode_quotes_repo_with_space(self) -> None:
        cmd = self._run_mode("opencode", "my project")
        assert "cd '/sandbox/workspace/my project' && opencode -c" in cmd

    def test_pi_quotes_repo_with_metachar(self) -> None:
        cmd = self._run_mode("pi", "weird;rm -rf")
        assert "cd '/sandbox/workspace/weird;rm -rf' &&" in cmd
        assert "&& PI_OFFLINE=1 PI_TELEMETRY=0 pi" in cmd

    def test_claude_quotes_repo_with_space(self) -> None:
        cmd = self._run_mode("claude", "my project")
        assert "cd '/sandbox/workspace/my project' && claude --continue" in cmd

    def test_both_pi_quotes_repo_with_space(self) -> None:
        cmd = self._run_mode("both", "my project")
        assert (
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; "
            "cd '/sandbox/workspace/my project' && PI_OFFLINE=1 PI_TELEMETRY=0 pi" in cmd
        )

    def test_plain_repo_path_renders_unquoted(self) -> None:
        cmd = self._run_mode("opencode", "my-project")
        assert "cd /sandbox/workspace/my-project && opencode -c" in cmd


class TestExtensionInstallHook:
    """Tests for extension installation in open_sandbox() before GUI launch (Task 1 - Phase 20)."""

    def test_install_before_gui_launch(self) -> None:
        """install_extensions is called BEFORE workspace GUI subprocess.run."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.extensions.extensions_list = ["ms-python.python"]
        profile.extensions.local_only = []

        mock_calls: list[str] = []

        def track_install(*args: object, **kwargs: object) -> MagicMock:
            mock_calls.append("install")
            return MagicMock(installed=["ms-python.python"], skipped_invalid=[], failed=[])

        def track_launch(*args: object, **kwargs: object) -> int:
            mock_calls.append("launch")
            return 0

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.classify_remote_extensions", return_value=["ms-python.python"]),
            patch("sandboxctl.open_cmd.install_extensions", side_effect=track_install),
            patch("sandboxctl.open_cmd.subprocess.run", side_effect=track_launch),
        ):
            open_sandbox("mybox", config, mode="code")

        # Assert call order: install before launch
        assert mock_calls == ["install", "launch"]

    def test_empty_extensions_skips_install(self) -> None:
        """Empty extensions list does not call install_extensions, but GUI still launches."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.extensions.extensions_list = []
        profile.extensions.local_only = []

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.classify_remote_extensions", return_value=[]),
            patch("sandboxctl.open_cmd.install_extensions") as mock_install,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        # install_extensions NOT called
        mock_install.assert_not_called()
        # GUI launch still runs
        mock_run.assert_called_once()

    def test_profile_not_found_swallows_error(self) -> None:
        """Profile FileNotFoundError is swallowed and GUI launch still runs."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.install_extensions") as mock_install,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        # install_extensions NOT called
        mock_install.assert_not_called()
        # GUI launch still runs
        mock_run.assert_called_once()

    def test_install_failures_do_not_raise(self) -> None:
        """install_extensions report with failed list does not raise, GUI launch proceeds."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.extensions.extensions_list = ["ms-python.python", "bad.extension"]
        profile.extensions.local_only = []

        install_report = MagicMock(
            installed=["ms-python.python"],
            skipped_invalid=[],
            failed=[("bad.extension", "Not found")],
        )

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.classify_remote_extensions", return_value=["ms-python.python", "bad.extension"]),
            patch("sandboxctl.open_cmd.install_extensions", return_value=install_report),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        # GUI launch still runs even with failures
        mock_run.assert_called_once()

    def test_install_hook_calls_classify_remote(self) -> None:
        """Install hook calls classify_remote_extensions with profile.extensions."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.extensions.extensions_list = ["ms-python.python"]
        profile.extensions.local_only = []

        install_report = MagicMock(installed=[], skipped_invalid=[], failed=[])
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.classify_remote_extensions") as mock_classify,
            patch("sandboxctl.open_cmd.install_extensions", return_value=install_report),
            patch("sandboxctl.open_cmd.subprocess.run"),
        ):
            mock_classify.return_value = []
            open_sandbox("mybox", config, mode="code")

        # classify_remote_extensions called with profile.extensions
        mock_classify.assert_called_once_with(profile.extensions)


class TestOpenOpenCodeMode:
    def test_launches_opencode_interactive(self) -> None:
        """opencode mode calls sandbox_exec_interactive with 'opencode' command."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="opencode")

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode" in cmd
        assert "claude" not in cmd

    def test_uses_default_repo_when_set(self) -> None:
        """opencode mode cds into profile.sandbox.default_repo before launching."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = "my-project"

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="opencode")

        cmd = mock_exec.call_args[0][1]
        assert "/sandbox/workspace/my-project" in cmd
        assert "opencode" in cmd

    def test_falls_back_to_shell_on_failure(self) -> None:
        """opencode mode falls back to sandbox_connect when exec returns non-zero."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=1),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="opencode")

        mock_connect.assert_called_once_with("mybox")

    def test_default_mode_is_opencode(self) -> None:
        """Calling open_sandbox with no mode argument defaults to opencode."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)  # no mode arg

        cmd = mock_exec.call_args[0][1]
        assert "opencode" in cmd

    def test_default_resumes_with_continue_flag(self) -> None:
        """opencode mode resumes the most recent session via 'opencode -c' (FR-001)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="opencode")

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode -c" in cmd

    def test_falls_back_to_fresh_when_continue_fails(self) -> None:
        """When 'opencode -c' returns non-zero (no prior session), a fresh session starts (FR-003)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        exec_results = iter([1, 0])

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", side_effect=exec_results) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="opencode")

        assert mock_exec.call_count == 2
        first_cmd = mock_exec.call_args_list[0][0][1]
        second_cmd = mock_exec.call_args_list[1][0][1]
        assert "opencode -c" in first_cmd
        assert "opencode -c" not in second_cmd
        assert "opencode" in second_cmd

    def test_new_session_skips_continue_flag(self) -> None:
        """new_session=True launches plain 'opencode' with no continue flag (FR-002)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="opencode", new_session=True)

        mock_exec.assert_called_once()
        cmd = mock_exec.call_args[0][1]
        assert "opencode" in cmd
        assert "opencode -c" not in cmd

    def test_new_session_falls_back_to_shell_on_failure(self) -> None:
        """new_session=True still falls back to sandbox_connect when exec fails (FR-006)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=1),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="opencode", new_session=True)

        mock_connect.assert_called_once_with("mybox")

    def test_shell_mode_ignores_new_session(self) -> None:
        """new_session=True with shell mode is a no-op: shell opens normally (FR-004)."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive") as mock_exec,
        ):
            open_sandbox("mybox", config, mode="shell", new_session=True)

        mock_connect.assert_called_once_with("mybox")
        mock_exec.assert_not_called()


class TestOpenCodeServerMode:
    """--opencode-server: readiness, idempotency, port fallback, tunnel errors.

    All sandbox exec / ssh is mocked; no live sandbox is touched. The tunnel
    is established with subprocess.run (captured), the health probe runs
    inside the sandbox via sandbox_exec_pipe_result.
    """

    def test_starts_server_and_port_forward(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Cold start: serve launched, readiness polled, tunnel established."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", side_effect=[_probe(None), _probe(200)]),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe") as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            patch("sandboxctl.open_cmd.time.sleep"),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        # Sandbox exec contains opencode serve
        serve_scripts = [c.args[1] for c in pipe_mock.call_args_list if "opencode serve" in c.args[1]]
        assert serve_scripts, "expected an `opencode serve` launch"
        assert "--hostname 0.0.0.0" in serve_scripts[0]

        # SSH port-forward established with ExitOnForwardFailure
        run_mock.assert_called_once()
        ssh_cmd = run_mock.call_args.args[0]
        assert ssh_cmd[0] == "ssh"
        assert "-fNL" in ssh_cmd
        assert "ExitOnForwardFailure=yes" in ssh_cmd
        assert "localhost:4096:localhost:4096" in ssh_cmd
        assert ssh_cmd[-1] == "openshell-mybox"

        out = capsys.readouterr().out
        assert "OpenCode server ready at http://localhost:4096" in out
        assert "opencode --server http://localhost:4096" in out
        # A successful launch leaves the server and tunnel running.
        assert not any("kill " in c.args[1] for c in pipe_mock.call_args_list)

    def test_not_ready_fails_with_log_tail(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Server never answers /api/info → polls, prints log tail, exits non-zero."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        def fake_pipe(name: str, script: str) -> str:
            if "tail" in script:
                return "FATAL: cannot bind port 4096"
            return ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(None)),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=fake_pipe),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            patch("sandboxctl.open_cmd.time.sleep") as mock_sleep,
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        # Polling happened with backoff, then gave up
        assert mock_sleep.call_count >= len(_OPENCODE_SERVER_BACKOFF)
        # No tunnel was established for a dead server
        run_mock.assert_not_called()
        out = capsys.readouterr().out
        assert "did not become ready" in out
        assert "cannot bind port 4096" in out

    def test_already_healthy_skips_second_serve(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Server already answers /api/info → no second serve, tunnel ensured."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe") as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        # No `opencode serve` launch, but the tunnel was still ensured
        assert all("opencode serve" not in c.args[1] for c in pipe_mock.call_args_list)
        run_mock.assert_called_once()
        out = capsys.readouterr().out
        assert "already running" in out

    def test_host_port_busy_picks_next_port(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Host port 4096 in use → next free local port; printed URL matches."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        blocker.bind(("127.0.0.1", 4096))
        blocker.listen(1)
        try:
            with (
                patch("sandboxctl.open_cmd.diagnose", return_value=report),
                patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
                patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
                patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
                patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
                patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            ):
                open_sandbox("mybox", config, mode="opencode-server")
        finally:
            blocker.close()

        ssh_cmd = run_mock.call_args.args[0]
        assert "localhost:4097:localhost:4096" in ssh_cmd
        out = capsys.readouterr().out
        assert "http://localhost:4097" in out
        assert "http://localhost:4096" not in out

    def test_tunnel_failure_surfaces_stderr(self, capsys: pytest.CaptureFixture[str]) -> None:
        """ssh -fNL failure → stderr surfaced with command context, non-zero exit."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=255, stderr="bind: Address already in use", stdout=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "SSH port-forward failed" in out
        assert "Address already in use" in out
        assert "ssh" in out

    def test_version_hint_v1(self, capsys: pytest.CaptureFixture[str]) -> None:
        """opencode v1 → `opencode attach <url>`."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=1),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "opencode attach http://localhost:4096" in out
        assert "--server" not in out

    def test_version_hint_v2(self, capsys: pytest.CaptureFixture[str]) -> None:
        """opencode v2 → `opencode --server <url>`."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "opencode --server http://localhost:4096" in out
        assert "attach" not in out

    def test_version_hint_unknown_prints_both(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Version detection failure → both connect commands, no assumption."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=None),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "opencode attach http://localhost:4096" in out
        assert "opencode --server http://localhost:4096" in out

    def test_password_staged_not_echoed(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """OPENCODE_SERVER_PASSWORD set → staged via upsert_bashrc_export, never echoed."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))
        secret = "s3cret-hunter2"

        def fake_pipe(name: str, script: str) -> str:
            assert secret not in script, "password must not appear in any sandbox exec script"
            return "opencode 2.3.2"

        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", secret)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None, authenticated=True), _probe(200, authenticated=True)],
            ),
            patch("sandboxctl.open_cmd.upsert_bashrc_export") as mock_upsert,
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=fake_pipe),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            patch("sandboxctl.open_cmd.time.sleep"),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        mock_upsert.assert_called_once_with("mybox", "OPENCODE_SERVER_PASSWORD", secret)
        out = capsys.readouterr().out
        assert secret not in out
        assert "OPENCODE_SERVER_PASSWORD" in out  # staged notice (name only)


class TestOpenCodeServerReadiness:
    """Readiness requires a usable 2xx; 401/403 is only a liveness signal."""

    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            (200, True),
            (204, True),
            (401, False),  # auth challenge proves liveness, never usability
            (403, False),
            (404, False),
            (500, False),
        ],
    )
    def test_unauthenticated_http_status_readiness(
        self, status: int, expected: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without a password, only 2xx is ready; 401/403 is not success."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        with patch(
            "sandboxctl.open_cmd.osh.sandbox_exec_pipe_result",
            return_value=ExecOutcome(exit_code=0, stdout=f"{status}", stderr=""),
        ):
            assert _opencode_server_healthy("mybox") is expected

    @pytest.mark.parametrize(
        ("status", "expected"),
        [(200, True), (204, True), (401, False), (403, False), (404, False), (500, False)],
    )
    def test_authenticated_http_status_readiness(
        self, status: int, expected: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """With a password, the authenticated probe still requires a 2xx."""
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", _TEST_SERVER_PASSWORD)
        with patch(
            "sandboxctl.open_cmd.osh.sandbox_exec_pipe_result",
            return_value=ExecOutcome(exit_code=0, stdout=f"{status}", stderr=""),
        ):
            assert _opencode_server_healthy("mybox") is expected

    @pytest.mark.parametrize(
        ("status", "authenticated", "ready", "listening", "auth_required", "auth_failed"),
        [
            (200, False, True, True, False, False),
            (200, True, True, True, False, False),
            (401, False, False, True, True, False),
            (403, False, False, True, True, False),
            (401, True, False, True, False, True),
            (403, True, False, True, False, True),
            (404, False, False, False, False, False),
            (500, True, False, False, False, False),
            (None, False, False, False, False, False),
        ],
    )
    def test_probe_classification(
        self,
        status: int | None,
        authenticated: bool,
        ready: bool,
        listening: bool,
        auth_required: bool,
        auth_failed: bool,
    ) -> None:
        """401/403 is classified as a listening/auth problem, never as ready."""
        probe = _OpenCodeProbe(status=status, authenticated=authenticated)
        assert probe.ready is ready
        assert probe.listening is listening
        assert probe.auth_required is auth_required
        assert probe.auth_failed is auth_failed

    @pytest.mark.parametrize("exit_code", [7, 28])  # refused, timed out
    def test_connection_failure_is_not_ready(self, exit_code: int, monkeypatch: pytest.MonkeyPatch) -> None:
        """curl connection errors/timeouts (non-zero exit, 000) are failures."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        with patch(
            "sandboxctl.open_cmd.osh.sandbox_exec_pipe_result",
            return_value=ExecOutcome(exit_code=exit_code, stdout="000", stderr="curl: (7) refused"),
        ):
            assert _opencode_server_healthy("mybox") is False

    def test_probe_uses_http_status_code(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The probe captures %{http_code} and does not treat 401 as ready."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        result = MagicMock(return_value=ExecOutcome(exit_code=0, stdout="401", stderr=""))
        with patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe_result", result):
            assert _opencode_server_healthy("mybox") is False

        script = result.call_args.args[1]
        assert "%{http_code}" in script
        assert "--max-time 5" in script
        assert "-sf" not in script
        assert "-u " not in script

    def test_password_configured_probe_sends_auth(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Configured password → probe sends the CALLER credential via stdin,
        never from the sandbox's cached .bashrc, and never in the script/output."""
        secret = "s3cret-hunter2"
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", secret)
        result = MagicMock(return_value=ExecOutcome(exit_code=0, stdout="200", stderr=""))
        with patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe_result", result):
            assert _opencode_server_healthy("mybox") is True

        script = result.call_args.args[1]
        assert ' -u "opencode:$OPENCODE_SERVER_PASSWORD"' in script
        assert "IFS= read -r OPENCODE_SERVER_PASSWORD" in script
        assert ". /sandbox/.bashrc" not in script
        assert result.call_args.kwargs["stdin_data"] == f"{secret}\n"
        assert secret not in script
        assert secret not in capsys.readouterr().out

    def test_password_configured_probe_uses_host_credential_over_sandbox_cache(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sandbox .bashrc password must not decide readiness for this caller."""
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", "caller-credential")
        result = MagicMock(return_value=ExecOutcome(exit_code=0, stdout="401", stderr=""))
        with patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe_result", result):
            assert _opencode_server_healthy("mybox") is False

        assert result.call_args.kwargs["stdin_data"] == "caller-credential\n"
        assert "caller-credential" not in result.call_args.args[1]

    def test_probe_script_matches_and_rejects_real_basic_auth(self) -> None:
        """Exercise the generated probe script against a real HTTP endpoint:
        matching caller credential → 200, mismatched credential → 401, and the
        secret never appears in the script or process output."""
        expected = "server-side-password"
        encoded = base64.b64encode(f"opencode:{expected}".encode()).decode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 — stdlib callback name
                if self.path == "/api/info" and self.headers.get("Authorization") == f"Basic {encoded}":
                    self.send_response(200)
                else:
                    self.send_response(401)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002, ANN401
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/api/info"
        try:
            for credential, expected_status in ((expected, "200"), ("wrong-password", "401")):
                script, stdin_data = _opencode_probe_script(url, credential)
                result = subprocess.run(  # noqa: S603
                    ["bash", "-c", script],
                    input=stdin_data,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert result.returncode == 0
                assert result.stdout.strip() == expected_status
                assert credential not in script
                assert credential not in result.stdout
                assert credential not in result.stderr
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_redact_server_log(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Bearer headers and token/password pairs are scrubbed from log tails."""
        raw = (
            "Authorization: Bearer abc.def.ghi\n"
            '{"access_token": "tok-123", "refresh_token": "ref-456", "password": "hunter2"}\n'
            '{"private_key": "-----BEGIN PRIVATE KEY-----\\nsecretbody\\n-----END PRIVATE KEY-----"}\n'
            '{"password": "quoted password with spaces"}\n'
            "OPENCODE_SERVER_PASSWORD=env-secret\n"
            'OPENCODE_SERVER_PASSWORD="env secret with spaces"\n'
            "server password Generated-Pass_123\n"
            "OPTIONS --password cli-secret\n"
        )
        redacted = _redact_server_log(raw)

        for secret in (
            "abc.def.ghi",
            "tok-123",
            "ref-456",
            "hunter2",
            "secretbody",
            "BEGIN PRIVATE KEY",
            "quoted password with spaces",
            "env-secret",
            "env secret with spaces",
            "Generated-Pass_123",
            "cli-secret",
        ):
            assert secret not in redacted
        assert "Authorization: Bearer [REDACTED]" in redacted
        assert "server password [REDACTED]" in redacted
        assert redacted.count("[REDACTED]") >= 7
        assert capsys.readouterr().out == ""

    def test_not_ready_stops_started_server_and_redacts(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Readiness failure kills the daemon this launch started and the log
        tail is redacted — the generated/configured password never prints."""
        secret = "s3cret-hunter2"
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", secret)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        def fake_pipe(name: str, script: str) -> str:
            if "tail" in script:
                return (
                    "server listening on 4096\n"
                    "server password Generated-Pass_123\n"
                    '  {"access_token": "tok-abc"}\n'
                    f"OPENCODE_SERVER_PASSWORD={secret}\n"
                    "FATAL: auth handshake failed\n"
                )
            if "nohup opencode serve" in script:
                return "4242"
            return ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(None, authenticated=True)),
            patch("sandboxctl.open_cmd.upsert_bashrc_export"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=fake_pipe) as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            patch("sandboxctl.open_cmd.time.sleep"),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert any("kill 4242" in s for s in scripts), "started server must be stopped by PID"
        assert not any("pkill -f" in s for s in scripts), "known PID should be used, not a pattern kill"
        run_mock.assert_not_called()  # no tunnel for a dead server

        out = capsys.readouterr().out
        assert secret not in out
        assert "tok-abc" not in out
        assert "Generated-Pass_123" not in out
        assert "FATAL: auth handshake failed" in out  # useful diagnostics survive
        assert "[REDACTED]" in out

    def test_tunnel_failure_stops_started_server(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A tunnel failure after a cold start also stops the server we started."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=255, stderr="bind failed", stdout=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", side_effect=[_probe(None), _probe(200)]),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe") as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
            patch("sandboxctl.open_cmd.time.sleep"),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list if c.args]
        launch_script = next(s for s in scripts if "nohup opencode serve" in s)
        launch_id = re.search(r"printf '%s %s\\n' ([^ ]+) ", launch_script)
        assert launch_id is not None
        # The acknowledgement never returned a PID, so cleanup reconciles via
        # the per-launch identity in the PID file (never a broad pkill).
        assert any(".opencode-server.pid" in s and launch_id.group(1) in s and "kill" in s for s in scripts)
        # The failed forward is cleaned up too.
        assert any("pkill" in c.args[0] for c in run_mock.call_args_list)
        assert "SSH port-forward failed" in capsys.readouterr().out


class TestOpenCodeServerLifecycleCleanup:
    """Auth failures and exceptions must never claim success or leak processes."""

    @staticmethod
    def _server_pipe(pid: str = "4242") -> object:
        def fake_pipe(name: str, script: str) -> str:
            if "nohup opencode serve" in script:
                return pid
            return ""

        return fake_pipe

    def test_no_password_auth_challenge_fails_early_and_stops_server(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No password + 401 → actionable early failure, no success banner,
        and the server this launch started is stopped."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None), _probe(401)],
            ),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()) as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert any("kill 4242" in script for script in scripts), "started server must be cleaned up"
        out = capsys.readouterr().out
        assert "requires authentication" in out
        assert "listening" in out
        assert "OPENCODE_SERVER_PASSWORD" in out
        assert "ready at" not in out
        run_mock.assert_not_called()  # no tunnel for an unusable server

    def test_existing_server_requiring_auth_fails_without_relaunch(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An already-listening server that rejects us is not relaunched,
        not reported ready, and not killed (this launch did not start it)."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(401)),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe") as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert not any("opencode serve" in script for script in scripts), "no duplicate server"
        assert not any("kill " in script for script in scripts), "existing server is not ours to kill"
        out = capsys.readouterr().out
        assert "requires authentication" in out
        assert "ready at" not in out
        run_mock.assert_not_called()

    def test_existing_server_rejecting_configured_password_fails_without_relaunch(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An existing server rejecting the configured password fails, no relaunch."""
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", _TEST_SERVER_PASSWORD)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                return_value=_probe(401, authenticated=True),
            ),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe") as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert not any("opencode serve" in script for script in scripts)
        out = capsys.readouterr().out
        assert "rejected authentication" in out
        assert "ready at" not in out
        run_mock.assert_not_called()

    def test_password_configured_200_is_ready(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Configured password + authenticated 200 → ready, server left running."""
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", _TEST_SERVER_PASSWORD)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None, authenticated=True), _probe(200, authenticated=True)],
            ),
            patch("sandboxctl.open_cmd.upsert_bashrc_export"),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd._pick_host_port", return_value=4096),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()) as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "OpenCode server ready at http://localhost:4096" in out
        assert "ready at" in out
        assert not any("kill 4242" in c.args[1] for c in pipe_mock.call_args_list)
        run_mock.assert_called_once()

    def test_password_configured_401_fails_and_stops_server(
        self, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Configured password + rejected auth → failure, no success banner, cleanup."""
        monkeypatch.setenv("OPENCODE_SERVER_PASSWORD", _TEST_SERVER_PASSWORD)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None, authenticated=True), _probe(401, authenticated=True)],
            ),
            patch("sandboxctl.open_cmd.upsert_bashrc_export"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()) as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(typer.Exit):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert any("kill 4242" in script for script in scripts)
        out = capsys.readouterr().out
        assert "rejected authentication" in out
        assert "OPENCODE_SERVER_PASSWORD" in out
        assert "ready at" not in out
        run_mock.assert_not_called()

    def test_readiness_exception_stops_started_server(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A readiness exception must not leave the launched server running."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None), RuntimeError("probe exploded")],
            ),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()) as pipe_mock,
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(RuntimeError, match="probe exploded"):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert any("kill 4242" in script for script in scripts), "finally must clean up on exception"
        run_mock.assert_not_called()

    def test_tunnel_exception_stops_server_and_tunnel(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A tunnel exception (not just typer.Exit) also triggers cleanup."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None), _probe(200)],
            ),
            patch("sandboxctl.open_cmd._pick_host_port", return_value=4096),
            patch("sandboxctl.open_cmd._establish_tunnel", side_effect=RuntimeError("ssh exploded")),
            patch("sandboxctl.open_cmd._terminate_tunnel") as terminate_mock,
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()) as pipe_mock,
        ):
            with pytest.raises(RuntimeError, match="ssh exploded"):
                open_sandbox("mybox", config, mode="opencode-server")

        scripts = [c.args[1] for c in pipe_mock.call_args_list]
        assert any("kill 4242" in script for script in scripts)
        terminate_mock.assert_called_once_with(4096, 4096)

    def test_launch_ack_failure_cleans_up_by_launch_identity(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The remote launch may run even when its acknowledgement is lost:
        cleanup must consult the per-launch PID file and stop that server."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock()
        scripts: list[str] = []

        def fake_pipe(name: str, script: str) -> str:
            scripts.append(script)
            if "nohup opencode serve" in script:
                raise RuntimeError("launch acknowledgement lost")
            return ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(None)),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=fake_pipe),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            with pytest.raises(RuntimeError, match="launch acknowledgement lost"):
                open_sandbox("mybox", config, mode="opencode-server")

        launch_script = next(s for s in scripts if "nohup opencode serve" in s)
        launch_id = re.search(r"printf '%s %s\\n' ([^ ]+) ", launch_script)
        assert launch_id is not None
        assert any(".opencode-server.pid" in s and launch_id.group(1) in s and "kill" in s for s in scripts), (
            "cleanup must target the launched server by its per-launch identity"
        )
        assert not any("pkill -f" in s for s in scripts), "no broad pattern kill when identity is known"
        run_mock.assert_not_called()

    def test_success_does_not_clean_up(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The finally block only cleans up failure paths, never a success."""
        monkeypatch.delenv("OPENCODE_SERVER_PASSWORD", raising=False)
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch(
                "sandboxctl.open_cmd._probe_opencode_server",
                side_effect=[_probe(None), _probe(200)],
            ),
            patch("sandboxctl.open_cmd._pick_host_port", return_value=4096),
            patch("sandboxctl.open_cmd._establish_tunnel"),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd._stop_opencode_server") as stop_mock,
            patch("sandboxctl.open_cmd._terminate_tunnel") as terminate_mock,
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", side_effect=self._server_pipe()),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        stop_mock.assert_not_called()
        terminate_mock.assert_not_called()


class TestSshSelfHealAfterDiagnose:
    """An SSH-only health failure is repaired before being treated as fatal."""

    @staticmethod
    def _ssh_unreachable_report() -> HealthReport:
        return HealthReport(
            sandbox_name="mybox",
            container_state=ContainerState.RUNNING,
            compute_state=ComputeState.RUNNING,
            gateway_state=GatewayState.RUNNING,
            gateway_api_state=GatewayApiState.RUNNING,
            ssh_reachable=False,
            recovery_action="none",
            details=["SSH: unreachable"],
        )

    def test_resync_repairs_alias_before_launch(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = self._ssh_unreachable_report()
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_update,
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_update.assert_called_once_with("mybox")
        assert mock_keepalive.called
        mock_connect.assert_called_once_with("mybox")
        out = capsys.readouterr().out
        assert "re-syncing local SSH config" in out
        assert "SSH alias repaired after re-sync" in out
        assert "not healthy" not in out

    def test_unreachable_after_resync_still_fails(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = self._ssh_unreachable_report()
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_update,
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value=None),
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_update.assert_called_once_with("mybox")
        mock_keepalive.assert_called_once()
        out = capsys.readouterr().out
        assert "SSH alias is still unreachable after re-sync" in out
        assert "not healthy: none" in out

    def test_non_ssh_failure_does_not_resync(self) -> None:
        report = MagicMock(
            healthy=False,
            details=["Container: stopped"],
            recovery_action="container_recovery_failed",
            container_state=ContainerState.STOPPED,
            compute_state=ComputeState.RUNNING,
            gateway_state=GatewayState.RUNNING,
            gateway_api_state=GatewayApiState.RUNNING,
            ssh_reachable=False,
            wedge_recovery_failed=False,
        )
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_update,
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_update.assert_not_called()
        mock_keepalive.assert_not_called()

    def test_wedge_failure_is_not_eligible_for_ssh_repair(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A failed Starting-phase wedge recovery stays fatal: an alias re-sync
        must not be attempted (the supervisor is still disconnected)."""
        report = self._ssh_unreachable_report()
        report.recovery_action = "starting_wedge_recovery_failed"
        report.details = ["Starting-phase wedge recovery failed; the supervisor is still disconnected."]
        report.wedge_recovery_failed = True
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_update,
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_update.assert_not_called()
        mock_connect.assert_not_called()
        out = capsys.readouterr().out
        assert "starting_wedge_recovery_failed" in out
        assert "not healthy" in out

    def test_successful_resync_does_not_bypass_wedge_failure(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Even if an SSH re-sync succeeds, health is re-evaluated afterwards:
        an independent wedge failure still blocks open."""
        report = self._ssh_unreachable_report()
        report.recovery_action = "starting_wedge_recovery_failed"
        report.details = ["Starting-phase wedge recovery failed; the supervisor is still disconnected."]
        report.wedge_recovery_failed = True
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            # Force the repair path to run so this test covers the post-resync
            # health gate itself, not only eligibility.
            patch("sandboxctl.open_cmd._ssh_only_unreachable", return_value=True),
            patch("sandboxctl.open_cmd._resync_ssh_alias", return_value=True),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_connect.assert_not_called()
        out = capsys.readouterr().out
        assert "SSH alias repaired after re-sync" in out
        assert "starting_wedge_recovery_failed" in out
        assert "not healthy" in out

    def test_resync_keepalive_failure_does_not_block_repair(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Keepalive is best-effort once the alias itself resolves."""
        report = self._ssh_unreachable_report()
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config"),
            patch(
                "sandboxctl.open_cmd.osh.ensure_ssh_keepalive",
                side_effect=[OSError("readonly"), None],
            ),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_connect.assert_called_once_with("mybox")
        out = capsys.readouterr().out
        assert "SSH keepalive update failed" in out
        assert "SSH alias repaired after re-sync" in out

    def test_resync_failure_still_fails(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = self._ssh_unreachable_report()
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config", side_effect=OSError("readonly")),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive") as mock_keepalive,
            patch("sandboxctl.open_cmd.resolve_ssh_host"),
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_keepalive.assert_not_called()
        out = capsys.readouterr().out
        assert "SSH config re-sync for sandbox 'mybox' failed: readonly" in out
        assert "SSH alias is still unreachable after re-sync" in out

    def test_resync_ambiguity_is_fatal_and_does_not_connect(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A race where ambiguity appears after diagnose must still block connect."""
        report = self._ssh_unreachable_report()
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch(
                "sandboxctl.open_cmd.osh.update_local_ssh_config",
                side_effect=SshAliasAmbiguityError("mybox", "alias(es) openshell-mybox.default are ambiguous"),
            ),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="shell")

        mock_connect.assert_not_called()
        out = capsys.readouterr().out
        assert "ambiguous" in out


class TestSshHostResync:
    """Missing/stale SSH alias: one re-sync attempt, then an actionable warning."""

    def test_missing_alias_resyncs_once_then_warns(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Unresolved alias triggers exactly one re-sync, then a warning with
        actionable guidance before falling back to openshell-<name>."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value=None),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_resync,
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        # Exactly one idempotent re-sync attempt
        mock_resync.assert_called_once_with("mybox")

        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "openshell sandbox ssh-config mybox" in out
        assert "~/.config/openshell/ssh_config" in out
        assert "sandboxctl doctor mybox" in out

        # Fallback alias is used for the VS Code launch
        launch_args = mock_run.call_args[0][0]
        assert "ssh-remote+openshell-mybox" in launch_args[2]

    def test_resync_success_skips_warning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Alias resolving after the re-sync proceeds without a warning."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch(
                "sandboxctl.open_cmd.resolve_ssh_host",
                side_effect=[None, "openshell-mybox.default"],
            ),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_resync,
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        mock_resync.assert_called_once_with("mybox")
        assert "WARNING" not in capsys.readouterr().out
        launch_args = mock_run.call_args[0][0]
        assert "ssh-remote+openshell-mybox.default" in launch_args[2]

    def test_resolved_alias_skips_resync(self, capsys: pytest.CaptureFixture[str]) -> None:
        """An alias resolving on the first probe never triggers a re-sync."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox"),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_resync,
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="yes"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.subprocess.run"),
        ):
            open_sandbox("mybox", config, mode="code")

        mock_resync.assert_not_called()
        assert "WARNING" not in capsys.readouterr().out

    def test_opencode_server_missing_alias_warns(self, capsys: pytest.CaptureFixture[str]) -> None:
        """opencode-server mode prints the same actionable warning and uses
        the fallback alias for the SSH port-forward."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        run_mock = MagicMock(return_value=MagicMock(returncode=0, stderr=""))

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value=None),
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config"),
            patch("sandboxctl.open_cmd._probe_opencode_server", return_value=_probe(200)),
            patch("sandboxctl.open_cmd._opencode_major_version", return_value=2),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe"),
            patch("sandboxctl.open_cmd.subprocess.run", run_mock),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "openshell sandbox ssh-config mybox" in out
        assert "sandboxctl doctor mybox" in out
        ssh_cmd = run_mock.call_args.args[0]
        assert ssh_cmd[-1] == "openshell-mybox"


class TestAmbiguousSshAlias:
    """An ambiguous managed alias must block launch, never use the old alias."""

    def test_diagnose_ambiguity_is_fatal_and_skips_vscode(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(
            healthy=False,
            details=["SSH: ambiguous"],
            recovery_action="none",
            ssh_alias_ambiguity=(
                "SSH alias for sandbox 'mybox' is ambiguous: alias(es) openshell-mybox.default are ambiguous."
            ),
        )
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.osh.update_local_ssh_config") as mock_update,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="code")

        mock_run.assert_not_called()
        mock_connect.assert_not_called()
        mock_update.assert_not_called()
        out = capsys.readouterr().out
        assert "ambiguous" in out
        assert "not healthy: ssh_alias_ambiguous" in out

    def test_resolve_ambiguity_is_fatal_and_skips_vscode(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Even a healthy report cannot fall back to an alias that resolve rejects."""
        report = MagicMock(healthy=True, details=[], recovery_action="none", ssh_alias_ambiguity=None)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.open_cmd.resolve_ssh_host",
                side_effect=SshAliasAmbiguityError("mybox", "alias(es) openshell-mybox.default are ambiguous"),
            ),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="code")

        mock_run.assert_not_called()
        out = capsys.readouterr().out
        assert "ambiguous" in out

    def test_resolve_ambiguity_skips_opencode_server_tunnel(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(healthy=True, details=[], recovery_action="none", ssh_alias_ambiguity=None)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch(
                "sandboxctl.open_cmd.resolve_ssh_host",
                side_effect=SshAliasAmbiguityError("mybox", "alias(es) openshell-mybox.default are ambiguous"),
            ),
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
            pytest.raises(typer.Exit),
        ):
            open_sandbox("mybox", config, mode="opencode-server")

        mock_run.assert_not_called()
        assert "ambiguous" in capsys.readouterr().out

    def test_non_ambiguous_alias_launches_normally(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(healthy=True, details=[], recovery_action="none", ssh_alias_ambiguity=None)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.osh.ensure_ssh_keepalive"),
            patch("sandboxctl.open_cmd.resolve_ssh_host", return_value="openshell-mybox.default"),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="no"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
            patch("sandboxctl.open_cmd.subprocess.run") as mock_run,
        ):
            open_sandbox("mybox", config, mode="code")

        mock_connect.assert_not_called()
        assert "ssh-remote+openshell-mybox.default" in mock_run.call_args[0][0]
        assert "ambiguous" not in capsys.readouterr().out


class TestMissingSandboxGuidance:
    """#236: distinguish an unknown sandbox name from a known-but-deleted one."""

    def test_unknown_name_says_unknown_with_list_and_create_hints(self) -> None:
        config = MagicMock()
        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value=None),
            patch("sandboxctl.gateways.lookup_gateway_association", return_value=None),
            patch("sandboxctl.open_cmd.osh.sandbox_list", return_value=[{"name": "other", "phase": "Running"}]),
            patch("sandboxctl.profile.list_profiles", return_value=["alpha"]),
        ):
            lines = missing_sandbox_guidance("mybox", config)

        joined = "\n".join(lines)
        assert "unknown" in joined
        assert "sandboxctl list" in joined
        assert "sandboxctl create --profile <profile> --name mybox" in joined
        # Not a loss: never claims the sandbox was deleted.
        assert "deleted" not in joined

    def test_unknown_name_includes_close_name_hints(self) -> None:
        config = MagicMock()
        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value=None),
            patch("sandboxctl.gateways.lookup_gateway_association", return_value=None),
            patch("sandboxctl.open_cmd.osh.sandbox_list", return_value=[]),
            patch("sandboxctl.profile.list_profiles", return_value=["alpha", "beta"]),
        ):
            lines = missing_sandbox_guidance("alfa", config)

        joined = "\n".join(lines)
        assert "Did you mean: alpha" in joined

    def test_known_but_gone_keeps_recreate_guidance(self) -> None:
        config = MagicMock()
        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.open_cmd.osh.sandbox_list", return_value=[]),
        ):
            lines = missing_sandbox_guidance("mybox", config)

        joined = "\n".join(lines)
        assert "known" in joined
        assert "recreate" in joined.lower()
        assert "sandboxctl create --profile mybox --name mybox" in joined
        assert "unknown" not in joined

    def test_gateway_association_counts_as_known(self) -> None:
        config = MagicMock()
        with (
            patch("sandboxctl.policy.resolve_policy_profile", return_value=None),
            patch("sandboxctl.gateways.lookup_gateway_association", return_value="gw-1"),
            patch("sandboxctl.open_cmd.osh.sandbox_list", return_value=[]),
        ):
            lines = missing_sandbox_guidance("mybox", config)

        joined = "\n".join(lines)
        assert "gateway association" in joined
        assert "sandboxctl create --profile <profile> --name mybox" in joined

    def test_guidance_never_raises_when_lookups_fail(self) -> None:
        config = MagicMock()
        with (
            patch("sandboxctl.policy.resolve_policy_profile", side_effect=RuntimeError("boom")),
            patch("sandboxctl.gateways.lookup_gateway_association", side_effect=RuntimeError("boom")),
            patch("sandboxctl.open_cmd.osh.sandbox_list", side_effect=RuntimeError("boom")),
            patch("sandboxctl.profile.list_profiles", side_effect=RuntimeError("boom")),
        ):
            lines = missing_sandbox_guidance("mybox", config)

        joined = "\n".join(lines)
        assert "unknown" in joined
        assert "sandboxctl create --profile <profile> --name mybox" in joined


class TestOpenMissingSandbox:
    def test_open_unknown_sandbox_prints_unknown_guidance(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(
            healthy=False,
            details=["Container not found (no matching podman container)"],
            recovery_action="container_missing_needs_recreate",
        )
        config = MagicMock()
        with (
            pytest.raises((SystemExit, RuntimeError)),
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.missing_sandbox_guidance") as mock_guidance,
        ):
            mock_guidance.return_value = [
                "Sandbox 'ghost' is unknown — no profile, sandbox, or recorded association matches this name.",
                "  List existing sandboxes: sandboxctl list",
                "  Create a new one:          sandboxctl create --profile <profile> --name ghost",
            ]
            open_sandbox("ghost", config)

        out = capsys.readouterr().out
        assert "unknown" in out
        assert "sandboxctl list" in out
        mock_guidance.assert_called_once_with("ghost", config)

    def test_open_known_but_gone_keeps_recreate_guidance(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(
            healthy=False,
            details=["Container not found (no matching podman container)"],
            recovery_action="container_missing_needs_recreate",
        )
        config = MagicMock()
        with (
            pytest.raises((SystemExit, RuntimeError)),
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.missing_sandbox_guidance") as mock_guidance,
        ):
            mock_guidance.return_value = [
                "Sandbox 'mybox' is known (profile 'mybox') but its container is gone — it was deleted or lost.",
                "  Recreate it with: sandboxctl create --profile mybox --name mybox",
            ]
            open_sandbox("mybox", config)

        out = capsys.readouterr().out
        assert "Recreate it with: sandboxctl create --profile mybox --name mybox" in out

    def test_open_other_failure_does_not_print_missing_guidance(self, capsys: pytest.CaptureFixture[str]) -> None:
        report = MagicMock(
            healthy=False,
            details=["Container: stopped"],
            recovery_action="container_recovery_failed",
        )
        config = MagicMock()
        with (
            pytest.raises((SystemExit, RuntimeError)),
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.missing_sandbox_guidance") as mock_guidance,
        ):
            open_sandbox("mybox", config)

        mock_guidance.assert_not_called()
