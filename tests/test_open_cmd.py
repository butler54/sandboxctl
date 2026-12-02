"""Tests for open_cmd module."""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest
import typer

from sandboxctl.open_cmd import _OPENCODE_SERVER_BACKOFF, missing_sandbox_guidance, open_sandbox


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
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.open_cmd.find_vscode_bin", return_value="/usr/bin/code"),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_pipe", return_value="no"),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="code")

        mock_connect.assert_called_once_with("mybox", editor="vscode")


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
        assert "cd '/sandbox/workspace/my project' && PI_OFFLINE=1 PI_TELEMETRY=0 pi" in cmd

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
            patch("sandboxctl.open_cmd._opencode_server_healthy", side_effect=[False, True, True]),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=False),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
                patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", side_effect=[False, True, True]),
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
            patch("sandboxctl.open_cmd._opencode_server_healthy", return_value=True),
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
