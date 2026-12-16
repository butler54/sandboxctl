"""Integration tests for openshell subprocess wrappers."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.openshell import (
    _PROVIDER_IDENTITY_LABEL,
    TERMINAL_IDENTITY_ENV_VARS,
    ProviderIdentity,
    SandboxError,
    SshAliasAmbiguityError,
    _alias_candidates,
    _atomic_write,
    _sandbox_exec_env_flag_supported,
    _sandbox_terminfo_available,
    _unattributable_alias,
    apply_local_ssh_config,
    ensure_ssh_keepalive,
    gateway_status,
    provider_create,
    provider_identity_from_adc_profile,
    provider_profile_import,
    sandbox_create,
    sandbox_delete,
    sandbox_exec,
    sandbox_exec_interactive,
    sandbox_exec_pipe,
    sandbox_exec_pipe_result,
    sandbox_get,
    sandbox_list,
    sandbox_names,
    sandbox_ssh_config,
    sandbox_wait_deleted,
    ssh_alias_ambiguity,
    ssh_effective_settings,
    ssh_snippet_aliases,
    ssh_snippet_pins_host_key,
    strict_probe_ssh_alias,
    tofu_ssh_host_keys,
    update_local_ssh_config,
    verify_provider_reuse,
)
from sandboxctl.provider_profiles import GOOGLE_VERTEX_AI_PROFILE

pytestmark = pytest.mark.integration


class TestSandboxCreate:
    def test_basic_create(self) -> None:
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_create(
                name="test",
                from_path=Path("/tmp/ctx"),
                policy=Path("/tmp/policy.yaml"),
                providers=["github"],
                upload=Path("/tmp/upload"),
            )
            cmd = mock_run.call_args[0][0]
            assert "openshell" in cmd
            assert "--name" in cmd
            assert "test" in cmd
            assert "--provider" in cmd
            assert "github" in cmd
            assert "--detach" in cmd
            assert "--" not in cmd

    def test_create_with_multiple_providers(self) -> None:
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_create(
                name="test",
                from_path=Path("/tmp/ctx"),
                policy=Path("/tmp/policy.yaml"),
                providers=["github", "vertex"],
                upload=Path("/tmp/upload"),
            )
            cmd = mock_run.call_args[0][0]
            provider_indices = [i for i, x in enumerate(cmd) if x == "--provider"]
            assert len(provider_indices) == 2

    def test_create_failure_raises(self) -> None:
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="upload rejected")
            with pytest.raises(SandboxError, match="sandbox create failed.*upload rejected"):
                sandbox_create(
                    name="test",
                    from_path=Path("/tmp/ctx"),
                    policy=Path("/tmp/policy.yaml"),
                    providers=[],
                    upload=Path("/tmp/upload"),
                )


class TestSandboxExec:
    def test_exec_without_tty(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(stdout="output")
            result = sandbox_exec("test", ["echo", "hello"])
            cmd = mock_run.call_args[0][0]
            assert "--tty" not in cmd
            assert "echo" in cmd
            assert result == "output"

    def test_exec_with_tty(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(stdout="")
            sandbox_exec("test", ["bash"], tty=True)
            cmd = mock_run.call_args[0][0]
            assert "--tty" in cmd


class TestSandboxExecPipe:
    def test_pipes_script(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(stdout="  result  ")
            result = sandbox_exec_pipe("test", "echo hello")
            assert result == "result"
            assert mock_run.call_args[1]["stdin_data"] == "echo hello"

    def test_pipe_result_forwards_explicit_stdin(self) -> None:
        """Secrets can be delivered on stdin instead of inside the script."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="200", stderr="")
            outcome = sandbox_exec_pipe_result("test", "read secret", stdin_data="hunter2\n")
            assert outcome.stdout == "200"
            assert mock_run.call_args[1]["stdin_data"] == "hunter2\n"


class TestSandboxExecInteractive:
    """Terminal-identity env propagation over the interactive exec path (#379).

    The remote PTY hardcodes TERM=xterm-256color and strips COLORTERM and
    TERM_PROGRAM, so TUIs in the sandbox cannot detect the host terminal and
    fall back to plain-text output (unclickable OSC 8 links in herdr). The
    allowlisted variables must ride the repeatable non-secret ``--env`` flag,
    which the external CLI's support for is probed at runtime (see
    TestSandboxExecEnvFlagProbe) — these tests pin the probe's cached answer
    so each exercises one behavior.
    """

    @pytest.fixture(autouse=True)
    def _reset_env_flag_probe_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", None)
        monkeypatch.setattr("sandboxctl.openshell._terminfo_probe_cache", {})

    def test_forwards_terminal_identity_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-ghostty")
        monkeypatch.setenv("COLORTERM", "truecolor")
        monkeypatch.setenv("TERM_PROGRAM", "herdr")
        monkeypatch.setenv("TERM_PROGRAM_VERSION", "1.2.3")
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            result = sandbox_exec_interactive("test", "opencode")
        assert result == 0
        cmd = mock_run.call_args[0][0]
        assert cmd[:6] == ["openshell", "sandbox", "exec", "-n", "test", "--tty"]
        assert cmd[6:14] == [
            "--env",
            "TERM=xterm-ghostty",
            "--env",
            "COLORTERM=truecolor",
            "--env",
            "TERM_PROGRAM=herdr",
            "--env",
            "TERM_PROGRAM_VERSION=1.2.3",
        ]
        # The env flags belong to `sandbox exec`, so they must precede `--`.
        assert cmd[14:] == ["--", "bash", "-lc", "opencode"]

    def test_unset_vars_add_no_env_flags(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for key in TERMINAL_IDENTITY_ENV_VARS:
            monkeypatch.delenv(key, raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert "--env" not in cmd
        assert cmd == ["openshell", "sandbox", "exec", "-n", "test", "--tty", "--", "bash", "-lc", "opencode"]

    def test_empty_string_vars_add_no_env_flags(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Empty-string values (some terminal multiplexers export TERM="") are dropped too."""
        monkeypatch.setenv("TERM", "")
        monkeypatch.setenv("TERM_PROGRAM", "")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert "--env" not in cmd
        assert cmd == ["openshell", "sandbox", "exec", "-n", "test", "--tty", "--", "bash", "-lc", "opencode"]

    def test_value_with_equals_and_spaces_round_trips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Upstream parses KEY=VALUE by splitting on the first '=' only, so
        values containing '=' or whitespace must be forwarded verbatim."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm; color=256")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert cmd[6:8] == ["--env", "TERM=xterm; color=256"]

    def test_control_char_value_is_dropped_with_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A newline cannot round-trip the remote KEY=VALUE parsing; the
        variable is dropped with a warning instead of mis-setting the env."""
        monkeypatch.setenv("TERM", "xterm\n256color")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)
        with pytest.warns(UserWarning, match="not forwarding TERM"):
            with patch("sandboxctl.openshell.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0)
                sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert "--env" not in cmd
        assert "xterm\n256color" not in cmd

    def test_only_allowlisted_vars_are_forwarded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Non-allowlisted (secret-bearing) host env must never transit --env."""
        for key in TERMINAL_IDENTITY_ENV_VARS:
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "hunter2")
        monkeypatch.setenv("PATH", "/usr/bin")
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert "--env" not in cmd
        assert "hunter2" not in cmd

    def test_partial_identity_still_forwards_set_vars(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A plain terminal without TERM_PROGRAM forwards only what it sets."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-256color")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        cmd = mock_run.call_args[0][0]
        assert cmd[6:8] == ["--env", "TERM=xterm-256color"]

    def test_term_dropped_when_sandbox_lacks_terminfo_entry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#382: a host TERM the sandbox terminfo database has no entry for is
        not forwarded (ncurses fallback-shell safety); the capability vars
        still are, and the launch itself runs untouched."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-ghostty")
        monkeypatch.setenv("COLORTERM", "truecolor")
        monkeypatch.setenv("TERM_PROGRAM", "herdr")
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if "infocmp" in cmd:
                return MagicMock(returncode=1, stdout="", stderr="infocmp: unknown terminal")
            return MagicMock(returncode=0)

        with patch("sandboxctl.openshell.subprocess.run", side_effect=fake_run) as mock_run:
            with pytest.warns(UserWarning, match="not forwarding TERM=xterm-ghostty"):
                assert sandbox_exec_interactive("test", "opencode") == 0
        probe_calls = [call for call in mock_run.call_args_list if "infocmp" in call[0][0]]
        assert len(probe_calls) == 1
        probe_cmd = probe_calls[0][0][0]
        # The probe must not recurse into identity forwarding or a TTY.
        assert probe_cmd[:5] == ["openshell", "sandbox", "exec", "-n", "test"]
        assert "--tty" not in probe_cmd
        assert "--env" not in probe_cmd
        assert probe_cmd[-2:] == ["infocmp", "xterm-ghostty"]
        launch_calls = [call for call in mock_run.call_args_list if "bash" in call[0][0]]
        assert len(launch_calls) == 1
        cmd = launch_calls[0][0][0]
        assert "TERM=xterm-ghostty" not in cmd
        assert cmd[6:10] == ["--env", "COLORTERM=truecolor", "--env", "TERM_PROGRAM=herdr"]
        assert cmd[10:] == ["--", "bash", "-lc", "opencode"]

    def test_term_forwarded_when_sandbox_has_terminfo_entry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The guard is transparent when the sandbox carries the entry: the
        probe runs once, TERM rides --env exactly as before the guard."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-ghostty")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if "infocmp" in cmd:
                return MagicMock(returncode=0)
            return MagicMock(returncode=0)

        with patch("sandboxctl.openshell.subprocess.run", side_effect=fake_run) as mock_run:
            assert sandbox_exec_interactive("test", "opencode") == 0
        assert len([call for call in mock_run.call_args_list if "infocmp" in call[0][0]]) == 1
        launch_cmd = [call for call in mock_run.call_args_list if "bash" in call[0][0]][0][0][0]
        assert launch_cmd[6:8] == ["--env", "TERM=xterm-ghostty"]

    def test_term_dropped_when_terminfo_probe_fails(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Fail-safe: a probe that cannot run at all (timeout, missing binary)
        drops TERM instead of forwarding it blind — the launch never breaks."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-ghostty")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if "infocmp" in cmd:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)
            return MagicMock(returncode=0)

        with patch("sandboxctl.openshell.subprocess.run", side_effect=fake_run) as mock_run:
            with pytest.warns(UserWarning, match="not forwarding TERM"):
                assert sandbox_exec_interactive("test", "opencode") == 0
        launch_calls = [call for call in mock_run.call_args_list if "bash" in call[0][0]]
        assert len(launch_calls) == 1
        assert "--env" not in launch_calls[0][0][0]

    def test_term_equal_to_sandbox_default_skips_terminfo_probe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """xterm-256color is the sandbox PTY default: forwarding it is a no-op
        either way, so the common case pays no extra sandbox exec."""
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", True)
        monkeypatch.setenv("TERM", "xterm-256color")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        mock_run.assert_called_once()
        cmd = mock_run.call_args[0][0]
        assert cmd[6:8] == ["--env", "TERM=xterm-256color"]

    def test_returns_child_exit_code(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for key in TERMINAL_IDENTITY_ENV_VARS:
            monkeypatch.delenv(key, raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=3)
            assert sandbox_exec_interactive("test", "opencode") == 3


class TestSandboxExecEnvFlagProbe:
    """Runtime feature detection for the external ``--env`` contract.

    The openshell CLI is external and unpinned, so ``sandbox_exec_interactive``
    probes it instead of assuming the flag exists: a build without ``--env``
    gets the legacy, minimal command line instead of failing argument parsing
    on every agent launch.
    """

    @pytest.fixture(autouse=True)
    def _reset_env_flag_probe_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sandboxctl.openshell._sandbox_exec_env_support", None)
        monkeypatch.setattr("sandboxctl.openshell._terminfo_probe_cache", {})

    @staticmethod
    def _help_result(help_text: str) -> MagicMock:
        result = MagicMock(returncode=0)
        result.stdout = help_text
        result.stderr = ""
        return result

    def test_probe_finds_env_flag_in_help(self) -> None:
        help_text = (
            "Usage: openshell sandbox exec [OPTIONS] -- <COMMAND>...\n\n"
            "Options:\n      --env <KEY=VALUE>  Environment variables set in the sandbox\n      --tty\n"
        )
        with patch("sandboxctl.openshell.subprocess.run", return_value=self._help_result(help_text)) as mock_run:
            assert _sandbox_exec_env_flag_supported() is True
        assert mock_run.call_args[0][0] == ["openshell", "sandbox", "exec", "--help"]

    def test_probe_finds_env_flag_in_stderr(self) -> None:
        """Some CLIs print usage on stderr; the probe searches both streams."""
        result = self._help_result("")
        result.stderr = "Options:\n      --env <KEY=VALUE>\n"
        with patch("sandboxctl.openshell.subprocess.run", return_value=result):
            assert _sandbox_exec_env_flag_supported() is True

    def test_probe_ignores_lookalike_longer_flags(self) -> None:
        """A hypothetical --environment flag must not count as --env support."""
        help_text = "Options:\n      --environment <NAME>  Gateway environment\n      --tty\n"
        with patch("sandboxctl.openshell.subprocess.run", return_value=self._help_result(help_text)):
            assert _sandbox_exec_env_flag_supported() is False

    def test_probe_false_when_help_lacks_flag(self) -> None:
        """Builds without ``--env`` keep the legacy command line (fail-safe default)."""
        help_text = "Usage: openshell sandbox exec [OPTIONS] -- <COMMAND>...\n\nOptions:\n      --tty\n"
        with patch("sandboxctl.openshell.subprocess.run", return_value=self._help_result(help_text)):
            assert _sandbox_exec_env_flag_supported() is False

    def test_probe_false_when_binary_missing(self) -> None:
        with patch("sandboxctl.openshell.subprocess.run", side_effect=FileNotFoundError("openshell")):
            assert _sandbox_exec_env_flag_supported() is False

    def test_probe_false_on_timeout(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="openshell", timeout=10),
        ):
            assert _sandbox_exec_env_flag_supported() is False

    def test_probe_result_is_cached_across_calls(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=self._help_result("Options:\n      --env <KEY=VALUE>\n"),
        ) as mock_run:
            assert _sandbox_exec_env_flag_supported() is True
            assert _sandbox_exec_env_flag_supported() is True
        assert mock_run.call_count == 1

    def test_unsupported_flag_falls_back_to_legacy_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """With --env vars set but an old openshell, the launch must still
        work: warning + byte-identical legacy command line, no --env flags."""
        monkeypatch.setenv("TERM", "xterm-ghostty")
        monkeypatch.setenv("TERM_PROGRAM", "herdr")
        monkeypatch.delenv("COLORTERM", raising=False)
        monkeypatch.delenv("TERM_PROGRAM_VERSION", raising=False)

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if "--help" in cmd:
                return self._help_result("Options:\n      --tty\n")
            return MagicMock(returncode=0)

        with patch("sandboxctl.openshell.subprocess.run", side_effect=fake_run) as mock_run:
            with pytest.warns(UserWarning, match="does not advertise --env"):
                assert sandbox_exec_interactive("test", "opencode") == 0
        launch_calls = [call for call in mock_run.call_args_list if "--help" not in call[0][0]]
        assert len(launch_calls) == 1
        assert launch_calls[0][0][0] == [
            "openshell",
            "sandbox",
            "exec",
            "-n",
            "test",
            "--tty",
            "--",
            "bash",
            "-lc",
            "opencode",
        ]

    def test_no_probe_when_nothing_to_forward(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A plain terminal with nothing to forward must not pay for a probe."""
        for key in TERMINAL_IDENTITY_ENV_VARS:
            monkeypatch.delenv(key, raising=False)
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            sandbox_exec_interactive("test", "opencode")
        mock_run.assert_called_once()


class TestSandboxExecTerminfoProbe:
    """Runtime terminfo detection inside the target sandbox (#382).

    A forwarded host TERM such as ``xterm-ghostty`` regresses ncurses
    programs on the ``bash -lc`` fallback path when the sandbox terminfo
    database has no entry for it, so the entry's presence is probed with
    ``infocmp`` over a non-interactive exec — every failure mode counts as
    "no entry", the fail-safe direction.
    """

    @pytest.fixture(autouse=True)
    def _reset_terminfo_probe_cache(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("sandboxctl.openshell._terminfo_probe_cache", {})

    def test_probe_runs_infocmp_non_interactively(self) -> None:
        with patch("sandboxctl.openshell.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is True
        cmd = mock_run.call_args[0][0]
        assert cmd[:5] == ["openshell", "sandbox", "exec", "-n", "test"]
        assert "--tty" not in cmd
        assert "--env" not in cmd
        assert cmd[-2:] == ["infocmp", "xterm-ghostty"]
        # The probe is bounded so a hung gateway cannot hang the launch.
        assert mock_run.call_args[1]["timeout"] == 10

    def test_probe_false_when_terminfo_entry_is_missing(self) -> None:
        """infocmp exits nonzero when the database lacks the entry."""
        with patch("sandboxctl.openshell.subprocess.run", return_value=MagicMock(returncode=1)):
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False

    def test_probe_false_when_binary_missing(self) -> None:
        with patch("sandboxctl.openshell.subprocess.run", side_effect=FileNotFoundError("openshell")):
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False

    def test_probe_false_on_timeout(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="openshell", timeout=10),
        ):
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False

    def test_probe_result_is_cached_across_calls(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=MagicMock(returncode=0),
        ) as mock_run:
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is True
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is True
        assert mock_run.call_count == 1

    def test_probe_cache_is_scoped_per_term_value(self) -> None:
        """A cached answer for one TERM must not answer for another."""
        with patch(
            "sandboxctl.openshell.subprocess.run",
            side_effect=[MagicMock(returncode=1), MagicMock(returncode=0)],
        ) as mock_run:
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False
            assert _sandbox_terminfo_available("test", "xterm-kitty") is True
        assert mock_run.call_count == 2

    def test_probe_cache_is_scoped_per_sandbox(self) -> None:
        """Different sandboxes may carry different terminfo databases."""
        with patch(
            "sandboxctl.openshell.subprocess.run",
            side_effect=[MagicMock(returncode=1), MagicMock(returncode=0)],
        ) as mock_run:
            assert _sandbox_terminfo_available("one", "xterm-ghostty") is False
            assert _sandbox_terminfo_available("two", "xterm-ghostty") is True
        assert mock_run.call_count == 2

    def test_probe_cache_is_scoped_per_gateway(self) -> None:
        """Explicit gateways may serve the same-named sandbox with different
        terminfo databases — same shape as the per-sandbox scope."""
        with patch(
            "sandboxctl.openshell.subprocess.run",
            side_effect=[MagicMock(returncode=1), MagicMock(returncode=0)],
        ) as mock_run:
            assert _sandbox_terminfo_available("test", "xterm-ghostty", gateway="gw-one") is False
            assert _sandbox_terminfo_available("test", "xterm-ghostty", gateway="gw-two") is True
        assert mock_run.call_count == 2

    def test_probe_cache_key_uses_resolved_gateway(self) -> None:
        """The cache key must carry the gateway actually resolved, not the raw
        caller argument: two gateway=None calls resolving to different
        gateways must not share a cache entry, and a later call resolving to
        an already-probed gateway must reuse the cached answer instead of
        probing again."""
        with (
            patch("sandboxctl.config.load_config", return_value=MagicMock()),
            patch(
                "sandboxctl.gateways.resolve_gateway_for_sandbox",
                side_effect=["gw-a", "gw-b", "gw-a"],
            ),
            patch(
                "sandboxctl.openshell.subprocess.run",
                side_effect=[MagicMock(returncode=1), MagicMock(returncode=0)],
            ) as mock_run,
        ):
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is True
            assert _sandbox_terminfo_available("test", "xterm-ghostty") is False
        assert mock_run.call_count == 2

    def test_probe_false_when_gateway_resolution_fails(self) -> None:
        """A gateway-resolution failure counts as \"no entry\" instead of
        breaking the launch the probe guards — and probes nothing."""
        with patch("sandboxctl.config.load_config", side_effect=RuntimeError("unreadable config")):
            with patch("sandboxctl.openshell.subprocess.run") as mock_run:
                assert _sandbox_terminfo_available("test", "xterm-ghostty") is False
        mock_run.assert_not_called()

    def test_probe_env_selects_non_active_gateway(self) -> None:
        """Targeting a non-active gateway routes the probe through
        OPENSHELL_GATEWAY (_cli_env), not the ambient active gateway."""
        with patch.dict("os.environ", {"OPENSHELL_GATEWAY": "gw-active"}):
            with patch(
                "sandboxctl.openshell.subprocess.run",
                return_value=MagicMock(returncode=0),
            ) as mock_run:
                assert _sandbox_terminfo_available("test", "xterm-ghostty", gateway="gw-other") is True
        assert mock_run.call_args[1]["env"]["OPENSHELL_GATEWAY"] == "gw-other"


class TestSandboxDelete:
    def test_delete(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            sandbox_delete("test")
            cmd = mock_run.call_args[0][0]
            assert cmd == ["openshell", "sandbox", "delete", "test"]

    def test_delete_nonzero_exit_raises(self) -> None:
        """A failed CLI delete must not be reported as a successful deletion."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="gateway unavailable")
            with pytest.raises(SandboxError, match="sandbox delete failed.*gateway unavailable"):
                sandbox_delete("test")

    def test_delete_confirmed_not_found_is_success(self) -> None:
        """A confirmed missing sandbox is already deleted (idempotent delete)."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="sandbox 'test' not found")
            sandbox_delete("test")


class TestSandboxWaitDeleted:
    def test_confirmed_not_found_returns(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="sandbox 'test' not found")
            sandbox_wait_deleted("test", timeout_seconds=1)

    def test_unrelated_get_failure_raises(self) -> None:
        """An unreachable gateway is not evidence that the sandbox is gone."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="connection refused")
            with pytest.raises(SandboxError, match="could not confirm deletion.*connection refused"):
                sandbox_wait_deleted("test", timeout_seconds=1)

    def test_still_present_times_out(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="Running", stderr="")
            with pytest.raises(SandboxError, match="timed out"):
                sandbox_wait_deleted("test", timeout_seconds=0)


class TestSandboxList:
    def test_parses_output(self) -> None:
        output = (
            "NAME       CREATED              PHASE\n"
            "test1      2026-06-18 10:00     Running\n"
            "test2      2026-06-18 11:00     Stopped\n"
        )
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=output, stderr="")
            result = sandbox_list()
            assert len(result) == 2
            assert result[0]["name"] == "test1"
            assert result[1]["name"] == "test2"

    def test_empty_output(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            result = sandbox_list()
            assert result == []

    def test_failure_raises_with_stderr(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="gateway unavailable\n")
            with pytest.raises(SandboxError, match=r"sandbox list failed \(exit 1\): gateway unavailable"):
                sandbox_list()

    def test_success_with_stderr_raises(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="gateway unavailable\n")
            with pytest.raises(SandboxError, match="sandbox list reported an error: gateway unavailable"):
                sandbox_list()


class TestSandboxNamesListing:
    """#365: host-wide inventory must be complete and pagination must be strict."""

    @staticmethod
    def _payload(*names: str, token: object = "") -> str:
        return json.dumps({"sandboxes": [{"name": name} for name in names], "next_page_token": token})

    def test_all_workspaces_is_opt_in(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a"), stderr="")
            assert sandbox_names("gw") == ["a"]

        cmd = mock_run.call_args[0][0]
        assert cmd == ["openshell", "sandbox", "list", "--output", "json", "--page-size", "100"]
        assert "--all-workspaces" not in cmd
        assert mock_run.call_args.kwargs["timeout"] == 30

    def test_all_workspaces_appends_flag(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a"), stderr="")
            assert sandbox_names("gw", all_workspaces=True) == ["a"]

        cmd = mock_run.call_args[0][0]
        assert cmd[:6] == ["openshell", "sandbox", "list", "--output", "json", "--all-workspaces"]

    def test_missing_page_token_ends_listing(self) -> None:
        payload = json.dumps({"sandboxes": [{"name": "a"}]})
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=payload, stderr="")
            assert sandbox_names() == ["a"]

    def test_empty_page_token_ends_listing(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a"), stderr="")
            assert sandbox_names() == ["a"]

    def test_non_string_page_token_raises(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a", token=42), stderr="")
            with pytest.raises(SandboxError, match="non-string page token"):
                sandbox_names()

    def test_listing_timeout_raises_sandbox_error(self) -> None:
        with patch(
            "sandboxctl.openshell._run",
            side_effect=subprocess.TimeoutExpired(cmd="openshell", timeout=30),
        ):
            with pytest.raises(SandboxError, match="timed out"):
                sandbox_names()

    def test_missing_executable_raises_sandbox_error(self) -> None:
        with patch("sandboxctl.openshell._run", side_effect=FileNotFoundError("openshell")):
            with pytest.raises(SandboxError, match="not found"):
                sandbox_names()

    def test_strict_inventory_requires_a_page_token_field(self) -> None:
        payload = json.dumps({"sandboxes": [{"name": "a"}]})
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=payload, stderr="")
            with pytest.raises(SandboxError, match="missing or non-string page token"):
                sandbox_names(None, all_workspaces=True)

    def test_strict_inventory_rejects_a_null_page_token(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a", token=None), stderr="")
            with pytest.raises(SandboxError, match="missing or non-string page token"):
                sandbox_names(None, all_workspaces=True)

    def test_strict_inventory_accepts_an_empty_page_token(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=self._payload("a"), stderr="")
            assert sandbox_names(None, all_workspaces=True) == ["a"]

    def test_strict_inventory_follows_pages(self) -> None:
        pages = [self._payload("a", token="next"), self._payload("b")]
        responses = [MagicMock(returncode=0, stdout=page, stderr="") for page in pages]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            assert sandbox_names(None, all_workspaces=True) == ["a", "b"]
        assert mock_run.call_args_list[1].args[0][-2:] == ["--page-token", "next"]

    def test_decode_failure_raises_sandbox_error(self) -> None:
        with patch(
            "sandboxctl.openshell._run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ):
            with pytest.raises(SandboxError, match="valid UTF-8"):
                sandbox_names(None, all_workspaces=True)


class TestSandboxGet:
    def test_exists(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            assert sandbox_get("test") is True

    def test_not_exists(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1)
            assert sandbox_get("test") is False


class TestGatewayStatus:
    def test_parses_status(self) -> None:
        output = "Gateway: running\nServer: localhost:8080\nStatus: Connected\nVersion: 1.2.3\n"
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=output, stderr="")
            result = gateway_status()
            assert result["gateway"] == "running"
            assert result["status"] == "Connected"
            assert result["version"] == "1.2.3"

    def test_failure_raises_with_stderr(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="connection refused\n")
            with pytest.raises(SandboxError, match=r"gateway status failed \(exit 1\): connection refused"):
                gateway_status()

    def test_success_with_stderr_raises(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="Gateway: running\n", stderr="connection warning\n")
            with pytest.raises(SandboxError, match="gateway status reported an error: connection warning"):
                gateway_status()

    def test_missing_executable_raises(self) -> None:
        with patch("sandboxctl.openshell._run", side_effect=FileNotFoundError):
            with pytest.raises(SandboxError, match="openshell executable not found"):
                gateway_status()


class TestSandboxSshConfig:
    def test_returns_config(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="Host openshell-test\n  HostName 127.0.0.1\n")
            result = sandbox_ssh_config("test")
            cmd = mock_run.call_args[0][0]
            assert cmd == ["openshell", "sandbox", "ssh-config", "test"]
            assert "openshell-test" in result


class TestUpdateLocalSshConfig:
    def test_creates_config_file(self, tmp_path: Path) -> None:
        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        config_path = tmp_path / ".config" / "openshell" / "ssh_config"
        assert config_path.exists()
        assert "openshell-test" in config_path.read_text()

    def test_appends_to_existing(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text("Host openshell-existing\n  HostName 127.0.0.1\n")

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value="Host openshell-new\n  HostName 127.0.0.2\n"),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("new")

        content = config_path.read_text()
        assert "openshell-existing" in content
        assert "openshell-new" in content

    def test_skips_duplicate(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text("Host openshell-test\n  HostName 127.0.0.1\n  Port 22\n  User sandbox\n")

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config") as mock_ssh_config,
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            mock_ssh_config.return_value = "Host openshell-test\n  HostName 127.0.0.1\n  Port 22\n  User sandbox\n"
            update_local_ssh_config("test")

        assert config_path.read_text().count("openshell-test") == 1

    def test_skips_empty_output(self, tmp_path: Path) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=""),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        config_path = tmp_path / ".config" / "openshell" / "ssh_config"
        assert not config_path.exists()

    def test_replaces_stale_managed_block_and_preserves_others(self, tmp_path: Path) -> None:
        """A stale managed block is replaced exactly; unrelated entries survive."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-other\n"
            "  HostName 127.0.0.9\n"
            "\n"
            "Host openshell-test\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  User sandbox\n"
            "  StrictHostKeyChecking no\n"
            "\n"
            "# keep this comment for the next entry\n"
            "Host another\n"
            "  HostName 127.0.0.3\n"
        )
        new_block = (
            "Host openshell-test\n  HostName 127.0.0.1\n  Port 2222\n  User sandbox\n  StrictHostKeyChecking yes\n"
        )

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=new_block),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert "StrictHostKeyChecking no" not in content
        assert "StrictHostKeyChecking yes" in content
        assert content.count("Host openshell-test") == 1
        # Unrelated blocks and the comment that introduces the next one remain.
        assert "Host openshell-other" in content
        assert "HostName 127.0.0.9" in content
        assert "Host another" in content
        assert "HostName 127.0.0.3" in content
        assert "# keep this comment for the next entry" in content

    def test_replaces_workspace_scoped_stale_block(self, tmp_path: Path) -> None:
        """Workspace-scoped aliases (openshell-<name>.<workspace>) are refreshed too."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-test.default\n"
            "  # sandboxctl-managed-sandbox: test\n"
            "  HostName 127.0.0.1\n"
            "  Port 1111\n"
            "  User sandbox\n"
            "  StrictHostKeyChecking no\n"
            "\n"
            "Host keepme\n"
            "  HostName 10.0.0.1\n"
        )
        new_block = (
            "Host openshell-test.default\n  HostName 127.0.0.1\n  Port 1111\n  User sandbox\n"
            "  StrictHostKeyChecking yes\n"
        )

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=new_block),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert "StrictHostKeyChecking no" not in content
        assert "StrictHostKeyChecking yes" in content
        assert content.count("Host openshell-test.default") == 1
        assert "Host keepme" in content

    def test_does_not_match_other_sandbox_prefix(self, tmp_path: Path) -> None:
        """A sandbox whose name starts with this one is never treated as managed."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-test-extra\n  HostName 127.0.0.8\n"
        config_path.write_text(original)
        new_block = "Host openshell-test\n  HostName 127.0.0.2\n"

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=new_block),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert "Host openshell-test-extra" in content
        assert "HostName 127.0.0.8" in content
        assert "Host openshell-test\n" in content

    def test_dotted_sibling_alias_is_not_treated_as_prefix(self, tmp_path: Path) -> None:
        """Updating ``foo`` must not touch an unmarked ``foo.bar`` alias."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-foo\n"
            "  HostName 127.0.0.1\n"
            "  Port 1111\n"
            "  User foo\n"
            "\n"
            "Host openshell-foo.bar\n"
            "  HostName 127.0.0.2\n"
            "  Port 2222\n"
        )

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value=(
                    "Host openshell-foo\n  HostName 127.0.0.1\n  Port 1111\n  User foo\n  StrictHostKeyChecking yes\n"
                ),
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("foo")

        content = config_path.read_text()
        # foo refreshed in place; foo.bar untouched.
        assert "StrictHostKeyChecking yes" in content
        assert "Host openshell-foo.bar" in content
        assert "Port 2222" in content
        assert content.count("Host openshell-foo\n") == 1
        assert content.count("Host openshell-foo.bar") == 1

    def test_unmarked_dotted_alias_ambiguous_for_both_sandbox_names(self, tmp_path: Path) -> None:
        """``openshell-foo.default`` is refused for ``foo`` and ``foo.default``.

        The same unmarked alias could be ``foo``'s workspace-scoped alias or
        the bare alias of a sandbox literally named ``foo.default``. Neither
        direction may claim it without an ownership marker (#R4).
        """
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-foo.default\n  HostName 10.0.0.9\n  Port 9999\n\nHost keepme\n  HostName 10.0.0.1\n"

        for name, snippet in (
            ("foo", "Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 1111\n"),
            ("foo.default", "Host openshell-foo.default\n  HostName 127.0.0.2\n  Port 2222\n"),
        ):
            config_path.write_text(original)
            with (
                patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
                patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
                pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
            ):
                update_local_ssh_config(name)

            assert config_path.read_text() == original, name

    def test_marked_dotted_alias_replaced_in_both_directions(self, tmp_path: Path) -> None:
        """An ownership marker lets either sandbox refresh ``openshell-foo.default``."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"

        for owner, hostname in (("foo", "127.0.0.1"), ("foo.default", "127.0.0.2")):
            snippet = f"Host openshell-foo.default\n  HostName {hostname}\n  Port 1111\n  User {owner}\n"
            config_path.write_text(
                "Host openshell-foo.default\n"
                f"  # sandboxctl-managed-sandbox: {owner}\n"
                f"  HostName {hostname}\n"
                "  Port 1111\n"
                f"  User {owner}\n"
                "\n"
                "Host keepme\n"
                "  HostName 10.0.0.1\n"
            )
            with (
                patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
                patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            ):
                update_local_ssh_config(owner)

            content = config_path.read_text()
            assert f"User {owner}" in content, owner
            assert f"# sandboxctl-managed-sandbox: {owner}" in content
            assert f"HostName {hostname}" in content
            assert "Host keepme" in content
            assert "HostName 10.0.0.1" in content
            assert content.count("Host openshell-foo.default") == 1

    def test_marked_old_workspace_alias_appends_the_current_block(self, tmp_path: Path) -> None:
        """A marked ``.beta`` alias is not replaced by a ``.default``/bare snippet."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-job.beta\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  HostName 10.0.0.1\n"
            "  Port 1111\n"
            "\n"
            "Host keepme\n"
            "  HostName 10.0.0.2\n"
        )
        snippet = "Host openshell-job.default openshell-job\n  HostName 127.0.0.1\n  Port 2222\n"

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            changed, aliases, _returned = update_local_ssh_config("job")

        assert changed is True
        assert aliases == ("openshell-job", "openshell-job.default")
        content = config_path.read_text()
        # The old marked block is untouched and the new block was appended.
        assert "Host openshell-job.beta" in content
        assert "Port 1111" in content
        assert "Host openshell-job.default openshell-job" in content
        assert "Port 2222" in content
        assert content.count("# sandboxctl-managed-sandbox: job") == 2
        assert "Host keepme" in content

    def test_marked_block_with_a_foreign_host_is_refused(self, tmp_path: Path) -> None:
        """A marked block mixing in another host is never silently duplicated."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-job otherhost\n  # sandboxctl-managed-sandbox: job\n  HostName 10.0.0.1\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-job.default\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="unrelated patterns"),
        ):
            changed, aliases, _returned = update_local_ssh_config("job")

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_appending_does_not_replace_dotted_sibling_alias(self, tmp_path: Path) -> None:
        """With only ``foo.bar`` present, adding ``foo`` must not clobber it."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        sibling = "Host openshell-foo.bar\n  HostName 127.0.0.2\n  Port 2222\n"
        config_path.write_text(sibling)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-foo\n  HostName 127.0.0.1\n  Port 1111\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("foo")

        content = config_path.read_text()
        assert sibling in content
        assert "Host openshell-foo\n" in content
        assert "Port 1111" in content

    def test_workspace_alias_of_dotted_sandbox_is_not_replaced(self, tmp_path: Path) -> None:
        """``openshell-foo.default`` may be the bare alias of sandbox ``foo.default``.

        Updating ``foo`` must not assume the canonical workspace alias belongs
        to it (#R3, canonical-alias collision).
        """
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        dotted_block = "Host openshell-foo.default\n  HostName 10.0.0.9\n  Port 9999\n"
        config_path.write_text(dotted_block + "\nHost keepme\n  HostName 10.0.0.1\n")

        with (
            # Older gateway: the snippet only names foo's bare alias.
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-foo\n  HostName 127.0.0.1\n  Port 1111\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("foo")

        content = config_path.read_text()
        assert dotted_block in content
        assert "Port 9999" in content
        assert "Host openshell-foo\n" in content
        assert "Port 1111" in content

    def test_unmarked_workspace_alias_is_refused_as_ambiguous(self, tmp_path: Path) -> None:
        """An unmarked canonical-shaped alias could belong to a dotted sandbox name."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-test.default\n  HostName 127.0.0.1\n  Port 1111\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test.default\n  HostName 127.0.0.1\n  Port 2222\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_block_owned_by_dotted_sandbox_is_not_replaced(self, tmp_path: Path) -> None:
        """Explicit ownership wins even when ``foo``'s snippet reuses the alias."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = (
            "Host openshell-foo.default\n"
            "  # sandboxctl-managed-sandbox: foo.default\n"
            "  HostName 10.0.0.9\n"
            "  Port 9999\n"
        )
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 1111\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="already owned by sandbox 'foo.default'"),
        ):
            update_local_ssh_config("foo")

        assert config_path.read_text() == original

    def test_written_block_records_ownership_marker(self, tmp_path: Path) -> None:
        """Newly written blocks carry the marker that makes future ownership explicit."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        assert "# sandboxctl-managed-sandbox: test" in config_path.read_text()

    @pytest.mark.parametrize("host_line", ["Host=openshell-test", "Host = openshell-test", "Host  openshell-test"])
    def test_recognizes_host_equals_syntax(self, tmp_path: Path, host_line: str) -> None:
        """``Host=value`` (and spaced ``Host = value``) is parsed, not rejected."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            f"{host_line}\n  HostName 127.0.0.1\n  Port 1111\n  User test\n\nHost keepme\n  HostName 10.0.0.1\n"
        )

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value=(
                    "Host openshell-test\n  HostName 127.0.0.1\n  Port 1111\n  User test\n  StrictHostKeyChecking yes\n"
                ),
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert "StrictHostKeyChecking yes" in content
        assert content.count("openshell-test") == 1
        assert "Host keepme" in content

    def test_host_equals_snippet_is_accepted(self, tmp_path: Path) -> None:
        """A gateway snippet that itself uses ``Host=`` syntax is written safely."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host=openshell-test\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        assert "Host=openshell-test" in config_path.read_text()

    def test_multiple_patterns_on_one_host_line_are_managed(self, tmp_path: Path) -> None:
        """Both alias shapes on one Host line are recognised and refreshed."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(
            "Host openshell-test openshell-test.default\n"
            "  # sandboxctl-managed-sandbox: test\n"
            "  HostName 127.0.0.1\n"
            "  Port 1111\n"
            "  User test\n"
            "\n"
            "Host keepme\n"
            "  HostName 10.0.0.1\n"
        )

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value=(
                    "Host openshell-test openshell-test.default\n"
                    "  HostName 127.0.0.1\n"
                    "  Port 1111\n"
                    "  User test\n"
                    "  StrictHostKeyChecking yes\n"
                ),
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert "StrictHostKeyChecking yes" in content
        assert content.count("Host openshell-test openshell-test.default") == 1
        assert "Host keepme" in content

    def test_ambiguous_host_equals_line_warns_and_leaves_file_untouched(self, tmp_path: Path) -> None:
        """A ``Host=`` block mixing the alias with another pattern is ambiguous."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host=openshell-test otherhost\n  HostName 127.0.0.1\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.2\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="unrelated patterns"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_duplicate_managed_blocks_warn_and_leave_file_untouched(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-test\n  HostName 127.0.0.1\n\nHost openshell-test\n  HostName 127.0.0.2\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.3\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="multiple managed Host blocks"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_ambiguous_host_line_warns_and_leaves_file_untouched(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-test otherhost\n  HostName 127.0.0.1\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.2\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="unrelated patterns"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_unparsable_managed_host_line_warns_and_leaves_file_untouched(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        # An unparsable Host directive that still mentions the managed alias.
        original = 'Host="openshell-test\n  HostName 127.0.0.1\n'
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.2\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="unparsable Host line"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_later_ambiguous_block_beats_earlier_generic_refusal(self, tmp_path: Path) -> None:
        """A generic refusal must not hide a later ambiguous managed alias.

        The mixed block alone would only warn, but the later unmarked dotted
        block makes ``openshell-test.default`` ambiguous (it could belong to
        sandbox ``test.default``). Ambiguity is fatal, so it wins regardless of
        block order.
        """
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = (
            "Host openshell-test otherhost\n  HostName 127.0.0.1\n\nHost openshell-test.default\n  HostName 10.0.0.9\n"
        )
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test openshell-test.default\n  HostName 127.0.0.2\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original

    def test_separately_owned_nested_alias_does_not_block_update(self, tmp_path: Path) -> None:
        """``openshell-test.other.default`` is not an alias ``test`` ever uses."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        sibling = (
            "Host openshell-test.other.default\n"
            "  # sandboxctl-managed-sandbox: test.other\n"
            "  HostName 10.0.0.9\n"
            "  Port 9999\n"
        )
        config_path.write_text(sibling)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.1\n  Port 1111\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        content = config_path.read_text()
        assert sibling in content
        assert "Host openshell-test\n" in content
        assert "Port 1111" in content

    def test_unrelated_gateway_snippet_warns_and_leaves_file_untouched(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host openshell-other\n  HostName 127.0.0.8\n"
        config_path.write_text(original)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-other\n  HostName 127.0.0.9\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="does not contain a recognizable managed Host block"),
        ):
            update_local_ssh_config("test")

        assert config_path.read_text() == original


class TestMultiStanzaSnippetRejected:
    """#365: a snippet with more than one Host block is not safely managed."""

    def test_two_host_blocks_are_refused(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        original = "Host keepsafe\n  HostName 10.0.0.1\n"
        config_path.write_text(original)
        snippet = "Host openshell-test\n  HostName 127.0.0.1\n\nHost openshell-test.default\n  HostName 127.0.0.2\n"

        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="does not contain a recognizable managed Host block"),
        ):
            changed, aliases, returned = update_local_ssh_config("test")

        assert changed is False
        assert aliases == ()
        assert returned == snippet
        assert config_path.read_text() == original


class TestUpdateLocalSshConfigWithLiveNames:
    """#365: the live sandbox set resolves a legacy dotted alias collision."""

    @staticmethod
    def _write(tmp_path: Path, text: str) -> Path:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True, exist_ok=True)
        path = config_dir / "ssh_config"
        path.write_text(text)
        return path

    def test_attributes_unmarked_dotted_alias_when_no_collision(self, tmp_path: Path) -> None:
        config_path = self._write(
            tmp_path,
            "Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 2222\n  User foo\n",
        )
        snippet = (
            "Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 2222\n  User foo\n  StrictHostKeyChecking yes\n"
        )
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            changed, aliases, returned_snippet = update_local_ssh_config("foo", live_names=frozenset({"foo"}))

        assert changed is True
        assert aliases == ("openshell-foo.default",)
        assert returned_snippet == snippet
        content = config_path.read_text()
        assert "StrictHostKeyChecking yes" in content
        assert "# sandboxctl-managed-sandbox: foo" in content

    def test_refuses_unmarked_dotted_alias_when_collision_exists(self, tmp_path: Path) -> None:
        original = "Host openshell-foo.default\n  HostName 10.0.0.9\n  Port 9999\n"
        config_path = self._write(tmp_path, original)
        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-foo.default\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
        ):
            update_local_ssh_config("foo", live_names=frozenset({"foo", "foo.default"}))
        assert config_path.read_text() == original

    def test_attributes_the_dotted_sandbox_side_when_no_collision(self, tmp_path: Path) -> None:
        config_path = self._write(
            tmp_path,
            "Host openshell-foo.default\n  HostName 127.0.0.2\n  Port 2222\n  User foo.default\n",
        )
        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value=("Host openshell-foo.default\n  HostName 127.0.0.2\n  Port 2222\n  User foo.default\n"),
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            changed, aliases, _snippet = update_local_ssh_config("foo.default", live_names=frozenset({"foo.default"}))

        assert changed is True
        assert aliases == ("openshell-foo.default",)
        content = config_path.read_text()
        assert "User foo.default" in content
        assert "# sandboxctl-managed-sandbox: foo.default" in content

    def test_second_update_is_unchanged(self, tmp_path: Path) -> None:
        config_path = self._write(tmp_path, "")
        snippet = "Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 2222\n"
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            first_changed, first_aliases, _first_snippet = update_local_ssh_config("foo", live_names=frozenset({"foo"}))
            first_content = config_path.read_text()
            second_changed, second_aliases, _second_snippet = update_local_ssh_config(
                "foo", live_names=frozenset({"foo"})
            )
            second_content = config_path.read_text()

        assert first_changed is True
        assert first_aliases == second_aliases
        assert second_changed is False
        assert first_content == second_content

    def test_replaces_old_scoped_alias_with_a_new_bare_snippet(self, tmp_path: Path) -> None:
        """#365: with a complete live set, an old dotted block yields to the bare one."""
        config_path = self._write(
            tmp_path,
            "Host openshell-foo.default\n  HostName 127.0.0.1\n  Port 2222\n  User foo\n"
            "\nHost keepme\n  HostName 10.0.0.1\n",
        )
        snippet = "Host openshell-foo\n  HostName 127.0.0.1\n  Port 2222\n  User foo\n  StrictHostKeyChecking yes\n"
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            changed, aliases, _returned = update_local_ssh_config("foo", live_names=frozenset({"foo"}))

        assert changed is True
        assert aliases == ("openshell-foo",)
        content = config_path.read_text()
        assert "openshell-foo.default" not in content
        assert "Host openshell-foo\n" in content
        assert "StrictHostKeyChecking yes" in content
        assert "# sandboxctl-managed-sandbox: foo" in content
        assert "Host keepme" in content

    def test_keeps_old_scoped_alias_without_live_names(self, tmp_path: Path) -> None:
        """Without a complete live set, the historical fail-closed behavior stays."""
        config_path = self._write(
            tmp_path,
            "Host openshell-foo.default\n  HostName 10.0.0.9\n  Port 9999\n",
        )
        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-foo\n  HostName 127.0.0.1\n  Port 2222\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("foo")

        content = config_path.read_text()
        assert "openshell-foo.default" in content
        assert "Port 9999" in content
        assert "Host openshell-foo\n" in content


class TestApplyLocalSshConfigWrites:
    """#365 review: writes are locked, atomic, symlink-safe, and mode-preserving."""

    def test_apply_does_not_fetch_the_gateway(self, tmp_path: Path) -> None:
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config") as mock_fetch,
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            changed, aliases = apply_local_ssh_config("test", "Host openshell-test\n  HostName 127.0.0.1\n")
        mock_fetch.assert_not_called()
        assert changed is True
        assert aliases == ("openshell-test",)

    def test_symlink_target_is_preserved(self, tmp_path: Path) -> None:
        dotfiles = tmp_path / "dotfiles"
        dotfiles.mkdir()
        real = dotfiles / "ssh_config"
        real.write_text("Host keepme\n  HostName 10.0.0.1\n")
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        link = config_dir / "ssh_config"
        link.symlink_to(real)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        assert link.is_symlink()
        assert link.resolve() == real
        assert "openshell-test" in real.read_text()
        assert "Host keepme" in real.read_text()

    def test_existing_mode_is_preserved(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text("Host keepme\n  HostName 10.0.0.1\n")
        config_path.chmod(0o600)

        with (
            patch(
                "sandboxctl.openshell.sandbox_ssh_config",
                return_value="Host openshell-test\n  HostName 127.0.0.1\n",
            ),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            update_local_ssh_config("test")

        assert (config_path.stat().st_mode & 0o777) == 0o600

    def test_second_idempotent_update_does_not_rewrite(self, tmp_path: Path) -> None:
        snippet = "Host openshell-test\n  HostName 127.0.0.1\n"
        with (
            patch("sandboxctl.openshell.sandbox_ssh_config", return_value=snippet),
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
        ):
            first_changed, _first_aliases, _first = update_local_ssh_config("test")
            first_content = (tmp_path / ".config" / "openshell" / "ssh_config").read_text()
            with patch("sandboxctl.openshell._atomic_write") as mock_write:
                second_changed, _second_aliases, _second = update_local_ssh_config("test")

        assert first_changed is True
        assert second_changed is False
        mock_write.assert_not_called()
        assert (tmp_path / ".config" / "openshell" / "ssh_config").read_text() == first_content

    def test_keepalive_write_preserves_mode(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text("Host keepme\n  HostName 10.0.0.1\n")
        config_path.chmod(0o640)

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        assert (config_path.stat().st_mode & 0o777) == 0o640
        assert "Host openshell-*" in config_path.read_text()


class TestSshRouteConflictGuard:
    """#365 review: an exact alias must not silently switch gateway targets."""

    @staticmethod
    def _write(tmp_path: Path, text: str) -> Path:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True, exist_ok=True)
        path = config_dir / "ssh_config"
        path.write_text(text)
        return path

    def test_different_proxy_route_is_refused(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name job --session job\n"
            "  StrictHostKeyChecking yes\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-b --name job --session job\n"
            "  StrictHostKeyChecking yes\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="routes to a different target") as record,
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert "ProxyCommand route differs" in str(record[0].message)
        assert config_path.read_text() == original

    def test_relocated_binary_with_the_same_route_is_replaced(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /Users/old/.local/bin/openshell ssh-proxy --gateway gw-a --name job\n"
            "  StrictHostKeyChecking no\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway gw-a --name job\n"
            "  StrictHostKeyChecking yes\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is True
        assert aliases == ("openshell-job.default",)
        content = config_path.read_text()
        assert "/opt/homebrew/bin/openshell" in content
        assert "/Users/old/.local/bin/openshell" not in content

    def test_different_hostname_or_port_is_refused(self, tmp_path: Path) -> None:
        original = "Host openshell-job.default\n  # sandboxctl-managed-sandbox: job\n  HostName 10.0.0.9\n  Port 9999\n"
        config_path = self._write(tmp_path, original)
        snippet = "Host openshell-job.default\n  HostName 127.0.0.1\n  Port 9999\n"

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="routes to a different target") as record,
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert "Hostname differs" in str(record[0].message)
        assert config_path.read_text() == original

    def test_unparsable_proxy_route_fails_closed(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            '  ProxyCommand "/usr/local/bin/openshell ssh-proxy --session job\n'
        )
        config_path = self._write(tmp_path, original)
        snippet = "Host openshell-job.default\n  ProxyCommand /usr/local/bin/openshell ssh-proxy --session job\n"

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_real_release_upgrade_relocates_binary_and_adds_known_hosts(self, tmp_path: Path) -> None:
        """v0.1.10 → v0.1.11: same target, relocated binary, new pinning flag."""
        original = (
            "Host openshell-mybox.default\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            "  ProxyCommand /Users/old/.local/bin/openshell ssh-proxy "
            "--gateway-name gw-a --name mybox --workspace default\n"
            "  StrictHostKeyChecking no\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-mybox.default\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy "
            "--gateway-name gw-a --name mybox --workspace default "
            "--known-hosts /home/test/.config/openshell/known_hosts/openshell/openshell-mybox.default\n"
            "  StrictHostKeyChecking yes\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, aliases = apply_local_ssh_config("mybox", snippet)

        assert changed is True
        assert aliases == ("openshell-mybox.default",)
        content = config_path.read_text()
        assert "/opt/homebrew/bin/openshell" in content
        assert "--known-hosts" in content
        assert "StrictHostKeyChecking yes" in content

    @pytest.mark.parametrize(
        ("old_selector", "new_selector"),
        [
            (
                "--gateway-name gw-a --name mybox",
                "--gateway-name gw-b --name mybox",
            ),
            ("--gateway gw-a --name mybox", "--gateway gw-b --name mybox"),
            ("--gateway gw-a --name mybox", "--gateway gw-a --name otherbox"),
            ("--gateway gw-a --sandbox mybox", "--gateway gw-a --sandbox otherbox"),
            (
                "--gateway gw-a --name mybox --workspace default",
                "--gateway gw-a --name mybox --workspace other",
            ),
            (
                "--gateway gw-a --name mybox --session mybox",
                "--gateway gw-a --name mybox --session otherbox",
            ),
        ],
    )
    def test_different_route_selector_is_refused(
        self,
        tmp_path: Path,
        old_selector: str,
        new_selector: str,
    ) -> None:
        original = (
            "Host openshell-mybox.default\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            f"  ProxyCommand /usr/local/bin/openshell ssh-proxy {old_selector}\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = f"Host openshell-mybox.default\n  ProxyCommand /usr/local/bin/openshell ssh-proxy {new_selector}\n"

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="ProxyCommand route differs"),
        ):
            changed, aliases = apply_local_ssh_config("mybox", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_different_server_urls_are_refused(self, tmp_path: Path) -> None:
        """v0.1.11 ``ssh-proxy --server URL`` selects a different endpoint."""
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw-a.example:8443 "
            "--name job --session job\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw-b.example:8443 "
            "--name job --session job\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="ProxyCommand route differs"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_same_server_with_known_hosts_pin_is_replaceable(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw.example:8443 "
            "--name job --session job\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw.example:8443 "
            "--name job --session job "
            "--known-hosts /home/test/.config/openshell/known_hosts/openshell/openshell-job.default\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is True
        assert aliases == ("openshell-job.default",)
        assert "--known-hosts" in config_path.read_text()

    def test_unknown_routing_option_fails_closed(self, tmp_path: Path) -> None:
        """An option this parser does not know could change the target."""
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw-a "
            "--name job --session job\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw-a "
            "--name job --session job --endpoint other\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    @pytest.mark.parametrize(
        "proxy",
        [
            "/usr/local/bin/proxy ssh-proxy --server https://gw-a --name job --session job",
            "/usr/local/bin/not-openshell ssh-proxy --server https://gw-a --name job --session job",
            "/usr/local/bin/openshell tunnel --server https://gw-a --name job --session job",
        ],
    )
    def test_non_openshell_ssh_proxy_fails_closed(self, tmp_path: Path, proxy: str) -> None:
        original = f"Host openshell-job.default\n  # sandboxctl-managed-sandbox: job\n  ProxyCommand {proxy}\n"
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw-a "
            "--name job --session job\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    @pytest.mark.parametrize(
        "proxy",
        [
            # The same selector twice with different values is not last-wins
            # comparable: the proxy's effective target is unprovable.
            "/usr/local/bin/openshell ssh-proxy --gateway-name gw-a --gateway-name gw-b --name job",
            # Scope without a name cannot identify the sandbox.
            "/usr/local/bin/openshell ssh-proxy --gateway-name gw-a --workspace default",
            # A name without a scope cannot identify the gateway/workspace.
            "/usr/local/bin/openshell ssh-proxy --name job",
            "/usr/local/bin/openshell ssh-proxy --sandbox job",
        ],
    )
    def test_incomplete_or_conflicting_route_fails_closed(self, tmp_path: Path, proxy: str) -> None:
        original = f"Host openshell-job.default\n  # sandboxctl-managed-sandbox: job\n  ProxyCommand {proxy}\n"
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway-name gw-a --name job\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_server_name_and_workspace_is_a_complete_comparable_route(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --server https://gw.example:8443 "
            "--name job --workspace default\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --server https://gw.example:8443 "
            "--name job --workspace default\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is True
        assert aliases == ("openshell-job.default",)
        assert "/opt/homebrew/bin/openshell" in config_path.read_text()

    def test_equals_and_space_option_forms_are_the_same_route(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-mybox.default\n"
            "  # sandboxctl-managed-sandbox: mybox\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway-name gw-a --name=mybox\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-mybox.default\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway-name=gw-a --name mybox\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, _aliases = apply_local_ssh_config("mybox", snippet)

        assert changed is True
        assert "--gateway-name=gw-a" in config_path.read_text()

    def test_duplicate_proxycommand_with_different_gateways_fails_closed(self, tmp_path: Path) -> None:
        """OpenSSH uses the first ProxyCommand; a conflicting duplicate is unprovable."""
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --session job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-b --session job\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --session job\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_proxy_without_a_route_selector_fails_closed(self, tmp_path: Path) -> None:
        """A proxy argv that names no target cannot prove the route is the same."""
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --known-hosts /tmp/kh\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --known-hosts /tmp/kh2\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_proxy_to_direct_transition_is_refused(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --session job\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = "Host openshell-job.default\n  HostName 127.0.0.1\n  Port 2222\n  User sandbox\n"

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="proxy/direct transition"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    @pytest.mark.parametrize("missing", ["HostName", "Port", "User"])
    def test_direct_to_direct_missing_a_field_is_refused(self, tmp_path: Path, missing: str) -> None:
        complete = {"HostName": "127.0.0.1", "Port": "2222", "User": "sandbox"}
        original = "Host openshell-job.default\n  # sandboxctl-managed-sandbox: job\n" + "".join(
            f"  {key} {value}\n" for key, value in complete.items()
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            + "".join(f"  {key} {value}\n" for key, value in complete.items() if key != missing)
            + "  StrictHostKeyChecking yes\n"
        )

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.warns(UserWarning, match="cannot be compared"),
        ):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is False
        assert aliases == ()
        assert config_path.read_text() == original

    def test_direct_to_direct_with_equal_values_is_replaced(self, tmp_path: Path) -> None:
        original = (
            "Host openshell-job.default\n"
            "  # sandboxctl-managed-sandbox: job\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  User sandbox\n"
            "  StrictHostKeyChecking no\n"
        )
        config_path = self._write(tmp_path, original)
        snippet = (
            "Host openshell-job.default\n"
            "  HostName 127.0.0.1\n"
            "  Port 2222\n"
            "  User sandbox\n"
            "  StrictHostKeyChecking yes\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            changed, aliases = apply_local_ssh_config("job", snippet)

        assert changed is True
        assert aliases == ("openshell-job.default",)
        content = config_path.read_text()
        assert "StrictHostKeyChecking yes" in content
        assert "StrictHostKeyChecking no" not in content


class TestSshConfigLockFailure:
    """An unusable lock must abort the write instead of failing open."""

    @staticmethod
    def _blocked_lock(tmp_path: Path) -> Path:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        # Opening a directory for append raises IsADirectoryError (an OSError).
        (config_dir / ".ssh_config.lock").mkdir()
        return config_dir / "ssh_config"

    def test_apply_fails_closed_when_lock_cannot_open(self, tmp_path: Path) -> None:
        config_path = self._blocked_lock(tmp_path)
        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SandboxError, match="lock file"),
        ):
            apply_local_ssh_config("test", "Host openshell-test\n  HostName 127.0.0.1\n")
        assert not config_path.exists()

    def test_keepalive_fails_closed_when_lock_cannot_open(self, tmp_path: Path) -> None:
        config_path = self._blocked_lock(tmp_path)
        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            pytest.raises(SandboxError, match="lock file"),
        ):
            ensure_ssh_keepalive()
        assert not config_path.exists()


class TestTofuSshHostKeys:
    """#365: first-connect host-key trust uses the managed known-hosts file."""

    def test_accepts_then_strict_verifies(self) -> None:
        calls: list[list[str]] = []

        def run(cmd: list[str], **kwargs: object) -> MagicMock:
            calls.append(cmd)
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        with patch("sandboxctl.openshell.subprocess.run", side_effect=run):
            alias, detail = tofu_ssh_host_keys(["openshell-foo", "openshell-foo.default"])

        assert alias == "openshell-foo.default"
        assert "openshell-foo.default" in detail
        assert len(calls) == 2
        assert "StrictHostKeyChecking=accept-new" in calls[0]
        assert "StrictHostKeyChecking=yes" in calls[1]
        assert "ControlMaster=no" in calls[0]
        assert "ControlPath=none" in calls[0]
        assert "ControlMaster=no" in calls[1]
        assert "ControlPath=none" in calls[1]
        assert "-F" not in calls[0]
        assert calls[0][-3:] == ["openshell-foo.default", "echo", "ok"]

    def test_probes_with_the_regenerated_block(self) -> None:
        """``-F`` makes SSH use the snippet, not an ambient ``Host *``."""
        snippet = (
            "Host openshell-foo\n"
            "  HostName 127.0.0.1\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-foo\n"
        )
        calls: list[list[str]] = []
        contents: list[str] = []

        def run(cmd: list[str], **kwargs: object) -> MagicMock:
            calls.append(cmd)
            contents.append(Path(cmd[2]).read_text())
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        with patch("sandboxctl.openshell.subprocess.run", side_effect=run):
            alias, detail = tofu_ssh_host_keys(["openshell-foo"], config_block=snippet)

        assert alias == "openshell-foo"
        assert "openshell-foo" in detail
        assert len(calls) == 2
        assert calls[0][1] == "-F"
        assert calls[1][1] == "-F"
        assert all(content == snippet for content in contents)
        # The temporary config is removed after probing.
        assert not Path(calls[0][2]).exists()

    def test_falls_back_to_the_next_alias(self) -> None:
        calls: list[list[str]] = []

        def run(cmd: list[str], **kwargs: object) -> MagicMock:
            calls.append(cmd)
            if len(calls) == 1:
                return MagicMock(returncode=255, stdout="", stderr="first failed")
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        with patch("sandboxctl.openshell.subprocess.run", side_effect=run):
            alias, detail = tofu_ssh_host_keys(["openshell-foo", "openshell-foo.default"])

        assert alias == "openshell-foo"
        assert "openshell-foo" in detail
        assert len(calls) == 3

    def test_reports_the_failure_detail(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=MagicMock(returncode=255, stdout="", stderr="Host key verification failed"),
        ):
            alias, detail = tofu_ssh_host_keys(["openshell-foo"])
        assert alias is None
        assert "Host key verification failed" in detail

    def test_missing_ssh_is_reported(self) -> None:
        with patch("sandboxctl.openshell.subprocess.run", side_effect=FileNotFoundError("ssh")):
            alias, detail = tofu_ssh_host_keys(["openshell-foo"])
        assert alias is None
        assert "ssh unavailable" in detail


class TestSshEffectiveSettings:
    """``ssh -G`` is the parser; callers never re-implement SSH semantics."""

    def test_parses_key_value_lines_lowercased(self) -> None:
        stdout = "hostname 10.0.0.1\nPort 2222\nUSER me\nproxycommand none\n"
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=MagicMock(returncode=0, stdout=stdout, stderr=""),
        ) as mock_run:
            settings = ssh_effective_settings("openshell-foo")

        assert settings == {"hostname": "10.0.0.1", "port": "2222", "user": "me", "proxycommand": "none"}
        assert mock_run.call_args[0][0] == ["ssh", "-G", "openshell-foo"]

    def test_config_block_is_staged_with_dash_f(self) -> None:
        seen: dict[str, str] = {}

        def run(cmd: list[str], **kwargs: object) -> MagicMock:
            config_path = Path(cmd[cmd.index("-F") + 1])
            seen["content"] = config_path.read_text()
            seen["path"] = str(config_path)
            return MagicMock(returncode=0, stdout="hostname h\n", stderr="")

        block = "Host openshell-foo\n  HostName h\n"
        with patch("sandboxctl.openshell.subprocess.run", side_effect=run):
            settings = ssh_effective_settings("openshell-foo", config_block=block)

        assert settings == {"hostname": "h"}
        assert seen["content"] == block
        assert not Path(seen["path"]).exists()

    @pytest.mark.parametrize(
        "side_effect",
        [
            FileNotFoundError("ssh"),
            subprocess.TimeoutExpired(["ssh"], 1),
            OSError("boom"),
        ],
    )
    def test_unavailable_ssh_returns_none(self, side_effect: BaseException) -> None:
        with patch("sandboxctl.openshell.subprocess.run", side_effect=side_effect):
            assert ssh_effective_settings("openshell-foo") is None

    def test_nonzero_exit_returns_none(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=MagicMock(returncode=255, stdout="", stderr="bad config"),
        ):
            assert ssh_effective_settings("openshell-foo") is None


class TestSshSnippetAliases:
    """Exact snippet aliases gate the write so a bad block never lands."""

    def test_dotted_alias_comes_first(self) -> None:
        block = "Host openshell-foo openshell-foo.default\n  HostName 10.0.0.1\n"
        assert ssh_snippet_aliases(block, "foo") == ("openshell-foo.default", "openshell-foo")

    def test_snippet_for_another_sandbox_is_rejected(self) -> None:
        block = "Host openshell-other\n  HostName 10.0.0.1\n"
        assert ssh_snippet_aliases(block, "foo") is None

    def test_wildcard_snippet_is_rejected(self) -> None:
        block = "Host openshell-*\n  HostName 10.0.0.1\n"
        assert ssh_snippet_aliases(block, "foo") is None


class TestSshSnippetPinsHostKey:
    """#365 review: the strict probe is meaningless unless the snippet pins the key."""

    _MANAGED_STORE = "/home/test/.config/openshell/known_hosts/openshell/openshell-foo"
    _PINNED = {
        "stricthostkeychecking": "true",
        "userknownhostsfile": _MANAGED_STORE,
    }

    @pytest.mark.parametrize("strict", ["yes", "true", "on", "accept-new", "YES", "True", "On", "Accept-New"])
    def test_accepts_strict_effective_values(self, strict: str) -> None:
        """OpenSSH prints ``true`` for ``yes``; ``on``/``true`` must be accepted too."""
        block = (
            "Host openshell-foo\n"
            f"  StrictHostKeyChecking {strict}\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-foo\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name foo "
            f"--known-hosts {self._MANAGED_STORE}\n"
        )
        settings = {**self._PINNED, "stricthostkeychecking": strict.lower()}
        with patch("sandboxctl.openshell.ssh_effective_settings", return_value=settings):
            assert ssh_snippet_pins_host_key(block, "foo") is True

    @pytest.mark.parametrize("strict", ["no", "false", "off", "ask", "NO", "Ask"])
    def test_rejects_permissive_effective_values(self, strict: str) -> None:
        block = "Host openshell-foo\n  HostName 10.0.0.1\n"
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={**self._PINNED, "stricthostkeychecking": strict.lower()},
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_resolves_quoted_and_last_value_directives(self) -> None:
        """A quoted value and repeated directives are resolved by ssh, not text."""
        block = (
            "Host openshell-foo\n"
            '  StrictHostKeyChecking "accept-new"\n'
            "  StrictHostKeyChecking no\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-foo\n"
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={**self._PINNED, "stricthostkeychecking": "no"},
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    @pytest.mark.parametrize(
        "settings",
        [
            {"stricthostkeychecking": "no", "userknownhostsfile": _MANAGED_STORE},
            {"stricthostkeychecking": "true", "userknownhostsfile": "none"},
            {"stricthostkeychecking": "true", "userknownhostsfile": "/dev/null"},
            {"stricthostkeychecking": "true", "userknownhostsfile": "/dev/null /dev/null"},
            {"stricthostkeychecking": "true", "userknownhostsfile": ""},
            {"stricthostkeychecking": "true"},
            # The default store is not the managed per-sandbox pin.
            {"stricthostkeychecking": "true", "userknownhostsfile": "/home/test/.ssh/known_hosts"},
            {
                "stricthostkeychecking": "true",
                "userknownhostsfile": "/home/test/.ssh/known_hosts /home/test/.ssh/known_hosts2",
            },
            {"userknownhostsfile": _MANAGED_STORE},
        ],
    )
    def test_rejects_unpinned_effective_settings(self, settings: dict[str, str]) -> None:
        block = "Host openshell-foo\n  HostName 10.0.0.1\n"
        with patch("sandboxctl.openshell.ssh_effective_settings", return_value=settings):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_unavailable_ssh_settings_are_unpinned(self) -> None:
        block = "Host openshell-foo\n  HostName 10.0.0.1\n"
        with patch("sandboxctl.openshell.ssh_effective_settings", return_value=None):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_exact_single_managed_store_passes_with_a_proxy_pin(self) -> None:
        """v0.1.11: the proxy's ``--known-hosts`` path must be the effective store."""
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            f"  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo --known-hosts {self._MANAGED_STORE}\n"
        )
        settings = {**self._PINNED, "userknownhostsfile": self._MANAGED_STORE}
        with patch("sandboxctl.openshell.ssh_effective_settings", return_value=settings):
            assert ssh_snippet_pins_host_key(block, "foo") is True

    def test_default_entry_ahead_of_managed_pin_fails(self) -> None:
        """SSH always includes the default store; accepting it would prove nothing."""
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            f"  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo --known-hosts {self._MANAGED_STORE}\n"
        )
        settings = {
            **self._PINNED,
            "userknownhostsfile": f"/home/test/.ssh/known_hosts {self._MANAGED_STORE}",
        }
        with patch("sandboxctl.openshell.ssh_effective_settings", return_value=settings):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_managed_pin_path_with_spaces_matches(self) -> None:
        """A managed path with spaces is one value, not several entries."""
        managed = "/home/test/Known Hosts/openshell/openshell-foo"
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            f'  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo --known-hosts "{managed}"\n'
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={**self._PINNED, "userknownhostsfile": f'"{managed}"'},
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is True

    def test_proxy_known_hosts_pin_accepts_equals_syntax(self) -> None:
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            f"  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo --known-hosts={self._MANAGED_STORE}\n"
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={**self._PINNED, "userknownhostsfile": self._MANAGED_STORE},
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is True

    def test_proxy_known_hosts_pin_missing_from_effective_store_fails(self) -> None:
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            f"  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo --known-hosts {self._MANAGED_STORE}\n"
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={
                **self._PINNED,
                "userknownhostsfile": "/home/test/.ssh/known_hosts",
            },
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_proxy_known_hosts_pin_mismatch_fails(self) -> None:
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            "  ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --session foo "
            "--known-hosts /home/test/.config/openshell/known_hosts/openshell/other\n"
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={
                **self._PINNED,
                "userknownhostsfile": f"/home/test/.ssh/known_hosts {self._MANAGED_STORE}",
            },
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_no_proxy_pin_is_rejected_even_with_a_managed_effective_store(self) -> None:
        """The default store is always included, so a managed path proves nothing.

        Without an explicit proxy ``--known-hosts`` pin, auto-trust would
        accept a host key SSH read from ``~/.ssh/known_hosts`` (or a stale
        entry), so the fallback must refuse rather than guess.
        """
        block = "Host openshell-foo\n  HostName 10.0.0.1\n"
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={
                **self._PINNED,
                "userknownhostsfile": f"/home/test/.ssh/known_hosts {self._MANAGED_STORE}",
            },
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    def test_proxy_without_a_known_hosts_pin_is_rejected(self) -> None:
        block = (
            "Host openshell-foo\n"
            "  StrictHostKeyChecking yes\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name foo\n"
        )
        with patch(
            "sandboxctl.openshell.ssh_effective_settings",
            return_value={**self._PINNED, "userknownhostsfile": self._MANAGED_STORE},
        ):
            assert ssh_snippet_pins_host_key(block, "foo") is False

    @pytest.mark.skipif(shutil.which("ssh") is None, reason="ssh is not installed")
    def test_real_ssh_g_output_pins_the_managed_store(self) -> None:
        """Regression: real ``ssh -G`` prints ``true`` for ``StrictHostKeyChecking yes``."""
        managed = "~/.config/openshell/known_hosts/openshell/openshell-test"
        block = (
            "Host openshell-test\n"
            "  StrictHostKeyChecking yes\n"
            f"  UserKnownHostsFile {managed}\n"
            "  ProxyCommand /usr/local/bin/openshell ssh-proxy --gateway gw-a --name test "
            f"--known-hosts {managed}\n"
        )
        asserts = ssh_snippet_pins_host_key(block, "test")
        assert asserts is True
        # Sanity-check the premise: OpenSSH normalizes the directive on 9.6
        # (``true``), so a text-level comparison against "yes" alone rejects
        # this valid snippet.
        settings = ssh_effective_settings("openshell-test", config_block=block)
        assert settings is not None
        assert settings["stricthostkeychecking"] in {"yes", "true", "on"}

    @pytest.mark.skipif(shutil.which("ssh") is None, reason="ssh is not installed")
    def test_real_ssh_g_default_store_is_not_pinned(self) -> None:
        block = "Host openshell-test\n  StrictHostKeyChecking yes\n  UserKnownHostsFile ~/.ssh/known_hosts\n"
        assert ssh_snippet_pins_host_key(block, "test") is False

    @pytest.mark.skipif(shutil.which("ssh") is None, reason="ssh is not installed")
    def test_real_ssh_g_default_then_managed_store_without_a_pin_is_rejected(self) -> None:
        """A default entry ahead of a managed path must not authorize TOFU."""
        block = (
            "Host openshell-test\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.ssh/known_hosts "
            "~/.config/openshell/known_hosts/openshell/openshell-test\n"
        )
        assert ssh_snippet_pins_host_key(block, "test") is False


class TestStrictProbeSshAlias:
    """The second probe must run against the user's effective config (no -F)."""

    def test_success_and_argv(self) -> None:
        calls: list[list[str]] = []

        def run(cmd: list[str], **kwargs: object) -> MagicMock:
            calls.append(cmd)
            return MagicMock(returncode=0, stdout="ok\n", stderr="")

        with patch("sandboxctl.openshell.subprocess.run", side_effect=run):
            ok, detail = strict_probe_ssh_alias("openshell-foo")

        assert ok is True
        assert "openshell-foo" in detail
        assert len(calls) == 1
        argv = calls[0]
        assert "-F" not in argv
        assert "BatchMode=yes" in argv
        assert "StrictHostKeyChecking=yes" in argv
        assert "ControlMaster=no" in argv
        assert "ControlPath=none" in argv
        assert "ConnectTimeout=5" in argv

    def test_failure_reports_shadowing_config(self) -> None:
        with patch(
            "sandboxctl.openshell.subprocess.run",
            return_value=MagicMock(returncode=255, stdout="", stderr="Permission denied"),
        ):
            ok, detail = strict_probe_ssh_alias("openshell-foo")
        assert ok is False
        assert "effective SSH config" in detail
        assert "Permission denied" in detail


class TestAliasCandidates:
    """#365: dotted aliases resolve to the longest workspace prefix, not the first."""

    def test_nested_dotted_name_uses_the_longest_prefix(self) -> None:
        candidates = _alias_candidates("openshell-foo.bar.default")
        assert candidates == {"foo.bar.default", "foo.bar"}
        assert "foo" not in candidates

    def test_bare_and_single_dotted_names(self) -> None:
        assert _alias_candidates("openshell-foo") == {"foo"}
        assert _alias_candidates("openshell-foo.default") == {"foo.default", "foo"}

    @pytest.mark.parametrize(
        "pattern",
        ["openshell-*", "openshell-*.*", "openshell-foo?", "openshell-", "other-foo", "ssh-foo"],
    )
    def test_unattributable_patterns(self, pattern: str) -> None:
        assert _alias_candidates(pattern) is None

    def test_nested_alias_attribution_for_the_workspace_prefix(self) -> None:
        pattern = "openshell-foo.bar.default"
        # The literal dotted sandbox is live: the prefix may not claim it.
        assert _unattributable_alias(pattern, "foo.bar", frozenset({"foo.bar.default"})) is True
        # Only the prefix is live: the alias is attributed to it.
        assert _unattributable_alias(pattern, "foo.bar", frozenset({"foo.bar"})) is False
        # Never treated as ``foo``: it is not one of foo's candidates.
        assert "foo" not in (_alias_candidates(pattern) or set())


class TestAtomicWrite:
    """#365 review: a failed write must never truncate the SSH config."""

    def test_replaces_content(self, tmp_path: Path) -> None:
        target = tmp_path / "ssh_config"
        target.write_text("old\n")
        _atomic_write(target, "new\n")
        assert target.read_text() == "new\n"

    def test_failed_replace_leaves_original_untouched(self, tmp_path: Path) -> None:
        target = tmp_path / "ssh_config"
        target.write_text("original\n")
        with (
            patch("sandboxctl.openshell.os.replace", side_effect=OSError("disk full")),
            pytest.raises(OSError, match="disk full"),
        ):
            _atomic_write(target, "replacement\n")

        assert target.read_text() == "original\n"
        assert list(tmp_path.iterdir()) == [target]


class TestProxyPinRecognition:
    """A pin only counts when it comes from a recognized openshell route."""

    def test_unrelated_proxy_command_cannot_declare_the_pin(self) -> None:
        block = (
            "Host openshell-test\n"
            "  ProxyCommand not-openshell ssh-proxy --name test --workspace default "
            "--known-hosts ~/.config/openshell/known_hosts/openshell/openshell-test\n"
            "  StrictHostKeyChecking yes\n"
            "  UserKnownHostsFile ~/.config/openshell/known_hosts/openshell/openshell-test\n"
        )
        assert ssh_snippet_pins_host_key(block, "test") is False


class TestSshAliasAmbiguityDetection:
    """Read-only detection used by open/health before using an alias."""

    def _write_config(self, tmp_path: Path, content: str) -> Path:
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text(content)
        return config_path

    def test_missing_config_is_not_ambiguous(self, tmp_path: Path) -> None:
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            assert ssh_alias_ambiguity("test") is None

    def test_unmarked_dotted_alias_is_ambiguous(self, tmp_path: Path) -> None:
        original = "Host openshell-test.default\n  HostName 10.0.0.9\n  Port 9999\n"
        config_path = self._write_config(tmp_path, original)
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            reason = ssh_alias_ambiguity("test")

        assert reason is not None
        assert "ambiguous" in reason
        # Read-only: detection never rewrites the file.
        assert config_path.read_text() == original

    def test_marked_exact_alias_is_not_ambiguous(self, tmp_path: Path) -> None:
        self._write_config(
            tmp_path,
            "Host openshell-test.default\n  # sandboxctl-managed-sandbox: test\n  HostName 10.0.0.9\n  Port 9999\n",
        )
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            assert ssh_alias_ambiguity("test") is None

    def test_legacy_unmarked_bare_alias_is_not_ambiguous(self, tmp_path: Path) -> None:
        """The un-dotted bare alias uniquely names one sandbox."""
        self._write_config(tmp_path, "Host openshell-test\n  HostName 10.0.0.9\n  Port 9999\n")
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            assert ssh_alias_ambiguity("test") is None

    def test_alias_owned_by_dotted_sandbox_is_ambiguous(self, tmp_path: Path) -> None:
        self._write_config(
            tmp_path,
            "Host openshell-test.default\n  # sandboxctl-managed-sandbox: test.default\n  HostName 10.0.0.9\n",
        )
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            reason = ssh_alias_ambiguity("test")

        assert reason is not None
        assert "already owned by sandbox 'test.default'" in reason

    def test_generic_refusal_does_not_hide_later_ambiguity(self, tmp_path: Path) -> None:
        """An earlier mixed block must not mask an ambiguous alias after it."""
        original = (
            "Host openshell-test otherhost\n  HostName 127.0.0.1\n\nHost openshell-test.default\n  HostName 10.0.0.9\n"
        )
        config_path = self._write_config(tmp_path, original)
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            reason = ssh_alias_ambiguity("test")

        assert reason is not None
        assert "ambiguous" in reason
        assert config_path.read_text() == original

    def test_separately_owned_nested_alias_is_not_ambiguous(self, tmp_path: Path) -> None:
        """``openshell-test.other.default`` belongs to ``test.other``, not ``test``."""
        original = (
            "Host openshell-test.other.default\n  # sandboxctl-managed-sandbox: test.other\n  HostName 10.0.0.9\n"
        )
        config_path = self._write_config(tmp_path, original)
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            assert ssh_alias_ambiguity("test") is None

        assert config_path.read_text() == original

    def test_actual_candidate_still_blocks_beside_nested_alias(self, tmp_path: Path) -> None:
        """A real candidate owned by ``test.default`` remains ambiguous."""
        self._write_config(
            tmp_path,
            "Host openshell-test.other.default\n"
            "  # sandboxctl-managed-sandbox: test.other\n"
            "  HostName 10.0.0.1\n"
            "\n"
            "Host openshell-test.default\n"
            "  # sandboxctl-managed-sandbox: test.default\n"
            "  HostName 10.0.0.9\n",
        )
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            reason = ssh_alias_ambiguity("test")

        assert reason is not None
        assert "already owned by sandbox 'test.default'" in reason


class TestEnsureSshKeepalive:
    """Tests for SSH keepalive idempotent config write."""

    def test_creates_keepalive_block_on_first_call(self, tmp_path: Path) -> None:
        """First call writes the Host openshell-* keepalive block."""
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        config_path = tmp_path / ".config" / "openshell" / "ssh_config"
        assert config_path.exists()
        content = config_path.read_text()
        assert "Host openshell-*" in content
        assert "ServerAliveInterval 60" in content
        assert "ServerAliveCountMax 3" in content
        assert "TCPKeepAlive yes" in content
        assert "ConnectTimeout 10" in content

    def test_idempotent_second_call_no_duplicate(self, tmp_path: Path) -> None:
        """Second call does not duplicate the keepalive block."""
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()
            ensure_ssh_keepalive()

        config_path = tmp_path / ".config" / "openshell" / "ssh_config"
        content = config_path.read_text()
        # ServerAliveInterval should appear exactly once
        assert content.count("ServerAliveInterval 60") == 1

    def test_creates_directory_if_missing(self, tmp_path: Path) -> None:
        """Creates ~/.config/openshell directory if it doesn't exist."""
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        config_dir = tmp_path / ".config" / "openshell"
        assert config_dir.exists()
        assert config_dir.is_dir()

    def test_preserves_existing_content(self, tmp_path: Path) -> None:
        """Appends to existing file without clobbering existing entries."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "ssh_config"
        config_path.write_text("Host openshell-existing\n  HostName 127.0.0.1\n")

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        content = config_path.read_text()
        assert "Host openshell-existing" in content
        assert "Host openshell-*" in content


class TestProviderCreate:
    def test_creates_provider(self) -> None:
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            provider_create("github", "github-app", "token123")
            cmd = mock_run.call_args[0][0]
            assert "--name" in cmd
            assert "github" in cmd
            assert "--type" in cmd
            assert "--credential" in cmd
            assert "--label" in cmd

    def test_deletes_before_create(self) -> None:
        """provider_create deletes first so stale credentials are never inherited (#92)."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            provider_create("vertex-claude", "vertex", "CRED=new-project-id")

            calls = mock_run.call_args_list
            assert len(calls) == 2  # delete then create
            delete_cmd = calls[0][0][0]
            create_cmd = calls[1][0][0]
            assert delete_cmd == ["openshell", "provider", "delete", "vertex-claude"]
            assert "create" in create_cmd
            assert "CRED=new-project-id" in create_cmd

    def test_from_gcloud_adc_omits_credential_flag(self) -> None:
        """from_gcloud_adc=True uses --from-gcloud-adc instead of --credential."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            provider_create("vertex-claude", "google-vertex-ai", from_gcloud_adc=True)

            create_cmd = mock_run.call_args_list[1][0][0]
            assert "--from-gcloud-adc" in create_cmd
            assert "--credential" not in create_cmd
            assert "--type" in create_cmd
            assert "google-vertex-ai" in create_cmd

    def test_already_exists_with_verified_adc_identity_rotates_refresh_material(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pinned ADC provider is rotated to the current gcloud account (#ADC-reuse)."""
        adc_path = tmp_path / "application_default_credentials.json"
        adc_path.write_text(
            json.dumps(
                {
                    "type": "authorized_user",
                    "client_id": "test-client-id.apps.googleusercontent.com",
                    "client_secret": "test-client-secret",
                    "refresh_token": "test-refresh-token",
                }
            )
        )
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(adc_path))
        identity = provider_identity_from_adc_profile("google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE)
        assert identity.credential_keys == ("GOOGLE_VERTEX_AI_TOKEN",)
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "vertex-claude",
                                "type": "google-vertex-ai",
                                "credential_keys": ["GOOGLE_VERTEX_AI_TOKEN"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
            MagicMock(returncode=0, stdout="configured", stderr=""),
            MagicMock(returncode=0, stdout="rotated", stderr=""),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            provider_create("vertex-claude", "google-vertex-ai", from_gcloud_adc=True, identity=identity)

        calls = [call[0][0] for call in mock_run.call_args_list]
        assert calls[-2][:4] == ["openshell", "provider", "refresh", "configure"]
        assert calls[-2][calls[-2].index("--credential-key") + 1] == "GOOGLE_VERTEX_AI_TOKEN"
        assert calls[-2][calls[-2].index("--strategy") + 1] == "oauth2-refresh-token"
        assert "client_id=test-client-id.apps.googleusercontent.com" in calls[-2]
        assert calls[-1] == [
            "openshell",
            "provider",
            "refresh",
            "rotate",
            "vertex-claude",
            "--credential-key",
            "GOOGLE_VERTEX_AI_TOKEN",
        ]
        # Secrets use the env indirection, never argv.
        assert not any("test-client-secret" in arg or "test-refresh-token" in arg for arg in calls[-2])
        configure_env = mock_run.call_args_list[-2].kwargs["env"]
        assert configure_env["_SANDBOXCTL_GCLOUD_ADC_CLIENT_SECRET"] == "test-client-secret"
        assert configure_env["_SANDBOXCTL_GCLOUD_ADC_REFRESH_TOKEN"] == "test-refresh-token"

    def test_already_exists_with_missing_adc_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without current ADC, a pinned ADC provider is never reused."""
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "missing.json"))
        identity = provider_identity_from_adc_profile("google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE)
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "vertex-claude",
                                "type": "google-vertex-ai",
                                "credential_keys": ["GOOGLE_VERTEX_AI_TOKEN"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            with pytest.raises(SandboxError, match="cannot read gcloud Application Default Credentials"):
                provider_create("vertex-claude", "google-vertex-ai", from_gcloud_adc=True, identity=identity)

        calls = [call[0][0] for call in mock_run.call_args_list]
        assert not any("refresh" in call for call in calls)

    def test_verify_replaces_unpinned_mismatched_provider(self) -> None:
        """An unpinned provider is verified-deleted before recreation."""
        requested = ProviderIdentity(provider_type="my-llm", credential_keys=("MY_LLM_API_KEY",))
        existing = {
            "name": "my-llm",
            "type": "my-llm",
            "credential_keys": ["MY_LLM_API_KEY"],
            "config_keys": [],
            "labels": {_PROVIDER_IDENTITY_LABEL: "obsolete-digest"},
        }
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", side_effect=[existing, None]),
            patch("sandboxctl.openshell._run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as mock_run,
        ):
            assert verify_provider_reuse("my-llm", requested) is False

        assert mock_run.call_args[0][0] == ["openshell", "provider", "delete", "my-llm"]

    def test_verify_replaces_unlabelled_unpinned_provider(self) -> None:
        """A provider predating identity labels can be upgraded without manual deletion."""
        requested = ProviderIdentity(provider_type="my-llm", credential_keys=("MY_LLM_API_KEY",))
        existing = {
            "name": "my-llm",
            "type": "my-llm",
            "credential_keys": ["MY_LLM_API_KEY"],
            "config_keys": [],
        }
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", side_effect=[existing, None]),
            patch("sandboxctl.openshell._run", return_value=MagicMock(returncode=0, stdout="", stderr="")),
        ):
            assert verify_provider_reuse("my-llm", requested) is False

    def test_verify_pinned_mismatched_provider_still_fails_closed(self) -> None:
        """A pinned provider cannot be replaced; the mismatch is fatal."""
        requested = ProviderIdentity(provider_type="my-llm", credential_keys=("MY_LLM_API_KEY",))
        existing = {
            "name": "my-llm",
            "type": "my-llm",
            "credential_keys": ["MY_LLM_API_KEY"],
            "config_keys": [],
            "labels": {_PROVIDER_IDENTITY_LABEL: "obsolete-digest"},
        }
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch(
                "sandboxctl.openshell._run",
                return_value=MagicMock(returncode=1, stdout="", stderr="provider is pinned"),
            ),
            pytest.raises(SandboxError, match="pinned or the gateway refused to delete it"),
        ):
            verify_provider_reuse("my-llm", requested)

    def test_verify_matching_provider_is_not_deleted(self) -> None:
        identity = provider_identity_from_adc_profile("google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE)
        existing = {
            "name": "vertex-claude",
            "type": "google-vertex-ai",
            "credential_keys": ["GOOGLE_VERTEX_AI_TOKEN"],
            "config_keys": [],
            "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
        }
        with (
            patch("sandboxctl.openshell._lookup_existing_provider", return_value=existing),
            patch("sandboxctl.openshell._run") as mock_run,
        ):
            assert verify_provider_reuse("vertex-claude", identity) is True

        mock_run.assert_not_called()

    def test_same_reference_rotation_updates_pinned_provider(self) -> None:
        """A rotated secret under an unchanged reference must be pushed to the provider."""
        identity = ProviderIdentity(provider_type="github", credential_keys=("GITHUB_TOKEN",))
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "github",
                                "type": "github",
                                "credential_keys": ["GITHUB_TOKEN"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
            MagicMock(returncode=0, stdout="updated", stderr=""),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            provider_create("github", "github", "GITHUB_TOKEN=rotated", identity=identity)

        assert mock_run.call_args_list[-1][0][0] == [
            "openshell",
            "provider",
            "update",
            "github",
            "--credential",
            "GITHUB_TOKEN=rotated",
        ]

    def test_same_reference_rotation_update_failure_never_reuses_stale_credential(self) -> None:
        """If the pinned credential cannot be updated, create fails instead of reusing it."""
        identity = ProviderIdentity(provider_type="github", credential_keys=("GITHUB_TOKEN",))
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "github",
                                "type": "github",
                                "credential_keys": ["GITHUB_TOKEN"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
            MagicMock(returncode=1, stdout="", stderr="provider is pinned"),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="could not be updated after rotation"):
                provider_create("github", "github", "GITHUB_TOKEN=rotated", identity=identity)

    def test_already_exists_with_unverifiable_identity_fails_closed(self) -> None:
        """Provider list failure means the attached identity is unknown: never reuse."""
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(returncode=1, stdout="", stderr="list unavailable"),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="could not verify"):
                provider_create("vertex-claude", "google-vertex-ai", "CRED=value")

    def test_already_exists_without_identity_label_fails_closed(self) -> None:
        """An existing provider predating the identity label is unverified."""
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "vertex-claude",
                                "type": "google-vertex-ai",
                                "credential_keys": ["CRED"],
                                "config_keys": [],
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="no sandboxctl identity label"):
                provider_create("vertex-claude", "google-vertex-ai", "CRED=value")

    def test_already_exists_with_mismatched_credential_fails_closed(self) -> None:
        """A changed credential reference must not silently reuse the old provider."""
        identity = ProviderIdentity(provider_type="vertex-claude", credential_keys=("NEW_CRED",))
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "vertex-claude",
                                "type": "vertex-claude",
                                "credential_keys": ["OLD_CRED"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="credential references"):
                provider_create("vertex-claude", "vertex-claude", "NEW_CRED=value", identity=identity)

    def test_already_exists_with_mismatched_endpoint_fails_closed(self) -> None:
        """A changed endpoint identity (digest) must not be reused."""
        requested = ProviderIdentity(
            provider_type="my-llm",
            credential_keys=("MY_LLM_API_KEY",),
            endpoints=(("new.example.com", "443", "", "rest"),),
        )
        old = ProviderIdentity(
            provider_type="my-llm",
            credential_keys=("MY_LLM_API_KEY",),
            endpoints=(("old.example.com", "443", "", "rest"),),
        )
        responses = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr="message: provider already exists"),
            MagicMock(
                returncode=0,
                stdout=json.dumps(
                    {
                        "providers": [
                            {
                                "name": "my-llm",
                                "type": "my-llm",
                                "credential_keys": ["MY_LLM_API_KEY"],
                                "config_keys": [],
                                "labels": {_PROVIDER_IDENTITY_LABEL: old.digest()},
                            }
                        ],
                        "next_page_token": "",
                    }
                ),
                stderr="",
            ),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="identity differs"):
                provider_create("my-llm", "my-llm", "MY_LLM_API_KEY=value", identity=requested)

    def test_unexpected_error_raises(self) -> None:
        """A non-benign provider create failure stops sandbox setup."""
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="unsupported provider type")
            with pytest.raises(SandboxError, match="unsupported provider type"):
                provider_create("vertex-claude", "bogus-type")


class TestProviderProfileImport:
    def test_imports_profile_globally(self, tmp_path: Path) -> None:
        profile = tmp_path / "google-vertex-ai.yaml"
        profile.write_text("id: google-vertex-ai\n")
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
            provider_profile_import(profile, "google-vertex-ai")

        assert mock_run.call_args[0][0] == [
            "openshell",
            "provider",
            "profile",
            "import",
            "-f",
            str(profile),
            "--global",
        ]

    def test_updates_existing_profile(self, tmp_path: Path) -> None:
        profile = tmp_path / "google-vertex-ai.yaml"
        profile.write_text("id: google-vertex-ai\n")
        responses = [
            MagicMock(returncode=1, stdout="", stderr="custom provider profile already exists"),
            MagicMock(returncode=0, stdout="id: google-vertex-ai\nresource_version: 7\n", stderr=""),
            MagicMock(returncode=0, stdout="", stderr=""),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses) as mock_run:
            provider_profile_import(profile, "google-vertex-ai")

        assert mock_run.call_args_list[1][0][0] == [
            "openshell",
            "provider",
            "profile",
            "export",
            "--global",
            "--output",
            "yaml",
            "google-vertex-ai",
        ]
        assert mock_run.call_args_list[2][0][0][-2:] == ["--global", "google-vertex-ai"]
        assert "resource_version: 7" in profile.read_text()

    def test_profile_update_requires_exported_resource_version(self, tmp_path: Path) -> None:
        profile = tmp_path / "google-vertex-ai.yaml"
        profile.write_text("id: google-vertex-ai\n")
        responses = [
            MagicMock(returncode=1, stdout="", stderr="custom provider profile already exists"),
            MagicMock(returncode=0, stdout="id: google-vertex-ai\n", stderr=""),
        ]
        with patch("sandboxctl.openshell._run", side_effect=responses):
            with pytest.raises(SandboxError, match="did not include a resource_version"):
                provider_profile_import(profile, "google-vertex-ai")

    def test_profile_failure_raises(self, tmp_path: Path) -> None:
        profile = tmp_path / "google-vertex-ai.yaml"
        profile.write_text("id: google-vertex-ai\n")
        with patch("sandboxctl.openshell._run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="invalid profile")
            with pytest.raises(SandboxError, match="invalid profile"):
                provider_profile_import(profile, "google-vertex-ai")


class TestEnsureSshKeepaliveAliasShapes:
    """Keepalive Host pattern must cover both alias shapes, idempotently."""

    def test_keepalive_covers_both_alias_shapes(self, tmp_path: Path) -> None:
        """The keepalive Host line covers openshell-* and openshell-*.*."""
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        content = (tmp_path / ".config" / "openshell" / "ssh_config").read_text()
        # Both patterns on a single Host line (no duplicated block)
        assert "Host openshell-* openshell-*.*" in content
        assert content.count("Host openshell-") == 1
        assert content.count("ServerAliveInterval 60") == 1

    def test_idempotent_across_repeated_calls(self, tmp_path: Path) -> None:
        """Repeated calls never duplicate the keepalive block."""
        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()
            ensure_ssh_keepalive()
            ensure_ssh_keepalive()

        content = (tmp_path / ".config" / "openshell" / "ssh_config").read_text()
        assert content.count("Host openshell-* openshell-*.*") == 1
        assert content.count("ServerAliveInterval 60") == 1

    def test_legacy_single_pattern_block_still_guarded(self, tmp_path: Path) -> None:
        """An existing older single-pattern keepalive block is not appended to."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        (config_dir / "ssh_config").write_text(
            "Host openshell-*\n  ServerAliveInterval 60\n  ServerAliveCountMax 3\n"
            "  TCPKeepAlive yes\n  ConnectTimeout 10\n"
        )

        with patch("sandboxctl.openshell.Path.home", return_value=tmp_path):
            ensure_ssh_keepalive()

        content = (config_dir / "ssh_config").read_text()
        assert content.count("ServerAliveInterval 60") == 1
