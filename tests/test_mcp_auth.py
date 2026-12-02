"""Tests for the mcp-auth orchestration (mocked exec/subprocess; no live sandbox)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl.cli import app
from sandboxctl.mcp_auth import (
    ForwardError,
    extract_authorize_url,
    extract_callback_port,
    host_mcp_servers,
    mcp_server_connected,
    sanitize_log_tail,
    start_forward,
)
from sandboxctl.openshell import ExecOutcome, SandboxError

runner = CliRunner()

AUTH_LOG = (
    "Starting OAuth flow for atlassian\n"
    "Visit the following URL to authorize:\n"
    "https://auth.atlassian.com/authorize?client_id=abc123&"
    "redirect_uri=http%3A%2F%2F127.0.0.1%3A53912%2Fcallback&state=xyz\n"
)
# A raw authorize URL with an encoded scope. Decoding the whole URL before
# opening it would truncate this at the first space and change %2B/%26 (H8).
ENCODED_SCOPE_URL = (
    "https://auth.atlassian.com/authorize?client_id=abc123&"
    "scope=read%3Ame%20write%2Bextra%26more&"
    "redirect_uri=http%3A%2F%2F127.0.0.1%3A53912%2Fcallback&state=xyz"
)
ENCODED_SCOPE_LOG = f"Visit the following URL to authorize:\n{ENCODED_SCOPE_URL}\n"
CONNECTED_LIST = "atlassian  connected  https://mcp.atlassian.com/v2/mcp\n"
DISCONNECTED_LIST = "atlassian  disconnected  https://mcp.atlassian.com/v2/mcp\n"


class FakeClock:
    """Test seam replacing mcp_auth._sleep / mcp_auth._monotonic."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _outcome(exit_code: int = 0, stdout: str = "", stderr: str = "") -> ExecOutcome:
    return ExecOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr)


class FakeExec:
    """Dispatches sandbox exec calls by script content."""

    def __init__(
        self,
        *,
        reachable: bool = True,
        declared: str = "yes",
        log_lines: list[str] | None = None,
        list_outputs: list[str] | None = None,
        auth_pid: int = 4242,
    ) -> None:
        self.reachable = reachable
        self.declared = declared
        self.logs = log_lines if log_lines is not None else [AUTH_LOG]
        self._last_log = ""
        self.list_outputs = list_outputs if list_outputs is not None else [CONNECTED_LIST]
        self.auth_pid = auth_pid
        self.scripts: list[str] = []

    def __call__(self, name: str, script: str, **_kwargs: object) -> ExecOutcome:
        self.scripts.append(script)
        if script == "true":
            if not self.reachable:
                raise SandboxError("sandbox not found")
            return _outcome()
        if "OPENCODE_CONFIG_CONTENT" in script:
            return _outcome(stdout=f"{self.declared}\n")
        if "setsid nohup" in script and "opencode mcp auth" in script:
            return _outcome(stdout=f"{self.auth_pid}\n")
        if script.startswith("cat "):
            if self.logs:
                self._last_log = self.logs.pop(0)
            return _outcome(stdout=self._last_log)
        if "opencode mcp list" in script:
            if not self.list_outputs:
                return _outcome(stdout=DISCONNECTED_LIST)
            return _outcome(stdout=self.list_outputs.pop(0))
        return _outcome()


def _forward_proc(alive: bool = True, stderr: str = "") -> MagicMock:
    proc = MagicMock()
    proc.poll.return_value = None if alive else 1
    stderr_stream = MagicMock()
    stderr_stream.read.return_value = stderr
    proc.stderr = stderr_stream
    proc.stdout = None
    return proc


def _invoke(
    exec_mock: FakeExec,
    forward_proc: MagicMock | None = None,
    *,
    args: list[str] | None = None,
    host_servers: list[str] | None = None,
    gateway_env: dict[str, str] | None = None,
) -> object:
    clock = FakeClock()
    if forward_proc is None:
        forward_proc = _forward_proc()
    with (
        patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=exec_mock),
        patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=host_servers or []),
        patch("sandboxctl.mcp_auth.osh.gateway_env_for_sandbox", return_value=gateway_env) as gateway,
        patch("sandboxctl.mcp_auth.subprocess.Popen", return_value=forward_proc) as popen,
        patch("sandboxctl.mcp_auth._sleep", side_effect=clock.sleep),
        patch("sandboxctl.mcp_auth._monotonic", side_effect=clock.monotonic),
        patch("webbrowser.open", return_value=True) as browser_open,
    ):
        result = runner.invoke(app, args or ["mcp-auth", "sbx", "atlassian"])
    result.popen = popen  # type: ignore[attr-defined]
    result.browser_open = browser_open  # type: ignore[attr-defined]
    result.forward_proc = forward_proc  # type: ignore[attr-defined]
    result.gateway = gateway  # type: ignore[attr-defined]
    return result


def _kill_scripts(exec_mock: FakeExec) -> list[str]:
    return [script for script in exec_mock.scripts if "kill -TERM" in script]


class TestExtraction:
    def test_authorize_url_from_encoded_redirect(self) -> None:
        url = extract_authorize_url(AUTH_LOG)
        assert url is not None
        assert url.startswith("https://auth.atlassian.com/authorize")
        assert "redirect_uri" in url

    def test_authorize_url_preserved_byte_identical_with_encoded_scope(self) -> None:
        # H8: never URL-decode the authorize URL before opening it.
        url = extract_authorize_url(ENCODED_SCOPE_LOG)
        assert url == ENCODED_SCOPE_URL
        assert " " not in url
        assert "scope=read%3Ame%20write%2Bextra%26more" in url

    def test_port_extracted_from_encoded_scope_url(self) -> None:
        assert extract_callback_port(ENCODED_SCOPE_LOG) == 53912

    def test_authorize_url_missing(self) -> None:
        assert extract_authorize_url("nothing here\n") is None

    def test_port_from_encoded_redirect_uri(self) -> None:
        assert extract_callback_port(AUTH_LOG) == 53912

    def test_port_from_decoded_redirect_uri(self) -> None:
        log = "redirect_uri=http://127.0.0.1:41234/callback\n"
        assert extract_callback_port(log) == 41234

    def test_port_from_bare_callback_mention(self) -> None:
        assert extract_callback_port("listening on 127.0.0.1:9911/callback") == 9911

    def test_port_missing(self) -> None:
        assert extract_callback_port("no url at all") is None

    def test_connected_statuses(self) -> None:
        assert mcp_server_connected("atlassian  connected  url", "atlassian")
        assert mcp_server_connected("  atlassian   ✓ connected", "atlassian")

    def test_disconnected_and_other_servers(self) -> None:
        assert not mcp_server_connected("atlassian  disconnected", "atlassian")
        assert not mcp_server_connected("atlassian  not connected", "atlassian")
        assert not mcp_server_connected("linear  connected", "atlassian")

    def test_server_name_matching_is_exact(self) -> None:
        # M8: `atlassian` must not match `atlassian-other`/`atlassian_other`
        # or a URL that merely contains the name.
        assert not mcp_server_connected("atlassian-other  connected  https://x\n", "atlassian")
        assert not mcp_server_connected("atlassian_other  connected  https://x\n", "atlassian")
        assert not mcp_server_connected("https://atlassian.example/mcp  connected\n", "atlassian")

    def test_server_name_matching_handles_table_and_ansi_output(self) -> None:
        line = "\x1b[32m│\x1b[0m atlassian │ connected │ https://mcp.atlassian.com/v2/mcp │\n"
        assert mcp_server_connected(line, "atlassian")
        assert not mcp_server_connected(line, "atlassian-other")

    def test_sanitize_log_tail_redacts_json_and_auth_credentials(self) -> None:
        # H9: structured JSON, Authorization headers, standalone Bearer/Basic,
        # env assignments, and URL params must all be redacted.
        log = "\n".join(
            [
                '{"access_token":"SECRETJSON","refresh_token":"SECRETREFRESH","token_type":"Bearer","status_code":200}',
                '{"authorization": "Bearer SECRETJSONBEARER"}',
                "Authorization: Bearer SECRETHEADER",
                "authorization: Basic U0VDUkVUQkFTSVZD",
                "Bearer SECRETSTANDALONE",
                "ACCESS_TOKEN=SECRETENV",
                "OPENAI_API_KEY=sk-SECRETAPIKEY",
                "https://127.0.0.1/callback?code=SECRETCODE&api_key=SECRETQUERY&state=ok",
            ]
        )
        tail = "\n".join(sanitize_log_tail(log))
        assert "SECRET" not in tail
        assert "<redacted>" in tail
        # Non-sensitive structure survives (no over-redaction of token_type).
        assert "token_type" in tail
        assert '"status_code":200' in tail

    def test_sanitize_log_tail_redacts_tokens(self) -> None:
        log = "\n".join(f"line{i}" for i in range(20)) + "\n"
        log += "error: refresh_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\ncode=SplxlOBeZQQYbYS6WxSbIA\n"
        tail = "\n".join(sanitize_log_tail(log))
        lines = tail.splitlines()
        assert lines[0] == "line7"
        assert "error:" in tail
        assert "SplxlOBeZQQYbYS6WxSbIA" not in tail
        assert "payload.sig" not in tail
        assert "<redacted>" in tail

    def test_sanitize_log_tail_limits_lines(self) -> None:
        log = "\n".join(f"line{i}" for i in range(50))
        assert len(sanitize_log_tail(log)) == 15


class TestHostConfigDeclarations:
    def test_host_mcp_servers_reads_host_opencode_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # M9: exercise the real host-config loader, not just the seam patch.
        monkeypatch.setenv("HOME", str(tmp_path))
        config_dir = tmp_path / ".config" / "opencode"
        config_dir.mkdir(parents=True)
        (config_dir / "config.json").write_text(
            '{"mcp": {"atlassian": {"type": "remote"}, "local-tool": {"type": "local"}}}'
        )
        assert sorted(host_mcp_servers()) == ["atlassian", "local-tool"]
        assert host_mcp_servers(remote_only=True) == ["atlassian"]


class TestMcpAuthCommand:
    def test_happy_path(self) -> None:
        exec_mock = FakeExec()
        result = _invoke(exec_mock)
        assert result.exit_code == 0, result.output
        assert "53912" in result.output
        assert "https://auth.atlassian.com/authorize" in result.output
        assert "connected" in result.output
        # forward started with the parsed port and terminated afterwards
        result.popen.assert_called_once()
        cmd = result.popen.call_args[0][0]
        assert cmd == ["openshell", "forward", "service", "--target-port", "53912", "sbx"]
        result.forward_proc.terminate.assert_called_once()
        result.browser_open.assert_called_once()

    def test_opens_raw_authorize_url_byte_identical(self) -> None:
        # H8: the browser gets the original encoded URL, not a decoded one.
        exec_mock = FakeExec(log_lines=[ENCODED_SCOPE_LOG])
        result = _invoke(exec_mock)
        assert result.exit_code == 0, result.output
        result.browser_open.assert_called_once_with(ENCODED_SCOPE_URL)
        assert ENCODED_SCOPE_URL in result.output

    def test_forward_uses_sandbox_gateway_association(self) -> None:
        # M7: a sandbox on a non-active gateway must forward with that
        # gateway selected through the openshell seam.
        gateway_env = {"OPENSHELL_GATEWAY": "team-b"}
        result = _invoke(FakeExec(), gateway_env=gateway_env)
        assert result.exit_code == 0, result.output
        result.gateway.assert_called_once_with("sbx")
        assert result.popen.call_args.kwargs["env"] == gateway_env

    def test_forward_gateway_resolution_error_fails_closed(self) -> None:
        """M7: never forward through the active gateway when resolution fails."""
        with (
            patch(
                "sandboxctl.mcp_auth.osh.gateway_env_for_sandbox",
                side_effect=SandboxError("gateway 'gone' is not configured"),
            ),
            patch("sandboxctl.mcp_auth.subprocess.Popen") as popen,
        ):
            with pytest.raises(ForwardError, match="Could not resolve the gateway"):
                start_forward("sbx", 53912)
        popen.assert_not_called()

    def test_auth_process_terminated_on_success(self) -> None:
        exec_mock = FakeExec()
        result = _invoke(exec_mock)
        assert result.exit_code == 0, result.output
        kills = _kill_scripts(exec_mock)
        assert kills, "expected the sandbox-side auth process to be terminated"
        assert any("pid=4242" in script for script in kills)

    def test_no_browser_suppresses_webbrowser(self) -> None:
        exec_mock = FakeExec()
        result = _invoke(exec_mock, args=["mcp-auth", "sbx", "atlassian", "--no-browser"])
        assert result.exit_code == 0, result.output
        result.browser_open.assert_not_called()
        assert "https://auth.atlassian.com/authorize" in result.output

    def test_timeout_prints_log_tail_and_stops_forward(self) -> None:
        exec_mock = FakeExec(list_outputs=[])
        proc = _forward_proc()
        result = _invoke(exec_mock, proc)
        assert result.exit_code == 1
        assert "Timed out" in result.output
        assert "Tail of /tmp/opencode-mcp-auth-atlassian.log" in result.output
        proc.terminate.assert_called_once()
        assert _kill_scripts(exec_mock), "auth process must be killed on timeout"

    def test_missing_authorize_url_is_actionable(self) -> None:
        exec_mock = FakeExec(log_lines=["starting up...\n"])
        proc = _forward_proc()
        result = _invoke(exec_mock, proc)
        assert result.exit_code == 1
        assert "No authorize URL found" in result.output
        assert "sandboxctl open sbx --shell" in result.output
        # forward was never started, but the detached auth process is cleaned up
        result.popen.assert_not_called()
        proc.terminate.assert_not_called()
        assert _kill_scripts(exec_mock), "auth process must be killed on error"

    def test_port_parse_failure_does_not_start_forward(self) -> None:
        exec_mock = FakeExec(log_lines=["visit https://auth.example.com/authorize?foo=bar\n"])
        result = _invoke(exec_mock)
        assert result.exit_code == 1
        assert "No authorize URL found" in result.output
        result.popen.assert_not_called()

    def test_forward_failure_surfaces_stderr(self) -> None:
        exec_mock = FakeExec()
        dead_proc = _forward_proc(alive=False, stderr="unknown flag: --target-port")
        result = _invoke(exec_mock, dead_proc)
        assert result.exit_code == 1
        assert "unknown flag: --target-port" in result.output
        assert "sandboxctl upgrade" in result.output
        assert _kill_scripts(exec_mock), "auth process must be killed when forward fails"

    def test_unknown_sandbox_reuses_guidance(self) -> None:
        exec_mock = FakeExec(reachable=False)
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
            patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=exec_mock),
            patch(
                "sandboxctl.open_cmd.missing_sandbox_guidance",
                return_value=["Sandbox 'sbx' is unknown — no profile matches."],
            ),
            patch("sandboxctl.mcp_auth.subprocess.Popen") as popen,
        ):
            result = runner.invoke(app, ["mcp-auth", "sbx", "atlassian"])
        assert result.exit_code == 1
        assert "unknown" in result.output
        popen.assert_not_called()

    def test_undeclared_server_reports_declaration(self) -> None:
        exec_mock = FakeExec(declared="no")
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
            patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=exec_mock),
        ):
            result = runner.invoke(app, ["mcp-auth", "sbx", "atlassian"])
        assert result.exit_code == 1
        assert "not declared" in result.output
        assert "[opencode.config.mcp" in result.output
        # auth was never launched
        assert not any("setsid nohup" in s for s in exec_mock.scripts)

    def test_host_config_declared_server_recognized(self) -> None:
        # M9: a server staged from the host opencode config is declared even
        # when the sandbox env patch does not mention it.
        exec_mock = FakeExec(declared="no")
        result = _invoke(exec_mock, host_servers=["atlassian"])
        assert result.exit_code == 0, result.output
        assert "not declared" not in result.output
        assert any("setsid nohup" in s for s in exec_mock.scripts)
