"""Tests for the mcp-auth orchestration (mocked exec/subprocess; no live sandbox)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from sandboxctl.cli import app
from sandboxctl.mcp_auth import (
    extract_authorize_url,
    extract_callback_port,
    mcp_server_connected,
    sanitize_log_tail,
)
from sandboxctl.openshell import ExecOutcome, SandboxError

runner = CliRunner()

AUTH_LOG = (
    "Starting OAuth flow for atlassian\n"
    "Visit the following URL to authorize:\n"
    "https://auth.atlassian.com/authorize?client_id=abc123&"
    "redirect_uri=http%3A%2F%2F127.0.0.1%3A53912%2Fcallback&state=xyz\n"
)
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
    ) -> None:
        self.reachable = reachable
        self.declared = declared
        self.logs = log_lines if log_lines is not None else [AUTH_LOG]
        self._last_log = ""
        self.list_outputs = list_outputs if list_outputs is not None else [CONNECTED_LIST]
        self.scripts: list[str] = []

    def __call__(self, name: str, script: str, **_kwargs: object) -> ExecOutcome:
        self.scripts.append(script)
        if script == "true":
            if not self.reachable:
                raise SandboxError("sandbox not found")
            return _outcome()
        if "OPENCODE_CONFIG_CONTENT" in script:
            return _outcome(stdout=f"{self.declared}\n")
        if "setsid nohup opencode mcp auth" in script:
            return _outcome()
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
) -> object:
    clock = FakeClock()
    if forward_proc is None:
        forward_proc = _forward_proc()
    with (
        patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=exec_mock),
        patch("sandboxctl.mcp_auth.subprocess.Popen", return_value=forward_proc) as popen,
        patch("sandboxctl.mcp_auth._sleep", side_effect=clock.sleep),
        patch("sandboxctl.mcp_auth._monotonic", side_effect=clock.monotonic),
        patch("webbrowser.open", return_value=True) as browser_open,
    ):
        result = runner.invoke(app, args or ["mcp-auth", "sbx", "atlassian"])
    result.popen = popen  # type: ignore[attr-defined]
    result.browser_open = browser_open  # type: ignore[attr-defined]
    result.forward_proc = forward_proc  # type: ignore[attr-defined]
    return result


class TestExtraction:
    def test_authorize_url_from_encoded_redirect(self) -> None:
        url = extract_authorize_url(AUTH_LOG)
        assert url is not None
        assert url.startswith("https://auth.atlassian.com/authorize")
        assert "redirect_uri" in url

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

    def test_missing_authorize_url_is_actionable(self) -> None:
        exec_mock = FakeExec(log_lines=["starting up...\n"])
        proc = _forward_proc()
        result = _invoke(exec_mock, proc)
        assert result.exit_code == 1
        assert "No authorize URL found" in result.output
        assert "sandboxctl open sbx --shell" in result.output
        # forward was never started
        result.popen.assert_not_called()
        proc.terminate.assert_not_called()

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
