"""Tests for the mcp-auth orchestration (mocked exec/subprocess; no live sandbox)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl.cli import app
from sandboxctl.mcp_auth import (
    MCP_STATE_PROBE_MARKER,
    ForwardError,
    _auth_log_init_snippet,
    _mcp_state_probe_body,
    _state_from_payload,
    _stop_auth_process,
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


def _state(
    *,
    env_servers: dict[str, bool] | None = None,
    env_readable: bool = True,
    file_servers: dict[str, bool] | None = None,
    file_readable: bool = True,
    file_present: bool = False,
) -> dict:
    return {
        "env": {"readable": env_readable, "servers": env_servers or {}},
        "file": {
            "readable": file_readable,
            "present": file_present,
            "servers": file_servers or {},
        },
    }


DEFAULT_STATE = _state(env_servers={"atlassian": True})


class FakeExec:
    """Dispatches sandbox exec calls by script content."""

    def __init__(
        self,
        *,
        reachable: bool = True,
        state: dict | None = None,
        probe_fails: bool = False,
        log_lines: list[str] | None = None,
        list_outputs: list[str] | None = None,
        list_exit_code: int = 0,
        auth_pid: int = 4242,
    ) -> None:
        self.reachable = reachable
        self.state = state if state is not None else DEFAULT_STATE
        self.probe_fails = probe_fails
        self.logs = log_lines if log_lines is not None else [AUTH_LOG]
        self._last_log = ""
        self.list_outputs = list_outputs if list_outputs is not None else [CONNECTED_LIST]
        self.list_exit_code = list_exit_code
        self.auth_pid = auth_pid
        self.scripts: list[str] = []

    def __call__(self, name: str, script: str, **_kwargs: object) -> ExecOutcome:
        self.scripts.append(script)
        if script == "true":
            if not self.reachable:
                raise SandboxError("sandbox not found")
            return _outcome()
        if MCP_STATE_PROBE_MARKER in script:
            if self.probe_fails:
                raise SandboxError("probe failed")
            return _outcome(stdout=json.dumps(self.state) + "\n")
        if "setsid nohup" in script and "opencode mcp auth" in script:
            return _outcome(stdout=f"{self.auth_pid}\n")
        if script.startswith("cat "):
            if self.logs:
                self._last_log = self.logs.pop(0)
            return _outcome(stdout=self._last_log)
        if "opencode mcp list" in script:
            if not self.list_outputs:
                return _outcome(stdout=DISCONNECTED_LIST)
            return _outcome(exit_code=self.list_exit_code, stdout=self.list_outputs.pop(0))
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
    run_ids: list[str] | None = None,
) -> object:
    clock = FakeClock()
    if forward_proc is None:
        forward_proc = _forward_proc()
    run_id_patch = (
        patch("sandboxctl.mcp_auth._new_run_id", side_effect=run_ids)
        if run_ids is not None
        else patch("sandboxctl.mcp_auth._new_run_id", return_value="test-run")
    )
    with (
        patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=exec_mock),
        patch("sandboxctl.mcp_auth.host_mcp_servers", return_value=host_servers or []),
        patch("sandboxctl.mcp_auth.osh.gateway_env_for_sandbox", return_value=gateway_env) as gateway,
        patch("sandboxctl.mcp_auth.subprocess.Popen", return_value=forward_proc) as popen,
        patch("sandboxctl.mcp_auth._sleep", side_effect=clock.sleep),
        patch("sandboxctl.mcp_auth._monotonic", side_effect=clock.monotonic),
        run_id_patch,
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

    def test_trailing_url_punctuation_in_query_is_preserved(self) -> None:
        # M1: .rstrip(".,;") corrupted legitimate state values.
        for suffix in (".", ",", ";"):
            url = f"https://auth.example.com/authorize?state=value{suffix}"
            assert extract_authorize_url(f"open {url}\n") == url

    def test_wrapper_delimiters_are_stripped_but_balanced_punctuation_is_not(self) -> None:
        url = "https://auth.example.com/authorize?state=value."
        assert extract_authorize_url(f"({url})") == url
        assert extract_authorize_url(f"[{url}]") == url
        assert extract_authorize_url(f'"{url}"') == url
        assert extract_authorize_url(f"<{url}>") == url
        # Balanced parentheses are part of the URL, not wrappers.
        balanced = "https://en.wikipedia.org/wiki/Foo_(bar)"
        assert extract_authorize_url(f"see {balanced}\n") == balanced
        # An unmatched closing parenthesis is only a wrapper when an opener
        # precedes the URL; a bare value keeps its punctuation.
        bare = "https://auth.example.com/authorize?state=value)"
        assert extract_authorize_url(f"open {bare}\n") == bare

    def test_unrelated_earlier_open_paren_keeps_valid_trailing_url_paren(self) -> None:
        # Regression: any earlier ``(`` in the log line used to authorize
        # stripping a URL's own trailing ``)``.
        url = "https://auth.example.com/authorize?state=value)"
        log = f"debug (request started) then visit {url}\n"
        assert extract_authorize_url(log) == url

    def test_only_immediately_adjacent_and_balanced_wrappers_are_stripped(self) -> None:
        # The opener must be the character directly before the URL *and* the
        # URL body must be balanced; otherwise ambiguous bytes are preserved.
        url = "https://auth.example.com/authorize?state=value."
        assert extract_authorize_url(f"({url})") == url
        assert extract_authorize_url(f"[{url}]") == url

        # Outer wrapper plus a balanced path parenthesis: strip only the
        # wrapper closer.
        balanced = "https://auth.example.com/authorize?next=/Foo_(bar)"
        assert extract_authorize_url(f"({balanced})") == balanced

        # The final ``)`` closes an opener inside the URL, so it belongs to
        # the URL even though an unmatched wrapper opener precedes it.
        internal = "https://auth.example.com/authorize?next=/Foo_(bar)"
        assert extract_authorize_url(f"({internal}") == internal

        # Extra closing bytes are ambiguous; preserve them rather than
        # guessing which one is a wrapper.
        extra = "https://auth.example.com/authorize?state=value))"
        assert extract_authorize_url(f"({extra}") == extra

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

    def test_server_named_connected_does_not_match_another_rows_status(self) -> None:
        # M4: only the explicit NAME column may match. `connected` is a status
        # token on another server's row, not a server name.
        assert not mcp_server_connected("atlassian  connected  https://x\n", "connected")
        assert mcp_server_connected("connected  connected  https://x\n", "connected")
        assert not mcp_server_connected("atlassian  connected  https://connected.example\n", "connected")

    def test_connection_status_ignores_url_that_contains_connected(self) -> None:
        line = "atlassian  disconnected  https://connected.example/mcp\n"
        assert not mcp_server_connected(line, "atlassian")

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

    def test_sanitize_log_tail_redacts_structured_values_with_spaces_and_escapes(self) -> None:
        # M2: the FULL structured value must go, including quoted spaces and
        # escaped private-key newlines; no suffix may remain in the output.
        log = "\n".join(
            [
                '{"private_key":"-----BEGIN PRIVATE KEY-----\\nSECRETKEYBODY\\n-----END PRIVATE KEY-----"}',
                '{"password": "hunter two with spaces"}',
                "password: 'single quoted secret value'",
                'PASSWORD="env secret with spaces"',
                '{"client_secret": "abc\\"def with space"}',
            ]
        )
        tail = "\n".join(sanitize_log_tail(log))
        for leaked in (
            "SECRETKEYBODY",
            "PRIVATE KEY-----",
            "hunter",
            "two with spaces",
            "single quoted secret value",
            "env secret with spaces",
            'abc\\"def with space',
        ):
            assert leaked not in tail
        assert "<redacted>" in tail

    def test_sanitize_log_tail_redacts_pretty_printed_multiline_credentials(self) -> None:
        # Regression: tailing BEFORE redaction split a pretty-printed
        # credential object, so nested generic "value" keys (which are not
        # credential-looking on their own) leaked on continuation lines.
        log = "\n".join(
            [
                "starting OAuth flow",
                "{",
                '  "credentials": {',
                '    "value": "SECRET-NESTED-VALUE",',
                '    "nested": [',
                '      {"value": "SECRET-ARRAY-VALUE"}',
                "    ]",
                "  }",
                "}",
                "waiting for callback",
            ]
        )
        tail = "\n".join(sanitize_log_tail(log))
        assert "SECRET-NESTED-VALUE" not in tail
        assert "SECRET-ARRAY-VALUE" not in tail
        assert "<redacted>" in tail
        # Surrounding non-secret lines remain useful.
        assert "starting OAuth flow" in tail
        assert "waiting for callback" in tail

    def test_sanitize_log_tail_redacts_multiline_nested_arrays_and_escapes(self) -> None:
        payload = {
            "payload": {
                "items": [
                    {"access_token": "SECRET-ARRAY-TOKEN"},
                    {"nested": [{"client_secret": "SECRET-NESTED-CLIENT"}]},
                ],
                "headers": [{"Authorization": "Bearer SECRET-BEARER"}],
            },
            "credentials": {
                "value": "SECRET-DEEP-LEAF",
                "items": [{"value": "SECRET-CREDENTIAL-ARRAY-VALUE"}],
                "private_key": "-----BEGIN PRIVATE KEY-----\nSECRET-BODY\n-----END PRIVATE KEY-----",
                "note": 'quoted "and" \\ escaped',
            },
        }
        log = "response body=" + json.dumps(payload, indent=2) + "\nrequest complete\n"
        tail = "\n".join(sanitize_log_tail(log))
        for leaked in (
            "SECRET-ARRAY-TOKEN",
            "SECRET-NESTED-CLIENT",
            "SECRET-BEARER",
            "SECRET-DEEP-LEAF",
            "SECRET-CREDENTIAL-ARRAY-VALUE",
            "SECRET-BODY",
            "PRIVATE KEY-----",
        ):
            assert leaked not in tail
        assert "<redacted>" in tail
        assert "request complete" in tail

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


class TestMcpStateProbeScript:
    """Run the real probe body against a temporary sandbox config layout."""

    def _probe(self, config_dir: Path, *, env_content: str | None = None) -> dict:
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(config_dir.parent)}
        if env_content is not None:
            env["OPENCODE_CONFIG_CONTENT"] = env_content
        proc = subprocess.run(
            [sys.executable, "-c", _mcp_state_probe_body(str(config_dir))],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout.splitlines()[-1])

    def test_all_effective_files_merge_with_later_file_winning(self, tmp_path: Path) -> None:
        config_dir = tmp_path / "opencode"
        config_dir.mkdir()
        (config_dir / "config.json").write_text(
            json.dumps(
                {
                    "mcp": {
                        "config-only": {"type": "remote"},
                        "shared": {"type": "remote"},
                        "local-then-remote": {"type": "local"},
                    }
                }
            )
        )
        (config_dir / "opencode.json").write_text(
            json.dumps({"mcp": {"json-only": {"type": "remote"}, "shared": {"type": "local"}}})
        )
        (config_dir / "opencode.jsonc").write_text(
            """{
              // JSONC is supported, including a trailing comma.
              "mcp": {
                "jsonc-only": {"type": "remote"},
                "local-then-remote": {"type": "remote"},
              },
            }
            """
        )

        state = _state_from_payload(self._probe(config_dir))
        assert state is not None
        assert state.file_present is True
        assert state.file_readable is True
        assert state.complete is True
        # Union of all files; later files override earlier entries.
        assert state.servers == {
            "config-only": True,
            "json-only": True,
            "jsonc-only": True,
            "shared": False,  # opencode.json overrides config.json
            "local-then-remote": True,  # opencode.jsonc overrides config.json
        }

    def test_live_env_content_overrides_file_types(self, tmp_path: Path) -> None:
        config_dir = tmp_path / "opencode"
        config_dir.mkdir()
        (config_dir / "opencode.jsonc").write_text(
            json.dumps({"mcp": {"shared": {"type": "remote"}, "file-only": {"type": "local"}}})
        )
        env_content = json.dumps({"mcp": {"shared": {"type": "local"}, "env-only": {"type": "remote"}}})
        state = _state_from_payload(self._probe(config_dir, env_content=env_content))
        assert state is not None
        assert state.servers == {"shared": False, "file-only": False, "env-only": True}

    def test_missing_type_preserves_the_earlier_declaration(self, tmp_path: Path) -> None:
        config_dir = tmp_path / "opencode"
        config_dir.mkdir()
        (config_dir / "config.json").write_text(json.dumps({"mcp": {"atlassian": {"type": "remote"}}}))
        (config_dir / "opencode.jsonc").write_text(json.dumps({"mcp": {"atlassian": {"timeout": 5}}}))
        state = _state_from_payload(self._probe(config_dir))
        assert state is not None
        assert state.servers == {"atlassian": True}

    def test_unreadable_later_file_is_partial_unknown_but_keeps_other_files(self, tmp_path: Path) -> None:
        config_dir = tmp_path / "opencode"
        config_dir.mkdir()
        (config_dir / "config.json").write_text(json.dumps({"mcp": {"from-config": {"type": "remote"}}}))
        (config_dir / "opencode.json").write_text("{ this is not json")
        (config_dir / "opencode.jsonc").write_text(json.dumps({"mcp": {"from-jsonc": {"type": "remote"}}}))

        state = _state_from_payload(self._probe(config_dir))
        assert state is not None
        assert state.file_present is True
        assert state.file_readable is False
        assert state.complete is False
        assert state.unknown_sources == ("staged config",)
        assert state.servers == {"from-config": True, "from-jsonc": True}

    def test_no_effective_file_is_readable_empty(self, tmp_path: Path) -> None:
        state = _state_from_payload(self._probe(tmp_path / "missing"))
        assert state is not None
        assert state.file_present is False
        assert state.file_readable is True
        assert state.complete is True
        assert state.servers == {}


class TestAuthLogSecurity:
    def test_auth_log_is_created_0600_and_cleanup_removes_both_files(self, tmp_path: Path) -> None:
        log_path = tmp_path / "auth.log"
        snippet = _auth_log_init_snippet(str(log_path))
        subprocess.run(["bash", "-c", snippet], check=True)
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

        log_path.write_text("authorization code / token material")
        pid_path = tmp_path / "auth.pid"
        pid_path.write_text("")  # empty pid: cleanup must not kill anything

        def run_locally(name: str, script: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)

        with patch("sandboxctl.mcp_auth.osh.sandbox_exec_pipe_result", side_effect=run_locally):
            _stop_auth_process("sbx", str(pid_path), None, str(log_path))

        assert not log_path.exists()
        assert not pid_path.exists()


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

    def test_nonzero_mcp_list_never_counts_as_connected(self) -> None:
        # A failing `opencode mcp list` may print an error containing the word
        # "connected"; that is UNKNOWN, so the poll must not succeed.
        exec_mock = FakeExec(
            list_outputs=["atlassian  connected  https://mcp.atlassian.com/v2/mcp\n"] * 500,
            list_exit_code=2,
        )
        result = _invoke(exec_mock)
        assert result.exit_code == 1
        assert "Timed out" in result.output
        result.forward_proc.terminate.assert_called_once()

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
        assert any("/tmp/opencode-mcp-auth-atlassian-test-run.pid" in script for script in kills)
        assert any("/tmp/opencode-mcp-auth-atlassian-test-run.log" in script for script in kills)

    def test_concurrent_runs_use_distinct_paths_and_cleanup_only_own_process(self) -> None:
        # M3: same server, two runs -> distinct log/pid paths and each cleanup
        # references only the pid/path this run started.
        first = FakeExec(auth_pid=1111)
        second = FakeExec(auth_pid=2222)
        result_first = _invoke(first, run_ids=["run-a"])
        result_second = _invoke(second, run_ids=["run-b"])
        assert result_first.exit_code == 0, result_first.output
        assert result_second.exit_code == 0, result_second.output

        launch_first = [s for s in first.scripts if "setsid nohup" in s][0]
        launch_second = [s for s in second.scripts if "setsid nohup" in s][0]
        assert "/tmp/opencode-mcp-auth-atlassian-run-a.log" in launch_first
        assert "/tmp/opencode-mcp-auth-atlassian-run-a.pid" in launch_first
        assert "/tmp/opencode-mcp-auth-atlassian-run-b.log" in launch_second
        assert "/tmp/opencode-mcp-auth-atlassian-run-b.pid" in launch_second
        assert "run-b" not in launch_first
        assert "run-a" not in launch_second

        kill_first = _kill_scripts(first)[0]
        kill_second = _kill_scripts(second)[0]
        assert "pid=1111" in kill_first and "run-a.pid" in kill_first
        assert "run-b" not in kill_first
        assert "pid=2222" in kill_second and "run-b.pid" in kill_second
        assert "run-a" not in kill_second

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
        assert "Tail of /tmp/opencode-mcp-auth-atlassian-test-run.log" in result.output
        proc.terminate.assert_called_once()
        assert _kill_scripts(exec_mock), "auth process must be killed on timeout"
        assert any("/tmp/opencode-mcp-auth-atlassian-test-run.log" in script for script in _kill_scripts(exec_mock)), (
            "auth log must be removed on timeout"
        )

    def test_timeout_tail_redacts_multiline_credentials_before_printing(self) -> None:
        # Regression: the timeout path printed a tail of raw lines, exposing
        # nested "value" secrets from a pretty-printed credential object.
        log = (
            AUTH_LOG
            + "token response:\n"
            + "{\n"
            + '  "credentials": {\n'
            + '    "value": "TIMEOUT-SECRET-VALUE",\n'
            + '    "items": [{"value": "TIMEOUT-ARRAY-SECRET"}]\n'
            + "  }\n"
            + "}\n"
        )
        exec_mock = FakeExec(log_lines=[log], list_outputs=[])
        proc = _forward_proc()
        result = _invoke(exec_mock, proc)
        assert result.exit_code == 1
        assert "Tail of /tmp/opencode-mcp-auth-atlassian-test-run.log" in result.output
        assert "TIMEOUT-SECRET-VALUE" not in result.output
        assert "TIMEOUT-ARRAY-SECRET" not in result.output
        assert "<redacted>" in result.output
        proc.terminate.assert_called_once()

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
        assert any("/tmp/opencode-mcp-auth-atlassian-test-run.log" in script for script in _kill_scripts(exec_mock)), (
            "auth log must be removed on error"
        )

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
        exec_mock = FakeExec(state=_state())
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

    def test_staged_config_file_declares_server(self) -> None:
        # M5: the sandbox's staged config file is part of the effective config
        # even when OPENCODE_CONFIG_CONTENT does not mention the server.
        exec_mock = FakeExec(state=_state(env_servers={}, file_present=True, file_servers={"atlassian": True}))
        result = _invoke(exec_mock)
        assert result.exit_code == 0, result.output
        assert "not declared" not in result.output
        assert any("setsid nohup" in s for s in exec_mock.scripts)

    def test_readable_sandbox_config_wins_over_host_config(self) -> None:
        # M5: do not accept a host-only server when the sandbox's actual
        # config is readable and omits it.
        exec_mock = FakeExec(state=_state())
        result = _invoke(exec_mock, host_servers=["atlassian"])
        assert result.exit_code == 1
        assert "not declared" in result.output
        assert not any("setsid nohup" in s for s in exec_mock.scripts)

    def test_host_config_is_marked_fallback_when_sandbox_state_unreadable(self) -> None:
        # M5: host config is an explicit fallback only when the sandbox cannot
        # be inspected; the output says so.
        exec_mock = FakeExec(state=_state(env_readable=False))
        result = _invoke(exec_mock, host_servers=["atlassian"])
        assert result.exit_code == 0, result.output
        assert "fallback" in result.output
        assert "not declared" not in result.output
        assert any("setsid nohup" in s for s in exec_mock.scripts)

    def test_unreadable_sandbox_state_without_fallback_proceeds_as_unknown(self) -> None:
        # M5: unreadable state is UNKNOWN, never a rejection.
        exec_mock = FakeExec(probe_fails=True)
        result = _invoke(exec_mock)
        assert result.exit_code == 0, result.output
        assert "could not read" in result.output
        assert "not declared" not in result.output
        assert any("setsid nohup" in s for s in exec_mock.scripts)
