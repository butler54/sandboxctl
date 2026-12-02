"""Orchestrate remote MCP server OAuth inside a sandbox (#242).

Remote MCP servers (e.g. Atlassian) are declared via a profile's
``[opencode.config]`` fragment (flat V1 ``mcp`` shape in
``OPENCODE_CONFIG_CONTENT``) — declaration is unchanged (#239). This module
only completes the OAuth handshake for an already-declared server.

Why orchestration is needed: in a headless sandbox, opencode's paste-back
headless OAuth flow stalls (there is no clipboard/terminal to paste the
callback code into) and the ephemeral callback port cannot be pinned. The
verified flow is:

1. launch ``opencode mcp auth <server>`` detached inside the sandbox,
   logging to ``/tmp/opencode-mcp-auth-<server>.log``;
2. parse the ephemeral callback port from the authorize URL in that log
   (``redirect_uri=http://127.0.0.1:<PORT>/callback``);
3. run ``openshell forward service --target-port <PORT> <sandbox>`` on the
   host so the browser's redirect to ``127.0.0.1:<PORT>/callback`` reaches
   the sandbox listener — no paste-back needed;
4. open the authorize URL in the host browser;
5. poll ``opencode mcp list`` in the sandbox until the server reports
   ``connected``, then stop the forward.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig

# Test seams: patch these in unit tests instead of the real clock.
_sleep = time.sleep
_monotonic = time.monotonic

# The verified flow writes the auth log to /tmp inside the sandbox (the path
# is a fixed, server-scoped filename; nothing host-side touches it).
AUTH_LOG_TEMPLATE = "/tmp/opencode-mcp-auth-{server}.log"  # noqa: S108
AUTH_URL_WAIT_SECONDS = 30.0
POLL_INTERVAL_SECONDS = 1.0
LIST_POLL_INTERVAL_SECONDS = 2.0
FORWARD_SETTLE_SECONDS = 1.0
LOG_TAIL_LINES = 15

# Any URL-looking token in a (decoded) log line.
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# redirect_uri=http%3A%2F%2F127.0.0.1%3A<PORT>%2Fcallback (encoded form)
_ENCODED_REDIRECT_PORT_RE = re.compile(r"redirect_uri=http%3A%2F%2F127\.0\.0\.1%3A(\d+)", re.IGNORECASE)
# redirect_uri=http://127.0.0.1:<PORT>/callback (decoded / bare form)
_REDIRECT_PORT_RE = re.compile(r"redirect_uri=http://127\.0\.0\.1:(\d+)", re.IGNORECASE)
# Last resort: any loopback callback mention.
_CALLBACK_PORT_RE = re.compile(r"127\.0\.0\.1:(\d+)/callback", re.IGNORECASE)
# Statuses that contain the substring "connected" but mean the opposite.
_NOT_CONNECTED_RE = re.compile(r"\b(?:not|dis)\s*-?\s*connected\b", re.IGNORECASE)
_CONNECTED_RE = re.compile(r"\bconnected\b", re.IGNORECASE)
# Keys whose values must never be printed.
_SENSITIVE_KEY_RE = re.compile(r"token|code|secret|password|credential", re.IGNORECASE)
_QUERY_PARAM_RE = re.compile(r"([?&]([A-Za-z0-9_.\-]+)=)([^&\s'\"]*)")
_BARE_ASSIGN_RE = re.compile(
    r"(\b[A-Za-z0-9_.\-]*(?:token|code|secret|password|credential)[A-Za-z0-9_.\-]*=)(\S+)",
    re.IGNORECASE,
)


class McpAuthError(Exception):
    """A step of the mcp-auth orchestration failed (message is user-facing)."""


class ForwardError(McpAuthError):
    """``openshell forward service`` could not be started."""


def extract_authorize_url(log_text: str) -> str | None:
    """Return the authorize URL printed by ``opencode mcp auth``, if any.

    Handles both the https consent URL (which carries an encoded
    ``redirect_uri`` query parameter) and logs that only surface the
    decoded ``redirect_uri`` line.
    """
    decoded = unquote(log_text)
    candidates = [m.group(0) for m in _URL_RE.finditer(decoded)]
    # Prefer an https consent URL that mentions redirect_uri or authorize.
    for url in candidates:
        if url.startswith("https://") and ("redirect_uri" in url or "authorize" in url):
            return url
    for url in candidates:
        if url.startswith("https://"):
            return url
    # Decoded redirect_uri line only (rare): no consent URL to open.
    if "redirect_uri=" in decoded:
        return None
    return None


def extract_callback_port(log_text: str) -> int | None:
    """Extract the ephemeral OAuth callback port from the auth log."""
    match = _ENCODED_REDIRECT_PORT_RE.search(log_text)
    if match:
        return int(match.group(1))
    decoded = unquote(log_text)
    match = _REDIRECT_PORT_RE.search(decoded) or _CALLBACK_PORT_RE.search(decoded)
    if match:
        return int(match.group(1))
    return None


def _redact_line(line: str) -> str:
    """Redact query-parameter and token-like values from a log line."""

    def redact_param(m: re.Match[str]) -> str:
        key, value = m.group(2), m.group(3)
        if _SENSITIVE_KEY_RE.search(key) or len(value) >= 16:
            return f"{m.group(1)}<redacted>"
        return m.group(0)

    line = _QUERY_PARAM_RE.sub(redact_param, line)
    return _BARE_ASSIGN_RE.sub(r"\1<redacted>", line)


def sanitize_log_tail(log_text: str, max_lines: int = LOG_TAIL_LINES) -> list[str]:
    """Return the last non-empty log lines with token-like values redacted."""
    lines = [line for line in log_text.splitlines() if line.strip()]
    return [_redact_line(line) for line in lines[-max_lines:]]


def mcp_server_connected(list_output: str, server: str) -> bool:
    """True when ``opencode mcp list`` reports ``server`` as connected."""
    server_re = re.compile(rf"\b{re.escape(server)}\b", re.IGNORECASE)
    for line in list_output.splitlines():
        if not server_re.search(line):
            continue
        if _NOT_CONNECTED_RE.search(line):
            continue
        if _CONNECTED_RE.search(line):
            return True
    return False


def _sandbox_log_path(server: str) -> str:
    return AUTH_LOG_TEMPLATE.format(server=server)


def _check_sandbox_reachable(name: str, cfg: SandboxctlConfig, echo: Callable[[str], None]) -> None:
    """Fail early (with the shared unknown-sandbox guidance) if unreachable."""
    try:
        outcome = osh.sandbox_exec_pipe_result(name, "true")
    except osh.SandboxError as exc:
        from sandboxctl.open_cmd import missing_sandbox_guidance

        for line in missing_sandbox_guidance(name, cfg):
            echo(line)
        raise McpAuthError(f"Sandbox '{name}' is not reachable: {exc}") from exc
    if outcome.exit_code != 0:
        from sandboxctl.open_cmd import missing_sandbox_guidance

        for line in missing_sandbox_guidance(name, cfg):
            echo(line)
        raise McpAuthError(f"Sandbox '{name}' is not running (exec failed with exit {outcome.exit_code}).")


def _server_declared(name: str, server: str) -> bool | None:
    """Cheap check that ``server`` is declared in the sandbox's opencode config.

    Returns True/False when the OPENCODE_CONFIG_CONTENT patch could be
    parsed, None when the check was inconclusive (caller proceeds and lets
    the auth log report the problem).
    """
    script = (
        "source /sandbox/.bashrc 2>/dev/null\n"
        f"MCP_SERVER={shlex.quote(server)} python3 - <<'PYEOF'\n"
        "import json, os\n"
        "raw = os.environ.get('OPENCODE_CONFIG_CONTENT', '')\n"
        "try:\n"
        "    config = json.loads(raw) if raw.strip() else {}\n"
        "except Exception:\n"
        "    print('unknown')\n"
        "    raise SystemExit\n"
        "mcp = config.get('mcp') or {}\n"
        "print('yes' if os.environ['MCP_SERVER'] in mcp else 'no')\n"
        "PYEOF\n"
    )
    try:
        outcome = osh.sandbox_exec_pipe_result(name, script)
    except osh.SandboxError:
        return None
    answer = outcome.stdout.strip().splitlines()[-1].strip() if outcome.stdout.strip() else ""
    if answer == "yes":
        return True
    if answer == "no":
        return False
    return None


def _launch_detached_auth(name: str, server: str, log_path: str) -> None:
    """Start ``opencode mcp auth`` detached inside the sandbox."""
    script = (
        "source /sandbox/.bashrc 2>/dev/null\n"
        f"rm -f {shlex.quote(log_path)}\n"
        f"setsid nohup opencode mcp auth {shlex.quote(server)} "
        f">{shlex.quote(log_path)} 2>&1 < /dev/null &\n"
    )
    try:
        outcome = osh.sandbox_exec_pipe_result(name, script)
    except osh.SandboxError as exc:
        raise McpAuthError(f"Could not launch 'opencode mcp auth {server}' in '{name}': {exc}") from exc
    if outcome.exit_code != 0:
        detail = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"Launching 'opencode mcp auth {server}' failed (exit {outcome.exit_code})"
        if detail:
            msg = f"{msg}: {detail}"
        raise McpAuthError(msg)


def _read_auth_log(name: str, log_path: str) -> str:
    try:
        return osh.sandbox_exec_pipe_result(name, f"cat {shlex.quote(log_path)} 2>/dev/null || true").stdout
    except osh.SandboxError:
        return ""


def _wait_for_authorize_url(
    name: str,
    server: str,
    log_path: str,
    echo: Callable[[str], None],
    timeout: float = AUTH_URL_WAIT_SECONDS,
) -> tuple[str, int]:
    """Poll the auth log until the authorize URL (and its port) appear."""
    deadline = _monotonic() + timeout
    last_log = ""
    while True:
        last_log = _read_auth_log(name, log_path)
        url = extract_authorize_url(last_log)
        port = extract_callback_port(last_log)
        if url and port:
            return url, port
        if _monotonic() >= deadline:
            break
        _sleep(POLL_INTERVAL_SECONDS)
    echo(f"No authorize URL found in {log_path} within {int(timeout)}s.")
    for line in sanitize_log_tail(last_log):
        echo(f"  {line}")
    echo(
        f"Next step: run 'opencode mcp auth {server}' inside the sandbox "
        f"('sandboxctl open {name} --shell') and check the log for errors."
    )
    raise McpAuthError("Could not find the OAuth authorize URL in the sandbox auth log.")


def start_forward(name: str, port: int) -> subprocess.Popen[Any]:
    """Start ``openshell forward service`` for the callback port.

    Raises :class:`ForwardError` (surfacing the CLI's stderr) if the
    forward exits immediately.
    """
    cmd = ["openshell", "forward", "service", "--target-port", str(port), name]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        raise ForwardError(f"Could not start 'openshell forward service': {exc}") from exc
    _sleep(FORWARD_SETTLE_SECONDS)
    if proc.poll() is not None:
        stderr = ""
        if proc.stderr is not None:
            try:
                stderr = proc.stderr.read() or ""
            except OSError:
                stderr = ""
        msg = f"'openshell forward service --target-port {port} {name}' exited immediately"
        if stderr.strip():
            msg = f"{msg}: {stderr.strip()}"
        raise ForwardError(
            f"{msg}.\n"
            "  Verify your openshell CLI supports 'forward service' and is up to date "
            "(upgrade with: sandboxctl upgrade)."
        )
    return proc


def _stop_forward(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        except OSError:
            pass
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _wait_for_connected(
    name: str,
    server: str,
    timeout: float,
    echo: Callable[[str], None],
) -> bool:
    """Poll ``opencode mcp list`` in the sandbox until ``server`` connects."""
    script = "source /sandbox/.bashrc 2>/dev/null\nopencode mcp list 2>&1"
    deadline = _monotonic() + timeout
    while True:
        try:
            outcome = osh.sandbox_exec_pipe_result(name, script)
            output = outcome.stdout + "\n" + outcome.stderr
        except osh.SandboxError:
            output = ""
        if mcp_server_connected(output, server):
            return True
        if _monotonic() >= deadline:
            return False
        _sleep(LIST_POLL_INTERVAL_SECONDS)


def run_mcp_auth(
    name: str,
    server: str,
    cfg: SandboxctlConfig,
    *,
    timeout: float = 180.0,
    open_browser: bool = True,
    echo: Callable[[str], None] | None = None,
) -> bool:
    """Run the verified OAuth orchestration for ``server`` in sandbox ``name``.

    Returns True when the server ends up connected. Always stops the
    port-forward, even on error or timeout.
    """
    if echo is None:
        import typer

        echo = typer.echo

    _check_sandbox_reachable(name, cfg, echo)

    declared = _server_declared(name, server)
    if declared is False:
        echo(
            f"Server '{server}' is not declared in sandbox '{name}''s opencode config "
            "(OPENCODE_CONFIG_CONTENT 'mcp' section)."
        )
        echo(
            "  Declare it in the sandbox's profile via an [opencode.config.mcp.<server>] "
            "fragment, then recreate the sandbox."
        )
        return False

    log_path = _sandbox_log_path(server)
    echo(f"Starting 'opencode mcp auth {server}' in sandbox '{name}'...")
    _launch_detached_auth(name, server, log_path)

    echo("Waiting for the OAuth authorize URL...")
    url, port = _wait_for_authorize_url(name, server, log_path, echo)
    echo(f"Callback port: {port}")

    forward: subprocess.Popen[Any] | None = None
    try:
        echo(f"Forwarding host port to sandbox callback port {port}...")
        forward = start_forward(name, port)

        echo("")
        echo("Open this URL in your browser to authorize the MCP server:")
        echo(f"  {url}")
        echo("")
        if open_browser:
            import webbrowser

            if not webbrowser.open(url):
                echo("Could not open a browser automatically — open the URL above manually.")
        else:
            echo("(browser opening skipped: --no-browser)")

        echo(f"Waiting for '{server}' to connect (timeout {int(timeout)}s)...")
        if _wait_for_connected(name, server, timeout, echo):
            echo(f"✓ MCP server '{server}' is connected in sandbox '{name}'.")
            return True
        echo(f"Timed out after {int(timeout)}s waiting for '{server}' to connect.")
        tail = sanitize_log_tail(_read_auth_log(name, log_path))
        if tail:
            echo(f"Tail of {log_path}:")
            for line in tail:
                echo(f"  {line}")
        echo(
            f"Next step: retry 'sandboxctl mcp-auth {name} {server}', or run "
            f"'opencode mcp auth {server}' manually inside the sandbox "
            f"('sandboxctl open {name} --shell')."
        )
        return False
    finally:
        _stop_forward(forward)
