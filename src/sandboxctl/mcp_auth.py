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
   logging to a per-run ``/tmp/opencode-mcp-auth-<server>-<run>.log``;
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

import json
import os
import re
import shlex
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig
from sandboxctl.redaction import redact_text

# Test seams: patch these in unit tests instead of the real clock.
_sleep = time.sleep
_monotonic = time.monotonic

# The verified flow writes an auth log/pid to /tmp inside the sandbox. The
# run id makes the paths unique per invocation so two concurrent runs for the
# same server never overwrite each other's pid/log or kill each other's
# process (M3).
AUTH_LOG_TEMPLATE = "/tmp/opencode-mcp-auth-{server}-{run_id}.log"  # noqa: S108
AUTH_PID_TEMPLATE = "/tmp/opencode-mcp-auth-{server}-{run_id}.pid"  # noqa: S108
AUTH_URL_WAIT_SECONDS = 30.0
POLL_INTERVAL_SECONDS = 1.0
LIST_POLL_INTERVAL_SECONDS = 2.0
FORWARD_SETTLE_SECONDS = 1.0
LOG_TAIL_LINES = 15

# Any URL-looking token in a raw log line. The URL is never unquoted before
# being opened: scope=tasks%3Aread%20write must stay byte-identical (H8).
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# redirect_uri=<value> — capture the raw value and decode ONLY that value.
_REDIRECT_URI_RE = re.compile(r"redirect_uri=([^&\s'\"<>)]+)", re.IGNORECASE)
# Last resort: any loopback callback mention.
_CALLBACK_PORT_RE = re.compile(r"127\.0\.0\.1:(\d+)/callback", re.IGNORECASE)
# Statuses that contain the substring "connected" but mean the opposite.
_NOT_CONNECTED_RE = re.compile(r"\b(?:not|dis)\s*-?\s*connected\b", re.IGNORECASE)
_CONNECTED_RE = re.compile(r"\bconnected\b", re.IGNORECASE)
# ANSI colour codes and table/decorative separators around server names.
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LIST_SEPARATOR_RE = re.compile(r"[\s|│┃]+")
_LIST_DECORATION_CHARS = "`*•·●○◐◑✓✗✔✘,[](){}<>:"


class McpAuthError(Exception):
    """A step of the mcp-auth orchestration failed (message is user-facing)."""


class ForwardError(McpAuthError):
    """``openshell forward service`` could not be started."""


_WRAPPER_OPENERS = {")": "(", "]": "[", "}": "{"}


def _delimiters_balanced(text: str, opener: str, closer: str) -> bool:
    """True when ``text`` has properly nested, fully paired delimiters."""
    depth = 0
    for char in text:
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _strip_url_wrappers(url: str, preceding_char: str = "") -> str:
    """Strip only delimiters that *immediately* wrap a URL.

    A log line may surround the URL with ``()``/``[]``/``{}``. A trailing
    closer is removed only when its opener is the single character directly
    before the URL (never an unrelated ``(`` earlier in the line) and the URL
    body itself has balanced delimiters. That preserves a valid trailing
    ``)`` in an OAuth URL, a balanced path such as ``/Foo_(bar)``, and query
    values ending in ``.``/``,``/``;`` byte-for-byte, while still unwrapping
    ``(url)`` (M1). Ambiguous bytes are kept rather than guessed away.
    """
    if not url or not preceding_char:
        return url
    closer = url[-1]
    opener = _WRAPPER_OPENERS.get(closer)
    if opener is None or preceding_char != opener:
        return url
    body = url[:-1]
    # If the body has an unmatched opener/closer the final delimiter may
    # belong to the URL rather than a surrounding wrapper: preserve it.
    if not _delimiters_balanced(body, opener, closer):
        return url
    return body


def extract_authorize_url(log_text: str) -> str | None:
    """Return the authorize URL printed by ``opencode mcp auth``, if any.

    The URL is returned byte-identical to the log: decoding the whole line
    would turn an encoded ``scope=read%3Ame%20write`` into a URL with spaces
    (truncating it) and turn encoded ``+``/``&`` into different values (H8).
    Only surrounding wrapper delimiters are stripped; valid trailing URL
    punctuation (``.``, ``,``, ``;``) is never trimmed (M1). Only the
    ``redirect_uri`` *value* is decoded, separately, for the port.
    """
    candidates = [
        _strip_url_wrappers(m.group(0), log_text[m.start() - 1] if m.start() else "")
        for m in _URL_RE.finditer(log_text)
    ]
    # Prefer an https consent URL that mentions redirect_uri or authorize.
    for url in candidates:
        if url.startswith("https://") and ("redirect_uri" in url or "authorize" in url):
            return url
    for url in candidates:
        if url.startswith("https://"):
            return url
    return None


def _port_from_redirect_uri(value: str) -> int | None:
    """Port from a (decoded) redirect_uri value, tolerating a missing scheme."""
    value = value.strip()
    try:
        if "://" not in value:
            value = f"http://{value}"
        return urlsplit(value).port
    except ValueError:
        return None


def extract_callback_port(log_text: str) -> int | None:
    """Extract the ephemeral OAuth callback port from the auth log.

    The query is parsed separately from the authorize URL: only the
    ``redirect_uri`` parameter value is URL-decoded (never the whole line).
    """
    match = _REDIRECT_URI_RE.search(log_text)
    if match:
        port = _port_from_redirect_uri(unquote(match.group(1)))
        if port is not None:
            return port
    # Last resort: a bare loopback callback mention somewhere in the log.
    match = _CALLBACK_PORT_RE.search(log_text)
    if match:
        return int(match.group(1))
    return None


def _redact_log_text(log_text: str) -> str:
    """Redact credential values from a complete auth log (M2).

    Delegates to the shared JSON-aware redactor: any credential-looking key's
    *full* value (including quoted spaces and escapes), Authorization
    Bearer/Basic headers, standalone credentials, env assignments, URL
    parameters, and CLI flags are removed. Over-redaction is preferred to a
    leak.
    """
    return redact_text(log_text, placeholder="<redacted>")


def sanitize_log_tail(log_text: str, max_lines: int = LOG_TAIL_LINES) -> list[str]:
    """Return the last non-empty log lines with token-like values redacted.

    The COMPLETE log is redacted before the tail is selected. Redaction is
    JSON-aware, and a credential object split across lines (pretty-printed
    multiline JSON) can only be recognised and removed while it is intact.
    Tailing first would leave continuation lines such as a nested generic
    ``"value": "..."`` visible, because they carry no credential-looking key
    of their own.
    """
    redacted = _redact_log_text(log_text)
    lines = [line for line in redacted.splitlines() if line.strip()]
    return lines[-max_lines:]


def _list_line_columns(line: str) -> list[str]:
    """Ordered, decoration-free columns on one ``opencode mcp list`` line.

    The first column is the server NAME column; status and URL follow. Keeping
    the order (rather than a set of tokens) is what prevents a server named
    ``connected`` from matching another row's status token (M4).
    """
    clean = _ANSI_ESCAPE_RE.sub("", line)
    columns: list[str] = []
    for token in _LIST_SEPARATOR_RE.split(clean):
        cleaned = token.strip(_LIST_DECORATION_CHARS).strip()
        if cleaned:
            columns.append(cleaned)
    return columns


def mcp_server_connected(list_output: str, server: str) -> bool:
    """True when ``opencode mcp list`` reports exactly ``server`` as connected.

    Matching uses the explicit NAME column (first column) only, never any
    token on the line: a server named ``connected`` must not match another
    server's status, and ``atlassian`` must not match ``atlassian-other``
    (M4/M8).
    """
    wanted = server.strip().lower()
    if not wanted:
        return False
    for line in list_output.splitlines():
        columns = _list_line_columns(line)
        if not columns or columns[0].lower() != wanted:
            continue
        # Status lives after the name column; ignore URL columns so a URL
        # containing the word "connected" can never count as a status.
        status = " ".join(column for column in columns[1:] if not column.lower().startswith(("http://", "https://")))
        if _NOT_CONNECTED_RE.search(status):
            continue
        if _CONNECTED_RE.search(status):
            return True
    return False


def _new_run_id() -> str:
    """Unique id for one auth invocation (host pid + random suffix)."""
    return f"{os.getpid()}-{uuid.uuid4().hex[:12]}"


def _sandbox_log_path(server: str, run_id: str) -> str:
    return AUTH_LOG_TEMPLATE.format(server=server, run_id=run_id)


def _sandbox_pid_path(server: str, run_id: str) -> str:
    return AUTH_PID_TEMPLATE.format(server=server, run_id=run_id)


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


def mcp_servers_from_config(config: dict | None, *, remote_only: bool = False) -> list[str]:
    """MCP server names declared in a parsed opencode config object.

    Handles the flat V1 ``mcp`` shape defensively: a missing/non-dict
    ``mcp`` section, non-dict entries, and (when ``remote_only``) entries
    without ``type = "remote"`` are ignored rather than raising.
    """
    if not isinstance(config, dict):
        return []
    mcp = config.get("mcp")
    if not isinstance(mcp, dict):
        return []
    servers: list[str] = []
    for name, spec in mcp.items():
        if remote_only and not (isinstance(spec, dict) and spec.get("type") == "remote"):
            continue
        servers.append(str(name))
    return servers


def host_mcp_servers(*, remote_only: bool = False) -> list[str]:
    """MCP servers declared in the HOST opencode config (fallback only).

    The authoritative source is the sandbox's own staged/effective config (see
    :func:`probe_sandbox_mcp_state`). The host config is consulted only when
    the sandbox state is unreadable, and callers must mark that fallback
    explicitly: a server added to the host after the sandbox was created is not
    actually present in the sandbox (M5). Imported lazily to avoid an import
    cycle (``create`` imports the openshell seam).
    """
    try:
        from sandboxctl.create import load_host_opencode_config

        config = load_host_opencode_config()
    except Exception:  # noqa: BLE001 — unreadable host config = no knowledge
        return []
    return mcp_servers_from_config(config, remote_only=remote_only)


@dataclass(frozen=True)
class SandboxMcpState:
    """MCP declarations read from the sandbox's own effective configuration.

    ``servers`` maps name -> whether the entry is a remote server. ``readable``
    flags distinguish "read successfully, nothing declared" from "could not
    read" so callers never reject or accept on unknown state (M5).
    """

    servers: dict[str, bool]
    env_readable: bool = True
    file_readable: bool = True
    file_present: bool = False

    @property
    def unknown_sources(self) -> tuple[str, ...]:
        unknown: list[str] = []
        if not self.env_readable:
            unknown.append("OPENCODE_CONFIG_CONTENT")
        if self.file_present and not self.file_readable:
            unknown.append("staged config")
        return tuple(unknown)

    @property
    def complete(self) -> bool:
        """True when both effective config sources were conclusively read."""
        return self.env_readable and (self.file_readable or not self.file_present)

    def names(self, *, remote_only: bool = False) -> list[str]:
        return sorted(name for name, remote in self.servers.items() if remote or not remote_only)


# The probe reads the sandbox's effective opencode config, not the host's:
# the live OPENCODE_CONFIG_CONTENT patch (includes the profile fragment) and
# every effective global config file, merged in OpenCode's precedence order:
# config.json, then opencode.json, then opencode.jsonc (later wins).
# Only names/remote-ness are printed, never values, so no credential material
# crosses the boundary. Exits non-zero if Python itself fails; a per-source
# parse failure is reported in the JSON so the caller can distinguish
# partial-unknown state.
MCP_STATE_PROBE_MARKER = "sandboxctl-mcp-state-probe"
_MCP_STATE_PROBE_BODY_TEMPLATE = r"""
import json, os, re
from pathlib import Path

CONFIG_DIR = Path(__CONFIG_DIR__)
CONFIG_FILES = ('config.json', 'opencode.json', 'opencode.jsonc')


def strip_jsonc(text):
    out = []
    i = 0
    n = len(text)
    quote = ''
    esc = False
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == '/' and i + 1 < n and text[i + 1] == '/':
            i += 2
            while i < n and text[i] not in '\r\n':
                i += 1
            continue
        if ch == '/' and i + 1 < n and text[i + 1] == '*':
            i += 2
            while i + 1 < n and not (text[i] == '*' and text[i + 1] == '/'):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = ''.join(out)
    return re.sub(r',(\s*[}\]])', r'\1', cleaned)


def mcp_entries(data):
    mcp = data.get('mcp') if isinstance(data, dict) else None
    if not isinstance(mcp, dict):
        return {}
    entries = {}
    for name, spec in mcp.items():
        if isinstance(spec, dict):
            kind = spec.get('type')
            entries[str(name)] = True if kind == 'remote' else False if kind == 'local' else None
    return entries


def merge_entries(target, source):
    # OpenCode deep-merges config documents: a later explicit type replaces
    # an earlier one, while a missing type keeps the earlier declaration.
    for name, remote in source.items():
        if remote is None:
            target.setdefault(name, False)
        else:
            target[name] = bool(remote)


state = {
    'env': {'readable': True, 'servers': {}},
    'file': {'readable': True, 'present': False, 'servers': {}},
}
raw = os.environ.get('OPENCODE_CONFIG_CONTENT')
if raw is not None and raw.strip():
    try:
        state['env']['servers'] = mcp_entries(json.loads(raw))
    except Exception:
        state['env']['readable'] = False
merged = {}
for filename in CONFIG_FILES:
    path = CONFIG_DIR / filename
    if not path.exists():
        continue
    state['file']['present'] = True
    try:
        merge_entries(merged, mcp_entries(json.loads(strip_jsonc(path.read_text()))))
    except Exception:
        state['file']['readable'] = False
state['file']['servers'] = merged
print(json.dumps(state))
"""


def _mcp_state_probe_body(config_dir: str = "/sandbox/.config/opencode") -> str:
    """Probe body with the config directory injected (test seam)."""
    return _MCP_STATE_PROBE_BODY_TEMPLATE.replace("__CONFIG_DIR__", repr(config_dir))


def _mcp_state_probe_script(config_dir: str = "/sandbox/.config/opencode") -> str:
    return (
        f"# {MCP_STATE_PROBE_MARKER}\n"
        "source /sandbox/.bashrc 2>/dev/null\n"
        "python3 - <<'PYEOF'\n" + _mcp_state_probe_body(config_dir) + "PYEOF\n"
    )


_MCP_STATE_PROBE_SCRIPT = _mcp_state_probe_script()


def _state_from_payload(payload: object) -> SandboxMcpState | None:
    if not isinstance(payload, dict):
        return None
    env = payload.get("env")
    staged = payload.get("file")
    if not isinstance(env, dict) or not isinstance(staged, dict):
        return None
    servers: dict[str, bool] = {}

    def apply(source: dict) -> None:
        entries = source.get("servers")
        if not isinstance(entries, dict):
            return
        for name, remote in entries.items():
            key = str(name)
            # ``None`` means the entry omitted ``type``: OpenCode keeps the
            # earlier declaration (deep merge) rather than resetting it.
            if remote is None:
                servers.setdefault(key, False)
            else:
                servers[key] = bool(remote)

    # Files first (already merged in OpenCode's order by the probe), then the
    # live OPENCODE_CONFIG_CONTENT overlay, which has the highest precedence.
    for source in (staged, env):
        apply(source)
    return SandboxMcpState(
        servers=servers,
        env_readable=bool(env.get("readable", False)),
        file_readable=bool(staged.get("readable", False)),
        file_present=bool(staged.get("present", False)),
    )


def probe_sandbox_mcp_state(name: str) -> SandboxMcpState | None:
    """Read the sandbox's actual staged/effective MCP declarations (M5).

    Returns None when the sandbox could not be probed at all. A partial read
    (one source unreadable) returns a state whose ``unknown_sources`` is
    non-empty and ``complete`` is False.
    """
    try:
        outcome = osh.sandbox_exec_pipe_result(name, _MCP_STATE_PROBE_SCRIPT)
    except Exception:  # noqa: BLE001 — any probe failure is UNKNOWN, never a rejection
        return None
    if outcome.exit_code != 0:
        return None
    stdout = outcome.stdout.strip()
    if not stdout:
        # Older/plain probes print one name per line and nothing for an empty
        # config. Treat that as a readable empty env source.
        return SandboxMcpState(servers={})
    try:
        payload = json.loads(stdout.splitlines()[-1])
    except json.JSONDecodeError:
        # Tolerate the previous plain-name probe output (one server per line)
        # while never treating a yes/no answer as a declaration list.
        lines = [line.strip() for line in stdout.splitlines() if line.strip()]
        if lines and all(line.lower() not in {"yes", "no", "unknown"} for line in lines):
            return SandboxMcpState(servers=dict.fromkeys(lines, True))
        return None
    return _state_from_payload(payload)


@dataclass(frozen=True)
class ServerDeclaration:
    """Outcome of the declaration check, including where the answer came from."""

    declared: bool | None
    source: str
    unknown_sources: tuple[str, ...] = ()


def resolve_server_declaration(name: str, server: str) -> ServerDeclaration:
    """Resolve whether ``server`` is declared in the sandbox (M5).

    The sandbox's staged/effective config is authoritative. A readable config
    that omits the server means "not declared" even if the current host config
    mentions it. Host config is used only as an explicit fallback when the
    sandbox state is unreadable, and the returned ``source`` marks that fact.
    """
    state = probe_sandbox_mcp_state(name)
    if state is not None:
        if server in state.servers:
            return ServerDeclaration(True, "sandbox")
        if state.complete:
            return ServerDeclaration(False, "sandbox")
        unknown = state.unknown_sources
        if server in host_mcp_servers():
            return ServerDeclaration(True, "host-fallback", unknown)
        return ServerDeclaration(None, "unknown", unknown)

    unknown = ("sandbox config",)
    if server in host_mcp_servers():
        return ServerDeclaration(True, "host-fallback", unknown)
    return ServerDeclaration(None, "unknown", unknown)


def _server_declared(name: str, server: str) -> bool | None:
    """Back-compat helper returning only the tri-state declaration result."""
    return resolve_server_declaration(name, server).declared


def _auth_log_init_snippet(log_path: str) -> str:
    """Shell snippet that creates the per-run auth log with mode 0600.

    The log accumulates OAuth material (authorize URLs, codes, tokens), so it
    must never inherit the caller's umask (often 022, i.e. world-readable).
    The redirect in :func:`_launch_detached_auth` appends to this pre-created
    file, preserving the restrictive mode. Exposed for a direct mode test.
    """
    quoted = shlex.quote(log_path)
    return f"umask 077\n: > {quoted}\nchmod 600 {quoted}\n"


def _launch_detached_auth(name: str, server: str, log_path: str, pid_path: str) -> int | None:
    """Start ``opencode mcp auth`` detached inside the sandbox.

    Records the detached process id (via ``$!`` and a pid file) so the
    caller can terminate it on every exit path (M7). Returns the pid when
    it could be parsed, else None.
    """
    # The inner shell records its own pid (which survives ``exec``) before
    # becoming opencode: this stays correct even if ``setsid`` has to fork.
    inner = f"printf '%s\\n' \"$$\" > {shlex.quote(pid_path)}; exec opencode mcp auth {shlex.quote(server)}"
    script = (
        "source /sandbox/.bashrc 2>/dev/null\n"
        f"rm -f {shlex.quote(log_path)} {shlex.quote(pid_path)}\n"
        + _auth_log_init_snippet(log_path)
        + f"setsid nohup bash -c {shlex.quote(inner)} "
        f">> {shlex.quote(log_path)} 2>&1 < /dev/null &\n"
        "pid=$!\n"
        'printf "%s\\n" "$pid"\n'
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
    for line in reversed(outcome.stdout.splitlines()):
        candidate = line.strip()
        if candidate.isdigit():
            return int(candidate)
    return None


def _stop_auth_process(name: str, pid_path: str, pid: int | None, log_path: str | None = None) -> None:
    """Terminate only the detached process this run started (M3/M7).

    ``pid_path``/``log_path`` are unique to this invocation, so concurrent
    auth runs for the same server cannot read or remove each other's files.
    Best-effort and never raises: cleanup runs in a ``finally`` and must not
    mask the original success/failure. Kills the process group first
    (``setsid`` makes the pid its leader), then the pid itself, and always
    removes both per-run files so OAuth material is not retained.
    """
    pid_line = f"pid=$(cat {shlex.quote(pid_path)} 2>/dev/null || true)\n"
    if pid is not None:
        # The pid file holds the exec'd opencode pid; the launch-time $! is
        # only a fallback (setsid may have forked).
        pid_line += f'[ -n "$pid" ] || pid={int(pid)}\n'
    script = (
        "source /sandbox/.bashrc 2>/dev/null\n"
        + pid_line
        + 'if [ -n "$pid" ]; then\n'
        + '  kill -TERM "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true\n'
        + '  kill -KILL "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true\n'
        + "fi\n"
        + f"rm -f {shlex.quote(pid_path)}"
        + (f" {shlex.quote(log_path)}" if log_path else "")
        + "\n"
    )
    try:
        osh.sandbox_exec_pipe_result(name, script)
    except osh.SandboxError:
        pass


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
    # Route through the gateway seam: a sandbox may be associated with a
    # non-active gateway, and the CLI would otherwise forward to the wrong
    # one (M7).
    try:
        forward_env = osh.gateway_env_for_sandbox(name)
    except osh.SandboxError as exc:
        raise ForwardError(f"Could not resolve the gateway for sandbox '{name}': {exc}") from exc
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            env=forward_env,
        )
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
    """Poll ``opencode mcp list`` in the sandbox until ``server`` connects.

    A non-zero exit is UNKNOWN, not "connected" or "not connected": its output
    may be an error message that happens to mention the server/status. Such a
    poll is ignored and retried until the deadline.
    """
    script = "source /sandbox/.bashrc 2>/dev/null\nopencode mcp list 2>&1"
    deadline = _monotonic() + timeout
    while True:
        try:
            outcome = osh.sandbox_exec_pipe_result(name, script)
            output = outcome.stdout + "\n" + outcome.stderr if outcome.exit_code == 0 else ""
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

    declaration = resolve_server_declaration(name, server)
    if declaration.declared is False:
        echo(
            f"Server '{server}' is not declared in sandbox '{name}''s opencode config "
            "('mcp' section of OPENCODE_CONFIG_CONTENT or the staged config file)."
        )
        echo(
            "  Declare it in the sandbox's profile via an [opencode.config.mcp.<server>] "
            "fragment, then recreate the sandbox."
        )
        return False
    if declaration.source == "host-fallback":
        echo(
            "Note: the sandbox's opencode config could not be read "
            f"({', '.join(declaration.unknown_sources) or 'probe failed'}); "
            "using the current host config as a fallback."
        )
    elif declaration.declared is None:
        echo(
            "Warning: could not read the sandbox's opencode config "
            f"({', '.join(declaration.unknown_sources) or 'probe failed'}); "
            "continuing without the declaration check."
        )

    run_id = _new_run_id()
    log_path = _sandbox_log_path(server, run_id)
    pid_path = _sandbox_pid_path(server, run_id)
    echo(f"Starting 'opencode mcp auth {server}' in sandbox '{name}'...")

    forward: subprocess.Popen[Any] | None = None
    auth_pid: int | None = None
    try:
        auth_pid = _launch_detached_auth(name, server, log_path, pid_path)

        echo("Waiting for the OAuth authorize URL...")
        url, port = _wait_for_authorize_url(name, server, log_path, echo)
        echo(f"Callback port: {port}")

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
        _stop_auth_process(name, pid_path, auth_pid, log_path)
