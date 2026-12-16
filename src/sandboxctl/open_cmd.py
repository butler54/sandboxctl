"""Open an existing sandbox: OpenCode, Claude Code, VS Code, or shell."""

from __future__ import annotations

import difflib
import os
import re
import shlex
import socket
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

import typer

from sandboxctl import openshell as osh
from sandboxctl.config import (
    SandboxctlConfig,
    find_vscode_bin,
    in_herdr_pane,
    resolve_herdr_enabled,
)
from sandboxctl.credentials import upsert_bashrc_export
from sandboxctl.extensions import classify_remote_extensions, install_extensions
from sandboxctl.health import (
    ComputeState,
    ContainerState,
    GatewayApiState,
    GatewayState,
    HealthReport,
    diagnose,
    resolve_ssh_host,
)

if TYPE_CHECKING:
    from sandboxctl.models import Profile


def _close_sandbox_name_hints(name: str, config: SandboxctlConfig, limit: int = 3) -> list[str]:
    """Close-name suggestions for an unknown sandbox (best-effort, never raises)."""
    candidates: list[str] = []
    try:
        from sandboxctl.profile import list_profiles

        candidates.extend(list_profiles(config))
    except Exception:  # noqa: BLE001, S110 — hints are optional
        pass
    try:
        candidates.extend(entry["name"] for entry in osh.sandbox_list() if entry.get("name"))
    except Exception:  # noqa: BLE001, S110 — hints are optional
        pass
    return difflib.get_close_matches(name, candidates, n=limit)


def missing_sandbox_guidance(name: str, config: SandboxctlConfig) -> list[str]:
    """Distinguish an UNKNOWN sandbox from a DELETED one (#236).

    UNKNOWN (no profile, no sandbox on the gateway, no recorded
    association) reads as a typo rather than a loss — suggest `list` and
    `create`, plus close-name hints when cheap. KNOWN-BUT-GONE (a profile or
    association exists, or the gateway still lists it) keeps the recreate
    guidance. Every lookup is defensive: guidance must never raise.
    """
    known_sources: list[str] = []
    profile_name: str | None = None
    try:
        from sandboxctl.policy import resolve_policy_profile

        profile_name = resolve_policy_profile(name, config)
        if profile_name is not None:
            known_sources.append(f"profile '{profile_name}'")
    except Exception:  # noqa: BLE001, S110
        pass
    try:
        from sandboxctl.gateways import lookup_gateway_association

        if lookup_gateway_association(config, name) is not None:
            known_sources.append("a recorded gateway association")
    except Exception:  # noqa: BLE001, S110
        pass
    try:
        if any(entry.get("name") == name for entry in osh.sandbox_list()):
            known_sources.append("the gateway sandbox list")
    except Exception:  # noqa: BLE001, S110
        pass

    if known_sources:
        lines = [
            f"Sandbox '{name}' is known ({', '.join(known_sources)}) but its container is gone — "
            "it was deleted or lost.",
        ]
        if profile_name is not None:
            lines.append(f"  Recreate it with: sandboxctl create --profile {profile_name} --name {name}")
        else:
            lines.append(f"  Recreate it with: sandboxctl create --profile <profile> --name {name}")
        return lines

    lines = [
        f"Sandbox '{name}' is unknown — no profile, sandbox, or recorded association matches this name.",
        "  List existing sandboxes: sandboxctl list",
        f"  Create a new one:          sandboxctl create --profile <profile> --name {name}",
    ]
    close = _close_sandbox_name_hints(name, config)
    if close:
        lines.append(f"  Did you mean: {', '.join(close)}?")
    return lines


def _resolve_sandbox_profile(name: str, config: SandboxctlConfig) -> Profile | None:
    """Resolve the profile a sandbox was created from (#247).

    Sandboxes created with ``--name``/``-n`` record their profile in the
    association store, so the recorded association is consulted first and
    the sandbox-name-as-profile-name convention second
    (``policy.resolve_policy_profile``). Returns None when no profile
    resolves or the resolved profile cannot be loaded (no association,
    deleted or renamed profiles, invalid values, unreadable TOML) — callers
    fall back to their historical defaults instead of tracebacking.
    """
    try:
        from sandboxctl.policy import resolve_policy_profile

        profile_name = resolve_policy_profile(name, config)
    except Exception:  # noqa: BLE001 — profile resolution must never break `open`
        return None
    if profile_name is None:
        return None
    try:
        from sandboxctl.profile import load_profile

        return load_profile(profile_name, config)
    except Exception:  # noqa: BLE001 — FileNotFoundError, ValidationError (invalid
        # agent value), TOMLDecodeError, ... — any profile-load failure degrades
        # to the historical defaults.
        return None


def _get_default_repo(name: str, config: SandboxctlConfig) -> str:
    """Return profile.sandbox.default_repo, or empty string if no profile.

    Resolves through the same association-first name resolution as
    _resolve_default_mode, so the launch mode and the default repo always
    come from the SAME profile (#247).
    """
    profile = _resolve_sandbox_profile(name, config)
    return profile.sandbox.default_repo if profile is not None else ""


def _warn_policy_drift(name: str, config: SandboxctlConfig) -> None:
    """Echo a best-effort warning when the sandbox's profile policy has drifted."""
    try:
        from sandboxctl.policy import policy_drift_state, resolve_policy_profile

        profile_name = resolve_policy_profile(name, config)
        if profile_name is None:
            return
        state = policy_drift_state(name, profile_name, config)
        if state.status == "network-drift":
            typer.echo(
                "WARNING: profile policy differs from this sandbox (rule changes pending); "
                f"run 'sandboxctl policy sync {name}'"
            )
        elif state.status == "filesystem-drift":
            typer.echo(
                "WARNING: profile filesystem policy differs from this sandbox; "
                f"recreate with 'sandboxctl restart {name}'"
            )
    except Exception:  # noqa: BLE001, S110
        pass


def _resolve_default_mode(name: str, config: SandboxctlConfig) -> str:
    """Resolve the default open mode from the sandbox's recorded agent (#247).

    The agent identity persisted in the association at create time is
    authoritative. A profile is editable, so using ``profile.agent`` alone
    would let a profile edit launch an agent the sandbox was never configured
    for (for example an OpenCode sandbox suddenly opening pi). The profile is
    used only when no identity is recorded (legacy associations). A
    contradictory profile still launches the recorded agent, with explicit
    repair guidance instead of silently following the edit. A profile that
    cannot be resolved or loaded falls back to opencode, the historical
    default.
    """
    recorded_agent: str | None = None
    try:
        from sandboxctl.policy import lookup_policy_agent

        recorded_agent = lookup_policy_agent(config, name)
    except Exception:  # noqa: BLE001 — resolution must never break `open`
        recorded_agent = None

    profile = _resolve_sandbox_profile(name, config)
    if recorded_agent in {"pi", "opencode"}:
        if profile is not None and profile.agent != recorded_agent:
            typer.echo(
                f"WARNING: profile '{profile.name}' now says agent '{profile.agent}', but this "
                f"sandbox was created with agent '{recorded_agent}'. Launching the recorded agent. "
                "Use `sandboxctl policy sync <name> --profile <profile> --repair-agent` only after "
                "verifying (or recreating) the sandbox's real agent."
            )
        return recorded_agent
    return profile.agent if profile is not None else "opencode"


def _ssh_alias_ambiguity_detail(report: HealthReport) -> str | None:
    """Return the ambiguity guidance recorded by ``diagnose``, if any.

    ``isinstance`` keeps the check safe for the many tests (and alternate
    report-like objects) that use a ``MagicMock`` report: a dynamically
    generated attribute is truthy but is not a real guidance string.
    """
    detail = getattr(report, "ssh_alias_ambiguity", None)
    return detail if isinstance(detail, str) and detail else None


def _ssh_only_unreachable(report: HealthReport) -> bool:
    """Return True when SSH is the only failing health dimension.

    Container/gateway failures need recovery, not an SSH re-sync; only a
    running sandbox whose alias probe failed is eligible for a local
    ``ssh_config`` refresh. A failed Starting-phase wedge recovery is never
    SSH-only: the container and SSH may answer while the supervisor is still
    disconnected, so an alias re-sync must not turn that into success. An
    ambiguous alias is never eligible either: re-syncing cannot make it safe
    to use, and the old alias may point at another sandbox.
    """
    return (
        _ssh_alias_ambiguity_detail(report) is None
        and not report.wedge_recovery_failed
        and report.container_state == ContainerState.RUNNING
        and report.compute_state == ComputeState.RUNNING
        and report.gateway_state == GatewayState.RUNNING
        and report.gateway_api_state == GatewayApiState.RUNNING
        and not report.ssh_reachable
    )


def _abort_ambiguous_ssh_alias(exc: osh.SshAliasAmbiguityError) -> None:
    """Fail ``open`` instead of using an alias that may target another sandbox."""
    typer.echo(f"ERROR: {exc}")
    raise typer.Exit(1)


def _resync_ssh_alias(name: str) -> bool:
    """Re-sync the managed SSH block + keepalive, then re-probe the alias.

    Returns True only when an alias resolves after the idempotent update.
    """
    try:
        osh.update_local_ssh_config(name)
    except osh.SshAliasAmbiguityError as exc:
        _abort_ambiguous_ssh_alias(exc)
    except Exception as exc:  # noqa: BLE001 — resync is best-effort
        typer.echo(f"WARNING: SSH config re-sync for sandbox '{name}' failed: {exc}")
        return False
    try:
        osh.ensure_ssh_keepalive()
    except Exception as exc:  # noqa: BLE001 — keepalive is best-effort
        typer.echo(f"WARNING: SSH keepalive update failed: {exc}")
    try:
        return resolve_ssh_host(name) is not None
    except osh.SshAliasAmbiguityError as exc:
        _abort_ambiguous_ssh_alias(exc)


def _resolve_ssh_host_with_resync(name: str) -> str:
    """Resolve the SSH alias for a sandbox, re-syncing local config once if needed.

    ``resolve_ssh_host`` probes both alias shapes OpenShell has used
    (``openshell-<name>`` and ``openshell-<name>.<workspace>``). When neither
    resolves — a missing or stale entry in ``~/.config/openshell/ssh_config`` —
    one idempotent re-sync (``openshell.update_local_ssh_config``) is attempted
    and the probe retried before falling back to the historical
    ``openshell-<name>`` alias. If the alias is still unresolved, an actionable
    warning is printed so the user knows why VS Code / the port-forward may
    fail to connect instead of failing silently.

    An ambiguous managed alias is fatal: it may resolve to a different sandbox,
    so neither the old alias nor the ``openshell-<name>`` fallback may be used.
    """
    try:
        ssh_host = resolve_ssh_host(name)
    except osh.SshAliasAmbiguityError as exc:
        _abort_ambiguous_ssh_alias(exc)
    if ssh_host is not None:
        return ssh_host

    # One idempotent re-sync: the alias may be missing from (or stale in)
    # ~/.config/openshell/ssh_config.
    try:
        osh.update_local_ssh_config(name)
    except osh.SshAliasAmbiguityError as exc:
        _abort_ambiguous_ssh_alias(exc)
    except Exception as exc:  # noqa: BLE001 — resync is best-effort
        typer.echo(f"WARNING: SSH config re-sync for sandbox '{name}' failed: {exc}")
    else:
        try:
            ssh_host = resolve_ssh_host(name)
        except osh.SshAliasAmbiguityError as exc:
            _abort_ambiguous_ssh_alias(exc)
        if ssh_host is not None:
            return ssh_host

    typer.echo(
        f"WARNING: no SSH alias for sandbox '{name}' resolved after re-sync; "
        f"falling back to 'openshell-{name}'.\n"
        f"  Fix: run 'sandboxctl doctor {name} --fix' (regenerates the block and trusts the host key), "
        "and make sure your ~/.ssh/config includes '~/.config/openshell/ssh_config' "
        "(Include directive).\n"
        f"  Diagnose with: sandboxctl doctor {name}"
    )
    return f"openshell-{name}"


# ── OpenCode server mode helpers ─────────────────────────────────────────────
# The sandbox-side port is fixed; only the host-side forwarded port moves when
# 4096 is already taken on the host.
OPENCODE_SERVER_SANDBOX_PORT = 4096
OPENCODE_SERVER_LOG = "/sandbox/.opencode-server.log"
# Written by the launch script as `<launch-id> <pid>` before the launch
# acknowledgement returns. A failed acknowledgement can therefore still find
# (and stop) the server this launch started, without pattern-killing a
# different, pre-existing server.
OPENCODE_SERVER_PID_FILE = "/sandbox/.opencode-server.pid"

# Backoff schedule for the readiness poll: ~30s total cap.
_OPENCODE_SERVER_BACKOFF = (0.5, 1.0, 1.0, 2.0, 3.0, 5.0, 8.0, 10.0)

# /api/info is unauthenticated on older builds and requires auth on newer
# ones. A 401/403 proves only that the server is LISTENING — never that the
# caller can use it, so readiness requires a 2xx.
_OPENCODE_SERVER_AUTH_STATUSES = frozenset({401, 403})

# Credential material that must never reach the terminal from the server log is
# removed by the shared, JSON-aware redactor (see sandboxctl.redaction).


def _opencode_probe_script(url: str, password: str | None) -> tuple[str, str | None]:
    """Build the ``/api/info`` probe and its stdin credential payload.

    The caller's password is delivered on stdin and read into a shell variable,
    so it never appears in the exec script, a printed command, or output. The
    sandbox's stored ``.bashrc`` credential is deliberately not used: readiness
    must prove that *this caller* can authenticate, not that the sandbox can
    authenticate with a password it may have cached from an earlier launch.
    """
    curl = "curl -s -o /dev/null -w '%{http_code}' --max-time 5"
    if password is None:
        return f"{curl} {url}", None
    script = f'IFS= read -r OPENCODE_SERVER_PASSWORD; {curl} -u "opencode:$OPENCODE_SERVER_PASSWORD" {url}'
    return script, f"{password}\n"


def _opencode_server_status(
    name: str,
    *,
    password: str | None = None,
    url: str | None = None,
) -> int | None:
    """Return the HTTP status ``/api/info`` reports, or None on probe failure.

    Uses ``curl -w '%{http_code}'`` instead of ``curl -f`` so an HTTP error
    response (notably 401 on OpenCode 2.x) is distinguishable from a
    connection error or timeout. When ``password`` is supplied, the probe
    sends basic auth (``opencode`` username) using the caller's credential read
    from stdin — the secret itself never appears in the exec script or in
    printed output.
    """
    script, stdin_data = _opencode_probe_script(
        url or f"http://localhost:{OPENCODE_SERVER_SANDBOX_PORT}/api/info",
        password,
    )
    outcome = osh.sandbox_exec_pipe_result(name, script, stdin_data=stdin_data)
    if outcome.exit_code != 0:
        return None
    match = re.fullmatch(r"\s*(\d{3})\s*", outcome.stdout or "")
    return int(match.group(1)) if match else None


@dataclass(frozen=True)
class _OpenCodeProbe:
    """Result of probing ``/api/info``, including whether auth was attempted."""

    status: int | None
    authenticated: bool

    @property
    def ready(self) -> bool:
        """A usable server must answer 2xx; an auth challenge is not success."""
        return self.status is not None and 200 <= self.status < 300

    @property
    def listening(self) -> bool:
        """True when the server answered HTTP, even only with an auth challenge."""
        return self.ready or (self.status is not None and self.status in _OPENCODE_SERVER_AUTH_STATUSES)

    @property
    def auth_required(self) -> bool:
        """Listening, but an unauthenticated probe was rejected (no password set)."""
        return not self.authenticated and self.status in _OPENCODE_SERVER_AUTH_STATUSES

    @property
    def auth_failed(self) -> bool:
        """A probe using the configured password was rejected."""
        return self.authenticated and self.status in _OPENCODE_SERVER_AUTH_STATUSES


def _probe_opencode_server(name: str) -> _OpenCodeProbe:
    """Probe ``/api/info`` using the caller's host credential, if configured."""
    password = os.environ.get("OPENCODE_SERVER_PASSWORD") or None
    status = _opencode_server_status(name, password=password)
    return _OpenCodeProbe(status=status, authenticated=password is not None)


def _opencode_server_healthy(name: str) -> bool:
    """Return True only when the sandbox's OpenCode server is usable (2xx)."""
    return _probe_opencode_server(name).ready


def _wait_for_opencode_server(name: str) -> _OpenCodeProbe:
    """Poll /api/info with backoff (capped ~30s), stopping early on auth results."""
    probe = _probe_opencode_server(name)
    for delay in _OPENCODE_SERVER_BACKOFF:
        if probe.ready or probe.auth_required or probe.auth_failed:
            return probe
        time.sleep(delay)
        probe = _probe_opencode_server(name)
    return probe


def _raise_opencode_auth_failure(name: str, probe: _OpenCodeProbe) -> None:
    """Fail with actionable guidance when the probe cannot authenticate.

    A 401/403 is diagnostic evidence that the server is listening, never a
    readiness success. The fix is to configure ``OPENCODE_SERVER_PASSWORD``;
    a server-generated password is deliberately never scraped or printed.
    """
    if probe.auth_failed:
        typer.echo(
            f"ERROR: OpenCode server rejected authentication for the caller's "
            f"OPENCODE_SERVER_PASSWORD (HTTP {probe.status})."
        )
        typer.echo(
            "  The running server was probably started with a different password "
            "(or the sandbox has a stale OPENCODE_SERVER_PASSWORD)."
        )
        typer.echo("  Restart it with the host credential:")
    else:
        typer.echo(f"ERROR: OpenCode server is listening (HTTP {probe.status}) but requires authentication.")
        typer.echo(
            "  OpenCode v2 generates a server password by default, so an unauthenticated connection is not usable."
        )
        typer.echo("  Set the server password and re-run:")
    typer.echo("    export OPENCODE_SERVER_PASSWORD=<password>")
    typer.echo(f"    sandboxctl open {name} --opencode-server")
    raise typer.Exit(1)


def _redact_server_log(text: str) -> str:
    """Strip credentials from a server log tail before printing it (M2).

    Uses the shared JSON-aware redactor so structured values (for example a
    quoted ``private_key`` or a password containing spaces) are removed in
    full rather than leaving the remainder of the value in the terminal.
    """
    from sandboxctl.redaction import redact_text

    return redact_text(text, placeholder="[REDACTED]") if text else text


def _launch_opencode_server(name: str, sandbox_port: int, launch_id: str) -> int | None:
    """Start ``opencode serve`` in the sandbox and return its PID, if known.

    The launch script records ``<launch-id> <pid>`` in the PID file *before*
    the command's acknowledgement is returned. If the exec response is lost
    after the remote launch actually ran, failure cleanup can still identify
    (by launch id) and stop exactly the server this call started.
    """
    quoted_launch_id = shlex.quote(launch_id)
    out = osh.sandbox_exec_pipe(
        name,
        f"rm -f {OPENCODE_SERVER_PID_FILE}; "
        ". /sandbox/.bashrc >/dev/null 2>&1 || true; "
        f"nohup opencode serve --port {sandbox_port} --hostname 0.0.0.0 "
        f"> {OPENCODE_SERVER_LOG} 2>&1 & "
        f"_sandboxctl_pid=$!; "
        f"printf '%s %s\\n' {quoted_launch_id} \"$_sandboxctl_pid\" > {OPENCODE_SERVER_PID_FILE}; "
        'echo "$_sandboxctl_pid"',
    )
    if not isinstance(out, str):
        return None
    match = re.search(r"(?m)^\s*(\d+)\s*$", out)
    return int(match.group(1)) if match else None


def _stop_opencode_server(
    name: str,
    pid: int | None,
    sandbox_port: int,
    *,
    launch_id: str | None = None,
) -> None:
    """Best-effort stop of a server this launch started (failure cleanup).

    A known acknowledgement PID is killed directly. When the acknowledgement
    failed, the PID file is consulted but its launch id must match this
    launch: a stale file (or a launch whose remote command never ran) can
    never kill a pre-existing server.
    """
    if pid is not None:
        command = f"kill {pid} 2>/dev/null || true; rm -f {OPENCODE_SERVER_PID_FILE}"
    elif launch_id is not None:
        quoted_launch_id = shlex.quote(launch_id)
        command = (
            f"if [ -r {OPENCODE_SERVER_PID_FILE} ]; then "
            f"read -r _sandboxctl_launch _sandboxctl_pid < {OPENCODE_SERVER_PID_FILE} || true; "
            f'if [ "$_sandboxctl_launch" = {quoted_launch_id} ] && [ -n "$_sandboxctl_pid" ]; then '
            'kill "$_sandboxctl_pid" 2>/dev/null || true; '
            "fi; "
            f"rm -f {OPENCODE_SERVER_PID_FILE}; "
            "fi"
        )
    else:
        # Legacy fallback: PID capture and the PID file are both unavailable.
        # The anchor keeps this cleanup shell (whose argv contains the pattern)
        # safe.
        command = f"pkill -f '(^|/)opencode serve --port {sandbox_port}( |$)' 2>/dev/null || true"
    try:
        osh.sandbox_exec_pipe(name, command)
    except Exception:  # noqa: BLE001, S110 — cleanup must never mask the real failure
        pass


def _terminate_tunnel(host_port: int, sandbox_port: int) -> None:
    """Best-effort stop of the host-side forward from a failed launch."""
    try:
        subprocess.run(  # noqa: S603, S607
            ["pkill", "-f", f"localhost:{host_port}:localhost:{sandbox_port}"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001, S110 — cleanup must never mask the real failure
        pass


def _opencode_major_version(name: str) -> int | None:
    """Detect the sandbox's opencode major version, or None if detection fails.

    v1 connects with ``opencode attach <url>``; v2+ uses
    ``opencode --server <url>``.
    """
    out = osh.sandbox_exec_pipe(name, "opencode --version 2>/dev/null")
    match = re.search(r"(\d+)\.", out or "")
    return int(match.group(1)) if match else None


def _connect_hint(name: str, url: str) -> list[str]:
    """Version-aware connect hints for the OpenCode server."""
    major = _opencode_major_version(name)
    if major == 1:
        return [f"opencode attach {url}"]
    if major is not None and major >= 2:
        return [f"opencode --server {url}"]
    # Version detection failed — do not assume; offer both.
    return [f"opencode attach {url}  (opencode v1)", f"opencode --server {url}  (opencode v2+)"]


def _host_port_free(port: int) -> bool:
    """Return True when nothing is listening on 127.0.0.1:<port>."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.3)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def _pick_host_port(preferred: int = OPENCODE_SERVER_SANDBOX_PORT) -> int:
    """Return <preferred> if free, else the next free port (bounded search)."""
    for port in range(preferred, preferred + 10):
        if _host_port_free(port):
            return port
    typer.echo(f"ERROR: no free host port in range {preferred}-{preferred + 9} for the OpenCode server tunnel")
    raise typer.Exit(1)


def _establish_tunnel(ssh_host: str, host_port: int, sandbox_port: int) -> None:
    """Start ``ssh -fNL`` with ExitOnForwardFailure; surface errors on failure."""
    cmd = [
        "ssh",
        "-o",
        "ExitOnForwardFailure=yes",
        "-fNL",
        f"localhost:{host_port}:localhost:{sandbox_port}",
        ssh_host,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603, S607
    if result.returncode != 0:
        # ExitOnForwardFailure should prevent a daemon from lingering, but
        # kill any partially-started forward for this exact port pair anyway.
        _terminate_tunnel(host_port, sandbox_port)
        typer.echo(f"ERROR: SSH port-forward failed (exit {result.returncode}): {' '.join(cmd)}")
        stderr = result.stderr.strip()
        if stderr:
            typer.echo(f"  {stderr}")
        raise typer.Exit(1)


def _open_opencode_server(name: str) -> None:
    """Harden the --opencode-server flow: readiness, idempotency, tunnel.

    The whole post-launch lifecycle is guarded by ``try/finally``: any
    exception or failure path (readiness probe, tunnel setup, even the
    connect hint) stops the server this launch started and kills any tunnel
    it established. Success is the only path that leaves them running.
    """
    sandbox_port = OPENCODE_SERVER_SANDBOX_PORT
    started_server = False
    server_pid: int | None = None
    launch_id: str | None = None
    host_port: int | None = None
    launched_ok = False

    try:
        ssh_host = _resolve_ssh_host_with_resync(name)

        # Idempotency: probe before starting anything. A listening server that
        # rejects us is a hard failure, not a second launch and not success.
        probe = _probe_opencode_server(name)
        if probe.auth_required or probe.auth_failed:
            _raise_opencode_auth_failure(name, probe)
        if probe.ready:
            typer.echo(f"OpenCode server already running (sandbox port {sandbox_port}); ensuring tunnel")
        else:
            # Optional basic auth: stage OPENCODE_SERVER_PASSWORD into the
            # sandbox .bashrc (base64 transport, never echoed) so `opencode
            # serve` picks it up when the launch script sources .bashrc.
            password = os.environ.get("OPENCODE_SERVER_PASSWORD")
            if password:
                upsert_bashrc_export(name, "OPENCODE_SERVER_PASSWORD", password)
                typer.echo("OpenCode server auth: enabled (OPENCODE_SERVER_PASSWORD staged in sandbox)")

            # Mark the launch as started BEFORE the exec call: the remote
            # command may run even when its acknowledgement is lost. Cleanup
            # then reconciles through the per-launch PID file instead of
            # assuming nothing started.
            launch_id = uuid.uuid4().hex
            started_server = True
            server_pid = _launch_opencode_server(name, sandbox_port, launch_id)
            typer.echo("Waiting for OpenCode server to become ready...")
            probe = _wait_for_opencode_server(name)
            if probe.auth_required or probe.auth_failed:
                # OpenCode v2 generates a password by default; fail early with
                # guidance instead of waiting out the backoff or claiming success.
                _raise_opencode_auth_failure(name, probe)
            if not probe.ready:
                typer.echo("ERROR: OpenCode server did not become ready within 30s.")
                typer.echo(f"--- tail of {OPENCODE_SERVER_LOG} (credentials redacted) ---")
                log_tail = osh.sandbox_exec_pipe(name, f"tail -n 40 {OPENCODE_SERVER_LOG} 2>/dev/null")
                typer.echo(_redact_server_log(log_tail) or "(no log output)")
                raise typer.Exit(1)

        # Tunnel: keep the sandbox-side port fixed; fall back to the next free
        # host port when 4096 is already in use on the host.
        host_port = _pick_host_port()
        _establish_tunnel(ssh_host, host_port, sandbox_port)

        # Resolve hints before printing the success banner: a failure here
        # must not leave a "ready" message next to a cleaned-up server.
        connect_hints = _connect_hint(name, f"http://localhost:{host_port}")
        typer.echo(f"OpenCode server ready at http://localhost:{host_port} (sandbox port {sandbox_port})")
        typer.echo(f"  Log: {OPENCODE_SERVER_LOG}")
        for hint in connect_hints:
            typer.echo(f"  Connect with: {hint}")
        typer.echo(
            f"  Stop: pkill -f 'localhost:{host_port}:localhost:{sandbox_port}' && openshell sandbox stop {name}"
        )
        launched_ok = True
    finally:
        if not launched_ok:
            # Only stop a server this launch started; an existing server is
            # left alone. Kill any tunnel this launch established.
            if started_server:
                _stop_opencode_server(name, server_pid, sandbox_port, launch_id=launch_id)
            if host_port is not None:
                _terminate_tunnel(host_port, sandbox_port)


# ── Herdr migration notices (#378 review) ─────────────────────────────────
#: Marker file (under the sandboxctl config dir) whose presence means the
#: one-time `--herdr` layout-flip notice has already been shown.
_HERDR_LAYOUT_FLIP_NOTICE = "herdr-single-pane-noticed"

#: Marker file whose presence means the one-time `HERDR_ENV` in-pane
#: auto-activation notice has already been shown (#380 review).
_HERDR_ENV_ACTIVATION_NOTICE = "herdr-env-activation-noticed"


def _herdr_layout_flip_notice(config: SandboxctlConfig, *, echo: Callable[[str], None] = typer.echo) -> None:
    """Disclose the `--herdr` default-layout flip once per machine.

    `--herdr` used to build the 2-pane cockpit; since #378 it builds the
    single-pane workspace (the cockpit is opt-in via `--herdr-cockpit` /
    `[herdr] layout = "cockpit"`). A one-time notice — recorded by a marker
    file in the config dir — points users who want the old behavior at the
    opt-in instead of silently changing their layout. The marker is
    best-effort: an unwritable config dir means the notice may repeat, which
    beats failing an otherwise healthy open.
    """
    marker = config.config_dir / _HERDR_LAYOUT_FLIP_NOTICE
    try:
        if marker.exists():
            return
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    except OSError:
        pass
    echo(
        "NOTE: `--herdr` now opens the single-pane workspace (the coding agent alone) by "
        "default; previously it built the 2-pane cockpit. Add `--herdr-cockpit` (or set "
        '[herdr] layout = "cockpit") for the cockpit layout. This notice is shown once.'
    )


def _herdr_env_activation_notice(config: SandboxctlConfig, *, echo: Callable[[str], None] = typer.echo) -> None:
    """Disclose the `HERDR_ENV=1` in-pane auto-activation once per machine (#380 review).

    Before #378 an `open` inside a herdr pane stayed plain unless herdr was
    enabled; since, the `HERDR_ENV=1` auto-detection activates integration
    there regardless of `[herdr] enabled`. The flip is deliberate (inside a
    pane integration is free — no server, no workspace) but must not be
    silent: a one-time notice — recorded by a marker file in the config dir,
    like the layout-flip notice above — names the change and every opt-out
    (`--no-herdr`, `SANDBOXCTL_NO_HERDR`, an explicit
    `SANDBOXCTL_HERDR_ENABLED=0`). The marker is best-effort: an unwritable
    config dir means the notice may repeat, which beats failing an
    otherwise healthy open.
    """
    marker = config.config_dir / _HERDR_ENV_ACTIVATION_NOTICE
    try:
        if marker.exists():
            return
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    except OSError:
        pass
    echo(
        "NOTE: inside a herdr pane (HERDR_ENV=1 or TERM_PROGRAM=herdr), `sandboxctl open <name>` now auto-activates "
        "herdr integration even when `[herdr] enabled` is false or unset — such opens used to "
        "stay plain. Keep a plain open with `--no-herdr`, `SANDBOXCTL_NO_HERDR`, or "
        "`SANDBOXCTL_HERDR_ENABLED=0`. This notice is shown once."
    )


def _consume_reexeced_open_mode(name: str) -> str | None:
    """Consume the open mode the re-exec carried for this sandbox, if any.

    The one-shot in-pane re-exec (:func:`reexec_with_agent_hint`) re-runs
    the same `open` command, so the plain-agent mode resolution below
    would repeat — profile-mismatch warning included — across the process
    boundary. The re-exec carries the mode its pre-re-exec run resolved in
    `SANDBOXCTL_HERDR_REEXEC_MODE`, packed as `<sandbox-name>:<agent-mode>`.
    The value is single-use and sandbox-scoped: it is consumed (removed
    from the environment) on first read, so it can never leak into the
    launched agent's process tree, and only a value naming *this* sandbox
    with an agent mode is honored — a stray, stale, or user-set value
    always falls back to the normal resolution.
    """
    from sandboxctl.herdr_cockpit import HERDR_REEXEC_MODE_VAR, is_agent_mode

    raw = os.environ.pop(HERDR_REEXEC_MODE_VAR, None)
    if raw is None:
        return None
    carried_name, _, carried_mode = raw.partition(":")
    if carried_name != name or not is_agent_mode(carried_mode):
        return None
    return carried_mode


def open_sandbox(
    name: str,
    config: SandboxctlConfig,
    mode: str | None = None,
    new_session: bool = False,
    herdr: bool = False,
    no_herdr: bool = False,
    *,
    herdr_cockpit: bool = False,
) -> None:
    # ── Herdr integration resolution (#317, #378) ────────────────────────────
    # Decide before any herdr or health side effect: the tri-state
    # precedence is [herdr] enabled < SANDBOXCTL_HERDR_ENABLED=1 /
    # SANDBOXCTL_NO_HERDR < HERDR_ENV=1 (in-pane auto-detection, agent
    # modes only; [herdr] auto_in_pane = false declines it persistently)
    # < --herdr / --no-herdr (the opt-out always wins); an
    # explicit SANDBOXCTL_HERDR_ENABLED=0 also opts out of the in-pane
    # auto-detection. The layout dimension (#378) — --herdr-cockpit over
    # [herdr] layout — picks the single-pane or the cockpit flow. Every
    # on decision — the HERDR_ENV layer included — is inert (with a
    # printable note, emitted later once the mode is known) in non-TTY/CI
    # contexts: a herdr server is never spawned and the in-pane re-exec
    # never runs there.
    from sandboxctl.herdr_cockpit import is_agent_mode

    agent_mode = mode is None or is_agent_mode(mode)
    # Consume the one-shot carried mode immediately (#380 review): the
    # env var exists only in the re-exec'd process and is single-use, so
    # popping it here — before any child process is spawned — means it can
    # never leak into the launched agent's process tree, whatever mode
    # this open ends up running. Only the re-exec's own
    # `<sandbox-name>:<agent-mode>` value naming this sandbox is honored;
    # anything else falls back to the normal resolution below.
    carried_mode = _consume_reexeced_open_mode(name)
    # The mode the re-exec block below resolves when it cannot actually
    # re-exec (it declines or the execve fails): the resolution at the
    # bottom of this open reuses it instead of resolving — and warning —
    # a second time in the same run (#380 review).
    pre_resolved_mode: str | None = None
    try:
        herdr_decision = resolve_herdr_enabled(
            config,
            herdr,
            no_herdr,
            cli_cockpit=herdr_cockpit,
            agent_mode=agent_mode,
        )
    except ValueError as exc:
        typer.echo(f"ERROR: {exc}")
        raise typer.Exit(1) from None

    # --herdr / --herdr-cockpit (#314, #378): reject combinations that fight
    # the workspace's own pane management before any health check or herdr
    # call runs. The check keys on the requested flags (--no-herdr still
    # wins silently) and is future-mode-proof: any non-agent mode — the
    # four today or one a later release adds — is rejected, never silently
    # downgraded to a plain open (#317 review).
    herdr_flag = "--herdr-cockpit" if herdr_cockpit else "--herdr"
    if (herdr or herdr_cockpit) and not no_herdr and mode is not None and not is_agent_mode(mode):
        flags = {
            "shell": "--shell",
            "code": "--code-only",
            "both": "--code",
            "opencode-server": "--opencode-server",
        }
        target = flags.get(mode, f"open mode '{mode}'")
        typer.echo(
            f"ERROR: {herdr_flag} cannot be combined with {target} — the herdr workspace "
            "manages its own panes (the coding agent, plus a sandbox shell in the cockpit layout)."
        )
        raise typer.Exit(1)

    # One-time migration notice (#378 review): `--herdr` silently changed
    # meaning — it used to build the 2-pane cockpit. Disclose the flip (and
    # the `--herdr-cockpit` opt-in) whenever the flag actually builds a
    # single-pane workspace; an inert (non-TTY/CI) decision already prints
    # its own note instead.
    if herdr and not herdr_cockpit and not no_herdr and herdr_decision.enabled and herdr_decision.layout == "pane":
        _herdr_layout_flip_notice(config)

    # One-time in-pane auto-activation notice (#380 review): the
    # `HERDR_ENV` auto-detection activates integration for an agent-mode
    # open inside a herdr pane even when `[herdr] enabled` is false — a
    # user who explicitly disabled herdr in config.toml (or never enabled
    # it) gets integration with no opt-in, so the flip is disclosed once,
    # with every opt-out, the first time the auto-activation fires. A
    # config that already enables herdr changes nothing for its user (the
    # config layer would have activated anyway), so it sees no notice.
    if herdr_decision.enabled and herdr_decision.source == "herdr-env" and not config.herdr.enabled:
        _herdr_env_activation_notice(config)

    # In-pane detection hint, before any side effect (#378 review): the
    # one-shot re-exec restarts the whole `open` command, so it must run
    # before the side-effectful prelude below (container-death recovery,
    # SSH alias resync, policy-drift warnings, keepalive) — otherwise every
    # one of those runs twice: once here and again in the re-exec'd run
    # before it reaches this block. The hint needs only the open mode,
    # which `_resolve_default_mode` derives from the recorded association
    # without any health check. The block condition skips the re-exec'd
    # run itself (it already carries HERDR_AGENT): the lookup is evaluated
    # as the call argument below, and the re-exec carries its result —
    # scoped to this sandbox — in SANDBOXCTL_HERDR_REEXEC_MODE, which the
    # re-exec'd run consumed at entry (see `_consume_reexeced_open_mode`).
    if (
        herdr_decision.enabled
        and herdr_decision.layout == "pane"
        and agent_mode
        and in_herdr_pane()
        # The re-exec'd run already carries the hint: skipping the whole
        # block keeps the `_resolve_default_mode` argument lazy, so the
        # lookup happens only in the pre-re-exec run, which passes the
        # resolved mode to the re-exec via SANDBOXCTL_HERDR_REEXEC_MODE.
        and os.environ.get("HERDR_AGENT") is None
    ):
        from sandboxctl.herdr_cockpit import reexec_with_agent_hint

        resolved_mode = mode if mode is not None else _resolve_default_mode(name, config)
        reexec_with_agent_hint(name, resolved_mode)
        # A successful execve never returns: reaching here means the re-exec
        # declined or failed and this same process continues. Remember the
        # mode resolved above so the plain-agent resolution below reuses it
        # — the recorded-agent lookup and its profile-mismatch warning run
        # once per open, never twice in one run (#380 review).
        pre_resolved_mode = resolved_mode

    # VSCODE-04 Layer 2: Container-death recovery
    report = diagnose(name, auto_recover=True)
    ambiguity = _ssh_alias_ambiguity_detail(report)
    if ambiguity is not None:
        # FATAL: the managed alias may point at another sandbox. Do not
        # re-sync, launch VS Code, or start a tunnel with it.
        typer.echo(f"ERROR: {ambiguity}")
        typer.echo(f"Sandbox '{name}' is not healthy: ssh_alias_ambiguous")
        raise typer.Exit(1)
    if not report.healthy and _ssh_only_unreachable(report):
        # The alias health probe runs inside diagnose(), before the later
        # _resolve_ssh_host_with_resync() path. Repair a missing or stale
        # managed block and re-probe before treating the sandbox as fatal.
        typer.echo(f"SSH alias for sandbox '{name}' is unreachable; re-syncing local SSH config...")
        if _resync_ssh_alias(name):
            report.ssh_reachable = True
            typer.echo("SSH alias repaired after re-sync.")
        else:
            typer.echo("SSH alias is still unreachable after re-sync.")
    # Re-evaluate health after any resync: an SSH repair must never mask an
    # independent failure (notably a failed Starting-phase wedge recovery).
    if not report.healthy:
        for detail in report.details:
            typer.echo(f"  {detail}")
        # Unknown vs deleted sandbox (#236): a name that never existed is a
        # typo, not a loss — don't tell the user to "recreate" it.
        if report.recovery_action == "container_missing_needs_recreate":
            for line in missing_sandbox_guidance(name, config):
                typer.echo(line)
        typer.echo(f"Sandbox '{name}' is not healthy: {report.recovery_action}")
        raise typer.Exit(1)

    # Policy lifecycle (#207): surface profile policy drift made after create.
    _warn_policy_drift(name, config)

    # VSCODE-04 Layer 1: SSH keepalive for network-blip resilience. Best-effort:
    # a lock/config failure must not abort an otherwise healthy open.
    try:
        osh.ensure_ssh_keepalive()
    except osh.SandboxError as exc:
        typer.echo(f"WARNING: SSH keepalive update failed: {exc}")

    # Agent-aware default (#247): with no explicit mode flag, launch the
    # sandbox's recorded agent — pi sandboxes open pi, not opencode. Explicit
    # flags (--pi-only, --claude-only, --shell, ...) resolve before this and
    # never consult the profile. Mode "both" (--code) also uses the recorded
    # agent: it launches VS Code plus that agent (pi sandboxes have no staged
    # OpenCode config), falling back to the historical OpenCode default for
    # any other or unresolved sandbox.
    agent = "opencode"
    if mode is None:
        # The pre-re-exec run already resolved the mode (#380 review) —
        # carried across the exec and consumed at entry, or, when the
        # re-exec declined/failed, remembered by its call site above.
        # Reuse it so the profile-mismatch warning prints once per open,
        # never once per process — otherwise fall back to a fresh
        # resolution.
        pre_resolved = carried_mode if carried_mode is not None else pre_resolved_mode
        agent = pre_resolved if pre_resolved is not None else _resolve_default_mode(name, config)
        mode = agent
    elif mode == "both":
        agent = _resolve_default_mode(name, config)

    # ── Herdr workspace (#314, #317, #378) ───────────────────────────────────
    # The agent was resolved above exactly like the non-herdr modes: the
    # recorded agent by default, an explicit --pi-only/--claude-only
    # override otherwise (opencode needs no flag — it is the profile
    # default). HERDR_AGENT is derived from that same resolution: inline on
    # the agent pane's wrapper command for both workspace layouts, or set
    # via the one-shot re-exec (which already ran above, before the prelude)
    # for an in-pane single-pane open.
    # The workspace runs for an explicit --herdr/--herdr-cockpit and for the
    # config/env/HERDR_ENV auto-activation — but only in an agent mode:
    # --shell, --code, and --opencode-server keep their own behavior when
    # [herdr] enabled. An in-pane single-pane open never builds anything —
    # the agent runs in the current pane (the re-exec block above already
    # set the detection hint) — so it falls through to the plain open.
    inpane = in_herdr_pane()
    if herdr_decision.enabled and is_agent_mode(mode) and not (inpane and herdr_decision.layout == "pane"):
        from sandboxctl.associations import AssociationStoreError
        from sandboxctl.herdr import HerdrError
        from sandboxctl.herdr_cockpit import (
            HerdrCockpitError,
            open_herdr_cockpit,
            open_herdr_pane,
        )
        from sandboxctl.herdr_workspace import HerdrIdentityError

        try:
            if herdr_decision.layout == "cockpit":
                attach_exit = open_herdr_cockpit(
                    name,
                    config,
                    agent=mode,
                    new_session=new_session,
                    right_ratio=config.herdr.right_ratio,
                    attach_on_open=config.herdr.attach_on_open,
                )
            else:
                attach_exit = open_herdr_pane(
                    name,
                    config,
                    agent=mode,
                    new_session=new_session,
                    attach_on_open=config.herdr.attach_on_open,
                )
        except (HerdrError, HerdrCockpitError, HerdrIdentityError, AssociationStoreError) as exc:
            typer.echo(f"✗ {exc}")
            raise typer.Exit(1) from None
        if attach_exit:
            # The attached TUI's exit status is this command's exit status.
            raise typer.Exit(attach_exit)
        return

    # The inert-context note fires only when this open could have hosted a
    # workspace — a plain agent open whose build was suppressed by the
    # non-TTY/CI gate. A --shell/--code open was never going to build one,
    # so printing a herdr note there would be misleading (#317 review).
    if herdr_decision.note is not None and is_agent_mode(mode):
        typer.echo(herdr_decision.note)

    if mode == "shell":
        osh.sandbox_connect(name)
        return

    # ── VS Code launch (shared by "code", "code-only", "both") ───────────────
    if mode in ("both", "code"):
        vscode_bin = find_vscode_bin()
        if not vscode_bin:
            typer.echo("WARNING: 'code' CLI not found. Skipping VS Code.")
        else:
            ssh_host = _resolve_ssh_host_with_resync(name)

            # Install extensions before GUI launch (EXT-02, D-09, D-11)
            try:
                from sandboxctl.profile import load_profile

                profile = load_profile(name, config)
                remote = classify_remote_extensions(profile.extensions)
                if remote:
                    ext_report = install_extensions(ssh_host, remote, vscode_bin)
                    installed_count = len(ext_report.installed)
                    skipped_count = len(ext_report.skipped_invalid)
                    failed_count = len(ext_report.failed)
                    summary = f"Extensions: {installed_count} installed, {skipped_count} skipped, {failed_count} failed"
                    typer.echo(summary)
            except FileNotFoundError:
                pass

            workspace = f"/sandbox/workspace/{name}.code-workspace"
            has_ws = osh.sandbox_exec_pipe(
                name,
                f'test -f {workspace} && echo "yes" || echo "no"',
            )
            if "yes" in has_ws:
                typer.echo(f"Opening VS Code workspace: {name}")
                subprocess.run(
                    [str(vscode_bin), "--remote", f"ssh-remote+{ssh_host}", workspace],
                    check=False,
                )
            else:
                # Launch VS Code with the alias sandboxctl already validated.
                # Do NOT use `openshell sandbox connect --editor vscode` here:
                # OpenShell rewrites the managed ssh_config block without the
                # `# sandboxctl-managed-sandbox:` marker, leaving a dotted alias
                # ambiguous and blocking every subsequent `open` (#R6).
                typer.echo(f"Opening VS Code: {name} (no workspace file)")
                subprocess.run(
                    [str(vscode_bin), "--remote", f"ssh-remote+{ssh_host}", "/sandbox"],
                    check=False,
                )

    # ── OpenCode (interactive) ────────────────────────────────────────────────
    # "both" (--code): after VS Code, launch the sandbox's recorded agent —
    # pi for pi sandboxes (they have no staged OpenCode config), OpenCode
    # for every other (or unresolved) sandbox.
    if mode == "both":
        mode = "pi" if agent == "pi" else "opencode"

    if mode == "opencode":
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        if new_session:
            typer.echo(f"Launching OpenCode (new session) in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode")
        else:
            # 003-opencode-open-continue: resume the most recent session by
            # default (FR-001); fall back to a fresh session when there is
            # nothing to resume (FR-003), mirroring the claude-mode pattern.
            typer.echo(f"Resuming OpenCode session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode -c")
            if result != 0:
                typer.echo("Starting new OpenCode session...")
                result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode")

        if result != 0:
            typer.echo("\nCould not start OpenCode. Connecting via shell.")
            typer.echo(f"  Run inside sandbox: cd {quoted_dir} && opencode")
            osh.sandbox_connect(name)
        return

    # ── pi coding agent (interactive) ────────────────────────────────────────
    if mode == "pi":
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        # Inline PI_OFFLINE/PI_TELEMETRY (#247): the exec machinery runs
        # `bash -lc`, which may not source .bashrc — the inline assignment
        # makes the offline/telemetry-off guarantees hold for every launch.
        # Source .bashrc first so endpoint-versioned provider credentials are
        # present in a *new* session: doctor --fix re-exports them there, while
        # a session started before the push stays stale and pi fails closed
        # (it never falls back to the previous endpoint's key).
        launch = f". /sandbox/.bashrc >/dev/null 2>&1 || true; cd {quoted_dir} && PI_OFFLINE=1 PI_TELEMETRY=0 pi"
        if new_session:
            typer.echo(f"Launching pi (new session) in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, launch)
        else:
            # Mirror the opencode branch: pi --continue resumes the most
            # recent session for the current directory; fall back to a fresh
            # session when there is nothing to resume.
            typer.echo(f"Attempting to resume pi session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"{launch} --continue")
            if result != 0:
                typer.echo("Starting new pi session...")
                result = osh.sandbox_exec_interactive(name, launch)

        if result != 0:
            typer.echo("\nCould not start pi. Connecting via shell.")
            typer.echo(f"  Run inside sandbox: cd {quoted_dir} && pi")
            osh.sandbox_connect(name)
        return

    # ── OpenCode server mode ──────────────────────────────────────────────────
    if mode == "opencode-server":
        _open_opencode_server(name)
        return

    # ── Claude Code (legacy / explicit --claude-only) ─────────────────────────
    if mode == "claude":
        typer.echo("WARNING: Claude Code support is legacy and deprecated; pi and OpenCode are the supported agents.")
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        if new_session:
            # 003-opencode-open-continue (FR-005): --new skips the resume attempt.
            typer.echo(f"Starting new Claude Code session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && claude")
        else:
            typer.echo(f"Resuming Claude Code session in: {base_dir}")
            resume_cmd = f"cd {quoted_dir} && claude --continue"
            result = osh.sandbox_exec_interactive(name, resume_cmd)

            if result == 0:
                return

            typer.echo("Starting new Claude Code session...")
            fresh_cmd = f"cd {quoted_dir} && claude"
            result = osh.sandbox_exec_interactive(name, fresh_cmd)

        if result != 0:
            typer.echo("\nExisting session may be running. Reconnecting via shell.")
            typer.echo(f"  Resume with: cd {quoted_dir} && claude --continue")
            osh.sandbox_connect(name)
