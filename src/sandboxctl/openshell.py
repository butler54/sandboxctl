"""Typed wrapper around the openshell CLI."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import yaml


class SandboxError(Exception):
    """Raised when an openshell command fails."""


#: Environment override that reroutes every OpenShell call to one endpoint.
#: Read (never injected) by callers that must decide whether per-gateway
#: routing can still be proven; kept here so the seam audit sees a single
#: definition rather than a scattered literal.
GATEWAY_ENDPOINT_ENV = "OPENSHELL_GATEWAY_ENDPOINT"


class ProviderPinnedError(SandboxError):
    """A gateway provider attached to running sandboxes cannot be replaced (#357).

    Raised instead of attempting (or retrying) a deletion when a provider that
    fails identity verification is attached to at least one sandbox. The
    provider is never deleted or modified in this state: pre-2.x sandboxes pin
    providers they still depend on, so destroying the provider would break
    them. Callers either adopt the provider (verified live), register a new
    versioned identity for the new sandbox, or fail with guidance.
    """

    def __init__(self, name: str, sandboxes: list[str], reason: str) -> None:
        self.provider_name = name
        self.sandboxes = list(sandboxes)
        listing = ", ".join(self.sandboxes)
        message = (
            f"gateway provider '{name}' is attached to sandbox(es): {listing}. "
            "It was NOT deleted or modified. "
            f"{reason} "
            "Correct the provider configuration so the identity matches, or remove those sandboxes, "
            "then retry. Providers whose live identity already matches can be recorded as trusted "
            "non-destructively with 'sandboxctl setup --adopt-providers'."
        )
        super().__init__(message)


class AdoptionRecordError(SandboxError):
    """The local provider adoption store cannot be read or written safely.

    Defined here (not in :mod:`sandboxctl.provider_adoption`, which imports
    this module) so verification paths can distinguish damaged local trust
    state from a provider-identity mismatch: a
    :class:`~sandboxctl.openshell.SandboxError` either way, so the existing
    fail-closed wrappers surface it as an operational error instead of a
    traceback.
    """


class SshAliasAmbiguityError(SandboxError):
    """Raised when a managed SSH alias cannot be attributed to one sandbox.

    A dotted alias such as ``openshell-foo.default`` may be sandbox ``foo``'s
    workspace-scoped alias or the bare alias of a sandbox literally named
    ``foo.default``. Without an ownership marker the two are indistinguishable,
    so using the existing block in ``~/.config/openshell/ssh_config`` could
    connect (VS Code, tunnels, extension installs) to the wrong sandbox. This
    is fatal: callers must abort instead of falling back to the old alias.
    """

    def __init__(self, name: str, reason: str) -> None:
        self.sandbox_name = name
        self.reason = reason
        super().__init__(
            f"SSH alias for sandbox '{name}' is ambiguous: {reason}.\n"
            "  Refusing to use it because it may connect to a different sandbox.\n"
            f"  Fix: run 'sandboxctl doctor {name} --fix' (migrates pre-2.x blocks and adds the "
            "'# sandboxctl-managed-sandbox: <name>' ownership marker when no colliding sandbox exists), "
            "or edit ~/.config/openshell/ssh_config manually.\n"
            "  Alternatively, connect with an explicit SSH alias of your own."
        )


@dataclass(frozen=True)
class ExecOutcome:
    """Result of a non-interactive sandbox execution (004 FR-001/FR-002).

    Carries the exit code the legacy stdout-only helpers discarded.
    """

    exit_code: int
    stdout: str
    stderr: str


def _dispatch[T](sdk_op: Callable[[], T], cli_op: Callable[[], T]) -> T:
    """Run an operation on the SDK backend, falling back to the CLI.

    004 (research.md R-3): fallback applies ONLY at client acquisition —
    import or construction failure routes the operation to the CLI. Once an
    operation dispatches to a backend, failures raise SandboxError and are
    never retried on the other backend: an exec that failed mid-flight may
    have already run server-side.
    """
    from sandboxctl import openshell_sdk as sdk

    if sdk.sdk_enabled():
        try:
            return sdk_op()
        except sdk.SdkUnavailable:
            pass
    return cli_op()


# ---------------------------------------------------------------------------
# Gateway routing (005): resolution + CLI env injection — single points.
# ---------------------------------------------------------------------------


def _target_gateway(name: str, gateway: str | None, *, resolve_association: bool = True) -> str | None:
    """Resolve the openshell gateway name for a sandbox operation (005).

    An explicit ``gateway`` (already an openshell name, resolved by the
    caller via the gateways seam) wins; otherwise the sandbox's recorded
    association resolves through the seam; no association = None (the
    CLI-active gateway, FR-001). A recorded-but-unconfigured key raises
    loudly (FR-008) — never a silent redirect to the active gateway.

    ``resolve_association=False`` is for cleanup of a sandbox this process
    just created: the caller already knows the actual gateway and must not
    re-resolve the name, which may still carry a stale same-name association
    from a different gateway.
    """
    if gateway is not None:
        return gateway
    if not resolve_association:
        return None
    from sandboxctl import gateways

    try:
        from sandboxctl.config import load_config

        config = load_config()
    except Exception as exc:  # noqa: BLE001 — explicit gateway-resolution failure
        raise SandboxError(f"could not load configuration to resolve the gateway for sandbox '{name}': {exc}") from exc
    return gateways.resolve_gateway_for_sandbox(name, config)


def _cli_env(gateway: str | None) -> dict[str, str] | None:
    """Subprocess env for CLI calls targeting a non-active gateway (R-1).

    None (inherit the environment untouched) when the target is the active
    gateway or unspecified — byte-identical invocations (FR-011). This is
    the single OPENSHELL_GATEWAY injection point (seam audit, FR-010).
    """
    if gateway is None:
        return None
    from sandboxctl import gateways

    if gateway == gateways.active_gateway_name():
        return None
    return {**os.environ, "OPENSHELL_GATEWAY": gateway}


def gateway_env_for_sandbox(name: str) -> dict[str, str] | None:
    """Subprocess env selecting the gateway associated with ``name`` (005).

    Public seam for callers that must run raw ``openshell`` CLI commands
    (e.g. ``health`` wedge recovery): keeps gateway resolution and env
    injection in this module rather than duplicating them.
    """
    return _cli_env(_target_gateway(name, None))


def _run_checked_status(
    args: list[str],
    action: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a read-only OpenShell command and retain meaningful failure details."""
    try:
        result = _run(args, check=False, env=env)
    except FileNotFoundError as exc:
        raise SandboxError("openshell executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"{action} timed out") from exc
    except OSError as exc:
        raise SandboxError(f"{action} could not start: {exc}") from exc

    if result.returncode != 0:
        details = result.stderr.strip() or result.stdout.strip()
        message = f"{action} failed (exit {result.returncode})"
        if details:
            message = f"{message}: {details}"
        raise SandboxError(message)
    if result.stderr.strip():
        raise SandboxError(f"{action} reported an error: {result.stderr.strip()}")
    return result


def _run(
    args: list[str],
    check: bool = True,
    capture: bool = True,
    stdin_data: str | None = None,
    env: dict[str, str] | None = None,
    timeout: int | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=check,
        capture_output=capture,
        text=True,
        input=stdin_data,
        env=env,
        timeout=timeout,
    )


_NOT_FOUND_RE = re.compile(
    r"(?:no such sandbox|unknown sandbox|sandbox[^\n]{0,200}\b(?:not found|does not exist)\b|^\s*not found\s*$)",
    re.IGNORECASE | re.MULTILINE,
)


def _is_confirmed_not_found(result: subprocess.CompletedProcess[str]) -> bool:
    """True only when a failed call explicitly reports a missing sandbox.

    A non-zero exit with any other error (gateway unreachable, auth failure)
    does not prove the sandbox is gone, so callers must not report it as
    deleted.
    """
    if result.returncode == 0:
        return False
    return bool(_NOT_FOUND_RE.search(f"{result.stdout}\n{result.stderr}"))


def sandbox_create(
    name: str,
    from_path: Path,
    policy: Path,
    providers: list[str],
    upload: Path,
    no_keep: bool = False,
    no_git_ignore: bool = True,
    restart_policy: str = "",
    *,
    gateway: str | None = None,
) -> None:
    cmd = [
        "openshell",
        "sandbox",
        "create",
        "--name",
        name,
        "--from",
        str(from_path),
        "--policy",
        str(policy),
    ]
    if restart_policy:
        cmd.extend(["--restart-policy", restart_policy])
    for p in providers:
        cmd.extend(["--provider", p])
    cmd.extend(["--upload", f"{upload}:/sandbox"])
    if no_keep:
        cmd.append("--no-keep")
    if no_git_ignore:
        cmd.append("--no-git-ignore")
    # OpenShell 0.1 rejects --upload combined with a trailing command because
    # the upload completes after the canonical process starts. Detach starts
    # that process without attaching a command and leaves the sandbox ready for
    # post-launch setup.
    cmd.append("--detach")
    result = subprocess.run(cmd, check=False, capture_output=True, text=True, env=_cli_env(gateway))
    if result.returncode != 0:
        msg = f"sandbox create failed (exit {result.returncode})"
        details = result.stderr.strip() or result.stdout.strip()
        if details:
            msg = f"{msg}: {details}"
        raise SandboxError(msg)


def sandbox_exec(
    name: str,
    command: list[str],
    tty: bool = False,
    *,
    gateway: str | None = None,
) -> str:
    return _exec_outcome(name, command, None, tty=tty, gateway=gateway).stdout


def sandbox_exec_pipe(name: str, script: str, *, gateway: str | None = None) -> str:
    return _exec_outcome(name, ["bash"], script, gateway=gateway).stdout.strip()


def sandbox_exec_pipe_result(
    name: str,
    script: str,
    *,
    gateway: str | None = None,
    stdin_data: str | None = None,
) -> ExecOutcome:
    """Like ``sandbox_exec_pipe`` but returns exit code and stderr too.

    Raw (unstripped) streams; use for sites that must detect failures the
    stdout-only helper silently discards (004 FR-002). When ``stdin_data`` is
    supplied the script is passed as ``bash -c`` argv and the data becomes the
    shell's stdin, so callers can pass secrets without embedding them in the
    script (or in any printed command line).
    """
    if stdin_data is None:
        return _exec_outcome(name, ["bash"], script, gateway=gateway)
    return _exec_outcome(name, ["bash", "-c", script], stdin_data, gateway=gateway)


def _exec_outcome(
    name: str,
    command: list[str],
    stdin_data: str | None,
    tty: bool = False,
    gateway: str | None = None,
) -> ExecOutcome:
    """Execute a command in a sandbox on the SDK backend (CLI fallback)."""
    gw = _target_gateway(name, gateway)

    def sdk_op() -> ExecOutcome:
        from sandboxctl import openshell_sdk as sdk

        stdin = stdin_data.encode() if stdin_data is not None else None
        result = sdk.exec_command(name, command, stdin=stdin, gateway=gw)
        return ExecOutcome(
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    def cli_op() -> ExecOutcome:
        cmd = ["openshell", "sandbox", "exec", "-n", name]
        if tty:
            cmd.append("--tty")
        cmd.append("--")
        cmd.extend(command)
        result = _run(cmd, check=False, capture=True, stdin_data=stdin_data, env=_cli_env(gw))
        return ExecOutcome(
            exit_code=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    return _dispatch(sdk_op, cli_op)


#: Host terminal-identity variables forwarded into interactive sandbox execs
#: (#379). The remote PTY hardcodes TERM=xterm-256color and exports neither
#: COLORTERM nor TERM_PROGRAM, so TUIs running in the sandbox cannot detect
#: the host terminal (herdr, ghostty, ...) and fall back to plain text —
#: OSC 8 hyperlinks render unclickable. This is a strict allowlist: only
#: these non-secret, terminal-capability variables are forwarded, and only
#: when actually set in the host environment (never fabricated). Nothing
#: else from the host env may transit ``--env``.
TERMINAL_IDENTITY_ENV_VARS = ("TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION")


#: The TERM value the remote PTY hardcodes for interactive sandbox execs.
#: Every sandbox image is expected to carry its terminfo entry, so a host
#: TERM that already matches it needs no terminfo probe (#382): forwarding it
#: is a no-op and the launch command line stays byte-identical to today's.
_SANDBOX_DEFAULT_TERM = "xterm-256color"


#: Control characters the remote ``--env KEY=VALUE`` parser cannot carry: a
#: newline or carriage return would corrupt the parsed value on the far side,
#: and the remaining C0 controls plus DEL are pathological in terminal-identity
#: variables. ASCII ``=`` and whitespace are fine — upstream splits on the first
#: ``=`` only and does not trim the value.
_ENV_VALUE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


#: Matches the ``--env`` flag in ``openshell sandbox exec --help`` output. The
#: word boundary keeps a longer flag such as ``--environment`` from counting
#: as support.
_ENV_FLAG_HELP_RE = re.compile(r"--env\b")


#: Cached result of the ``--env`` support probe (``None`` = not probed yet).
#: Module-level so one process probes at most once, however many launches run.
_sandbox_exec_env_support: bool | None = None


def _probe_sandbox_exec_env_flag() -> bool:
    """Probe whether ``openshell sandbox exec`` advertises ``--env``.

    The ``--env`` contract lives in the external openshell CLI, which this
    repo neither vendors nor pins, so support is detected at runtime instead
    of assumed: the subcommand's ``--help`` output is searched for the flag
    (exit code is irrelevant — only the advertised options matter). Any probe
    failure — missing binary, nonzero exit, timeout, undecodable output —
    counts as "unsupported", the fail-safe direction.
    """
    try:
        result = subprocess.run(
            ["openshell", "sandbox", "exec", "--help"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:  # noqa: BLE001 — any probe failure means "unsupported"
        return False
    return bool(_ENV_FLAG_HELP_RE.search(result.stdout or "") or _ENV_FLAG_HELP_RE.search(result.stderr or ""))


def _sandbox_exec_env_flag_supported() -> bool:
    """``True`` when the installed ``sandbox exec`` accepts ``--env``.

    Probes at most once per process and caches the answer, so the extra
    subprocess costs nothing on repeat launches.
    """
    global _sandbox_exec_env_support
    if _sandbox_exec_env_support is None:
        _sandbox_exec_env_support = _probe_sandbox_exec_env_flag()
    return _sandbox_exec_env_support


#: Cached terminfo probe results (#382), keyed by (resolved gateway,
#: sandbox name, TERM value). Module-level so one process probes each
#: (gateway, sandbox, TERM) triple at most once, however many launches run
#: — the same pattern as :data:`_sandbox_exec_env_support` above.
_terminfo_probe_cache: dict[tuple[str | None, str, str], bool] = {}

#: Bound for the terminfo probe exec so a hung gateway cannot hang a launch.
_TERMINFO_PROBE_TIMEOUT_SECONDS = 10


def _probe_sandbox_terminfo(name: str, term: str, *, gateway: str | None = None) -> bool:
    """Probe whether the sandbox carries a terminfo entry for ``term`` (#382).

    ``gateway`` is the target gateway already resolved by
    :func:`_target_gateway`, not the raw caller argument. Runs
    ``infocmp <term>`` as a non-interactive sandbox exec (no ``--env``, no
    ``--tty``): exit code 0 means the entry exists, anything else —
    missing entry, missing ``infocmp``, sandbox error, timeout — counts as
    "no entry", the fail-safe direction. Like
    :func:`_probe_sandbox_exec_env_flag`, the probe must never break the
    launch it guards, so every failure path returns ``False``.
    """
    try:
        result = _run(
            ["openshell", "sandbox", "exec", "-n", name, "--", "infocmp", term],
            check=False,
            capture=True,
            timeout=_TERMINFO_PROBE_TIMEOUT_SECONDS,
            env=_cli_env(gateway),
        )
    except Exception:  # noqa: BLE001 — any probe failure means "no entry"
        return False
    return result.returncode == 0


def _sandbox_terminfo_available(name: str, term: str, *, gateway: str | None = None) -> bool:
    """``True`` when the sandbox's terminfo database has an entry for ``term``.

    Probes at most once per process per (gateway, sandbox, TERM) and caches
    the answer, so the extra sandbox exec costs nothing on repeat launches.
    The cache key carries the gateway as actually resolved by
    :func:`_target_gateway` — not the raw caller argument — so two calls
    resolving to different gateways never share a stale entry, and two
    calls resolving to the same gateway never duplicate the probe. A
    gateway-resolution failure counts as "no entry" (fail-safe, not cached):
    the probe must never break the launch it guards.
    """
    try:
        resolved_gateway = _target_gateway(name, gateway)
    except Exception:  # noqa: BLE001 — resolution failure means "no entry"
        return False
    key = (resolved_gateway, name, term)
    cached = _terminfo_probe_cache.get(key)
    if cached is None:
        cached = _probe_sandbox_terminfo(name, term, gateway=resolved_gateway)
        _terminfo_probe_cache[key] = cached
    return cached


def _drop_unknown_terminfo_term(name: str, env_args: list[str], *, gateway: str | None = None) -> list[str]:
    """Drop the ``TERM`` pair from ``env_args`` when the sandbox lacks its entry.

    #382: a forwarded host TERM such as ``xterm-ghostty`` regresses
    ncurses-based programs (the ``bash -lc`` interactive fallback, ``less``,
    ``vim``) when the sandbox terminfo database has no matching entry. The
    capability variables (``COLORTERM``, ``TERM_PROGRAM``,
    ``TERM_PROGRAM_VERSION``) carry no terminfo dependency and are kept, so
    TUIs still detect the host terminal. A host TERM equal to the sandbox
    default (:data:`_SANDBOX_DEFAULT_TERM`) skips the probe entirely —
    forwarding it is a no-op either way. Any probe failure also drops ``TERM``
    (fail-safe): the launch itself must never break because of the guard.
    """
    for i in range(0, len(env_args), 2):
        if env_args[i] != "--env":
            continue
        key, _, value = env_args[i + 1].partition("=")
        if key != "TERM" or value == _SANDBOX_DEFAULT_TERM:
            continue
        if _sandbox_terminfo_available(name, value, gateway=gateway):
            return env_args
        warnings.warn(
            f"not forwarding TERM={value}: the sandbox terminfo database has no entry"
            " for it, so the sandbox keeps its default TERM and ncurses programs keep"
            " working; COLORTERM, TERM_PROGRAM and TERM_PROGRAM_VERSION are still"
            " forwarded (install the terminfo entry in the sandbox image to forward"
            " TERM too)",
            UserWarning,
            stacklevel=2,
        )
        return env_args[:i] + env_args[i + 2 :]
    return env_args


def _terminal_identity_env_args(env: Mapping[str, str] | None = None) -> list[str]:
    """``--env KEY=VALUE`` args carrying the host terminal identity (#379).

    Forwarded only for the allowlisted variables in
    :data:`TERMINAL_IDENTITY_ENV_VARS` and only when set to a non-empty
    value, so a plain terminal without a TERM_PROGRAM keeps today's command
    line byte-identical. ``env`` defaults to the process environment so
    callers cannot accidentally forward an unfiltered mapping.

    ``--env`` contract (openshell v0.1.13, ``crates/openshell-cli``):
    ``sandbox exec`` declares a repeatable ``--env KEY=VALUE`` flag
    accepted before the ``--`` separator; each value is parsed with
    ``split_once('=')`` — split on the first ``=`` only, value untrimmed —
    so values containing ``=`` or whitespace round-trip intact. Keys must
    match ``[A-Za-z_][A-Za-z0-9_]*`` and may not start with ``OPENSHELL_``;
    the fixed allowlist satisfies both by construction. That contract is
    not trusted blindly, though: callers probe the installed CLI at
    runtime (:func:`_sandbox_exec_env_flag_supported`) and keep the legacy
    command line when the flag is absent, so an older openshell build can
    never turn a launch into an argument-parse failure. Values containing
    control characters (:data:`_ENV_VALUE_CONTROL_CHARS_RE`) cannot
    round-trip that parsing and are dropped with a warning so the sandbox
    keeps its default terminal identity instead of receiving a corrupted
    one.
    """
    source = os.environ if env is None else env
    args: list[str] = []
    for key in TERMINAL_IDENTITY_ENV_VARS:
        value = source.get(key)
        if not value:
            continue
        if _ENV_VALUE_CONTROL_CHARS_RE.search(value):
            warnings.warn(
                f"not forwarding {key}: value contains control characters the openshell"
                " --env KEY=VALUE parser cannot carry; the sandbox keeps its default"
                " terminal identity",
                UserWarning,
                stacklevel=2,
            )
            continue
        args.extend(["--env", f"{key}={value}"])
    return args


def sandbox_exec_interactive(name: str, command: str, *, gateway: str | None = None) -> int:
    cmd = [
        "openshell",
        "sandbox",
        "exec",
        "-n",
        name,
        "--tty",
    ]
    # Terminal-identity propagation (#379): the remote PTY resets TERM and
    # strips capability env, so TUIs inside the sandbox cannot see the host
    # terminal. Forward the allowlisted variables via the repeatable
    # non-secret ``--env`` flag; unset variables add nothing. The flag lives
    # in the external openshell CLI, so support is probed once at runtime —
    # a build without ``--env`` keeps the legacy command line and only loses
    # the identity propagation, never the launch itself.
    env_args = _terminal_identity_env_args()
    if env_args and not _sandbox_exec_env_flag_supported():
        warnings.warn(
            "openshell sandbox exec does not advertise --env; keeping the legacy command line"
            " without the host terminal identity (upgrade openshell so agent TUIs can detect"
            " the host terminal)",
            UserWarning,
            stacklevel=2,
        )
        env_args = []
    # Terminfo guard (#382): only run after the --env support check so a
    # build without --env never pays for the extra sandbox exec. Runs before
    # the launch so a missing terminfo entry drops just TERM, keeping the
    # launch and the capability variables intact.
    if env_args:
        env_args = _drop_unknown_terminfo_term(name, env_args, gateway=gateway)
    cmd.extend(env_args)
    cmd.extend(
        [
            "--",
            "bash",
            "-lc",
            command,
        ]
    )
    result = subprocess.run(cmd, check=False, env=_cli_env(_target_gateway(name, gateway)))
    return result.returncode


def sandbox_stop(name: str, *, gateway: str | None = None) -> bool:
    """Stop a sandbox gracefully via the gateway (workspace is preserved).

    This is the supported pre-reboot path: a sandbox stopped this way can be
    brought back with ``openshell sandbox start`` / ``sandboxctl recover``
    because the gateway retains its provisioning state. There is no SDK
    stop/start surface yet, so this is CLI-only.
    """
    gw = _target_gateway(name, gateway)
    try:
        result = _run(["openshell", "sandbox", "stop", name], check=False, env=_cli_env(gw))
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return result.returncode == 0


def sandbox_delete(name: str, *, gateway: str | None = None, resolve_association: bool = True) -> None:
    gw = _target_gateway(name, gateway, resolve_association=resolve_association)

    def sdk_op() -> None:
        from sandboxctl import openshell_sdk as sdk

        sdk.delete_sandbox(name, gateway=gw)

    def cli_op() -> None:
        result = _run(
            ["openshell", "sandbox", "delete", name],
            check=False,
            capture=True,
            env=_cli_env(gw),
        )
        if result.returncode == 0 or _is_confirmed_not_found(result):
            return
        details = result.stderr.strip() or result.stdout.strip()
        message = f"sandbox delete failed (exit {result.returncode})"
        if details:
            message = f"{message}: {details}"
        raise SandboxError(message)

    _dispatch(sdk_op, cli_op)


def sandbox_wait_deleted(
    name: str,
    timeout_seconds: float = 60.0,
    *,
    gateway: str | None = None,
    resolve_association: bool = True,
) -> None:
    """Block until a sandbox is gone (restart re-creates after this).

    A failed ``sandbox get`` is only evidence of deletion when it confirms
    the sandbox does not exist. Any other failure is raised: claiming
    deletion after an unreachable gateway would orphan the sandbox.
    """
    gw = _target_gateway(name, gateway, resolve_association=resolve_association)

    def sdk_op() -> None:
        from sandboxctl import openshell_sdk as sdk

        sdk.wait_deleted(name, timeout_seconds=timeout_seconds, gateway=gw)

    def cli_op() -> None:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            result = _run(
                ["openshell", "sandbox", "get", name],
                check=False,
                capture=True,
                env=_cli_env(gw),
            )
            if result.returncode == 0:
                time.sleep(1.0)
                continue
            if _is_confirmed_not_found(result):
                return
            details = result.stderr.strip() or result.stdout.strip()
            message = f"could not confirm deletion of sandbox '{name}' (exit {result.returncode})"
            if details:
                message = f"{message}: {details}"
            raise SandboxError(message)
        raise SandboxError(f"wait for deletion of sandbox '{name}' failed: timed out after {timeout_seconds:.0f}s")

    _dispatch(sdk_op, cli_op)


def sandbox_list(gateway: str | None = None) -> list[dict[str, str]]:
    """List sandboxes on a gateway (``gateway`` is an openshell gateway name;
    None = the active gateway — today's behavior)."""
    result = _run_checked_status(["openshell", "sandbox", "list"], "sandbox list", env=_cli_env(gateway))
    lines = result.stdout.strip().split("\n") if result.stdout.strip() else []
    sandboxes: list[dict[str, str]] = []
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 3:
            sandboxes.append(
                {
                    "name": parts[0],
                    "created": f"{parts[1]} {parts[2]}",
                    "phase": parts[3] if len(parts) > 3 else "Unknown",
                }
            )
    return sandboxes


def sandbox_get(name: str, *, gateway: str | None = None) -> bool:
    result = _run(
        ["openshell", "sandbox", "get", name],
        check=False,
        capture=True,
        env=_cli_env(_target_gateway(name, gateway)),
    )
    return result.returncode == 0


def sandbox_connect(name: str, editor: str | None = None, *, gateway: str | None = None) -> None:
    cmd = ["openshell", "sandbox", "connect", name]
    if editor:
        cmd.extend(["--editor", editor])
    subprocess.run(cmd, check=False, env=_cli_env(_target_gateway(name, gateway)))


def sandbox_upload(name: str, local: Path, remote: str, *, gateway: str | None = None) -> None:
    _run(
        ["openshell", "sandbox", "upload", name, str(local), remote],
        check=True,
        capture=False,
        env=_cli_env(_target_gateway(name, gateway)),
    )


def sandbox_download(name: str, remote: str, local: Path, *, gateway: str | None = None) -> None:
    _run(
        ["openshell", "sandbox", "download", name, remote, str(local)],
        check=True,
        capture=False,
        env=_cli_env(_target_gateway(name, gateway)),
    )


def policy_set(name: str, policy_path: Path, *, gateway: str | None = None) -> None:
    _run(
        ["openshell", "policy", "set", name, "--policy", str(policy_path), "--wait"],
        check=True,
        capture=False,
        env=_cli_env(_target_gateway(name, gateway)),
    )


def policy_get_base(name: str, *, gateway: str | None = None) -> str:
    """Return the active, non-provider-composed policy as JSON."""
    result = _run(
        ["openshell", "policy", "get", name, "--base", "--output", "json"],
        check=False,
        capture=True,
        env=_cli_env(_target_gateway(name, gateway)),
    )
    return result.stdout if result.returncode == 0 else ""


def policy_get_full(name: str, *, gateway: str | None = None) -> str:
    """Return the active, provider-composed effective policy as JSON (#218)."""
    result = _run(
        ["openshell", "policy", "get", name, "--full", "--output", "json"],
        check=False,
        capture=True,
        env=_cli_env(_target_gateway(name, gateway)),
    )
    return result.stdout if result.returncode == 0 else ""


def gateway_status(gateway: str | None = None) -> dict[str, str]:
    """Gateway status (``gateway`` is an openshell gateway name; None = active)."""
    result = _run_checked_status(["openshell", "status"], "gateway status", env=_cli_env(gateway))
    info: dict[str, str] = {}
    for line in result.stdout.split("\n"):
        line = line.strip()
        if "Gateway:" in line:
            info["gateway"] = line.split(":")[-1].strip()
        elif "Server:" in line:
            info["server"] = line.split("Server:")[-1].strip()
        elif "Status:" in line:
            info["status"] = "Connected" if "Connected" in line else "Disconnected"
        elif "Version:" in line:
            info["version"] = line.split(":")[-1].strip()
    return info


def provider_list(gateway: str | None = None) -> str:
    result = _run(["openshell", "provider", "list"], check=False, env=_cli_env(gateway))
    return result.stdout


def provider_read(name: str, *, gateway: str | None = None) -> dict | None:
    """Read one gateway provider (name/type/credential/config keys, labels).

    Returns ``None`` when no provider of that name exists. Raises
    :class:`SandboxError` when the provider list cannot be read — callers
    must not mistake an unreadable gateway for an absent provider.
    """
    return _lookup_existing_provider(name, gateway)


# Gateway providers are reused when a running sandbox pins them (delete is a
# no-op and create reports "already exists"). Reuse is only safe when the
# existing provider object is the one this request asked for: the same
# provider type, credential references, config keys, and endpoints. The
# label records a digest of that non-secret identity at creation time; a
# provider without the label predates the check and is therefore *unknown*
# and must fail closed. Never trust the requested identity just because the
# gateway refused to create a duplicate.
_PROVIDER_IDENTITY_LABEL = "sandboxctl-provider-identity"
_PROVIDER_IDENTITY_DIGEST_LENGTH = 32
# Public alias: the adoption command reports on labels without reaching into
# the module's private namespace.
PROVIDER_IDENTITY_LABEL = _PROVIDER_IDENTITY_LABEL


@dataclass(frozen=True)
class ProviderIdentity:
    """Non-secret identity of a gateway provider registration.

    ``endpoints`` are ``(host, port, path, protocol)`` tuples from the
    provider profile; ports are normalized to strings so the digest is stable
    across YAML scalar types. Credential *values* are never part of the
    identity (and are never read back from the gateway); only the credential
    reference/key names are.
    """

    provider_type: str
    credential_keys: tuple[str, ...] = ()
    config_keys: tuple[str, ...] = ()
    endpoints: tuple[tuple[str, str, str, str], ...] = ()

    def digest(self) -> str:
        payload = {
            "provider_type": self.provider_type,
            "credential_keys": sorted(set(self.credential_keys)),
            "config_keys": sorted(set(self.config_keys)),
            "endpoints": sorted(
                {(str(host), str(port), str(path), str(protocol)) for host, port, path, protocol in self.endpoints}
            ),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:_PROVIDER_IDENTITY_DIGEST_LENGTH]


def provider_identity_from_profile(
    provider_type: str,
    credential_keys: Iterable[str],
    profile: str | None,
) -> ProviderIdentity:
    """Build the identity a provider registration will have on the gateway.

    The profile is the rendered provider profile that will be imported before
    the provider is created. Parsing failures produce an empty endpoint set;
    callers must treat that as unverifiable rather than silently matching a
    different endpoint.
    """
    endpoints: tuple[tuple[str, str, str, str], ...] = ()
    if profile:
        try:
            data = yaml.safe_load(profile)
        except yaml.YAMLError:
            data = None
        if isinstance(data, dict):
            raw_endpoints = data.get("endpoints")
            if isinstance(raw_endpoints, list):
                parsed: set[tuple[str, str, str, str]] = set()
                for endpoint in raw_endpoints:
                    if not isinstance(endpoint, dict):
                        continue
                    host, port = endpoint.get("host"), endpoint.get("port")
                    if not isinstance(host, str) or not (isinstance(port, int) or (isinstance(port, str) and port)):
                        continue
                    path = endpoint.get("path") if isinstance(endpoint.get("path"), str) else ""
                    protocol = endpoint.get("protocol") if isinstance(endpoint.get("protocol"), str) else ""
                    parsed.add((host, str(port), path, protocol))
                endpoints = tuple(sorted(parsed))
    return ProviderIdentity(
        provider_type=provider_type,
        credential_keys=tuple(sorted(set(credential_keys))),
        endpoints=endpoints,
    )


def adc_credential_keys(profile: str | None) -> tuple[str, ...]:
    """Credential reference(s) an ADC provider will register on the gateway.

    ``--from-gcloud-adc`` has no credential argument, so the key is derived
    from the provider profile's oauth2-refresh credential (the credential with
    the three ADC material keys). Both ``setup`` and ``create`` must use this
    helper: deriving the key differently made a provider created by setup
    unverifiable at create time (the request looked like a credential change).

    Returns an empty tuple when the profile cannot prove the credential, so
    callers fail closed instead of trusting a guessed key.
    """
    if not profile:
        return ()
    try:
        data = yaml.safe_load(profile)
    except yaml.YAMLError:
        return ()
    credentials = data.get("credentials") if isinstance(data, dict) else None
    if not isinstance(credentials, list):
        return ()
    required_material = {"client_id", "client_secret", "refresh_token"}
    for credential in credentials:
        if not isinstance(credential, dict):
            continue
        refresh = credential.get("refresh")
        if not isinstance(refresh, dict) or refresh.get("strategy") != "oauth2_refresh_token":
            continue
        material = refresh.get("material")
        names = (
            {entry.get("name") for entry in material if isinstance(entry, dict) and isinstance(entry.get("name"), str)}
            if isinstance(material, list)
            else set()
        )
        if not required_material <= names:
            continue
        env_vars = credential.get("env_vars")
        if isinstance(env_vars, list) and env_vars and isinstance(env_vars[0], str):
            return (env_vars[0],)
    return ()


def provider_identity_from_adc_profile(provider_type: str, profile: str | None) -> ProviderIdentity:
    """Identity for a provider created from gcloud ADC with ``profile``."""
    return provider_identity_from_profile(provider_type, adc_credential_keys(profile), profile)


def _provider_identity_from_arguments(provider_type: str, credential: str) -> ProviderIdentity:
    """Best-effort identity for direct callers that did not pass one.

    Only the credential reference is available from the create argument. ADC
    providers have no credential argument, so callers creating one must pass
    an explicit identity or reuse will fail closed.
    """
    credential_keys: tuple[str, ...] = ()
    if credential:
        key = credential.split("=", 1)[0].strip()
        if key:
            credential_keys = (key,)
    return ProviderIdentity(provider_type=provider_type, credential_keys=credential_keys)


def _string_list(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return value


def _provider_list_entries(gateway: str | None) -> list[dict]:
    """Read the gateway's providers as structured JSON (keys only, no values)."""
    entries: list[dict] = []
    page_token = ""
    for _ in range(100):
        cmd = ["openshell", "provider", "list", "--output", "json", "--page-size", "100"]
        if page_token:
            cmd += ["--page-token", page_token]
        result = _run(cmd, check=False, capture=True, env=_cli_env(gateway))
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            message = "provider list failed while verifying an existing provider"
            if details:
                message = f"{message}: {details}"
            raise SandboxError(message)
        try:
            payload = json.loads(result.stdout)
        except (TypeError, ValueError) as exc:
            raise SandboxError("provider list returned invalid JSON while verifying an existing provider") from exc
        providers = payload.get("providers") if isinstance(payload, dict) else None
        if not isinstance(providers, list):
            raise SandboxError("provider list returned an unexpected payload while verifying an existing provider")
        entries.extend(item for item in providers if isinstance(item, dict))
        next_token = payload.get("next_page_token") if isinstance(payload, dict) else None
        if not isinstance(next_token, str) or not next_token:
            return entries
        page_token = next_token
    raise SandboxError("provider list pagination did not terminate while verifying an existing provider")


def _lookup_existing_provider(name: str, gateway: str | None) -> dict | None:
    matches = [entry for entry in _provider_list_entries(gateway) if entry.get("name") == name]
    if len(matches) > 1:
        raise SandboxError(f"multiple gateway providers are named '{name}'")
    return matches[0] if matches else None


def _provider_reuse_failure(name: str, reason: str) -> SandboxError:
    return SandboxError(
        f"gateway provider '{name}' already exists but sandboxctl could not verify that it "
        f"matches this request: {reason}. Refusing to reuse it because a running sandbox may "
        "be pinning an old endpoint or credential, which would then be attached to the new "
        "sandbox. The requested provider identity was not recorded as trusted. If the "
        "provider is pinned by running sandboxes it was NOT deleted; when its live identity "
        "actually matches, record it as trusted with 'sandboxctl setup --adopt-providers'. "
        "Otherwise remove the sandbox using this provider, delete it with "
        f"'openshell provider delete {name}' (and recreate that sandbox), then retry."
    )


class ProviderAdoption(Protocol):
    """Read/write seam for local trusted-identity records (#357 adoption).

    A provider created before the versioned identity-label scheme carries no
    gateway label, so label-based verification fails closed. Adoption verifies
    the provider's *live* identity instead and records the verified digest
    locally as evidence. Implemented by :mod:`sandboxctl.provider_adoption`;
    openshell only depends on this protocol to avoid a config-layer import.

    The record never *replaces* live verification: unlike the gateway label
    (written by the gateway itself), a local file cannot prove the provider
    still matches, so every verification re-reads the live gateway state and
    the record is (re-)written only after that check passes.
    """

    def trusted_digest(self, name: str) -> str | None:
        """Return the locally recorded (adopted) identity digest, or None."""
        ...

    def record(self, name: str, digest: str) -> None:
        """Record a live-verified identity digest for a provider."""
        ...


def _identity_field_problems(existing: dict, expected: ProviderIdentity) -> list[str]:
    """Compare the live provider fields the gateway exposes (no secrets)."""
    problems: list[str] = []

    existing_type = existing.get("type")
    if existing_type != expected.provider_type:
        problems.append(f"provider type is {existing_type!r}, requested {expected.provider_type!r}")

    existing_credentials = _string_list(existing.get("credential_keys"))
    if existing_credentials is None:
        problems.append("credential references are unavailable")
    elif frozenset(existing_credentials) != frozenset(expected.credential_keys):
        problems.append(
            f"credential references {sorted(set(existing_credentials))} do not match requested "
            f"{sorted(set(expected.credential_keys))}"
        )

    existing_config = _string_list(existing.get("config_keys", []))
    if existing_config is None:
        problems.append("config keys are unavailable")
    elif frozenset(existing_config) != frozenset(expected.config_keys):
        problems.append(
            f"config keys {sorted(set(existing_config))} do not match requested {sorted(set(expected.config_keys))}"
        )
    return problems


def _live_endpoint_identity_problems(expected: ProviderIdentity, *, gateway: str | None) -> list[str]:
    """Compare the desired endpoints against the gateway's live provider profile.

    The provider object does not expose endpoints, but the profile it was
    created from does: the gateway derives an attached sandbox's egress from
    that profile. Exporting it and comparing endpoint identities proves the
    *new* sandbox would get exactly the requested endpoints — the same
    property the recorded identity label asserts.

    A request that asserts no endpoints (a provider created from an upstream
    profile sandboxctl does not manage, e.g. ``anthropic-direct``) has nothing
    to compare: field identity (type/credential/config references, already
    checked live) is the strongest evidence available for it.
    """
    if not expected.endpoints:
        return []
    if not expected.provider_type:
        return ["the provider profile id is unavailable, so endpoints cannot be verified"]
    export_cmd = ["openshell", "provider", "profile", "export", "--global", "--output", "yaml", expected.provider_type]
    result = _run(export_cmd, check=False, capture=True, env=_cli_env(gateway))
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        reason = f"the live provider profile '{expected.provider_type}' could not be read"
        if details:
            reason = f"{reason}: {details}"
        return [reason]
    live = provider_identity_from_profile(expected.provider_type, (), result.stdout)
    if set(live.endpoints) != set(expected.endpoints):
        return [
            "the live provider profile endpoints "
            f"{sorted(live.endpoints)} do not match the requested {sorted(expected.endpoints)}"
        ]
    return []


def _provider_verification_problems(
    name: str,
    existing: dict,
    expected: ProviderIdentity,
    *,
    gateway: str | None,
    adoption: ProviderAdoption | None,
) -> list[str]:
    """Shared verification core for the raising and reporting entry points.

    A provider carrying an identity label verifies when the label matches the
    request's digest. A provider *without* a label (created before the
    versioned label scheme) can be adopted when the live gateway state proves
    it is the provider this request asks for; the verified digest is recorded
    through ``adoption`` as local evidence. A previously recorded digest never
    short-circuits the live verification — the record is not gateway-written
    state, so trusting it without re-reading the gateway would be weaker than
    label trust. Adoption never deletes or replaces anything.
    """
    problems = _identity_field_problems(existing, expected)
    labels = existing.get("labels")
    recorded = labels.get(_PROVIDER_IDENTITY_LABEL) if isinstance(labels, dict) else None
    if isinstance(recorded, str) and recorded:
        if recorded != expected.digest():
            problems.append("the attached endpoint/credential identity differs from the request")
    elif adoption is not None:
        # Pre-2.x provider without a gateway label (#357): field problems
        # already disqualify adoption, so the live endpoint read only runs
        # when everything else matches.
        if not problems:
            problems.extend(_live_endpoint_identity_problems(expected, gateway=gateway))
        if not problems:
            adoption.record(name, expected.digest())
    else:
        problems.append("no sandboxctl identity label is attached to the provider")
    return problems


def verify_provider_identity(
    name: str,
    identity: ProviderIdentity,
    *,
    gateway: str | None = None,
    adoption: ProviderAdoption | None = None,
) -> tuple[bool, list[str]]:
    """Verify an existing provider against ``identity`` without mutating anything.

    Returns ``(verified, problems)``. See
    :func:`_provider_verification_problems` for the verification rules;
    adoption re-verifies the live gateway state every time and only records
    the digest afterwards.
    """
    try:
        existing = _lookup_existing_provider(name, gateway)
    except SandboxError as exc:
        raise _provider_reuse_failure(name, f"the existing provider could not be inspected ({exc})") from exc
    if existing is None:
        return False, ["the provider does not exist on the gateway"]

    problems = _provider_verification_problems(name, existing, identity, gateway=gateway, adoption=adoption)
    return (not problems), problems


def _assert_provider_identity(
    name: str,
    existing: dict,
    expected: ProviderIdentity,
    *,
    gateway: str | None = None,
    adoption: ProviderAdoption | None = None,
) -> None:
    problems = _provider_verification_problems(name, existing, expected, gateway=gateway, adoption=adoption)
    if problems:
        raise _provider_reuse_failure(name, "; ".join(problems))


_ATTACHED_SANDBOXES_RE = re.compile(r"attached to sandbox\(es\):\s*(.+)", re.IGNORECASE)


def _parse_attached_sandboxes(details: str) -> list[str]:
    """Extract sandbox names from a gateway delete refusal (#357)."""
    match = _ATTACHED_SANDBOXES_RE.search(details)
    if match is None:
        return []
    return [name.strip() for name in match.group(1).split(",") if name.strip()]


def _json_pages(
    cmd: list[str],
    *,
    collection_key: str,
    action: str,
    gateway: str | None,
    strict_pages: bool = False,
) -> list[dict]:
    """Read every page of a paginated ``--output json`` OpenShell listing.

    Mirrors :func:`_provider_list_entries`: unexpected-but-valid payloads
    (missing collection key, non-list collection, non-object entries) raise
    rather than silently reading as empty — the callers use these listings to
    decide whether a provider may be deleted, so an unreadable answer must
    not look like "nothing attached". The expected shapes are captured as
    fixtures in ``tests/data/openshell/`` (doc-derived from the OpenShell
    CLI's ``print_paginated_output_collection`` contract).

    ``strict_pages`` additionally requires ``next_page_token`` to be a string
    on every page (including the terminal ``""``). The lenient default keeps
    the historical provider-attachment tolerance; inventory callers that use
    absence as evidence opt in so a malformed page cannot look complete.
    """
    entries: list[dict] = []
    page_token = ""
    for _ in range(100):
        page_cmd = [*cmd, "--page-size", "100"]
        if page_token:
            page_cmd += ["--page-token", page_token]
        try:
            result = _run(page_cmd, check=False, capture=True, env=_cli_env(gateway), timeout=30)
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"{action} timed out while checking provider attachment") from exc
        except UnicodeDecodeError as exc:
            raise SandboxError(f"{action} returned output that is not valid UTF-8") from exc
        except FileNotFoundError as exc:
            raise SandboxError("openshell executable not found") from exc
        except OSError as exc:
            raise SandboxError(f"{action} could not start: {exc}") from exc
        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            message = f"{action} failed while checking provider attachment"
            if details:
                message = f"{message}: {details}"
            raise SandboxError(message)
        try:
            payload = json.loads(result.stdout)
        except (TypeError, ValueError) as exc:
            raise SandboxError(f"{action} returned invalid JSON while checking provider attachment") from exc
        if not isinstance(payload, dict):
            raise SandboxError(f"{action} returned an unexpected payload while checking provider attachment")
        collection = payload.get(collection_key)
        if not isinstance(collection, list) or any(not isinstance(entry, dict) for entry in collection):
            raise SandboxError(f"{action} returned an unexpected payload while checking provider attachment")
        entries.extend(collection)
        next_token = payload.get("next_page_token")
        if strict_pages:
            if not isinstance(next_token, str):
                raise SandboxError(
                    f"{action} returned a missing or non-string page token ({type(next_token).__name__}) "
                    "while reading the sandbox inventory"
                )
            if next_token == "":
                return entries
            page_token = next_token
            continue
        if next_token is None or next_token == "":
            return entries
        if not isinstance(next_token, str):
            raise SandboxError(
                f"{action} returned a non-string page token ({type(next_token).__name__}) "
                "while checking provider attachment"
            )
        page_token = next_token
    raise SandboxError(f"{action} pagination did not terminate while checking provider attachment")


def _sandbox_names(gateway: str | None, *, all_workspaces: bool = False) -> list[str]:
    """Names of all sandboxes on the gateway (paginated, strictly validated).

    ``all_workspaces`` asks the CLI for every workspace on the endpoint. The
    generated ``~/.config/openshell/ssh_config`` is shared across workspaces,
    so callers that reason about host-wide absence (attribution) must request
    it; provider-attachment callers keep the historical workspace scoping.
    """
    cmd = ["openshell", "sandbox", "list", "--output", "json"]
    if all_workspaces:
        cmd.append("--all-workspaces")
    entries = _json_pages(
        cmd,
        collection_key="sandboxes",
        action="sandbox list",
        gateway=gateway,
        strict_pages=all_workspaces,
    )
    names: list[str] = []
    for entry in entries:
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise SandboxError("sandbox list returned an entry without a name while checking provider attachment")
        names.append(name)
    return names


def sandbox_names(gateway: str | None = None, *, all_workspaces: bool = False) -> list[str]:
    """Names of all sandboxes on a gateway (strict, paginated).

    Public wrapper over the provider-attachment listing so SSH migration can
    build the live-name union without a second parser. ``all_workspaces``
    makes the listing cover every workspace on the endpoint (fail closed when
    an older CLI rejects the flag: the resulting :class:`SandboxError` must
    prevent attribution).
    """
    return _sandbox_names(gateway, all_workspaces=all_workspaces)


def _sandbox_attached_providers(sandbox_name: str, *, gateway: str | None) -> list[dict]:
    return _json_pages(
        ["openshell", "sandbox", "provider", "list", sandbox_name, "--output", "json"],
        collection_key="providers",
        action=f"provider list for sandbox '{sandbox_name}'",
        gateway=gateway,
    )


def provider_attached_sandboxes(name: str, *, gateway: str | None = None) -> list[str]:
    """Return the names of sandboxes that have ``name`` attached.

    Uses the gateway's own read APIs (sandbox list plus per-sandbox provider
    list, both paginated); nothing is mutated. A provider attached to any
    sandbox must never be deleted or replaced (#357): the pinning sandboxes'
    egress rules and credentials were baked in at their creation.
    """
    attached: list[str] = []
    for sandbox_name in _sandbox_names(gateway):
        entries = _sandbox_attached_providers(sandbox_name, gateway=gateway)
        if any(entry.get("name") == name for entry in entries):
            attached.append(sandbox_name)
    return attached


def _delete_provider_verified(name: str, *, gateway: str | None = None) -> None:
    """Delete a provider and prove it is gone.

    An unpinned provider can be replaced, but only if the deletion actually
    happened. A gateway that refuses the delete (for example because a running
    sandbox pins the provider) must fail closed rather than let callers create a
    sandbox against an object whose identity they could not change. A refusal
    that names attached sandboxes raises :class:`ProviderPinnedError` so the
    caller takes the non-destructive path instead (#357).
    """
    env = _cli_env(gateway)
    result = _run(["openshell", "provider", "delete", name], check=False, capture=True, env=env)
    try:
        remaining = _lookup_existing_provider(name, gateway)
    except SandboxError as exc:
        raise _provider_reuse_failure(name, f"replacement deletion could not be verified ({exc})") from exc
    if remaining is not None:
        # Scan both streams: the gateway's failure precondition may land on
        # either, and details from only one would miss the pinning sandboxes.
        details = f"{result.stdout}\n{result.stderr}".strip()
        sandboxes = _parse_attached_sandboxes(details)
        if sandboxes:
            raise ProviderPinnedError(
                name,
                sandboxes,
                "The gateway refused to delete it because those sandboxes pin it.",
            )
        reason = "the existing provider is pinned or the gateway refused to delete it"
        if details:
            reason = f"{reason}: {details}"
        raise _provider_reuse_failure(name, reason)


def verify_provider_reuse(
    name: str,
    identity: ProviderIdentity | None,
    *,
    gateway: str | None = None,
    replace_unpinned: bool = True,
    adoption: ProviderAdoption | None = None,
) -> bool:
    """Verify a provider matches ``identity`` before shared state changes.

    Returns ``False`` when no provider exists (or an unpinned, mismatched
    provider was verified deleted so the caller can recreate it), and ``True``
    when an existing provider's type, credential/config references, endpoints,
    and identity label all match — or when a pre-label provider is adopted
    after its live identity verifies against the request (#357).

    When ``replace_unpinned`` is true (the default), a mismatched provider
    that is not attached to any sandbox is deleted first and its absence is
    verified. That makes a normal endpoint edit or an upgrade of a provider
    created before identity labels existed work without manual
    ``openshell provider delete``. A provider attached to any sandbox is never
    deleted: attachment is checked up front, and a delete the gateway refused
    because of attachment raises :class:`ProviderPinnedError` instead of
    blocking every create on the gateway (#357). Callers must run this before
    writing or importing the provider profile: a failed replacement must
    leave the running sandbox's profile untouched.
    """
    if identity is None:
        return False
    try:
        existing = _lookup_existing_provider(name, gateway)
    except SandboxError as exc:
        raise _provider_reuse_failure(name, f"the existing provider could not be inspected ({exc})") from exc
    if existing is None:
        return False
    try:
        _assert_provider_identity(name, existing, identity, gateway=gateway, adoption=adoption)
    except AdoptionRecordError:
        # Damaged local trust state is not a verification failure: the live
        # checks may already have passed, so the provider must not be treated
        # as mismatched (and replaced) — surface the store error instead.
        raise
    except SandboxError as exc:
        if not replace_unpinned:
            raise
        # #357: never attempt to delete a provider a running sandbox pins.
        # Attachment is checked before the delete; when the check itself
        # fails, the gateway's own refusal is parsed in the delete path and
        # still surfaces as ProviderPinnedError.
        try:
            attached = provider_attached_sandboxes(name, gateway=gateway)
        except SandboxError:
            attached = None
        if attached:
            raise ProviderPinnedError(
                name,
                attached,
                f"Its identity could not be verified against this request ({exc}).",
            ) from exc
        try:
            _delete_provider_verified(name, gateway=gateway)
        except ProviderPinnedError:
            raise
        except SandboxError:
            if attached is None:
                # The attachment pre-check failed and the delete was refused:
                # the refusal may name an attachment the pre-check could not
                # see. Re-check so a pinned provider reports the
                # non-destructive path instead of a generic failure.
                try:
                    rechecked = provider_attached_sandboxes(name, gateway=gateway)
                except SandboxError:
                    rechecked = []
                if rechecked:
                    raise ProviderPinnedError(
                        name,
                        rechecked,
                        f"Its identity could not be verified against this request ({exc}).",
                    ) from exc
            raise
        return False
    return True


def provider_update_credential(
    name: str,
    credential: str,
    *,
    gateway: str | None = None,
) -> None:
    """Replace a pinned provider's credential with the current secret value.

    A pinned provider cannot be deleted/recreated, so a same-reference
    credential rotation would otherwise keep the old (possibly revoked) token
    attached. Updating in place is the only safe way to apply the rotated
    value. Failure is fatal: the caller must not create a sandbox that would
    receive the stale credential.
    """
    result = _run(
        ["openshell", "provider", "update", name, "--credential", credential],
        check=False,
        capture=True,
        env=_cli_env(gateway),
    )
    if result.returncode == 0:
        return
    details = (result.stderr or result.stdout).strip()
    message = f"provider '{name}' credential could not be updated after rotation; refusing to reuse the old credential"
    if details:
        message = f"{message}: {details}"
    message = (
        f"{message}. Remove the sandbox pinning this provider, delete and recreate the provider "
        f"with 'openshell provider delete {name}', then retry."
    )
    raise SandboxError(message)


# Names of the local indirection variables; values are assigned only in the
# child process environment so they never transit argv or logs.
_GCLOUD_ADC_CLIENT_SECRET_ENV = "_SANDBOXCTL_GCLOUD_ADC_CLIENT_SECRET"  # noqa: S105
_GCLOUD_ADC_REFRESH_TOKEN_ENV = "_SANDBOXCTL_GCLOUD_ADC_REFRESH_TOKEN"  # noqa: S105


def _gcloud_adc_path() -> Path:
    """Locate gcloud ADC exactly where OpenShell's ``--from-gcloud-adc`` does."""
    env_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if env_path:
        return Path(env_path)
    config_dir = os.environ.get("CLOUDSDK_CONFIG", "")
    if config_dir:
        return Path(config_dir) / "application_default_credentials.json"
    home = os.environ.get("HOME", "")
    if not home:
        raise SandboxError("HOME is not set; cannot locate gcloud Application Default Credentials")
    return Path(home) / ".config" / "gcloud" / "application_default_credentials.json"


def _read_gcloud_adc() -> tuple[str, str, str]:
    """Read current authorized-user ADC refresh material.

    Returns ``(client_id, client_secret, refresh_token)``. Values are never
    logged or placed on a command line: the refresh helper passes the secrets
    through the CLI's ``--secret-material-env`` indirection.
    """
    path = _gcloud_adc_path()
    try:
        content = path.read_text()
    except OSError as exc:
        raise SandboxError(
            f"cannot read gcloud Application Default Credentials at {path}: {exc}. "
            "Run 'gcloud auth application-default login', then retry."
        ) from exc
    try:
        payload = json.loads(content)
    except ValueError as exc:
        raise SandboxError(
            f"cannot parse gcloud Application Default Credentials at {path}: {exc}. "
            "Run 'gcloud auth application-default login', then retry."
        ) from exc
    if not isinstance(payload, dict):
        raise SandboxError(
            f"gcloud Application Default Credentials at {path} are not a JSON object. "
            "Run 'gcloud auth application-default login', then retry."
        )
    credential_type = payload.get("type")
    if credential_type == "service_account":
        raise SandboxError(
            "gcloud Application Default Credentials are a service account key, not user credentials; "
            "sandboxctl cannot rotate the pinned Vertex provider from them. Reauthorize user ADC with "
            "'gcloud auth application-default login', or remove the sandbox pinning the provider and "
            "recreate it with a service-account credential."
        )
    if credential_type != "authorized_user":
        raise SandboxError(
            f"gcloud Application Default Credentials have unsupported type {credential_type!r} "
            "(expected 'authorized_user'). Run 'gcloud auth application-default login', then retry."
        )
    material: list[str] = []
    for key in ("client_id", "client_secret", "refresh_token"):
        value = payload.get(key)
        if not isinstance(value, str) or not value.strip():
            raise SandboxError(
                f"gcloud Application Default Credentials at {path} are missing {key}. "
                "Run 'gcloud auth application-default login', then retry."
            )
        material.append(value)
    return material[0], material[1], material[2]


def provider_refresh_adc(
    name: str,
    credential_key: str,
    *,
    gateway: str | None = None,
) -> None:
    """Rotate a pinned ADC provider to the current gcloud refresh material.

    A pinned provider cannot be deleted/recreated, so reusing it after
    ``gcloud auth application-default login`` would keep the old account (and
    a possibly revoked refresh token). Reconfigure the OAuth refresh material
    from the current ADC, then mint a fresh access token. Any failure is fatal:
    the caller must never reuse unverified ADC.
    """
    client_id, client_secret, refresh_token = _read_gcloud_adc()
    base_env = _cli_env(gateway)
    secret_env = dict(base_env) if base_env is not None else dict(os.environ)
    secret_env[_GCLOUD_ADC_CLIENT_SECRET_ENV] = client_secret
    secret_env[_GCLOUD_ADC_REFRESH_TOKEN_ENV] = refresh_token
    configure_cmd = [
        "openshell",
        "provider",
        "refresh",
        "configure",
        name,
        "--credential-key",
        credential_key,
        # OpenShell's CLI ValueEnum is kebab-case even though the provider
        # profile YAML strategy is snake_case. Passing the YAML spelling here
        # is rejected by clap before the refresh is configured.
        "--strategy",
        "oauth2-refresh-token",
        "--material",
        f"client_id={client_id}",
        "--secret-material-env",
        f"client_secret={_GCLOUD_ADC_CLIENT_SECRET_ENV}",
        "--secret-material-env",
        f"refresh_token={_GCLOUD_ADC_REFRESH_TOKEN_ENV}",
    ]
    configured = _run(configure_cmd, check=False, capture=True, env=secret_env)
    if configured.returncode != 0:
        raise SandboxError(
            f"provider '{name}' is pinned and its gcloud ADC refresh material could not be updated "
            "after reauthorization; refusing to reuse a possibly revoked refresh token. "
            "Run 'gcloud auth application-default login', then retry. If the gateway still cannot "
            f"update it, remove the sandbox pinning it, delete it with 'openshell provider delete {name}', "
            "and retry."
        )
    rotated = _run(
        ["openshell", "provider", "refresh", "rotate", name, "--credential-key", credential_key],
        check=False,
        capture=True,
        env=base_env,
    )
    if rotated.returncode != 0:
        raise SandboxError(
            f"provider '{name}' is pinned and its ADC access token could not be re-minted "
            "after reauthorization; refusing to reuse the previous token. "
            "Run 'gcloud auth application-default login', then retry. If the gateway still cannot "
            f"update it, remove the sandbox pinning it, delete it with 'openshell provider delete {name}', "
            "and retry."
        )


def provider_create(
    name: str,
    provider_type: str,
    credential: str = "",
    *,
    from_gcloud_adc: bool = False,
    gateway: str | None = None,
    identity: ProviderIdentity | None = None,
    adoption: ProviderAdoption | None = None,
) -> None:
    env = _cli_env(gateway)
    expected = identity or _provider_identity_from_arguments(provider_type, credential)
    # Delete first so stale credentials are never inherited (upsert semantics).
    # No-op when the provider does not exist (check=False). A provider
    # attached to running sandboxes is never deleted by this: the gateway
    # refuses the delete (failed_precondition), and the create below then
    # verifies the existing object instead of replacing it.
    _run(["openshell", "provider", "delete", name], check=False, capture=True, env=env)
    cmd = ["openshell", "provider", "create", "--name", name, "--type", provider_type]
    cmd += ["--from-gcloud-adc"] if from_gcloud_adc else ["--credential", credential]
    # Record the request's non-secret identity on the provider. If a running
    # sandbox pins the old provider, the create reports "already exists"; that
    # is only a benign reuse when the existing object carries the same label
    # and the same type/credential/config fields. Otherwise fail closed.
    cmd += ["--label", f"{_PROVIDER_IDENTITY_LABEL}={expected.digest()}"]
    result = _run(cmd, check=False, capture=True, env=env)
    if result.returncode != 0:
        combined = f"{result.stdout}\n{result.stderr}"
        if "already exists" in combined:
            try:
                existing = _lookup_existing_provider(name, gateway)
            except SandboxError as exc:
                raise _provider_reuse_failure(name, f"the existing provider could not be inspected ({exc})") from exc
            if existing is None:
                raise _provider_reuse_failure(name, "the gateway did not return the existing provider")
            _assert_provider_identity(name, existing, expected, gateway=gateway, adoption=adoption)
            # The identity only records references, never secret values. A
            # same-reference rotation would otherwise silently stay pinned to
            # the revoked value. Push the current value while the same
            # reference is still valid; never reuse an unverified credential.
            if from_gcloud_adc:
                # Reusing a pinned ADC provider without rotating its refresh
                # material keeps the old account after a gcloud reauthorization.
                # Fail closed rather than reuse an access/refresh token we
                # cannot prove is current.
                if len(expected.credential_keys) != 1:
                    raise _provider_reuse_failure(
                        name,
                        "the ADC credential reference could not be determined, so the current "
                        "gcloud refresh material cannot be rotated",
                    )
                provider_refresh_adc(name, expected.credential_keys[0], gateway=gateway)
            elif credential:
                provider_update_credential(name, credential, gateway=gateway)
            return
        details = combined.strip()
        message = f"provider create failed for '{name}'"
        if details:
            message = f"{message}: {details}"
        raise SandboxError(message)


def provider_delete(name: str, *, gateway: str | None = None) -> None:
    _run(
        ["openshell", "provider", "delete", name],
        check=False,
        capture=True,
        env=_cli_env(gateway),
    )


def provider_profile_import(path: Path, profile_id: str, *, gateway: str | None = None) -> None:
    """Import or update a sandboxctl-managed platform provider profile."""
    env = _cli_env(gateway)
    import_cmd = ["openshell", "provider", "profile", "import", "-f", str(path), "--global"]
    result = _run(import_cmd, check=False, capture=True, env=env)
    if result.returncode == 0:
        return

    combined = f"{result.stdout}\n{result.stderr}"
    if "already exists" in combined:
        export_cmd = [
            "openshell",
            "provider",
            "profile",
            "export",
            "--global",
            "--output",
            "yaml",
            profile_id,
        ]
        exported = _run(export_cmd, check=False, capture=True, env=env)
        if exported.returncode != 0:
            details = exported.stderr.strip() or exported.stdout.strip()
            message = f"provider profile '{profile_id}' could not be exported for update"
            if details:
                message = f"{message}: {details}"
            raise SandboxError(message)

        version_match = re.search(r"^resource_version:\s*(\d+)\s*$", exported.stdout, re.MULTILINE)
        if version_match is None or int(version_match.group(1)) == 0:
            raise SandboxError(f"provider profile '{profile_id}' export did not include a resource_version")

        profile_text = path.read_text()
        resource_version = f"resource_version: {version_match.group(1)}"
        if re.search(r"^resource_version:\s*\d+\s*$", profile_text, re.MULTILINE):
            profile_text = re.sub(
                r"^resource_version:\s*\d+\s*$",
                resource_version,
                profile_text,
                flags=re.MULTILINE,
            )
        else:
            profile_text = re.sub(r"^(id:.*\n)", rf"\1{resource_version}\n", profile_text, count=1)
        path.write_text(profile_text)

        update_cmd = [
            "openshell",
            "provider",
            "profile",
            "update",
            "--file",
            str(path),
            "--global",
            profile_id,
        ]
        result = _run(update_cmd, check=False, capture=True, env=env)
        if result.returncode == 0:
            return
        combined = f"{result.stdout}\n{result.stderr}"

    details = combined.strip()
    message = f"provider profile '{profile_id}' could not be installed"
    if details:
        message = f"{message}: {details}"
    raise SandboxError(message)


def sandbox_ssh_config(name: str, *, gateway: str | None = None) -> str:
    result = _run(
        ["openshell", "sandbox", "ssh-config", name],
        check=False,
        env=_cli_env(_target_gateway(name, gateway)),
    )
    if result.returncode != 0:
        details = result.stderr.strip() or result.stdout.strip()
        message = f"sandbox ssh-config failed for '{name}' (exit {result.returncode})"
        if details:
            message = f"{message}: {details}"
        raise SandboxError(message)
    return result.stdout


_SSH_BLOCK_START_RE = re.compile(r"^\s*(Host|Match)(?=\s|=|$)", re.IGNORECASE)


def ssh_effective_settings(
    alias: str,
    *,
    config_block: str | None = None,
    timeout: int = 10,
) -> dict[str, str] | None:
    """Return the effective ``ssh -G`` settings for ``alias``, or None.

    ``ssh -G`` makes OpenSSH itself resolve the config (including ``Match``
    evaluation, quoting, and last-value-wins semantics), so callers never have
    to re-implement its parser. When ``config_block`` is supplied, a temporary
    ``-F`` file isolates the snippet from the ambient user config.
    """
    argv = ["ssh", "-G"]
    config_path: str | None = None
    if config_block is not None:
        try:
            with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8", prefix="sandboxctl-ssh-") as handle:
                handle.write(config_block)
                config_path = handle.name
        except OSError:
            return None
        argv.extend(["-F", config_path])
    argv.append(alias)
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    finally:
        if config_path is not None:
            try:
                os.unlink(config_path)
            except OSError:  # pragma: no cover — best-effort temp cleanup
                pass
    if result.returncode != 0:
        return None
    settings: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.strip().partition(" ")
        if not separator:
            continue
        settings[key.lower()] = value.strip()
    return settings


def _snippet_patterns(block: str) -> tuple[str, ...] | None:
    """Host patterns declared by a single-block snippet, dotted aliases first."""
    blocks = _parse_ssh_config_blocks(block.splitlines(keepends=True))
    host_blocks = [candidate for candidate in blocks if candidate.patterns is not None and not candidate.unparsable]
    if len(host_blocks) != 1:
        return None
    patterns = host_blocks[0].patterns or ()
    if not patterns or any("*" in pattern or "?" in pattern for pattern in patterns):
        return None
    return tuple(sorted(patterns, key=lambda pattern: "." not in pattern))


def ssh_snippet_aliases(block: str, name: str | None = None) -> tuple[str, ...] | None:
    """Aliases a gateway snippet declares for ``name``, dotted aliases first.

    Returns None when the snippet is not a single safe Host block. Callers use
    this before writing so an unusable block never replaces a working one.
    """
    if name is None:
        return _snippet_patterns(block)
    aliases = _managed_aliases_from_snippet(block, name)
    if aliases is None:
        return None
    return tuple(sorted(aliases, key=lambda alias: "." not in alias))


#: Effective ``ssh -G`` values that verify the host key. OpenSSH normalizes
#: the boolean spellings and prints ``true`` for ``StrictHostKeyChecking yes``
#: (observed on OpenSSH 9.6), so both the source spellings and the normalized
#: values must be accepted.
_STRICT_HOST_KEY_CHECKING_VALUES = frozenset({"yes", "true", "on", "accept-new"})


def _pins_managed_known_hosts(value: str, declared_path: str | None) -> bool:
    """Whether the snippet's own proxy pin matches the effective SSH store.

    Auto-trust is only meaningful when the proxy itself writes to a per-sandbox
    store OpenShell manages *and* SSH verifies the key against that same store.
    A snippet with no proxy ``--known-hosts`` pin proves neither half: SSH's
    default ``~/.ssh/known_hosts`` is always included, so an effective value
    that merely mentions a managed path (``default store managed store``) says
    nothing about where the proxy writes. Such snippets are never trusted
    automatically.

    When the snippet's ProxyCommand declares its own ``--known-hosts`` path,
    that exact path is the pin: the *single* effective ``UserKnownHostsFile``
    value must equal it (after ``~`` expansion and one surrounding quote pair
    is stripped). Splitting on whitespace would both reject a legitimate path
    containing spaces and accept a default store listed ahead of the managed
    one, so a value with multiple entries never matches.
    """
    if declared_path is None:
        return False
    entry = os.path.expanduser(_unquote_ssh_value(value.strip()))
    rejected = {"none", "/dev/null", "", os.path.expanduser("~/.ssh/known_hosts")}
    target = os.path.expanduser(_unquote_ssh_value(declared_path.strip()))
    if target in rejected:
        return False
    return entry == target


def ssh_snippet_pins_host_key(block: str, name: str | None = None) -> bool:
    """Whether a gateway snippet pins the sandbox identity on first connect.

    A snippet is only safe to trust automatically when its *effective* SSH
    settings ask SSH to verify the host key (``yes``/``true``/``on``/
    ``accept-new``) and its ProxyCommand declares an explicit
    ``--known-hosts``/``--known-hosts-file`` pin that resolves to the single
    effective ``UserKnownHostsFile`` store. ``StrictHostKeyChecking no``,
    ``UserKnownHostsFile /dev/null``, the default ``~/.ssh/known_hosts``, and a
    snippet with no proxy pin all leave the managed store unprovable, which
    would make the "verified" claim meaningless. The check runs ``ssh -G``
    against the snippet so quoted values and last-value-wins directives are
    resolved exactly as SSH resolves them.
    """
    aliases = ssh_snippet_aliases(block, name)
    if not aliases:
        return False
    settings = ssh_effective_settings(aliases[0], config_block=block)
    if settings is None:
        return False
    if settings.get("stricthostkeychecking", "").lower() not in _STRICT_HOST_KEY_CHECKING_VALUES:
        return False
    return _pins_managed_known_hosts(settings.get("userknownhostsfile", ""), _proxy_known_hosts(block))


@dataclass(frozen=True)
class _SshConfigBlock:
    """One Host/Match block in an OpenSSH config file."""

    start: int
    end: int
    patterns: tuple[str, ...] | None
    unparsable: bool = False


# Ownership marker recorded in every block sandboxctl writes. Without it, a
# workspace-scoped alias (``openshell-foo.default``) is indistinguishable from
# the bare alias of a sandbox literally named ``foo.default`` (#R3), so an
# unmarked dotted block can never be assumed to belong to either sandbox (#R4):
# the collision is symmetric, so an unmarked alias is ambiguous in both
# directions and only an ownership marker can resolve it.
_MANAGED_MARKER_RE = re.compile(
    r"^\s*#\s*sandboxctl-managed-sandbox:\s*(?P<name>\S+)\s*$",
    re.IGNORECASE,
)


def _is_sandbox_alias(pattern: str, name: str) -> bool:
    """True when ``pattern`` is shaped like one of this sandbox's aliases."""
    bare = f"openshell-{name}"
    return pattern == bare or (pattern.startswith(f"{bare}.") and len(pattern) > len(bare) + 1)


def _mentions_managed_alias(line: str, aliases: frozenset[str]) -> bool:
    """Best-effort alias mention for an otherwise unparsable Host line.

    Boundaries include ``.`` so an unparsable ``openshell-foo.bar`` line is
    not mistaken for sandbox ``foo``.
    """
    return any(re.search(rf"(?<![\w.-]){re.escape(alias)}(?![\w.-])", line) for alias in aliases)


def _split_host_patterns(line: str, match: re.Match[str]) -> tuple[str, ...] | None:
    """Parse a ``Host`` line value in any syntax OpenSSH accepts.

    Supports ``Host value``, ``Host=value`` and ``Host = value`` (whitespace
    around ``=`` is optional), plus multiple whitespace-separated patterns on
    one line. Returns None when the value is empty or cannot be split so the
    caller can take the safe (file-untouched) path.
    """
    remainder = line[match.end() :].partition("#")[0].strip()
    if remainder.startswith("="):
        remainder = remainder[1:].strip()
    if not remainder:
        return None
    try:
        patterns = tuple(shlex.split(remainder))
    except ValueError:
        return None
    return patterns or None


def _parse_ssh_config_blocks(lines: list[str]) -> list[_SshConfigBlock]:
    """Split a config into Host/Match blocks using OpenSSH block semantics.

    A block starts at a ``Host``/``Match`` keyword and ends before the next
    one. Parsing never mutates anything; callers decide whether a block is
    safe to replace. ``patterns`` is None for ``Match`` blocks and for
    unparsable ``Host`` lines.
    """
    starts: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        match = _SSH_BLOCK_START_RE.match(line)
        if match:
            starts.append((index, match.group(1).lower()))

    blocks: list[_SshConfigBlock] = []
    for position, (start, keyword) in enumerate(starts):
        end = starts[position + 1][0] if position + 1 < len(starts) else len(lines)
        if keyword != "host":
            blocks.append(_SshConfigBlock(start, end, None))
            continue

        line = lines[start]
        match = _SSH_BLOCK_START_RE.match(line)
        if match is None:  # pragma: no cover — start came from the same regex
            blocks.append(_SshConfigBlock(start, end, None, unparsable=True))
            continue
        patterns = _split_host_patterns(line, match)
        blocks.append(_SshConfigBlock(start, end, patterns, unparsable=patterns is None))
    return blocks


def _managed_aliases_from_snippet(new_block: str, name: str) -> frozenset[str] | None:
    """Return the exact aliases the gateway snippet declares, or None if unsafe.

    Only patterns present in the snippet are returned. The workspace-scoped
    shape (``openshell-<name>.<workspace>``) is *not* assumed just because it
    is canonical: that string is also the bare alias of a sandbox named
    ``<name>.<workspace>``, so assuming it could replace another sandbox's
    block (#R3). A snippet that contains global directives, a ``Match`` block,
    an unparsable ``Host`` line, or a pattern for another sandbox is unsafe to
    write and returns None.
    """
    lines = new_block.splitlines(keepends=True)
    blocks = _parse_ssh_config_blocks(lines)
    if not blocks:
        return None
    # More than one Host stanza is not a shape this helper can safely manage:
    # replacing only one of them would leave the other stale and ambiguous.
    if sum(1 for block in blocks if block.patterns is not None) > 1:
        return None
    # Global directives outside any Host block would leak to every host.
    preamble = lines[: blocks[0].start]
    if any(line.strip() and not line.lstrip().startswith("#") for line in preamble):
        return None

    aliases: set[str] = set()
    for block in blocks:
        if block.patterns is None or block.unparsable:
            return None
        for pattern in block.patterns:
            if not _is_sandbox_alias(pattern, name):
                return None
            aliases.add(pattern)
    return frozenset(aliases) if aliases else None


def _block_owner(lines: list[str], block: _SshConfigBlock) -> str | None:
    """The sandbox name recorded by this block's ownership marker, if any."""
    for line in lines[block.start : block.end]:
        match = _MANAGED_MARKER_RE.match(line)
        if match:
            return match.group("name")
    return None


def _mark_managed_block(new_block: str, name: str) -> str:
    """Record explicit block ownership so future updates never have to guess."""
    marker = f"  # sandboxctl-managed-sandbox: {name}\n"
    lines = new_block.splitlines(keepends=True)
    marked: list[str] = []
    inserted = False
    for line in lines:
        marked.append(line)
        match = _SSH_BLOCK_START_RE.match(line)
        if match and match.group(1).lower() == "host":
            marked.append(marker)
            inserted = True
    if not inserted:  # pragma: no cover — snippet validation requires a Host block
        return new_block
    return "".join(marked)


def _warn_ssh_config(message: str) -> None:
    """Warn without touching the config (non-ambiguity safety path)."""
    warnings.warn(message, UserWarning, stacklevel=3)


#: Directives that identify the connection target when no ProxyCommand exists.
_SSH_ROUTE_DIRECTIVES = ("hostname", "port", "user")

#: ProxyCommand options that name the sandbox being proxied.
_PROXY_NAME_SELECTORS = frozenset({"--name", "--sandbox"})

#: ProxyCommand options that select the gateway/workspace/session scope.
_PROXY_SCOPE_SELECTORS = frozenset({"--gateway-name", "--gateway", "--server", "--workspace", "--session"})

#: ProxyCommand options that select what the proxy connects to. Everything
#: else (the binary path, ``--known-hosts``, future pinning flags, ...) is not
#: part of the route and must never make a legitimate migration look like a
#: reroute. OpenShell v0.1.11 also emits ``--server URL`` for direct gateway
#: endpoints, which selects a different target just like ``--gateway``.
_PROXY_ROUTE_SELECTORS = _PROXY_NAME_SELECTORS | _PROXY_SCOPE_SELECTORS

#: ProxyCommand options that name the managed known-hosts store.
_PROXY_KNOWN_HOSTS_OPTIONS = frozenset({"--known-hosts", "--known-hosts-file"})


def _unquote_ssh_value(value: str) -> str:
    """Strip one matching pair of surrounding quotes from a directive value."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return value[1:-1]
    return value


def _ssh_block_directives(block: str) -> dict[str, str] | None:
    """Effective directives of one Host block, keyed lowercased.

    OpenSSH resolves repeated directives first-value-wins, so the dict keeps
    the first occurrence. A key repeated with two *different* values makes the
    block uncomparable (None): text-level re-parsing could pick a different
    route than SSH or the proxy actually uses, so callers must fail closed.
    The ``Host``/``Match`` line itself is not a directive.
    """
    directives: dict[str, str] = {}
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"(?P<key>[\w-]+)\s*(?:=\s*|\s+)(?P<value>.*)", stripped)
        if match is None:
            continue
        key = match.group("key").lower()
        value = match.group("value").strip()
        if not value or key in {"host", "match"}:
            continue
        value = _unquote_ssh_value(value)
        if key in directives:
            if directives[key] != value:
                return None
            continue
        directives[key] = value
    return directives


def _proxy_command_route(value: str) -> dict[str, str] | None:
    """The route selectors of a ProxyCommand, with the binary path dropped.

    OpenShell relocates its binary between installs (``~/.local/bin`` vs a
    Homebrew prefix) and adds unrelated options between releases (v0.1.11
    appends ``--known-hosts`` for the same target), so neither the executable
    path nor pinning flags define the route. Only the selectors that identify
    the target do. Handles ``--opt value`` and ``--opt=value``.

    The command must be an OpenShell ``ssh-proxy`` invocation: the executable
    basename must be exactly ``openshell`` (an unrelated ``not-openshell``
    executable is uncomparable) and the next token must be ``ssh-proxy``. Any
    option other than a known route selector or pinning flag makes the command
    uncomparable (None), because it could select a target this parser does not
    understand.

    A complete target needs at least one name selector (``--name``/
    ``--sandbox``) *and* at least one scope selector (``--gateway-name``/
    ``--gateway``/``--server``/``--workspace``/``--session``); a command with
    only one half is uncomparable. A selector repeated with a different value
    (``--gateway-name a --gateway-name b``) is also uncomparable: last-wins
    could compare a route the proxy does not use.
    """
    try:
        argv = shlex.split(value)
    except ValueError:
        return None
    if len(argv) < 2:
        return None
    if os.path.basename(argv[0]).lower() != "openshell" or argv[1] != "ssh-proxy":
        return None
    selectors: dict[str, str] = {}
    index = 2
    while index < len(argv):
        token = argv[index]
        key, has_equals, inline_value = token.partition("=")
        if key in _PROXY_ROUTE_SELECTORS:
            if has_equals:
                if not inline_value:
                    return None
                option_value = inline_value
                index += 1
            else:
                if index + 1 >= len(argv):
                    return None
                option_value = argv[index + 1]
                index += 2
            if selectors.get(key, option_value) != option_value:
                return None
            selectors[key] = option_value
            continue
        if key in _PROXY_KNOWN_HOSTS_OPTIONS:
            # Pinning flags may name the managed store but never the route.
            if has_equals:
                index += 1
                continue
            if index + 1 >= len(argv):
                return None
            index += 2
            continue
        # Unknown option or positional token: fail closed rather than silently
        # dropping part of the target.
        return None
    if not _PROXY_NAME_SELECTORS & selectors.keys():
        return None
    if not _PROXY_SCOPE_SELECTORS & selectors.keys():
        return None
    return selectors


def _is_openshell_ssh_proxy(value: str) -> bool:
    """Whether ``value`` is an OpenShell ``ssh-proxy`` command."""
    try:
        argv = shlex.split(value)
    except ValueError:
        return False
    return len(argv) >= 2 and os.path.basename(argv[0]).lower() == "openshell" and argv[1] == "ssh-proxy"


def _proxy_known_hosts(block: str) -> str | None:
    """The known-hosts store a snippet's ProxyCommand declares, if any.

    OpenShell v0.1.11 passes ``--known-hosts <path>`` to ``ssh-proxy`` so the
    proxy writes the sandbox key where SSH's effective ``UserKnownHostsFile``
    can verify it. Returns None when the block has no ProxyCommand or the
    proxy declares no such option.
    """
    directives = _ssh_block_directives(block)
    if directives is None:
        return None
    value = directives.get("proxycommand")
    if value is None:
        return None
    # Only a recognized OpenShell ssh-proxy executable can declare the managed
    # pin; an unrelated wrapper must not be able to satisfy the trust check.
    # A pin may be declared on a session-scoped command that lacks the full
    # name+scope route, so this checks the executable/subcommand only.
    if not _is_openshell_ssh_proxy(value):
        return None
    try:
        argv = shlex.split(value)
    except ValueError:
        return None
    for index, token in enumerate(argv):
        key, has_equals, inline_value = token.partition("=")
        if key not in _PROXY_KNOWN_HOSTS_OPTIONS:
            continue
        if has_equals:
            return inline_value or None
        if index + 1 >= len(argv):
            return None
        return argv[index + 1]
    return None


def _ssh_route_conflict(existing_block: str, new_block: str) -> str | None:
    """Why replacing ``existing_block`` with ``new_block`` would reroute it.

    An alias name is not a gateway target: ``openshell-job.default`` can be
    served by snippets fetched from different gateways, so the exact alias
    must not silently switch routes. When both blocks declare a ProxyCommand,
    their route selectors must match (the binary path and pinning options are
    not route). A proxy/direct transition is never replaceable. When neither
    block declares a ProxyCommand, HostName/Port/User must all be present on
    both sides and agree. Anything uncomparable fails closed with a reason.
    """
    existing = _ssh_block_directives(existing_block)
    new = _ssh_block_directives(new_block)
    if existing is None or new is None:
        return "the existing and new Host blocks cannot be compared"
    existing_proxy = existing.get("proxycommand")
    new_proxy = new.get("proxycommand")
    if existing_proxy is not None or new_proxy is not None:
        if existing_proxy is None or new_proxy is None:
            return "one block uses a ProxyCommand and the other connects directly (proxy/direct transition)"
        existing_route = _proxy_command_route(existing_proxy)
        new_route = _proxy_command_route(new_proxy)
        if existing_route is None or new_route is None:
            return "the existing and new ProxyCommand routes cannot be compared"
        if existing_route != new_route:
            return f"ProxyCommand route differs ({_format_route(existing_route)} vs {_format_route(new_route)})"
        return None
    for directive in _SSH_ROUTE_DIRECTIVES:
        existing_value = existing.get(directive)
        new_value = new.get(directive)
        if existing_value is None or new_value is None:
            return f"{directive.capitalize()} is missing from one of the blocks and cannot be compared"
        if existing_value != new_value:
            return f"{directive.capitalize()} differs ({existing_value} vs {new_value})"
    return None


def _format_route(route: dict[str, str]) -> str:
    """Render route selectors deterministically for a refusal message."""
    return " ".join(f"{key}={value}" for key, value in sorted(route.items()))


@dataclass(frozen=True)
class _SshConfigUpdatePlan:
    """Read-only classification of existing managed blocks for one sandbox."""

    managed: tuple[_SshConfigBlock, ...] = ()
    ambiguity: str | None = None
    refusal: str | None = None


def _alias_candidates(pattern: str) -> set[str] | None:
    """Sandbox names a single ``Host`` pattern could belong to, or None if unsafe.

    A bare ``openshell-<name>`` names exactly one sandbox. A dotted
    ``openshell-<name>.<...>`` may be the workspace-scoped alias of the
    *longest* prefix before the final dot, or the bare alias of the literal
    dotted name: ``openshell-foo.bar.default`` belongs to ``foo.bar`` or to a
    sandbox literally named ``foo.bar.default``, never to ``foo``. Wildcards,
    non-OpenShell hosts, and an empty suffix are not attributable.
    """
    if "*" in pattern or "?" in pattern:
        return None
    if not pattern.startswith("openshell-"):
        return None
    suffix = pattern.removeprefix("openshell-")
    if not suffix:
        return None
    candidates = {suffix}
    if "." in suffix:
        candidates.add(suffix.rsplit(".", 1)[0])
    return candidates


def _unattributable_alias(
    pattern: str,
    name: str,
    live_names: frozenset[str] | None,
) -> bool:
    """Whether an unmarked matched alias still needs an ownership marker.

    A dotted ``openshell-<a>.<b>`` can be sandbox ``<a>``'s workspace alias or
    the bare alias of a sandbox literally named ``<a>.<b>``. The live sandbox
    set resolves that collision when the *other* candidate does not exist on
    any gateway (#365); None keeps the historical fail-closed behavior.
    """
    candidates = _alias_candidates(pattern)
    if candidates is None:
        return True
    candidates.discard(name)
    return bool(candidates) and (live_names is None or bool(candidates & live_names))


def _plan_managed_ssh_update(
    lines: list[str],
    name: str,
    managed_aliases: frozenset[str],
    *,
    live_names: frozenset[str] | None = None,
) -> _SshConfigUpdatePlan:
    """Classify existing blocks without writing anything.

    ``ambiguity`` means this sandbox's alias cannot be attributed with
    confidence (using it could connect to another sandbox) and the caller must
    abort. ``refusal`` means the update cannot proceed safely for a different
    reason (an unrelated pattern mixed into the block) and the caller should
    leave the file untouched. ``live_names`` (the union of sandbox names
    across configured gateways) resolves an unmarked dotted alias when its
    colliding ``<name>.<workspace>`` name does not exist; None keeps the
    historical fail-closed behavior.
    """
    managed: list[_SshConfigBlock] = []
    # Scan every block before deciding. A generic refusal (an unrelated
    # pattern mixed into a block) must never hide a later ambiguity: callers
    # treat ambiguity as fatal, but a refusal only warns and leaves the file
    # untouched, after which open/health would still probe the ambiguous alias.
    ambiguity: str | None = None
    refusal: str | None = None
    for block in _parse_ssh_config_blocks(lines):
        if block.patterns is None:
            if block.unparsable and _mentions_managed_alias(lines[block.start], managed_aliases):
                ambiguity = ambiguity or f"unparsable Host line for sandbox '{name}'"
            continue
        owner = _block_owner(lines, block)
        matched = [pattern for pattern in block.patterns if pattern in managed_aliases]
        if owner is not None and owner != name:
            # Explicitly owned by a different sandbox: never touch it. If it
            # claims one of this sandbox's aliases, the request is ambiguous.
            if matched:
                ambiguity = ambiguity or (
                    f"Host block for sandbox '{name}' uses alias(es) already owned by "
                    f"sandbox '{owner}' ({', '.join(matched)})"
                )
            continue
        if owner is not None:
            # Marker proves ownership, including across an alias-shape change.
            # Replace only when every pattern is one this update claims: a
            # marked ``openshell-job.beta`` block is not replaced by a snippet
            # whose aliases are ``openshell-job.default``/bare — the new block
            # is appended instead.
            unrelated = [pattern for pattern in block.patterns if pattern not in managed_aliases]
            if unrelated:
                # A pattern that is not even shaped like this sandbox's alias
                # means the block mixes in another host; replacing it would
                # clobber that host, so refuse to touch the file.
                foreign = [pattern for pattern in unrelated if not _is_sandbox_alias(pattern, name)]
                if foreign:
                    refusal = refusal or (
                        f"Host block for sandbox '{name}' also contains unrelated patterns ({', '.join(foreign)})"
                    )
                continue
            managed.append(block)
            continue
        if not matched:
            continue
        # Legacy unmarked block. A bare alias identifies one sandbox; a dotted
        # alias is only replaced when the live sandbox set proves there is no
        # colliding `<name>.<workspace>` sandbox, or when a marker claims it.
        ambiguous = [pattern for pattern in matched if _unattributable_alias(pattern, name, live_names)]
        if ambiguous:
            ambiguity = ambiguity or (
                f"alias(es) {', '.join(ambiguous)} for sandbox '{name}' are ambiguous "
                "(a dotted alias may be another sandbox's workspace-scoped alias); "
                "add the sandboxctl ownership marker to claim it"
            )
            continue
        unrelated = [pattern for pattern in block.patterns if pattern not in managed_aliases]
        if unrelated:
            refusal = refusal or (
                f"Host block for sandbox '{name}' also contains unrelated patterns ({', '.join(unrelated)})"
            )
            continue
        managed.append(block)

    if len(managed) > 1:
        ambiguity = ambiguity or f"multiple managed Host blocks found for sandbox '{name}'"
    if ambiguity is not None:
        return _SshConfigUpdatePlan(ambiguity=ambiguity)
    if refusal is not None:
        return _SshConfigUpdatePlan(refusal=refusal)
    return _SshConfigUpdatePlan(managed=tuple(managed))


def _candidate_aliases(name: str) -> frozenset[str]:
    """The aliases OpenShell may actually use for sandbox ``name``.

    Only two aliases are candidates: the bare ``openshell-<name>`` and the
    workspace-scoped ``openshell-<name>.<workspace>`` derived from the single
    workspace seam. Any other dotted name (``openshell-foo.bar.default`` for
    sandbox ``foo``) belongs to a different sandbox and must not make ``foo``
    look ambiguous, even though it shares the ``openshell-foo.`` prefix.
    """
    from sandboxctl import openshell_sdk

    return frozenset({f"openshell-{name}", openshell_sdk.workspace_scoped_alias(name)})


def _update_plan_for_config(lines: list[str], name: str) -> _SshConfigUpdatePlan:
    """Classify the config using only this sandbox's actual candidate aliases.

    This is the read-only detection path (no gateway snippet is fetched).
    Dotted aliases beyond ``openshell-<name>.<workspace>`` are other sandboxes'
    names, not this sandbox's, so they are ignored here.
    """
    return _plan_managed_ssh_update(lines, name, _candidate_aliases(name))


def _ssh_config_path() -> Path:
    """The managed SSH config path, resolving a dotfile symlink.

    ``~/.config/openshell/ssh_config`` is often a symlink into a dotfiles
    repository. Writing through ``Path.resolve()`` updates the real file and
    leaves the symlink in place instead of replacing it with a regular file.
    """
    path = Path.home() / ".config" / "openshell" / "ssh_config"
    try:
        return path.resolve()
    except OSError:  # pragma: no cover — resolve is non-strict on supported Pythons
        return path


@contextmanager
def _ssh_config_lock(path: Path) -> Iterator[None]:
    """Serialize read-plan-write cycles with a sibling lock file.

    ``fcntl`` is unavailable on Windows; there the manager degrades to a
    no-op (single-process semantics are unchanged).
    """
    try:
        import fcntl
    except ImportError:  # pragma: no cover — Windows
        yield
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.parent / f".{path.name}.lock"
    try:
        handle = lock_path.open("a")
    except OSError as exc:
        # Failing open would let two processes interleave a read-plan-write
        # cycle, so an unusable lock must abort the write instead.
        raise SandboxError(
            f"could not open the SSH config lock file {lock_path}: {exc}; "
            "refusing to update ~/.config/openshell/ssh_config without mutual exclusion"
        ) from exc
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()


def ssh_alias_ambiguity(name: str) -> str | None:
    """Return why ``name``'s managed SSH alias is unsafe to use, if it is.

    Read-only counterpart to :func:`update_local_ssh_config`. ``open`` and the
    health probe call this before using an alias: when ownership cannot be
    established, an old block may point at a different sandbox with a colliding
    name (``openshell-foo.default`` vs sandbox ``foo.default``), so the alias
    must never be used. Returns an actionable reason, or None when safe.
    """
    ssh_config_path = _ssh_config_path()
    try:
        existing = ssh_config_path.read_text()
    except (OSError, UnicodeDecodeError):
        return None
    if not existing.strip():
        return None
    lines = existing.splitlines(keepends=True)
    return _update_plan_for_config(lines, name).ambiguity


def apply_local_ssh_config(
    name: str,
    new_block: str,
    *,
    live_names: frozenset[str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Write a pre-fetched gateway snippet into the managed SSH config.

    Replaces the exact managed Host block for the sandbox when one exists,
    appends it when absent, and leaves unrelated entries untouched. The whole
    read-plan-write cycle runs under :func:`_ssh_config_lock` and every write
    is atomic, so a crash or concurrent update cannot truncate the file.

    Ownership is explicit: every block written carries a
    ``# sandboxctl-managed-sandbox: <name>`` marker, so one sandbox's update
    never has to guess whether ``openshell-foo.default`` belongs to sandbox
    ``foo`` (canonical workspace alias) or to sandbox ``foo.default`` (bare
    alias). A caller that supplies ``live_names`` (the union across configured
    gateways) lets an unmarked dotted alias be attributed when no colliding
    ``<name>.<workspace>`` sandbox exists (#365); without it the historical
    fail-closed behavior is preserved.

    Ambiguity is distinct from a generic refusal: it raises
    :class:`SshAliasAmbiguityError` so callers cannot proceed with the old
    alias (which may resolve to another sandbox). A block that mixes in
    unrelated patterns still only warns and leaves the file unchanged.
    """
    if not isinstance(new_block, str) or not new_block.strip():
        return False, ()
    if not new_block.endswith("\n"):
        new_block = f"{new_block}\n"
    snippet_aliases = _managed_aliases_from_snippet(new_block, name)
    if snippet_aliases is None:
        _warn_ssh_config(
            f"Refusing to update ~/.config/openshell/ssh_config: gateway snippet for sandbox '{name}' "
            "does not contain a recognizable managed Host block"
        )
        return False, ()
    aliases = tuple(sorted(snippet_aliases))

    bare_alias = f"openshell-{name}"
    # Only the snippet's aliases and the unambiguous bare alias may be claimed
    # by name; a workspace-scoped alias is never assumed for ``name``. With a
    # complete live set, the canonical workspace alias is also claimable: an
    # old unmarked ``openshell-<name>.<workspace>`` block must be replaced
    # when the new snippet declares only the bare alias (#365).
    managed_aliases = frozenset({*snippet_aliases, bare_alias})
    if live_names is not None:
        managed_aliases = managed_aliases | _candidate_aliases(name)
    marked_block = _mark_managed_block(new_block, name)

    ssh_config_path = _ssh_config_path()
    ssh_config_path.parent.mkdir(parents=True, exist_ok=True)
    with _ssh_config_lock(ssh_config_path):
        try:
            existing = ssh_config_path.read_text()
        except FileNotFoundError:
            existing = ""
        if not existing.strip():
            _atomic_write(ssh_config_path, marked_block)
            return True, aliases

        lines = existing.splitlines(keepends=True)
        plan = _plan_managed_ssh_update(lines, name, managed_aliases, live_names=live_names)
        if plan.ambiguity is not None:
            raise SshAliasAmbiguityError(name, plan.ambiguity)
        if plan.refusal is not None:
            _warn_ssh_config(f"Refusing to update ~/.config/openshell/ssh_config: {plan.refusal}")
            return False, ()
        managed = list(plan.managed)

        if not managed:
            separator = "\n" if existing and not existing.endswith("\n") else ""
            _atomic_write(ssh_config_path, f"{existing}{separator}{marked_block}")
            return True, aliases

        block = managed[0]
        # Keep trailing blank lines/comments that precede the next block — they
        # are separators or comments for whatever follows, not part of the
        # managed directives we replace.
        remove_end = block.end
        while remove_end > block.start + 1 and (
            not lines[remove_end - 1].strip() or lines[remove_end - 1].lstrip().startswith("#")
        ):
            remove_end -= 1

        existing_block = "".join(lines[block.start : remove_end])
        if existing_block == marked_block:
            return False, aliases
        conflict = _ssh_route_conflict(existing_block, marked_block)
        if conflict is not None:
            _warn_ssh_config(
                f"Refusing to update ~/.config/openshell/ssh_config: the existing block for sandbox "
                f"'{name}' routes to a different target than the gateway snippet ({conflict}); "
                "remove the stale Host block manually if the sandbox moved"
            )
            return False, ()
        _atomic_write(ssh_config_path, "".join([*lines[: block.start], marked_block, *lines[remove_end:]]))
        return True, aliases


def update_local_ssh_config(
    name: str,
    *,
    gateway: str | None = None,
    live_names: frozenset[str] | None = None,
) -> tuple[bool, tuple[str, ...], str]:
    """Fetch the gateway snippet and apply it to the managed SSH config.

    Returns ``(changed, snippet_aliases, snippet)`` where ``snippet`` is the
    raw gateway block: callers that trust the host key must probe with it (not
    the ambient user config) so they prove the regenerated block was used.
    """
    new_block = sandbox_ssh_config(name, gateway=gateway)
    if not isinstance(new_block, str) or not new_block.strip():
        return False, (), ""
    if not new_block.endswith("\n"):
        new_block = f"{new_block}\n"
    changed, aliases = apply_local_ssh_config(name, new_block, live_names=live_names)
    return changed, aliases, new_block


def ensure_ssh_keepalive() -> None:
    """Write SSH keepalive directives for VS Code Remote-SSH resilience.

    Creates an idempotent 'Host openshell-* openshell-*.*' block in
    ~/.config/openshell/ssh_config with keepalive settings to survive network
    blips (VSCODE-04 layer 1). The Host line lists both alias shapes OpenShell
    has used — bare (openshell-<name>) and workspace-scoped
    (openshell-<name>.<workspace>) — so keepalives apply to either without a
    duplicated block.

    Settings:
    - ServerAliveInterval 60: Send keepalive every 60s to prevent NAT timeout
    - ServerAliveCountMax 3: Disconnect after 3 missed probes (180s total)
    - TCPKeepAlive yes: OS-level keepalive as additional layer
    - ConnectTimeout 10: Reasonable timeout for initial connection

    Idempotency: Re-running does NOT duplicate the block (substring guard).
    """
    keepalive_block = """Host openshell-* openshell-*.*
  ServerAliveInterval 60
  ServerAliveCountMax 3
  TCPKeepAlive yes
  ConnectTimeout 10
"""

    ssh_config_path = _ssh_config_path()
    ssh_config_path.parent.mkdir(parents=True, exist_ok=True)
    with _ssh_config_lock(ssh_config_path):
        try:
            existing = ssh_config_path.read_text()
        except FileNotFoundError:
            existing = ""

        # Idempotency guard: only append if the keepalive Host line (either the
        # current two-pattern form or the older single-pattern form) is present.
        if "Host openshell-*" in existing:
            return

        separator = "\n" if existing and not existing.endswith("\n") else ""
        _atomic_write(ssh_config_path, f"{existing}{separator}{keepalive_block}")


def _ssh_probe(
    alias: str,
    *,
    timeout: int,
    strict_host_key_checking: str,
    config_path: str | None = None,
) -> tuple[bool, str]:
    """Run one non-interactive ``echo ok`` probe against ``alias``.

    Multiplexing is disabled for every probe: an existing control master (from
    a previous, possibly stale, alias) would bypass our ``-F``/host-key
    options and make the result meaningless. When ``config_path`` is given,
    ``-F`` makes SSH ignore the ambient ``~/.ssh/config`` (and any ``Host *``
    overrides) so the regenerated block is the one under test.
    """
    argv = ["ssh"]
    if config_path is not None:
        argv.extend(["-F", config_path])
    argv.extend(
        [
            "-o",
            "BatchMode=yes",
            "-o",
            f"StrictHostKeyChecking={strict_host_key_checking}",
            "-o",
            "ControlMaster=no",
            "-o",
            "ControlPath=none",
            "-o",
            f"ConnectTimeout={min(timeout, 5)}",
            alias,
            "echo",
            "ok",
        ]
    )
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return False, f"ssh unavailable or timed out for {alias}: {exc}"
    if result.returncode == 0 and "ok" in result.stdout:
        return True, f"ssh probe succeeded for {alias}"
    details = result.stderr.strip() or result.stdout.strip() or "ssh failed"
    return False, details


def tofu_ssh_host_keys(
    aliases: Iterable[str],
    *,
    config_block: str | None = None,
    timeout: int = 10,
) -> tuple[str | None, str]:
    """Trust and verify a sandbox's SSH host key on first connect.

    Probes each gateway-snippet alias (workspace-scoped first, matching
    :func:`sandboxctl.health.resolve_ssh_host`): first with
    ``StrictHostKeyChecking=accept-new`` to record the key, then with
    ``StrictHostKeyChecking=yes`` to prove the recorded key verifies. When
    ``config_block`` is provided, both probes run with ``-F`` against a
    temporary copy of the regenerated snippet, so an ambient ``Host *`` in the
    user's config cannot satisfy the probe on the block's behalf. The
    snippet's ``UserKnownHostsFile`` receives the key, so only the managed
    per-sandbox known-hosts file is touched. Returns
    ``(verified_alias, detail)`` or ``(None, detail)``.
    """
    candidates = sorted(set(aliases), key=lambda alias: "." not in alias)
    last_error = "no alias to verify"
    config_path: str | None = None
    if config_block is not None:
        try:
            with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8", prefix="sandboxctl-ssh-") as handle:
                handle.write(config_block)
                config_path = handle.name
        except OSError as exc:
            return None, f"could not stage the SSH config block for probing: {exc}"
    try:
        for alias in candidates:
            accepted, accept_detail = _ssh_probe(
                alias,
                timeout=timeout,
                strict_host_key_checking="accept-new",
                config_path=config_path,
            )
            if not accepted:
                last_error = f"host-key trust failed for {alias}: {accept_detail}"
                continue
            verified, verify_detail = _ssh_probe(
                alias,
                timeout=timeout,
                strict_host_key_checking="yes",
                config_path=config_path,
            )
            if verified:
                return alias, f"host key verified for {alias}"
            last_error = f"strict host-key verification failed for {alias}: {verify_detail}"
        return None, last_error
    finally:
        if config_path is not None:
            try:
                os.unlink(config_path)
            except OSError:  # pragma: no cover — best-effort temp cleanup
                pass


def strict_probe_ssh_alias(alias: str, *, timeout: int = 10) -> tuple[bool, str]:
    """Prove ``alias`` verifies against the user's *effective* SSH config.

    Unlike :func:`tofu_ssh_host_keys`, this probe deliberately omits ``-F``:
    it checks that ``~/.ssh/config`` (including its ``Include`` line and block
    order) actually exposes the regenerated block. A strict failure here means
    an earlier ``Host``/``Host *`` block shadows the alias, even though the
    snippet itself was correct.
    """
    ok, detail = _ssh_probe(alias, timeout=timeout, strict_host_key_checking="yes")
    if ok:
        return True, f"strict probe verified {alias}"
    return False, f"strict probe against the effective SSH config failed for {alias}: {detail}"


def _atomic_write(path: Path, text: str) -> None:
    """Replace ``path`` atomically with ``text``.

    A failed write must never leave a truncated SSH config behind: the temp
    file is created beside the target (same filesystem) and only moved into
    place with ``os.replace`` after it is fully written.
    """
    try:
        existing_mode = path.stat().st_mode & 0o7777
    except OSError:
        existing_mode = None
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if existing_mode is not None:
            os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def settings_set(key: str, value: str, *, gateway: str | None = None) -> None:
    _run(
        ["openshell", "settings", "set", "--global", "--key", key, "--value", value, "--yes"],
        check=False,
        capture=True,
        env=_cli_env(gateway),
    )
