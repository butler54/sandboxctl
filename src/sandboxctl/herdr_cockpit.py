"""The herdr layouts: a single-pane workspace and the 2-pane cockpit (#314, #378).

Two layouts live here. The default **pane** layout (#378) puts the coding
agent alone in the workspace's root pane — ``workspace create --no-focus`` →
``pane run`` the agent wrapper → focus — so the agent gets herdr presence
(working/blocked/idle state) without forcing a second pane. The **cockpit**
layout (#314) adds an interactive shell into the same sandbox to the right
(~38%), built with the herdr 0.9.5 launch primitive — ``workspace create
--no-focus`` → ``pane split --direction right --ratio 0.38 --no-focus`` →
``pane run`` the two commands. ``layout.apply`` does **not** exist in 0.9.5
(checked against the shipped CLI + API schema); it is tracked as a future
upgrade path in herdr preview.

Workspace identity, reuse, and rebuild are :func:`ensure_herdr_workspace`'s
(#315): a repeat ``open --herdr`` never duplicates a workspace, it re-verifies
the recorded one and focuses it. This module owns layout, pane commands,
server availability, focus, and — since #317 — the post-focus attach.

**Configuration and precedence (#317, #378).** Whether an ``open``
activates herdr integration is resolved by
:func:`sandboxctl.config.resolve_herdr_enabled` *before any herdr or
health side effect*: ``[herdr] enabled`` < ``SANDBOXCTL_HERDR_ENABLED`` /
``SANDBOXCTL_NO_HERDR`` < ``HERDR_ENV=1`` (agent-mode auto-detection
inside a herdr pane) < ``--herdr`` / ``--no-herdr`` (the opt-out always
wins; an explicit ``SANDBOXCTL_HERDR_ENABLED=0`` also opts out of the
in-pane auto-detection). A plain ``open <name>`` in an agent mode
auto-activates when the resolved setting is on; non-TTY/CI contexts stay
inert for every *on* layer — the ``HERDR_ENV`` layer included — so a
workspace is never built, a server is never spawned, and the in-pane
re-exec never runs there. The layout dimension picks between this
module's two flows: ``--herdr-cockpit`` or ``[herdr] layout = "cockpit"``
builds the 2-pane cockpit, everything else the single-pane workspace.
The ``[herdr]`` section also tunes them:
``binary`` and ``min_version`` ride on the client, ``right_ratio`` sizes
the cockpit split (cockpit layout only), and ``attach_on_open`` attaches
the TUI below.

**Agent detection (``HERDR_AGENT``).** herdr reads the agent kind from the
*exec-time environment* of the host-side process running in a pane (macOS
``KERN_PROCARGS2``; Linux ``/proc/<pid>/environ``). sandboxctl therefore
sets ``HERDR_AGENT=<agent>`` **inline on the agent pane's wrapper command
only** — never exported, never written to any config, never staged inside
the container (a container-side export would be invisible to host-side
detection and would leak the hint to every process). The value maps the
resolved agent onto herdr's agent kinds *derived from*
:data:`sandboxctl.models.SUPPORTED_AGENTS` (plus the legacy ``claude``
mode), so a newly supported agent inherits the cockpit without a change
here. Shell, opencode-server, and VS Code modes carry no hint.

**Server lifecycle.** All sandboxctl↔herdr traffic runs on the named
session ``sandboxctl`` (:data:`~sandboxctl.herdr_workspace.HERDR_COCKPIT_SESSION`),
so a cockpit never touches the user's own herdr sessions. When that
session's server is down, ``open --herdr`` auto-starts it (detached bare ``herdr
--session sandboxctl server``, #356) and re-reads readiness as data —
never exit codes (#313). An absent or below-floor binary is an actionable
error naming https://herdr.dev/tui/docs/install/ (never an auto-install).

**In-pane behaviour.** herdr marks its panes with ``HERDR_ENV=1`` and/or ``TERM_PROGRAM=herdr``; an agent-mode
``open`` invoked from inside one runs the agent **in the current pane** — no
split, no workspace, no mapping, no focus, and never an attach (the TUI is
already running; #378). The only herdr work there is the detection hint:
when ``HERDR_AGENT`` is absent from the process environment, sandboxctl
re-execs itself once with it set (:func:`reexec_with_agent_hint`). An
explicit cockpit request (``--herdr-cockpit`` / ``[herdr] layout =
"cockpit"``) instead splits the *current* pane (``pane split --current``)
into a 2-pane cockpit — the legacy in-pane behavior.

**Recursion guard.** Both pane commands append ``--no-herdr``: with
``[herdr] enabled = true`` (or ``HERDR_ENV=1``) the agent pane's
``sandboxctl open <name>`` would otherwise auto-activate integration
again — a cockpit building cockpits — and the shell pane's open must stay
a plain shell open. The guard is unconditional (not gated on the config)
so it also covers env switches and future activation paths, and it covers
the re-exec: an open inside a pane sandboxctl built never reaches
:func:`reexec_with_agent_hint`.

Known upstream interop (documented, deliberately not coded around):

- Kitty Keyboard Protocol backspace quirk (herdr#3058, closed as
  spec-compliant; pi-tui#8442 / opencode#51086 have no user-facing
  opt-out) — verify empirically per terminal.
- herdr's screen-scrape agent detection is *coarse state*, never a
  completion or approval signal; approval dialogs must never be driven
  from detected state.
"""

from __future__ import annotations

import os
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from sandboxctl.config import HERDR_ENV_VAR, in_herdr_pane
from sandboxctl.herdr import HerdrClient, HerdrError, HerdrUnparsableOutputError
from sandboxctl.models import SUPPORTED_AGENTS

if TYPE_CHECKING:
    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.herdr_workspace import HerdrWorkspaceState

__all__ = [
    "HERDR_AGENT_VAR",
    "HERDR_ENV_VAR",
    "HERDR_REEXEC_MODE_VAR",
    "HERDR_SESSION_VAR",
    "HerdrCockpitError",
    "SHELL_PANE_DIRECTION",
    "SHELL_PANE_RATIO",
    "agent_pane_command",
    "ensure_herdr_server",
    "herdr_agent_hint",
    "herdr_agent_open_flag",
    "inpane_herdr_client",
    "is_agent_mode",
    "open_herdr_cockpit",
    "open_herdr_pane",
    "reexec_with_agent_hint",
    "shell_pane_command",
]

#: herdr sets this in every pane it runs; ``"1"`` means "inside a herdr
#: pane". Imported from :mod:`sandboxctl.config` (where the
#: auto-detection layer of :func:`resolve_herdr_enabled` reads it, #378) so
#: the string is defined exactly once; re-exported for existing importers.

#: The agent-kind hint herdr's detection reads from the wrapper process env.
HERDR_AGENT_VAR = "HERDR_AGENT"

#: The open mode the one-shot re-exec (:func:`reexec_with_agent_hint`)
#: carries to its replacement process (#380 review), packed as
#: ``<sandbox-name>:<agent-mode>``. The pre-re-exec run already resolved
#: the mode — printing any profile-mismatch warning — so the re-exec'd
#: run reuses it instead of re-resolving, keeping the warning single-shot
#: across the process boundary. The value is single-use and sandbox-
#: scoped: the re-exec'd run consumes (deletes) it before spawning any
#: child, and honors it only when the carried name matches the sandbox
#: being opened. Internal plumbing, never a documented user switch: only
#: the re-exec itself sets it.
HERDR_REEXEC_MODE_VAR = "SANDBOXCTL_HERDR_REEXEC_MODE"

#: The session name herdr exposes to panes, when it exposes one. Honoured
#: for in-pane opens so ``pane split --current`` reaches the server that
#: owns the current pane; unset means herdr's default session.
HERDR_SESSION_VAR = "HERDR_SESSION"

#: Legacy agent kinds herdr detects that profiles cannot select (yet):
#: Claude Code remains an explicit ``--claude-only`` launch mode.
_EXTRA_HERDR_AGENTS = frozenset({"claude"})

#: Cockpit layout: the sandbox shell sits to the right of the agent pane.
SHELL_PANE_DIRECTION = "right"
SHELL_PANE_RATIO = 0.38

#: herdr rejects pane input lines over the terminal's canonical input limit;
#: the cockpit stays far below it and fails loudly rather than truncating
#: (a truncated command would silently run something else).
_PANE_COMMAND_MAX_CHARS = 256

#: Pane-command tokens may only carry shell-safe characters. The CLI's name
#: validation already guarantees this for sandbox names; the guard keeps
#: direct callers from injecting into the pane's shell.
_PANE_SAFE_TOKEN = re.compile(r"[A-Za-z0-9._-]+\Z")

#: How long to wait for a fresh pane's shell before typing into it: the
#: pane's ``.zshrc`` may still be initializing when the split returns.
_PANE_SHELL_WAIT_SECONDS = 5.0
_PANE_SHELL_POLL_INTERVAL = 0.1

#: How long to wait for the auto-started server to answer as ready: the
#: start command returning only proves it was accepted, never that the
#: server came up, so readiness is re-read as data until this window ends.
_SERVER_READY_WAIT_SECONDS = 5.0
_SERVER_READY_POLL_INTERVAL = 0.1

#: Pane-run failures worth exactly one retry: the pane shell was not ready
#: for input yet (herdr's own ``pane_not_ready`` signal) or the pane had
#: not finished registering when the split returned (``pane_not_found``).
#: Everything else — timeouts, syntax errors, unparsable output — is not
#: transient and propagates immediately.
_PANE_RUN_RETRYABLE_CODES = frozenset({"pane_not_ready", "pane_not_found"})


class HerdrCockpitError(Exception):
    """The cockpit could not be built; the message is always actionable."""


# ---------------------------------------------------------------------------
# HERDR_AGENT derivation and pane commands
# ---------------------------------------------------------------------------


def herdr_agent_hint(agent: str) -> str:
    """The ``HERDR_AGENT`` value for a resolved agent — derived, not enumerated.

    Every agent in :data:`SUPPORTED_AGENTS` maps onto herdr's agent kind of
    the same name, and the legacy ``claude`` launch mode is kept, so a newly
    supported agent inherits the cockpit automatically. Anything else is a
    programming error and fails loudly rather than hinting a wrong kind.
    """
    if agent in SUPPORTED_AGENTS or agent in _EXTRA_HERDR_AGENTS:
        return agent
    raise HerdrCockpitError(f"agent {agent!r} has no herdr cockpit mapping")


def herdr_agent_open_flag(agent: str) -> str | None:
    """The ``sandboxctl open`` flag that launches exactly this agent.

    ``opencode`` is the historical default agent (the profile fallback), so
    its wrapper command needs no flag; every other cockpit agent has an
    explicit ``--<agent>-only`` flag. Derived from the agent name so future
    agents inherit the wrapper command.
    """
    if agent == "opencode":
        return None
    return f"--{agent}-only"


#: The ``--no-herdr`` appended to both pane commands: the recursion guard.
#: With ``[herdr] enabled = true`` (or an env switch) the plain opens the
#: cockpit types into its own panes would auto-activate the cockpit again;
#: the explicit opt-out always wins, so the guard holds for every
#: activation layer (#317).
PANE_NO_HERDR_FLAG = "--no-herdr"


def is_agent_mode(mode: str) -> bool:
    """Whether an ``open`` mode is a coding-agent mode the cockpit can host.

    Used by ``open`` to decide whether a config/env-enabled cockpit
    auto-activates (#317): only plain agent opens (``opencode``/``pi``, the
    legacy ``claude`` mode, and future agents derived from
    :data:`SUPPORTED_AGENTS`) do — ``--shell``, ``--code``, ``--code-only``,
    and ``--opencode-server`` keep their own behavior.
    """
    return mode in SUPPORTED_AGENTS or mode in _EXTRA_HERDR_AGENTS


#: The exec-time agent hint needs a re-exec only when sandboxctl itself is
#: the running script. Basenames accepted for ``sys.argv[0]``: the
#: console-script entry point and a direct ``python .../cli.py`` run.
#: Anything else (a test runner's argv, ``-c``) must never be re-exec'd.
_REEXEC_SCRIPT_BASENAMES = frozenset({"sandboxctl", "cli.py"})


def reexec_with_agent_hint(name: str, agent: str, *, echo: Callable[[str], None] = typer.echo) -> None:
    """Re-exec sandboxctl once with ``HERDR_AGENT=<hint>`` in its exec-time env.

    herdr's detection reads the hint from the *exec-time environment* of the
    host-side process running in a pane (macOS ``KERN_PROCARGS2``; Linux
    ``/proc/<pid>/environ`` — a post-start ``setenv`` is not reliably
    visible). An in-pane single-pane open (#378) runs the agent as this
    very process's child, and the user typed ``sandboxctl open <name>``
    directly — with no ``env`` wrapper to inline the hint — so the only way
    to give the process the hint is to replace it: ``os.execve`` re-runs the
    same command with ``HERDR_AGENT`` set.

    Guards (the same recursion contract as :data:`PANE_NO_HERDR_FLAG`):

    - a process that already carries ``HERDR_AGENT`` returns immediately —
      the re-exec'd run stops here, never a loop;
    - the cockpit's pane commands carry ``--no-herdr``, so an open running
      inside a pane sandboxctl built never activates integration and never
      reaches this re-exec — no cockpit-in-cockpit.

    The replacement process also inherits ``SANDBOXCTL_HERDR_REEXEC_MODE``
    (:data:`HERDR_REEXEC_MODE_VAR`) — ``<name>:<agent>``, the mode the
    caller resolved and passed — so its own plain-agent mode resolution
    reuses it instead of re-resolving (the profile-mismatch warning would
    otherwise print once per run, #380 review). The carried value is
    single-use and sandbox-scoped: the re-exec'd run consumes it on first
    read, so it never leaks into the agent's own process tree, and honors
    it only when the carried sandbox name matches the sandbox opened.

    Never returns when it re-execs. An impossible re-exec (an unrecognised
    ``sys.argv[0]``, an ``execve`` failure) is disclosed and the open
    proceeds without the hint — herdr then sees a plain pane instead of
    agent state, which is a degraded presence, not a broken open.
    """
    if os.environ.get(HERDR_AGENT_VAR) is not None:
        return  # loop guard: the re-exec'd run stops here
    hint = herdr_agent_hint(agent)
    script = sys.argv[0]
    if not script or Path(script).name not in _REEXEC_SCRIPT_BASENAMES or not Path(script).is_file():
        echo(
            f"WARNING: could not re-exec sandboxctl with {HERDR_AGENT_VAR}={hint} — "
            "herdr will not detect the agent kind in this pane"
        )
        return
    env = dict(os.environ)
    env[HERDR_AGENT_VAR] = hint
    env[HERDR_REEXEC_MODE_VAR] = f"{name}:{agent}"
    echo(f"Re-execing with {HERDR_AGENT_VAR}={hint} for herdr agent detection...")
    try:
        os.execve(sys.executable, [sys.executable, script, *sys.argv[1:]], env)  # noqa: S606 - fixed argv, no shell
    except OSError as exc:  # pragma: no cover - execve replacing a live process
        echo(f"WARNING: re-exec for herdr agent detection failed ({exc}); continuing without {HERDR_AGENT_VAR}")


def agent_pane_command(name: str, agent: str, *, new_session: bool = False) -> list[str]:
    """The agent pane's wrapper command (typed into the pane's shell).

    ``HERDR_AGENT`` must reach the host-side ``sandboxctl`` process's
    exec-time environment — the only place it ever exists — so the command
    is prefixed with ``env``: that works whether herdr *types* the line
    into the pane's shell (the shell runs ``env(1)``) or *execs* the argv
    directly (``execvp`` of ``env`` sets the variable for the child).
    Nothing is ever exported or persisted. The full ``sandboxctl open``
    runs inside the pane (health check, session resume, fallbacks included),
    with ``--no-herdr`` so the pane command never re-activates the cockpit
    when ``[herdr] enabled = true`` (#317 recursion guard).
    """
    command = ["env", f"{HERDR_AGENT_VAR}={herdr_agent_hint(agent)}", "sandboxctl", "open", name]
    flag = herdr_agent_open_flag(agent)
    if flag is not None:
        command.append(flag)
    if new_session:
        command.append("--new")
    command.append(PANE_NO_HERDR_FLAG)
    _check_pane_command(command)
    return command


def shell_pane_command(name: str) -> list[str]:
    """The shell pane's command — no ``HERDR_AGENT`` (detection is agent-only).

    Carries ``--no-herdr`` like the agent pane's command: a shell pane must
    stay a plain shell open even when the cockpit is config-enabled (#317).
    """
    command = ["sandboxctl", "open", name, "--shell", PANE_NO_HERDR_FLAG]
    _check_pane_command(command)
    return command


def _check_pane_command(command: list[str]) -> None:
    """Keep pane commands short and shell-safe; never truncate (fail loudly)."""
    line = " ".join(command)
    if len(line) > _PANE_COMMAND_MAX_CHARS:
        raise HerdrCockpitError(
            f"pane command is {len(line)} characters (limit {_PANE_COMMAND_MAX_CHARS}): {line!r} — "
            "herdr rejects long input lines; use a shorter sandbox name (commands are never truncated)"
        )
    for token in command:
        key, sep, value = token.partition("=")
        parts = (key, value) if sep else (token,)
        if any(not _PANE_SAFE_TOKEN.fullmatch(part) for part in parts):
            raise HerdrCockpitError(f"pane command token {token!r} contains shell-unsafe characters")


# ---------------------------------------------------------------------------
# Server availability
# ---------------------------------------------------------------------------


def ensure_herdr_server(client: HerdrClient, *, echo: Callable[[str], None] = typer.echo) -> str:
    """Gate the cockpit on herdr availability, auto-starting the server.

    An absent binary or a below-floor version propagates as
    :class:`~sandboxctl.herdr.HerdrError` with install/upgrade guidance
    (never an auto-install). A down server is auto-started on the client's
    session and readiness is re-read as *data* in a bounded poll — the
    start command returning only proves it was accepted, so a server that
    takes a moment to bind its socket is waited for, and only a server
    that never answers within the window is an error. Exit codes are
    never branched on (#313).

    The session named in the echo and the manual-start guidance is the
    client's own when it exposes one (``CliHerdrClient.session`` — the
    live smoke's isolated session, #319), falling back to the cockpit
    session for clients that do not (protocol fakes, legacy callers).
    """
    from sandboxctl.herdr_workspace import HERDR_COCKPIT_SESSION

    raw_session = getattr(client, "session", None)
    session = raw_session if isinstance(raw_session, str) and raw_session else HERDR_COCKPIT_SESSION
    version = client.ensure_available()
    status = client.server_status()
    if status.running:
        return version
    echo(f"herdr server (session '{session}') is not running — starting it...")
    try:
        client.server_start()
    except HerdrError as exc:
        raise HerdrCockpitError(
            f"could not start the herdr server ({exc.code}: {exc.message}) — "
            f"start it manually with `herdr --session {session} server` in a second terminal (foreground) and retry"
        ) from exc
    deadline = time.monotonic() + _SERVER_READY_WAIT_SECONDS
    failure = ""
    while True:
        try:
            status = client.server_status()
            if status.running:
                return version
            failure = f"status: {status.status}"
        except HerdrError as exc:
            # The socket may not exist yet while the server is coming up;
            # only the deadline turns this into an error.
            failure = f"{exc.code}: {exc.message}"
        if time.monotonic() >= deadline:
            raise HerdrCockpitError(
                f"the herdr server did not come up within {_SERVER_READY_WAIT_SECONDS:.0f}s after "
                f"`herdr --session {session} server` ({failure}) — "
                "start it manually and retry"
            )
        time.sleep(_SERVER_READY_POLL_INTERVAL)


def inpane_herdr_client(config: SandboxctlConfig | None = None) -> HerdrClient:
    """The client for an open invoked *inside* a herdr pane.

    ``HERDR_ENV=1`` means sandboxctl is running in one of the user's herdr
    panes, so ``pane split --current`` must resolve against the server
    that owns that pane — the user's session, **not** the cockpit session.
    The client is therefore session-less (herdr's default socket) unless
    herdr exposes the pane's session as ``HERDR_SESSION``, in which case
    that session is used. The server is necessarily up — sandboxctl is
    running inside one of its panes — so no availability gating runs.
    The ``[herdr]`` ``binary``/``min_version`` overrides (#317) still
    apply when a config is given, through the same shared helper as the
    cockpit-session client.
    """
    from sandboxctl.herdr import CliHerdrClient
    from sandboxctl.herdr_workspace import herdr_client_kwargs

    return CliHerdrClient(
        session=os.environ.get(HERDR_SESSION_VAR) or None,
        **herdr_client_kwargs(config),
    )


# ---------------------------------------------------------------------------
# Pane plumbing: wait for the shell, run, check, retry once
# ---------------------------------------------------------------------------


def _wait_for_pane_shell(client: HerdrClient, pane: str) -> None:
    """Wait until a fresh pane's shell process is alive before typing into it.

    The pane's ``.zshrc`` may still be initializing when the split returns;
    liveness (data from ``pane process-info``, never exit codes) is the
    seam's prompt proxy, and a command that still lands too early is caught
    by the single retry in :func:`_pane_run_checked`. A pane herdr reports
    gone during the wait is tolerated (registration race) until the wait
    expires; any other failure re-raises — an unknown state must never read
    as ready.
    """
    from sandboxctl.herdr_workspace import PANE_NOT_FOUND

    deadline = time.monotonic() + _PANE_SHELL_WAIT_SECONDS
    while True:
        try:
            info = client.pane_process_info(pane)
            if info.alive:
                return
        except HerdrError as exc:
            if exc.code != PANE_NOT_FOUND:
                raise
        if time.monotonic() >= deadline:
            raise HerdrCockpitError(
                f"pane {pane}'s shell did not become ready within {_PANE_SHELL_WAIT_SECONDS:.0f}s "
                "(herdr reports the pane's process not alive)"
            )
        time.sleep(_PANE_SHELL_POLL_INTERVAL)


def _pane_run_checked(
    client: HerdrClient,
    pane: str,
    command: list[str],
    *,
    echo: Callable[[str], None] = typer.echo,
) -> None:
    """Run a command in a pane: wait for the shell, check the result, retry once.

    Only the transient failures in :data:`_PANE_RUN_RETRYABLE_CODES` are
    retried — a pane that was not ready for input yet. Timeouts, syntax
    errors, and unparsable output are not transient and propagate
    immediately; a silently missing pane command is a broken cockpit, not
    a warning.
    """
    _wait_for_pane_shell(client, pane)
    try:
        client.pane_run(pane, command)
    except HerdrError as exc:
        if exc.code not in _PANE_RUN_RETRYABLE_CODES:
            raise
        echo(f"  pane run into {pane} was not ready ({exc.code}); retrying after the shell settles...")
        _wait_for_pane_shell(client, pane)
        # A second failure propagates loudly.
        client.pane_run(pane, command)


def _split_cockpit_panes(
    client: HerdrClient,
    *,
    pane: str | None = None,
    current: bool = False,
    ratio: float = SHELL_PANE_RATIO,
) -> tuple[str, str]:
    """Split a pane for the shell side; returns ``(agent pane, shell pane)``.

    The envelope's ``pane`` is the new (right-hand) pane; ``source`` is the
    pane that was split. An explicit split already knows its source, but a
    ``--current`` split needs the envelope to report it — without it the
    agent command could not be addressed, so the payload is rejected.
    ``ratio`` is the ``[herdr] right_ratio`` config value (#317); the
    module default matches the historical 0.38.
    """
    payload = client.pane_split(
        pane,
        current=current,
        direction=SHELL_PANE_DIRECTION,
        ratio=ratio,
        no_focus=True,
    )
    shell_pane = payload.get("pane")
    if not isinstance(shell_pane, str) or not shell_pane:
        raise HerdrUnparsableOutputError(f"herdr pane split payload lacks the required 'pane' (str) field: {payload!r}")
    if current:
        agent_pane = payload.get("source")
        if not isinstance(agent_pane, str) or not agent_pane:
            raise HerdrUnparsableOutputError(
                f"herdr pane split --current payload lacks the required 'source' (str) field: {payload!r}"
            )
    else:
        agent_pane = str(pane)
    return agent_pane, shell_pane


# ---------------------------------------------------------------------------
# The workspace flows (shared by both layouts, #378)
# ---------------------------------------------------------------------------


def _ensure_ready_workspace(
    name: str,
    config: SandboxctlConfig,
    client: HerdrClient,
    *,
    build: Callable[[HerdrWorkspaceState], None],
    echo: Callable[[str], None],
) -> HerdrWorkspaceState:
    """Ensure a live workspace whose pane commands were confirmed launched.

    Shared by both layouts (#378) because workspace identity, reuse (#315)
    and the readiness mapping are mode-agnostic: a live workspace carrying
    the readiness flag is reused (focused), one without it — an interrupted
    build, possibly by an older sandboxctl — is rebuilt, and a build that
    fails is released (close + clear) and raises, so the next open rebuilds
    instead of focusing a workspace whose panes never started.
    """
    from sandboxctl.herdr_workspace import (
        ensure_herdr_workspace,
        record_herdr_workspace,
        release_herdr_workspace,
    )

    state = ensure_herdr_workspace(name, config, client=client, no_focus=True)
    if not state.created and not _cockpit_ready(config, state):
        # Live but never completed (an interrupted build, possibly by an
        # older sandboxctl): rebuild instead of focusing a workspace whose
        # pane commands were never confirmed launched.
        echo(f"herdr workspace {state.workspace_id} has no completed build; rebuilding...")
        # A failed close while herdr is up must not be silent: the mapping
        # is cleared regardless and the rebuild below proceeds, so without
        # the warn hook a still-live workspace could be orphaned with no
        # pointer to it (recoverable via `sandboxctl herdr close`).
        release_herdr_workspace(name, config, client=client, warn=echo)
        state = ensure_herdr_workspace(name, config, client=client, no_focus=True)
    if not _cockpit_ready(config, state):
        try:
            build(state)
        except (HerdrError, HerdrCockpitError):
            # Never leave a half-built workspace behind: the next open
            # would find live panes and report a workspace that never
            # launched anything. Release (best-effort — the build failure
            # is the error that matters) and let it raise. The warn hook
            # matches the rebuild branch above: a failed close while
            # herdr is up must not be silent — the mapping is cleared
            # regardless, so without it a still-live workspace could be
            # orphaned with no pointer to it (recoverable via
            # `sandboxctl herdr close`).
            try:
                release_herdr_workspace(name, config, client=client, warn=echo)
            except Exception:  # noqa: BLE001, S110 — the build failure is the real error
                pass
            raise
        # Only now — the pane commands confirmed launched — is the build
        # ready; repeat opens reuse it instead of rebuilding.
        record_herdr_workspace(
            config,
            name,
            gateway=state.gateway,
            workspace_id=state.workspace_id,
            token=state.token,
            cockpit_ready=True,
        )
    return state


def open_herdr_pane(
    name: str,
    config: SandboxctlConfig,
    *,
    agent: str,
    new_session: bool = False,
    client: HerdrClient | None = None,
    attach_on_open: bool = True,
    echo: Callable[[str], None] = typer.echo,
) -> int:
    """Build (or re-verify and focus) the sandbox's single-pane herdr workspace (#378).

    The default herdr layout: the coding agent alone in the workspace's
    root pane — ``workspace create --no-focus`` → ``pane run`` the agent
    wrapper in that pane → focus. No ``pane split``, no shell pane; the
    agent wrapper (:func:`agent_pane_command`) is the cockpit's, so its
    inline ``HERDR_AGENT`` hint drives detection unchanged. Identity,
    reuse (#315), the readiness mapping, server availability, focus and
    attach are all shared with the cockpit flow. Raises
    :class:`HerdrCockpitError` / :class:`~sandboxctl.herdr.HerdrError` /
    :class:`~sandboxctl.herdr_workspace.HerdrIdentityError` /
    :class:`~sandboxctl.associations.AssociationStoreError` with
    actionable messages — callers turn them into CLI failures.

    Unlike :func:`open_herdr_cockpit`, this function carries no
    ``HERDR_ENV`` in-pane branch: it always ensures a `sandboxctl`-session
    workspace, focuses it, and (with ``attach_on_open``) attaches the
    TUI — building a workspace from inside a herdr pane would stack a
    second TUI over the already-running one. The caller must therefore
    exclude in-pane invocations; ``open_sandbox``'s dispatch already
    runs the plain in-pane open (agent in the current pane, no
    workspace) instead of calling this when ``HERDR_ENV=1`` with the
    pane layout.
    """
    hint = herdr_agent_hint(agent)
    if client is None:
        from sandboxctl.herdr_workspace import default_herdr_client

        client = default_herdr_client(config)
    ensure_herdr_server(client, echo=echo)
    state = _ensure_ready_workspace(
        name,
        config,
        client,
        build=lambda state: _build_single_pane(name, state, client, agent=hint, new_session=new_session, echo=echo),
        echo=echo,
    )
    # Focus last: the pane exists and carries its command by the time the
    # workspace takes the foreground.
    client.workspace_focus(state.workspace_id)
    echo(f"Herdr workspace for '{name}' ready: workspace {state.workspace_id} focused ({state.detail}; agent pane)")
    if attach_on_open:
        # Attach the TUI to the cockpit session so the just-built (or
        # focused) workspace takes over this terminal; the TUI's exit
        # status is the caller's exit status (#317).
        from sandboxctl.herdr_workspace import HERDR_COCKPIT_SESSION

        echo(f"Attaching to the workspace: herdr --session {HERDR_COCKPIT_SESSION}")
        return client.attach()
    return 0


def open_herdr_cockpit(
    name: str,
    config: SandboxctlConfig,
    *,
    agent: str,
    new_session: bool = False,
    client: HerdrClient | None = None,
    inpane: bool | None = None,
    right_ratio: float = SHELL_PANE_RATIO,
    attach_on_open: bool = True,
    echo: Callable[[str], None] = typer.echo,
) -> int:
    """Build (or re-verify and focus) the sandbox's 2-pane herdr cockpit.

    The opt-in layout since #378 (``--herdr-cockpit`` / ``[herdr] layout =
    "cockpit"``): the coding agent left, an interactive sandbox shell
    right. Resolution of the agent happens in the caller (``open``): the
    recorded agent by default, an explicit ``--pi-only``/``--claude-only``
    override otherwise. ``right_ratio`` and ``attach_on_open`` come from
    the ``[herdr]`` config section (#317); with ``attach_on_open`` the
    herdr TUI is attached to the cockpit session after the focus and the
    TUI's exit status becomes this function's return value (0 otherwise).
    Raises :class:`HerdrCockpitError` /
    :class:`~sandboxctl.herdr.HerdrError` /
    :class:`~sandboxctl.herdr_workspace.HerdrIdentityError` /
    :class:`~sandboxctl.associations.AssociationStoreError` with actionable
    messages — callers turn them into CLI failures.

    A cockpit is only reported ready after both pane commands were
    confirmed launched (the ``cockpit_ready`` mapping flag): a build that
    fails is released (close + clear) and raises, so the next open
    rebuilds instead of focusing a workspace whose panes never started.
    """
    hint = herdr_agent_hint(agent)
    if inpane is None:
        inpane = in_herdr_pane()
    if inpane:
        # Inside the user's herdr pane: the split must reach the server
        # that owns that pane (not the cockpit session), and the server is
        # necessarily up — sandboxctl is running inside one of its panes.
        # No attach either: the TUI is already running (#317).
        if client is None:
            client = inpane_herdr_client(config)
        _open_in_current_pane(name, client, agent=hint, new_session=new_session, right_ratio=right_ratio, echo=echo)
        return 0

    if client is None:
        from sandboxctl.herdr_workspace import default_herdr_client

        client = default_herdr_client(config)
    ensure_herdr_server(client, echo=echo)

    state = _ensure_ready_workspace(
        name,
        config,
        client,
        build=lambda state: _build_cockpit_panes(
            name, state, client, agent=hint, new_session=new_session, right_ratio=right_ratio, echo=echo
        ),
        echo=echo,
    )
    # Focus last (and only out-of-pane): both panes exist and carry their
    # commands by the time the workspace takes the foreground.
    client.workspace_focus(state.workspace_id)
    echo(
        f"Herdr cockpit for '{name}' ready: workspace {state.workspace_id} focused "
        f"({state.detail}; agent left, sandbox shell right)"
    )
    if attach_on_open:
        # Attach the TUI to the cockpit session so the just-built (or
        # focused) cockpit takes over this terminal; the TUI's exit status
        # is the caller's exit status (#317).
        from sandboxctl.herdr_workspace import HERDR_COCKPIT_SESSION

        echo(f"Attaching to the cockpit: herdr --session {HERDR_COCKPIT_SESSION}")
        return client.attach()
    return 0


def _cockpit_ready(config: SandboxctlConfig, state: HerdrWorkspaceState) -> bool:
    """Whether the ensured workspace's mapping carries the readiness flag."""
    from sandboxctl.herdr_workspace import lookup_herdr_workspace

    mapping = lookup_herdr_workspace(config, state.sandbox, gateway=state.gateway)
    return mapping is not None and mapping.workspace_id == state.workspace_id and mapping.cockpit_ready


def _build_cockpit_panes(
    name: str,
    state: HerdrWorkspaceState,
    client: HerdrClient,
    *,
    agent: str,
    new_session: bool,
    right_ratio: float,
    echo: Callable[[str], None],
) -> None:
    """Split the fresh workspace and launch both pane commands (agent first)."""
    if not state.panes:
        raise HerdrCockpitError(f"herdr workspace {state.workspace_id} was created without panes")
    agent_pane, shell_pane = _split_cockpit_panes(client, pane=state.panes[0], ratio=right_ratio)
    _pane_run_checked(client, agent_pane, agent_pane_command(name, agent, new_session=new_session), echo=echo)
    _pane_run_checked(client, shell_pane, shell_pane_command(name), echo=echo)


def _build_single_pane(
    name: str,
    state: HerdrWorkspaceState,
    client: HerdrClient,
    *,
    agent: str,
    new_session: bool,
    echo: Callable[[str], None],
) -> None:
    """Launch the agent wrapper in the workspace's root pane — no split (#378).

    The workspace's first pane is the root pane ``workspace create`` made;
    the same wrapper command as the cockpit's agent pane runs there, so
    detection and the ``--no-herdr`` recursion guard are identical.
    """
    if not state.panes:
        raise HerdrCockpitError(f"herdr workspace {state.workspace_id} was created without panes")
    _pane_run_checked(client, state.panes[0], agent_pane_command(name, agent, new_session=new_session), echo=echo)


def _open_in_current_pane(
    name: str,
    client: HerdrClient,
    *,
    agent: str,
    new_session: bool,
    right_ratio: float,
    echo: Callable[[str], None],
) -> None:
    """Split the current pane into the cockpit: no workspace, no mapping, no focus.

    The current pane is busy running this very command, so its (agent)
    command is typed **last**, after the fresh shell pane's — the pane's
    shell only consumes the line after sandboxctl exits. That reliance on
    the shell consuming queued input is unverified against a live herdr
    and is on #319's live smoke checklist.
    """
    echo(f"Splitting the current herdr pane into a cockpit for '{name}' (agent: {agent})...")
    agent_pane, shell_pane = _split_cockpit_panes(client, current=True, ratio=right_ratio)
    _pane_run_checked(client, shell_pane, shell_pane_command(name), echo=echo)
    _pane_run_checked(client, agent_pane, agent_pane_command(name, agent, new_session=new_session), echo=echo)
    echo(f"Herdr cockpit for '{name}' ready in the current pane (agent left, sandbox shell right)")
