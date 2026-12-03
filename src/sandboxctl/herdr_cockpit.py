"""The ``--herdr`` cockpit: a 2-pane herdr workspace per sandbox (#314).

Layout: the coding agent TUI on the left (~62%) and an interactive shell
into the same sandbox on the right (~38%), built with the herdr 0.9.5
launch primitive — ``workspace create --no-focus`` → ``pane split
--direction right --ratio 0.38 --no-focus`` → ``pane run`` the two
commands. ``layout.apply`` does **not** exist in 0.9.5 (checked against
the shipped CLI + API schema); it is tracked as a future upgrade path in
herdr preview.

Workspace identity, reuse, and rebuild are :func:`ensure_herdr_workspace`'s
(#315): a repeat ``open --herdr`` never duplicates a workspace, it re-verifies
the recorded one and focuses it. This module owns layout, pane commands,
server availability, and focus.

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
session's server is down, ``open --herdr`` auto-starts it (``herdr
--session sandboxctl server start``) and re-reads readiness as data —
never exit codes (#313). An absent or below-floor binary is an actionable
error naming https://herdr.dev/tui/docs/install/ (never an auto-install).

**In-pane behaviour.** herdr sets ``HERDR_ENV=1`` in its panes; an
``open --herdr`` invoked from inside one splits the *current* pane
(``pane split --current``) instead of creating a workspace, records no
mapping, and never focuses.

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
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

import typer

from sandboxctl.herdr import HerdrClient, HerdrError, HerdrUnparsableOutputError
from sandboxctl.models import SUPPORTED_AGENTS

if TYPE_CHECKING:
    from sandboxctl.config import SandboxctlConfig

__all__ = [
    "HERDR_AGENT_VAR",
    "HERDR_ENV_VAR",
    "HerdrCockpitError",
    "SHELL_PANE_DIRECTION",
    "SHELL_PANE_RATIO",
    "agent_pane_command",
    "ensure_herdr_server",
    "herdr_agent_hint",
    "herdr_agent_open_flag",
    "open_herdr_cockpit",
    "shell_pane_command",
]

#: herdr sets this in every pane it runs; ``"1"`` means "inside a herdr pane".
HERDR_ENV_VAR = "HERDR_ENV"

#: The agent-kind hint herdr's detection reads from the wrapper process env.
HERDR_AGENT_VAR = "HERDR_AGENT"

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


def agent_pane_command(name: str, agent: str, *, new_session: bool = False) -> list[str]:
    """The agent pane's wrapper command (typed into the pane's shell).

    ``HERDR_AGENT`` is an inline shell assignment on this one command — the
    only place it exists — so herdr's exec-time env detection sees it while
    nothing is ever exported or persisted. The full ``sandboxctl open``
    runs inside the pane (health check, session resume, fallbacks included).
    """
    command = [f"{HERDR_AGENT_VAR}={herdr_agent_hint(agent)}", "sandboxctl", "open", name]
    flag = herdr_agent_open_flag(agent)
    if flag is not None:
        command.append(flag)
    if new_session:
        command.append("--new")
    _check_pane_command(command)
    return command


def shell_pane_command(name: str) -> list[str]:
    """The shell pane's command — no ``HERDR_AGENT`` (detection is agent-only)."""
    command = ["sandboxctl", "open", name, "--shell"]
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
    (never an auto-install). A down server is auto-started on the cockpit
    session and readiness is re-read as *data* (``server_status``); a start
    that fails, or a server that never comes up, is an actionable error.
    Exit codes are never branched on (#313).
    """
    from sandboxctl.herdr_workspace import HERDR_COCKPIT_SESSION

    version = client.ensure_available()
    status = client.server_status()
    if status.running:
        return version
    echo(f"herdr server (session '{HERDR_COCKPIT_SESSION}') is not running — starting it...")
    try:
        client.server_start()
    except HerdrError as exc:
        raise HerdrCockpitError(
            f"could not start the herdr server ({exc.code}: {exc.message}) — "
            f"start it manually with `herdr --session {HERDR_COCKPIT_SESSION} server start` and retry"
        ) from exc
    status = client.server_status()
    if not status.running:
        raise HerdrCockpitError(
            "the herdr server did not come up after "
            f"`herdr --session {HERDR_COCKPIT_SESSION} server start` (status: {status.status}) — "
            "start it manually and retry"
        )
    return version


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
                f"pane {pane}'s shell did not come up within {_PANE_SHELL_WAIT_SECONDS:.0f}s — "
                "the cockpit was not finished; re-run `sandboxctl open <name> --herdr`"
            )
        time.sleep(_PANE_SHELL_POLL_INTERVAL)


def _pane_run_checked(
    client: HerdrClient,
    pane: str,
    command: list[str],
    *,
    echo: Callable[[str], None] = typer.echo,
) -> None:
    """Run a command in a pane: wait for the shell, check the result, retry once."""
    _wait_for_pane_shell(client, pane)
    try:
        client.pane_run(pane, command)
    except HerdrError as exc:
        echo(f"  pane run into {pane} failed once ({exc.code}: {exc.message}); retrying after the shell settles...")
        _wait_for_pane_shell(client, pane)
        # A second failure propagates loudly: a silently missing pane
        # command is a broken cockpit, not a warning.
        client.pane_run(pane, command)


def _split_cockpit_panes(client: HerdrClient, *, pane: str | None = None, current: bool = False) -> tuple[str, str]:
    """Split a pane for the shell side; returns ``(agent pane, shell pane)``.

    The envelope's ``pane`` is the new (right-hand) pane; ``source`` is the
    pane that was split. An explicit split already knows its source, but a
    ``--current`` split needs the envelope to report it — without it the
    agent command could not be addressed, so the payload is rejected.
    """
    payload = client.pane_split(
        pane,
        current=current,
        direction=SHELL_PANE_DIRECTION,
        ratio=SHELL_PANE_RATIO,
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
# The cockpit flow
# ---------------------------------------------------------------------------


def open_herdr_cockpit(
    name: str,
    config: SandboxctlConfig,
    *,
    agent: str,
    new_session: bool = False,
    client: HerdrClient | None = None,
    inpane: bool | None = None,
    echo: Callable[[str], None] = typer.echo,
) -> None:
    """Build (or re-verify and focus) the sandbox's 2-pane herdr cockpit.

    Resolution of the agent happens in the caller (``open``): the recorded
    agent by default, an explicit ``--pi-only``/``--claude-only`` override
    otherwise. Raises :class:`HerdrCockpitError` /
    :class:`~sandboxctl.herdr.HerdrError` /
    :class:`~sandboxctl.herdr_workspace.HerdrIdentityError` /
    :class:`~sandboxctl.associations.AssociationStoreError` with actionable
    messages — callers turn them into CLI failures.
    """
    hint = herdr_agent_hint(agent)
    if client is None:
        from sandboxctl.herdr_workspace import default_herdr_client

        client = default_herdr_client()
    ensure_herdr_server(client, echo=echo)

    if inpane is None:
        inpane = os.environ.get(HERDR_ENV_VAR) == "1"
    if inpane:
        _open_in_current_pane(name, client, agent=hint, new_session=new_session, echo=echo)
        return

    from sandboxctl.herdr_workspace import ensure_herdr_workspace, release_herdr_workspace

    state = ensure_herdr_workspace(name, config, client=client, no_focus=True)
    if not state.created and len(state.panes) < 2:
        # Live but incomplete (an interrupted build): rebuild once so the
        # cockpit is whole instead of focusing a half-built workspace.
        echo(f"herdr workspace {state.workspace_id} is incomplete ({len(state.panes)} pane(s)); rebuilding...")
        release_herdr_workspace(name, config, client=client)
        state = ensure_herdr_workspace(name, config, client=client, no_focus=True)
    if state.created:
        if not state.panes:
            raise HerdrCockpitError(f"herdr workspace {state.workspace_id} was created without panes")
        agent_pane, shell_pane = _split_cockpit_panes(client, pane=state.panes[0])
        _pane_run_checked(client, agent_pane, agent_pane_command(name, hint, new_session=new_session), echo=echo)
        _pane_run_checked(client, shell_pane, shell_pane_command(name), echo=echo)
    # Focus last (and only out-of-pane): both panes exist and carry their
    # commands by the time the workspace takes the foreground.
    client.workspace_focus(state.workspace_id)
    echo(
        f"Herdr cockpit for '{name}' ready: workspace {state.workspace_id} focused "
        f"({state.detail}; agent left, sandbox shell right)"
    )


def _open_in_current_pane(
    name: str,
    client: HerdrClient,
    *,
    agent: str,
    new_session: bool,
    echo: Callable[[str], None],
) -> None:
    """Split the current pane into the cockpit: no workspace, no mapping, no focus."""
    echo(f"Splitting the current herdr pane into a cockpit for '{name}' (agent: {agent})...")
    agent_pane, shell_pane = _split_cockpit_panes(client, current=True)
    _pane_run_checked(client, agent_pane, agent_pane_command(name, agent, new_session=new_session), echo=echo)
    _pane_run_checked(client, shell_pane, shell_pane_command(name), echo=echo)
    echo(f"Herdr cockpit for '{name}' ready in the current pane (agent left, sandbox shell right)")
