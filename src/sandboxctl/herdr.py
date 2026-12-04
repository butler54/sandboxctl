"""Client seam for the Herdr TUI socket API (herdrdev/herdr >= 0.9.5).

Herdr (https://herdr.dev/tui/) is the terminal workspace manager for coding
agents. This module is the single seam between sandboxctl and the ``herdr``
CLI: every herdr invocation sandboxctl makes goes through :func:`_herdr_json`
or :func:`_herdr_run`, so error taxonomy, version gating, and schema
tolerance live in exactly one place. This is foundation work for the
``--herdr`` cockpit; nothing here is user-facing yet.

Not the Herdr GUI app, not herdr-core/``hc`` — the TUI's ``herdr`` CLI only.

Contract notes (spiked 2026-12-02 against herdr 0.9.5, see issue #313):

- ``herdr status server`` exits 0 even when the server is not running:
  readiness is *data* (``running`` / ``status`` / ``version``), never exit
  codes. Exit-code branching caused a real bug before (pi-extensions#22).
- CLI server errors are JSON on **stderr** with exit 1:
  ``{"id": ..., "error": {"code": ..., "message": ...}}``; syntax errors
  exit 2. ``FileNotFoundError`` (no binary) and unparsable output are
  distinct failures, not flavors of "command failed".
- Layout commands answer with JSON envelopes on stdout; ``pane run`` /
  ``send-text`` (and, since #315, ``workspace close`` /
  ``workspace report-metadata``; since #314 ``workspace focus`` and
  bare ``server``; since #317 the bare TUI) are payload-free (empty stdout
  on success) and must never be fed through ``json.loads`` — hence the two
  explicit helpers instead of a boolean ``expect_json`` flag. the bare TUI
  (``attach``) is additionally *interactive*: it inherits the caller's terminal (never
  captured) and returns the TUI's exit status as data. Since #316 the
  agent-detection verbs (``agent list`` / ``agent get`` /
  ``agent explain`` / ``server agent-manifests``) are envelope verbs on
  stdout, parsed with the same discipline. Live 0.9.5 wraps them under
  ``result``; ``agent list`` is ``result.agents[]`` keyed ``agent`` /
  ``agent_status`` / ``pane_id`` and the inspection verbs take
  ``agent get|explain <pane>`` (#356).
- Agent payloads may echo pane process environments: unparsable-output
  messages therefore never embed the raw payload or stdout (both are
  debug-logged instead), so a secret inside a malformed payload cannot
  leak through an error message.
- Herdr's schema may grow: parsers tolerate unknown fields and only
  require the fields this module actually consumes.
- A stale server binary (``server_binary_stale``) is tolerated — reported
  on :class:`ServerStatus`, never raised.

All herdr CLI shapes here are doc-derived (captured in issue #313); live
validation against a real binary is opt-in via #319. The fake-herdr test
fixtures under ``tests/data/herdr/`` are derived from the same shapes.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

logger = logging.getLogger(__name__)

__all__ = [
    "AGENT_NOT_FOUND",
    "HERDR_INSTALL_URL",
    "HERDR_MIN_VERSION",
    "AgentDetection",
    "AgentExplanation",
    "AgentListEntry",
    "AgentManifest",
    "CliHerdrClient",
    "HerdrBinaryMissingError",
    "HerdrClient",
    "HerdrError",
    "HerdrSyntaxError",
    "HerdrUnparsableOutputError",
    "HerdrVersionError",
    "MIN_VERSION_TEXT",
    "PaneProcessInfo",
    "ServerStatus",
    "parse_herdr_version",
    "resolve_herdr_binary",
]

#: Minimum herdr version sandboxctl supports (issue #313: version floor 0.9.5).
#: The ``[herdr] min_version`` config key (#317) may raise this floor per
#: client; this constant is the default and the lowest supported value.
HERDR_MIN_VERSION = (0, 9, 5)

#: The documented install/upgrade page, named by every actionable herdr
#: message (see https://herdr.dev/tui/docs/install/).
HERDR_INSTALL_URL = "https://herdr.dev/tui/docs/install/"

#: Human-readable floor for error messages.
MIN_VERSION_TEXT = ".".join(map(str, HERDR_MIN_VERSION))

#: Local socket calls; anything slower than this is a hang, not a slow server.
_DEFAULT_TIMEOUT_SECONDS = 30.0

# Taxonomy codes this module assigns itself. When herdr reports a JSON error
# envelope the code comes from herdr instead (e.g. ``server_not_running``).
HERDR_BINARY_MISSING = "herdr_binary_missing"
HERDR_TIMEOUT = "herdr_timeout"
HERDR_UNPARSABLE_OUTPUT = "herdr_unparsable_output"
HERDR_SYNTAX_ERROR = "herdr_syntax_error"
HERDR_UNEXPECTED_FAILURE = "herdr_unexpected_failure"
HERDR_VERSION_BELOW_FLOOR = "herdr_version_below_floor"

#: Herdr error code for a detected agent that no longer exists (doc-derived,
#: #316). Like ``workspace_not_found``/``pane_not_found`` it is a *gone*
#: signal, distinct from unknown states that must never read as gone.
AGENT_NOT_FOUND = "agent_not_found"

#: An injectable runner: full argv in, completed process out. Never raises
#: for a non-zero exit (taxonomy is this module's job), but may raise
#: ``FileNotFoundError`` / ``subprocess.TimeoutExpired`` / ``OSError``.
Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class HerdrError(Exception):
    """A herdr command failed.

    Carries the stable ``code`` / ``message`` pair: when herdr reports a
    JSON error envelope both come from herdr itself (e.g.
    ``server_not_running``); otherwise the code is one of this module's
    taxonomy codes (``herdr_binary_missing`` and friends).
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"[{code}] {message}")


class HerdrBinaryMissingError(HerdrError):
    """The herdr executable is not installed / not on PATH (FileNotFoundError)."""

    def __init__(self, message: str) -> None:
        super().__init__(HERDR_BINARY_MISSING, message)


class HerdrUnparsableOutputError(HerdrError):
    """Herdr produced output this module cannot parse (e.g. malformed JSON)."""

    def __init__(self, message: str) -> None:
        super().__init__(HERDR_UNPARSABLE_OUTPUT, message)


class HerdrSyntaxError(HerdrError):
    """Herdr rejected the invocation itself (exit 2: bad CLI usage)."""

    def __init__(self, message: str) -> None:
        super().__init__(HERDR_SYNTAX_ERROR, message)


class HerdrVersionError(HerdrError):
    """The installed herdr is older than the supported floor.

    Carries the parsed ``installed``/``floor`` version strings so callers
    can tailor the upgrade guidance to the install channel (#316 review):
    the default message names the install page only — brew/mise/nix
    installs must update through their package manager, and only a direct
    install may use ``herdr update``.
    """

    def __init__(self, message: str, *, installed: str = "", floor: str = "") -> None:
        super().__init__(HERDR_VERSION_BELOW_FLOOR, message)
        self.installed = installed
        self.floor = floor


@dataclass(frozen=True)
class ServerStatus:
    """Parsed ``herdr status server --json`` payload (exit code irrelevant).

    ``binary_stale`` reports a server older than the CLI
    (``server_binary_stale``); it is tolerated, never raised.
    """

    running: bool
    status: str
    version: str | None = None
    binary_stale: bool = False


@dataclass(frozen=True)
class PaneProcessInfo:
    """Parsed ``herdr pane process-info --pane <pane>`` payload.

    Live 0.9.5 answers ``result.process_info`` with ``pane_id`` and a
    ``foreground_processes`` list. A live pane always has at least one
    foreground process (its shell is one), so an empty/omitted list reads
    as the pane's process being gone. ``pid`` is the first foreground
    process's pid, falling back to ``shell_pid``; it is optional.
    """

    pane: str
    alive: bool
    pid: int | None = None


@dataclass(frozen=True)
class AgentListEntry:
    """One detected agent from ``herdr agent list`` (#316).

    Live 0.9.5 keys the listing as ``agent`` / ``agent_status`` /
    ``pane_id`` (#356); the inspection verbs address a pane
    (``agent get <pane>`` / ``agent explain <pane>``). The older
    ``kind`` / ``state`` / ``pane`` spellings and an ``id`` field are
    accepted alongside for fixtures and schema growth; an entry must carry
    a pane (``pane_id`` or ``pane``) or an ``id``, and :attr:`key` prefers
    the pane.
    """

    pane: str | None = None
    agent_id: str | None = None
    kind: str | None = None
    state: str | None = None

    @property
    def key(self) -> str:
        """The key the agent verbs address this agent by: the pane."""
        if self.pane:
            return self.pane
        if self.agent_id:
            return self.agent_id
        raise ValueError("agent list entry has neither a pane nor an id key")


@dataclass(frozen=True)
class AgentDetection:
    """Parsed ``herdr agent get <pane>`` payload (#316).

    Live 0.9.5 nests the facts under ``result.agent`` (the tagged
    ``agent_info`` response, #360); flat payloads remain accepted. ``pane``
    (``pane_id`` or ``pane``) or ``id`` is required; manifest facts are
    optional and degrade to ``None`` (printed as unknown, never guessed).
    """

    pane: str | None = None
    agent_id: str | None = None
    kind: str | None = None
    state: str | None = None
    manifest_source: str | None = None
    manifest_version: str | None = None


@dataclass(frozen=True)
class AgentExplanation:
    """Parsed ``herdr agent explain <pane> --json`` payload (#316).

    ``conclusion`` is the human-readable summary of how detection ended;
    ``steps`` are the ordered trail that led there. Live 0.9.5 prints the
    explain object itself and does not echo a pane/id, so both fields are
    synthesized when absent (#360). ``state``/``manifest_source``/
    ``manifest_version`` carry the live explain facts (doctor falls back to
    the manifest when ``agent get`` omits it). They may echo pane process
    argv/env, so callers render them through
    :func:`sandboxctl.redaction.redact_text`.
    """

    pane: str | None = None
    agent_id: str | None = None
    conclusion: str | None = None
    steps: tuple[str, ...] = ()
    state: str | None = None
    manifest_source: str | None = None
    manifest_version: str | None = None


@dataclass(frozen=True)
class AgentManifest:
    """One agent kind the herdr server can detect (#316).

    ``server agent-manifests`` lists the server's detection manifests
    (doc-derived: 23 kinds, with ``pi`` and ``opencode`` the kinds
    sandboxctl cockpits launch). Only ``kind`` is required; ``version``
    and ``source`` are reported when present.
    """

    kind: str
    version: str | None = None
    source: str | None = None


def _subprocess_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Default runner: capture text streams, keep non-zero exits, time out."""
    return subprocess.run(
        list(argv),
        check=False,
        capture_output=True,
        text=True,
        timeout=_DEFAULT_TIMEOUT_SECONDS,
    )


def _subprocess_interactive_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Runner for interactive verbs: the caller's terminal is inherited.

    ``attach`` hands the terminal to the herdr TUI, so streams must never
    be captured or piped, and no timeout applies — an interactive session
    is unbounded by design. Non-zero exits are still the caller's data.
    """
    return subprocess.run(list(argv), check=False, text=True)


def resolve_herdr_binary(name: str = "herdr") -> str:
    """Locate the herdr binary via ``shutil.which``.

    Raises :class:`HerdrBinaryMissingError` when the executable cannot be
    found, with the documented install channels in the message. An explicit
    path is returned as-is when executable, so tests can point at a fake.
    """
    path = shutil.which(name)
    if path is None:
        raise _binary_missing_error(name)
    return path


def _binary_missing_error(name: str, floor_text: str = MIN_VERSION_TEXT) -> HerdrBinaryMissingError:
    """The actionable missing-binary error, naming the required floor.

    ``floor_text`` is the client's effective ``[herdr] min_version`` (#317)
    when known; the module floor is the fallback for floor-less callers.
    """
    return HerdrBinaryMissingError(
        f"herdr executable {name!r} not found on PATH — install the Herdr TUI "
        f"(herdrdev/herdr >= {floor_text}) with `brew install herdr` or "
        "`curl -fsSL https://herdr.dev/install.sh | sh` "
        "(see https://herdr.dev/tui/docs/install/)"
    )


_VERSION_RE = re.compile(r"\d+(?:\.\d+)*")


def parse_herdr_version(text: str) -> tuple[int, ...]:
    """Extract a semantic version tuple from ``herdr --version`` output.

    Doc-derived shape: ``herdr 0.9.5``. Raises
    :class:`HerdrUnparsableOutputError` when no version is present.
    """
    match = _VERSION_RE.search(text)
    if match is None:
        raise HerdrUnparsableOutputError(f"could not parse a version from herdr output: {text.strip()!r}")
    return tuple(int(part) for part in match.group(0).split("."))


def _parse_error_envelope(stderr: str) -> tuple[str, str] | None:
    """Parse herdr's stderr error envelope; ``None`` when stderr is not one.

    Doc-derived shape: ``{"id": ..., "error": {"code": ..., "message": ...}}``.
    Unknown fields are ignored; a missing ``code``/``message`` is not an
    envelope.
    """
    try:
        envelope = json.loads(stderr)
    except ValueError:
        return None
    if not isinstance(envelope, dict):
        return None
    error = envelope.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    message = error.get("message")
    if not isinstance(code, str) or not isinstance(message, str):
        return None
    return code, message


def _describe(args: Sequence[str]) -> str:
    """Human-readable one-liner for error messages (never secrets)."""
    return " ".join(shlex.quote(str(part)) for part in args)


def _normalize_pane(pane: dict[str, Any]) -> dict[str, Any]:
    """Normalize a live ``PaneInfo`` to the ``id`` shape the cockpit uses.

    Live 0.9.5 keys panes as ``pane_id``; the cockpit/workspace layers
    (and their fixtures) key them as ``id``. Unknown fields are kept.
    """
    normalized = dict(pane)
    pane_id = pane.get("pane_id")
    if isinstance(pane_id, str) and pane_id and "id" not in normalized:
        normalized["id"] = pane_id
    return normalized


def _normalize_workspace(workspace: dict[str, Any], panes: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize a live ``WorkspaceInfo`` + panes to the ``id``/``name`` shape.

    Live 0.9.5 keys workspaces as ``workspace_id``/``label`` and does not
    embed a pane list (``pane list`` carries it). The rest of sandboxctl
    expects ``id``/``name``/``panes``; unknown fields are kept.
    """
    normalized = dict(workspace)
    workspace_id = workspace.get("workspace_id")
    if isinstance(workspace_id, str) and workspace_id:
        normalized["id"] = workspace_id
    label = workspace.get("label")
    if isinstance(label, str):
        normalized["name"] = label
    normalized["panes"] = [_normalize_pane(pane) for pane in panes]
    return normalized


def _invoke(args: Sequence[str], runner: Runner) -> subprocess.CompletedProcess[str]:
    """Run argv through the injectable runner, mapping start-up failures.

    Non-zero exits are the caller's problem (they carry the taxonomy); only
    failures to *run* at all are mapped here.
    """
    try:
        return runner(list(args))
    except FileNotFoundError as exc:
        raise HerdrBinaryMissingError(f"herdr executable not found: {_describe(args[:1])}") from exc
    except subprocess.TimeoutExpired as exc:
        raise HerdrError(HERDR_TIMEOUT, f"herdr command timed out: {_describe(args)}") from exc
    except OSError as exc:
        raise HerdrError(HERDR_UNEXPECTED_FAILURE, f"herdr command could not start: {exc}") from exc


def _raise_for_exit(result: subprocess.CompletedProcess[str], args: Sequence[str]) -> None:
    """Map a non-zero exit onto the error taxonomy; always raises.

    Exit 2 is a syntax error (herdr rejected the invocation). Any other
    non-zero exit is a server-side failure: when stderr carries a JSON
    error envelope its ``code``/``message`` become the :class:`HerdrError`
    (e.g. ``server_not_running``); otherwise the failure is opaque.
    """
    details = result.stderr.strip() or result.stdout.strip()
    if result.returncode == 2:
        message = f"herdr rejected the invocation (exit 2): {_describe(args)}"
        if details:
            message = f"{message}: {details}"
        raise HerdrSyntaxError(message)
    envelope = _parse_error_envelope(result.stderr)
    if envelope is not None:
        code, message = envelope
        raise HerdrError(code, message)
    message = f"herdr command failed (exit {result.returncode}): {_describe(args)}"
    if details:
        message = f"{message}: {details}"
    raise HerdrError(HERDR_UNEXPECTED_FAILURE, message)


def _herdr_json(args: Sequence[str], runner: Runner = _subprocess_runner) -> dict[str, Any]:
    """Run a herdr verb that answers with a JSON envelope on stdout.

    For verbs that print a JSON object (``status server --json``, ``workspace
    create``, ...). 0.9.5 accepts ``--json`` only on ``status server``,
    ``server agent-manifests``, and ``agent explain``; the other verbs emit
    the envelope by default, and ``agent explain --json`` prints a flat
    explain object rather than an envelope (#360).
    Never use for payload-free verbs (``pane run``, ``send-text``): their
    empty success payloads must not go through ``json.loads`` — that
    ambiguity is exactly why this function exists separately from
    :func:`_herdr_run` (no boolean ``expect_json``).

    Requires a JSON object envelope; tolerates unknown fields inside it.
    Unparsable output is reported without the raw payload: agent
    payloads may echo pane process environments, so a secret inside a
    malformed payload must never leak through the error message (the raw
    output is debug-logged instead, #316 review).
    """
    result = _invoke(args, runner)
    if result.returncode != 0:
        _raise_for_exit(result, args)
    try:
        payload = json.loads(result.stdout)
    except ValueError as exc:
        logger.debug("herdr unparsable JSON payload for %s: %r", _describe(args), result.stdout)
        raise HerdrUnparsableOutputError(
            f"herdr did not return parsable JSON for {_describe(args)} (raw output withheld)"
        ) from exc
    if not isinstance(payload, dict):
        logger.debug("herdr non-object JSON payload for %s: %r", _describe(args), result.stdout)
        raise HerdrUnparsableOutputError(f"herdr returned a non-object JSON payload for {_describe(args)}")
    # Live 0.9.5 envelope verbs wrap the payload under ``result`` (e.g.
    # ``agent list``, ``server agent-manifests``); flat fixtures remain
    # accepted for compatibility (#356).
    nested = payload.get("result")
    return nested if isinstance(nested, dict) else payload


def _herdr_run(args: Sequence[str], runner: Runner = _subprocess_runner) -> int:
    """Run a payload-free herdr verb (``pane run``, ``send-text``) for its exit code.

    Success is exit 0 with an empty payload — the exit status *is* the
    result, and stdout is never parsed. Classifiable failures still raise
    (missing binary, timeout, exit-1 error envelope, exit-2 syntax error);
    only a successful run returns.
    """
    result = _invoke(args, runner)
    if result.returncode != 0:
        _raise_for_exit(result, args)
    return result.returncode


def _spawn_detached(argv: Sequence[str]) -> None:
    """Spawn a long-running herdr process (the bare ``server`` verb) detached.

    ``herdr [--session X] server`` runs the server in the foreground, so it
    must never be run through the blocking runner (#356: the old
    ``server start`` subcommand does not exist and a synchronous call would
    hang). The process is fully detached with stdio to devnull; readiness is
    re-read as data afterwards.
    """
    try:
        subprocess.Popen(  # noqa: S603 - fixed argv list, no shell
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        raise HerdrError(HERDR_UNEXPECTED_FAILURE, f"failed to start herdr server: {exc}") from exc


@runtime_checkable
class HerdrClient(Protocol):
    """The seam: everything sandboxctl may ask the Herdr TUI to do.

    Implementations raise :class:`HerdrError` subclasses for failures —
    never sentinel values — and never branch readiness on exit codes.
    """

    def ensure_available(self) -> str:
        """Verify the binary exists and meets the version floor.

        The floor is the client's ``min_version`` (the ``[herdr]`` config
        key, #317) or the module default. Returns the installed version
        string; raises :class:`HerdrBinaryMissingError` /
        :class:`HerdrVersionError` / :class:`HerdrUnparsableOutputError`.
        """
        ...

    def server_status(self) -> ServerStatus:
        """Readiness from ``herdr status server --json`` (data, never exit codes)."""
        ...

    def workspace_create(self, name: str, *, no_focus: bool = False) -> dict[str, Any]:
        """Create a workspace; returns the JSON envelope (unknown fields kept).

        0.9.5 shapes the label as an option (``workspace create --label
        <name>``); ``no_focus`` adds ``--no-focus`` so the cockpit (#314)
        can build both panes before the workspace is focused.
        """
        ...

    def workspace_get(self, workspace: str) -> dict[str, Any]:
        """Fetch a workspace by id; raises HerdrError (workspace_not_found) when gone."""
        ...

    def workspace_close(self, workspace: str) -> int:
        """Close a workspace — payload-free verb: empty stdout on success."""
        ...

    def workspace_focus(self, workspace: str) -> int:
        """Focus a workspace — payload-free verb: empty stdout on success (#314)."""
        ...

    def workspace_report_metadata(self, workspace: str, *, source: str, token: str) -> int:
        """Stamp metadata server-side — payload-free verb (issue #315)."""
        ...

    def server_start(self) -> int:
        """Start the session's server — payload-free verb (#314).

        Readiness after the start is re-read as *data* via
        ``server_status``; a zero exit only proves the start command was
        accepted, never that the server came up.
        """
        ...

    def pane_split(
        self,
        pane: str | None = None,
        *,
        current: bool = False,
        direction: str = "right",
        ratio: float = 0.38,
        no_focus: bool = True,
    ) -> dict[str, Any]:
        """Split a pane; returns the JSON envelope (unknown fields kept).

        The envelope carries the new pane under ``pane`` and the pane that
        was split under ``source`` — a ``--current`` split's caller needs
        the source id to run the agent command into it (#314).
        """
        ...

    def pane_run(self, pane: str, command: Sequence[str]) -> int:
        """Run a command in a pane (payload-free verb: empty stdout on success).

        ``pane run <pane> <command>...`` has no ``--`` separator and types the
        words into the pane's shell, so ``command`` must start with a plain
        program name (#363).
        """
        ...

    def pane_send_text(self, pane: str, text: str) -> int:
        """Send raw text to a pane (payload-free verb: empty stdout on success)."""
        ...

    def pane_process_info(self, pane: str) -> PaneProcessInfo:
        """Liveness of a pane's process from ``pane process-info --pane`` (data)."""
        ...

    def agent_list(self) -> tuple[AgentListEntry, ...]:
        """Detected agents from ``agent list`` (live ``result.agents[]``)."""
        ...

    def agent_get(self, pane: str) -> AgentDetection:
        """One pane's detection facts: manifest source/version, final state."""
        ...

    def agent_explain(self, pane: str) -> AgentExplanation:
        """How a pane's agent detection concluded, from ``agent explain --json``."""
        ...

    def agent_manifests(self) -> tuple[AgentManifest, ...]:
        """Agent kinds the server can detect (``server agent-manifests --json``)."""
        ...

    def attach(self) -> int:
        """Attach the Herdr TUI to the session — interactive, payload-free.

        Runs the bare ``herdr [--session <name>]`` (0.9.5 has no ``attach``
        subcommand) with the caller's terminal
        inherited (never captured), so the TUI takes over until the user
        leaves it. The TUI's exit status is *data* the caller propagates —
        unlike every other verb it is not mapped onto the error taxonomy —
        while start-up failures (missing binary, OS errors) still raise.
        """
        ...


class CliHerdrClient:
    """Concrete :class:`HerdrClient` driving the ``herdr`` CLI.

    The runner (subprocess) and binary finder are injectable so tests can
    use fakes without a herdr install. ``session`` selects a named herdr
    session (``herdr --session <name>``, socket under
    ``~/.config/herdr/sessions/<name>/herdr.sock``) — the isolation the
    live smoke tests will use (#319).
    """

    def __init__(
        self,
        *,
        binary: str = "herdr",
        session: str | None = None,
        runner: Runner = _subprocess_runner,
        finder: Callable[[str], str | None] = shutil.which,
        min_version: str | None = None,
        interactive_runner: Runner = _subprocess_interactive_runner,
        server_spawner: Callable[[Sequence[str]], None] | None = None,
    ) -> None:
        self._binary = binary
        self._session = session
        self._runner = runner
        self._finder = finder
        # The [herdr] min_version config key (#317) raises the floor above
        # the module default; an unparseable value fails loudly here. A
        # configured floor below the module minimum is clamped up: the
        # client seam's shapes require at least HERDR_MIN_VERSION.
        parsed_floor = parse_herdr_version(min_version) if min_version else HERDR_MIN_VERSION
        self._min_version = max(parsed_floor, HERDR_MIN_VERSION)
        self._interactive_runner = interactive_runner
        # The bare ``server`` verb is long-running; it is spawned detached
        # rather than run through the blocking runner (#356). Injectable so
        # tests never spawn a real daemon.
        self._server_spawner: Callable[[Sequence[str]], None] = server_spawner or _spawn_detached

    def _argv(self, args: Sequence[str]) -> list[str]:
        argv = [self._binary]
        if self._session is not None:
            argv.extend(["--session", self._session])
        argv.extend(str(part) for part in args)
        return argv

    def resolve_binary(self) -> str | None:
        """The resolved binary path, or ``None`` when not found (#316).

        The same discovery :meth:`ensure_available` gates on (config-aware
        via ``[herdr] binary``), exposed for install-channel detection:
        doctor classifies the *resolved* path, never the configured name.
        """
        return self._finder(self._binary)

    @property
    def session(self) -> str | None:
        """The named herdr session this client talks to (None: the default).

        The session every ``--session``-scoped verb runs on — the cockpit
        session in production, the live smoke's isolated session in #319.
        Exposed so callers can name it in guidance messages instead of
        hardcoding the cockpit session.
        """
        return self._session

    def ensure_available(self) -> str:
        """Binary discovery (``shutil.which``) + the configured version floor."""
        path = self._finder(self._binary)
        if path is None:
            raise _binary_missing_error(self._binary, ".".join(map(str, self._min_version)))
        result = _invoke([path, "--version"], self._runner)
        if result.returncode != 0:
            _raise_for_exit(result, ["herdr", "--version"])
        version_text = parse_herdr_version(result.stdout)
        if version_text < self._min_version:
            floor_text = ".".join(map(str, self._min_version))
            installed_text = ".".join(map(str, version_text))
            # Channel-neutral by design (#316 review): brew/mise/nix
            # installs must update through their package manager while a
            # direct install may use `herdr update`, so the caller tailors
            # the upgrade guidance using the structured fields.
            raise HerdrVersionError(
                f"herdr {installed_text} is older than the required floor "
                f"{floor_text} — upgrade herdr (see {HERDR_INSTALL_URL})",
                installed=installed_text,
                floor=floor_text,
            )
        return ".".join(map(str, version_text))

    def server_status(self) -> ServerStatus:
        """Parse ``running`` / ``status`` / ``version``; never the exit code.

        ``status server`` exits 0 even when the server is not running, so
        the payload is the only truth. A stale server binary
        (``server_binary_stale``) is tolerated and reported, not raised.
        """
        payload = _herdr_json(self._argv(["status", "server", "--json"]), runner=self._runner)
        running = payload.get("running")
        status = payload.get("status")
        if not isinstance(running, bool) or not isinstance(status, str):
            raise HerdrUnparsableOutputError(
                "herdr status server payload lacks the required 'running' (bool) "
                f"and 'status' (str) fields: {payload!r}"
            )
        version = payload.get("version")
        binary_stale = status == "server_binary_stale" or payload.get("binary_stale") is True
        return ServerStatus(
            running=running,
            status=status,
            version=version if isinstance(version, str) else None,
            binary_stale=binary_stale,
        )

    def workspace_create(self, name: str, *, no_focus: bool = False) -> dict[str, Any]:
        """Create a workspace and return the normalized ``id``/``panes`` shape.

        0.9.5 shapes the label as an option — ``workspace create --label
        <name>`` — and ``no_focus`` appends ``--no-focus`` so the cockpit
        (#314) can build both panes before the workspace is focused. Live
        0.9.5 answers ``result.workspace_created`` with a ``WorkspaceInfo``
        (``workspace_id``/``label``, no pane list) plus the ``root_pane``;
        :func:`_normalize_workspace` restores the contract the cockpit uses.
        Flat payloads (older fixtures) pass through unchanged.
        """
        args = ["workspace", "create", "--label", name]
        if no_focus:
            args.append("--no-focus")
        payload = _herdr_json(self._argv(args), runner=self._runner)
        workspace = payload.get("workspace")
        if not isinstance(workspace, dict):
            return payload
        root = payload.get("root_pane")
        if isinstance(root, dict):
            normalized_root = _normalize_pane(root)
            if not isinstance(normalized_root.get("id"), str) or not normalized_root["id"]:
                raise HerdrUnparsableOutputError(
                    "herdr workspace create payload has a 'root_pane' without a usable 'pane_id' (str)"
                )
            panes = [normalized_root]
        else:
            pane_count = workspace.get("pane_count")
            if isinstance(pane_count, int) and pane_count > 0:
                raise HerdrUnparsableOutputError(
                    "herdr workspace create payload lacks a usable 'root_pane' (object) "
                    f"for a workspace reporting {pane_count} pane(s)"
                )
            panes = []
        normalized = _normalize_workspace(workspace, panes)
        if not isinstance(normalized.get("id"), str) or not normalized["id"]:
            raise HerdrUnparsableOutputError(
                "herdr workspace create payload lacks a usable 'workspace.workspace_id' (str) field"
            )
        return normalized

    def workspace_get(self, workspace: str) -> dict[str, Any]:
        """Fetch a workspace and its panes as the normalized ``id``/``panes`` shape.

        Live 0.9.5 answers ``result.workspace_info`` with a ``WorkspaceInfo``
        that carries ``pane_count`` but no pane list, so the panes are read
        separately via ``pane list --workspace <id>``. Flat payloads (older
        fixtures) pass through unchanged.
        """
        payload = _herdr_json(self._argv(["workspace", "get", workspace]), runner=self._runner)
        live_workspace = payload.get("workspace")
        if not isinstance(live_workspace, dict):
            return payload
        workspace_id = live_workspace.get("workspace_id")
        if not isinstance(workspace_id, str) or not workspace_id:
            raise HerdrUnparsableOutputError(
                "herdr workspace get payload lacks a usable 'workspace.workspace_id' (str) field"
            )
        pane_payload = _herdr_json(self._argv(["pane", "list", "--workspace", workspace_id]), runner=self._runner)
        live_panes = pane_payload.get("panes")
        if not isinstance(live_panes, list):
            raise HerdrUnparsableOutputError("herdr pane list payload lacks the required 'panes' (list) field")
        panes: list[dict[str, Any]] = []
        for index, pane in enumerate(live_panes):
            if not isinstance(pane, dict):
                raise HerdrUnparsableOutputError(f"herdr pane list entry {index} is not an object")
            panes.append(pane)
        pane_count = live_workspace.get("pane_count")
        if isinstance(pane_count, int) and pane_count > 0 and not panes:
            # Never let an unreadable pane list read as a valid empty
            # workspace: ensure_herdr_workspace would close a live one.
            # A *partial* list is tolerated: pane_count can momentarily
            # exceed the panes `pane list` resolves during a launch race.
            raise HerdrUnparsableOutputError(
                f"herdr pane list returned no panes for a workspace reporting {pane_count} pane(s)"
            )
        return _normalize_workspace(live_workspace, panes)

    def workspace_close(self, workspace: str) -> int:
        """Close a workspace — payload-free; stdout is never parsed."""
        return _herdr_run(self._argv(["workspace", "close", workspace]), runner=self._runner)

    def workspace_focus(self, workspace: str) -> int:
        """Focus a workspace — payload-free; stdout is never parsed (#314)."""
        return _herdr_run(self._argv(["workspace", "focus", workspace]), runner=self._runner)

    def server_start(self) -> int:
        """Start the session's server detached — see ``_spawn_detached`` (#356).

        Live 0.9.5 has no ``server start`` subcommand: the verb is the bare
        ``server``, which runs in the foreground and must be detached.
        Readiness afterwards is re-read as data via :meth:`server_status` —
        a successful spawn never proves the server came up.
        """
        self._server_spawner(self._argv(["server"]))
        return 0

    def workspace_report_metadata(self, workspace: str, *, source: str, token: str) -> int:
        """Stamp workspace metadata server-side — payload-free (issue #315).

        Doc-derived argv (no ``--json``): ``workspace report-metadata <id>
        --source <source> --token <token>``. Like ``pane run`` it succeeds
        with an empty payload, so it goes through :func:`_herdr_run`.
        """
        return _herdr_run(
            self._argv(["workspace", "report-metadata", workspace, "--source", source, "--token", token]),
            runner=self._runner,
        )

    def pane_split(
        self,
        pane: str | None = None,
        *,
        current: bool = False,
        direction: str = "right",
        ratio: float = 0.38,
        no_focus: bool = True,
    ) -> dict[str, Any]:
        """Split a pane (doc-derived argv; live validation in #319).

        0.9.5 primitive the cockpit builds its 2-pane layout with (#314):
        ``pane split <pane> --direction <d> --ratio <r> --no-focus``, or
        ``pane split --current ...`` from inside a herdr pane. 0.9.5 prints
        the JSON envelope by default and rejects ``--json`` here (#360).
        Live 0.9.5 answers ``result.pane_info`` with a ``PaneInfo``; the
        normalized payload exposes the new pane under ``pane`` and the split
        origin under ``source``. A ``--current`` split resolves the caller
        pane first via ``pane current`` (the CLI's own ``HERDR_PANE_ID``
        lookup). Unknown fields are kept.
        """
        if current == (pane is not None):
            raise ValueError("pane_split takes exactly one of pane or current=True")
        source = pane
        if current:
            # The in-pane flow is gated on HERDR_ENV=1, where herdr sets
            # HERDR_PANE_ID: using it avoids a TOCTOU between the origin
            # lookup and the split. Fall back to ``pane current`` (which
            # resolves the same env var) when it is absent (#360 review).
            source = os.environ.get("HERDR_PANE_ID", "").strip() or None
            if not isinstance(source, str) or not source:
                current_payload = _herdr_json(self._argv(["pane", "current"]), runner=self._runner)
                current_pane = current_payload.get("pane")
                source = current_pane.get("pane_id") if isinstance(current_pane, dict) else None
                if not isinstance(source, str) or not source:
                    raise HerdrUnparsableOutputError(
                        "herdr pane current payload lacks a usable 'pane.pane_id' (str) field"
                    )
        args = ["pane", "split", "--current" if current else str(pane)]
        # ``:g`` keeps the argv stable for any float input (0.38 stays
        # "0.38", 1/3 becomes "0.333333") — never a repr artifact like
        # "0.38000000000000001" (#317 review).
        args.extend(["--direction", direction, "--ratio", f"{ratio:g}"])
        if no_focus:
            args.append("--no-focus")
        payload = _herdr_json(self._argv(args), runner=self._runner)
        pane_info = payload.get("pane")
        if not isinstance(pane_info, dict):
            return payload
        new_pane = pane_info.get("pane_id")
        if not isinstance(new_pane, str) or not new_pane:
            raise HerdrUnparsableOutputError("herdr pane split payload lacks a usable 'pane.pane_id' (str) field")
        normalized = _normalize_pane(pane_info)
        normalized["pane"] = new_pane
        normalized["source"] = source
        return normalized

    def pane_run(self, pane: str, command: Sequence[str]) -> int:
        """Run a command in a pane — payload-free; stdout is never parsed.

        0.9.5 is ``pane run <pane> <command>...``: there is no ``--``
        separator, and every word is typed into the pane's shell — a literal
        ``--`` would run as a command (#363).
        """
        # No separator means a leading-dash token would parse as a herdr
        # option instead of a command word, so the command must start with a
        # plain program name (#363).
        if command and command[0].startswith("-"):
            raise ValueError(f"herdr pane command must start with a program name, not an option: {command[0]!r}")
        return _herdr_run(self._argv(["pane", "run", pane, *command]), runner=self._runner)

    def pane_send_text(self, pane: str, text: str) -> int:
        """Send raw text to a pane — payload-free; stdout is never parsed."""
        return _herdr_run(self._argv(["send-text", pane, "--text", text]), runner=self._runner)

    def pane_process_info(self, pane: str) -> PaneProcessInfo:
        """Parse ``result.process_info`` liveness; never the exit code.

        0.9.5 addresses the pane by option — ``pane process-info --pane
        <pane>`` (a positional target is rejected, #360) — and answers
        ``result.process_info`` with ``pane_id`` plus a
        ``foreground_processes`` list. A live pane always has a foreground
        process (its shell), so an empty/omitted list reads as the pane's
        process being gone. Like ``status server``, liveness is *data*;
        an unusable shape is unparsable output rather than a guess.
        Payload contents never enter error messages: ``argv``/``cwd`` may
        carry secrets.
        """
        payload = _herdr_json(self._argv(["pane", "process-info", "--pane", pane]), runner=self._runner)
        process_info = payload.get("process_info")
        if not isinstance(process_info, dict):
            raise HerdrUnparsableOutputError(
                "herdr pane process-info payload lacks the required 'process_info' (object) field"
            )
        pane_id = process_info.get("pane_id")
        if not isinstance(pane_id, str) or not pane_id:
            raise HerdrUnparsableOutputError(
                "herdr pane process-info payload lacks the required 'process_info.pane_id' (str) field"
            )
        foreground = process_info.get("foreground_processes", [])
        if not isinstance(foreground, list):
            raise HerdrUnparsableOutputError(
                "herdr pane process-info payload has a non-list 'process_info.foreground_processes' field"
            )
        pid: int | None = None
        if foreground and isinstance(foreground[0], dict):
            candidate = foreground[0].get("pid")
            pid = candidate if isinstance(candidate, int) else None
        if pid is None:
            shell_pid = process_info.get("shell_pid")
            pid = shell_pid if isinstance(shell_pid, int) else None
        return PaneProcessInfo(pane=pane_id, alive=bool(foreground), pid=pid)

    def agent_list(self) -> tuple[AgentListEntry, ...]:
        """Parse ``agent list``; the pane mapping is data, never exit codes.

        Live 0.9.5 envelope verb: ``result.agents[]`` keyed ``agent`` /
        ``agent_status`` / ``pane_id`` (#356); the older ``kind`` / ``state``
        / ``pane`` spellings remain accepted. Each entry must carry a pane
        (``pane_id`` or ``pane``) or an ``id`` key (both str) — the pane is
        what doctor maps panes onto, and :attr:`AgentListEntry.key` prefers it. Payload
        contents never enter error messages: agent payloads may echo pane
        process environments, so raw entries are debug-logged only.
        """
        payload = _herdr_json(self._argv(["agent", "list"]), runner=self._runner)
        agents = payload.get("agents")
        if not isinstance(agents, list):
            logger.debug("herdr agent list payload: %r", payload)
            raise HerdrUnparsableOutputError("herdr agent list payload lacks the required 'agents' (list) field")
        entries: list[AgentListEntry] = []
        for index, entry in enumerate(agents):
            if not isinstance(entry, dict):
                logger.debug("herdr agent list entry %d: %r", index, entry)
                raise HerdrUnparsableOutputError(f"herdr agent list entry {index} is not an object")
            # Live 0.9.5 keys the listing as agent/agent_status/pane_id
            # (#356); the older pane/kind/state/id spellings stay accepted
            # for fixtures and schema growth.
            pane = entry.get("pane_id", entry.get("pane"))
            agent_id = entry.get("id")
            has_pane = isinstance(pane, str) and bool(pane)
            has_id = isinstance(agent_id, str) and bool(agent_id)
            if not has_pane and not has_id:
                logger.debug("herdr agent list entry %d: %r", index, entry)
                raise HerdrUnparsableOutputError(f"herdr agent list entry {index} lacks a 'pane_id' or 'id' (str) key")
            kind = entry.get("agent", entry.get("kind"))
            state = entry.get("agent_status", entry.get("state"))
            entries.append(
                AgentListEntry(
                    pane=pane if has_pane else None,
                    agent_id=agent_id if has_id else None,
                    kind=kind if isinstance(kind, str) else None,
                    state=state if isinstance(state, str) else None,
                )
            )
        return tuple(entries)

    def agent_get(self, pane: str) -> AgentDetection:
        """Parse manifest source/version and the final state; never exit codes.

        Doc-derived argv (envelope verb), pane-keyed (#314 docs):
        ``agent get <pane>`` — callers pass the listing's key
        (:attr:`AgentListEntry.key`). At least one key echo
        (``pane``/``id``) is required; the manifest facts doctor reports
        degrade to ``None`` rather than being guessed, and payload
        contents never enter error messages.
        """
        payload = _herdr_json(self._argv(["agent", "get", pane]), runner=self._runner)
        # Live 0.9.5 wraps the facts as ``result.agent`` (the tagged
        # ``agent_info`` response, #360); flat payloads stay accepted.
        nested = payload.get("agent")
        if isinstance(nested, dict):
            payload = nested
        # Live 0.9.5 uses pane_id/agent/agent_status (#356); accept the
        # older spellings too.
        pane_echo = payload.get("pane_id", payload.get("pane"))
        agent_id = payload.get("id")
        has_pane = isinstance(pane_echo, str) and bool(pane_echo)
        has_id = isinstance(agent_id, str) and bool(agent_id)
        if not has_pane and not has_id:
            logger.debug("herdr agent get payload: %r", payload)
            raise HerdrUnparsableOutputError("herdr agent get payload lacks a 'pane_id' or 'id' (str) key echo")
        kind = payload.get("agent", payload.get("kind"))
        state = payload.get("agent_status", payload.get("state"))
        manifest = payload.get("manifest")
        manifest_source = manifest.get("source") if isinstance(manifest, dict) else None
        manifest_version = manifest.get("version") if isinstance(manifest, dict) else None
        return AgentDetection(
            pane=pane_echo if has_pane else None,
            agent_id=agent_id if has_id else None,
            kind=kind if isinstance(kind, str) else None,
            state=state if isinstance(state, str) else None,
            manifest_source=manifest_source if isinstance(manifest_source, str) else None,
            manifest_version=manifest_version if isinstance(manifest_version, str) else None,
        )

    def agent_explain(self, pane: str) -> AgentExplanation:
        """Parse the detection trail; never exit codes.

        ``agent explain <pane> --json``. 0.9.5 accepts ``--json`` here and
        its default output is human-readable text, so the flag is required.
        Live 0.9.5 prints the explain object itself (no envelope, no
        ``pane_id``/``id``, and no ``conclusion``/``steps``): the summary is
        synthesized from ``state``/``manifest_source``/``manifest_version``
        and ``matched_rule``, and the trail from ``evaluated_rules``.
        Older flat payloads keep their explicit ``conclusion``/``steps``.
        The result may echo pane process argv/env — callers render it
        through :func:`sandboxctl.redaction.redact_text`.
        """
        payload = _herdr_json(self._argv(["agent", "explain", pane, "--json"]), runner=self._runner)
        nested = payload.get("explain")
        if isinstance(nested, dict):
            payload = nested
        pane_echo = payload.get("pane_id", payload.get("pane"))
        agent_id = payload.get("id")
        conclusion = payload.get("conclusion")
        steps = payload.get("steps")
        if steps is not None and (not isinstance(steps, list) or not all(isinstance(step, str) for step in steps)):
            logger.debug("herdr agent explain steps: %r", steps)
            raise HerdrUnparsableOutputError("herdr agent explain 'steps' is not a list of strings")
        state = payload.get("state")
        evaluated = payload.get("evaluated_rules")
        if (
            not isinstance(conclusion, str)
            and not isinstance(state, str)
            and not isinstance(evaluated, list)
            and not isinstance(steps, list)
        ):
            logger.debug("herdr agent explain payload: %r", payload)
            raise HerdrUnparsableOutputError(
                "herdr agent explain payload carries no 'conclusion', 'state', 'evaluated_rules', or 'steps'"
            )
        if not isinstance(conclusion, str) or not conclusion:
            conclusion = self._explain_summary(payload)
        if not isinstance(steps, list):
            steps = self._explain_steps(payload)
        manifest_source = payload.get("manifest_source")
        manifest_version = payload.get("manifest_version")
        return AgentExplanation(
            pane=pane_echo if isinstance(pane_echo, str) and pane_echo else None,
            agent_id=agent_id if isinstance(agent_id, str) and agent_id else None,
            conclusion=conclusion if isinstance(conclusion, str) and conclusion else None,
            steps=tuple(steps),
            state=state if isinstance(state, str) and state else None,
            manifest_source=manifest_source if isinstance(manifest_source, str) else None,
            manifest_version=manifest_version if isinstance(manifest_version, str) else None,
        )

    @staticmethod
    def _explain_summary(payload: dict[str, Any]) -> str | None:
        """Human-readable summary for the live explain object (#360)."""
        parts: list[str] = []
        state = payload.get("state")
        if isinstance(state, str) and state:
            parts.append(f"state {state}")
        source = payload.get("manifest_source")
        version = payload.get("manifest_version")
        manifest = " ".join(part for part in (source, version) if isinstance(part, str) and part)
        if manifest:
            parts.append(f"manifest {manifest}")
        rule = payload.get("matched_rule")
        if isinstance(rule, dict) and isinstance(rule.get("id"), str) and rule["id"]:
            parts.append(f"matched rule {rule['id']}")
        for key, label in (("fallback_reason", "fallback"), ("warning", "warning")):
            value = payload.get(key)
            if isinstance(value, str) and value:
                parts.append(f"{label}: {value}")
        return "; ".join(parts) or None

    @staticmethod
    def _explain_steps(payload: dict[str, Any]) -> list[str]:
        """Detection trail from live ``evaluated_rules`` (#360)."""
        evaluated = payload.get("evaluated_rules")
        if not isinstance(evaluated, list):
            return []
        matched = [
            f"rule {rule['id']} matched"
            for rule in evaluated
            if isinstance(rule, dict) and rule.get("matched") is True and isinstance(rule.get("id"), str)
        ]
        return matched or (["no rule matched"] if evaluated else [])

    def agent_manifests(self) -> tuple[AgentManifest, ...]:
        """Parse the server's detection-manifest listing; never exit codes.

        Doc-derived argv (envelope verb): ``server agent-manifests --json``.
        Each entry must carry a ``kind`` (str); ``version``/``source`` are
        reported when present. Payload contents never enter error
        messages (raw entries are debug-logged only).
        """
        payload = _herdr_json(self._argv(["server", "agent-manifests", "--json"]), runner=self._runner)
        # Live 0.9.5: ``result.manifests[]`` keyed ``agent`` with
        # ``active_version``/``source`` (#356). The older agents/kind/version
        # spellings stay accepted for fixtures and schema growth.
        agents = payload.get("manifests", payload.get("agents"))
        if not isinstance(agents, list):
            logger.debug("herdr agent-manifests payload: %r", payload)
            raise HerdrUnparsableOutputError(
                "herdr server agent-manifests payload lacks the required 'manifests' (list) field"
            )
        manifests: list[AgentManifest] = []
        for index, entry in enumerate(agents):
            if not isinstance(entry, dict):
                logger.debug("herdr agent manifest entry %d: %r", index, entry)
                raise HerdrUnparsableOutputError(f"herdr agent manifest entry {index} is not an object")
            kind = entry.get("agent", entry.get("kind"))
            if not isinstance(kind, str) or not kind:
                logger.debug("herdr agent manifest entry %d: %r", index, entry)
                raise HerdrUnparsableOutputError(
                    f"herdr agent manifest entry {index} lacks the required 'agent' (str) field"
                )
            version = entry.get("active_version", entry.get("version"))
            source = entry.get("source")
            manifests.append(
                AgentManifest(
                    kind=kind,
                    version=version if isinstance(version, str) else None,
                    source=source if isinstance(source, str) else None,
                )
            )
        return tuple(manifests)

    def attach(self) -> int:
        """Attach the TUI to the client's session — interactive, payload-free (#317).

        Live 0.9.5 has no ``attach`` subcommand: the bare
        ``herdr [--session <name>]`` launches/attaches the TUI (#356). It
        takes over the caller's terminal (streams inherited, never captured,
        no timeout), so its exit status is returned as data for the caller
        to propagate — only start-up failures raise, through the same
        taxonomy as every other verb.
        """
        result = _invoke(self._argv([]), self._interactive_runner)
        return result.returncode
