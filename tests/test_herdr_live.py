"""Opt-in live smoke tests against a real herdr install (#319), plus the
unit tests for their teardown helper.

The default ``uv run pytest`` never needs herdr: the live class below is
collected and **skipped** unless ``SANDBOXCTL_HERDR_LIVE=1`` is set, and
every prerequisite (binary on PATH, version floor, the running sandbox
named by ``SANDBOXCTL_HERDR_LIVE_SANDBOX``) skips with a clear reason
instead of failing. Run it manually with::

    SANDBOXCTL_HERDR_LIVE=1 SANDBOXCTL_HERDR_LIVE_SANDBOX=pitest \\
        uv run pytest -m herdr_live -v

(see docs/commands/herdr.md#live-smoke-tests for prerequisites).

The smoke never touches the user's own herdr sessions: everything runs on
the isolated named session ``sandboxctl-test`` — a server is started
(readiness re-read as *data*, never exit codes), ``server
agent-manifests`` parity is verified for every agent in
:data:`SUPPORTED_AGENTS`, the cockpit is built against the configured
sandbox with ``attach_on_open=False`` (forced interactive; never through
``sandboxctl open``, which is inert without a TTY), the two panes and the
detected agent kind are asserted, and the teardown closes the workspace
and stops the session's server so nothing is left behind.

:class:`TestStopSessionServer` rehearses that teardown against the
doc-derived fake-herdr script and runs in the default suite — the helper
is the only new logic the live path adds.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sandboxctl import herdr_workspace
from sandboxctl.config import SandboxctlConfig
from sandboxctl.health import diagnose
from sandboxctl.herdr import CliHerdrClient, HerdrClient, HerdrError
from sandboxctl.herdr_cockpit import ensure_herdr_server, open_herdr_cockpit
from sandboxctl.models import SUPPORTED_AGENTS

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"

#: The env var that opts in to the live smoke tests.
GATE_ENV = "SANDBOXCTL_HERDR_LIVE"

#: The env var naming the running sandbox the cockpit is built against.
SANDBOX_ENV = "SANDBOXCTL_HERDR_LIVE_SANDBOX"

#: The isolated named herdr session for the live smoke — never the user's
#: own sessions and never the production cockpit session (``sandboxctl``).
LIVE_SESSION = "sandboxctl-test"

#: How long to wait for herdr's agent detection to report the agent pane's
#: kind: detection reads the pane process's exec-time environment, so it
#: lands a moment after the pane command runs.
DETECTION_WAIT_SECONDS = 30.0
DETECTION_POLL_INTERVAL = 0.5


def _silent(message: str) -> None:
    """The no-op echo for helpers used outside the live run."""


def _status_payload(binary: str, session: str) -> dict[str, Any] | None:
    """The raw ``status server --json`` payload for a session, or None.

    Readiness is *data* (#313): the payload is the only truth, and any
    failure to read it (missing binary, non-zero exit, unparsable output)
    is ``None``, never an exception — the teardown must never raise.
    """
    try:
        result = subprocess.run(
            [binary, "--session", session, "status", "server", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    try:
        payload = json.loads(result.stdout)
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def stop_herdr_session_server(
    binary: str,
    *,
    session: str,
    echo: Callable[[str], None] = _silent,
    killer: Callable[[int, int], None] = os.kill,
    poll_interval: float = 0.2,
    deadline_seconds: float = 5.0,
) -> str:
    """Stop a named-session herdr server; returns how, and never raises.

    Two paths, in order:

    1. the ``herdr --session <name> server stop`` CLI verb when the
       installed herdr carries it;
    2. otherwise SIGTERM to the ``pid`` the readiness payload reports —
       but only when that payload's ``socket`` belongs to ``session``: a
       pid is not identity, and the socket scoping is the only proof the
       process is this session's server (never a foreign one).

    The return value is ``"verb"``, ``"pid"``, ``"already-stopped"``, or
    ``"unknown-pid"`` (the payload names nothing safely stoppable — the
    caller is told to stop the server manually). ``killer`` is injectable
    so the fallback is unit-testable against fake-herdr.
    """
    try:
        result = subprocess.run(
            [binary, "--session", session, "server", "stop"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is not None and result.returncode == 0:
        echo(f"stopped the herdr server for session '{session}' (`server stop`)")
        return "verb"

    payload = _status_payload(binary, session)
    if payload is None or payload.get("running") is not True:
        return "already-stopped"
    socket_path = payload.get("socket")
    pid = payload.get("pid")
    if (
        not isinstance(socket_path, str)
        or f"/sessions/{session}/" not in socket_path
        or not isinstance(pid, int)
        or pid <= 1
    ):
        echo(
            f"could not stop the herdr server for session '{session}' (no `server stop` verb; "
            f"the status payload names no {session}-scoped pid) — stop it manually"
        )
        return "unknown-pid"
    killer(pid, signal.SIGTERM)
    deadline = time.monotonic() + deadline_seconds
    while True:
        payload = _status_payload(binary, session)
        if payload is None or payload.get("running") is not True:
            echo(f"stopped the herdr server for session '{session}' (pid {pid})")
            return "pid"
        if time.monotonic() >= deadline:
            echo(f"herdr server for session '{session}' (pid {pid}) still reports running after SIGTERM")
            return "pid"
        time.sleep(poll_interval)


def _force_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force the interactive-terminal gates open for the live cockpit build.

    ``sandboxctl open`` is inert without a TTY (by design, #317), and CI
    is never a TTY; the smoke therefore builds the cockpit directly
    through :func:`open_herdr_cockpit` — but the resolver gates are forced
    open anyway so the path stays honest if the gate ever moves into the
    cockpit layer.
    """
    monkeypatch.setattr("sandboxctl.config._stdout_isatty", lambda: True)
    monkeypatch.setattr("sandboxctl.config._stdin_isatty", lambda: True)
    monkeypatch.setattr("sandboxctl.config._ci_detected", lambda: False)
    monkeypatch.delenv("SANDBOXCTL_NO_HERDR", raising=False)
    monkeypatch.delenv("SANDBOXCTL_HERDR_ENABLED", raising=False)


def _live_gate_reason() -> str | None:
    """``None`` when the env gate is on; the skip reason otherwise."""
    if os.environ.get(GATE_ENV) == "1":
        return None
    return f"live herdr smoke is opt-in: set {GATE_ENV}=1 (see docs/commands/herdr.md#live-smoke-tests)"


def _recorded_agent(config: SandboxctlConfig, sandbox_name: str) -> str:
    """The agent ``open`` would launch for the sandbox (recorded identity wins)."""
    from sandboxctl.open_cmd import _resolve_default_mode

    return _resolve_default_mode(sandbox_name, config)


def _await_agent_kind(
    client: HerdrClient,
    pane: str,
    *,
    wait_seconds: float = DETECTION_WAIT_SECONDS,
) -> str | None:
    """Poll ``agent list`` until the pane reports a detected kind (or the wait ends).

    The pane key may be the bare pane id or the doc-rendered
    ``<workspace>:<pane>`` composite, so both are matched. Returns the
    first reported kind for the pane, or None when the wait ends.
    """
    deadline = time.monotonic() + wait_seconds
    while True:
        for entry in client.agent_list():
            keyed = entry.pane is not None and (entry.pane == pane or entry.pane.endswith(f":{pane}"))
            if keyed and entry.kind:
                return entry.kind
        if time.monotonic() >= deadline:
            return None
        time.sleep(DETECTION_POLL_INTERVAL)


# ---------------------------------------------------------------------------
# Teardown-helper unit tests (default suite, fake-herdr driven)
# ---------------------------------------------------------------------------


class TestStopSessionServer:
    """The live teardown against fake-herdr: verb path, pid fallback, no-op."""

    def _fake_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, server_running: bool) -> Path:
        """Wire the stateful fake with a scripted server; returns the state file."""
        state = tmp_path / "herdr-state.json"
        state.write_text(
            json.dumps(
                {
                    "workspaces": {},
                    "metadata": {},
                    "dead_panes": [],
                    "seq": 0,
                    "server_running": server_running,
                }
            )
        )
        monkeypatch.setenv("FAKE_HERDR_STATE", str(state))
        monkeypatch.setenv("FAKE_HERDR_MODE", "ok")
        monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.5")
        monkeypatch.delenv("FAKE_HERDR_SERVER_STOP_MISSING", raising=False)
        return state

    def test_verb_path_stops_the_server(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        outcome = stop_herdr_session_server(str(FAKE_HERDR), session=LIVE_SESSION)
        assert outcome == "verb"
        assert json.loads(state.read_text())["server_running"] is False

    def test_pid_fallback_when_the_verb_is_missing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        # A readiness payload whose socket belongs to the live session and
        # whose pid the fallback must signal (a foreign socket must never
        # be signaled — see the next test).
        fixtures = tmp_path / "fixtures"
        fixtures.mkdir()
        (fixtures / "status-server-running.json").write_text(
            json.dumps(
                {
                    "status": "running",
                    "running": True,
                    "version": "0.9.5",
                    "socket": f"/home/agent/.config/herdr/sessions/{LIVE_SESSION}/herdr.sock",
                    "pid": 4242,
                }
            )
        )
        monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(fixtures))
        killed: list[tuple[int, int]] = []

        def fake_kill(pid: int, sig: int) -> None:
            killed.append((pid, sig))
            # The server dies from the signal: flip readiness off in the
            # state so the helper's poll observes the stop.
            payload = json.loads(state.read_text())
            payload["server_running"] = False
            state.write_text(json.dumps(payload))

        outcome = stop_herdr_session_server(str(FAKE_HERDR), session=LIVE_SESSION, killer=fake_kill)
        assert outcome == "pid"
        assert killed == [(4242, signal.SIGTERM)]

    def test_foreign_socket_is_never_signaled(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        fixtures = tmp_path / "fixtures"
        fixtures.mkdir()
        (fixtures / "status-server-running.json").write_text(
            json.dumps(
                {
                    "status": "running",
                    "running": True,
                    "socket": "/home/agent/.config/herdr/sessions/default/herdr.sock",
                    "pid": 4242,
                }
            )
        )
        monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(fixtures))
        killed: list[tuple[int, int]] = []
        outcome = stop_herdr_session_server(
            str(FAKE_HERDR), session=LIVE_SESSION, killer=lambda pid, sig: killed.append((pid, sig))
        )
        assert outcome == "unknown-pid"
        assert killed == []

    def test_already_stopped_server_is_a_no_op(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")
        monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.5")
        monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
        killed: list[tuple[int, int]] = []
        outcome = stop_herdr_session_server(
            str(FAKE_HERDR), session=LIVE_SESSION, killer=lambda pid, sig: killed.append((pid, sig))
        )
        assert outcome == "already-stopped"
        assert killed == []


class TestLiveMarkerRegistration:
    """The ``herdr_live`` marker is registered and skipped without the env gate."""

    @staticmethod
    def _pyproject_markers() -> list[str]:
        import tomllib

        payload = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text())
        return list(payload["tool"]["pytest"]["ini_options"]["markers"])

    def test_marker_is_registered(self) -> None:
        assert any(marker.startswith("herdr_live:") for marker in self._pyproject_markers())

    def test_live_smoke_class_carries_the_marker(self) -> None:
        assert any(mark.name == "herdr_live" for mark in TestLiveHerdrSmoke.pytestmark)

    def test_gate_blocks_without_the_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(GATE_ENV, raising=False)
        reason = _live_gate_reason()
        assert reason is not None
        assert GATE_ENV in reason

    def test_gate_allows_with_the_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(GATE_ENV, "1")
        assert _live_gate_reason() is None


# ---------------------------------------------------------------------------
# The opt-in live smoke (SANDBOXCTL_HERDR_LIVE=1)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def live_client() -> CliHerdrClient:
    """The client for the isolated live session, gated on the env gate first.

    The env gate (:func:`_live_gate_reason`) is evaluated here — the root
    fixture both live tests grow from — so an ungated run skips before any
    herdr binary is looked up, and the binary/version prerequisites skip
    with their actionable messages after it.
    """
    reason = _live_gate_reason()
    if reason is not None:
        pytest.skip(reason)
    client = CliHerdrClient(session=LIVE_SESSION)
    try:
        client.ensure_available()
    except HerdrError as exc:
        pytest.skip(f"herdr prerequisite failed: {exc.message}")
    return client


@pytest.fixture(scope="module")
def live_server(live_client: CliHerdrClient) -> Iterator[CliHerdrClient]:
    """The isolated session's server: started here, stopped after the module.

    Readiness after the start is re-read as *data* (never exit codes)
    through the same :func:`ensure_herdr_server` the cockpit uses; the
    teardown stops the session's server so the smoke leaves no orphan.
    """
    ensure_herdr_server(live_client, echo=print)
    yield live_client
    binary = live_client.resolve_binary() or "herdr"
    outcome = stop_herdr_session_server(binary, session=LIVE_SESSION, echo=print)
    assert outcome in {"verb", "pid", "already-stopped"}, f"could not stop the live session server: {outcome}"


@pytest.fixture(scope="module")
def live_sandbox() -> str:
    """The configured sandbox, gated on being named and healthy."""
    name = os.environ.get(SANDBOX_ENV, "").strip()
    if not name:
        pytest.skip(f"{SANDBOX_ENV} is not set — name the running sandbox to build the cockpit against")
    report = diagnose(name, auto_recover=False)
    if not report.healthy:
        pytest.skip(
            f"sandbox '{name}' is not healthy (container: {report.container_state.value}, "
            f"recovery: {report.recovery_action}) — start it with `sandboxctl start {name}` and retry"
        )
    return name


@pytest.mark.herdr_live
class TestLiveHerdrSmoke:
    """A real herdr, an isolated session, a real sandbox — start to teardown."""

    def test_server_agent_manifests_cover_supported_agents(self, live_server: CliHerdrClient) -> None:
        """``server agent-manifests`` parity for every agent a cockpit can launch."""
        kinds = {manifest.kind for manifest in live_server.agent_manifests()}
        missing = sorted(agent for agent in SUPPORTED_AGENTS if agent not in kinds)
        assert not missing, f"herdr server lacks detection manifests for {missing} (found: {sorted(kinds)})"

    def test_cockpit_builds_and_detects_the_recorded_agent(
        self,
        live_server: CliHerdrClient,
        live_sandbox: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Build the cockpit, see the agent detected, tear everything down.

        The build goes through :func:`open_herdr_cockpit` directly (never
        ``sandboxctl open``, which is inert without a TTY) with
        ``attach_on_open=False``; the workspace mapping the build records
        in the real association store is released — and any mapping the
        sandbox had before the smoke is restored — so the user's own
        cockpits are untouched.
        """
        _force_interactive(monkeypatch)
        config = SandboxctlConfig()
        agent = _recorded_agent(config, live_sandbox)
        original = herdr_workspace.lookup_herdr_workspace(config, live_sandbox)
        workspace_id = ""
        try:
            exit_code = open_herdr_cockpit(
                live_sandbox,
                config,
                agent=agent,
                attach_on_open=False,
                client=live_server,
                echo=print,
            )
            assert exit_code == 0

            mapping = herdr_workspace.lookup_herdr_workspace(config, live_sandbox)
            assert mapping is not None, "the cockpit build recorded no workspace mapping"
            workspace_id = mapping.workspace_id
            envelope = live_server.workspace_get(workspace_id)
            pane_ids = [pane["id"] for pane in envelope["panes"]]
            assert len(pane_ids) == 2, f"cockpit workspace {workspace_id} has panes {pane_ids}, expected two"

            # The agent pane is the split origin (the first pane); herdr's
            # detection reads its exec-time environment, so the kind lands
            # a moment after the pane command runs.
            detected = _await_agent_kind(live_server, pane_ids[0])
            assert detected == agent, (
                f"agent list reported {detected!r} for pane {pane_ids[0]}; expected the "
                f"sandbox's recorded agent {agent!r}"
            )
        finally:
            herdr_workspace.release_herdr_workspace(live_sandbox, config, client=live_server, warn=print)
            if workspace_id:
                with pytest.raises(HerdrError) as excinfo:
                    live_server.workspace_get(workspace_id)
                assert excinfo.value.code == "workspace_not_found", "the cockpit workspace was not closed"
            if original is not None:
                # The smoke must not destroy a mapping the sandbox already
                # had (its own cockpit on the production session): restore
                # exactly what was recorded before the build.
                herdr_workspace.record_herdr_workspace(
                    config,
                    live_sandbox,
                    gateway=herdr_workspace.resolve_herdr_scope(config, live_sandbox),
                    workspace_id=original.workspace_id,
                    token=original.token,
                    cockpit_ready=original.cockpit_ready,
                )
