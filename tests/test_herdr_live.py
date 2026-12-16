"""Opt-in live smoke tests against a real herdr install (#319), plus the
unit tests for their teardown helper and client construction.

The default ``uv run pytest`` never needs herdr: the live tests below are
collected and **skipped** unless ``SANDBOXCTL_HERDR_LIVE=1`` is set, and
every prerequisite (binary on PATH, version floor, the running sandbox
named by ``SANDBOXCTL_HERDR_LIVE_SANDBOX``) skips with a clear reason
instead of failing. Run it manually with::

    SANDBOXCTL_HERDR_LIVE=1 SANDBOXCTL_HERDR_LIVE_SANDBOX=pitest \\
        uv run pytest -m herdr_live -v

(see docs/commands/herdr.md#live-smoke-tests for prerequisites).

The smoke never touches the user's own herdr sessions *or* their
sandboxctl state: everything runs on the isolated named session
``sandboxctl-test``, and the cockpit is built against a **throwaway copy**
of the real config (:func:`live_config`) — the association-store writes
the build performs land in the copy, so the real
``~/.config/sandboxctl`` is only ever read and the smoke is safe to run
while a real cockpit is in use. The flow: a server is started (readiness
re-read as *data*, never exit codes), ``server agent-manifests`` parity is
verified for every agent in :data:`SUPPORTED_AGENTS`, both layouts are
built against the configured sandbox with ``attach_on_open=False``
(forced interactive; never through ``sandboxctl open``, which is inert
without a TTY) — the 2-pane cockpit via :func:`open_herdr_cockpit` and
the default single-pane workspace via :func:`open_herdr_pane` — each
asserting its pane count and the confirmed agent kind, and the teardown
closes each workspace and stops the session's server so
nothing is left behind.

:class:`TestStopSessionServer` rehearses that teardown and
:class:`TestLiveSessionClient` pins the config-aware client construction
against the doc-derived fake-herdr script; both run in the default suite —
they are the only new logic the live path adds.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sandboxctl import herdr_workspace
from sandboxctl.config import HerdrConfig, SandboxctlConfig
from sandboxctl.health import diagnose
from sandboxctl.herdr import CliHerdrClient, HerdrClient, HerdrError, HerdrVersionError
from sandboxctl.herdr_cockpit import ensure_herdr_server, open_herdr_cockpit, open_herdr_pane
from sandboxctl.herdr_workspace import herdr_client_kwargs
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

#: How long to wait for herdr's agent detection to confirm the agent
#: pane's kind: detection reads the pane process's exec-time environment,
#: so it lands a moment after the pane command runs.
DETECTION_WAIT_SECONDS = 30.0
DETECTION_POLL_INTERVAL = 0.5


def _silent(message: str) -> None:
    """The no-op echo for helpers used outside the live run."""


def _live_gate_reason() -> str | None:
    """``None`` when the env gate is on; the skip reason otherwise."""
    if os.environ.get(GATE_ENV) == "1":
        return None
    return f"live herdr smoke is opt-in: set {GATE_ENV}=1 (see docs/commands/herdr.md#live-smoke-tests)"


def _require_live_gate() -> None:
    """Skip unless the env gate is on — every live fixture's first check."""
    reason = _live_gate_reason()
    if reason is not None:
        pytest.skip(reason)


def _status_payload(binary: str, session: str) -> dict[str, Any] | None:
    """The raw ``status server --json`` payload for a session, or None.

    Readiness is *data* (#313): the payload is the only truth, and any
    failure to read it (missing binary, non-zero exit, unparsable output,
    timeout) is ``None``, never an exception — the teardown must never
    raise. Callers must treat ``None`` as *unknown*, never as stopped.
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

    Outcomes, kept distinct so "could not determine" never reads as
    "stopped" (#319 review):

    - ``"verb"``: the ``herdr --session <name> server stop`` CLI verb
      succeeded.
    - ``"pid"``: SIGTERM was delivered *and the stop was observed* — a
      later readiness payload reported the server not running.
    - ``"already-stopped"``: the readiness payload reported the server
      not running (``running: false``) before anything was signaled.
    - ``"pid-timeout"``: SIGTERM was delivered but the server never
      reported stopped within the deadline.
    - ``"unknown"``: readiness could not be read after the verb failed
      (missing binary, non-zero exit, unparsable payload, timeout) — the
      server's state is unknown, not "stopped".
    - ``"unknown-pid"``: the payload names no safely stoppable pid (no
      pid, or a socket that does not belong to ``session``), or the
      signal could not be delivered and no stop was observed.

    A pid is not identity: the SIGTERM fallback only ever runs when the
    readiness payload's ``socket`` belongs to ``session`` — never against
    a foreign process. ``killer`` is injectable so every path is
    unit-testable against fake-herdr.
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
    if payload is None:
        echo(
            f"could not read the herdr server status for session '{session}' after the failed "
            "`server stop` — its state is unknown; stop it manually"
        )
        return "unknown"
    running = payload.get("running")
    if running is False:
        return "already-stopped"
    if running is not True:
        echo(
            f"herdr status for session '{session}' is unreadable (running: {running!r}) — "
            "the server's state is unknown; stop it manually"
        )
        return "unknown"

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
    try:
        killer(pid, signal.SIGTERM)
    except OSError as exc:
        # ProcessLookupError (the process already gone) or PermissionError
        # (not ours to signal): re-read readiness as data — an *observed*
        # stop still counts; anything else is unknown, never "stopped".
        echo(f"could not signal herdr server pid {pid} for session '{session}' ({exc})")
        followup = _status_payload(binary, session)
        if followup is not None and followup.get("running") is False:
            return "pid"
        echo(f"the herdr server for session '{session}' (pid {pid}) state is unknown; stop it manually")
        return "unknown-pid"
    deadline = time.monotonic() + deadline_seconds
    while True:
        payload = _status_payload(binary, session)
        if payload is not None and payload.get("running") is False:
            echo(f"stopped the herdr server for session '{session}' (pid {pid})")
            return "pid"
        if time.monotonic() >= deadline:
            echo(
                f"the herdr server for session '{session}' (pid {pid}) did not report stopped "
                f"within {deadline_seconds:.0f}s after SIGTERM — stop it manually"
            )
            return "pid-timeout"
        time.sleep(poll_interval)


def _live_session_client(config: SandboxctlConfig | None = None) -> CliHerdrClient:
    """The live-session client, honoring the ``[herdr]`` config (#317).

    ``binary`` replaces PATH discovery and ``min_version`` raises the
    version floor through the same :func:`herdr_client_kwargs` every
    other client-construction seam applies, so a configured binary or
    floor works for the live smoke exactly as it does for the cockpit.
    """
    return CliHerdrClient(session=LIVE_SESSION, **herdr_client_kwargs(config))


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
    """Poll ``agent list`` until the pane reports an agent kind (or the wait ends).

    Live 0.9.5 reports ``agent``/``agent_status``/``pane_id`` (#356); the
    status is coarse activity state, not a completion signal, so matching
    the pane's kind is the assertion. The pane key may be the bare pane id
    or the ``<workspace>:<pane>`` composite, so both are matched.
    Returns the kind for the pane, or None when the wait ends.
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
# Default-suite unit tests for the live path's new logic (fake-herdr driven)
# ---------------------------------------------------------------------------


class TestStopSessionServer:
    """The live teardown against fake-herdr: every outcome, never a raise."""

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

    def _running_fixture(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Scripted readiness payloads for the session.

        While the scripted server runs, ``status server`` answers a socket
        that belongs to the live session with pid 4242 — the pid the
        fallback must signal (a foreign socket must never be signaled,
        see the foreign-socket test). Once the state flips
        ``server_running`` off, the fake emits the not-running payload
        from the same dir, so the helper's poll can *observe* the stop.
        """
        fixtures = tmp_path / "fixtures"
        fixtures.mkdir(exist_ok=True)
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
        (fixtures / "status-server-not-running.json").write_text(
            json.dumps({"status": "not_running", "running": False})
        )
        monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(fixtures))

    def test_verb_path_stops_the_server(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        outcome = stop_herdr_session_server(str(FAKE_HERDR), session=LIVE_SESSION)
        assert outcome == "verb"
        assert json.loads(state.read_text())["server_running"] is False

    def test_pid_fallback_when_the_verb_is_missing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        self._running_fixture(tmp_path, monkeypatch)
        killed: list[tuple[int, int]] = []

        def fake_kill(pid: int, sig: int) -> None:
            killed.append((pid, sig))
            # The server dies from the signal: flip readiness off in the
            # state, so the helper's poll OBSERVES the stop (the fake
            # reports an explicitly-stopped server as not running even in
            # `ok` mode) instead of running out its deadline.
            payload = json.loads(state.read_text())
            payload["server_running"] = False
            state.write_text(json.dumps(payload))

        started = time.monotonic()
        outcome = stop_herdr_session_server(
            str(FAKE_HERDR), session=LIVE_SESSION, killer=fake_kill, poll_interval=0.05, deadline_seconds=5.0
        )
        assert outcome == "pid"
        assert killed == [(4242, signal.SIGTERM)]
        # The stop was observed by the poll, not conceded by the deadline.
        assert time.monotonic() - started < 2.0

    def test_pid_timeout_when_the_signal_never_takes_effect(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        self._running_fixture(tmp_path, monkeypatch)
        killed: list[tuple[int, int]] = []

        def surviving_kill(pid: int, sig: int) -> None:
            killed.append((pid, sig))
            # The signal is delivered but the server survives: readiness
            # keeps reporting running, so only the deadline can end this.

        outcome = stop_herdr_session_server(
            str(FAKE_HERDR), session=LIVE_SESSION, killer=surviving_kill, poll_interval=0.05, deadline_seconds=0.4
        )
        assert outcome == "pid-timeout"
        assert killed == [(4242, signal.SIGTERM)]
        assert json.loads(state.read_text())["server_running"] is True

    def test_unreadable_status_is_unknown_never_stopped(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # `server stop` is missing and `status server` fails outright
        # (error mode: exit 1 with an envelope): the server's state is
        # unknown — it must never read as "already-stopped".
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        monkeypatch.setenv("FAKE_HERDR_MODE", "error")
        monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.5")
        monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
        killed: list[tuple[int, int]] = []
        outcome = stop_herdr_session_server(
            str(FAKE_HERDR), session=LIVE_SESSION, killer=lambda pid, sig: killed.append((pid, sig))
        )
        assert outcome == "unknown"
        assert killed == []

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

    def test_killer_oserror_with_observed_stop_is_pid(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # ProcessLookupError: the process vanished before the signal
        # landed — the re-read observes the stop, which still counts.
        state = self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        self._running_fixture(tmp_path, monkeypatch)

        def vanished_kill(pid: int, sig: int) -> None:
            payload = json.loads(state.read_text())
            payload["server_running"] = False
            state.write_text(json.dumps(payload))
            raise ProcessLookupError(f"no such process {pid}")

        outcome = stop_herdr_session_server(str(FAKE_HERDR), session=LIVE_SESSION, killer=vanished_kill)
        assert outcome == "pid"

    def test_killer_oserror_without_observed_stop_is_unknown_pid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # PermissionError: the signal never landed and the server keeps
        # running — unknown, never "stopped", and never a raise.
        self._fake_env(tmp_path, monkeypatch, server_running=True)
        monkeypatch.setenv("FAKE_HERDR_SERVER_STOP_MISSING", "1")
        self._running_fixture(tmp_path, monkeypatch)

        def forbidden_kill(pid: int, sig: int) -> None:
            raise PermissionError(f"operation not permitted: {pid}")

        outcome = stop_herdr_session_server(str(FAKE_HERDR), session=LIVE_SESSION, killer=forbidden_kill)
        assert outcome == "unknown-pid"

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


class TestLiveSessionClient:
    """The live client honors the ``[herdr]`` binary/min_version config (#317)."""

    @staticmethod
    def _config(tmp_path: Path, **herdr: str) -> SandboxctlConfig:
        return SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=HerdrConfig(**herdr),
        )

    def test_uses_the_configured_binary_and_floor(self, tmp_path: Path) -> None:
        config = self._config(tmp_path, binary=str(FAKE_HERDR), min_version="0.9.5")
        client = _live_session_client(config)
        assert client.session == LIVE_SESSION
        assert client.resolve_binary() == str(FAKE_HERDR)
        assert client.ensure_available() == "0.9.5"

    def test_configured_floor_above_the_install_fails_loudly(self, tmp_path: Path) -> None:
        config = self._config(tmp_path, binary=str(FAKE_HERDR), min_version="1.0.0")
        client = _live_session_client(config)
        with pytest.raises(HerdrVersionError):
            client.ensure_available()

    def test_without_a_config_the_module_defaults_apply(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # A PATH with no herdr on it, so the assertion holds on dev
        # machines that do have a real herdr installed.
        empty_bin = tmp_path / "empty-bin"
        empty_bin.mkdir()
        monkeypatch.setenv("PATH", str(empty_bin))
        client = _live_session_client()
        assert client.session == LIVE_SESSION
        assert client.resolve_binary() is None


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
def live_config(tmp_path_factory: pytest.TempPathFactory) -> SandboxctlConfig:
    """A throwaway copy of the real config — the user's store is never rewritten.

    The cockpit build records and releases its workspace mapping in the
    association store, and the smoke must never rewrite the real
    ``~/.config/sandboxctl``: the whole config dir (``config.toml`` for
    the ``[herdr]`` binary/min_version, ``sandboxes.json`` for the
    sandbox's associations, profiles, ...) is copied into a pytest temp
    dir and the copy is what the smoke reads and writes. The real store
    is only ever read, so the smoke is safe to run while a real cockpit
    is in use — and no restore path is needed at all.
    """
    _require_live_gate()
    real = SandboxctlConfig()
    root = tmp_path_factory.mktemp("live-config")
    if real.config_dir.exists():
        # The whole config dir — config.toml (the [herdr] binary/min_version
        # overrides), sandboxes.json (the sandbox's associations), and
        # profiles/ — lands in the copy; profiles_dir always resolves to
        # config_dir/profiles, so one copytree covers it.
        shutil.copytree(real.config_dir, root, dirs_exist_ok=True)
    return SandboxctlConfig(config_dir=root, profiles_dir=root / "profiles")


@pytest.fixture(scope="module")
def live_client(live_config: SandboxctlConfig) -> CliHerdrClient:
    """The live-session client (config-aware), gated on the env gate first.

    The env gate (:func:`_require_live_gate`) is evaluated here — before
    any herdr binary is looked up — and the binary/version prerequisites
    skip with their actionable messages after it. The client applies the
    copied config's ``[herdr]`` ``binary``/``min_version`` overrides, so
    a configured binary or raised floor works for the smoke exactly as it
    does for the cockpit.
    """
    _require_live_gate()
    client = _live_session_client(live_config)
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
    teardown stops the session's server so the smoke leaves no orphan —
    and only an *observed* stop (or the verb, or an already-stopped
    server) counts as success: unknown and pid-timeout outcomes fail.
    """
    ensure_herdr_server(live_client, echo=print)
    yield live_client
    binary = live_client.resolve_binary() or "herdr"
    outcome = stop_herdr_session_server(binary, session=LIVE_SESSION, echo=print)
    assert outcome in {"verb", "pid", "already-stopped"}, (
        f"could not stop the live session server (outcome: {outcome}) — stop `herdr --session {LIVE_SESSION}` manually"
    )


@pytest.fixture(scope="module")
def live_sandbox() -> str:
    """The configured sandbox, gated on being named and healthy."""
    _require_live_gate()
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
        live_config: SandboxctlConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Build the cockpit, see the agent confirmed, tear everything down.

        The build goes through :func:`open_herdr_cockpit` directly (never
        ``sandboxctl open``, which is inert without a TTY) with
        ``attach_on_open=False``, against the throwaway config copy — the
        mapping it records and releases lives in the copy, never in the
        user's real association store. The release in the ``finally`` runs
        unconditionally (before any teardown assertion); the gone-verification
        runs after it, so a build failure is never masked.
        """
        _force_interactive(monkeypatch)
        config = live_config
        agent = _recorded_agent(config, live_sandbox)
        workspace_id = ""
        try:
            exit_code = open_herdr_cockpit(
                live_sandbox,
                config,
                agent=agent,
                inpane=False,
                attach_on_open=False,
                client=live_server,
                echo=print,
            )
            assert exit_code == 0

            mapping = herdr_workspace.lookup_herdr_workspace(config, live_sandbox)
            assert mapping is not None, "the cockpit build recorded no workspace mapping"
            workspace_id = mapping.workspace_id
            envelope = live_server.workspace_get(workspace_id)
            pane_ids = herdr_workspace._pane_ids(envelope)
            assert pane_ids is not None, f"workspace {workspace_id} envelope has no usable panes list"
            assert len(pane_ids) == 2, f"cockpit workspace {workspace_id} has panes {pane_ids}, expected two"

            # The agent pane is the split origin (the first pane); herdr's
            # detection reads its exec-time environment, so a confirmed
            # kind lands a moment after the pane command runs.
            detected = _await_agent_kind(live_server, pane_ids[0])
            assert detected == agent, (
                f"agent list reported {detected!r} (confirmed) for pane {pane_ids[0]}; expected the "
                f"sandbox's recorded agent {agent!r}"
            )
        finally:
            # Always runs, before any teardown assertion: close the
            # workspace and clear the mapping in the throwaway config.
            herdr_workspace.release_herdr_workspace(live_sandbox, config, client=live_server, warn=print)
        # Teardown verification (skipped when the build itself failed, so
        # the build error is never masked): the workspace must be gone.
        with pytest.raises(HerdrError) as excinfo:
            live_server.workspace_get(workspace_id)
        assert excinfo.value.code == "workspace_not_found", "the cockpit workspace was not closed"

    def test_pane_builds_and_detects_the_recorded_agent(
        self,
        live_server: CliHerdrClient,
        live_sandbox: str,
        live_config: SandboxctlConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Build the default single-pane workspace, see the agent confirmed, tear it down.

        The live smoke for the layout `open --herdr` now builds by default
        (#378), mirroring the cockpit smoke above: the build goes through
        :func:`open_herdr_pane` directly (never ``sandboxctl open``, which
        is inert without a TTY) with ``attach_on_open=False``, against the
        throwaway config copy. The workspace's root pane is its only pane,
        so the smoke asserts exactly one pane, the confirmed agent kind on
        that pane, and a clean teardown.
        """
        _force_interactive(monkeypatch)
        config = live_config
        agent = _recorded_agent(config, live_sandbox)
        workspace_id = ""
        try:
            exit_code = open_herdr_pane(
                live_sandbox,
                config,
                agent=agent,
                attach_on_open=False,
                client=live_server,
                echo=print,
            )
            assert exit_code == 0

            mapping = herdr_workspace.lookup_herdr_workspace(config, live_sandbox)
            assert mapping is not None, "the single-pane build recorded no workspace mapping"
            workspace_id = mapping.workspace_id
            envelope = live_server.workspace_get(workspace_id)
            pane_ids = herdr_workspace._pane_ids(envelope)
            assert pane_ids is not None, f"workspace {workspace_id} envelope has no usable panes list"
            assert len(pane_ids) == 1, f"single-pane workspace {workspace_id} has panes {pane_ids}, expected one"

            # The agent wrapper runs in the workspace's root pane (the only
            # one); herdr's detection reads its exec-time environment, so a
            # confirmed kind lands a moment after the pane command runs.
            detected = _await_agent_kind(live_server, pane_ids[0])
            assert detected == agent, (
                f"agent list reported {detected!r} (confirmed) for pane {pane_ids[0]}; expected the "
                f"sandbox's recorded agent {agent!r}"
            )
        finally:
            # Always runs, before any teardown assertion: close the
            # workspace and clear the mapping in the throwaway config.
            herdr_workspace.release_herdr_workspace(live_sandbox, config, client=live_server, warn=print)
        # Teardown verification (skipped when the build itself failed, so
        # the build error is never masked): the workspace must be gone.
        with pytest.raises(HerdrError) as excinfo:
            live_server.workspace_get(workspace_id)
        assert excinfo.value.code == "workspace_not_found", "the single-pane workspace was not closed"
