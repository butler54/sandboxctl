"""Tests for the ``--herdr`` cockpit (#314) and its config section (#317).

All herdr traffic goes through the doc-derived fake-herdr script in
``tests/data/herdr/`` driven by ``FAKE_HERDR_STATE`` (see that directory's
README): the default ``uv run pytest`` never needs a real herdr binary.
Pane-run commands are asserted as *exact* argv (the inline ``HERDR_AGENT``
assignment is the detection contract, and the trailing ``--no-herdr`` is
the recursion guard), and env scoping is asserted both on the recorded
pane commands and on every file sandboxctl writes. The #317 coverage
drives the precedence matrix, the non-TTY/CI inertness gate,
``attach_on_open``, and the ``binary``/``min_version``/``right_ratio``
wiring through the same fake; CLI tests force an interactive terminal
(``_force_interactive``) because CliRunner's stdout is never a tty.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import typer
from typer.testing import CliRunner

from sandboxctl import herdr, herdr_cockpit, herdr_workspace
from sandboxctl.cli import app
from sandboxctl.config import HerdrConfig, SandboxctlConfig
from sandboxctl.herdr import (
    CliHerdrClient,
    HerdrBinaryMissingError,
    HerdrError,
    HerdrUnparsableOutputError,
    HerdrVersionError,
)
from sandboxctl.herdr_cockpit import (
    HERDR_AGENT_VAR,
    HERDR_REEXEC_MODE_VAR,
    HerdrCockpitError,
    agent_pane_command,
    ensure_herdr_server,
    herdr_agent_hint,
    herdr_agent_open_flag,
    open_herdr_cockpit,
    open_herdr_pane,
    reexec_with_agent_hint,
    shell_pane_command,
)
from sandboxctl.models import SUPPORTED_AGENTS
from sandboxctl.policy import record_policy_association

runner = CliRunner()

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"
HERDR_INSTALL_URL = "https://herdr.dev/tui/docs/install/"

#: Every agent the cockpit must handle: everything in SUPPORTED_AGENTS plus
#: the legacy Claude Code launch mode.
COCKPIT_AGENTS = (*SUPPORTED_AGENTS, "claude")

#: The ``--<agent>-only`` open flag per cockpit agent (opencode is the
#: profile default and needs no flag).
AGENT_OPEN_FLAGS = {"opencode": None, "pi": "--pi-only", "claude": "--claude-only"}


def _config(tmp_path: Path) -> SandboxctlConfig:
    """A config whose writes land under ``<tmp>/cfg`` (kept separate from the
    fake-herdr record/state files, which live in ``<tmp>`` itself)."""
    return SandboxctlConfig(config_dir=tmp_path / "cfg", profiles_dir=tmp_path / "cfg" / "profiles")


def _force_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the herdr resolver see an interactive terminal.

    CLI tests run under CliRunner, whose stdout is never a tty (and CI
    exports ``CI``), so an *on* cockpit decision would be inert without
    this. The gate requires both stdout and stdin to be TTYs (#317
    review). Tests of the non-TTY/CI gate itself simply skip the helper.
    """
    monkeypatch.setattr("sandboxctl.config._stdout_isatty", lambda: True)
    monkeypatch.setattr("sandboxctl.config._stdin_isatty", lambda: True)
    monkeypatch.setattr("sandboxctl.config._ci_detected", lambda: False)
    monkeypatch.delenv("SANDBOXCTL_NO_HERDR", raising=False)
    monkeypatch.delenv("SANDBOXCTL_HERDR_ENABLED", raising=False)


def _fake_herdr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    mode: str = "ok",
    version: str = "0.9.5",
    session: str | None = "sandboxctl",
) -> tuple[CliHerdrClient, Path]:
    """Wire the fake-herdr script with a fresh state file; returns (client, state).

    The client defaults to the cockpit session, exactly like the production
    ``default_herdr_client()``; pass ``session=None`` for session-less argv.
    """
    record = tmp_path / "record.jsonl"
    state = tmp_path / "herdr-state.json"
    monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(FIXTURES_DIR))
    monkeypatch.setenv("FAKE_HERDR_RECORD", str(record))
    monkeypatch.setenv("FAKE_HERDR_MODE", mode)
    monkeypatch.setenv("FAKE_HERDR_VERSION", version)
    monkeypatch.setenv("FAKE_HERDR_STATE", str(state))

    def _run_fake_server(argv: list[str]) -> None:
        subprocess.run(argv, check=False, capture_output=True, text=True)

    return CliHerdrClient(binary=str(FAKE_HERDR), session=session, server_spawner=_run_fake_server), state


def _client_calls(tmp_path: Path) -> list[list[str]]:
    """Fake-herdr invocations with the script path stripped (raw argv)."""
    record = tmp_path / "record.jsonl"
    if not record.exists():
        return []
    return [json.loads(line)["argv"][1:] for line in record.read_text().splitlines()]


def _verbs(tmp_path: Path) -> list[list[str]]:
    """Fake-herdr invocations as pure verbs: script path and the leading
    ``--session <name>`` pair stripped, so assertions see the herdr verbs."""
    verbs: list[list[str]] = []
    for call in _client_calls(tmp_path):
        if call[:2] == ["--session", "sandboxctl"]:
            call = call[2:]
        verbs.append(list(call))
    return verbs


def _load_state(state: Path) -> dict:
    return json.loads(state.read_text()) if state.exists() else {"workspaces": {}, "metadata": {}, "dead_panes": []}


def _write_state(state: Path, payload: dict) -> None:
    state.write_text(json.dumps(payload))


def _pane_run_calls(tmp_path: Path) -> list[list[str]]:
    return [call for call in _verbs(tmp_path) if call[:2] == ["pane", "run"]]


def _seed_workspace(state: Path, workspace_id: str, pane_id: str) -> None:
    """Seed a pre-existing workspace for in-pane (``--current``) splits."""
    _write_state(
        state,
        {
            "workspaces": {
                workspace_id: {"id": workspace_id, "name": "user", "panes": [{"id": pane_id, "title": "user"}]}
            },
            "metadata": {},
            "dead_panes": [],
            "seq": int(pane_id.rsplit("-", 1)[-1]),
        },
    )


class TestPaneCommands:
    """The exact strings typed into the cockpit's panes (detection contract)."""

    @pytest.mark.parametrize("agent", COCKPIT_AGENTS)
    def test_agent_pane_command_for_every_supported_agent(self, agent: str) -> None:
        command = agent_pane_command("mybox", agent)
        expected = ["env", f"{HERDR_AGENT_VAR}={agent}", "sandboxctl", "open", "mybox"]
        flag = AGENT_OPEN_FLAGS[agent]
        if flag is not None:
            expected.append(flag)
        expected.append("--no-herdr")  # recursion guard (#317)
        assert command == expected

    def test_agent_pane_command_inlines_new_session(self) -> None:
        assert agent_pane_command("mybox", "pi", new_session=True) == [
            "env",
            "HERDR_AGENT=pi",
            "sandboxctl",
            "open",
            "mybox",
            "--pi-only",
            "--new",
            "--no-herdr",
        ]

    def test_shell_pane_command_carries_no_hint(self) -> None:
        command = shell_pane_command("mybox")
        assert command == ["sandboxctl", "open", "mybox", "--shell", "--no-herdr"]
        assert not any(HERDR_AGENT_VAR in token for token in command)

    @pytest.mark.parametrize("command", [agent_pane_command("mybox", "pi"), shell_pane_command("mybox")])
    def test_pane_commands_never_export(self, command: list[str]) -> None:
        """The hint is an inline assignment on one command — never an export."""
        assert "export" not in command

    def test_agent_command_uses_env_prefix(self) -> None:
        """The hint must work whether herdr types a shell line or execs argv:
        `env VAR=... cmd` sets the variable in both worlds."""
        assert agent_pane_command("mybox", "opencode")[0] == "env"

    def test_future_agents_inherit_the_cockpit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The mapping derives from SUPPORTED_AGENTS, so a new agent works
        without touching the cockpit (no hardcoded enumeration)."""
        monkeypatch.setattr(herdr_cockpit, "SUPPORTED_AGENTS", (*SUPPORTED_AGENTS, "gemini"))
        assert herdr_agent_hint("gemini") == "gemini"
        assert herdr_agent_open_flag("gemini") == "--gemini-only"
        assert agent_pane_command("mybox", "gemini") == [
            "env",
            "HERDR_AGENT=gemini",
            "sandboxctl",
            "open",
            "mybox",
            "--gemini-only",
            "--no-herdr",
        ]

    def test_pane_commands_carry_the_recursion_guard(self) -> None:
        """With [herdr] enabled = true the cockpit's own pane commands are
        plain opens that would auto-activate the cockpit again — both must
        carry --no-herdr, which always wins (#317)."""
        for command in (agent_pane_command("mybox", "pi"), shell_pane_command("mybox")):
            assert "--no-herdr" in command

    def test_unmapped_agent_fails_loudly(self) -> None:
        with pytest.raises(HerdrCockpitError, match="no herdr cockpit mapping"):
            herdr_agent_hint("unknown-agent")

    def test_overlong_command_fails_loudly_never_truncates(self) -> None:
        name = "n" * 300
        with pytest.raises(HerdrCockpitError) as excinfo:
            agent_pane_command(name, "pi")
        message = str(excinfo.value)
        assert "never truncated" in message
        # Loud, not shortened: the full offending command is shown.
        assert f"sandboxctl open {name} --pi-only" in message

    def test_shell_unsafe_name_is_rejected(self) -> None:
        with pytest.raises(HerdrCockpitError, match="shell-unsafe"):
            agent_pane_command("mybox;rm-rf", "pi")
        with pytest.raises(HerdrCockpitError, match="shell-unsafe"):
            shell_pane_command("my box")


class TestEnsureHerdrServer:
    """Availability gating: version floor, auto-start, actionable failures."""

    def test_running_server_is_not_started_again(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        assert ensure_herdr_server(client) == "0.9.5"
        assert ["server"] not in [call[:1] for call in _verbs(tmp_path)]

    def test_down_server_is_autostarted_on_the_cockpit_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client, state = _fake_herdr(tmp_path, monkeypatch, mode="not_running", session="sandboxctl")
        messages: list[str] = []
        assert ensure_herdr_server(client, echo=messages.append) == "0.9.5"
        # The exact 0.9.5 auto-start argv, on the named cockpit session.
        assert ["--session", "sandboxctl", "server"] in _client_calls(tmp_path)
        assert _load_state(state)["server_running"] is True
        assert any("starting it" in message for message in messages)

    def test_guidance_names_the_clients_own_session(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A client on another session (the #319 live smoke's) must not be
        told to start the *cockpit* session's server manually."""
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running", session="sandboxctl-test")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_ERROR", "server_start_failed")
        monkeypatch.setattr(herdr_cockpit, "_SERVER_READY_WAIT_SECONDS", 0.3)
        with pytest.raises(HerdrCockpitError) as excinfo:
            ensure_herdr_server(client)
        assert "herdr --session sandboxctl-test server" in str(excinfo.value)
        assert "herdr --session sandboxctl server" not in str(excinfo.value)

    def test_default_client_is_bound_to_the_cockpit_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_herdr(tmp_path, monkeypatch)  # wires FAKE_HERDR_* for the script
        # The production factory discovers `herdr` on PATH at call time, so
        # expose the fake as `herdr` and drive the real default client.
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        (bin_dir / "herdr").symlink_to(FAKE_HERDR)
        (bin_dir / "herdr").chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        monkeypatch.setattr(
            herdr,
            "_spawn_detached",
            lambda argv: subprocess.run(argv, check=False, capture_output=True),
        )
        herdr_workspace.default_herdr_client().server_start()
        assert ["--session", "sandboxctl", "server"] in _client_calls(tmp_path)

    def test_autostart_failure_is_actionable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_ERROR", "server_start_failed")
        monkeypatch.setattr(herdr_cockpit, "_SERVER_READY_WAIT_SECONDS", 0.3)
        with pytest.raises(HerdrCockpitError) as excinfo:
            ensure_herdr_server(client)
        assert "did not come up" in str(excinfo.value)
        assert "start it manually" in str(excinfo.value)

    def test_server_that_never_comes_up_is_actionable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_NOOP", "1")
        monkeypatch.setattr(herdr_cockpit, "_SERVER_READY_WAIT_SECONDS", 0.3)
        with pytest.raises(HerdrCockpitError, match="did not come up"):
            ensure_herdr_server(client)

    def test_slow_starting_server_is_waited_for(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The start command returning proves nothing: readiness is polled,
        so a server that takes a few reads to bind its socket still works."""
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_READY_DELAY", "3")
        assert ensure_herdr_server(client, echo=lambda message: None) == "0.9.5"
        status_reads = [call for call in _client_calls(tmp_path) if call[-3:] == ["status", "server", "--json"]]
        assert len(status_reads) >= 4  # the initial check plus the delayed reads

    def test_absent_binary_names_the_install_page(self, tmp_path: Path) -> None:
        client = CliHerdrClient(binary="/nonexistent/herdr")
        with pytest.raises(HerdrBinaryMissingError) as excinfo:
            ensure_herdr_server(client)
        assert HERDR_INSTALL_URL in str(excinfo.value)
        assert "brew install herdr" in str(excinfo.value)

    def test_below_floor_version_names_the_upgrade(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch, version="0.9.4")
        with pytest.raises(HerdrVersionError) as excinfo:
            ensure_herdr_server(client)
        assert "0.9.5" in str(excinfo.value)
        # Channel-neutral since the #316 review: the message names the
        # install page; the caller tailors the upgrade to the channel.
        assert "https://herdr.dev/tui/docs/install/" in str(excinfo.value)


class TestOpenHerdrCockpitWorkspace:
    """The out-of-pane flow: create unfocused, split right at 0.38, run, focus."""

    @pytest.mark.parametrize("agent", COCKPIT_AGENTS)
    def test_full_build_for_every_supported_agent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent: str
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)

        open_herdr_cockpit("mybox", config, agent=agent, client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        # Launch primitive: workspace create --no-focus --label <name> ...
        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in calls
        # ... pane split --direction right --ratio 0.38 --no-focus ...
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"] in calls
        # ... pane run the two commands, agent first, shell second.
        agent_command = ["env", f"{HERDR_AGENT_VAR}={agent}", "sandboxctl", "open", "mybox"]
        flag = AGENT_OPEN_FLAGS[agent]
        if flag is not None:
            agent_command.append(flag)
        agent_command.append("--no-herdr")
        assert ["pane", "run", "pane-1", *agent_command] in calls
        assert ["pane", "run", "pane-2", "sandboxctl", "open", "mybox", "--shell", "--no-herdr"] in calls
        # ... and focus the workspace once both panes carry their commands.
        assert ["workspace", "focus", "ws-1"] in calls
        # The 2-pane layout is real server-side and the mapping is recorded
        # with the readiness flag set only after both commands launched.
        assert [pane["id"] for pane in _load_state(state)["workspaces"]["ws-1"]["panes"]] == ["pane-1", "pane-2"]
        mapping = herdr_workspace.lookup_herdr_workspace(config, "mybox")
        assert mapping.workspace_id == "ws-1"
        assert mapping.cockpit_ready is True

    def test_pane_run_order_agent_then_shell(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        panes = [call[2] for call in _pane_run_calls(tmp_path)]
        assert panes == ["pane-1", "pane-2"]

    def test_repeat_open_reuses_the_workspace_without_duplicate_pane_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        # Exactly one workspace ever; no repeated pane commands — just focus.
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 1
        assert len(_pane_run_calls(tmp_path)) == 2
        assert calls.count(["workspace", "focus", "ws-1"]) == 2
        assert list(_load_state(state)["workspaces"]) == ["ws-1"]

    def test_cross_layout_reuse_focuses_a_ready_pane_workspace_as_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cross-layout reuse (#378): a ready workspace of the *other* layout
        is focused as-is — identity and the readiness mapping are
        mode-agnostic, so the cockpit open neither rebuilds nor splits a
        single-pane workspace. `sandboxctl herdr close` is the documented
        way to switch layouts."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        # Exactly one workspace ever (the pane build's): the cockpit open
        # reused it — no split, no extra pane run, just focus.
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 1
        assert [call for call in calls if call[:2] == ["pane", "split"]] == []
        assert len(_pane_run_calls(tmp_path)) == 1
        assert calls.count(["workspace", "focus", "ws-1"]) == 2
        assert list(_load_state(state)["workspaces"]) == ["ws-1"]

    def test_live_workspace_without_ready_flag_is_rebuilt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A live workspace whose pane commands were never confirmed launched
        (interrupted build / older sandboxctl) is rebuilt, not focused as
        ready — the readiness flag, not pane liveness, decides."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        # Simulate the interrupted build: same live workspace, no flag.
        store = json.loads((tmp_path / "cfg" / "sandboxes.json").read_text())
        del store["sandboxes"]["mybox"]["herdr_cockpit_ready"]
        (tmp_path / "cfg" / "sandboxes.json").write_text(json.dumps(store))

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 2
        assert ["workspace", "close", "ws-1"] in calls
        rebuilt = herdr_workspace.lookup_herdr_workspace(config, "mybox")
        assert rebuilt.workspace_id != "ws-1"
        assert rebuilt.cockpit_ready is True
        assert ["workspace", "focus", rebuilt.workspace_id] in calls

    def test_failed_build_releases_the_workspace_and_the_next_open_rebuilds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The HIGH review case: both pane runs fail → the half-built
        workspace is released (never reported ready), and the next open
        rebuilds and actually launches the commands."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "2")

        with pytest.raises(HerdrError):
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        # No half-built workspace lingers and no mapping claims readiness.
        assert _load_state(state)["workspaces"] == {}
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

        monkeypatch.delenv("FAKE_HERDR_PANE_RUN_FAILS")
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 2
        runs = _pane_run_calls(tmp_path)
        assert len(runs) == 4  # two failed attempts, then agent + shell
        assert [
            "pane",
            "run",
            "pane-3",
            "env",
            "HERDR_AGENT=opencode",
            "sandboxctl",
            "open",
            "mybox",
            "--no-herdr",
        ] in calls
        assert ["pane", "run", "pane-4", "sandboxctl", "open", "mybox", "--shell", "--no-herdr"] in calls
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox").cockpit_ready is True

    def test_failed_build_cleanup_warns_when_close_fails_while_herdr_is_up(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#380 review: the failed-build cleanup release passes the warn hook
        (matching the rebuild branch above): a close that fails with a
        non-down error while the server is up is disclosed — the mapping is
        cleared regardless, so silence would orphan a live workspace with
        no pointer to it."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "2")

        class _CloseFails:
            """Delegates everything to the fake client; close fails with a
            non-down error while the (fake) server is up."""

            def workspace_close(self, workspace: str) -> int:
                raise HerdrError("internal_error", "simulated close failure")

            def __getattr__(self, attribute: str) -> object:
                return getattr(client, attribute)

        messages: list[str] = []
        with pytest.raises(HerdrError):
            open_herdr_cockpit("mybox", config, agent="opencode", client=_CloseFails(), echo=messages.append)

        assert any("could not be closed" in message and "manually" in message for message in messages), messages
        # The mapping was cleared regardless — the build failure is the
        # error that matters, and the next open rebuilds.
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_new_session_is_passed_through_to_the_agent_pane(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)

        open_herdr_cockpit("mybox", config, agent="pi", new_session=True, client=client, echo=lambda message: None)

        assert _pane_run_calls(tmp_path) == [
            [
                "pane",
                "run",
                "pane-1",
                "env",
                "HERDR_AGENT=pi",
                "sandboxctl",
                "open",
                "mybox",
                "--pi-only",
                "--new",
                "--no-herdr",
            ],
            ["pane", "run", "pane-2", "sandboxctl", "open", "mybox", "--shell", "--no-herdr"],
        ]

    def test_herdr_unavailable_propagates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="error")
        with pytest.raises(HerdrError):
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)


class TestOpenHerdrPane:
    """The single-pane layout (#378): the agent alone in the workspace's root pane."""

    @pytest.mark.parametrize("agent", COCKPIT_AGENTS)
    def test_full_build_for_every_supported_agent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent: str
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)

        open_herdr_pane("mybox", config, agent=agent, client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        # Launch primitive: workspace create --no-focus, then the agent
        # wrapper in the ROOT pane — never a split, never a shell pane.
        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in calls
        assert [call for call in calls if call[:2] == ["pane", "split"]] == []
        agent_command = ["env", f"{HERDR_AGENT_VAR}={agent}", "sandboxctl", "open", "mybox"]
        flag = AGENT_OPEN_FLAGS[agent]
        if flag is not None:
            agent_command.append(flag)
        agent_command.append("--no-herdr")
        assert ["pane", "run", "pane-1", *agent_command] in calls
        assert [call for call in calls if "--shell" in call] == []
        assert ["workspace", "focus", "ws-1"] in calls
        # The 1-pane layout is real server-side and the readiness mapping
        # is recorded exactly like the cockpit's (#378: mode-agnostic).
        assert [pane["id"] for pane in _load_state(state)["workspaces"]["ws-1"]["panes"]] == ["pane-1"]
        mapping = herdr_workspace.lookup_herdr_workspace(config, "mybox")
        assert mapping.workspace_id == "ws-1"
        assert mapping.cockpit_ready is True

    def test_repeat_open_reuses_the_workspace_without_duplicate_pane_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 1
        assert len(_pane_run_calls(tmp_path)) == 1
        assert calls.count(["workspace", "focus", "ws-1"]) == 2

    def test_cross_layout_reuse_focuses_a_ready_cockpit_workspace_as_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The mirror case: a ready cockpit workspace is focused as-is by the
        pane open — no rebuild, no new pane runs (the cockpit build's split
        and its two pane runs are the only ones)."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        # Exactly one workspace ever (the cockpit build's): the pane open
        # reused it without adding a split or a pane run.
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 1
        assert len([call for call in calls if call[:2] == ["pane", "split"]]) == 1
        assert len(_pane_run_calls(tmp_path)) == 2
        assert calls.count(["workspace", "focus", "ws-1"]) == 2

    def test_new_session_is_passed_through_to_the_agent_pane(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)

        open_herdr_pane("mybox", config, agent="pi", new_session=True, client=client, echo=lambda message: None)

        assert _pane_run_calls(tmp_path) == [
            [
                "pane",
                "run",
                "pane-1",
                "env",
                "HERDR_AGENT=pi",
                "sandboxctl",
                "open",
                "mybox",
                "--pi-only",
                "--new",
                "--no-herdr",
            ]
        ]

    def test_failed_build_releases_the_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Same contract as the cockpit: a build whose pane command never
        launched releases the workspace — the next open rebuilds."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "2")

        with pytest.raises(HerdrError):
            open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        assert _load_state(state)["workspaces"] == {}
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_mapping_parity_with_herdr_status_and_close(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The mapping is mode-agnostic (#378): `sandboxctl herdr status`
        reports and `close` releases a single-pane workspace exactly like a
        cockpit's."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_pane("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        status = herdr_workspace.describe_herdr_workspace("mybox", config, client=client)
        assert status.mapping is not None
        assert status.mapping.workspace_id == "ws-1"
        assert status.mapping.cockpit_ready is True
        assert status.liveness is not None
        assert status.liveness.live is True
        assert len(status.liveness.panes) == 1

        assert herdr_workspace.release_herdr_workspace("mybox", config, client=client) is True
        assert _load_state(state)["workspaces"] == {}
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None


class TestOpenHerdrCockpitInPane:
    """HERDR_ENV=1: split the current pane — no workspace, no mapping, no focus."""

    def test_inpane_split_uses_current_pane(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        monkeypatch.setenv("HERDR_ENV", "1")

        open_herdr_cockpit("mybox", config, agent="pi", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        assert [
            "pane",
            "split",
            "--current",
            "--direction",
            "right",
            "--ratio",
            "0.38",
            "--no-focus",
        ] in calls
        # The busy current pane's command is typed LAST (after the fresh
        # shell pane's): its shell only consumes the line once sandboxctl
        # exits. The agent command still carries the inline hint.
        assert _pane_run_calls(tmp_path) == [
            ["pane", "run", "pane-10", "sandboxctl", "open", "mybox", "--shell", "--no-herdr"],
            [
                "pane",
                "run",
                "pane-9",
                "env",
                "HERDR_AGENT=pi",
                "sandboxctl",
                "open",
                "mybox",
                "--pi-only",
                "--no-herdr",
            ],
        ]
        # No workspace was created, focused, or recorded.
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_inpane_skips_server_gating_and_the_cockpit_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """In-pane the server is necessarily up (sandboxctl runs inside one
        of its panes) and the split must reach the user's session, so the
        flow neither gates availability nor touches the cockpit session."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")

        open_herdr_cockpit("mybox", config, agent="opencode", echo=lambda message: None)

        raw = _client_calls(tmp_path)
        # No availability gating ran: no version check, no status, no start.
        assert ["--version"] not in raw
        assert [call for call in raw if call[-3:] == ["status", "server", "--json"]] == []
        assert [call for call in raw if call[:2] == ["server", "start"]] == []
        # And nothing went to the cockpit session.
        assert all(call[:2] != ["--session", "sandboxctl"] for call in raw)

    def test_inpane_honours_herdr_session_when_exposed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """If herdr exposes the pane's session as HERDR_SESSION, the split
        reaches that session instead of the default socket."""
        self._expose_fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("HERDR_SESSION", "user-tui")
        herdr_cockpit.inpane_herdr_client().pane_run("pane-1", ["true"])
        assert ["--session", "user-tui", "pane", "run", "pane-1", "true"] in _client_calls(tmp_path)

    def test_inpane_client_is_session_less_by_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._expose_fake_herdr(tmp_path, monkeypatch)
        monkeypatch.delenv("HERDR_SESSION", raising=False)
        herdr_cockpit.inpane_herdr_client().pane_run("pane-1", ["true"])
        assert ["pane", "run", "pane-1", "true"] in _client_calls(tmp_path)

    @staticmethod
    def _expose_fake_herdr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Make `herdr` on PATH resolve to the fake, for factory-driven tests."""
        _fake_herdr(tmp_path, monkeypatch)  # wires FAKE_HERDR_* for the script
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "herdr").symlink_to(FAKE_HERDR)
        (bin_dir / "herdr").chmod(0o755)
        monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    def test_inpane_detected_from_the_environment_by_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        monkeypatch.setenv("HERDR_ENV", "1")

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        assert [call for call in _verbs(tmp_path) if call[:2] == ["workspace", "create"]] == []

    def test_out_of_pane_env_is_ignored(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Without HERDR_ENV=1 the workspace flow runs even with the
        explicit override unset."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.delenv("HERDR_ENV", raising=False)

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, inpane=False, echo=lambda message: None)

        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in _verbs(tmp_path)

    def test_explicit_inpane_override_beats_the_environment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.delenv("HERDR_ENV", raising=False)

        # No seeded workspace: the --current split has no pane to split, a
        # loud failure — never a silently created workspace instead.
        with pytest.raises(HerdrError):
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, inpane=True, echo=lambda message: None)

        assert [call for call in _verbs(tmp_path) if call[:2] == ["workspace", "create"]] == []


class TestReexecAgentHint:
    """The one-shot ``os.execve`` that puts ``HERDR_AGENT`` in the exec-time env (#378)."""

    @staticmethod
    def _sandboxctl_script(tmp_path: Path) -> str:
        """A plausible console-script argv[0] that passes the invoker guard."""
        script = tmp_path / "bin" / "sandboxctl"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.touch()
        return str(script)

    def test_reexecs_once_with_the_hint_when_absent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Without HERDR_AGENT the process is replaced once: same Python,
        same argv, one extra env var — so herdr's exec-time env detection
        sees the agent kind."""
        monkeypatch.delenv("HERDR_AGENT", raising=False)
        script = self._sandboxctl_script(tmp_path)
        monkeypatch.setattr(sys, "argv", [script, "open", "mybox"])
        execve = MagicMock()
        monkeypatch.setattr(os, "execve", execve)
        messages: list[str] = []

        reexec_with_agent_hint("mybox", "pi", echo=messages.append)

        execve.assert_called_once()
        executable, args, env = execve.call_args.args
        assert executable == sys.executable
        assert args == [sys.executable, script, "open", "mybox"]
        assert env["HERDR_AGENT"] == "pi"
        # The re-exec also carries the mode its caller resolved (#380
        # review), scoped to the sandbox being opened, so the re-exec'd run
        # never re-resolves it — and cannot honor it for another sandbox.
        assert env[HERDR_REEXEC_MODE_VAR] == "mybox:pi"
        assert any("Re-execing" in message for message in messages)

    def test_present_hint_never_reexecs(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The loop guard: the re-exec'd run (and any wrapper that already
        carries the hint, e.g. the cockpit's agent pane) must never re-exec."""
        monkeypatch.setenv("HERDR_AGENT", "pi")
        execve = MagicMock()
        monkeypatch.setattr(os, "execve", execve)

        reexec_with_agent_hint("mybox", "pi", echo=lambda message: None)

        execve.assert_not_called()

    def test_unrecognised_invoker_never_reexecs(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A non-sandboxctl argv[0] (a test runner, ``python -c``) must never
        be re-exec'd; the open degrades to an undetected hint, disclosed."""
        monkeypatch.delenv("HERDR_AGENT", raising=False)
        monkeypatch.setattr(sys, "argv", [str(tmp_path / "pytest"), "-q"])
        (tmp_path / "pytest").touch()
        execve = MagicMock()
        monkeypatch.setattr(os, "execve", execve)
        messages: list[str] = []

        reexec_with_agent_hint("mybox", "opencode", echo=messages.append)

        execve.assert_not_called()
        assert any("could not re-exec" in message for message in messages)

    def test_recursion_guard_holds_for_cockpit_pane_commands(self) -> None:
        """The pane commands carry --no-herdr, so an open replayed inside a
        built pane never activates integration and never reaches the
        re-exec (no cockpit-in-cockpit, no re-exec loop)."""
        for command in (agent_pane_command("mybox", "opencode"), shell_pane_command("mybox")):
            assert "--no-herdr" in command


class TestPaneRunRetry:
    """Wait for the pane shell, check the result, retry exactly once."""

    def test_one_failure_is_retried_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "1")
        messages: list[str] = []

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=messages.append)

        runs = _pane_run_calls(tmp_path)
        assert len([run for run in runs if run[2] == "pane-1"]) == 2  # failed once, retried once
        assert len([run for run in runs if run[2] == "pane-2"]) == 1
        assert any("retrying" in message for message in messages)

    def test_second_failure_is_loud_and_releases_the_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "2")

        with pytest.raises(HerdrError) as excinfo:
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        assert excinfo.value.code == "pane_not_ready"
        runs = _pane_run_calls(tmp_path)
        assert len([run for run in runs if run[2] == "pane-1"]) == 2  # initial + exactly one retry
        assert [run for run in runs if run[2] == "pane-2"] == []  # never reached the shell pane
        # The half-built workspace was released, not left for a false-ready.
        assert _load_state(state)["workspaces"] == {}
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_non_transient_failure_is_not_retried(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Timeouts, syntax errors, and other non-transient failures
        propagate immediately — only pane-readiness signals are retried."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "1")
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_ERROR", "internal_error")

        with pytest.raises(HerdrError) as excinfo:
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        assert excinfo.value.code == "internal_error"
        runs = _pane_run_calls(tmp_path)
        assert len([run for run in runs if run[2] == "pane-1"]) == 1  # no retry
        assert [run for run in runs if run[2] == "pane-2"] == []


class TestOpenCli:
    """`sandboxctl open <name> --herdr` end to end (fake-herdr, no binary)."""

    @pytest.fixture()
    def cockpit_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[SandboxctlConfig, CliHerdrClient, Path]:
        """A healthy sandbox on a fake-herdr host; tmp_path holds the record."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda *args, **kwargs: client)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        return config, client, state

    def test_open_herdr_builds_the_single_pane_workspace(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        """`--herdr` now means the single-pane layout (#378): the agent
        wrapper runs in the workspace's root pane — no split, no shell pane."""
        result = runner.invoke(app, ["open", "mybox", "--herdr"])
        assert result.exit_code == 0, result.output
        assert "Herdr workspace for 'mybox' ready" in result.output
        calls = _verbs(tmp_path)
        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in calls
        # Single pane: the agent wrapper in the root pane, never a split.
        assert [call for call in calls if call[:2] == ["pane", "split"]] == []
        assert [
            "pane",
            "run",
            "pane-1",
            "env",
            "HERDR_AGENT=opencode",
            "sandboxctl",
            "open",
            "mybox",
            "--no-herdr",
        ] in calls
        assert [call for call in calls if "--shell" in call] == []
        assert ["workspace", "focus", "ws-1"] in calls

    def test_open_herdr_cockpit_flag_builds_the_cockpit(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        """The 2-pane cockpit is the opt-in since #378: --herdr-cockpit
        implies --herdr and keeps the split with the shell pane."""
        result = runner.invoke(app, ["open", "mybox", "--herdr-cockpit"])
        assert result.exit_code == 0, result.output
        assert "Herdr cockpit for 'mybox' ready" in result.output
        calls = _verbs(tmp_path)
        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in calls
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"] in calls
        agent_command = [
            "pane",
            "run",
            "pane-1",
            "env",
            "HERDR_AGENT=opencode",
            "sandboxctl",
            "open",
            "mybox",
            "--no-herdr",
        ]
        assert agent_command in calls
        assert ["pane", "run", "pane-2", "sandboxctl", "open", "mybox", "--shell", "--no-herdr"] in calls
        assert ["workspace", "focus", "ws-1"] in calls

    def test_recorded_pi_agent_drives_the_cockpit(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        """No explicit flag: the recorded agent association resolves pi."""
        config, _, _ = cockpit_env
        record_policy_association(config, "mybox", "myprofile", agent="pi")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        assert [
            "pane",
            "run",
            "pane-1",
            "env",
            "HERDR_AGENT=pi",
            "sandboxctl",
            "open",
            "mybox",
            "--pi-only",
            "--no-herdr",
        ] in _verbs(tmp_path)

    def test_explicit_pi_flag_overrides_the_recorded_agent(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        result = runner.invoke(app, ["open", "mybox", "--herdr", "--pi-only"])
        assert result.exit_code == 0, result.output
        assert [
            "pane",
            "run",
            "pane-1",
            "env",
            "HERDR_AGENT=pi",
            "sandboxctl",
            "open",
            "mybox",
            "--pi-only",
            "--no-herdr",
        ] in _verbs(tmp_path)

    @pytest.mark.parametrize(
        ("herdr_flag", "flag"),
        [
            ("--herdr", "--shell"),
            ("--herdr", "--code"),
            ("--herdr", "--code-only"),
            ("--herdr", "--opencode-server"),
            ("--herdr-cockpit", "--shell"),
            ("--herdr-cockpit", "--code"),
            ("--herdr-cockpit", "--code-only"),
            ("--herdr-cockpit", "--opencode-server"),
        ],
    )
    def test_wrong_combinations_error_clearly(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        herdr_flag: str,
        flag: str,
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        diagnose = MagicMock()
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", diagnose)

        result = runner.invoke(app, ["open", "mybox", herdr_flag, flag])

        assert result.exit_code == 1
        # The rejection names the exact herdr flag that was rejected.
        assert f"{herdr_flag} cannot be combined" in result.output
        assert flag in result.output
        diagnose.assert_not_called()  # rejected before any health check
        assert _verbs(tmp_path) == []  # herdr was never invoked

    def test_no_herdr_wins_silently_over_herdr(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--no-herdr is the explicit opt-out and wins without an error
        (tri-state plumbing; it will override a future config default too)."""
        config = _config(tmp_path)

        def _forbidden(*args: object, **kwargs: object) -> CliHerdrClient:
            raise AssertionError("herdr must not be invoked when --no-herdr wins")

        monkeypatch.setattr(herdr_workspace, "default_herdr_client", _forbidden)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox", "--herdr", "--no-herdr"])

        assert result.exit_code == 0, result.output  # no contradiction error
        exec_interactive.assert_called_once()  # a plain agent open ran

    def test_without_herdr_nothing_changes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Plain `open` never touches herdr and keeps its agent behavior."""
        config = _config(tmp_path)

        def _forbidden(*args: object, **kwargs: object) -> CliHerdrClient:
            raise AssertionError("herdr must not be invoked without --herdr")

        monkeypatch.setattr(herdr_workspace, "default_herdr_client", _forbidden)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        exec_interactive.assert_called_once()

    def test_absent_herdr_is_an_actionable_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        _force_interactive(monkeypatch)
        monkeypatch.setattr(
            herdr_workspace, "default_herdr_client", lambda *args, **kwargs: CliHerdrClient(binary="/nonexistent/herdr")
        )
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 1
        assert HERDR_INSTALL_URL in result.output

    def test_below_floor_herdr_is_an_actionable_error(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.4")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 1
        assert "0.9.5" in result.output
        assert "https://herdr.dev/tui/docs/install/" in result.output

    def test_down_server_is_autostarted(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        assert "starting it" in result.output
        assert ["--session", "sandboxctl", "server"] in _client_calls(tmp_path)

    def test_failed_autostart_is_an_actionable_error(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_ERROR", "server_start_failed")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 1
        assert "start it manually" in result.output

    def test_herdr_agent_is_never_exported_or_persisted(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        result = runner.invoke(app, ["open", "mybox", "--herdr"])
        assert result.exit_code == 0, result.output

        # Inline on the agent pane command only: the shell pane and every
        # recorded payload token carry no export and no stray hint.
        runs = _pane_run_calls(tmp_path)
        assert all("export" not in run for run in runs)
        hinted = [run for run in runs if any(token.startswith(f"{HERDR_AGENT_VAR}=") for token in run)]
        assert len(hinted) == 1
        assert hinted[0][2] == "pane-1"  # the agent pane, nothing else
        # And nothing sandboxctl wrote (the association store under cfg/)
        # mentions the hint variable.
        for written in (tmp_path / "cfg").rglob("*"):
            if written.is_file():
                assert HERDR_AGENT_VAR not in written.read_text(), written

    @pytest.mark.parametrize(
        ("pane_signal", "pane_value"),
        [("HERDR_ENV", "1"), ("TERM_PROGRAM", "herdr")],
    )
    def test_herdr_env_inpane_flow_via_cli(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        pane_signal: str,
        pane_value: str,
    ) -> None:
        """CLI-level in-pane single-pane open (#378): the agent runs in the
        current pane — no split, no workspace, no focus, no attach. The only
        herdr work is the one-shot re-exec that sets the detection hint;
        the mock declines (returns), so this run also covers the decline
        path: the already-resolved mode is remembered and never resolved —
        or warned — twice in one run."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv(pane_signal, pane_value)
        order: list[str] = []
        reexec = MagicMock(side_effect=lambda name, agent: order.append("reexec"))
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        resolve_default_mode = MagicMock(return_value="opencode")
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", resolve_default_mode)
        report = MagicMock(healthy=True)
        diagnose = MagicMock(side_effect=lambda *args, **kwargs: (order.append("diagnose"), report)[1])
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", diagnose)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        raw = _client_calls(tmp_path)
        calls = _verbs(tmp_path)
        # The current pane keeps the agent: the plain agent open ran here.
        exec_interactive.assert_called_once()
        # The detection hint was requested for the recorded agent...
        reexec.assert_called_once_with("mybox", "opencode")
        # ...and the resolution ran exactly once (as the re-exec's argument)
        # even though the re-exec declined: the decline path remembers the
        # resolved mode instead of repeating the recorded-agent lookup
        # (and its profile-mismatch warning) below.
        resolve_default_mode.assert_called_once_with("mybox", config)
        # ...and it ran BEFORE the side-effectful recovery prelude, so the
        # re-exec'd run never repeats it (container-death recovery, SSH
        # resync, drift warnings, keepalive all run once, not twice).
        assert order == ["reexec", "diagnose"]
        # ...and nothing else herdr-related happened: no split, no server
        # gating, no cockpit session, no workspace verbs, no focus.
        assert [call for call in calls if call[:2] == ["pane", "split"]] == []
        assert ["--version"] not in raw
        assert [call for call in raw if call[-3:] == ["status", "server", "--json"]] == []
        assert all(call[:2] != ["--session", "sandboxctl"] for call in raw)
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_explicit_herdr_inpane_runs_the_agent_in_the_current_pane(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """CLI-level in-pane open with an explicit `--herdr` and the default
        pane layout (#380 review): the tested in-pane paths covered only a
        plain `open` (source herdr-env) and `--herdr-cockpit` — this one
        uniquely combines the layout-flip notice, the in-pane re-exec, and
        the workspace-skip branches. Like every integration-on in-pane
        open, the agent runs in the current pane, and the one-time
        migration notice prints once (marker created)."""
        from sandboxctl.open_cmd import _HERDR_LAYOUT_FLIP_NOTICE

        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        order: list[str] = []
        reexec = MagicMock(side_effect=lambda name, agent: order.append("reexec"))
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        resolve_default_mode = MagicMock(return_value="opencode")
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", resolve_default_mode)
        report = MagicMock(healthy=True)
        diagnose = MagicMock(side_effect=lambda *args, **kwargs: (order.append("diagnose"), report)[1])
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", diagnose)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        first = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert first.exit_code == 0, first.output
        raw = _client_calls(tmp_path)
        calls = _verbs(tmp_path)
        # The current pane keeps the agent: the plain agent open ran here.
        exec_interactive.assert_called_once()
        # The decision is cli-herdr but the flow is the in-pane one: the
        # one-shot re-exec fired before the side-effectful prelude...
        reexec.assert_called_once_with("mybox", "opencode")
        resolve_default_mode.assert_called_once_with("mybox", config)
        assert order == ["reexec", "diagnose"]
        # ...and nothing else herdr-related happened: no split, no server
        # gating, no cockpit session, no workspace verbs, no focus.
        assert [call for call in calls if call[:2] == ["pane", "split"]] == []
        assert ["--version"] not in raw
        assert [call for call in raw if call[-3:] == ["status", "server", "--json"]] == []
        assert all(call[:2] != ["--session", "sandboxctl"] for call in raw)
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None
        # The `--herdr` layout-flip migration notice printed once (marker
        # created), and only once.
        assert "now opens the single-pane workspace" in first.output
        assert (config.config_dir / _HERDR_LAYOUT_FLIP_NOTICE).exists()

        second = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert second.exit_code == 0, second.output
        assert "now opens the single-pane workspace" not in second.output

    def test_auto_in_pane_false_keeps_inpane_opens_plain(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The persistent config opt-out (#380 review): with
        `[herdr] auto_in_pane = false`, a plain agent-mode open inside a
        herdr pane stays plain — no re-exec, no activation notice, no
        herdr verbs — without any per-invocation env switch."""
        from sandboxctl.open_cmd import _HERDR_ENV_ACTIVATION_NOTICE

        config = SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=HerdrConfig(auto_in_pane=False),
        )
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", MagicMock(return_value="opencode"))
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=MagicMock(healthy=True)))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        # A plain open: the agent ran, and nothing herdr happened.
        exec_interactive.assert_called_once()
        reexec.assert_not_called()
        assert "auto-activates herdr integration" not in result.output
        assert not (config.config_dir / _HERDR_ENV_ACTIVATION_NOTICE).exists()
        assert _verbs(tmp_path) == []

    def test_herdr_env_inpane_reexeced_run_skips_the_hint_block(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The re-exec'd run already carries HERDR_AGENT, so the hint block
        is skipped whole — and the mode the pre-re-exec run resolved (and
        any profile warning it printed) is carried in the re-exec env,
        scoped to this sandbox and consumed on first read, so
        `_resolve_default_mode` never runs again in the re-exec'd run
        (#380 review: the warning prints once, not once per process — and
        the carried value cannot leak into the agent's process tree)."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        monkeypatch.setenv("HERDR_AGENT", "opencode")
        monkeypatch.setenv(HERDR_REEXEC_MODE_VAR, "mybox:pi")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        resolve_default_mode = MagicMock(return_value="opencode")
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", resolve_default_mode)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        reexec.assert_not_called()
        # The mode resolution never ran: the carried mode (pi) drove the
        # plain open, not the resolution's opencode answer.
        resolve_default_mode.assert_not_called()
        assert "resume pi session" in result.output
        exec_interactive.assert_called_once()
        # The carried value is single-use: consumed on first read, so it
        # can never reach a child process.
        assert HERDR_REEXEC_MODE_VAR not in os.environ

    def test_herdr_env_inpane_run_without_carried_mode_still_resolves(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A run carrying HERDR_AGENT but no carried mode (an open inside an
        agent pane wrapper, or a re-exec from an older sandboxctl) falls
        back to the normal single resolution."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        monkeypatch.setenv("HERDR_AGENT", "opencode")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        resolve_default_mode = MagicMock(return_value="opencode")
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", resolve_default_mode)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        reexec.assert_not_called()
        resolve_default_mode.assert_called_once_with("mybox", config)
        assert "resume pi session" not in result.output
        exec_interactive.assert_called_once()

    def test_herdr_env_inpane_carried_mode_for_another_sandbox_is_ignored(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A carried mode naming a *different* sandbox is never honored
        (#380 review): the value is sandbox-scoped, so a stale or user-set
        `SANDBOXCTL_HERDR_REEXEC_MODE` cannot launch the wrong agent or
        skip this sandbox's own recorded-agent resolution."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        monkeypatch.setenv("HERDR_AGENT", "opencode")
        monkeypatch.setenv(HERDR_REEXEC_MODE_VAR, "otherbox:pi")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        resolve_default_mode = MagicMock(return_value="opencode")
        monkeypatch.setattr("sandboxctl.open_cmd._resolve_default_mode", resolve_default_mode)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        reexec.assert_not_called()
        # The foreign carried mode was discarded: this sandbox's own
        # recorded agent was resolved — and the stale value was consumed
        # either way, so it cannot reach a child process.
        resolve_default_mode.assert_called_once_with("mybox", config)
        assert "resume pi session" not in result.output
        exec_interactive.assert_called_once()
        assert HERDR_REEXEC_MODE_VAR not in os.environ

    def test_herdr_env_auto_activation_notice_prints_once(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """#380 review: the HERDR_ENV auto-activation changes outcomes for a
        config that disabled (or never enabled) herdr — such opens used to
        stay plain. The first in-pane activation discloses the flip and
        every opt-out; a marker in the config dir keeps it one-time."""
        from sandboxctl.open_cmd import _HERDR_ENV_ACTIVATION_NOTICE

        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", MagicMock())
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", MagicMock(return_value=0))

        first = runner.invoke(app, ["open", "mybox"])

        assert first.exit_code == 0, first.output
        assert "auto-activates herdr integration" in first.output
        assert "--no-herdr" in first.output
        assert "SANDBOXCTL_NO_HERDR" in first.output
        assert "SANDBOXCTL_HERDR_ENABLED=0" in first.output
        assert (config.config_dir / _HERDR_ENV_ACTIVATION_NOTICE).exists()

        second = runner.invoke(app, ["open", "mybox"])

        assert second.exit_code == 0, second.output
        assert "auto-activates herdr integration" not in second.output

    def test_herdr_env_auto_activation_notice_skipped_when_config_enables_herdr(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A config that already enables herdr sees no in-pane notice: the
        auto-activation changes nothing for its user (the config layer
        would have activated anyway)."""
        from sandboxctl.open_cmd import _HERDR_ENV_ACTIVATION_NOTICE

        config = SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=HerdrConfig(enabled=True),
        )
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", MagicMock())
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", MagicMock(return_value=0))

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "auto-activates herdr integration" not in result.output
        assert not (config.config_dir / _HERDR_ENV_ACTIVATION_NOTICE).exists()

    def test_herdr_env_inpane_is_inert_without_a_tty(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A stray HERDR_ENV=1 in a non-TTY context never triggers the
        re-exec: the decision is inert like every other *on* layer, the note
        explains why, and the plain agent open proceeds."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        monkeypatch.delenv("CI", raising=False)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" in result.output
        reexec.assert_not_called()
        exec_interactive.assert_called_once()
        assert _verbs(tmp_path) == []

    def test_herdr_env_inpane_cockpit_flag_splits_the_current_pane(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """An explicit cockpit request inside a pane keeps the legacy
        in-pane cockpit behavior (#378): split the current pane, with the
        hint inlined on the agent pane's wrapper command (no re-exec)."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch, session=None)
        _seed_workspace(state, "ws-9", "pane-9")
        _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: client)
        monkeypatch.setenv("HERDR_ENV", "1")
        reexec = MagicMock()
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", reexec)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", exec_interactive)

        result = runner.invoke(app, ["open", "mybox", "--herdr-cockpit"])

        assert result.exit_code == 0, result.output
        assert "ready in the current pane" in result.output
        calls = _verbs(tmp_path)
        assert [
            "pane",
            "split",
            "--current",
            "--direction",
            "right",
            "--ratio",
            "0.38",
            "--no-focus",
        ] in calls
        # The agent pane's wrapper carries the hint inline — no re-exec.
        reexec.assert_not_called()
        exec_interactive.assert_not_called()
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []


class _CliEnv:
    """Shared setup for `open` CLI tests that drive a [herdr] config (#317)."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        herdr_config: HerdrConfig | None = None,
        interactive: bool = True,
        client: CliHerdrClient | None = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.config = SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=herdr_config or HerdrConfig(),
        )
        self.client, self.state = _fake_herdr(tmp_path, monkeypatch)
        if client is not None:
            self.client = client
        if interactive:
            _force_interactive(monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda *args, **kwargs: self.client)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: self.config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        self.exec_interactive = MagicMock(return_value=0)
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_exec_interactive", self.exec_interactive)

    def verbs(self) -> list[list[str]]:
        return _verbs(self.tmp_path)

    def created_workspaces(self) -> int:
        return len([call for call in self.verbs() if call[:2] == ["workspace", "create"]])


class TestHerdrConfigActivation:
    """`[herdr] enabled = true` auto-activates the cockpit — and every opt-out wins (#317)."""

    def test_enabled_config_plain_open_builds_the_single_pane_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A plain `open <name>` in an agent mode builds the single-pane
        herdr workspace when [herdr] enabled = true — no --herdr flag needed.
        The cockpit is opt-in since #378 (layout = "cockpit" or
        --herdr-cockpit)."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "Herdr workspace for 'mybox' ready" in result.output
        assert env.created_workspaces() == 1
        assert [call for call in env.verbs() if call[:2] == ["pane", "split"]] == []
        assert env.exec_interactive.call_count == 0  # the agent runs in a pane, not here

    def test_cockpit_layout_config_builds_the_cockpit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """[herdr] layout = "cockpit" keeps the 2-pane split for a plain
        agent open — the config-level cockpit opt-in (#378)."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True, layout="cockpit"))

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "Herdr cockpit for 'mybox' ready" in result.output
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"] in (env.verbs())

    def test_herdr_flag_prints_the_migration_notice_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """#378 flipped what `--herdr` builds (cockpit → single-pane), so the
        first `--herdr` open discloses the flip and the `--herdr-cockpit`
        opt-in; a marker in the config dir keeps it one-time."""
        from sandboxctl.open_cmd import _HERDR_LAYOUT_FLIP_NOTICE

        env = _CliEnv(tmp_path, monkeypatch)

        first = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert first.exit_code == 0, first.output
        assert "now opens the single-pane workspace" in first.output
        assert "--herdr-cockpit" in first.output
        marker = env.config.config_dir / _HERDR_LAYOUT_FLIP_NOTICE
        assert marker.exists()

        second = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert second.exit_code == 0, second.output
        assert "now opens the single-pane workspace" not in second.output

    def test_herdr_cockpit_flag_never_prints_the_migration_notice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The notice is about the pane-layout flip: an explicit
        --herdr-cockpit gets the old layout, so there is nothing to flip."""
        from sandboxctl.open_cmd import _HERDR_LAYOUT_FLIP_NOTICE

        env = _CliEnv(tmp_path, monkeypatch)

        result = runner.invoke(app, ["open", "mybox", "--herdr-cockpit"])

        assert result.exit_code == 0, result.output
        assert "now opens the single-pane workspace" not in result.output
        assert not (env.config.config_dir / _HERDR_LAYOUT_FLIP_NOTICE).exists()

    def test_enabled_config_plain_open_never_prints_the_migration_notice(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The notice is scoped to the explicit `--herdr` flag; the
        config-side flip is disclosed by the load-time warning instead."""
        _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "now opens the single-pane workspace" not in result.output

    def test_disabled_config_plain_open_changes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        env = _CliEnv(tmp_path, monkeypatch)  # [herdr] enabled = false (default)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert env.verbs() == []
        assert env.exec_interactive.call_count == 1

    def test_no_herdr_overrides_enabled_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--no-herdr always wins: enabled=true + --no-herdr is a plain open."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))

        result = runner.invoke(app, ["open", "mybox", "--no-herdr"])

        assert result.exit_code == 0, result.output
        assert env.verbs() == []
        assert env.exec_interactive.call_count == 1

    def test_env_kill_switch_overrides_enabled_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))
        monkeypatch.setenv("SANDBOXCTL_NO_HERDR", "1")

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert env.verbs() == []
        assert env.exec_interactive.call_count == 1

    def test_env_enable_switch_builds_the_cockpit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """SANDBOXCTL_HERDR_ENABLED beats [herdr] enabled = false."""
        env = _CliEnv(tmp_path, monkeypatch)
        monkeypatch.setenv("SANDBOXCTL_HERDR_ENABLED", "1")

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert env.created_workspaces() == 1

    def test_enabled_config_shell_flag_keeps_plain_shell(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Auto-activation is agent-mode only: --shell keeps its own behavior."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))
        connect = MagicMock()
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_connect", connect)

        result = runner.invoke(app, ["open", "mybox", "--shell"])

        assert result.exit_code == 0, result.output
        connect.assert_called_once()
        assert env.verbs() == []

    def test_enabled_config_recursion_guard(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The cockpit's own pane commands (which carry --no-herdr) must not
        re-activate the cockpit when [herdr] enabled = true: simulating the
        agent pane's recorded command builds exactly one workspace."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True))

        first = runner.invoke(app, ["open", "mybox"])
        assert first.exit_code == 0, first.output
        assert env.created_workspaces() == 1

        # The agent pane's wrapper command runs `sandboxctl open mybox
        # --no-herdr` once its shell consumes the line — replay it.
        agent_runs = [run for run in _pane_run_calls(tmp_path) if run[2] == "pane-1"]
        assert agent_runs[0][-1] == "--no-herdr"
        recursive = runner.invoke(app, ["open", "mybox", "--no-herdr"])

        assert recursive.exit_code == 0, recursive.output
        assert env.created_workspaces() == 1  # no second cockpit, ever
        assert env.exec_interactive.call_count == 1  # the pane ran a plain agent open


class TestHerdrNonInteractiveGate:
    """Non-TTY/CI contexts: a requested cockpit is inert, a server is never spawned (#317)."""

    def test_herdr_flag_is_inert_without_a_tty(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--herdr under CliRunner (stdout is never a tty): a printed note,
        no client construction, no server spawn, and the plain open proceeds."""
        monkeypatch.delenv("CI", raising=False)
        env = _CliEnv(tmp_path, monkeypatch, interactive=False)

        def _forbidden(*args: object, **kwargs: object) -> CliHerdrClient:
            raise AssertionError("no herdr client may be created in a non-TTY context")

        monkeypatch.setattr(herdr_workspace, "default_herdr_client", _forbidden)

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" in result.output
        assert env.exec_interactive.call_count == 1  # plain agent open ran
        assert _verbs(tmp_path) == []  # nothing was spawned, not even --version

    def test_enabled_config_is_inert_without_a_tty(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("CI", raising=False)
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True), interactive=False)

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" in result.output
        assert env.verbs() == []
        assert env.exec_interactive.call_count == 1

    def test_ci_environment_is_inert_even_on_a_tty(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """CI beats a real terminal: never force-spawn a server under CI."""
        monkeypatch.setattr("sandboxctl.config._stdout_isatty", lambda: True)
        monkeypatch.setattr("sandboxctl.config._stdin_isatty", lambda: True)
        monkeypatch.delenv("SANDBOXCTL_NO_HERDR", raising=False)
        monkeypatch.delenv("SANDBOXCTL_HERDR_ENABLED", raising=False)
        monkeypatch.setenv("CI", "true")
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True), interactive=False)

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" in result.output
        assert env.verbs() == []
        assert env.exec_interactive.call_count == 1

    def test_no_herdr_wins_silently_without_a_note(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """An opt-out is not a suppression: no note, no herdr, plain open."""
        monkeypatch.delenv("CI", raising=False)
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True), interactive=False)

        result = runner.invoke(app, ["open", "mybox", "--no-herdr"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" not in result.output
        assert env.exec_interactive.call_count == 1

    def test_mistyped_env_switch_is_an_actionable_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _CliEnv(tmp_path, monkeypatch)
        monkeypatch.setenv("SANDBOXCTL_NO_HERDR", "maybe")

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 1
        assert "SANDBOXCTL_NO_HERDR" in result.output
        assert "must be a boolean" in result.output

    def test_shell_open_in_non_tty_prints_no_cockpit_note(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The inert note fires only for opens that could have hosted a
        cockpit: a --shell open was never going to build one, so a cockpit
        note there would be misleading (#317 review)."""
        monkeypatch.delenv("CI", raising=False)
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True), interactive=False)
        connect = MagicMock()
        monkeypatch.setattr("sandboxctl.open_cmd.osh.sandbox_connect", connect)

        result = runner.invoke(app, ["open", "mybox", "--shell"])

        assert result.exit_code == 0, result.output
        assert "no interactive terminal" not in result.output
        connect.assert_called_once()
        assert env.verbs() == []


class TestHerdrModeGuard:
    """An explicit --herdr with a mode the cockpit cannot host is a loud error (#317 review)."""

    def test_future_non_agent_mode_errors_before_any_side_effect(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A mode a later release adds (and the cockpit cannot host) must be
        rejected like --shell/--code today — never silently downgraded to a
        plain open. The check runs before any health check."""
        from sandboxctl.open_cmd import open_sandbox

        config = _config(tmp_path)
        _force_interactive(monkeypatch)
        diagnose = MagicMock()
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", diagnose)

        with pytest.raises(typer.Exit) as excinfo:
            open_sandbox("mybox", config, mode="future-mode", herdr=True)

        assert excinfo.value.exit_code == 1
        output = capsys.readouterr().out
        assert "--herdr cannot be combined with open mode 'future-mode'" in output
        diagnose.assert_not_called()  # rejected before any health check

    def test_help_renders_the_herdr_flags_literally(self) -> None:
        """Rich renders `open --help` (rich_markup_mode="rich"); a bare
        `[herdr]` in the help text would be parsed as markup and vanish.
        The literal section name must survive (#317 review)."""
        result = runner.invoke(app, ["open", "--help"])

        assert result.exit_code == 0, result.output
        assert "[herdr]" in result.output
        assert "SANDBOXCTL_HERDR_ENABLED" in result.output


class TestAttachOnOpen:
    """`[herdr] attach_on_open`: attach the TUI after building/focusing (#317)."""

    def test_attach_runs_after_focus_by_default(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        env = _CliEnv(tmp_path, monkeypatch)

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        calls = env.verbs()
        assert ["workspace", "focus", "ws-1"] in calls
        assert [] in calls
        # Attach is the last verb, strictly after the focus.
        assert calls.index(["workspace", "focus", "ws-1"]) < calls.index([])
        assert "Attaching to the workspace" in result.output

    def test_attach_on_open_false_never_attaches(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(attach_on_open=False))

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
        assert ["attach"] not in env.verbs()

    def test_inpane_open_never_attaches(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The TUI is already running when the open happens inside a pane —
        and since #378 a plain in-pane open is single-pane: the agent runs
        in the current pane, with no workspace verbs at all."""
        env = _CliEnv(
            tmp_path,
            monkeypatch,
            herdr_config=HerdrConfig(enabled=True),
            client=_fake_herdr(tmp_path, monkeypatch, session=None)[0],
        )
        _seed_workspace(env.state, "ws-9", "pane-9")
        monkeypatch.setattr(herdr_cockpit, "inpane_herdr_client", lambda *args, **kwargs: env.client)
        monkeypatch.setattr(herdr_cockpit, "reexec_with_agent_hint", MagicMock())
        monkeypatch.setenv("HERDR_ENV", "1")

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        verbs = env.verbs()
        assert ["attach"] not in verbs
        assert ["workspace", "focus", "ws-1"] not in verbs
        assert [call for call in verbs if call[:2] == ["workspace", "create"]] == []
        assert env.exec_interactive.call_count == 1  # the agent runs in the current pane

    def test_attach_exit_status_becomes_the_open_exit_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The attached TUI's exit status is `open`'s exit status."""
        _CliEnv(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_ATTACH_EXIT", "7")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 7


class TestHerdrConfigWiring:
    """`[herdr]` binary / min_version / right_ratio reach the client and the split (#317)."""

    def test_right_ratio_from_config_sizes_the_split(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """right_ratio applies only in the cockpit layout (#378)."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True, right_ratio=0.5, layout="cockpit"))

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.5", "--no-focus"] in (env.verbs())

    def test_cockpit_flag_beats_the_pane_layout_config(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--herdr-cockpit overrides [herdr] layout = "pane" per invocation."""
        env = _CliEnv(tmp_path, monkeypatch, herdr_config=HerdrConfig(enabled=True, layout="pane"))

        result = runner.invoke(app, ["open", "mybox", "--herdr-cockpit"])

        assert result.exit_code == 0, result.output
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"] in (env.verbs())

    def test_binary_override_replaces_path_discovery(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """config.herdr.binary points the real default client at fake-herdr —
        no default_herdr_client monkeypatch, no `herdr` on PATH."""
        _fake_herdr(tmp_path, monkeypatch)
        record = tmp_path / "record.jsonl"
        _force_interactive(monkeypatch)
        config = SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=HerdrConfig(enabled=True, binary=str(FAKE_HERDR)),
        )
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())

        result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0, result.output
        # Every recorded invocation drove the configured binary, not a
        # PATH-discovered `herdr` (which does not exist here).
        raw = [json.loads(line)["argv"] for line in record.read_text().splitlines()]
        assert raw
        assert all(call[0] == str(FAKE_HERDR) for call in raw)
        assert ["workspace", "create", "--label", "mybox", "--no-focus"] in _verbs(tmp_path)

    def test_min_version_from_config_gates_availability(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A raised floor rejects an installed 0.9.5 with the configured value —
        through the real default_herdr_client factory, like the binary test."""
        _fake_herdr(tmp_path, monkeypatch)
        _force_interactive(monkeypatch)
        config = SandboxctlConfig(
            config_dir=tmp_path / "cfg",
            profiles_dir=tmp_path / "cfg" / "profiles",
            herdr=HerdrConfig(binary=str(FAKE_HERDR), min_version="1.0.0"),
        )
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 1
        assert "1.0.0" in result.output
        assert "https://herdr.dev/tui/docs/install/" in result.output


class TestCockpitReadyMapping:
    """The build-completion flag in the association store (#351 review)."""

    def test_ready_flag_round_trip(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        herdr_workspace.record_herdr_workspace(
            config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t", cockpit_ready=True
        )
        mapping = herdr_workspace.lookup_herdr_workspace(config, "mybox", gateway="k8s-prod")
        assert mapping.cockpit_ready is True

    def test_flag_is_omitted_when_not_ready(self, tmp_path: Path) -> None:
        """A plain record (interrupted build) stores no flag at all."""
        config = _config(tmp_path)
        herdr_workspace.record_herdr_workspace(config, "mybox", workspace_id="ws-1", token="t")
        store = json.loads((tmp_path / "cfg" / "sandboxes.json").read_text())
        assert "herdr_cockpit_ready" not in store["sandboxes"]["mybox"]
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox").cockpit_ready is False

    def test_rerecord_clears_a_stale_ready_flag(self, tmp_path: Path) -> None:
        """A rebuild that has not completed must never keep the old flag."""
        config = _config(tmp_path)
        herdr_workspace.record_herdr_workspace(config, "mybox", workspace_id="ws-1", token="t", cockpit_ready=True)

        herdr_workspace.record_herdr_workspace(config, "mybox", workspace_id="ws-2", token="t")

        mapping = herdr_workspace.lookup_herdr_workspace(config, "mybox")
        assert mapping.workspace_id == "ws-2"
        assert mapping.cockpit_ready is False

    def test_clear_removes_the_ready_flag(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        herdr_workspace.record_herdr_workspace(config, "mybox", workspace_id="ws-1", token="t", cockpit_ready=True)
        assert herdr_workspace.clear_herdr_workspace(config, "mybox") is True
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None


class TestPanePlumbing:
    """Loud failures for broken herdr answers (#351 review)."""

    def test_shell_wait_timeout_is_loud(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A pane whose process never comes alive times out with a factual
        message — no claim that re-running repairs anything."""
        client, state = _fake_herdr(tmp_path, monkeypatch)
        _seed_workspace(state, "ws-9", "pane-9")
        payload = _load_state(state)
        payload["dead_panes"] = ["pane-9"]
        _write_state(state, payload)
        monkeypatch.setattr(herdr_cockpit, "_PANE_SHELL_WAIT_SECONDS", 0.3)

        with pytest.raises(HerdrCockpitError) as excinfo:
            herdr_cockpit._wait_for_pane_shell(client, "pane-9")
        assert "did not become ready" in str(excinfo.value)
        assert "re-run" not in str(excinfo.value)

    def test_malformed_pane_split_payload_is_rejected(self) -> None:
        """A split envelope without the new pane id never reaches a pane run."""

        class _SplitClient:
            def __init__(self, payload: dict) -> None:
                self._payload = payload

            def pane_split(self, *args: object, **kwargs: object) -> dict:
                return self._payload

        with pytest.raises(HerdrUnparsableOutputError):
            herdr_cockpit._split_cockpit_panes(_SplitClient({}), pane="pane-1")
        with pytest.raises(HerdrUnparsableOutputError):
            # --current also requires the split origin (the busy pane's id).
            herdr_cockpit._split_cockpit_panes(_SplitClient({"pane": "pane-2"}), current=True)

    def test_workspace_created_without_panes_is_rejected(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_EMPTY_CREATE", "1")

        with pytest.raises(HerdrCockpitError, match="without panes"):
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        # The useless workspace was released, not recorded as a cockpit.
        assert _load_state(state)["workspaces"] == {}
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_split_pane_ids_never_collide_with_seeded_panes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A seeded workspace with high pane ids must not make the fake mint
        a colliding pane id (the #351 review's fake-herdr fix)."""
        client, state = _fake_herdr(tmp_path, monkeypatch)
        _write_state(
            state,
            {
                "workspaces": {"ws-1": {"id": "ws-1", "name": "user", "panes": [{"id": "pane-5"}]}},
                "metadata": {},
                "dead_panes": [],
            },
        )

        payload = client.pane_split("pane-5", direction="right", ratio=0.38, no_focus=True)

        new_pane = payload["pane"]
        assert new_pane != "pane-5"
        assert new_pane not in {"pane-1", "pane-2"}  # no low-seq collision
        panes = {pane["id"] for pane in _load_state(state)["workspaces"]["ws-1"]["panes"]}
        assert panes == {"pane-5", new_pane}
