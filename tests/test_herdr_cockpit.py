"""Tests for the ``--herdr`` cockpit (#314).

All herdr traffic goes through the doc-derived fake-herdr script in
``tests/data/herdr/`` driven by ``FAKE_HERDR_STATE`` (see that directory's
README): the default ``uv run pytest`` never needs a real herdr binary.
Pane-run commands are asserted as *exact* argv (the inline ``HERDR_AGENT``
assignment is the detection contract), and env scoping is asserted both on
the recorded pane commands and on every file sandboxctl writes.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from sandboxctl import herdr_cockpit, herdr_workspace
from sandboxctl.cli import app
from sandboxctl.config import SandboxctlConfig
from sandboxctl.herdr import CliHerdrClient, HerdrBinaryMissingError, HerdrError, HerdrVersionError
from sandboxctl.herdr_cockpit import (
    HERDR_AGENT_VAR,
    HerdrCockpitError,
    agent_pane_command,
    ensure_herdr_server,
    herdr_agent_hint,
    herdr_agent_open_flag,
    open_herdr_cockpit,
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
    return CliHerdrClient(binary=str(FAKE_HERDR), session=session), state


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
        expected = [f"{HERDR_AGENT_VAR}={agent}", "sandboxctl", "open", "mybox"]
        flag = AGENT_OPEN_FLAGS[agent]
        if flag is not None:
            expected.append(flag)
        assert command == expected

    def test_agent_pane_command_inlines_new_session(self) -> None:
        assert agent_pane_command("mybox", "pi", new_session=True) == [
            "HERDR_AGENT=pi",
            "sandboxctl",
            "open",
            "mybox",
            "--pi-only",
            "--new",
        ]

    def test_shell_pane_command_carries_no_hint(self) -> None:
        command = shell_pane_command("mybox")
        assert command == ["sandboxctl", "open", "mybox", "--shell"]
        assert not any(HERDR_AGENT_VAR in token for token in command)

    @pytest.mark.parametrize("command", [agent_pane_command("mybox", "pi"), shell_pane_command("mybox")])
    def test_pane_commands_never_export(self, command: list[str]) -> None:
        """The hint is an inline assignment on one command — never an export."""
        assert "export" not in command

    def test_future_agents_inherit_the_cockpit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The mapping derives from SUPPORTED_AGENTS, so a new agent works
        without touching the cockpit (no hardcoded enumeration)."""
        monkeypatch.setattr(herdr_cockpit, "SUPPORTED_AGENTS", (*SUPPORTED_AGENTS, "gemini"))
        assert herdr_agent_hint("gemini") == "gemini"
        assert herdr_agent_open_flag("gemini") == "--gemini-only"
        assert agent_pane_command("mybox", "gemini") == [
            "HERDR_AGENT=gemini",
            "sandboxctl",
            "open",
            "mybox",
            "--gemini-only",
        ]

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
        assert ["server", "start"] not in [call[:2] for call in _verbs(tmp_path)]

    def test_down_server_is_autostarted_on_the_cockpit_session(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client, state = _fake_herdr(tmp_path, monkeypatch, mode="not_running", session="sandboxctl")
        messages: list[str] = []
        assert ensure_herdr_server(client, echo=messages.append) == "0.9.5"
        # The exact 0.9.5 auto-start argv, on the named cockpit session.
        assert ["--session", "sandboxctl", "server", "start"] in _client_calls(tmp_path)
        assert _load_state(state)["server_running"] is True
        assert any("starting it" in message for message in messages)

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
        herdr_workspace.default_herdr_client().server_start()
        assert ["--session", "sandboxctl", "server", "start"] in _client_calls(tmp_path)

    def test_autostart_failure_is_actionable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_ERROR", "server_start_failed")
        with pytest.raises(HerdrCockpitError) as excinfo:
            ensure_herdr_server(client)
        assert "server_start_failed" in str(excinfo.value)
        assert "start it manually" in str(excinfo.value)

    def test_server_that_never_comes_up_is_actionable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="not_running")
        monkeypatch.setenv("FAKE_HERDR_SERVER_START_NOOP", "1")
        with pytest.raises(HerdrCockpitError, match="did not come up"):
            ensure_herdr_server(client)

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
        assert "brew upgrade herdr" in str(excinfo.value)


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
        assert ["workspace", "create", "--label", "mybox", "--no-focus", "--json"] in calls
        # ... pane split --direction right --ratio 0.38 --no-focus ...
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus", "--json"] in calls
        # ... pane run the two commands, agent first, shell second.
        agent_command = [f"{HERDR_AGENT_VAR}={agent}", "sandboxctl", "open", "mybox"]
        flag = AGENT_OPEN_FLAGS[agent]
        if flag is not None:
            agent_command.append(flag)
        assert ["pane", "run", "pane-1", "--", *agent_command] in calls
        assert ["pane", "run", "pane-2", "--", "sandboxctl", "open", "mybox", "--shell"] in calls
        # ... and focus the workspace once both panes carry their commands.
        assert ["workspace", "focus", "ws-1"] in calls
        # The 2-pane layout is real server-side and the mapping is recorded.
        assert [pane["id"] for pane in _load_state(state)["workspaces"]["ws-1"]["panes"]] == ["pane-1", "pane-2"]
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox").workspace_id == "ws-1"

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

    def test_incomplete_live_workspace_is_rebuilt_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A live workspace missing its shell pane (interrupted build) is
        rebuilt, not focused half-built."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        payload = _load_state(state)
        payload["workspaces"]["ws-1"]["panes"] = payload["workspaces"]["ws-1"]["panes"][:1]
        _write_state(state, payload)

        open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)

        calls = _verbs(tmp_path)
        assert len([call for call in calls if call[:2] == ["workspace", "create"]]) == 2
        assert ["workspace", "close", "ws-1"] in calls
        rebuilt = herdr_workspace.lookup_herdr_workspace(config, "mybox").workspace_id
        assert rebuilt != "ws-1"
        assert ["workspace", "focus", rebuilt] in calls

    def test_new_session_is_passed_through_to_the_agent_pane(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)

        open_herdr_cockpit("mybox", config, agent="pi", new_session=True, client=client, echo=lambda message: None)

        assert [
            "pane",
            "run",
            "pane-1",
            "--",
            "HERDR_AGENT=pi",
            "sandboxctl",
            "open",
            "mybox",
            "--pi-only",
            "--new",
        ] in (_verbs(tmp_path))

    def test_herdr_unavailable_propagates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch, mode="error")
        with pytest.raises(HerdrError):
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)


class TestOpenHerdrCockpitInPane:
    """HERDR_ENV=1: split the current pane — no workspace, no mapping, no focus."""

    def test_inpane_split_uses_current_pane(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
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
            "--json",
        ] in calls
        # The agent command still carries the inline hint — into the source pane.
        assert ["pane", "run", "pane-9", "--", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox", "--pi-only"] in calls
        assert ["pane", "run", "pane-10", "--", "sandboxctl", "open", "mybox", "--shell"] in calls
        # No workspace was created, focused, or recorded.
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []
        assert herdr_workspace.lookup_herdr_workspace(config, "mybox") is None

    def test_inpane_detected_from_the_environment_by_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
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

        assert ["workspace", "create", "--label", "mybox", "--no-focus", "--json"] in _verbs(tmp_path)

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

    def test_second_failure_is_loud(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_PANE_RUN_FAILS", "2")

        with pytest.raises(HerdrError) as excinfo:
            open_herdr_cockpit("mybox", config, agent="opencode", client=client, echo=lambda message: None)
        assert excinfo.value.code == "pane_not_ready"
        runs = _pane_run_calls(tmp_path)
        assert len([run for run in runs if run[2] == "pane-1"]) == 2  # initial + exactly one retry
        assert [run for run in runs if run[2] == "pane-2"] == []  # never reached the shell pane


class TestOpenCli:
    """`sandboxctl open <name> --herdr` end to end (fake-herdr, no binary)."""

    @pytest.fixture()
    def cockpit_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[SandboxctlConfig, CliHerdrClient, Path]:
        """A healthy sandbox on a fake-herdr host; tmp_path holds the record."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda: client)
        report = MagicMock(healthy=True)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", MagicMock(return_value=report))
        monkeypatch.setattr("sandboxctl.open_cmd.osh.ensure_ssh_keepalive", MagicMock())
        return config, client, state

    def test_open_herdr_builds_the_cockpit(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        result = runner.invoke(app, ["open", "mybox", "--herdr"])
        assert result.exit_code == 0, result.output
        assert "Herdr cockpit for 'mybox' ready" in result.output
        calls = _verbs(tmp_path)
        assert ["workspace", "create", "--label", "mybox", "--no-focus", "--json"] in calls
        assert ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus", "--json"] in calls
        agent_command = ["pane", "run", "pane-1", "--", "HERDR_AGENT=opencode", "sandboxctl", "open", "mybox"]
        assert agent_command in calls
        assert ["pane", "run", "pane-2", "--", "sandboxctl", "open", "mybox", "--shell"] in calls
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
        assert ["pane", "run", "pane-1", "--", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox", "--pi-only"] in (
            _verbs(tmp_path)
        )

    def test_explicit_pi_flag_overrides_the_recorded_agent(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
    ) -> None:
        result = runner.invoke(app, ["open", "mybox", "--herdr", "--pi-only"])
        assert result.exit_code == 0, result.output
        assert ["pane", "run", "pane-1", "--", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox", "--pi-only"] in (
            _verbs(tmp_path)
        )

    @pytest.mark.parametrize(
        "flag",
        ["--shell", "--code", "--code-only", "--opencode-server"],
    )
    def test_wrong_combinations_error_clearly(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        flag: str,
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda: client)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        diagnose = MagicMock()
        monkeypatch.setattr("sandboxctl.open_cmd.diagnose", diagnose)

        result = runner.invoke(app, ["open", "mybox", "--herdr", flag])

        assert result.exit_code == 1
        assert "--herdr cannot be combined" in result.output
        assert flag in result.output
        diagnose.assert_not_called()  # rejected before any health check
        assert _verbs(tmp_path) == []  # herdr was never invoked

    def test_herdr_and_no_herdr_contradict(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        monkeypatch.setattr("sandboxctl.cli.load_config", lambda: config)
        result = runner.invoke(app, ["open", "mybox", "--herdr", "--no-herdr"])
        assert result.exit_code == 1
        assert "contradictory" in result.output

    def test_without_herdr_nothing_changes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Plain `open` never touches herdr and keeps its agent behavior."""
        config = _config(tmp_path)

        def _forbidden() -> CliHerdrClient:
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
        monkeypatch.setattr(
            herdr_workspace, "default_herdr_client", lambda: CliHerdrClient(binary="/nonexistent/herdr")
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
        assert "brew upgrade herdr" in result.output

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
        assert ["--session", "sandboxctl", "server", "start"] in _client_calls(tmp_path)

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

    def test_herdr_env_inpane_flow_via_cli(
        self,
        cockpit_env: tuple[SandboxctlConfig, CliHerdrClient, Path],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, _, state = cockpit_env
        _seed_workspace(state, "ws-9", "pane-9")
        monkeypatch.setenv("HERDR_ENV", "1")

        result = runner.invoke(app, ["open", "mybox", "--herdr"])

        assert result.exit_code == 0, result.output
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
            "--json",
        ] in calls
        assert [call for call in calls if call[:2] == ["workspace", "create"]] == []
        assert [call for call in calls if call[:2] == ["workspace", "focus"]] == []
