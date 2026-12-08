"""Tests for the Herdr TUI client seam (issue #313).

All herdr responses come from doc-derived fixtures in ``tests/data/herdr/``
(see that directory's README) or from in-test fake runners: the default
``uv run pytest`` never needs a real herdr binary. Live validation against
an installed herdr is opt-in via #319.
"""

from __future__ import annotations

import inspect
import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from sandboxctl import herdr
from sandboxctl.herdr import CliHerdrClient
from sandboxctl.herdr_workspace import herdr_identity_token

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"


def _fixture(name: str) -> str:
    return (FIXTURES_DIR / name).read_text()


def _fake_finder(name: str) -> str | None:
    """Binary finder that always "finds" the requested name."""
    return f"/fake/bin/{name}"


def _fake_runner(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
    calls: list[list[str]] | None = None,
    error: Exception | None = None,
) -> herdr.Runner:
    """Runner fake returning canned streams (or raising ``error``)."""

    def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if calls is not None:
            calls.append(list(argv))
        if error is not None:
            raise error
        return subprocess.CompletedProcess(list(argv), returncode, stdout, stderr)

    return run


def _fake_herdr_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    mode: str = "ok",
    version: str = "0.9.5",
) -> Path:
    """Point the fake-herdr script at the fixtures; returns its record file."""
    record = tmp_path / "record.jsonl"
    monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(FIXTURES_DIR))
    monkeypatch.setenv("FAKE_HERDR_RECORD", str(record))
    monkeypatch.setenv("FAKE_HERDR_MODE", mode)
    monkeypatch.setenv("FAKE_HERDR_VERSION", version)
    return record


def _invocations(record: Path) -> list[list[str]]:
    return [json.loads(line)["argv"] for line in record.read_text().splitlines()]


class TestErrorTaxonomy:
    """HerdrError carries {code, message}; failure modes stay distinguishable."""

    def test_error_envelope_provides_code_and_message(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-server-not-running.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.server_status()
        assert excinfo.value.code == "server_not_running"
        assert "not running" in excinfo.value.message
        assert "server_not_running" in str(excinfo.value)

    def test_envelope_with_unknown_fields_still_parses(self) -> None:
        stderr = json.dumps(
            {
                "id": "req-1",
                "trace_id": "new-field",
                "error": {"code": "pane_gone", "message": "pane exited", "retryable": False},
            }
        )
        with pytest.raises(herdr.HerdrError) as excinfo:
            herdr._herdr_json(["herdr", "status", "server", "--json"], runner=_fake_runner(stderr=stderr, returncode=1))
        assert excinfo.value.code == "pane_gone"

    def test_exit_1_without_envelope_is_an_opaque_failure(self) -> None:
        with pytest.raises(herdr.HerdrError) as excinfo:
            herdr._herdr_json(["herdr", "status", "server", "--json"], runner=_fake_runner(stderr="boom", returncode=1))
        assert excinfo.value.code == herdr.HERDR_UNEXPECTED_FAILURE
        assert "boom" in excinfo.value.message

    def test_exit_2_is_a_syntax_error(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr="usage: herdr ...\n", returncode=2))
        with pytest.raises(herdr.HerdrSyntaxError) as excinfo:
            client.server_status()
        assert excinfo.value.code == herdr.HERDR_SYNTAX_ERROR
        assert "usage" in excinfo.value.message

    def test_envelope_shape_without_code_is_not_an_envelope(self) -> None:
        stderr = json.dumps({"error": {"detail": "no code field"}})
        with pytest.raises(herdr.HerdrError) as excinfo:
            herdr._herdr_json(["herdr", "status", "server", "--json"], runner=_fake_runner(stderr=stderr, returncode=1))
        assert excinfo.value.code == herdr.HERDR_UNEXPECTED_FAILURE

    def test_runner_file_not_found_is_binary_missing(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(error=FileNotFoundError("herdr")))
        with pytest.raises(herdr.HerdrBinaryMissingError) as excinfo:
            client.server_status()
        assert excinfo.value.code == herdr.HERDR_BINARY_MISSING

    def test_runner_timeout_is_mapped(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(error=subprocess.TimeoutExpired(cmd="herdr", timeout=30)))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.server_status()
        assert excinfo.value.code == herdr.HERDR_TIMEOUT

    def test_runner_os_error_is_mapped(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(error=OSError("no file descriptors")))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.server_status()
        assert excinfo.value.code == herdr.HERDR_UNEXPECTED_FAILURE


class TestBinaryDiscovery:
    """shutil.which-based discovery + the 0.9.5 version floor."""

    def test_resolve_returns_executable_path(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(herdr.shutil, "which", lambda name: f"/opt/bin/{name}")
        assert herdr.resolve_herdr_binary() == "/opt/bin/herdr"

    def test_resolve_missing_binary_names_install_channels(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(herdr.shutil, "which", lambda name: None)
        with pytest.raises(herdr.HerdrBinaryMissingError) as excinfo:
            herdr.resolve_herdr_binary()
        assert "brew install herdr" in excinfo.value.message
        assert "herdr.dev" in excinfo.value.message

    def test_ensure_available_missing_binary(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(), finder=lambda name: None)
        with pytest.raises(herdr.HerdrBinaryMissingError):
            client.ensure_available()

    def test_ensure_available_returns_version_and_uses_resolved_path(self) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.9.5\n", calls=calls), finder=_fake_finder)
        assert client.ensure_available() == "0.9.5"
        assert calls == [["/fake/bin/herdr", "--version"]]

    def test_version_below_floor(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.9.1\n"), finder=_fake_finder)
        with pytest.raises(herdr.HerdrVersionError) as excinfo:
            client.ensure_available()
        assert excinfo.value.code == herdr.HERDR_VERSION_BELOW_FLOOR
        assert "0.9.1" in excinfo.value.message
        # Channel-neutral (#316 review): the structured fields carry the
        # versions; upgrade guidance is the caller's, per install channel.
        assert herdr.HERDR_INSTALL_URL in excinfo.value.message
        assert "brew" not in excinfo.value.message
        assert excinfo.value.installed == "0.9.1"
        assert excinfo.value.floor == "0.9.5"

    def test_version_at_floor_passes(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.9.5 (homebrew)\n"), finder=_fake_finder)
        assert client.ensure_available() == "0.9.5"

    def test_version_above_floor_with_two_segments_passes(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.10\n"), finder=_fake_finder)
        assert client.ensure_available() == "0.10"

    def test_unparsable_version_output(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr (development build)\n"), finder=_fake_finder)
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.ensure_available()

    def test_parse_herdr_version_shapes(self) -> None:
        assert herdr.parse_herdr_version("herdr 0.9.5\n") == (0, 9, 5)
        assert herdr.parse_herdr_version("herdr 1.2.34\n") == (1, 2, 34)
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            herdr.parse_herdr_version("no version here")


class TestServerStatus:
    """Readiness is data from `status server --json` — never exit codes."""

    def test_server_not_running_is_data_not_an_error(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("status-server-not-running.json")))
        status = client.server_status()
        assert status.running is False
        assert status.status == "not_running"
        assert status.version is None

    def test_server_running(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("status-server-running.json")))
        status = client.server_status()
        assert status.running is True
        assert status.status == "running"
        assert status.version == "0.9.5"
        assert status.binary_stale is False

    def test_unknown_fields_are_ignored(self) -> None:
        payload = json.loads(_fixture("status-server-running.json"))
        payload["new_field_from_future_herdr"] = {"anything": ["goes", "here"]}
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        assert client.server_status().running is True

    def test_stale_server_binary_is_tolerated(self) -> None:
        """`server_binary_stale` is reported, never raised — and the server's
        own (below-floor) version must not trip the CLI version gate here."""
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("status-server-binary-stale.json")))
        status = client.server_status()
        assert status.running is True
        assert status.binary_stale is True
        assert status.version == "0.9.4"

    def test_missing_required_fields_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps({"status": "running"})))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.server_status()
        assert "running" in excinfo.value.message

    def test_malformed_json_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr: not json{\n"))
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.server_status()

    def test_non_object_payload_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="[1, 2, 3]\n"))
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.server_status()

    def test_session_flag_precedes_subcommand(self) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(
            runner=_fake_runner(stdout=_fixture("status-server-running.json"), calls=calls),
            session="sandboxctl-smoke",
        )
        client.server_status()
        assert calls == [["herdr", "--session", "sandboxctl-smoke", "status", "server", "--json"]]


class TestLayoutCommands:
    """Envelope verbs return the parsed payload, unknown fields included."""

    def test_workspace_create(self) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("workspace-create.json"), calls=calls))
        payload = client.workspace_create("cockpit")
        assert payload["name"] == "cockpit"
        assert payload["panes"][0]["id"] == "pane-1"
        assert calls == [["herdr", "workspace", "create", "--label", "cockpit"]]

    def test_workspace_create_no_focus(self) -> None:
        """#314: the cockpit creates unfocused so both panes exist first."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("workspace-create.json"), calls=calls))
        client.workspace_create("cockpit", no_focus=True)
        assert calls == [["herdr", "workspace", "create", "--label", "cockpit", "--no-focus"]]

    def test_pane_split(self) -> None:
        """#314: the cockpit's 2-pane layout primitive."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("pane-split.json"), calls=calls))
        payload = client.pane_split("pane-1", direction="right", ratio=0.38, no_focus=True)
        assert payload["pane"] == "pane-2"
        assert payload["source"] == "pane-1"
        assert calls == [["herdr", "pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"]]

    def test_pane_split_current(self) -> None:
        calls: list[list[str]] = []

        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            stdout = (
                _fixture("pane-current.json") if list(argv[1:3]) == ["pane", "current"] else _fixture("pane-split.json")
            )
            return subprocess.CompletedProcess(list(argv), 0, stdout, "")

        client = CliHerdrClient(runner=run)
        payload = client.pane_split(current=True)
        assert payload["pane"] == "pane-2"
        assert payload["source"] == "pane-1"
        assert calls == [
            ["herdr", "pane", "current"],
            ["herdr", "pane", "split", "--current", "--direction", "right", "--ratio", "0.38", "--no-focus"],
        ]

    def test_pane_split_current_prefers_herdr_pane_id(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The in-pane flow has HERDR_PANE_ID; use it instead of a TOCTOU lookup."""
        monkeypatch.setenv("HERDR_PANE_ID", "pane-9")
        calls: list[list[str]] = []

        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 0, _fixture("pane-split.json"), "")

        client = CliHerdrClient(runner=run)
        payload = client.pane_split(current=True)
        assert payload["source"] == "pane-9"
        assert calls == [
            ["herdr", "pane", "split", "--current", "--direction", "right", "--ratio", "0.38", "--no-focus"]
        ]

    def test_pane_split_needs_exactly_one_target(self) -> None:
        client = CliHerdrClient(runner=_fake_runner())
        with pytest.raises(ValueError):
            client.pane_split()
        with pytest.raises(ValueError):
            client.pane_split("pane-1", current=True)

    def test_pane_split_ratio_uses_shortest_float_form(self) -> None:
        """``:g`` formatting: any float input renders without repr artifacts
        (0.38 stays "0.38", 1/3 becomes "0.333333") — never
        "0.38000000000000001" (#317 review)."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("pane-split.json"), calls=calls))
        client.pane_split("pane-1", direction="right", ratio=1 / 3, no_focus=True)
        client.pane_split("pane-1", direction="right", ratio=0.5, no_focus=True)
        client.pane_split("pane-1", direction="right", ratio=0.38, no_focus=True)
        ratios = [call[call.index("--ratio") + 1] for call in calls]
        assert ratios == ["0.333333", "0.5", "0.38"]

    def test_workspace_get(self) -> None:
        calls: list[list[str]] = []

        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            stdout = (
                _fixture("workspace-get.json")
                if list(argv[1:3]) == ["workspace", "get"]
                else _fixture("pane-list.json")
            )
            return subprocess.CompletedProcess(list(argv), 0, stdout, "")

        client = CliHerdrClient(runner=run)
        payload = client.workspace_get("ws-7f3a2b")
        assert payload["id"] == "ws-7f3a2b"
        assert [pane["id"] for pane in payload["panes"]] == ["pane-1", "pane-2"]
        assert calls == [
            ["herdr", "workspace", "get", "ws-7f3a2b"],
            ["herdr", "pane", "list", "--workspace", "ws-7f3a2b"],
        ]

    def test_workspace_get_not_found_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-workspace-not-found.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.workspace_get("ws-7f3a2b")
        assert excinfo.value.code == "workspace_not_found"

    def test_workspace_get_pane_list_workspace_not_found_raises(self) -> None:
        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            if list(argv[1:3]) == ["workspace", "get"]:
                return subprocess.CompletedProcess(list(argv), 0, _fixture("workspace-get.json"), "")
            return subprocess.CompletedProcess(list(argv), 1, "", _fixture("error-workspace-not-found.json"))

        client = CliHerdrClient(runner=run)
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.workspace_get("ws-7f3a2b")
        assert excinfo.value.code == "workspace_not_found"

    def test_workspace_get_empty_pane_list_with_positive_count_is_unparsable(self) -> None:
        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            if list(argv[1:3]) == ["workspace", "get"]:
                return subprocess.CompletedProcess(list(argv), 0, _fixture("workspace-get.json"), "")
            return subprocess.CompletedProcess(list(argv), 0, json.dumps({"panes": []}), "")

        client = CliHerdrClient(runner=run)
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.workspace_get("ws-7f3a2b")

    def test_workspace_get_non_object_pane_is_unparsable(self) -> None:
        def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            if list(argv[1:3]) == ["workspace", "get"]:
                return subprocess.CompletedProcess(list(argv), 0, _fixture("workspace-get.json"), "")
            return subprocess.CompletedProcess(list(argv), 0, json.dumps({"panes": ["pane-1"]}), "")

        client = CliHerdrClient(runner=run)
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.workspace_get("ws-7f3a2b")

    def test_workspace_create_missing_root_pane_is_unparsable(self) -> None:
        payload = {
            "result": {
                "type": "workspace_created",
                "workspace": {"workspace_id": "ws-1", "label": "x", "pane_count": 1},
            }
        }
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.workspace_create("x")

    def test_workspace_error_envelope_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-server-not-running.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.workspace_create("cockpit")
        assert excinfo.value.code == "server_not_running"


class TestWorkspaceLifecycleVerbs:
    """#315: close / report-metadata are payload-free; process-info is data."""

    def test_workspace_close_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls))

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.workspace_close("ws-7f3a2b") == 0
        assert calls == [["herdr", "workspace", "close", "ws-7f3a2b"]]

    def test_workspace_focus_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#314: focus is payload-free like close — stdout is never parsed."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls))

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.workspace_focus("ws-7f3a2b") == 0
        assert calls == [["herdr", "workspace", "focus", "ws-7f3a2b"]]

    def test_server_start_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """#314: the bare `server` verb is payload-free; readiness is re-read as data."""
        calls: list[list[str]] = []
        spawned: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls), session="sandboxctl", server_spawner=spawned.append)

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.server_start() == 0
        assert spawned == [["herdr", "--session", "sandboxctl", "server"]]
        assert calls == []  # the blocking runner is never used for the long-running server

    def test_workspace_report_metadata_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls))

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert (
            client.workspace_report_metadata(
                "ws-7f3a2b", source="sandboxctl", token=herdr_identity_token("k8s-prod", "mybox")
            )
            == 0
        )
        assert calls == [
            [
                "herdr",
                "workspace",
                "report-metadata",
                "ws-7f3a2b",
                "--source",
                "sandboxctl",
                "--token",
                herdr_identity_token("k8s-prod", "mybox"),
            ]
        ]

    def test_pane_process_info_alive(self) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("pane-process-info.json"), calls=calls))
        info = client.pane_process_info("pane-1")
        assert info == herdr.PaneProcessInfo(pane="pane-1", alive=True, pid=4821)
        assert calls == [["herdr", "pane", "process-info", "--pane", "pane-1"]]

    def test_pane_process_info_dead_has_no_pid(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("pane-process-info-dead.json")))
        info = client.pane_process_info("pane-2")
        assert info.alive is False
        assert info.pid is None

    def test_pane_process_info_pid_falls_back_to_shell_pid(self) -> None:
        payload = {
            "process_info": {
                "pane_id": "pane-1",
                "shell_pid": 99,
                "foreground_processes": [{"name": "sh"}],
            }
        }
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        info = client.pane_process_info("pane-1")
        assert info.alive is True
        assert info.pid == 99

    def test_pane_process_info_missing_fields_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps({"pane": "pane-1"})))
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.pane_process_info("pane-1")

    def test_pane_process_info_not_found_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-pane-not-found.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.pane_process_info("pane-9")
        assert excinfo.value.code == "pane_not_found"


class TestPayloadFreeVerbs:
    """`pane run` / `send-text` succeed with empty payloads — no JSON parsing."""

    def test_pane_run_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls), finder=_fake_finder)

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.pane_run("pane-1", ["opencode", "--version"]) == 0
        assert calls == [["herdr", "pane", "run", "pane-1", "opencode", "--version"]]

    def test_pane_run_argv_accepts_no_separator(self) -> None:
        """0.9.5 is ``pane run <pane> <command>...``: a ``--`` would be typed
        into the pane's shell and run as a command (#363)."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls), finder=_fake_finder)
        assert client.pane_run("pane-1", ["env", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox"]) == 0
        assert calls == [["herdr", "pane", "run", "pane-1", "env", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox"]]
        assert "--" not in calls[0]

    def test_pane_run_rejects_a_leading_dash_command(self) -> None:
        """Without a separator a leading-dash token would parse as a herdr
        option, so the command must start with a plain program name (#363)."""
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls), finder=_fake_finder)
        with pytest.raises(ValueError, match="program name"):
            client.pane_run("pane-1", ["--shell", "sandboxctl"])
        assert calls == []

    def test_pane_send_text_never_parses_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(runner=_fake_runner(calls=calls))

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("json.loads must not be called for payload-free verbs")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.pane_send_text("pane-1", "npm test\n") == 0
        assert calls == [["herdr", "send-text", "pane-1", "--text", "npm test\n"]]

    def test_pane_run_failure_envelope_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-server-not-running.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.pane_run("pane-1", ["opencode"])
        assert excinfo.value.code == "server_not_running"

    def test_pane_run_syntax_error_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr="usage: herdr pane run ...\n", returncode=2))
        with pytest.raises(herdr.HerdrSyntaxError):
            client.pane_run("pane-1", [])


class TestAgentVerbs:
    """The #316 detection verbs: envelope payloads parsed as data, never exit codes."""

    def test_agent_list_parses_the_pane_keyed_fixture(self) -> None:
        """The doc-derived #314 shape: ``kind state <workspace>:<pane>``,
        no agent ids — the pane IS the key."""
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("agent-list.json")))
        entries = client.agent_list()
        assert entries == (
            herdr.AgentListEntry(pane="w1:p1", kind="pi", state="idle"),
            herdr.AgentListEntry(pane="w2:p1", kind="opencode", state="confirmed"),
        )
        assert all(entry.key == entry.pane for entry in entries)

    def test_agent_list_accepts_id_keyed_entries(self) -> None:
        """Schema tolerance: an id+pane listing also parses, and an entry
        with only an id falls back to it as the key."""
        client = CliHerdrClient(
            runner=_fake_runner(
                stdout=json.dumps(
                    {
                        "agents": [
                            {"id": "ag-1", "pane": "pane-1", "kind": "pi"},
                            {"id": "ag-2", "kind": "opencode"},
                        ]
                    }
                )
                + "\n"
            )
        )
        entries = client.agent_list()
        assert entries[0].key == "pane-1"  # pane wins
        assert entries[1].key == "ag-2"  # id fallback
        assert entries[1].pane is None

    def test_agent_list_entry_key_is_required(self) -> None:
        """An entry with neither a pane nor an id cannot be inspected."""
        client = CliHerdrClient(runner=_fake_runner(stdout='{"agents": [{"kind": "pi"}]}\n'))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_list()
        assert "'pane_id' or 'id'" in str(excinfo.value)

    def test_agent_list_missing_agents_field_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout='{"stuff": []}\n'))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_list()
        # The raw payload never enters the message (secrets, #316 review).
        assert "stuff" not in excinfo.value.message

    def test_agent_get_parses_the_live_wrapped_shape(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("agent-get.json")))
        detection = client.agent_get("pane-1")
        assert detection == herdr.AgentDetection(
            pane="w1:p1",
            agent_id=None,
            kind="pi",
            state="idle",
            manifest_source=None,
            manifest_version=None,
        )

    def test_agent_get_parses_a_flat_manifest_shape(self) -> None:
        payload = {
            "id": "ag-1",
            "pane": "pane-1",
            "kind": "pi",
            "state": "confirmed",
            "manifest": {"source": "builtin", "version": "2026.10.01.1"},
        }
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        detection = client.agent_get("pane-1")
        assert detection.agent_id == "ag-1"
        assert detection.state == "confirmed"
        assert detection.manifest_source == "builtin"
        assert detection.manifest_version == "2026.10.01.1"

    def test_agent_get_pane_only_key_echo(self) -> None:
        """The doc-derived shape echoes the pane and no agent id."""
        client = CliHerdrClient(runner=_fake_runner(stdout='{"pane": "pane-1", "kind": "pi", "state": "confirmed"}\n'))
        detection = client.agent_get("pane-1")
        assert detection.pane == "pane-1"
        assert detection.agent_id is None

    def test_agent_get_degrades_missing_fields_to_none(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout='{"id": "ag-1", "new": true}\n'))
        detection = client.agent_get("ag-1")
        assert detection.agent_id == "ag-1"
        assert detection.kind is None
        assert detection.state is None
        assert detection.manifest_source is None

    def test_agent_get_missing_key_echo_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout='{"kind": "pi"}\n'))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_get("pane-1")
        assert "kind" not in excinfo.value.message  # no payload contents

    def test_agent_get_not_found_raises(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stderr=_fixture("error-agent-not-found.json"), returncode=1))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.agent_get("ag-9")
        assert excinfo.value.code == herdr.AGENT_NOT_FOUND

    def test_agent_get_malformed_json_is_unparsable_and_leaks_nothing(self) -> None:
        """A malformed payload carrying secrets must not reach the message."""
        secret_stdout = 'herdr: {"api_key": "sk-live-EXAMPLE-abc", "OPENAI_API_KEY": "sk-live-EXAMPLE-xyz" not json{'
        client = CliHerdrClient(runner=_fake_runner(stdout=secret_stdout))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_get("pane-1")
        assert excinfo.value.code == herdr.HERDR_UNPARSABLE_OUTPUT
        assert "sk-live-EXAMPLE-abc" not in excinfo.value.message
        assert "sk-live-EXAMPLE-xyz" not in excinfo.value.message
        assert "api_key" not in excinfo.value.message

    def test_agent_explain_parses_the_live_shape(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("agent-explain.json")))
        explanation = client.agent_explain("pane-1")
        assert explanation.agent_id is None
        assert "state idle" in (explanation.conclusion or "")
        assert "manifest builtin 2026.10.01.1" in (explanation.conclusion or "")
        assert explanation.steps == ("rule pi-idle matched",)

    def test_agent_explain_without_recognizable_fields_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps({"foo": "bar"})))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_explain("pane-1")
        assert "foo" not in excinfo.value.message

    def test_agent_explain_only_evaluated_rules(self) -> None:
        payload = {"evaluated_rules": [{"id": "r1", "matched": True}, {"id": "r2", "matched": False}]}
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        explanation = client.agent_explain("pane-1")
        assert explanation.conclusion is None
        assert explanation.steps == ("rule r1 matched",)

    def test_agent_explain_only_steps(self) -> None:
        payload = {"id": "ag-1", "steps": ["a", "b"]}
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        explanation = client.agent_explain("pane-1")
        assert explanation.agent_id == "ag-1"
        assert explanation.conclusion is None
        assert explanation.steps == ("a", "b")

    def test_agent_explain_parses_a_flat_conclusion_and_steps(self) -> None:
        payload = {
            "id": "ag-1",
            "conclusion": "confirmed: foreground process matched the pi manifest probe",
            "steps": ["started", "matched"],
        }
        client = CliHerdrClient(runner=_fake_runner(stdout=json.dumps(payload)))
        explanation = client.agent_explain("pane-1")
        assert explanation.agent_id == "ag-1"
        assert "manifest probe" in (explanation.conclusion or "")
        assert explanation.steps == ("started", "matched")

    def test_agent_explain_non_string_steps_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout='{"id": "ag-1", "steps": [1, 2]}\n'))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_explain("pane-1")
        assert "[1, 2]" not in excinfo.value.message  # no payload contents

    def test_agent_manifests_parses_kinds(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout=_fixture("agent-manifests.json")))
        manifests = client.agent_manifests()
        kinds = {manifest.kind for manifest in manifests}
        assert {"pi", "opencode"} <= kinds
        pi = next(manifest for manifest in manifests if manifest.kind == "pi")
        assert pi.version == "2026.10.01.1"
        assert pi.source == "remote:https://herdr.dev/manifests/pi.json"

    def test_agent_manifests_missing_kind_is_unparsable(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout='{"agents": [{"version": "1"}]}\n'))
        with pytest.raises(herdr.HerdrUnparsableOutputError) as excinfo:
            client.agent_manifests()
        assert "version" not in excinfo.value.message  # no payload contents

    def test_agent_verbs_argv_carries_the_session(self) -> None:
        calls: list[list[str]] = []
        payloads = {
            ("agent", "list"): _fixture("agent-list.json"),
            ("agent", "get"): _fixture("agent-get.json"),
            ("agent", "explain"): _fixture("agent-explain.json"),
            ("server", "agent-manifests"): _fixture("agent-manifests.json"),
        }

        def _dispatching_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            # argv: [herdr, --session, NAME, <verb...>]; --json only on
            # status server / server agent-manifests / agent explain (#360)
            for prefix, stdout in payloads.items():
                if list(argv[3 : 3 + len(prefix)]) == list(prefix):
                    return subprocess.CompletedProcess(list(argv), 0, stdout, "")
            raise AssertionError(f"unexpected argv: {argv}")

        client = CliHerdrClient(session="sandboxctl", finder=_fake_finder, runner=_dispatching_runner)
        client.agent_list()
        client.agent_get("pane-1")
        client.agent_explain("pane-1")
        client.agent_manifests()
        assert calls == [
            ["herdr", "--session", "sandboxctl", "agent", "list"],
            ["herdr", "--session", "sandboxctl", "agent", "get", "pane-1"],
            ["herdr", "--session", "sandboxctl", "agent", "explain", "pane-1", "--json"],
            ["herdr", "--session", "sandboxctl", "server", "agent-manifests", "--json"],
        ]

    def test_agent_verbs_via_fake_herdr_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """End to end against the stateless fake-herdr fixtures."""
        record = _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR), session="sandboxctl")
        assert len(client.agent_list()) == 2
        assert client.agent_get("ag-1").kind == "pi"
        assert "state idle" in (client.agent_explain("ag-1").conclusion or "")
        assert {m.kind for m in client.agent_manifests()} >= {"pi", "opencode"}
        assert _invocations(record) == [
            [str(FAKE_HERDR), "--session", "sandboxctl", "agent", "list"],
            [str(FAKE_HERDR), "--session", "sandboxctl", "agent", "get", "ag-1"],
            [str(FAKE_HERDR), "--session", "sandboxctl", "agent", "explain", "ag-1", "--json"],
            [str(FAKE_HERDR), "--session", "sandboxctl", "server", "agent-manifests", "--json"],
        ]


class TestConfiguredMinVersion:
    """The [herdr] min_version config key raises the version floor (#317)."""

    def test_below_configured_floor_is_rejected(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.9.5\n"), finder=_fake_finder, min_version="1.0.0")
        with pytest.raises(herdr.HerdrVersionError) as excinfo:
            client.ensure_available()
        assert "1.0.0" in excinfo.value.message
        assert excinfo.value.installed == "0.9.5"
        assert excinfo.value.floor == "1.0.0"

    def test_at_configured_floor_passes(self) -> None:
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 1.0.0\n"), finder=_fake_finder, min_version="1.0.0")
        assert client.ensure_available() == "1.0.0"

    def test_unconfigured_floor_keeps_the_module_default(self) -> None:
        """min_version only ever raises the floor, never lowers it below 0.9.5."""
        client = CliHerdrClient(runner=_fake_runner(stdout="herdr 0.9.4\n"), finder=_fake_finder, min_version="0.9.4")
        with pytest.raises(herdr.HerdrVersionError) as excinfo:
            client.ensure_available()
        assert "0.9.5" in excinfo.value.message

    def test_unparsable_configured_floor_fails_loudly(self) -> None:
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            CliHerdrClient(min_version="not-a-version")

    def test_missing_binary_error_names_the_configured_floor(self) -> None:
        """The install guidance asks for the client's effective floor, not
        always the module default (#317 review)."""
        client = CliHerdrClient(finder=lambda name: None, min_version="1.0.0")
        with pytest.raises(herdr.HerdrBinaryMissingError) as excinfo:
            client.ensure_available()
        assert ">= 1.0.0" in excinfo.value.message

    def test_missing_binary_error_keeps_the_module_floor_by_default(self) -> None:
        client = CliHerdrClient(finder=lambda name: None)
        with pytest.raises(herdr.HerdrBinaryMissingError) as excinfo:
            client.ensure_available()
        assert ">= 0.9.5" in excinfo.value.message


class TestAttachVerb:
    """`attach` — payload-free AND interactive: the TUI's exit status is data (#317)."""

    def test_attach_returns_the_tui_exit_status(self) -> None:
        """A non-zero attach exit is propagated, never mapped onto the taxonomy."""
        calls: list[list[str]] = []
        client = CliHerdrClient(
            finder=_fake_finder,
            interactive_runner=_fake_runner(returncode=3, calls=calls),
        )
        assert client.attach() == 3
        assert calls == [["herdr"]]

    def test_attach_argv_carries_the_session(self) -> None:
        calls: list[list[str]] = []
        client = CliHerdrClient(
            session="sandboxctl",
            finder=_fake_finder,
            interactive_runner=_fake_runner(calls=calls),
        )
        assert client.attach() == 0
        assert calls == [["herdr", "--session", "sandboxctl"]]

    def test_attach_never_parses_output(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = CliHerdrClient(finder=_fake_finder, interactive_runner=_fake_runner(stdout="stray output\n"))

        def _forbidden(*args: object, **kwargs: object) -> object:
            raise AssertionError("attach is payload-free: its stdout must never be parsed")

        monkeypatch.setattr(herdr.json, "loads", _forbidden)
        assert client.attach() == 0

    def test_attach_startup_failure_is_binary_missing(self) -> None:
        client = CliHerdrClient(
            finder=_fake_finder,
            interactive_runner=_fake_runner(error=FileNotFoundError("herdr")),
        )
        with pytest.raises(herdr.HerdrBinaryMissingError):
            client.attach()

    def test_attach_via_fake_herdr_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """End to end against fake-herdr: payload-free, exit 0 by default."""
        record = _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR), session="sandboxctl")
        assert client.attach() == 0
        assert _invocations(record) == [[str(FAKE_HERDR), "--session", "sandboxctl"]]

    def test_attach_exit_status_via_fake_herdr_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FAKE_HERDR_ATTACH_EXIT", "7")
        _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        assert client.attach() == 7


class TestProtocolSeam:
    """CliHerdrClient satisfies the HerdrClient seam."""

    def test_concrete_client_is_a_herdr_client(self) -> None:
        assert isinstance(CliHerdrClient(), herdr.HerdrClient)

    def test_module_seams_exist(self) -> None:
        """Two explicit functions, not a boolean expect_json flag."""
        json_signature = inspect.signature(herdr._herdr_json)
        run_signature = inspect.signature(herdr._herdr_run)
        assert "expect_json" not in json_signature.parameters
        assert "expect_json" not in run_signature.parameters


class TestFakeHerdrScript:
    """End-to-end through the real subprocess runner against fake-herdr."""

    def test_server_status_running(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        status = client.server_status()
        assert status.running is True
        assert status.version == "0.9.5"

    def test_server_not_running_exits_zero_and_is_not_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _fake_herdr_env(tmp_path, monkeypatch, mode="not_running")
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        status = client.server_status()
        assert status.running is False
        assert status.status == "not_running"

    def test_error_envelope_from_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_herdr_env(tmp_path, monkeypatch, mode="error")
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        with pytest.raises(herdr.HerdrError) as excinfo:
            client.server_status()
        assert excinfo.value.code == "server_not_running"
        assert "herdr server" in excinfo.value.message

    def test_malformed_output_from_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_herdr_env(tmp_path, monkeypatch, mode="malformed")
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        with pytest.raises(herdr.HerdrUnparsableOutputError):
            client.server_status()

    def test_version_gate_below_floor(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_herdr_env(tmp_path, monkeypatch, version="0.9.1")
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        with pytest.raises(herdr.HerdrVersionError):
            client.ensure_available()

    def test_ensure_available_via_script(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        record = _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        assert client.ensure_available() == "0.9.5"
        assert _invocations(record) == [[str(FAKE_HERDR), "--version"]]

    def test_pane_run_and_session_recorded(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        record = _fake_herdr_env(tmp_path, monkeypatch)
        client = CliHerdrClient(binary=str(FAKE_HERDR), session="smoke-1")
        assert client.pane_run("pane-1", ["opencode", "run"]) == 0
        assert client.pane_send_text("pane-1", "make test\n") == 0
        assert _invocations(record) == [
            [str(FAKE_HERDR), "--session", "smoke-1", "pane", "run", "pane-1", "opencode", "run"],
            [str(FAKE_HERDR), "--session", "smoke-1", "send-text", "pane-1", "--text", "make test\n"],
        ]

    def test_stateful_workspace_lifecycle(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """FAKE_HERDR_STATE drives create/get/report-metadata/close/process-info."""
        _fake_herdr_env(tmp_path, monkeypatch)
        state_file = tmp_path / "state.json"
        monkeypatch.setenv("FAKE_HERDR_STATE", str(state_file))
        client = CliHerdrClient(binary=str(FAKE_HERDR))

        created = client.workspace_create("mybox")
        workspace_id = created["id"]
        assert client.workspace_get(workspace_id)["id"] == workspace_id
        assert client.pane_process_info(created["panes"][0]["id"]).alive is True
        assert (
            client.workspace_report_metadata(
                workspace_id, source="sandboxctl", token=herdr_identity_token("k8s", "mybox")
            )
            == 0
        )
        assert client.workspace_close(workspace_id) == 0

        with pytest.raises(herdr.HerdrError) as excinfo:
            client.workspace_get(workspace_id)
        assert excinfo.value.code == "workspace_not_found"
        state = json.loads(state_file.read_text())
        assert state["metadata"] == {}  # close forgets the metadata too
        assert state["workspaces"] == {}

    def test_stateful_metadata_and_dead_panes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _fake_herdr_env(tmp_path, monkeypatch)
        state_file = tmp_path / "state.json"
        monkeypatch.setenv("FAKE_HERDR_STATE", str(state_file))
        client = CliHerdrClient(binary=str(FAKE_HERDR))

        created = client.workspace_create("mybox")
        workspace_id = created["id"]
        pane_id = created["panes"][0]["id"]
        client.workspace_report_metadata(workspace_id, source="sandboxctl", token=herdr_identity_token("k8s", "mybox"))
        state = json.loads(state_file.read_text())
        state["dead_panes"] = [pane_id]
        state_file.write_text(json.dumps(state))

        assert client.pane_process_info(pane_id).alive is False
        assert json.loads(state_file.read_text())["metadata"][workspace_id] == {
            "source": "sandboxctl",
            "token": herdr_identity_token("k8s", "mybox"),
        }

    def test_stateless_mode_keeps_fixture_answers(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Without FAKE_HERDR_STATE the #313 fixture behavior is untouched."""
        _fake_herdr_env(tmp_path, monkeypatch)
        monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
        client = CliHerdrClient(binary=str(FAKE_HERDR))
        payload = client.workspace_create("cockpit")
        assert payload["id"] == "ws-7f3a2b"  # the fixture, not stateful ids

    def test_syntax_error_via_script(self) -> None:
        with pytest.raises(herdr.HerdrSyntaxError):
            herdr._herdr_run([str(FAKE_HERDR), "not-a-verb"])
