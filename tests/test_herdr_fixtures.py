"""Fixture-shape guard for the doc-derived herdr fixtures (#319).

Every fixture in ``tests/data/herdr/`` is parsed by the **client's real
parsers** — :class:`~sandboxctl.herdr.CliHerdrClient` methods and their
consumers in ``herdr_workspace`` / ``herdr_cockpit`` — with a runner that
answers the fixture text, so a schema-shape drift in herdr (or an edit to
a fixture) fails *here* instead of in a user session. The guard also pins
the live ``agent list`` shape (``result.agents[]`` keyed ``agent`` /
``agent_status`` / ``pane_id``) with the older ``kind`` / ``state`` /
``pane`` and ``id`` tolerances, and checks the fake-herdr script still
emits payloads those same parsers accept (script ↔ fixture parity). It
also pins the 0.9.5 ``--json`` acceptance surface: only ``status server``,
``server agent-manifests``, and ``agent explain`` accept the flag (#360).

Nothing here needs a real herdr binary: the default ``uv run pytest``
stays herdr-free; live validation is the opt-in ``herdr_live`` marker in
``tests/test_herdr_live.py`` (see docs/commands/herdr.md).
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from sandboxctl import herdr_workspace
from sandboxctl.herdr import (
    AgentDetection,
    AgentListEntry,
    CliHerdrClient,
    HerdrError,
    PaneProcessInfo,
    ServerStatus,
)
from sandboxctl.models import SUPPORTED_AGENTS

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"

#: Every error-envelope fixture with the taxonomy code it must carry.
ERROR_FIXTURE_CODES = {
    "error-server-not-running.json": "server_not_running",
    "error-workspace-not-found.json": "workspace_not_found",
    "error-pane-not-found.json": "pane_not_found",
    "error-agent-not-found.json": "agent_not_found",
}


def _fixture_text(name: str) -> str:
    return (FIXTURES_DIR / name).read_text()


def _fixture_json(name: str) -> dict[str, Any]:
    payload = json.loads(_fixture_text(name))
    assert isinstance(payload, dict)
    return payload


def _client_returning(text: str, *, returncode: int = 0, stderr: str = "") -> CliHerdrClient:
    """A client whose runner answers one canned payload (a fixture as run)."""

    def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(argv), returncode, text, stderr)

    return CliHerdrClient(runner=run, finder=lambda name: "/fake/bin/herdr")


def _routing_client(responses: dict[tuple[str, ...], tuple[str, int, str]]) -> CliHerdrClient:
    """A client whose runner routes by the invocation's non-flag words.

    Keys are the verb-and-arguments words of the invocation (e.g.
    ``("pane", "process-info", "pane-1")``), values are
    ``(stdout, returncode, stderr)`` — enough to drive multi-verb
    consumers like :func:`herdr_workspace.inspect_herdr_workspace` over
    more than one fixture.
    """

    def run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        words = tuple(word for word in argv[1:] if not word.startswith("-"))
        stdout, returncode, stderr = responses[words]
        return subprocess.CompletedProcess(list(argv), returncode, stdout, stderr)

    return CliHerdrClient(runner=run, finder=lambda name: "/fake/bin/herdr")


def _fake_client(monkeypatch: pytest.MonkeyPatch, *, mode: str = "ok") -> CliHerdrClient:
    """A client driving the fake-herdr script statelessly (no FAKE_HERDR_STATE)."""
    monkeypatch.setenv("FAKE_HERDR_MODE", mode)
    monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.5")
    monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
    return CliHerdrClient(binary=str(FAKE_HERDR))


class TestStatusShapes:
    """``status server --json`` fixtures carry the readiness data the client reads."""

    def test_running_fixture_parses(self) -> None:
        client = _client_returning(_fixture_text("status-server-running.json"))
        assert client.server_status() == ServerStatus(
            running=True, status="running", version="0.9.5", binary_stale=False
        )

    def test_running_fixture_required_fields(self) -> None:
        payload = _fixture_json("status-server-running.json")
        assert isinstance(payload["running"], bool) and payload["running"] is True
        assert isinstance(payload["status"], str) and payload["status"]

    def test_not_running_fixture_parses(self) -> None:
        client = _client_returning(_fixture_text("status-server-not-running.json"))
        assert client.server_status() == ServerStatus(running=False, status="not_running")

    def test_binary_stale_fixture_is_tolerated_not_raised(self) -> None:
        client = _client_returning(_fixture_text("status-server-binary-stale.json"))
        status = client.server_status()
        assert status.running is True
        assert status.binary_stale is True
        assert status.status == "server_binary_stale"


class TestWorkspaceShapes:
    """Layout envelopes carry the fields the workspace/cockpit layers consume."""

    def test_workspace_create_envelope(self) -> None:
        client = _client_returning(_fixture_text("workspace-create.json"))
        payload = client.workspace_create("cockpit")
        assert isinstance(payload["id"], str) and payload["id"]
        assert herdr_workspace._pane_ids(payload) == ["pane-1"]

    def test_workspace_get_envelope(self) -> None:
        client = _routing_client(
            {
                ("workspace", "get", "ws-7f3a2b"): (_fixture_text("workspace-get.json"), 0, ""),
                ("pane", "list", "ws-7f3a2b"): (_fixture_text("pane-list.json"), 0, ""),
            }
        )
        payload = client.workspace_get("ws-7f3a2b")
        assert payload["id"] == "ws-7f3a2b"
        assert herdr_workspace._pane_ids(payload) == ["pane-1", "pane-2"]

    def test_pane_split_envelope_feeds_the_cockpit_split(self) -> None:
        from sandboxctl import herdr_cockpit

        client = _client_returning(_fixture_text("pane-split.json"))
        agent_pane, shell_pane = herdr_cockpit._split_cockpit_panes(client, pane="pane-1")
        assert (agent_pane, shell_pane) == ("pane-1", "pane-2")

    def test_liveness_over_layout_and_process_fixtures(self) -> None:
        client = _routing_client(
            {
                ("workspace", "get", "ws-7f3a2b"): (_fixture_text("workspace-get.json"), 0, ""),
                ("pane", "list", "ws-7f3a2b"): (_fixture_text("pane-list.json"), 0, ""),
                ("pane", "process-info", "pane-1"): (_fixture_text("pane-process-info.json"), 0, ""),
                ("pane", "process-info", "pane-2"): (_fixture_text("pane-process-info-dead.json"), 0, ""),
            }
        )
        liveness = herdr_workspace.inspect_herdr_workspace(client, "ws-7f3a2b")
        assert liveness.exists is True
        assert liveness.live is False
        assert [(pane.pane, pane.alive) for pane in liveness.panes] == [("pane-1", True), ("pane-2", False)]

    def test_workspace_not_found_envelope_reads_as_gone(self) -> None:
        client = _routing_client(
            {("workspace", "get", "ws-7f3a2b"): ("", 1, _fixture_text("error-workspace-not-found.json"))}
        )
        liveness = herdr_workspace.inspect_herdr_workspace(client, "ws-7f3a2b")
        assert liveness.exists is False
        assert liveness.live is False


class TestProcessInfoShapes:
    """Liveness payloads carry ``pane``/``alive`` (and the optional nested ``pid``)."""

    def test_alive_fixture_parses(self) -> None:
        client = _client_returning(_fixture_text("pane-process-info.json"))
        assert client.pane_process_info("pane-1") == PaneProcessInfo(pane="pane-1", alive=True, pid=4821)

    def test_dead_fixture_parses_without_foreground_processes(self) -> None:
        client = _client_returning(_fixture_text("pane-process-info-dead.json"))
        assert client.pane_process_info("pane-2") == PaneProcessInfo(pane="pane-2", alive=False, pid=None)


class TestAgentShapes:
    """The #316 agent-detection payloads carry the fields doctor reports."""

    def test_agent_list_fixture_is_live_shaped(self) -> None:
        client = _client_returning(_fixture_text("agent-list.json"))
        entries = client.agent_list()
        assert [(entry.pane, entry.kind, entry.state) for entry in entries] == [
            ("w1:p1", "pi", "idle"),
            ("w2:p1", "opencode", "confirmed"),
        ]
        # Live 0.9.5 keying is ``pane_id`` (``result.agents[]``): every
        # shipped entry carries a pane, and the key prefers it.
        assert all(entry.pane for entry in entries)
        assert all(entry.key == entry.pane for entry in entries)

    def test_agent_get_fixture_parses(self) -> None:
        client = _client_returning(_fixture_text("agent-get.json"))
        assert client.agent_get("w1:p1") == AgentDetection(
            pane="w1:p1",
            agent_id=None,
            kind="pi",
            state="idle",
            manifest_source=None,
            manifest_version=None,
        )

    def test_agent_explain_fixture_parses(self) -> None:
        client = _client_returning(_fixture_text("agent-explain.json"))
        explanation = client.agent_explain("pane-1")
        assert explanation.agent_id is None
        assert "state idle" in (explanation.conclusion or "")
        assert explanation.steps == ("rule pi-idle matched",)
        assert all(isinstance(step, str) for step in explanation.steps)

    def test_agent_manifests_fixture_covers_supported_agents(self) -> None:
        client = _client_returning(_fixture_text("agent-manifests.json"))
        manifests = client.agent_manifests()
        kinds = {manifest.kind for manifest in manifests}
        # Fixture-level parity: the fake server can detect every agent kind
        # a sandboxctl cockpit can launch (the live smoke asserts the same
        # against a real server).
        assert set(SUPPORTED_AGENTS) <= kinds
        assert all(isinstance(manifest.version, str) for manifest in manifests)


class TestAgentKeyTolerances:
    """The pane keying, its ``<ws>:<pane>`` doc rendering, and the id tolerance."""

    @staticmethod
    def _listing_client(agents: list[dict[str, Any]]) -> CliHerdrClient:
        return _client_returning(json.dumps({"agents": agents, "hint": "extra fields are tolerated"}))

    def test_pane_keyed_doc_shape_ws_colon_pane(self) -> None:
        # The #314 docs render the listing as ``kind state <ws>:<pane>``;
        # a pane key carrying the workspace prefix must parse unchanged.
        client = self._listing_client([{"pane": "ws-7f3a2b:pane-1", "kind": "pi", "state": "confirmed"}])
        entries = client.agent_list()
        assert entries[0] == AgentListEntry(pane="ws-7f3a2b:pane-1", kind="pi", state="confirmed")
        assert entries[0].key == "ws-7f3a2b:pane-1"

    def test_bare_pane_key(self) -> None:
        client = self._listing_client([{"pane": "pane-1", "kind": "pi", "state": "confirmed"}])
        assert client.agent_list()[0].key == "pane-1"

    def test_id_only_entry_is_tolerated(self) -> None:
        client = self._listing_client([{"id": "ag-1", "kind": "pi", "state": "confirmed"}])
        entries = client.agent_list()
        assert entries[0].agent_id == "ag-1"
        assert entries[0].key == "ag-1"  # id is the fallback key

    def test_pane_and_id_entry_prefers_the_pane(self) -> None:
        client = self._listing_client([{"id": "ag-1", "pane": "pane-1", "kind": "pi", "state": "confirmed"}])
        entries = client.agent_list()
        assert entries[0].key == "pane-1"

    def test_entry_with_neither_key_is_unparsable(self) -> None:
        client = self._listing_client([{"kind": "pi", "state": "confirmed"}])
        with pytest.raises(HerdrError) as excinfo:
            client.agent_list()
        assert excinfo.value.code == "herdr_unparsable_output"

    def test_agent_get_with_id_echo_only_is_tolerated(self) -> None:
        client = _client_returning(json.dumps({"id": "ag-1", "kind": "pi", "state": "confirmed"}))
        detection = client.agent_get("ag-1")
        assert detection.agent_id == "ag-1"
        assert detection.pane is None
        assert detection.kind == "pi"

    def test_agent_explain_with_id_echo_only_is_tolerated(self) -> None:
        client = _client_returning(json.dumps({"id": "ag-1", "conclusion": "confirmed", "steps": ["probe matched"]}))
        explanation = client.agent_explain("ag-1")
        assert explanation.agent_id == "ag-1"
        assert explanation.pane is None
        assert explanation.conclusion == "confirmed"


class TestErrorEnvelopeShapes:
    """Every stderr error envelope parses onto the error taxonomy."""

    @pytest.mark.parametrize("name", sorted(ERROR_FIXTURE_CODES))
    def test_envelope_carries_code_and_message(self, name: str) -> None:
        from sandboxctl.herdr import _parse_error_envelope

        envelope = _parse_error_envelope(_fixture_text(name))
        assert envelope is not None
        code, message = envelope
        assert code == ERROR_FIXTURE_CODES[name]
        assert isinstance(message, str) and message

    @pytest.mark.parametrize("name", sorted(ERROR_FIXTURE_CODES))
    def test_envelope_raises_the_taxonomized_error_through_the_client(self, name: str) -> None:
        client = _client_returning("", returncode=1, stderr=_fixture_text(name))
        with pytest.raises(HerdrError) as excinfo:
            client.server_status()
        assert excinfo.value.code == ERROR_FIXTURE_CODES[name]


class TestFakeHerdrEmission:
    """The script's answers still parse through the client (script ↔ fixture parity)."""

    def test_status_emission_parses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert _fake_client(monkeypatch).server_status().running is True

    def test_status_not_running_emission_parses(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert _fake_client(monkeypatch, mode="not_running").server_status().running is False

    def test_agent_verbs_match_the_fixtures(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = _fake_client(monkeypatch)
        entries = client.agent_list()
        assert [(entry.pane, entry.kind) for entry in entries] == [("w1:p1", "pi"), ("w2:p1", "opencode")]
        assert client.agent_get("pane-1").kind == "pi"
        assert "state idle" in (client.agent_explain("pane-1").conclusion or "")
        assert {manifest.kind for manifest in client.agent_manifests()} >= set(SUPPORTED_AGENTS)

    def test_payload_free_verbs_answer_empty_payloads(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Payload-free verbs must never be fed through json.loads (#313):
        # the fake answers exit 0 with empty stdout, exactly like herdr.
        client = _fake_client(monkeypatch)
        assert client.server_start() == 0
        assert client.workspace_focus("ws-7f3a2b") == 0
        assert client.pane_run("pane-1", ["env", "HERDR_AGENT=pi", "sandboxctl", "open", "mybox"]) == 0
        assert client.attach() == 0


class TestJsonFlagAcceptance:
    """0.9.5 accepts ``--json`` only on three verbs.

    #360: ``status server``, ``server agent-manifests``, and ``agent
    explain`` take the flag (``agent explain`` needs it for JSON — its
    default output is human-readable text). Every other envelope verb
    prints JSON by default and exits 2 with ``unknown option: --json``.
    The fixture must reject the same flags so a re-introduced ``--json``
    fails the default suite instead of a live run.
    """

    #: Verbs whose envelopes are printed without ``--json`` in 0.9.5.
    REJECTED = [
        ["workspace", "create", "--label", "cockpit", "--no-focus"],
        ["workspace", "get", "ws-1"],
        ["pane", "split", "pane-1", "--direction", "right", "--ratio", "0.38", "--no-focus"],
        ["pane", "process-info", "pane-1"],
        ["agent", "list"],
        ["agent", "get", "pane-1"],
    ]

    @staticmethod
    def _run(monkeypatch: pytest.MonkeyPatch, *words: str) -> subprocess.CompletedProcess[str]:
        monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
        monkeypatch.setenv("FAKE_HERDR_VERSION", "0.9.5")
        return subprocess.run(
            [str(FAKE_HERDR), *words],
            capture_output=True,
            text=True,
            check=False,
        )

    @pytest.mark.parametrize("words", REJECTED)
    def test_rejected_verbs_fail_on_json(self, monkeypatch: pytest.MonkeyPatch, words: list[str]) -> None:
        result = self._run(monkeypatch, *words, "--json")
        assert result.returncode == 2
        assert "unknown option: --json" in result.stderr

    @pytest.mark.parametrize(
        "words",
        [
            ["status", "server", "--json"],
            ["server", "agent-manifests", "--json"],
            ["agent", "explain", "pane-1", "--json"],
        ],
    )
    def test_accepted_verbs_still_take_json(self, monkeypatch: pytest.MonkeyPatch, words: list[str]) -> None:
        assert self._run(monkeypatch, *words).returncode == 0

    def test_pane_commands_may_contain_json(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # ``pane run`` types every word after the pane id into the shell:
        # command words are never parsed as herdr flags, and there is no
        # ``--`` separator (#363).
        result = self._run(monkeypatch, "pane", "run", "pane-1", "echo", "--json")
        assert result.returncode == 0

    def test_pane_run_types_a_literal_separator_through(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        # 0.9.5 does not consume ``--``: it reaches the shell and fails there.
        # The fake records it as a command word so a re-added separator is
        # caught by the cockpit assertions (#363).
        state = tmp_path / "state.json"
        monkeypatch.setenv("FAKE_HERDR_STATE", str(state))
        monkeypatch.delenv("FAKE_HERDR_RECORD", raising=False)
        result = subprocess.run(
            [str(FAKE_HERDR), "pane", "run", "pane-1", "--", "true"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0
        assert json.loads(state.read_text())["pane_runs"] == {"pane-1": [["--", "true"]]}

    def test_json_as_an_option_value_is_not_a_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # ``--text --json`` is one option/value pair, not an unknown flag.
        result = self._run(monkeypatch, "send-text", "pane-1", "--text", "--json")
        assert result.returncode == 0

    def test_absent_workspace_split_is_unrecognized(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # 0.9.5 has no `workspace split`; the fake must not pretend otherwise.
        result = self._run(monkeypatch, "workspace", "split", "ws-1", "--direction", "down")
        assert result.returncode == 2
        assert "unrecognized invocation" in result.stderr

    def test_positional_process_info_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # 0.9.5 requires `--pane <id>`; a positional target is an unknown option.
        result = self._run(monkeypatch, "pane", "process-info", "pane-1")
        assert result.returncode == 2
        assert "unknown option: pane-1" in result.stderr


class TestBedOfFixtures:
    """The fixture set stays the single, documented, doc-derived source."""

    @pytest.mark.parametrize("name", sorted(path.name for path in FIXTURES_DIR.glob("*.json")))
    def test_fixture_is_a_json_object(self, name: str) -> None:
        assert isinstance(json.loads((FIXTURES_DIR / name).read_text()), dict)

    def test_readme_documents_every_fixture(self) -> None:
        readme = (FIXTURES_DIR / "README.md").read_text()
        for path in sorted(FIXTURES_DIR.glob("*.json")):
            assert f"`{path.name}`" in readme, f"{path.name} is missing from the fixtures README table"

    def test_readme_marks_provenance(self) -> None:
        readme = (FIXTURES_DIR / "README.md").read_text()
        assert "doc-derived" in readme
        assert "#319" in readme
