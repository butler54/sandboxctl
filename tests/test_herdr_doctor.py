"""Tests for the doctor herdr section (#316): presence, version floor,
server state, install channel, manifest parity, and the per-pane agent
summary behind ``doctor --herdr``.

All herdr traffic goes through the doc-derived fake-herdr script in
``tests/data/herdr/`` — exposed on PATH as ``herdr`` so the production
``default_herdr_client`` discovers it — driven by the stateless fixtures
or the ``FAKE_HERDR_STATE`` simulation. The default ``uv run pytest``
never needs a real herdr binary, and the herdr section is advisory: no
herdr state may change the doctor exit status.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl.cli import app
from sandboxctl.config import HerdrConfig, SandboxctlConfig
from sandboxctl.doctor import (
    HerdrChannel,
    HerdrDoctorLine,
    check_herdr,
    detect_herdr_channel,
    herdr_agent_summary,
    herdr_manifests_parity,
)
from sandboxctl.herdr import CliHerdrClient
from sandboxctl.herdr_workspace import (
    ensure_herdr_workspace,
    record_herdr_workspace,
    sandboxes_with_herdr_workspaces,
)

runner = CliRunner()

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"

INSTALL_URL = "https://herdr.dev/tui/docs/install/"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _config(tmp_path: Path, **herdr_kwargs: object) -> SandboxctlConfig:
    herdr = HerdrConfig(**herdr_kwargs) if herdr_kwargs else None  # type: ignore[arg-type]
    if herdr is None:
        return SandboxctlConfig(config_dir=tmp_path, profiles_dir=tmp_path / "profiles")
    return SandboxctlConfig(config_dir=tmp_path, profiles_dir=tmp_path / "profiles", herdr=herdr)


def _expose_fake_herdr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    mode: str = "ok",
    version: str = "0.9.5",
    stateful: bool = True,
) -> Path:
    """Expose fake-herdr as ``herdr`` on PATH; returns the state file.

    The production factory (``herdr_workspace.default_herdr_client``)
    discovers ``herdr`` on PATH at call time, so a PATH symlink drives the
    real client — the same seam the live binary would use.
    """
    record = tmp_path / "record.jsonl"
    state = tmp_path / "herdr-state.json"
    monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(FIXTURES_DIR))
    monkeypatch.setenv("FAKE_HERDR_RECORD", str(record))
    monkeypatch.setenv("FAKE_HERDR_MODE", mode)
    monkeypatch.setenv("FAKE_HERDR_VERSION", version)
    if stateful:
        monkeypatch.setenv("FAKE_HERDR_STATE", str(state))
    else:
        monkeypatch.delenv("FAKE_HERDR_STATE", raising=False)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    link = bin_dir / "herdr"
    link.symlink_to(FAKE_HERDR)
    link.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return state


def _verbs(tmp_path: Path) -> list[list[str]]:
    """Fake-herdr invocations with the script path stripped."""
    record = tmp_path / "record.jsonl"
    if not record.exists():
        return []
    calls = [json.loads(line)["argv"] for line in record.read_text().splitlines()]
    return [call[1:] for call in calls]


def _messages(lines: list[HerdrDoctorLine]) -> str:
    return "\n".join(line.message for line in lines)


def _seed_cockpit(tmp_path: Path, config: SandboxctlConfig, state: Path) -> tuple[str, str]:
    """Create a recorded 2-pane workspace for 'mybox'; returns (agent pane, shell pane)."""
    client = CliHerdrClient(binary=str(FAKE_HERDR), session="sandboxctl")
    workspace = ensure_herdr_workspace("mybox", config, client=client)
    split = client.pane_split(workspace.panes[0])
    payload = json.loads(state.read_text()) if state.exists() else {}
    payload["agents"] = {
        "ag-1": {
            "id": "ag-1",
            "pane": workspace.panes[0],
            "kind": "pi",
            "state": "confirmed",
            "manifest": {"source": "builtin", "version": "2026.10.01.1"},
            # Unknown fields must never reach doctor output (no secrets).
            "api_key": "hunter2-do-not-print",
        },
        "ag-2": {
            "id": "ag-2",
            "pane": split["pane"],
            "kind": "opencode",
            "state": "confirmed",
            "manifest": {"source": "builtin", "version": "2026.06.10.1"},
        },
    }
    state.write_text(json.dumps(payload))
    return workspace.panes[0], split["pane"]


def _write_state(state: Path, **updates: object) -> None:
    payload = json.loads(state.read_text()) if state.exists() else {}
    # The fake's stateful simulation requires the full skeleton.
    payload.setdefault("workspaces", {})
    payload.setdefault("metadata", {})
    payload.setdefault("dead_panes", [])
    payload.update(updates)
    state.write_text(json.dumps(payload))


@contextmanager
def _doctor_patches(config: SandboxctlConfig) -> Iterator[None]:
    """Patch the host-state doctor sections the herdr tests do not exercise."""
    with (
        patch("sandboxctl.cli.load_config", return_value=config),
        patch("sandboxctl.doctor.check_host_credentials", return_value=[]),
        patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
    ):
        yield


# ---------------------------------------------------------------------------
# Install-channel detection
# ---------------------------------------------------------------------------


class TestDetectHerdrChannel:
    """The resolved binary path names the install channel (#316)."""

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("/opt/homebrew/Cellar/herdr/0.9.5/bin/herdr", "homebrew"),
            ("/usr/local/Cellar/herdr/0.9.5/bin/herdr", "homebrew"),
            ("/home/linuxbrew/.linuxbrew/Cellar/herdr/0.9.5/bin/herdr", "homebrew"),
            ("/Users/u/.local/share/mise/installs/herdr/0.9.5/bin/herdr", "mise"),
            ("/Users/u/.local/share/mise/shims/herdr", "mise"),
            ("/Users/u/.mise/installs/herdr/0.9.5/bin/herdr", "mise"),
            ("/nix/store/7xwq1z2c9v0b3n4m5k6j7h8g-herdr-0.9.5/bin/herdr", "nix"),
            ("/Users/u/.local/bin/herdr", "direct"),
            ("/usr/local/bin/herdr", "direct"),
            ("/opt/bin/herdr", "direct"),
        ],
    )
    def test_channel_from_resolved_path(self, path: str, expected: str) -> None:
        assert detect_herdr_channel(path).name == expected

    def test_symlinked_homebrew_path_resolves_to_cellar(self, tmp_path: Path) -> None:
        """PATH entries are prefix symlinks; only the resolved Cellar path
        identifies a Homebrew install."""
        cellar_binary = tmp_path / "Cellar" / "herdr" / "0.9.5" / "bin" / "herdr"
        cellar_binary.parent.mkdir(parents=True)
        cellar_binary.write_text("#!/bin/sh\n")
        prefix_bin = tmp_path / "bin"
        prefix_bin.mkdir()
        link = prefix_bin / "herdr"
        link.symlink_to(cellar_binary)
        assert detect_herdr_channel(link).name == "homebrew"

    def test_managed_channels_carry_update_commands(self) -> None:
        assert detect_herdr_channel("/opt/homebrew/Cellar/herdr/0.9.5/bin/herdr") == HerdrChannel(
            "homebrew", True, "brew upgrade herdr"
        )
        assert detect_herdr_channel("/Users/u/.local/share/mise/installs/herdr/0.9.5/bin/herdr") == HerdrChannel(
            "mise", True, "mise upgrade herdr"
        )
        assert detect_herdr_channel("/nix/store/x-herdr-0.9.5/bin/herdr") == HerdrChannel(
            "nix", True, "nix profile upgrade"
        )

    def test_direct_installs_are_not_managed(self) -> None:
        channel = detect_herdr_channel("/Users/u/.local/bin/herdr")
        assert channel.name == "direct"
        assert channel.managed is False
        assert channel.update_command is None


# ---------------------------------------------------------------------------
# Default doctor section: presence, version floor, server state
# ---------------------------------------------------------------------------


class TestCheckHerdrDefault:
    """The always-on herdr section: advisory, local-only, data-driven."""

    def test_absent_binary_is_informational_only(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PATH", "/nonexistent-herdr-path")
        lines = check_herdr(_config(tmp_path))
        assert len(lines) == 1
        assert lines[0].severity == "info"
        assert "not installed" in lines[0].message
        assert INSTALL_URL in (lines[0].fix_hint or "")
        assert "brew install herdr" in (lines[0].fix_hint or "")

    def test_absent_binary_does_not_affect_doctor_exit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PATH", "/nonexistent-herdr-path")
        with _doctor_patches(_config(tmp_path)):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0
        assert "--- Herdr ---" in result.output
        assert "herdr is not installed" in result.output
        assert "  i " in result.output

    def test_healthy_herdr_reports_version_channel_and_server(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, stateful=False)
        lines = check_herdr(_config(tmp_path))
        assert lines[0] == HerdrDoctorLine("ok", "herdr 0.9.5 installed (channel: direct)")
        assert any(line.severity == "ok" and "server running on session 'sandboxctl'" in line.message for line in lines)

    def test_server_state_reports_the_server_version(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, stateful=False)
        lines = check_herdr(_config(tmp_path))
        assert any("server 0.9.5" in line.message for line in lines)

    def test_below_floor_is_actionable_and_distinguished_from_server_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, version="0.9.4", stateful=False)
        lines = check_herdr(_config(tmp_path))
        warn = lines[0]
        assert warn.severity == "warn"
        assert "0.9.4" in warn.message
        assert "0.9.5" in warn.message  # the floor
        assert "brew upgrade" in warn.message
        assert "never `herdr update`" in warn.message
        assert INSTALL_URL in (warn.fix_hint or "")
        # The binary problem is reported separately from the server state.
        assert any("server running" in line.message for line in lines[1:])

    def test_below_configured_floor_uses_the_herdr_min_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The floor comes from [herdr] min_version, never a hardcoded constant."""
        _expose_fake_herdr(tmp_path, monkeypatch, stateful=False)  # binary reports 0.9.5
        lines = check_herdr(_config(tmp_path, min_version="0.9.6"))
        assert lines[0].severity == "warn"
        assert "0.9.6" in lines[0].message

    def test_version_syntax_error_is_actionable(self, tmp_path: Path) -> None:
        """A herdr that rejects `--version` (exit 2) still gets the
        install-page + brew-upgrade guidance."""

        def runner_fake(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            if "--version" in argv:
                return subprocess.CompletedProcess(list(argv), 2, "", "usage: herdr [options]\n")
            return subprocess.CompletedProcess(
                list(argv), 0, '{"running": true, "status": "running", "version": "0.9.5"}', ""
            )

        client = CliHerdrClient(runner=runner_fake, finder=lambda name: "/fake/bin/herdr")
        lines = check_herdr(_config(tmp_path), client=client)
        assert lines[0].severity == "warn"
        assert "brew upgrade" in (lines[0].fix_hint or "")
        assert INSTALL_URL in (lines[0].fix_hint or "")

    def test_server_not_running_is_actionable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, mode="not_running", stateful=False)
        lines = check_herdr(_config(tmp_path))
        matching = [line for line in lines if "not running" in line.message]
        assert matching and matching[0].severity == "warn"
        fix = matching[0].fix_hint or ""
        assert "herdr --session sandboxctl server start" in fix
        assert INSTALL_URL in fix

    def test_stale_server_binary_is_a_warning(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, mode="binary_stale", stateful=False)
        lines = check_herdr(_config(tmp_path))
        matching = [line for line in lines if "server_binary_stale" in line.message]
        assert matching and matching[0].severity == "warn"
        assert "restart" in (matching[0].fix_hint or "").lower()

    def test_malformed_status_payload_is_a_data_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Unparsable JSON from `status server` becomes a taxonomy-coded line,
        never a crash and never an exit-code branch."""
        _expose_fake_herdr(tmp_path, monkeypatch, mode="malformed", stateful=False)
        lines = check_herdr(_config(tmp_path))
        matching = [line for line in lines if "could not be read" in line.message]
        assert matching and matching[0].severity == "warn"
        assert "herdr_unparsable_output" in matching[0].message
        assert any(line.severity == "ok" and "installed" in line.message for line in lines)

    def test_managed_channel_reports_the_update_discipline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, stateful=False)
        lines = check_herdr(_config(tmp_path), binary_path="/opt/homebrew/Cellar/herdr/0.9.5/bin/herdr")
        assert lines[0].message == "herdr 0.9.5 installed (channel: homebrew)"
        discipline = [line for line in lines if "brew upgrade herdr" in line.message]
        assert discipline and "`herdr update`" in discipline[0].message

    def test_stale_server_on_a_managed_channel_names_the_channel_update(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, mode="binary_stale", stateful=False)
        lines = check_herdr(_config(tmp_path), binary_path="/opt/homebrew/Cellar/herdr/0.9.5/bin/herdr")
        stale = [line for line in lines if "server_binary_stale" in line.message][0]
        assert "brew upgrade herdr" in (stale.fix_hint or "")
        assert "`herdr update`" in (stale.fix_hint or "")

    def test_default_path_makes_no_herdr_calls_beyond_local_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No network in the default doctor run: the only herdr invocations
        are the local `--version` read and the local-socket
        `status server --json` read — no agent/layout verbs, no HTTP."""
        _expose_fake_herdr(tmp_path, monkeypatch, stateful=False)
        check_herdr(_config(tmp_path))
        for verb in _verbs(tmp_path):
            assert verb == ["--version"] or verb[-3:] == ["status", "server", "--json"], verb

    def test_doctor_exit_zero_when_server_not_running(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, mode="not_running", stateful=False)
        with _doctor_patches(_config(tmp_path)):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0
        assert "herdr server is not running" in result.output

    def test_doctor_exit_zero_when_below_floor(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch, version="0.9.4", stateful=False)
        with _doctor_patches(_config(tmp_path)):
            result = runner.invoke(app, ["doctor"])
        assert result.exit_code == 0
        assert "older than the required floor" in result.output


# ---------------------------------------------------------------------------
# Agent-manifest parity
# ---------------------------------------------------------------------------


class TestHerdrManifestsParity:
    """`server agent-manifests` parity: which agent kinds can be detected."""

    def test_pi_and_opencode_present(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch)
        lines = herdr_manifests_parity(_config(tmp_path))
        assert lines[0].severity == "ok"
        assert "opencode" in lines[0].message
        assert "pi" in lines[0].message

    def test_missing_kind_is_a_warning_with_available_kinds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        _write_state(state, agent_manifests=[{"kind": "pi", "version": "2026.10.01.1", "source": "builtin"}])
        lines = herdr_manifests_parity(_config(tmp_path))
        assert lines[0].severity == "warn"
        assert "opencode" in lines[0].message
        assert "missing" in lines[0].message
        assert "available agent kinds: pi" in _messages(lines)

    def test_unavailable_manifests_are_a_data_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_MANIFESTS_ERROR", "server_not_running")
        lines = herdr_manifests_parity(_config(tmp_path))
        assert lines[0].severity == "warn"
        assert "could not be read" in lines[0].message
        assert "server_not_running" in lines[0].message


# ---------------------------------------------------------------------------
# Per-pane agent summary (doctor --herdr)
# ---------------------------------------------------------------------------


class TestHerdrAgentSummary:
    """The opt-in per-sandbox cockpit agent summary."""

    def test_summary_with_detected_agents(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        agent_pane, shell_pane = _seed_cockpit(tmp_path, config, state)

        lines = herdr_agent_summary(config, "mybox")

        assert any(line.severity == "ok" and "workspace ws-1 (2/2 panes alive)" in line.message for line in lines)
        assert any(
            f"pane {agent_pane}: agent pi (state: confirmed, manifest: builtin 2026.10.01.1)" in line.message
            for line in lines
        )
        assert any(
            f"pane {shell_pane}: agent opencode (state: confirmed, manifest: builtin 2026.06.10.1)" in line.message
            for line in lines
        )
        assert any("detection:" in line.message and "manifest probe" in line.message for line in lines)

    def test_summary_never_prints_secret_payload_fields(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)

        lines = herdr_agent_summary(config, "mybox")

        assert "hunter2-do-not-print" not in _messages(lines)
        assert "api_key" not in _messages(lines)

    def test_summary_without_a_recorded_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch)
        lines = herdr_agent_summary(_config(tmp_path), "mybox")
        assert lines == [
            HerdrDoctorLine("info", "mybox: no herdr workspace recorded (open the sandbox with --herdr to create one)")
        ]

    def test_summary_reports_dead_panes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _agent_pane, shell_pane = _seed_cockpit(tmp_path, config, state)
        _write_state(state, dead_panes=[shell_pane])

        lines = herdr_agent_summary(config, "mybox")

        dead = [line for line in lines if "is dead" in line.message]
        assert dead and dead[0].severity == "warn" and shell_pane in dead[0].message
        assert any("1/2 panes alive" in line.message for line in lines)

    def test_summary_when_the_server_is_not_running(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")

        lines = herdr_agent_summary(config, "mybox")

        assert lines[0].severity == "warn"
        assert "not running" in lines[0].message
        assert "herdr --session sandboxctl server start" in (lines[0].fix_hint or "")

    def test_summary_when_herdr_is_absent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PATH", "/nonexistent-herdr-path")
        record_herdr_workspace(_config(tmp_path), "mybox", workspace_id="ws-1", token="sandbox=_active/mybox")
        lines = herdr_agent_summary(_config(tmp_path), "mybox")
        assert lines[0].severity == "warn"
        assert "herdr is unavailable" in lines[0].message
        assert INSTALL_URL in lines[0].message  # actionable, from the binary-missing error

    def test_summary_when_the_workspace_is_gone(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)
        payload = json.loads(state.read_text())
        payload["workspaces"] = {}
        state.write_text(json.dumps(payload))

        lines = herdr_agent_summary(config, "mybox")

        assert lines[0].severity == "info"
        assert "is gone" in lines[0].message
        assert "rebuilt" in lines[0].message

    def test_summary_when_agent_details_cannot_be_read(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)
        monkeypatch.setenv("FAKE_HERDR_AGENT_ERROR", "agent_store_unreadable")

        lines = herdr_agent_summary(config, "mybox")

        assert any(line.severity == "warn" and "agent_store_unreadable" in line.message for line in lines)

    def test_summary_when_the_agent_is_gone_between_list_and_get(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)
        # The listing still reports the agents, but every read of one fails
        # with herdr's agent_not_found envelope.
        monkeypatch.setenv("FAKE_HERDR_AGENT_ERROR", "agent_not_found")

        lines = herdr_agent_summary(config, "mybox")

        gone = [line for line in lines if "is gone (agent_not_found)" in line.message]
        assert gone and gone[0].severity == "info"

    def test_sandboxes_with_herdr_workspaces(self, tmp_path: Path) -> None:
        from sandboxctl import associations

        config = _config(tmp_path)
        assert sandboxes_with_herdr_workspaces(config) == []
        record_herdr_workspace(config, "zeta", workspace_id="ws-2", token="sandbox=_active/zeta")
        record_herdr_workspace(config, "alpha", workspace_id="ws-1", token="sandbox=_active/alpha")
        # A sandbox with associations but no herdr mapping stays excluded.
        store = associations.load(config)
        store["plain"] = {"gateway": "k8s"}
        associations.store(config, store)

        assert sandboxes_with_herdr_workspaces(config) == ["alpha", "zeta"]


# ---------------------------------------------------------------------------
# CLI: doctor --herdr
# ---------------------------------------------------------------------------


class TestDoctorHerdrFlag:
    """The --herdr flag renders the agents section; exit stays 0."""

    def test_flag_renders_the_per_pane_summary_for_all_recorded_sandboxes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)

        with _doctor_patches(config):
            result = runner.invoke(app, ["doctor", "--herdr"])

        assert result.exit_code == 0
        assert "--- Herdr Agents ---" in result.output
        assert "mybox: workspace ws-1 (2/2 panes alive)" in result.output
        assert "agent pi (state: confirmed, manifest: builtin 2026.10.01.1)" in result.output
        assert "agent opencode (state: confirmed, manifest: builtin 2026.06.10.1)" in result.output
        assert "detection:" in result.output
        assert "hunter2-do-not-print" not in result.output

    def test_flag_renders_manifest_parity(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)

        with _doctor_patches(config):
            result = runner.invoke(app, ["doctor", "--herdr"])

        assert "herdr agent manifests present: opencode, pi" in result.output

    def test_flag_without_recorded_workspaces(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch)
        with _doctor_patches(_config(tmp_path)):
            result = runner.invoke(app, ["doctor", "--herdr"])
        assert result.exit_code == 0
        assert "No sandboxes with recorded herdr workspaces" in result.output

    def test_flag_targets_the_named_sandbox(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        state = _expose_fake_herdr(tmp_path, monkeypatch)
        config = _config(tmp_path)
        _seed_cockpit(tmp_path, config, state)
        record_herdr_workspace(config, "other", workspace_id="ws-9", token="sandbox=_active/other")
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")

        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.doctor.check_host_credentials", return_value=[]),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = runner.invoke(app, ["doctor", "--herdr", "mybox"])

        assert result.exit_code == 0
        assert "mybox: workspace ws-1" in result.output
        assert "ws-9" not in result.output  # the other sandbox's workspace is not summarized

    def test_flag_reports_a_sandbox_without_a_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _expose_fake_herdr(tmp_path, monkeypatch)
        health_report = MagicMock(healthy=True, details=[], recovery_action="none")
        with (
            patch("sandboxctl.cli.load_config", return_value=_config(tmp_path)),
            patch("sandboxctl.doctor.check_host_credentials", return_value=[]),
            patch("sandboxctl.doctor.check_profile_readiness", return_value={}),
            patch("sandboxctl.health.diagnose", return_value=health_report),
            patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-mybox.default"),
        ):
            result = runner.invoke(app, ["doctor", "--herdr", "mybox"])
        assert result.exit_code == 0
        assert "no herdr workspace recorded" in result.output

    def test_flag_exits_zero_when_herdr_is_entirely_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("PATH", "/nonexistent-herdr-path")
        with _doctor_patches(_config(tmp_path)):
            result = runner.invoke(app, ["doctor", "--herdr"])
        assert result.exit_code == 0
        # The host-level section already reported the absent binary as
        # informational; the agents section reports the empty target set.
        assert "herdr is not installed" in result.output
        assert "No sandboxes with recorded herdr workspaces" in result.output
