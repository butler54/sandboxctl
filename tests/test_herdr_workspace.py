"""Tests for deterministic herdr workspace identity and lifecycle (#315).

All herdr traffic goes through the doc-derived fake-herdr script in
``tests/data/herdr/`` driven by ``FAKE_HERDR_STATE`` (see that directory's
README): the default ``uv run pytest`` never needs a real herdr binary.
Live validation is opt-in via #319.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sandboxctl import herdr_workspace
from sandboxctl.associations import AssociationStoreError
from sandboxctl.cli import app
from sandboxctl.config import GatewayEntry, SandboxctlConfig
from sandboxctl.gateways import record_gateway_association
from sandboxctl.herdr import CliHerdrClient, HerdrError
from sandboxctl.herdr_workspace import (
    ACTIVE_GATEWAY_SCOPE,
    HERDR_TOKEN_MAX_LENGTH,
    HerdrIdentityError,
    clear_herdr_workspace,
    describe_herdr_workspace,
    ensure_herdr_workspace,
    herdr_identity_token,
    lookup_herdr_workspace,
    record_herdr_workspace,
    release_herdr_workspace,
    sanitize_herdr_token_part,
)

runner = CliRunner()

FIXTURES_DIR = Path(__file__).parent / "data" / "herdr"
FAKE_HERDR = FIXTURES_DIR / "fake-herdr"


def _config(tmp_path: Path) -> SandboxctlConfig:
    return SandboxctlConfig(config_dir=tmp_path, profiles_dir=tmp_path / "profiles")


def _fake_herdr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    mode: str = "ok",
) -> tuple[CliHerdrClient, Path]:
    """Wire the fake-herdr script with a fresh state file; returns (client, state)."""
    record = tmp_path / "record.jsonl"
    state = tmp_path / "herdr-state.json"
    monkeypatch.setenv("FAKE_HERDR_FIXTURES", str(FIXTURES_DIR))
    monkeypatch.setenv("FAKE_HERDR_RECORD", str(record))
    monkeypatch.setenv("FAKE_HERDR_MODE", mode)
    monkeypatch.setenv("FAKE_HERDR_STATE", str(state))
    return CliHerdrClient(binary=str(FAKE_HERDR)), state


def _load_state(state: Path) -> dict:
    return json.loads(state.read_text()) if state.exists() else {"workspaces": {}, "metadata": {}, "dead_panes": []}


def _write_state(state: Path, payload: dict) -> None:
    state.write_text(json.dumps(payload))


def _kill_pane(state: Path, pane_id: str) -> None:
    payload = _load_state(state)
    payload.setdefault("dead_panes", []).append(pane_id)
    _write_state(state, payload)


def _invocations(tmp_path: Path) -> list[list[str]]:
    record = tmp_path / "record.jsonl"
    if not record.exists():
        return []
    return [json.loads(line)["argv"] for line in record.read_text().splitlines()]


def _client_calls(tmp_path: Path) -> list[list[str]]:
    """Fake-herdr invocations with the script path and record noise stripped."""
    calls = _invocations(tmp_path)
    return [call[1:] for call in calls]


class TestIdentityToken:
    """Tokens are deterministic, ≤80 chars, and [A-Za-z0-9_-] per part."""

    def test_scoped_token_shape(self) -> None:
        assert herdr_identity_token("k8s-prod", "mybox") == "sandbox=k8s-prod/mybox"

    def test_unscoped_uses_the_active_sentinel(self) -> None:
        assert herdr_identity_token(None, "mybox") == f"sandbox={ACTIVE_GATEWAY_SCOPE}/mybox"

    def test_dots_are_sanitized_consistently(self) -> None:
        assert sanitize_herdr_token_part("my.box-2") == "my-box-2"
        assert sanitize_herdr_token_part("weird/name spaces") == "weird-name-spaces"
        assert herdr_identity_token("k8s.prod", "my.box") == "sandbox=k8s-prod/my-box"

    def test_token_never_exceeds_the_limit(self) -> None:
        token = herdr_identity_token("g" * 20, "n" * 40)
        assert len(token) <= HERDR_TOKEN_MAX_LENGTH
        assert token == f"sandbox={'g' * 20}/{'n' * 40}"

    def test_overlong_identity_is_rejected_not_truncated(self) -> None:
        with pytest.raises(HerdrIdentityError) as excinfo:
            herdr_identity_token("g" * 40, "n" * 60)
        assert "80" in str(excinfo.value)
        assert "shorter" in str(excinfo.value)

    def test_unsanitizable_name_is_rejected(self) -> None:
        with pytest.raises(HerdrIdentityError):
            herdr_identity_token("k8s", "")


class TestMappingStore:
    """{gateway, sandbox} → workspace_id in the shared association store."""

    def test_record_and_lookup_round_trip(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(
            config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token=herdr_identity_token("k8s-prod", "mybox")
        )
        mapping = lookup_herdr_workspace(config, "mybox", gateway="k8s-prod")
        assert mapping is not None
        assert mapping.workspace_id == "ws-1"
        assert mapping.token == herdr_identity_token("k8s-prod", "mybox")

    def test_same_name_on_two_gateways_is_distinct(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(
            config, "mybox", gateway="gw-a", workspace_id="ws-a", token=herdr_identity_token("gw-a", "mybox")
        )
        record_herdr_workspace(
            config, "mybox", gateway="gw-b", workspace_id="ws-b", token=herdr_identity_token("gw-b", "mybox")
        )
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-a").workspace_id == "ws-a"
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-b").workspace_id == "ws-b"
        store = json.loads((tmp_path / "sandboxes.json").read_text())
        entry = store["sandboxes"]["mybox"]
        assert entry["herdr_workspace:gw-a"] == "ws-a"
        assert entry["herdr_workspace:gw-b"] == "ws-b"

    def test_lookup_resolves_the_recorded_gateway_association(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_gateway_association(config, "mybox", "k8s-prod")
        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t")
        # No explicit gateway: the recorded association scopes the lookup.
        assert lookup_herdr_workspace(config, "mybox").workspace_id == "ws-1"
        # ...and a different explicit gateway sees nothing (distinct scope).
        assert lookup_herdr_workspace(config, "mybox", gateway="other") is None

    def test_unscoped_mapping_uses_suffixless_fields(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(
            config, "mybox", gateway=None, workspace_id="ws-1", token=herdr_identity_token(None, "mybox")
        )
        store = json.loads((tmp_path / "sandboxes.json").read_text())
        assert store["sandboxes"]["mybox"] == {
            "herdr_workspace": "ws-1",
            "herdr_token": herdr_identity_token(None, "mybox"),
        }

    def test_missing_fields_mean_no_workspace(self, tmp_path: Path) -> None:
        """Backward compatible: a pre-#315 store reads as 'no workspace yet'."""
        config = _config(tmp_path)
        record_gateway_association(config, "mybox", "k8s-prod")
        assert lookup_herdr_workspace(config, "mybox") is None

    def test_record_preserves_other_associations(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_gateway_association(config, "mybox", "k8s-prod")
        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t")
        entry = json.loads((tmp_path / "sandboxes.json").read_text())["sandboxes"]["mybox"]
        assert entry["gateway"] == "k8s-prod"

    def test_clear_removes_only_the_scoped_fields(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(config, "mybox", gateway="gw-a", workspace_id="ws-a", token="t-a")
        record_herdr_workspace(config, "mybox", gateway="gw-b", workspace_id="ws-b", token="t-b")
        assert clear_herdr_workspace(config, "mybox", gateway="gw-a") is True
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-a") is None
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-b").workspace_id == "ws-b"
        assert clear_herdr_workspace(config, "mybox", gateway="gw-a") is False

    def test_clear_drops_an_empty_entry_entirely(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(config, "mybox", gateway=None, workspace_id="ws-1", token="t")
        assert clear_herdr_workspace(config, "mybox") is True
        store = json.loads((tmp_path / "sandboxes.json").read_text())
        assert "mybox" not in store["sandboxes"]

    def test_damaged_store_fails_closed(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        (tmp_path / "sandboxes.json").write_text("{not json")
        with pytest.raises(AssociationStoreError):
            lookup_herdr_workspace(config, "mybox")
        with pytest.raises(AssociationStoreError):
            record_herdr_workspace(config, "mybox", gateway="k8s", workspace_id="ws-1", token="t")

    def test_unscoped_mapping_migrates_to_the_recorded_gateway_scope(self, tmp_path: Path) -> None:
        """#350: a mapping recorded before a gateway association existed is
        adopted under the resolved scope instead of being orphaned by it."""
        config = _config(tmp_path)
        record_herdr_workspace(
            config, "mybox", gateway=None, workspace_id="ws-1", token=herdr_identity_token(None, "mybox")
        )
        record_gateway_association(config, "mybox", "k8s-prod")

        mapping = lookup_herdr_workspace(config, "mybox")  # resolves k8s-prod now

        assert mapping is not None and mapping.workspace_id == "ws-1"
        entry = json.loads((tmp_path / "sandboxes.json").read_text())["sandboxes"]["mybox"]
        assert entry["herdr_workspace:k8s-prod"] == "ws-1"
        assert "herdr_workspace" not in entry  # migrated, not duplicated
        assert "herdr_token" not in entry

    def test_record_scoped_drops_legacy_unscoped_fields(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_herdr_workspace(config, "mybox", gateway=None, workspace_id="ws-old", token="t-old")

        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-new", token="t-new")

        entry = json.loads((tmp_path / "sandboxes.json").read_text())["sandboxes"]["mybox"]
        assert entry["herdr_workspace:k8s-prod"] == "ws-new"
        assert "herdr_workspace" not in entry and "herdr_token" not in entry

    def test_clear_removes_scoped_and_unscoped_forms(self, tmp_path: Path) -> None:
        """A close/delete must leave nothing behind, whichever form recorded it."""
        config = _config(tmp_path)
        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t")
        record_gateway_association(config, "mybox", "k8s-prod")
        # A legacy unscoped field lingering next to the scoped one (e.g. a
        # partially migrated store) must not survive a scoped clear.
        sandboxes = json.loads((tmp_path / "sandboxes.json").read_text())
        sandboxes["sandboxes"]["mybox"]["herdr_workspace"] = "ws-stale"
        (tmp_path / "sandboxes.json").write_text(json.dumps(sandboxes))

        assert clear_herdr_workspace(config, "mybox") is True

        # Both herdr forms are gone; the gateway association survives.
        entry = json.loads((tmp_path / "sandboxes.json").read_text())["sandboxes"]["mybox"]
        assert entry == {"gateway": "k8s-prod"}


class TestEnsureHerdrWorkspace:
    """Reuse live workspaces; rebuild dead ones exactly once; never duplicate."""

    def test_creates_stamps_and_records_when_nothing_exists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)

        result = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert result.created is True
        assert result.workspace_id == "ws-1"
        assert result.token == herdr_identity_token("k8s-prod", "mybox")
        assert result.panes == ("pane-1",)
        # The workspace is stamped server-side with the identity token.
        assert _load_state(state)["metadata"]["ws-1"] == {
            "source": "sandboxctl",
            "token": herdr_identity_token("k8s-prod", "mybox"),
        }
        # And the mapping is gateway-scoped in the association store.
        mapping = lookup_herdr_workspace(config, "mybox", gateway="k8s-prod")
        assert mapping is not None and mapping.workspace_id == "ws-1"

    def test_same_name_different_gateways_get_distinct_workspaces(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)

        a = ensure_herdr_workspace("mybox", config, gateway="gw-a", client=client)
        b = ensure_herdr_workspace("mybox", config, gateway="gw-b", client=client)

        assert a.workspace_id != b.workspace_id
        assert a.token == herdr_identity_token("gw-a", "mybox")
        assert b.token == herdr_identity_token("gw-b", "mybox")

    def test_live_workspace_is_reused_without_create(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        create_calls_before = len([c for c in _client_calls(tmp_path) if c[:2] == ["workspace", "create"]])

        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert second.created is False
        assert second.workspace_id == first.workspace_id
        assert "reusing" in second.detail
        create_calls_after = len([c for c in _client_calls(tmp_path) if c[:2] == ["workspace", "create"]])
        assert create_calls_after == create_calls_before == 1

    def test_dead_pane_triggers_exactly_one_rebuild(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        _kill_pane(state, first.panes[0])

        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert second.created is True
        assert second.workspace_id != first.workspace_id
        assert "pane-1 process is dead" in second.detail
        # The dead workspace was closed, not orphaned.
        assert first.workspace_id not in _load_state(state)["workspaces"]
        # And the next ensure reuses the rebuilt workspace.
        third = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        assert third.created is False and third.workspace_id == second.workspace_id

    def test_missing_workspace_triggers_rebuild_without_close(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        payload = _load_state(state)
        del payload["workspaces"][first.workspace_id]  # the workspace vanished
        _write_state(state, payload)

        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert second.created is True
        close_calls = [c for c in _client_calls(tmp_path) if c[:2] == ["workspace", "close"]]
        assert close_calls == []  # nothing to close — the workspace is gone

    def test_lost_local_store_creates_a_fresh_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Documented limitation: without the store the id is unrecoverable
        (herdr metadata is write-only in the #315 surface), so a fresh
        workspace is created rather than an unverifiable reuse."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        (tmp_path / "sandboxes.json").unlink()  # the local store is lost

        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert second.created is True
        assert second.workspace_id != first.workspace_id
        # The old workspace still exists server-side, stamped for manual cleanup.
        assert first.token == second.token

    def test_ensure_adopts_unscoped_mapping_after_gateway_association_appears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#350: gaining a gateway association must reuse the existing
        workspace (migrated), not duplicate it under the new scope."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, client=client)  # unscoped
        record_gateway_association(config, "mybox", "k8s-prod")

        second = ensure_herdr_workspace("mybox", config, client=client)  # resolves k8s-prod

        assert second.created is False
        assert second.workspace_id == first.workspace_id
        assert second.gateway == "k8s-prod"
        create_calls = [c for c in _client_calls(tmp_path) if c[:2] == ["workspace", "create"]]
        assert len(create_calls) == 1  # no duplicate was created

    def test_unavailable_herdr_propagates_never_rebuilds(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A herdr outage must read as an error, not as a dead workspace."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        # Flip the fake into "server not running": every verb fails with the
        # server_not_running envelope.
        monkeypatch.setenv("FAKE_HERDR_MODE", "error")

        with pytest.raises(HerdrError) as excinfo:
            ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        assert excinfo.value.code == "server_not_running"
        create_calls = [c for c in _client_calls(tmp_path) if c[:2] == ["workspace", "create"]]
        assert len(create_calls) == 1  # no duplicate was created

    def test_unknown_pane_state_never_closes_or_creates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """#350: workspace_get succeeds but pane process-info fails with a
        non-pane_not_found error — the pane state is unknown, so the live
        workspace must be neither closed nor duplicated."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        monkeypatch.setenv("FAKE_HERDR_PANE_INFO_ERROR", "server_not_running")

        with pytest.raises(HerdrError) as excinfo:
            ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        assert excinfo.value.code == "server_not_running"

        calls = _client_calls(tmp_path)
        assert [c for c in calls if c[:2] == ["workspace", "close"]] == []
        assert len([c for c in calls if c[:2] == ["workspace", "create"]]) == 1
        # The workspace is untouched and the mapping still points at it.
        assert first.workspace_id in _load_state(state)["workspaces"]
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod").workspace_id == first.workspace_id

    def test_pane_not_found_still_reads_as_dead(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A pane herdr reports gone IS a dead cockpit: rebuild exactly once."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        first = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        payload = _load_state(state)
        payload["missing_panes"] = [first.panes[0]]  # listed, but herdr says gone
        _write_state(state, payload)

        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert second.created is True
        assert second.workspace_id != first.workspace_id
        assert "pane is gone" in second.detail

    def test_stamp_failure_is_best_effort_no_orphan_no_duplicate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#350: a metadata-stamp failure after create keeps the (recorded)
        workspace instead of orphaning it for the next ensure to duplicate."""
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setenv("FAKE_HERDR_METADATA_ERROR", "metadata_store_readonly")

        result = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert result.created is True
        assert "metadata stamp failed" in result.detail
        assert "metadata_store_readonly" in result.detail
        # The mapping is durable and the workspace is alive in herdr.
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod").workspace_id == result.workspace_id
        assert result.workspace_id in _load_state(state)["workspaces"]
        # ...and the next ensure reuses it: exactly one create, no close.
        second = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        assert second.created is False and second.workspace_id == result.workspace_id
        calls = _client_calls(tmp_path)
        assert len([c for c in calls if c[:2] == ["workspace", "create"]]) == 1
        assert [c for c in calls if c[:2] == ["workspace", "close"]] == []

    def test_record_failure_rolls_back_the_created_workspace(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#350: when the mapping cannot be persisted, the fresh workspace is
        closed again so nothing unrecorded lingers."""
        from sandboxctl.associations import AssociationStoreError

        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)

        def _boom(*args: object, **kwargs: object) -> None:
            raise AssociationStoreError("simulated damaged store")

        monkeypatch.setattr(herdr_workspace, "record_herdr_workspace", _boom)
        with pytest.raises(AssociationStoreError):
            ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        # The created workspace was rolled back (closed), not orphaned.
        assert _load_state(state)["workspaces"] == {}
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None

    def test_missing_binary_propagates(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        client = CliHerdrClient(binary="/nonexistent/herdr")
        with pytest.raises(HerdrError):
            ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

    def test_unrepresentable_identity_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        with pytest.raises(HerdrIdentityError):
            ensure_herdr_workspace("n" * 100, config, gateway="k8s-prod", client=client)


class TestReleaseHerdrWorkspace:
    """The delete/restart hook: close + clear, best-effort, never raises."""

    def test_release_closes_and_clears(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert release_herdr_workspace("mybox", config, gateway="k8s-prod", client=client) is True

        assert _load_state(state)["workspaces"] == {}
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None

    def test_release_without_mapping_is_a_noop(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        assert release_herdr_workspace("mybox", config, gateway="k8s-prod", client=client) is False

    def test_release_without_herdr_clears_the_mapping_and_never_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        # Herdr disappears entirely (uninstalled / not running): the close is
        # skipped, the mapping is still cleared, nothing raises.
        gone = CliHerdrClient(binary="/nonexistent/herdr")

        assert release_herdr_workspace("mybox", config, gateway="k8s-prod", client=gone) is False
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None

    def test_release_damaged_store_never_raises(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        (tmp_path / "sandboxes.json").write_text("{not json")
        assert release_herdr_workspace("mybox", config, gateway="k8s-prod") is False

    def test_release_resolves_scope_from_the_association(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        record_gateway_association(config, "mybox", "k8s-prod")
        ensure_herdr_workspace("mybox", config, client=client)  # scoped via association

        assert release_herdr_workspace("mybox", config, client=client) is True
        assert lookup_herdr_workspace(config, "mybox") is None

    def test_release_warns_when_close_fails_with_herdr_up(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#350: a close failure while herdr is up must be visible, not silent."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        class _CloseFails:
            def workspace_close(self, workspace: str) -> int:
                raise HerdrError("internal_error", "simulated close failure")

        warnings: list[str] = []
        released = release_herdr_workspace(
            "mybox", config, gateway="k8s-prod", client=_CloseFails(), warn=warnings.append
        )
        assert released is False
        assert len(warnings) == 1
        assert "internal_error" in warnings[0]
        assert "manually" in warnings[0]
        # The mapping is cleared regardless: a stale id must not block a rebuild.
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None

    def test_release_is_silent_when_herdr_is_down_or_workspace_gone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Absent herdr and already-gone workspaces are expected no-ops: no warning."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        mapping = lookup_herdr_workspace(config, "mybox", gateway="k8s-prod")

        class _Fails:
            def __init__(self, code: str) -> None:
                self._code = code

            def workspace_close(self, workspace: str) -> int:
                raise HerdrError(self._code, "simulated")

        for code in ("herdr_binary_missing", "server_not_running", "herdr_timeout", "workspace_not_found"):
            warnings: list[str] = []
            # Re-record the mapping each round (release clears it).
            record_herdr_workspace(
                config, "mybox", gateway="k8s-prod", workspace_id=mapping.workspace_id, token=mapping.token
            )
            release_herdr_workspace("mybox", config, gateway="k8s-prod", client=_Fails(code), warn=warnings.append)
            assert warnings == [], f"{code} should be a silent no-op"


class TestDescribeHerdrWorkspace:
    """Read-only status gathering for `sandboxctl herdr status`."""

    def test_describe_live_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        status = describe_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert status.mapping is not None and status.mapping.workspace_id == "ws-1"
        assert status.unavailable is None
        assert status.liveness is not None
        assert status.liveness.live is True
        assert status.liveness.exists is True
        assert [pane.pane for pane in status.liveness.panes] == ["pane-1"]

    def test_describe_dead_pane(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        result = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        _kill_pane(state, result.panes[0])

        status = describe_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert status.liveness is not None and status.liveness.live is False
        assert status.liveness.panes[0].alive is False

    def test_describe_without_mapping(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        status = describe_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        assert status.mapping is None
        assert status.liveness is None
        assert status.token is None  # computed lazily: nothing to stamp yet

    def test_describe_long_name_without_mapping_does_not_raise(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A name too long for a token must not fail a no-workspace status."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        status = describe_herdr_workspace("n" * 100, config, gateway="k8s-prod", client=client)
        assert status.mapping is None
        assert status.token is None

    def test_describe_server_not_running_is_unavailable_not_dead(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")

        status = describe_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert status.unavailable is not None
        assert "herdr --session sandboxctl server" in status.unavailable
        assert status.liveness is None

    def test_describe_unknown_pane_state_is_unavailable_not_dead(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """#350: a pane state that cannot be determined reads as 'could not
        verify', never as a dead workspace."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        monkeypatch.setenv("FAKE_HERDR_PANE_INFO_ERROR", "server_not_running")

        status = describe_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        assert status.unavailable is not None
        assert "server_not_running" in status.unavailable
        assert status.liveness is None


class TestHerdrCli:
    """`sandboxctl herdr status|close` behavior (fake-herdr, no binary)."""

    @pytest.fixture()
    def herdr_env(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[SandboxctlConfig, Path]:
        # The CLI's load_config() resolves its dir from XDG_CONFIG_HOME —
        # point it at the test's tmp dir so both halves share the store,
        # and configure the gateway in TOML: --gateway is validated against
        # the [gateways] section like every other gateway-key option.
        xdg = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
        config_dir = xdg / "sandboxctl"
        config_dir.mkdir(parents=True, exist_ok=True)
        (config_dir / "config.toml").write_text("[gateways.k8s-prod]\n")
        config = SandboxctlConfig(
            config_dir=config_dir,
            profiles_dir=config_dir / "profiles",
            gateways={"k8s-prod": GatewayEntry()},
        )
        client, state = _fake_herdr(tmp_path, monkeypatch)
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda *args, **kwargs: client)
        return config, state

    def test_status_live_workspace(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        config, _ = herdr_env
        client = herdr_workspace.default_herdr_client()
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 0
        assert "ws-1" in result.output
        assert "1/1 alive" in result.output
        assert herdr_identity_token("k8s-prod", "mybox") in result.output

    def test_status_no_workspace_recorded(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "k8s-prod"])
        assert result.exit_code == 1
        assert "none recorded" in result.output

    def test_status_long_name_without_workspace_does_not_raise(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        """A name too long for a token reads as 'none recorded', not an error."""
        result = runner.invoke(app, ["herdr", "status", "n" * 100, "--gateway", "k8s-prod"])
        assert result.exit_code == 1
        assert "none recorded" in result.output
        assert "Identity token" not in result.output

    def test_status_rejects_unknown_gateway(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        """A typo'd --gateway must fail loudly, not read as 'none recorded'."""
        result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "typo-gw"])
        assert result.exit_code == 1
        assert "not configured" in result.output
        assert "typo-gw" in result.output

    def test_close_rejects_unknown_gateway(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "typo-gw"])
        assert result.exit_code == 1
        assert "not configured" in result.output
        assert "typo-gw" in result.output

    def test_status_dead_pane_exits_nonzero(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        config, state = herdr_env
        client = herdr_workspace.default_herdr_client()
        result = ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        _kill_pane(state, result.panes[0])

        status_result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "k8s-prod"])

        assert status_result.exit_code == 1
        assert "dead" in status_result.output

    def test_status_herdr_not_running_is_actionable(
        self, herdr_env: tuple[SandboxctlConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config, _ = herdr_env
        client = herdr_workspace.default_herdr_client()
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")

        result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 1
        assert "herdr --session sandboxctl server" in result.output

    def test_close_closes_and_clears(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        config, state = herdr_env
        client = herdr_workspace.default_herdr_client()
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)

        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 0
        assert "Closed herdr workspace ws-1" in result.output
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None
        assert _load_state(state)["workspaces"] == {}

    def test_close_without_mapping_is_a_noop(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "k8s-prod"])
        assert result.exit_code == 0
        assert "No herdr workspace recorded" in result.output

    def test_close_already_gone_still_clears(self, herdr_env: tuple[SandboxctlConfig, Path]) -> None:
        config, state = herdr_env
        client = herdr_workspace.default_herdr_client()
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        payload = _load_state(state)
        payload["workspaces"] = {}  # the workspace vanished server-side
        _write_state(state, payload)

        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 0
        assert "already gone" in result.output
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is None

    def test_close_herdr_not_running_keeps_mapping_and_is_actionable(
        self, herdr_env: tuple[SandboxctlConfig, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config, _ = herdr_env
        client = herdr_workspace.default_herdr_client()
        ensure_herdr_workspace("mybox", config, gateway="k8s-prod", client=client)
        monkeypatch.setenv("FAKE_HERDR_MODE", "not_running")

        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 1
        assert "herdr --session sandboxctl server" in result.output
        # The mapping is kept so the close can be retried.
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is not None

    def test_status_uses_configured_binary_and_min_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`herdr status` builds its client from the [herdr] section through
        the real default_herdr_client factory: the configured binary is
        driven (no PATH discovery), and a below-floor herdr reports the same
        actionable upgrade error as the cockpit's (#317)."""
        xdg = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
        config_dir = xdg / "sandboxctl"
        config_dir.mkdir(parents=True)
        (config_dir / "config.toml").write_text(
            f"[gateways.k8s-prod]\n\n[herdr]\nbinary = {str(FAKE_HERDR)!r}\nmin_version = '1.0.0'\n"
        )
        config = SandboxctlConfig(
            config_dir=config_dir,
            profiles_dir=config_dir / "profiles",
            gateways={"k8s-prod": GatewayEntry()},
        )
        _fake_herdr(tmp_path, monkeypatch)  # reports version 0.9.5
        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t")

        result = runner.invoke(app, ["herdr", "status", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 1
        assert "Could not verify the workspace" in result.output
        assert "1.0.0" in result.output
        assert "https://herdr.dev/tui/docs/install/" in result.output
        # Every recorded invocation drove the configured binary, and the
        # availability gate (a `--version` read) ran before anything else.
        raw = _invocations(tmp_path)
        assert raw and all(call[0] == str(FAKE_HERDR) for call in raw)
        assert raw[0] == [str(FAKE_HERDR), "--version"]

    def test_close_uses_configured_binary_and_min_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`herdr close` gates on the same availability as the cockpit: the
        configured [herdr] binary/min_version apply, and a below-floor
        herdr keeps the mapping (retryable) instead of closing blind."""
        xdg = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
        config_dir = xdg / "sandboxctl"
        config_dir.mkdir(parents=True)
        (config_dir / "config.toml").write_text(
            f"[gateways.k8s-prod]\n\n[herdr]\nbinary = {str(FAKE_HERDR)!r}\nmin_version = '1.0.0'\n"
        )
        config = SandboxctlConfig(
            config_dir=config_dir,
            profiles_dir=config_dir / "profiles",
            gateways={"k8s-prod": GatewayEntry()},
        )
        _fake_herdr(tmp_path, monkeypatch)  # reports version 0.9.5
        record_herdr_workspace(config, "mybox", gateway="k8s-prod", workspace_id="ws-1", token="t")

        result = runner.invoke(app, ["herdr", "close", "mybox", "--gateway", "k8s-prod"])

        assert result.exit_code == 1
        assert "1.0.0" in result.output
        assert "https://herdr.dev/tui/docs/install/" in result.output
        # The mapping is kept so the close can be retried after an upgrade.
        assert lookup_herdr_workspace(config, "mybox", gateway="k8s-prod") is not None

    def test_close_after_gateway_association_added_migrates_and_clears(
        self, herdr_env: tuple[SandboxctlConfig, Path]
    ) -> None:
        """#350: an unscoped mapping gained a gateway association; close must
        find it (migrated), close it, and clear both forms."""
        config, state = herdr_env
        client = herdr_workspace.default_herdr_client()
        result = ensure_herdr_workspace("mybox", config, client=client)  # unscoped
        record_gateway_association(config, "mybox", "k8s-prod")

        close_result = runner.invoke(app, ["herdr", "close", "mybox"])  # scope from association

        assert close_result.exit_code == 0
        assert result.workspace_id in close_result.output
        assert _load_state(state)["workspaces"] == {}
        assert lookup_herdr_workspace(config, "mybox") is None
        entry = json.loads((config.config_dir / "sandboxes.json").read_text())["sandboxes"]["mybox"]
        assert "herdr_workspace" not in entry and "herdr_workspace:k8s-prod" not in entry


class TestLifecycleHooks:
    """delete closes/clears; restart invalidates; both no-op without herdr."""

    def _patch_client(self, monkeypatch: pytest.MonkeyPatch, client: CliHerdrClient) -> None:
        monkeypatch.setattr(herdr_workspace, "default_herdr_client", lambda *args, **kwargs: client)

    def test_delete_hook_closes_the_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        record_gateway_association(config, "mybox", "k8s-prod")
        ensure_herdr_workspace("mybox", config, client=client)
        self._patch_client(monkeypatch, client)

        from unittest.mock import patch

        with (
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.context.backup_claude_context", return_value=None),
            patch("sandboxctl.cli.load_config", return_value=config),
        ):
            result = runner.invoke(app, ["delete", "mybox"], input="y\n")

        assert result.exit_code == 0
        assert "Herdr cockpit workspace closed" in result.output
        assert _load_state(state)["workspaces"] == {}
        assert lookup_herdr_workspace(config, "mybox") is None

    def test_delete_hook_noops_without_herdr(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """No herdr binary at all: the delete still succeeds, mapping cleared."""
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        record_gateway_association(config, "mybox", "k8s-prod")
        ensure_herdr_workspace("mybox", config, client=client)
        self._patch_client(monkeypatch, CliHerdrClient(binary="/nonexistent/herdr"))

        from unittest.mock import patch

        with (
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.context.backup_claude_context", return_value=None),
            patch("sandboxctl.cli.load_config", return_value=config),
        ):
            result = runner.invoke(app, ["delete", "mybox"], input="y\n")

        assert result.exit_code == 0
        assert "Deleted sandbox: mybox" in result.output
        assert lookup_herdr_workspace(config, "mybox") is None

    def test_delete_without_any_mapping_never_touches_herdr(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        config = _config(tmp_path)

        def _forbidden(*args: object, **kwargs: object) -> CliHerdrClient:
            raise AssertionError("herdr must not be invoked when no mapping exists")

        monkeypatch.setattr(herdr_workspace, "default_herdr_client", _forbidden)

        from unittest.mock import patch

        with (
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.context.backup_claude_context", return_value=None),
            patch("sandboxctl.cli.load_config", return_value=config),
        ):
            result = runner.invoke(app, ["delete", "mybox"], input="y\n")

        assert result.exit_code == 0

    def test_restart_hook_invalidates_the_workspace(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, state = _fake_herdr(tmp_path, monkeypatch)
        record_gateway_association(config, "mybox", "k8s-prod")
        ensure_herdr_workspace("mybox", config, client=client)
        self._patch_client(monkeypatch, client)

        from unittest.mock import MagicMock, patch

        profile = MagicMock()
        profile.gateway = None
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.create.preflight_ssh_alias"),
            patch("sandboxctl.create.preflight_providers"),
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.create.create_sandbox"),
        ):
            result = runner.invoke(app, ["restart", "mybox"], input="y\n")

        assert result.exit_code == 0
        assert "Herdr cockpit workspace closed" in result.output
        # The stale workspace is gone and the mapping cleared: the next
        # `open --herdr` rebuilds instead of focusing dead panes.
        assert _load_state(state)["workspaces"] == {}
        assert lookup_herdr_workspace(config, "mybox") is None

    def test_restart_hook_noops_without_herdr(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        config = _config(tmp_path)
        client, _ = _fake_herdr(tmp_path, monkeypatch)
        record_gateway_association(config, "mybox", "k8s-prod")
        ensure_herdr_workspace("mybox", config, client=client)
        self._patch_client(monkeypatch, CliHerdrClient(binary="/nonexistent/herdr"))

        from unittest.mock import MagicMock, patch

        profile = MagicMock()
        profile.gateway = None
        with (
            patch("sandboxctl.cli.load_config", return_value=config),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.create.preflight_ssh_alias"),
            patch("sandboxctl.create.preflight_providers"),
            patch("sandboxctl.openshell.sandbox_delete"),
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.create.create_sandbox"),
        ):
            result = runner.invoke(app, ["restart", "mybox"], input="y\n")

        assert result.exit_code == 0
        # The sandbox operation never failed; the mapping was still cleared.
        assert lookup_herdr_workspace(config, "mybox") is None


class TestScopeResolution:
    """Gateway scoping follows the association store's key semantics."""

    def test_explicit_gateway_wins(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_gateway_association(config, "mybox", "recorded")
        assert herdr_workspace.resolve_herdr_scope(config, "mybox", "explicit") == "explicit"

    def test_recorded_association_is_used(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        record_gateway_association(config, "mybox", "k8s-prod")
        assert herdr_workspace.resolve_herdr_scope(config, "mybox") == "k8s-prod"

    def test_unscoped_falls_back_to_the_active_sentinel(self, tmp_path: Path) -> None:
        config = _config(tmp_path)
        assert herdr_workspace.resolve_herdr_scope(config, "mybox") == ACTIVE_GATEWAY_SCOPE

    def test_configured_gateway_keys_stay_distinct(self, tmp_path: Path) -> None:
        """End-to-end: two configured gateways, same sandbox name, distinct mappings."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            profiles_dir=tmp_path / "profiles",
            gateways={"gw-a": GatewayEntry(), "gw-b": GatewayEntry()},
        )
        record_herdr_workspace(
            config, "mybox", gateway="gw-a", workspace_id="ws-a", token=herdr_identity_token("gw-a", "mybox")
        )
        record_herdr_workspace(
            config, "mybox", gateway="gw-b", workspace_id="ws-b", token=herdr_identity_token("gw-b", "mybox")
        )
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-a").workspace_id == "ws-a"
        assert lookup_herdr_workspace(config, "mybox", gateway="gw-b").workspace_id == "ws-b"
