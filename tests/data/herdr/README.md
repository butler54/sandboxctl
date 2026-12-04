# Herdr test fixtures (doc-derived)

All files in this directory are **doc-derived fixtures**, not captures from
a live binary: they are derived from the shapes captured in
[butler54/sandboxctl#313](https://github.com/butler54/sandboxctl/issues/313)
(`herdr status server --json` output, the stderr JSON error envelope, and
the documented envelope/payload-free split between layout and pane verbs)
plus the Herdr TUI docs. They exist so the default `uv run pytest` never
needs the `herdr` binary installed.

The #360 tagged-response fixtures (`workspace-create/get`, `pane-*`,
`agent-get/explain`) are derived from the herdr v0.9.5 **source**
(`src/api/schema/*.rs`, `src/app/api/*.rs`) because the test server was
down during capture; the opt-in live smoke is the final confirmation.

Deliberately include unknown/extra fields (`pid`, `hint`, `retryable`, ...)
so the client's "tolerate schema growth, require only consumed fields"
contract is exercised on every read.

herdr 0.9.5 accepts `--json` only on `status server`,
`server agent-manifests`, and `agent explain` (whose default output is
human-readable text). Every other verb prints its JSON envelope by default
and rejects the flag (exit 2, `unknown option: --json`). The fake mirrors
that surface so the fixture catches a re-introduced flag (#360).

| Fixture | Shape |
| --- | --- |
| `status-server-running.json` | `status server --json` with the server up |
| `status-server-not-running.json` | `status server --json` on a cold machine (exit 0) |
| `status-server-binary-stale.json` | tolerated `server_binary_stale` state |
| `error-server-not-running.json` | stderr JSON error envelope (exit 1) |
| `workspace-create.json` | 0.9.5-source `workspace create` envelope (`result.workspace_created` + `root_pane`, #360) |
| `pane-split.json` | 0.9.5-source `pane split` envelope (`result.pane_info`, #360) |
| `workspace-get.json` | 0.9.5-source `workspace get` envelope (`result.workspace_info`, #360) |
| `pane-list.json` | 0.9.5-source `pane list --workspace` envelope (`result.pane_list`, #360) |
| `pane-current.json` | 0.9.5-source `pane current` envelope (`result.pane_current`, #360) |
| `pane-process-info.json` | 0.9.5-source `pane process-info --pane <id>` envelope (`result.process_info.foreground_processes`, #360) |
| `pane-process-info-dead.json` | dead pane: `result.process_info` with no `foreground_processes` (#360) |
| `error-workspace-not-found.json` | stderr envelope for a missing workspace (#315) |
| `error-pane-not-found.json` | stderr envelope for a missing pane (#315) |
| `agent-list.json` | live 0.9.5 `agent list` envelope (`result.agents[]` with `agent`/`agent_status`/`pane_id`, #356) |
| `agent-get.json` | 0.9.5-source `agent get` envelope (`result.agent` with `agent`/`agent_status`/`pane_id`, #360) |
| `agent-explain.json` | 0.9.5-source `agent explain --json` explain object (no envelope, #360) |
| `agent-manifests.json` | the server's detection-manifest kinds (#316) |
| `error-agent-not-found.json` | stderr envelope for a pane with no detected agent (#316) |

`fake-herdr` is a script that emits these fixtures and records its
invocations; see its docstring. Setting `FAKE_HERDR_STATE` to a JSON file
switches the #315 lifecycle verbs (`workspace create/get/close/
report-metadata`, `pane process-info`) to a stateful simulation backed by
that file, so lifecycle tests can create, kill, and drop workspaces by
editing the state. The #314 cockpit verbs (bare `server`, `pane split`,
`pane run`, `workspace focus`, and `status server` after a start) join the
stateful simulation on the same file. `attach` (#317) is payload-free and
stateless — it exits 0, or `FAKE_HERDR_ATTACH_EXIT` when set, so tests can
assert that `open` propagates the attached TUI's exit status. The #316
agent verbs (`agent list/get/explain`, `server agent-manifests`) join the
stateful simulation too: seed `agents` / `agent_manifests` in the state
file to script detections and manifest parity. `server stop` (#319)
joins the stateful simulation as well (`FAKE_HERDR_SERVER_STOP_MISSING=1`
simulates a herdr without the verb, for the live-teardown fallback).
Live validation against a real herdr is opt-in via #319 and must use a
named session (`herdr --session <name>`) for isolation.

**Shape guard (#319).** `tests/test_herdr_fixtures.py` parses every
fixture here through the client's real parsers (`CliHerdrClient` and its
consumers), so an edit that drifts a fixture's shape — or a herdr schema
change once fixtures are recaptured from a live binary — fails that test
instead of a user session. It also pins the live `agent list` shape
(`result.agents[]` keyed `agent`/`agent_status`/`pane_id`) with the older
`kind`/`state`/`pane` and `id` tolerances, and checks this script's
emissions still parse (script ↔ fixture parity). The opt-in live smoke
itself lives in `tests/test_herdr_live.py` behind
`SANDBOXCTL_HERDR_LIVE=1` (see docs/commands/herdr.md#live-smoke-tests).
