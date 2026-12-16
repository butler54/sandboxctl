# sandboxctl herdr

Inspect and manage a sandbox's Herdr workspace.

Herdr (https://herdr.dev/tui/) workspaces used by sandboxctl (the default
single-pane layout and the cockpit layout) are
identified deterministically by `(gateway, sandbox name)`, so the same
sandbox name on two gateways never shares a workspace. `delete` and
`restart` close and forget the workspace automatically; these commands
exist for inspection and manual cleanup.

Requires the Herdr TUI (`herdr` >= 0.9.5) with its server running. For
installing and validating the right herdr product, an end-to-end walkthrough,
and the known limitations, see the
[Herdr guide](../herdr.md).

## Sessions

All sandboxctl↔herdr traffic — these commands, the `open --herdr` workspace,
and the `delete`/`restart` lifecycle hooks — runs on the dedicated named
session `sandboxctl` (socket under
`~/.config/herdr/sessions/sandboxctl/herdr.sock`), so a bare `herdr` (the
default session) never shows a sandboxctl workspace. Prefix every
workspace-state command
with it:

```bash
herdr --session sandboxctl              # bare TUI: launch or attach
herdr --session sandboxctl agent list   # and every other herdr verb
```

`open --herdr` starts that session's server when it is down (the bare
foreground verb `herdr --session sandboxctl server`, spawned detached) and,
with `[herdr] attach_on_open = true` (the default), attaches the TUI and
exits with its status. Non-TTY or CI contexts never build a workspace, so
these commands and the server are never spawned there. An in-pane open
runs the agent in the current herdr pane and records no mapping — see
[Sessions, attach, and in-pane opens](../herdr.md#sessions-attach-and-in-pane-opens).

## status

Show a sandbox's workspace: id, existence, pane liveness, and the identity
metadata stamped server-side.

```
sandboxctl herdr status NAME [--gateway KEY]
```

Exits non-zero when no workspace is recorded, when herdr is unavailable,
or when the workspace is missing or has dead panes.

## close

Close the sandbox's workspace and forget the local mapping.

```
sandboxctl herdr close NAME [--gateway KEY]
```

A no-op when no workspace is recorded. When herdr is unavailable the
mapping is kept so the close can be retried.

## Arguments

| Name | Description | Required |
|------|-------------|----------|
| `NAME` | Sandbox name. | Yes |

## Options

| Option | Description |
|--------|-------------|
| `--gateway KEY` | Gateway key the workspace is scoped to (default: the sandbox's recorded gateway). Must be a configured `[gateways]` key. |

## Identity and limitations

Workspaces are stamped server-side with an identity token
(`sandbox=<gateway>/<name>`, values ≤80 chars, `[A-Za-z0-9_-]` per part) and
mapped in sandboxctl's association store, gateway-scoped. Two caveats:

- If sandboxctl's local store is lost, the previous workspace id cannot be
  recovered (the herdr CLI surface sandboxctl uses can write metadata but
  not query it back), so a fresh workspace is created; the old one's
  stamped token still identifies it for manual cleanup.
- Token parts are sanitized, so sandbox names differing only in
  sanitized-away characters (`my.box` vs `my-box`) share one token. The
  local mappings stay distinct, but the server-side stamp cannot tell the
  two apart.

## Diagnostics

`sandboxctl doctor` includes a host-level *Herdr* section (binary
presence, version floor, server state, install channel) that is advisory
and never changes the doctor exit status; `sandboxctl doctor --herdr`
adds the per-pane agent detection summary and agent-manifest parity
described in [doctor](doctor.md#herdr). Use them to check detection
health before opening a herdr workspace.

## Configuration

The `[herdr]` section tunes every sandboxctl↔herdr interaction, not just
the cockpit: `binary` replaces PATH discovery and `min_version` raises the
version floor for `herdr status` and `herdr close` as well (once a
workspace is recorded) — both commands gate on the same availability check
as the workspace build, so an absent or below-floor herdr fails with the
actionable install/upgrade message, and `close` still keeps the mapping so
it can be retried. `right_ratio` and `attach_on_open` only affect the
workspace build (`right_ratio` only in the cockpit layout). `extra_panes`
is a deferred future key — it is accepted by
the schema but ignored with a warning at config load (when implemented it
folds into `layout`). Full reference:
[configuration](../configuration/index.md#herdr-cockpit); the
mechanics and install discipline are in the
[Herdr guide](../herdr.md#configuration).

## Live smoke tests

The default test suite never needs herdr: every herdr response comes from
the doc-derived fixtures in `tests/data/herdr/` (see that directory's
README), and `tests/test_herdr_fixtures.py` parses each fixture through
the client's real parsers — so a schema-shape drift in herdr fails a test
instead of a user session.

Live validation against a real herdr is opt-in via the `herdr_live` pytest
marker, gated by environment variables:

| Variable | Meaning |
|----------|---------|
| `SANDBOXCTL_HERDR_LIVE=1` | Opt in to the live smoke tests. Without it they are collected and skipped — the default suite has zero herdr dependency. |
| `SANDBOXCTL_HERDR_LIVE_SANDBOX` | Name of the *running* sandbox the cockpit is built against (e.g. `pitest`). |

Prerequisites: a real `herdr` >= 0.9.5 on `PATH` (or configured via
`[herdr] binary`), and the named sandbox healthy. A missing prerequisite
skips its test with the reason; it never fails the default suite.

Manual run:

```
SANDBOXCTL_HERDR_LIVE=1 SANDBOXCTL_HERDR_LIVE_SANDBOX=pitest \
    uv run pytest -m herdr_live -v
```

The smoke runs entirely on the isolated named session `sandboxctl-test`
(never your own sessions and never the production `sandboxctl` session)
and against a **throwaway copy** of your sandboxctl config: the workspace
mapping the cockpit build records and releases lives in the copy, so the
real `~/.config/sandboxctl` is only ever read — the smoke is safe to run
while a real cockpit is in use. It starts that session's server (`herdr
--session sandboxctl-test server`, readiness re-read as data),
verifies `server agent-manifests` covers every agent in
`SUPPORTED_AGENTS`, then builds both layouts against the configured
sandbox with `attach_on_open = false` and the interactive gates forced
open — directly through the builders (`open_herdr_cockpit` for the 2-pane
cockpit, `open_herdr_pane` for the default single-pane workspace), never
via `sandboxctl open`, which is inert without a TTY. Each build asserts
its pane count (two for the cockpit, exactly one for the single-pane
workspace) and that `agent list` reports the sandbox's recorded agent
kind (`agent`; the `agent_status` field is coarse activity state, not a
completion signal),
then tears everything down: the workspace is closed (and verified gone),
the session's server is stopped — via `server stop` when the installed
herdr carries the verb (0.9.5 always does), otherwise by terminating the pid
the readiness payload reports (a defensive fallback for builds that lack the
verb), and only when its socket belongs to the `sandboxctl-test`
session; only an observed stop (or the verb, or an already-stopped
server) counts, an unreadable or never-stopping server fails the smoke.
Nothing is left behind.

## Status

Implemented.
