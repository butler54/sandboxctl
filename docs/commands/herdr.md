# sandboxctl herdr

Inspect and manage a sandbox's Herdr cockpit workspace.

Herdr (https://herdr.dev/tui/) workspaces used as sandbox cockpits are
identified deterministically by `(gateway, sandbox name)`, so the same
sandbox name on two gateways never shares a workspace. `delete` and
`restart` close and forget the workspace automatically; these commands
exist for inspection and manual cleanup.

Requires the Herdr TUI (`herdr` >= 0.9.5) with its server running.

## Sessions

All sandboxctl↔herdr traffic — the `open --herdr` cockpit, these commands,
and the `delete`/`restart` lifecycle hooks — runs on the dedicated named
session `sandboxctl` (socket under
`~/.config/herdr/sessions/sandboxctl/herdr.sock`), so a bare `herdr` (the
default session) **will not show** sandboxctl cockpits. View and drive
them with:

```
herdr --session sandboxctl
```

`sandboxctl open NAME --herdr` auto-starts that session's server when it
is down. With `[herdr] enabled = true` a plain `open NAME` (in an agent
mode) builds the cockpit too — the same resolution and precedence as the
`--herdr` flag apply (see the
[configuration reference](../configuration/index.md#herdr-cockpit)). With
`[herdr] attach_on_open = true` (the default), the open then attaches the
TUI to the session (`herdr --session sandboxctl attach`) in the current
terminal and exits with the TUI's exit status. The one exception is an
`open --herdr` invoked from *inside* a herdr pane (`HERDR_ENV=1`): the
pane split goes to the session that owns the current pane, not the
`sandboxctl` session, and no attach runs (the TUI is already up).

Non-TTY or CI contexts never build a cockpit (a note is printed and the
plain open proceeds), so these commands and the server are never spawned
there.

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
health before opening a cockpit.

## Configuration

The `[herdr]` section (see the
[configuration reference](../configuration/index.md#herdr-cockpit)) tunes
every sandboxctl↔herdr interaction, not just the cockpit: `binary` replaces
PATH discovery and `min_version` raises the version floor for `herdr
status` and `herdr close` as well — both commands gate on the same
availability check as the cockpit, so an absent or below-floor herdr fails
with the actionable install/upgrade message (and `close` keeps the mapping
so it can be retried). `right_ratio` and `attach_on_open` only affect the
cockpit build. `extra_panes` is a deferred future key — it is accepted by
the schema but ignored with a warning at config load.

## Status

Implemented.
