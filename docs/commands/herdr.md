# sandboxctl herdr

Inspect and manage a sandbox's Herdr cockpit workspace.

Herdr (https://herdr.dev/tui/) workspaces used as sandbox cockpits are
identified deterministically by `(gateway, sandbox name)`, so the same
sandbox name on two gateways never shares a workspace. `delete` and
`restart` close and forget the workspace automatically; these commands
exist for inspection and manual cleanup.

Requires the Herdr TUI (`herdr` >= 0.9.5) with its server running.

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
| `--gateway KEY` | Gateway key the workspace is scoped to (default: the sandbox's recorded gateway). |

## Status

Implemented.
