# sandboxctl open

Open an existing sandbox. By default this launches the coding agent selected
by the sandbox's profile (`agent` key — OpenCode unless the profile sets
`agent = "pi"`), resuming the most recent session in the sandbox's default
workspace.

## Usage

```
sandboxctl open NAME [--new] [--shell | --code-only | --claude-only | --pi-only | --code | --opencode-server]
```

## Arguments

| Name | Description | Required |
|------|-------------|----------|
| `NAME` | Sandbox name | Yes |

## Options

| Flag | Description |
|------|-------------|
| `--new` | Start a fresh agent session instead of resuming the most recent one |
| `--shell` | Open an interactive shell |
| `--code-only` | Open VS Code only |
| `--claude-only` | Open Claude Code (legacy, deprecated — prefer pi/OpenCode) |
| `--pi-only` | Open the pi coding agent |
| `--code` | Open VS Code and the profile's coding agent (OpenCode by default; pi for `agent = "pi"` profiles) |
| `--opencode-server` | Start the OpenCode server and set up an SSH port-forward |

## Session behavior

- **Default** (`sandboxctl open NAME`): the profile's coding agent resumes
  the most recent session in the sandbox's default workspace — OpenCode runs
  `opencode -c` unless the profile sets `agent = "pi"`, in which case pi
  runs. If there is no prior session (for example on a freshly created
  sandbox), a new session starts automatically. Claude Code mode behaves the
  same way (`claude --continue`, falling back to a fresh session), and so
  does pi mode (`pi --continue`, falling back to a fresh session).
- **`--code`** (`sandboxctl open NAME --code`): opens VS Code and then the
  profile's coding agent in the current terminal — OpenCode by default, pi
  for profiles with `agent = "pi"`. Explicit agent flags (`--pi-only`,
  `--claude-only`) override the profile default and launch only that agent;
  `--code-only` launches VS Code alone.
- **`--new`** (`sandboxctl open NAME --new`): a fresh session starts and the
  most recent session is left untouched for later resumption. With
  `--claude-only` or `--pi-only` this skips the resume attempt; with the other
  modes (`--shell`, `--code-only`, `--code`, `--opencode-server`) the flag has
  no effect.
- **Failure fallback**: if OpenCode (or Claude Code, or pi) cannot start, the
  command falls back to an interactive shell and prints the command to run
  manually inside the sandbox.

## Examples

```bash
# Resume where you left off (default)
sandboxctl open my-project

# Start a fresh session, leaving existing sessions untouched
sandboxctl open my-project --new

# Open an interactive shell instead
sandboxctl open my-project --shell

# Open the pi coding agent explicitly (the default for agent = "pi" profiles)
sandboxctl open my-project --pi-only
```

## See also

- `sandboxctl create` — creating a sandbox auto-opens it with the default
  behavior above
- [Egress troubleshooting](doctor.md) — `open` prints a warning when the
  sandbox's policy has drifted from its profile; run
  `sandboxctl policy sync NAME` to reconcile
- [SSH troubleshooting](../troubleshooting-ssh.md) — how the inbound SSH
  alias is resolved for VS Code Remote-SSH, the keepalive setup, and what to
  do when `open` warns that no alias resolved
