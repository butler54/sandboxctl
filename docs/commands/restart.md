# sandboxctl restart

Restart a sandbox.

Deletes the sandbox and recreates it from its profile. Uncommitted work
inside the sandbox is destroyed; the profile, policy, and staged
configuration are re-applied from scratch.

Prompts for confirmation before deleting unless `--yes` is given.

## Usage

```
sandboxctl restart NAME [--no-editor] [--yes]
```

## Arguments

| Name | Description | Required |
|------|-------------|--------|
| `NAME` | Sandbox name (must match a profile). | Yes |

## Options

| Option | Description | Default |
|--------|-------------|---------|
| `--no-editor` | Don't open the editor after recreation. | `False` |
| `--yes, -y` | Skip the confirmation prompt (for scripts and CI). | `False` |

## Confirmation

By default `restart` asks interactively before destroying the sandbox:

```
This will destroy sandbox 'NAME' and all uncommitted work. Continue? [y/N]
```

Declining aborts without touching the sandbox. Pass `--yes` (or `-y`) to
skip the prompt — the same convention `delete`, `policy sync`, and
`policy apply` use — so restarts can be scripted or run from CI:

```
sandboxctl restart my-sandbox --yes
```

## Status

Implemented.
