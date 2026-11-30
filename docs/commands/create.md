# sandboxctl create

Create a sandbox from a profile.

## Usage

```
sandboxctl create --profile NAME [OPTIONS]
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `--profile`, `-p` | Profile to use for sandbox creation | None (required) |
| `--name`, `-n` | Sandbox name (defaults to the profile name) | None |
| `--ephemeral` | Delete the sandbox on exit | False |
| `--no-editor` | Don't open the editor after creation | False |

## Coding agent

The coding agent configured for the sandbox is selected by the profile's
`agent` key — `"opencode"` (the default) or `"pi"` (EnMaaS-only). See
[Profiles: `agent`](../configuration/profiles.md#agent).

After creation the sandbox is auto-opened with that same agent (pass
`--no-editor` to skip): a pi profile's sandbox auto-opens pi, an opencode
profile's auto-opens OpenCode. `sandboxctl open` follows the profile's agent
the same way.
