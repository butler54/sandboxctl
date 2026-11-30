# sandboxctl create

Create a sandbox from a profile.

## Usage

```
sandboxctl create NAME [OPTIONS]
```

## Arguments

| Name | Description | Required |
|------|-------------|----------|
| `NAME` | Sandbox name | Yes |

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `--profile` | Profile to use for sandbox creation | None |

## Coding agent

The coding agent configured for the sandbox (and auto-opened after creation)
is selected by the profile's `agent` key — `"opencode"` (the default) or
`"pi"` (EnMaaS-only). See [Profiles: `agent`](../configuration/profiles.md#agent).

## Status

Planned -- not yet available.

This command is planned for a future release.
