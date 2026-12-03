# Command Reference

Complete reference for all sandboxctl commands.

## Sandbox Lifecycle

| Command | Description | Status |
|---------|-------------|--------|
| [create](create.md) | Create a sandbox from a profile | Implemented |
| [open](open.md) | Open a sandbox (coding agent, VS Code, or shell) | Implemented |
| [delete](delete.md) | Delete a sandbox | Implemented |
| [restart](restart.md) | Restart a sandbox (interactive confirm; `--yes` for scripts) | Implemented |

## Inspection

| Command | Description | Status |
|---------|-------------|--------|
| [list](list.md) | List profiles and running sandboxes | Implemented |
| [status](status.md) | Show gateway and sandbox status | Implemented |
| [validate](validate.md) | Run validation tests inside a sandbox | Implemented |
| [doctor](doctor.md) | Diagnose and recover sandbox issues | Implemented |
| [mcp-auth](mcp-auth.md) | Complete remote MCP server OAuth inside a sandbox | Implemented |
| [policy](policy.md) | Show and reconcile sandbox policy drift | Implemented |
| [herdr](herdr.md) | Inspect and manage a sandbox's Herdr cockpit workspace | Implemented |

## Setup

| Command | Description | Status |
|---------|-------------|--------|
| [init](init.md) | Create a new profile skeleton | Implemented |
| [setup](setup.md) | Initial setup, credential configuration, and provider adoption | Implemented |
| [upgrade](upgrade.md) | Upgrade OpenShell to latest version | Implemented |
| [config](config.md) | Manage sandboxctl configuration | Implemented |
