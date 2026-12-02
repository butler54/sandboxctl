# sandboxctl doctor

Diagnose and recover sandbox issues.

## Usage

```
sandboxctl doctor NAME [OPTIONS]
```

## Arguments

| Name | Description | Required |
|------|-------------|----------|
| `NAME` | Sandbox name to diagnose. | Yes |

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `--fix` | Re-inject credentials and hot-reload drifted network policy. Filesystem-policy drift requires `sandboxctl restart`. | `False` |
| `--no-recover` | Skip auto-recovery, diagnose only. | `False` |
| `--all` | Check or fix every running sandbox. | `False` |

`doctor --fix` re-reads credentials from the host store and replaces existing
exports in the sandbox profile, so rotated credentials are refreshed without
recreating the sandbox.

The host checks include *Provider model drift*: for every custom provider
declared in both `config.toml` and the host OpenCode config, differing model
lists are flagged (the host OpenCode config wins at create time — see *Single
source for model lists* in the [configuration
reference](../configuration/index.md#custom-openai-compatible-providers)).
The check is informational and never fails; with no host OpenCode config it
passes silently.

For profiles with `agent = "pi"`, the profile readiness section also validates
the host pi configuration that `create` needs at staging time: a readable,
valid-JSON `~/.pi/agent/models.json` declaring, for at least one *enabled*
custom provider, a `providers.<id>` entry whose `apiKey` is exactly the
expected env-var reference (e.g. `${ENMAAS_KEY}`), an effective endpoint
matching the configured `base_url` (provider-level and model-level URLs,
including the path; trailing slashes are ignored), and which has usable model
definitions with a valid effective `api` and positive `contextWindow`/
`maxTokens`. Any enabled provider missing from the file, carrying a
mismatched `apiKey`, targeting another endpoint, or lacking usable models is
a warning as long as another enabled provider is valid; malformed model
definitions fail with a `pi-models-<id>` marker. A missing/broken file, no
enabled custom provider at all, or no valid provider entry is reported with a
`pi-*` marker instead of failing later during `sandboxctl create`. A custom
provider whose `api_key_env` collides with a built-in pi provider's variable
is reported as `pi-builtin-<id>`. Readiness follows the same staging plan as
`create`: borrowed/unowned credential references (including embedded
references in provider/model headers), command-based credential values, and
out-of-scope providers are excluded, a host `settings.json` `defaultProvider`
removed by provider scope (or a built-in name absent from `models.json`) is
replaced by a validated in-scope provider, a scoped OpenAI account keeps a
built-in `openai` default, and symlinked or unreadable optional files
(`advisor.json`, `APPEND_SYSTEM.md`) are rejected — so doctor does not report
ready when create would fail. A non-built-in `defaultProvider` that
`models.json` never declares is reported as `pi-settings`. `doctor` also logs
a warning for a pi profile that sets `[opencode.config]` — pi reads its own
staged `~/.pi/agent` configuration, so that fragment is silently ignored.

Config refresh is profile-association-aware: the profile is resolved exactly
like `open` does (association store first, sandbox-name-as-profile second).
When no profile resolves, the existing `OPENCODE_CONFIG_CONTENT` is left
untouched — a fragment-free patch would silently drop profile-level
`[opencode.config]` settings — and the fix reports failure with the command
to associate a profile (`sandboxctl policy sync <name> --profile <profile>`).

## Policy Drift

For a sandbox whose name matches a profile, doctor compares the running base
policy with the rendered profile policy. `doctor --fix` reloads network-only
drift. Filesystem or Landlock policy drift cannot be hot-reloaded and is
reported with the required restart command instead.

## Inbound SSH

For every checked sandbox, doctor probes the inbound SSH aliases
(`openshell-<name>` and the workspace-scoped `openshell-<name>.<workspace>`)
from the host and reports which alias resolved. `doctor --fix` re-syncs
`~/.config/openshell/ssh_config` from the gateway and re-ensures the
keepalive block. See [SSH troubleshooting](../troubleshooting-ssh.md) for the
full alias chain and manual fix steps.

## Remote MCP

For every checked sandbox, doctor reports a *Remote MCP* section covering
remote MCP servers (flat V1 `mcp` entries with `type = "remote"`) declared in
the sandbox's associated profile `[opencode.config]` fragment and/or in the
sandbox's live `OPENCODE_CONFIG_CONTENT`. It runs `opencode mcp list` inside
the sandbox and, for each declared server that is **not** connected, prints a
warning with the exact remediation:

```
  ! mybox: remote MCP server(s) not connected: atlassian
    Fix: sandboxctl mcp-auth mybox atlassian
```

The check is advisory: it never fails the doctor run (the OAuth handshake
needs an interactive browser, so there is no automated `--fix` — `--fix`
only repeats the `sandboxctl mcp-auth` command for each unconnected server).
Sandboxes with no remote MCP declarations pass with
`no remote MCP servers declared`, and no tokens are ever printed. See
[mcp-auth](mcp-auth.md) for the per-sandbox auth lifecycle.

## Egress diagnostics

For every running sandbox, doctor also runs a static egress correlation: it
resolves the sandbox's real (kernel-resolved, symlink-followed) executables
inside the sandbox and compares them against the binary allowlists in the
active base policy. Findings come in two forms:

- `! executable <path> (<name>) matches no allowlist in any network rule` —
  a **warning**: under the default-deny egress posture, every connection from
  that executable is denied. This is the check that surfaces a mismatch
  between the image's binary layout and the policy's allowlist paths.
- `i allowlist entry <path> in rule '<rule>' matches no executable found in
  this sandbox` — an **info** hint that the allowlist literal is stale
  (e.g. a layout from an older image generation). Glob entries ending in
  `/**` are never flagged, since they may legitimately cover paths doctor
  cannot enumerate.

If upstream exposes gateway logs (`openshell logs`), the tail is printed
verbatim under an `observed` label. Today upstream only logs
`DENIED staged connection` without destination or executable, and the log
subcommand may not exist at all — in that case doctor reports an
`upstream-limited` info note instead of fabricating deny entries, so the
observed-deny surface never invents data. The **static** findings above are
inference from policy correlation, not from observed traffic.

## Status

Implemented.
