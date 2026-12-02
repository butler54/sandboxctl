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
`agent` key — `"opencode"` (the default) or `"pi"` (requires at least one
enabled custom provider that is credential-matched and has usable models;
EnMaaS is the typical one). See
[Profiles: `agent`](../configuration/profiles.md#agent).

After creation the sandbox is auto-opened with that same agent (pass
`--no-editor` to skip): a pi profile's sandbox auto-opens pi, an opencode
profile's auto-opens OpenCode. `sandboxctl open` follows the recorded agent
identity the same way; an edited profile does not relabel an existing
sandbox.

pi provider credentials are provider- and endpoint-versioned
(`PI_<PROVIDER_ID>_<API_KEY_ENV>_<provider-hash>_<endpoint-hash>_API_KEY`)
rather than using `api_key_env` verbatim, so changing a provider's `base_url`
can never reuse the previous endpoint's key. Changing an endpoint or provider
identity on an existing sandbox requires recreation; see
[pi provider credentials](../configuration/credentials.md#pi-provider-credentials-endpoint-versioned).
OpenCode custom providers follow the same live rule: a provider id, `base_url`,
or `api_key_env` change requires recreation, while same-endpoint key rotation
does not. An OpenAI account's generated provider id (for example `work` →
`openai-work`) is reserved: a custom provider with the same id is rejected
before provisioning so its endpoint cannot silently shadow the account block.
Built-in gateway provider names (`github`, `google-vertex-ai`,
`vertex-claude`, `anthropic-direct`) and built-in profile ids/types (`github`,
`google-vertex-ai`, and the upstream `anthropic` type used by
`anthropic-direct`) are reserved the same way; a colliding custom provider is
rejected before any provider profile is written, but only when that provider is
in the active profile/agent scope. An out-of-scope provider is not registered,
so a pi-only reserved id does not block an OpenCode profile. pi's agent-scoped
spelling of such an id is distinct and remains valid.
A profile `[opencode.config]` override is validated before any
provider registration or credential injection. The `baseURL` and `apiKey` of a
managed provider (custom providers and generated OpenAI account blocks) are
owned by sandboxctl: a fragment may change non-identity settings such as model
metadata or limits, but any endpoint or credential-reference change is
rejected, as is a new provider block that aliases a managed endpoint or
credential. Recreate the sandbox if the identity must change.

## Preflight checks

Before provisioning anything, create validates the association store and the
local SSH alias. It also rejects OpenAI account names that normalize to the
same provider id or `OPENAI_API_KEY_<NAME>` variable (for example `work-us`
and `work_us`), so one account can never silently overwrite another. If an
existing unmarked `Host` block makes the sandbox's
alias ambiguous (for example a legacy `openshell-<name>.<workspace>` block
that could belong to another sandbox), create stops **before** creating the
sandbox and tells you to remove the block or add a
`# sandboxctl-managed-sandbox: <name>` ownership marker. This prevents a
partially configured sandbox that would conflict on retry.

If an ambiguity appears only after provisioning started (for example a
concurrent edit to `~/.config/openshell/ssh_config`), create finishes the
sandbox setup, warns that the SSH config was not updated, and skips auto-open.
Fix the SSH config, then run `sandboxctl open <name>`.
