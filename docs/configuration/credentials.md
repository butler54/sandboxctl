# Credentials

sandboxctl stores Git provider tokens (GitHub, GitLab) using a platform-native
credential backend. The backend is auto-detected at runtime based on your
operating system and available tooling.

## Backend Detection

sandboxctl selects a credential backend using the following logic:

1. **macOS** -- If `sys.platform == "darwin"` and the `security` CLI is available,
   use the macOS Keychain.
2. **Linux** -- If `sys.platform == "linux"` and the `secret-tool` CLI is
   available, use libsecret via `secret-tool`.
3. **Fallback** -- If neither platform-native backend is available, fall back to
   environment variables.

| Platform | Backend | Requirement | Persistence |
|---|---|---|---|
| macOS | macOS Keychain | `security` CLI (ships with macOS) | Yes |
| Linux | secret-tool (libsecret) | `secret-tool` package installed | Yes |
| Any | environment variables | None | No (read-only) |

!!! warning
    The environment variable backend **cannot persist** credentials. Calling
    `store()` on it raises a `RuntimeError`. You must set the environment
    variables in your shell profile manually.

## Storing Credentials

### GitHub Fine-Grained PAT Pair (Read + Write)

GitHub credentials use a **pair of fine-grained personal access tokens**
(#391). The pair replaces the single account-wide classic PAT
(`sandboxctl-github-token`, deprecated — see the migration note below):

| | Read PAT | Write PAT |
|---|---|---|
| Type | Fine-grained (`github_pat_` prefix) | Fine-grained (`github_pat_` prefix) |
| Repository access | All repositories | Only select repositories, covering every merge-mode profile's `[repos]` |
| Permissions | Contents:Read, Issues:Read-write, Pull requests:Read-write, Metadata:Read | Contents:Read-write, Issues:Read-write, Pull requests:Read-write, Workflows:Read-write, Metadata:Read |
| Role | Ambient `GH_TOKEN`: `gh`, fetch, issues/PRs everywhere | Push + `gh pr merge` on explicit repos |

Fine-grained PATs structurally cannot create repositories or touch account
settings — those restrictions come from the GitHub permission model itself.

`sandboxctl setup` provisions both tokens with a guided flow: it prints the
exact creation recipe (settings URL, repository-access choice, the permission
matrix above, a recommended 90-day expiry), prompts for each token, validates
it **fail-closed**, and only then stores it. Classic PATs are rejected with
an actionable message (classic PATs cannot be scoped). Skipping is allowed —
`doctor` guides you later.

**Create each PAT at:**

```
https://github.com/settings/personal-access-tokens/new
```

* **Read PAT** — Repository access: *All repositories*; Permissions:
  Contents: **Read**, Issues: **Read and write**, Pull requests: **Read and
  write**, Metadata: **Read** (automatically granted).
* **Write PAT** — Repository access: *Only select repositories*, covering
  every repo listed in every merge-mode profile's `[repos]`; Permissions:
  Contents: **Read and write**, Issues: **Read and write**, Pull requests:
  **Read and write**, Workflows: **Read and write**, Metadata: **Read**.

**Keychain services** (configurable in `[keychain]`, see below):

| Service | Default |
|---|---|
| Read PAT | `sandboxctl-github-read-pat` |
| Write PAT | `sandboxctl-github-write-pat` |
| Legacy classic PAT (deprecated) | `sandboxctl-github-token` |

**macOS (Keychain):**

```bash
security add-generic-password \
  -s sandboxctl-github-read-pat \
  -a "$USER" \
  -w "github_pat_your_token_here"
```

**Linux (secret-tool):**

```bash
echo -n "github_pat_your_token_here" | secret-tool store \
  --label "sandboxctl-github-read-pat/$USER" \
  service sandboxctl-github-read-pat \
  account "$USER"
```

**Environment variable fallback:**

```bash
export SANDBOXCTL_GITHUB_READ_PAT="github_pat_your_token_here"
export SANDBOXCTL_GITHUB_WRITE_PAT="github_pat_your_token_here"
```

**Expiry metadata.** At provision time, `setup` also asks for the expiry you
configured on GitHub and records it host-side in
`~/.config/sandboxctl/credentials-meta.json` (`{service: expires_at}`).
`doctor` warns when a token is within 14 days of its recorded expiry and
reports an expired token as an error. Provisioning with the recommended
90-day expiry keeps the rotation cadence comfortable.

**Profile mode.** A profile's `[credentials] github` selects what it needs:

| Value | Meaning |
|---|---|
| `true` (legacy, same as `"read"`) | requires the Read PAT |
| `false` | no GitHub credential for this profile |
| `"read"` | requires the Read PAT |
| `"merge"` | requires the Read **and** Write PATs; the Write PAT's coverage must include every repo in the profile's `[repos]` |
| `"off"` | same as `false` — no GitHub credential for this profile |

```toml
# profile.toml
[credentials]
github = "merge"  # or "read" / "off" / true / false
```


Validation is fail-closed in both `setup` and `doctor`:

* Both PAT slots must be fine-grained (`github_pat_` prefix, and an empty
  `x-oauth-scopes` response header on `GET /user` — classic PATs set it).
* The Write PAT must see every repo in every merge-mode profile's
  `[repos]` (`GET /repos/{repo}` → 200 **and** `permissions.push == true`);
  this is the required coverage both `setup` and `doctor` enforce (per the
  mode table, only `"merge"` profiles require the Write PAT). Missing or
  insufficient coverage fails with the offending repos listed; repos the
  token cannot see at all (403/404 — typically an org personal-access-token
  policy) are reported distinctly.
* When a merge-mode profile is in scope, `doctor` additionally warns when
  the Write PAT grants push on repos *outside* every profile's `[repos]`
  (excess coverage).

> **Migration note:** the legacy account-wide classic PAT
> (`sandboxctl-github-token`) still works as a fallback — `setup` pushes it
> into the provider credential and `doctor --fix` injects it when no Read PAT
> is stored — but it is deprecated: it is account-wide read/write, and
> nothing validates what it can do. When it is present without a Read PAT,
> `doctor` prints a deprecation notice pointing here. Provision the PAT pair
> with `sandboxctl setup`, but **keep the legacy entry for now**: the
> create-time wiring still consumes it — `sandboxctl create` plans the
> GitHub provider credential from `sandboxctl-github-token`, so removing it
> early skips create-time provider registration. It can be removed once the
> create-time wiring follow-up reads the Read PAT instead.

> **Breaking change — Python API (#397 review):** the exported Pydantic field
> `CredentialConfig.github` now holds the credential mode
> (`"read"` / `"merge"` / `"off"`) instead of a boolean. The legacy boolean
> forms still parse from profile files (`true`/`"true"` → `"read"`,
> `false`/`"false"` → `"off"`), but code reading the field programmatically
> must not use truthiness — the mode string `"off"` is truthy. Use the new
> boolean property `CredentialConfig.github_enabled` for the previous
> semantics.
> The removed `sandboxctl.scoped_tokens` helpers (`resolve_token_strategy`,
> `GitHubTokenManager.validate_repos`, `GitHubTokenManager.get_authenticated_user`)
> remain importable for one release cycle as deprecated aliases that emit a
> `DeprecationWarning` and raise `NotImplementedError` — migrate to
> `validate_read_token(token)` / `validate_write_token(token, repos)`.

### GitLab Token

Store a GitLab personal access token:

**macOS (Keychain):**

```bash
security add-generic-password \
  -s sandboxctl-gitlab-token \
  -a default \
  -w "glpat-your_token_here"
```

**Linux (secret-tool):**

```bash
echo -n "glpat-your_token_here" | secret-tool store \
  --label "sandboxctl-gitlab-token/default" \
  service sandboxctl-gitlab-token \
  account default
```

**Environment variable fallback:**

```bash
export SANDBOXCTL_GITLAB_TOKEN="glpat-your_token_here"
```

### Private GitLab Instances

For private GitLab servers, store a server-specific credential using the service
name pattern `sandboxctl-gitlab-{server}`, where dots in the hostname are
replaced with hyphens:

```bash
# For gitlab.internal.example.com
export SANDBOXCTL_GITLAB_GITLAB_INTERNAL_EXAMPLE_COM="glpat-your_token_here"
```

If no server-specific credential is found, sandboxctl falls back to the generic
`sandboxctl-gitlab-token` credential.

### OpenAI Keys (opencode)

opencode can use one or more named OpenAI accounts. List the account names in
the `[opencode]` section of `config.toml`, and store each account's key in the
keychain under the service name `sandboxctl-openai-{name}`:

```toml
# ~/.config/sandboxctl/config.toml
[opencode]
openai_accounts = ["work", "personal"]
```

```bash
# Store each account's key (keychain service = sandboxctl-openai-<name>)
export SANDBOXCTL_OPENAI_WORK="sk-..."
export SANDBOXCTL_OPENAI_PERSONAL="sk-..."
```

At sandbox creation each account is injected as an `OPENAI_API_KEY_<NAME>` env
var (the first account also sets `OPENAI_API_KEY`) and generated as a selectable
OpenCode provider `openai-<name>`. Account names must remain distinct after
normalization: the provider id lowercases the name and maps non-alphanumerics
to `-`, while the env suffix uppercases it and maps non-alphanumerics to `_`.
Names such as `work-us` and `work_us` therefore collide and are rejected
before provisioning instead of silently overwriting each other. An account id
is also reserved against `[opencode.custom_providers]`: account `work`
generates `openai-work`, so a custom provider with that id is rejected before
provisioning (the custom endpoint would otherwise silently replace the
account's provider block while its key stayed in the account variable). Without
an explicit model list, it retains the legacy GPT-5.6 curated list. To expose
models available to a specific account, maintain the account's list in
`[opencode.openai_models]`; sandboxctl does not call the OpenAI API or assume
account entitlements. The OpenCode model catalog supplies metadata for the
listed IDs.

```toml
[opencode]
openai_accounts = ["work"]

[opencode.openai_models]
work = ["gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna", "gpt-6-astra"]
```

Accounts without a stored key are skipped. `openai_accounts` remains the
supported way to wire named OpenAI accounts explicitly; the staged host
OpenCode config is authoritative for agent/model selection (#203 item 4).

### Custom Provider Keys (opencode)

Each `[opencode.custom_providers.<id>]` entry reads its API key from the
credential store (default service `sandboxctl-<id>-api-key`) and stages it as
the provider's `api_key_env` (default `<ID>_API_KEY`). Model lists and
per-model metadata come from the host OpenCode config when it declares the
provider — see *Single source for model lists* in the
[configuration reference](index.md#custom-openai-compatible-providers);
`config.toml` only supplies a fallback model list.

OpenShell profile ids are lowercase kebab-case (`a-z`, `0-9`, `-`), while a
configured id may contain `_` or `.`. sandboxctl derives the gateway provider
name and profile id from the configured id, rewriting it to kebab-case and
appending a short digest when the exact spelling changes. `my_llm` therefore
becomes a valid id such as `my-llm-<digest>` and remains distinct from a
provider literally named `my-llm`; the original id is still used for
credentials, attachment records, and profile scope. Agent-scoped (pi) provider
names also carry a naming-scheme version so a provider pinned by an older
sandboxctl can coexist with the current identity.

Built-in gateway provider names and profile ids/types — `github`,
`google-vertex-ai`, `vertex-claude`, `anthropic-direct`, and the upstream
`anthropic` profile type used by `anthropic-direct` — are reserved for the
managed GitHub/Vertex/Anthropic integrations. A custom provider whose generated
name matches one is rejected before create writes a provider profile, so it
cannot replace the built-in endpoint, profile, credential, or provider type.
Only providers in the active profile/agent plan are validated: an out-of-scope
provider is never registered, so a pi-only provider does not block an unrelated
OpenCode profile. `sandboxctl setup` has no profile context and registers the
canonical (OpenCode) id, so it skips a reserved custom registration with a
warning instead of aborting the whole setup; create still rejects that provider
when an OpenCode profile actually enables it. pi's agent-scoped spelling (for
example `github-pi-v3-<digest>`) is distinct from the built-in identity and
remains valid.

OpenShell 0.1.7 limits a provider type to 64 characters. Since the same
generated value is used as the provider name, type, profile id, and composed
policy rule, sandboxctl bounds every one of them to that limit. When the
readable portion is too long it is truncated and the identity-bearing digest
suffix is kept, so distinct providers and agents still get distinct names.
Short ids are unaffected.

> **Migration note:** the `matilda = true` shorthand was removed (the service
> is no longer free). Declare any OpenAI-compatible provider under
> `[opencode.custom_providers.<id>]` instead.

### pi Provider Credentials (endpoint-versioned)

For `agent = "pi"` sandboxes, the generated `~/.pi/agent/models.json` does not
reference the configured `api_key_env` verbatim. sandboxctl derives a
provider- and endpoint-specific name instead:

```
PI_<PROVIDER_ID>_<API_KEY_ENV>_<provider-hash>_<endpoint-hash>_API_KEY
```

`<PROVIDER_ID>` is the canonical id from
`[opencode.custom_providers.<id>]`; its exact spelling is also digested so two
ids that sanitize to the same token still cannot share a variable.
`<API_KEY_ENV>` is the full configured `api_key_env`, so `SHARED_KEY` and
`SHARED_API_KEY` remain distinct identities. Endpoint normalization lowercases
the scheme and host, drops a redundant `:443`, and strips a trailing path
slash; the path and query remain part of the identity. The same provider and
endpoint always yield the same name, and changing either always yields a
different one.

Derived-name uniqueness is enforced across **all configured** providers,
including ones disabled for the current profile, because a later profile switch
can bring a disabled provider into scope.

**Running sandboxes require recreation for endpoint or provider-identity
changes.** OpenShell attaches a sandbox's providers and derives their egress
rules at creation time. A live `doctor --fix` / re-push can update the files
and rotate the secret behind an existing variable, but it cannot rename the
attached provider's credential or retarget its egress rule. sandboxctl
therefore refuses an endpoint change, a credential-reference change, or a
provider add/remove on a running sandbox with explicit "recreate the sandbox"
guidance, before publishing any config. Same-endpoint key rotation keeps the
provider id, endpoint, and variable name, so it still applies live.

**A provider attached to any sandbox is never deleted or replaced (#357).**
Provider reconciliation checks attachment before touching a gateway provider:
only unattached, unpinned providers are delete/recreate candidates. A pinned
provider takes one of two non-destructive paths instead:

- **Adoption (identity matches).** A provider created before the versioned
  identity-label scheme has no `sandboxctl-provider-identity` label, so
  label-based verification alone would fail closed. At create time — and via
  `sandboxctl setup --adopt-providers` — sandboxctl verifies the provider's
  *live* identity instead: the provider type, credential/config references
  from the gateway's provider read API, and the endpoints of the gateway's
  live provider profile compared against the desired plan. When everything
  matches, the provider is reused in place (nothing is deleted) and the
  verified identity digest is recorded locally under
  `~/.config/sandboxctl/provider_adoption.json`, scoped per resolved
  gateway. The record is evidence, not a trust shortcut: unlike the gateway
  label it is not written by the gateway, so every verification re-reads the
  live state and only then (re-)records the digest. The current credential
  value is still pushed so a rotation applies live.
- **Versioned fallback (identity cannot be verified).** A custom provider
  whose canonical gateway name is pinned registers a new, deterministically
  versioned identity (`<id>-pin-v<n>-<digest>`) for the new sandbox — the
  same naming discipline as pi's agent-scoped ids — so the sandboxes pinning
  the old provider keep it while new sandboxes attach the current identity.
  Repeated creates converge on the same fallback name. Built-in provider
  identities (`github`, `vertex-claude`, `anthropic-direct`) are reserved and
  cannot be renamed: a pinned built-in that cannot be adopted fails closed
  with guidance (correct the configuration, or remove the sandboxes pinning
  it) rather than silently replacing a provider other sandboxes depend on.

`sandboxctl setup --adopt-providers [--gateway KEY]` is the explicit
migration command: it verifies every configured provider identity (canonical
plus each profile's agent-scoped spelling) against the live gateway, records
trust for the ones that match, and reports the ones that still mismatch with
their reasons — without deleting anything. Providers whose live profile has
drifted from the current configuration are reported as mismatches: the drift
is a genuine identity change, and the pinned provider keeps serving the
sandboxes it was created for.

**Adoption scope — what it does not do.** Adoption records trust in the
*provider* so new creates can reuse it; it does not backfill per-sandbox
state. Sandboxes created before the versioned attachment-record scheme keep
an *unknown* attachment record: `doctor --fix`/re-push operations that
declare a gateway-attached custom provider still fail closed for them until
they are recreated (`sandboxctl restart <name>` — which now runs a provider
preflight first), because their real attached identities cannot be proven.
Operators migrating a pre-2.x gateway should expect to recreate those
sandboxes to gain trusted attachment records; the alternative — trusting
declared config as attachment evidence — is exactly the failure mode the
versioned records exist to prevent.

**Hand-authored provider stanzas in profile policies are redundant, not
fatal, when semantically identical (#357).** A `network_policies` rule that
overlaps a composed `_provider_*` rule still fails closed when any compared
metadata differs (protocol, enforcement, TLS, path, ... — the #218
L4-vs-REST and absent-vs-present shapes). But a stanza that matches the
composed rule exactly — same endpoints, protocol, and enforcement — is now
reported as a redundant warning recommending removal instead of aborting the
create/restart, so profiles written before composed provider rules (for
example a hand-authored `enmaas` stanza) keep working while they are cleaned
up. Remove the redundant stanza from the profile policy; the composed
`_provider_*` rules are authoritative for provider egress.

OpenCode keeps `api_key_env` verbatim, but its custom-provider *identity* has
the same recreation rule: changing a provider's id, `base_url`, or
`api_key_env` on a running sandbox requires recreation because the gateway
attached the old provider and egress rule. Create persists the attached
provider identities in the sandbox association; doctor compares the desired
set against that record, so enabling a provider that was disabled at create is
refused even though its block was already declared in the live config. The
record is versioned: only a current-version record written at create with
identities verified against the registered providers is trusted. A missing,
older-schema, or damaged record is unknown. Declared provider blocks, the live
provider scope, and the live config are mutable and never accepted as
attachment evidence. With an unknown record, any re-push that declares a
gateway-attached custom provider requires recreation; a push with no custom
providers has no attachment transition to prove. With a trusted record, a
provider add/remove is a recreate operation, same-endpoint key rotation
remains live, and endpoint/credential-reference changes are refused. Doctor
also compares live provider ownership before injecting a key and refuses
reusing a variable that the live config assigns to a different provider or
endpoint. Unknown attachment state fails closed rather than reporting a
stale-egress success.

A profile's `[opencode.config]` fragment is merged after the generated provider
blocks, but a managed provider's `baseURL` and `apiKey` are sandboxctl-owned.
Validation runs before any provisioning or credential injection. Non-identity
settings such as model metadata and limits are still allowed; any endpoint or
credential-reference change is rejected, including borrowing another
provider's or an OpenAI account's credential and a trailing-slash alias of
another provider's endpoint. A new provider block may not reuse a managed
endpoint or credential reference either. Recreate the sandbox if a managed
identity must change.

### OpenCode Providers and Models

Use `[opencode]` to restrict the provider/model picker. These settings are
merged as runtime overrides, so they do not replace your staged OpenCode
configuration.

```toml
[opencode]
enabled_providers = ["google-vertex-anthropic", "openai-work"]
disabled_providers = ["github-copilot"]
```

`enabled_providers` is an allowlist. `disabled_providers` takes precedence if a
provider is listed in both settings. Leave either list empty to omit that filter.

**Credential scoping (#240):** these lists do double duty. Besides restricting
the model picker, a non-empty `enabled_providers` also scopes *credential
injection*: a sandbox only receives API keys for the providers its profile
enables — the matching custom-provider `api_key_env` (e.g. `ENMAAS_KEY`) and the
`OPENAI_API_KEY_<NAME>` keys of the enabled OpenAI accounts. Keys for
out-of-scope providers are never read from the credential store or injected.
`disabled_providers` always wins over the allowlist. When the effective
allowlist is empty (neither host nor profile sets `enabled_providers`), every
configured credential is injected — the backward-compatible behavior.

For least privilege, set an explicit allowlist per profile:

```toml
[opencode]
enabled_providers = ["enmaas"]  # only ENMAAS_KEY reaches this sandbox
```

Note: opencode's built-in `openai` provider consumes `OPENAI_API_KEY`, which is
injected from the first `openai_accounts` entry. That account also backs its
`openai-<name>` provider; the two aliases are scoped independently, so an
allowlist containing only `openai` injects `OPENAI_API_KEY` but not the named
account's key (and vice versa). The `sandboxctl-opencode-go` key follows the
same scope under the provider id `opencode-go`.

> **Migration note (#203 item 3):** the `model`, `build_model`, and
> `plan_model` overrides were removed. The staged host OpenCode config
> (`~/.config/opencode/opencode.jsonc`) is the single source for provider
> models and agent/model selection (#231). For per-profile overrides, declare
> them in the profile's `[opencode.config]` fragment instead:

```toml
[opencode.config]
model = "openai-work/gpt-6-luna"

[opencode.config.agent.plan]
model = "openai-work/gpt-6.1-sol"
```

### OpenCode Go Key

Set `go = true` and store your OpenCode Go API key under the
`sandboxctl-opencode-go` service. At sandbox creation, sandboxctl writes only
that key to the sandbox's `~/.local/share/opencode/auth.json` (mode `600`),
where OpenCode reads credentials; it does not copy the host's full `auth.json`
file or its unrelated provider credentials. Older releases exported an
`OPENCODE_AUTH_CONTENT` shell variable, which OpenCode never read; sandboxctl
now removes that stale export when it re-injects credentials.

```toml
[opencode]
go = true
```

```bash
export SANDBOXCTL_OPENCODE_GO="your-opencode-go-api-key"
```

### MCP OAuth Credentials

A profile can stage OAuth credentials for MCP servers from the host's
`Claude Code-credentials` keychain entry into the sandbox. List the MCP server
names under `credentials.mcp.servers` in the profile:

> **Deprecated:** Claude Code support is legacy; pi and OpenCode are the
> supported agents. This staging path still works for existing setups.

```toml
[credentials.mcp]
servers = ["sentry", "linear"]
```

At creation, `stage_mcp_credentials()` reads the host keychain, filters to the
listed servers, and stages their `mcpOAuth` tokens into the sandbox so the MCP
servers authenticate without re-login. Servers with no stored token are skipped.

## Scoped Git Tokens

### GitHub

GitHub credentials are the fine-grained PAT pair described in
[GitHub Fine-Grained PAT Pair](#github-fine-grained-pat-pair-read-write).
The `GitHubTokenManager` validates both slots fail-closed against the GitHub
REST API (it no longer shells out to the `gh` CLI): it rejects classic PATs,
resolves the login, and checks that the Write PAT can push to every repo
listed under `github` or `github.com` in the profiles' `[repos]` sections.

### GitLab

For GitLab repositories, sandboxctl first tries a server-specific credential:

```
sandboxctl-gitlab-{server}
```

where `{server}` is the GitLab hostname with dots replaced by hyphens (e.g.,
`sandboxctl-gitlab-gitlab-com` for `gitlab.com`).

If no server-specific credential is found, it falls back to the generic
`sandboxctl-gitlab-token` credential.

The `GitLabTokenManager` supports both `gitlab.com` and private GitLab instances
with a configurable `server` parameter. It uses project-level or group-level
access tokens via the GitLab REST API.

### Credential Service Summary

| Credential | Service | Fallback |
|---|---|---|
| GitHub Read PAT | `sandboxctl-github-read-pat` | None |
| GitHub Write PAT | `sandboxctl-github-write-pat` | None |
| GitHub legacy classic PAT (deprecated) | `sandboxctl-github-token` | None |
| `gitlab.com` | `sandboxctl-gitlab-gitlab-com` | `sandboxctl-gitlab-token` |
| `gitlab.example.com` | `sandboxctl-gitlab-gitlab-example-com` | `sandboxctl-gitlab-token` |

## Environment Variable Fallback

When the platform-native keychain is unavailable, the `EnvVarBackend` reads
credentials from environment variables. It converts the service name to an
environment variable key using this rule:

1. Convert to uppercase
2. Replace hyphens (`-`) with underscores (`_`)

| Service Name | Environment Variable |
|---|---|
| `sandboxctl-github-read-pat` | `SANDBOXCTL_GITHUB_READ_PAT` |
| `sandboxctl-github-write-pat` | `SANDBOXCTL_GITHUB_WRITE_PAT` |
| `sandboxctl-github-token` (legacy) | `SANDBOXCTL_GITHUB_TOKEN` |
| `sandboxctl-gitlab-token` | `SANDBOXCTL_GITLAB_TOKEN` |
| `sandboxctl-gitlab-gitlab-com` | `SANDBOXCTL_GITLAB_GITLAB_COM` |

!!! note
    The environment variable backend is read-only at runtime. To "store" a
    credential, add the `export` statement to your shell profile
    (`~/.bashrc`, `~/.zshrc`, etc.) and restart your shell.

### Keychain Service Names

The default service names used for credential lookup are configured in the
`[keychain]` section of `config.toml`:

```toml
[keychain]
github_service = "sandboxctl-github-token"          # legacy classic PAT (deprecated)
github_read_service = "sandboxctl-github-read-pat"   # fine-grained Read PAT
github_write_service = "sandboxctl-github-write-pat"  # fine-grained Write PAT
gitlab_service = "sandboxctl-gitlab-token"
```

These defaults can be overridden if your organization uses different naming
conventions.
