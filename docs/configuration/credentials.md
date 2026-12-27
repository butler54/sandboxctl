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

### GitHub Token

Store a GitHub personal access token:

**macOS (Keychain):**

```bash
security add-generic-password \
  -s sandboxctl-github-token \
  -a default \
  -w "ghp_your_token_here"
```

**Linux (secret-tool):**

```bash
echo -n "ghp_your_token_here" | secret-tool store \
  --label "sandboxctl-github-token/default" \
  service sandboxctl-github-token \
  account default
```

**Environment variable fallback:**

```bash
export SANDBOXCTL_GITHUB_TOKEN="ghp_your_token_here"
```

### GitLab Token

> **Deprecated (scoped credentials, #392):** account-wide GitLab PATs are
> the legacy layout. They are still validated (with a migration note) and
> still staged as `GITLAB_TOKEN` when no scoped read PAT exists, but new
> setups should provision the [scoped three-role layout](#gitlab-scoped-credentials)
> below — an account-wide `api` PAT inside a sandbox is full read/write
> everywhere on the instance.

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

## GitLab Scoped Credentials

sandboxctl supports a least-privilege, three-role GitLab credential layout per
server (#392, part of the scoped-credentials umbrella #389). Each GitLab server
named in a profile's `[repos]` (or `[credentials] gitlab_servers`) gets its own
set of credentials:

| Role | Scopes | Where it lives | Purpose |
|---|---|---|---|
| Read PAT | `read_api`, `read_repository` | host keychain; staged into sandboxes as `GITLAB_TOKEN` (currently staged only by `doctor --fix` — see note below) | read/issue/MR view everywhere, user identity |
| Bootstrap PAT | `api` | host keychain **only** — never staged into a sandbox | mints and rotates project tokens |
| Project access token | `api`, Developer role (access level 30), 90 days | host keychain only — sandbox-side staging is pending the sandbox git-credential wiring issue of #389 | push / MR on explicit projects |

> **Staging note:** sandbox creation still stages only the legacy
> `sandboxctl-gitlab-token` as `GITLAB_TOKEN`. Wiring the scoped roles into
> sandbox creation is deliberately out of scope here (tracked by the
> create/wiring issue of umbrella #389): until that lands, `doctor --fix`
> stages the read PAT (or legacy token) into an existing sandbox, and project
> access tokens remain host-side only.

### Keychain Services

Per server (hostname with dots replaced by hyphens) and project (path with
`/` percent-encoded as `%2F`, so distinct projects can never collide onto
one service):

```
sandboxctl-gitlab-read-{server}                       # e.g. sandboxctl-gitlab-read-gitlab-com
sandboxctl-gitlab-bootstrap-{server}                   # e.g. sandboxctl-gitlab-bootstrap-gitlab-com
sandboxctl-gitlab-project-{server}-{project}           # e.g. sandboxctl-gitlab-project-gitlab-com-group%2Fsub%2Fproject
```

The patterns are configurable in `config.toml` and validated fail-closed — a
`gitlab_read_service` without `{server}`, or a `gitlab_project_service`
without both `{server}` and `{project}`, is rejected instead of collapsing
servers onto one keychain entry:

```toml
[keychain]
# gitlab_read_service = "sandboxctl-gitlab-read-{server}"
# gitlab_bootstrap_service = "sandboxctl-gitlab-bootstrap-{server}"
# gitlab_project_service = "sandboxctl-gitlab-project-{server}-{project}"
```

### Provisioning (`sandboxctl setup`)

For every GitLab server discovered in profiles, setup prints the exact
creation recipes, prompts, validates each token fail-closed (an invalid token
is never stored), and records its expiry:

1. **Read PAT** — create at
   `https://{server}/-/user_settings/personal_access_tokens`
   (older GitLab: `/-/profile/personal_access_tokens`) with scopes
   `read_api`, `read_repository`. Validated with `GET /user` plus a capability
   probe (`GET /projects?membership=true`), because token-scope introspection
   is not reliably exposed across GitLab versions. Where the instance
   supports it (`GET /personal_access_tokens/self`), tokens carrying any
   scope outside the read set (`read_api`, `read_repository`, `read_user`,
   `read_registry`, `read_runner`) are rejected fail-closed — write scopes
   (`api`, `write_api`, `write_repository`, `write_registry`) and
   admin-capable scopes (`sudo`, `admin_mode`) must never occupy the
   read-PAT slot. On instances without introspection (the endpoint answers
   403/404), validation cannot detect an over-scoped token — doctor and
   setup then carry a caveat — so create the PAT with only the
   `read_api`/`read_repository` scopes, never an account-wide `api` token.
   A transient introspection failure (network error, 5xx) instead fails
   closed — the token is neither stored nor staged until the check can run —
   so a flaky server cannot silently disable the over-scope enforcement.
2. **Bootstrap PAT** — same URL with scope `api`. This token **stays on the
   host and never enters a sandbox**; it only mints and rotates project
   tokens. Skipping it is allowed.
3. **Project access tokens** — for each project under the server's `[repos]`
   entry, setup mints a 90-day Developer-role token via
   `POST /projects/{path}/access_tokens` (scopes `api`, `access_level` 30)
   using the bootstrap PAT, rotating any stored token that is missing,
   invalid, or expiring within 14 days. Minted tokens are named
   `sandboxctl-{project}` — the `{profile}` segment of the naming contract in
   #392 is deliberately omitted because tokens are minted per server/project
   across all profiles; the `sandboxctl-` prefix still scopes cleanup to
   tokens this tooling owns. A token's stored expiry is written before stale
   tokens are revoked, so a store failure never leaves the project without a
   working credential. Instance policies (maximum token lifetime, allowed
   roles for project tokens) can reject minting — the API error is printed
   verbatim with the manual fallback below. Validation proves read access to
   the project and verifies the token authenticates as the project's bot
   user (`project_{id}_bot…`) so a personal or group token cannot occupy
   the project slot; a token refused by `GET /user` (401/403) and a token
   whose identity cannot be checked because of a transient failure (network,
   5xx) fail closed, while an unavailable `/user` endpoint (404) degrades to
   the read-access probe with an explicit note; the push capability
   (Developer role, `api` scope) is verified on first use.

### Manual Fallback

Without a bootstrap PAT, setup prints per-project instructions instead of
minting: create a project access token at
`https://{server}/{project}/-/settings/access_tokens` with **role Developer**,
**scope `api`**, and an expiry you choose (90 days recommended), then paste it
when prompted. The token is stored under the *same* keychain slot a minted
token uses (`sandboxctl-gitlab-project-{server}-{project}`), so the rest of
the pipeline — validation, expiry tracking, doctor — is identical.

### Expiry Metadata

Provisioning records each credential's expiry in a host-side JSON file,
`~/.config/sandboxctl/credentials-meta.json`, mapping keychain service names
to ISO expiry dates (`{service: expires_at}`). This is the same shared-format
file the GitHub PAT-pair work uses. `sandboxctl doctor` reports:

- expiring within 14 days → warning
- expired → error
- no recorded expiry → "no expiry recorded" (informational)
- an unreadable/corrupt entry → warning (setup re-records it by rotating)
- a present-but-corrupt metadata *file* → warning: recorded expiries are
  treated as unreadable (not as missing), and setup rotates the stored
  tokens to re-record their expiries, repairing the file — a corrupt file
  must never silently disable expiry-driven rotation

### Doctor

`sandboxctl doctor` checks, per server and per profile:

- read PAT validity (`GET /user` + capability probe), with the legacy
  account-wide token as a validated fallback carrying a migration note;
- bootstrap PAT presence — absent is info-level (manual mode), invalid is an
  error;
- per-project token validity (`GET /projects/{path}`) and expiry for every
  `[repos]` project.

`doctor --fix` stages each server's validated read PAT (falling back to the
legacy token) with a per-server git credential helper: a single-server
profile gets the shared `GITLAB_TOKEN`; a multi-server profile gets
per-server `GITLAB_TOKEN_*` env vars so a token is only ever sent to the
instance it belongs to. When the legacy account-wide token is staged (no
scoped read PAT for that server, or no servers declared at all), the fix
result carries an explicit over-scope/migration warning. The bootstrap PAT
is host-only and is never staged into any sandbox.

## Scoped Git Tokens

When a profile lists repositories, sandboxctl resolves credentials per provider
using the `resolve_token_strategy()` function.

> For the scoped three-role GitLab layout (read PAT / bootstrap PAT /
> project tokens) see [GitLab Scoped Credentials](#gitlab-scoped-credentials)
> above; this section describes the legacy generic-token resolution.

### GitHub

For repositories listed under `github` or `github.com` in a profile's `[repos]`
section, sandboxctl looks up the credential stored under the
`sandboxctl-github-token` service.

The `GitHubTokenManager` supports fine-grained personal access tokens (PATs)
via the `gh` CLI API. Fine-grained PATs can provide repo-level read/write access
for listed repositories and read-only access elsewhere.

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

### Token Resolution Summary

| Profile `[repos]` key | Credential service lookup | Fallback |
|---|---|---|
| `github` or `github.com` | `sandboxctl-github-token` | None |
| `gitlab.com` | `sandboxctl-gitlab-gitlab-com` | `sandboxctl-gitlab-token` |
| `gitlab.example.com` | `sandboxctl-gitlab-gitlab-example-com` | `sandboxctl-gitlab-token` |

Resolved credentials are returned as `ScopedToken` objects containing the
provider name, token value, list of repositories, and a scope description.

## Environment Variable Fallback

When the platform-native keychain is unavailable, the `EnvVarBackend` reads
credentials from environment variables. It converts the service name to an
environment variable key using this rule:

1. Convert to uppercase
2. Replace hyphens (`-`) with underscores (`_`)

| Service Name | Environment Variable |
|---|---|
| `sandboxctl-github-token` | `SANDBOXCTL_GITHUB_TOKEN` |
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
github_service = "sandboxctl-github-token"
gitlab_service = "sandboxctl-gitlab-token"
# Scoped GitLab services (#392) — see "GitLab Scoped Credentials" above.
# gitlab_read_service = "sandboxctl-gitlab-read-{server}"
# gitlab_bootstrap_service = "sandboxctl-gitlab-bootstrap-{server}"
# gitlab_project_service = "sandboxctl-gitlab-project-{server}-{project}"
```

These defaults can be overridden if your organization uses different naming
conventions.
