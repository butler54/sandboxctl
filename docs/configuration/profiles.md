# Profiles

Profiles define per-sandbox settings -- which repos to clone, what VS Code theme
to apply, SSH hosts to configure, and which Claude model to use.

## Overview

Each profile is a TOML file stored in the profiles directory:

```
~/.config/sandboxctl/profiles/
  ai-dev.toml
  dev.toml
  minimal.toml
```

The profiles directory lives at `{config_dir}/profiles/` by default. This
resolves to `~/.config/sandboxctl/profiles/` unless `XDG_CONFIG_HOME` is set.

Use a profile when creating a sandbox:

```bash
sandboxctl create --profile ai-dev
```

## Profile Structure

A profile has five sections: `[sandbox]`, `[workspace]`, `[repos]`,
`[credentials]`, and `[ssh]` (deprecated — see below). All sections and
keys are optional.

```toml
# Sandbox profile: my-project
# Usage: sandboxctl create --profile my-project

# Coding agent: "opencode" (default) or "pi" (needs an enabled
# custom provider; EnMaaS is the typical one)
# agent = "opencode"

[sandbox]
# containerfile = "Containerfile"       # Custom Containerfile (optional)
# policy = "policy.yaml"               # Custom policy (optional)
# default_repo = ""                    # Repo to cd into for Claude Code
# model = ""                           # Claude model override

[workspace]
# theme = "Cobalt2"
# zoom = -1

[repos]
github = [
    # "owner/repo-name",
]

# "gitlab.com" = [
#     "group/repo-name",
# ]

# "gitlab.corp.com" = [
#     "team/internal-repo",
# ]

[credentials]
# GitHub credential mode: "read" (default) requires the fine-grained Read
# PAT; "merge" additionally requires the Write PAT covering this profile's
# [repos]; "off" disables GitHub credentials for this profile. `true` and
# `false` are accepted as legacy aliases for "read" and "off".
# github = "read"

# [ssh] — DEPRECATED: parsed but ignored; see "Section Reference" below
# "hostname.example.com" = { user = "root" }
```

### Section Reference

#### `[sandbox]`

| Key | Default | Description |
|---|---|---|
| `containerfile` | `"Containerfile"` | Path to a custom Containerfile for the sandbox image |
| `policy` | `"policy.yaml"` | Path to a custom sandbox policy file |
| `default_repo` | `""` | Repository directory to `cd` into when Claude Code starts |
| `model` | `""` | Claude model override; inherits from `[defaults].model` in `config.toml` if empty |

#### `[workspace]`

| Key | Default | Description |
|---|---|---|
| `theme` | `""` | VS Code color theme name |
| `zoom` | `-1` | VS Code editor zoom level |

#### `[repos]`

The `[repos]` section maps Git hosting providers to lists of repositories to
clone into the sandbox.

```toml
[repos]
github = [
    "owner/repo-one",
    "owner/repo-two",
]

"gitlab.com" = [
    "group/project",
]

"gitlab.internal.example.com" = [
    "team/private-project",
]
```

- Use `github` (or `github.com`) for GitHub repositories.
- Use the GitLab server hostname as the key for GitLab repositories.
- Private GitLab instances are supported by using their hostname directly.

#### `[credentials]`

The `[credentials]` section declares which credentials a profile needs.
The `github` key selects the GitHub credential mode (see
[credentials](credentials.md) for the full reference):

| Key | Default | Description |
|---|---|---|
| `github` | `"read"` | GitHub credential mode: `"read"` requires the fine-grained Read PAT; `"merge"` additionally requires the Write PAT with push coverage of this profile's `[repos]`; `"off"` disables GitHub credentials for this profile. `true`/`false` are accepted as legacy aliases for `"read"`/`"off"` |

#### `[ssh]` (deprecated)

> **Deprecated.** `[ssh]` blocks are parsed for compatibility but **ignored** at
> create time — `sandboxctl create` prints a deprecation warning and emits no SSH
> configuration. The section will be removed in a future major release.

The generated config was already broken on OpenShell >= 0.1.7: it routed each
host through `ProxyCommand nc -X connect -x 10.200.0.1:3128 ...`, and that
CONNECT proxy no longer exists — port 22 now routes transparently for
policy-approved hosts.

**Migration:** move your `Host` entries into the host `~/.ssh/config` — it is
staged into every sandbox automatically — and keep port-22 endpoints and
binaries allowlisted in the profile policy. For example, replace an
`[ssh]` entry like `"node01.example.com" = { user = "root", proxy_host =
"bastion.example.com" }` with the equivalent host config:

```ssh-config
# ~/.ssh/config (on the host; staged into every sandbox)
Host node01.example.com
  User root
  ProxyJump bastion.example.com
```

And allow port-22 egress to the host (and any jump host) plus the `ssh`
binary in the sandbox policy (`policy.yaml`, referenced from
`[sandbox] policy = "policy.yaml"`):

```yaml
network_policies:
  ssh:
    endpoints:
      - host: node01.example.com
        port: 22
      - host: bastion.example.com
        port: 22
    binaries:
      - path: /usr/bin/ssh
```

#### `skills` and `agents`

By default every skill under `~/.claude/skills` and every agent under
`~/.claude/agents` is staged into the sandbox. Set these top-level allowlists to
stage only the named entries — useful for narrowly-scoped profiles that don't
need your whole skill/agent library. An empty list (the default) stages
everything.

> **Deprecated:** Claude Code staging is legacy; pi and OpenCode are the
> supported agents. Existing Claude staging continues to work unchanged.

```toml
# Stage only these skills/agents (by directory or file name); empty = stage all
skills = ["general-purpose", "container-hardening"]
agents = ["code-reviewer.md"]
```

OpenCode custom agents are staged separately: every entry in
`~/.config/opencode/agents/` (or the legacy singular `agent/` directory) is
copied to the same location in the sandbox. Configure their model, permissions,
and instructions in the OpenCode agent file; sandboxctl preserves those files
without transformation.

Global OpenCode commands in `~/.config/opencode/command/` and
`~/.config/opencode/commands/` are also staged. Claude command files are not
OpenCode command definitions. Repository-owned OpenCode commands remain in
the repository's `.opencode/` directory and are not modified by sandboxctl.

#### `[opencode]`

Set per-profile OpenCode defaults. A non-empty value overrides the matching
host `[opencode]` setting in `config.toml`; an empty value inherits the host
setting.

```toml
[opencode]
enabled_providers = ["openai-work"]
disabled_providers = ["github-copilot"]
```

`enabled_providers` and `disabled_providers` follow the same precedence rule.
An empty list inherits the corresponding host list.

A non-empty `enabled_providers` also scopes **credential injection** (#240):
the sandbox only receives API keys (custom-provider `api_key_env` vars and the
enabled OpenAI accounts' `OPENAI_API_KEY_<NAME>` keys) for providers its
allowlist enables; `disabled_providers` wins over the allowlist. When the
effective allowlist is empty, all configured credentials are injected — the
backward-compatible behavior. See
[Credentials](credentials.md#opencode-providers-and-models) for details, and
prefer an explicit allowlist for least privilege.

> **Migration note (#203 item 3):** the per-profile `model`, `build_model`,
> and `plan_model` overrides were removed — the staged host OpenCode config is
> the single source for provider models (#231). To set a model per profile,
> declare it in the `[opencode.config]` fragment instead:

```toml
[opencode.config]
model = "openai-work/gpt-6-luna"

[opencode.config.agent.build]
model = "openai-work/gpt-6-luna"
```

#### `[opencode.config]`

Raw OpenCode configuration can be declared as TOML tables under
`[opencode.config]`. sandboxctl folds the fragment into the generated
`OPENCODE_CONFIG_CONTENT` patch, merged over (after) the configuration it
generates — so a profile can add agents, MCP servers, model variants, or
non-identity provider settings without maintaining a separate `opencode.json`.
`enabled_providers` and `disabled_providers` are reserved: sandboxctl re-applies
the filters computed from the host and profile settings after merging the
fragment, so a fragment cannot widen the credential scope. A managed
provider's `baseURL` and `apiKey` are also reserved: changing either is
rejected before provisioning/credential injection. Model lists, limits, and
other metadata may still be refined.

```toml
[opencode.config]

[opencode.config.agent.reviewer]
mode = "subagent"
model = "openai-work/gpt-6-luna"

[opencode.config.mcp.atlassian]
type = "remote"
url = "https://mcp.atlassian.com/v2/mcp"
enabled = true

# Refine non-identity metadata on a generated custom-provider block.
[opencode.config.provider.my-llm.models.gpt-6.limit]
context = 1000000
output = 128000
```

Remote MCP servers like the Atlassian one above need a one-time OAuth
handshake inside the sandbox — run
[`sandboxctl mcp-auth <sandbox> atlassian`](../commands/mcp-auth.md) after
creating it.

For custom providers, the model list itself comes from the host OpenCode
config (`~/.config/opencode`) whenever it declares the provider — see
*Single source for model lists* in the
[configuration reference](index.md#custom-openai-compatible-providers). A
profile fragment refining `provider.<id>.models` wins over both (fragments
are merged last), but prefer keeping model lists in the host OpenCode config
so there is exactly one place to edit them.

Merge semantics:

- Nested tables merge key-by-key. Sibling keys sandboxctl generated are
  preserved unless the fragment sets the same key.
- Arrays and scalar values replace the generated value wholesale.
- **The profile fragment wins over generated configuration on conflict**,
  except for a managed provider's `options.baseURL` and `options.apiKey`,
  which are owned by sandboxctl. An override that changes either identity is
  rejected before any credential or config is written; keep those values
  matching the declared provider (or omit them). A new provider block also
  may not alias a managed endpoint or credential reference.
- Prefer `{env:VAR}` interpolation over literal secrets. The merged config is
  written to `/sandbox/.bashrc`, and OpenCode resolves `{env:VAR}` from the
  sandbox environment, keeping the secret out of the config text.

Validation is intentionally limited to shape: the fragment must be a TOML
table (mapping) containing JSON-compatible values — strings, numbers, booleans,
arrays, and nested tables. TOML dates/times are rejected because the fragment
is injected as JSON. sandboxctl does **not** validate OpenCode's own schema:
an unknown or malformed OpenCode key is passed through and fails when OpenCode
loads the configuration inside the sandbox.

#### `agent`

Select the coding agent configured at create time and launched by
`sandboxctl open`: `"opencode"` (the default) or `"pi"` (the
[pi coding agent](https://pi.dev)). The host-wide default lives in
`[defaults].agent` in `config.toml`; a profile key overrides it.

```toml
agent = "pi"
```

pi sandboxes work with any **enabled custom provider** — EnMaaS is the
default example, not a requirement — or with an in-scope configured OpenAI
account as the sole provider. `models.json` is **generated**, not copied from
the host: it contains exactly the profile's effective enabled custom
providers (per `enabled_providers`/`disabled_providers`) plus the scoped
built-in `openai` entry and nothing else. Creation fails loudly unless at
least one custom provider or in-scope OpenAI account is enabled.

Each generated provider entry uses the configured provider id and display
name, the configured `base_url` **verbatim** (including any path and query),
pi's `openai-completions` API id, and `"apiKey": "${<api_key_env>}"` so the
injected credential stays in the environment. Models come from the
provider's configured `[opencode.custom_providers.<id>].models` list (order
preserved). When that list is empty, matching model ids from the optional
host `models.json` are used. Per-model metadata (`name`, `contextWindow`,
`maxTokens`, `reasoning`, `input`, `cost`, `samplingParams`, and `compat`) is
merged only for the exact same provider **and** model id. Provider- and
model-level `compat` entries are filtered to pi 1.7.0's known
`ProviderCompat` keys and nested shapes (`chatTemplateKwargs`,
`allowedFallbackModels`, OpenRouter/Vercel routing); unknown keys and
wrong-typed values are dropped. Cost metadata is validated in full, including
nested `cost.tiers` entries (an explicit `tiers: null` is invalid, not
"unset"). Host `api`, `baseUrl`, `apiKey`, and `headers` values are never
copied, so a stale host endpoint or borrowed credential cannot reach the
sandbox. A provider with no models from either source fails clearly
(`pi-models-<id>`).

The host `~/.pi/agent/models.json` is now an **optional metadata input**.
Missing is fine when config supplies the model list; when present it must be
a readable, valid JSON object, and matching model entries must be
well-formed. Providers it declares that sandboxctl did not enable are
ignored, not staged.

Credential isolation is enforced at generation time (and before any provider
is registered for **every** agent, not just pi):

- An `api_key_env` may not collide with a sandboxctl-managed credential or
  configuration variable (`GITLAB_TOKEN`, `GITHUB_TOKEN`/`GH_TOKEN`, MLflow,
  pi/OpenCode switches, Vertex variables, ...). Otherwise the provider key
  and the managed secret overwrite each other and the agent sends the wrong
  value to the provider endpoint. This includes the legacy direct-Anthropic
  `ANTHROPIC_API_KEY` and the optional `OPENCODE_SERVER_PASSWORD`.
- `api_key_env` values must be unique across this profile's effective enabled
  providers. Providers isolated in different profiles may reuse a name,
  because only the effective set is injected into a given sandbox.
- Account aliases are tracked separately from custom-provider ids: a custom
  provider may not borrow `OPENAI_API_KEY[_<NAME>]`, even when its id is
  literally `openai` (the generated account alias is a different owner).
- A variable that also authenticates a pi built-in provider is rejected
  unless the provider id **is** that built-in provider (an intentional
  override).
- Built-in variables shared by multiple built-in providers (for example
  `OPENCODE_API_KEY`) are always rejected, because enabling the name would
  authenticate providers outside the profile scope.
- When the first OpenAI account is in scope and no custom `openai` provider
  overrides it, generated config includes a built-in `openai` entry with
  `"apiKey": "${OPENAI_API_KEY}"`; create fails closed if that credential is
  missing. Disabling or scoping out the account removes the entry and
  replaces any host `openai` default with a generated custom provider.

`settings.json` is generated from the host file when present: image-owned
keys (`packages`, changelog bookkeeping) are stripped, unrelated settings are
preserved, and `defaultProvider`/`defaultModel` always point at a provider
and model that were generated here. A stale host default is explicitly
replaced with an enabled provider (EnMaaS first when available, otherwise
the first sorted provider) and its own models; `enabledModels` is rewritten
for that provider. A built-in `openai` default is validated against the
OpenAI model catalog for the sandbox's pi release. A profile-local
Containerfile (including the default `Containerfile`) is user-editable and
may ship any pi release, so before launch it is treated as **unknown** and
model ids are validated for shape only with a warning (never a false
rejection against 1.7.0). A detected 1.7.x release reuses the vendored 1.7.0
catalog. A configured `[opencode.openai_models].<account>` list is checked in
full, and without a scoped list the host `defaultModel` itself must be a
catalog model when the release is known. Unavailable models fail closed
(`pi-settings`) rather than letting pi silently select a different
model/provider; the validated default/list is written to `enabledModels`.
`sandboxctl create` detects `pi --version` after launch (and doctor does so
for a running sandbox) and re-validates against the actual release; doctor
forwards an undetectable version as unknown so a re-push never falls back to
the pinned assumption. When the host has no settings file, a minimal one is
written.

`sandboxctl create` writes the generated `models.json` and `settings.json`
plus the optional `~/.pi/agent/{advisor.json,APPEND_SYSTEM.md}` files into
`/sandbox/.pi/agent/`. The sandbox image owns the pi binary, its npm
packages, and extensions, so those are never staged. The image-owned
`packages`/changelog keys are stripped from the staged `settings.json` and
then re-merged from the image's own build-time declarations
(`/sandbox/.pi/agent/image-settings.json`); when that file is missing (older
images) sandboxctl warns loudly that pi packages are unavailable and the
image should be rebuilt. pi runs with `PI_OFFLINE=1 PI_TELEMETRY=0` (no
phone-homes; updates happen only via the container lifecycle), and the
OpenCode-specific injections (`OPENCODE_PERMISSION`,
`OPENCODE_CONFIG_CONTENT`) are skipped.

A sandbox created from a pi profile opens pi by default: `sandboxctl open
NAME` and the post-create auto-open both follow the agent identity recorded at
creation. Editing the profile's `agent` later does not relabel an existing
sandbox. `--pi-only` forces pi explicitly (see
[`open`](../commands/open.md)).

!!! warning "Egress allowlist residual risk"
    `/sandbox/.pi/agent/` is user-writable by pi's design — pi manages its
    own packages, extensions, and session state there. The generated policy
    allowlists only `/sandbox/.pi/agent/npm/node_modules/**` from that tree
    (the hoisted dependencies pi's packages must execute), not the whole
    directory, but a process already running as the sandbox user could still
    plant executables inside `node_modules`. Every other allowlisted root is
    root-owned image content; the pi agent directory is the one deliberate
    exception. The interpreter `/usr/bin/node` is also allowlisted (the pi
    launcher is a node-shebang script, so its connections resolve to the
    interpreter), which means any node script can reach pi's provider
    endpoints — but that is already implied by the user-writable
    `node_modules` glob above, so the allowlist is interpreter-bypassable by
    construction either way.

!!! warning "pi config files must not be symlinks"
    Staging rejects symlinked pi config files outright — dangling or valid
    alike — for `models.json`, `settings.json`, `advisor.json`, and
    `APPEND_SYSTEM.md`. This is a deliberate divergence from the opencode
    staging paths, which follow symlinks: pi's config feeds a strict
    validation path that must fail loud on surprises, and a dangling symlink
    must not be mistaken for an absent file (which would silently fall back
    to the minimal settings and mask the host's broken state). Create fails
    with a clear error instead of staging the wrong thing.

!!! warning "Merge-snapshot residual risk"
    `/sandbox/.pi/agent/image-settings.json` is sandbox-writable, so a
    process already running inside the sandbox could rewrite the image's
    package declarations; the next staging push (`create`, `doctor --fix`)
    would merge those into `settings.json`. The exposure is bounded: pi runs
    with `PI_OFFLINE=1 PI_TELEMETRY=0` (no phone-homes for catalog or
    package data), and the merge only affects pi settings inside the sandbox
    trust boundary — an in-sandbox process could equally edit
    `settings.json` directly.

### Shared Policy Fragments

Policies may reuse YAML maps with a `!include` tag. Include paths are relative
to the file declaring them and must remain under the profiles directory.

```yaml
network_policies:
  opencode: !include ../_shared/opencode.yaml
```

When an included or local policy allowlists `/usr/local/bin/opencode` or
`/usr/bin/opencode`, sandboxctl also adds OpenCode's kernel-resolved compiled
binary path. This works around OpenShell deployments that cannot resolve the
launcher symlink from the sandbox filesystem. The same auto-expansion applies
to pi: a policy allowlisting `/usr/local/bin/pi` or `/usr/bin/pi` also gets
pi's package-tree paths (`/usr/lib/node_modules/@earendil-works/**` and
`/sandbox/.pi/agent/npm/node_modules/**`) plus `/usr/bin/node`, because the
pi launcher is a node-shebang script — the kernel exec path of connections
the launcher opens directly is the interpreter, not `/usr/bin/pi`.

To update every local policy for OpenCode scoped npm packages and
Copilot executable attribution, preview then apply the included migration:

```bash
python scripts/apply_opencode_policy.py
python scripts/apply_opencode_policy.py --write
```

The script creates a `.bak` copy before rewriting each policy and skips files
using `!include` so their shared fragments can be reviewed manually.

#### `mlflow`

Whether to wire this sandbox up to MLflow tracking. Defaults to `false`. When
enabled, `sandboxctl create` validates (and, in managed mode, starts) the MLflow
server and injects `MLFLOW_TRACKING_URI` into the sandbox. This is an
**opencode-only** feature: pi profiles ignore the `mlflow` toggle entirely
(no env var, no health check). Set to `false` to opt
a profile out entirely. See the
[`mlflow` command](../commands/mlflow.md) and the `[mlflow]` section of
`config.toml`.

```toml
mlflow = true
```

#### `[gsd]`

Opt into the GSD runtime for this profile (off by default). When `enabled`, the
GSD runtime is installed in the sandbox if missing, and `model_profile` (when
set) is written to `/sandbox/.gsd/defaults.json`, overriding the image default.

```toml
[gsd]
enabled = true
model_profile = "balanced"   # quality | balanced | budget | adaptive | inherit
```

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Install the GSD runtime into the sandbox |
| `model_profile` | `""` | GSD model profile written to `defaults.json` |

## Creating a Profile

Generate a new profile skeleton:

```bash
sandboxctl init my-project
```

This creates `~/.config/sandboxctl/profiles/my-project.toml` with all sections
and commented-out options. Edit the file to fill in your project details.

!!! note
    `sandboxctl init` will refuse to overwrite an existing profile. Delete or
    rename the existing file first if you need to regenerate it.

## Example Profiles

sandboxctl ships with three example profiles in the `examples/profiles/`
directory.

### ai-dev.toml

AI-assisted development sandbox with Vertex AI provider support.

```toml
# AI-assisted development sandbox profile
# Includes Claude Code with Vertex AI provider
# Usage: sandboxctl create --profile ai-dev

[sandbox]
# default_repo = "my-ai-project"
# model = "claude-sonnet-4-20250514"

[workspace]
theme = "Default Dark Modern"
zoom = -1

[repos]
github = [
    # "owner/ai-project",
]
```

### dev.toml

General-purpose development sandbox.

```toml
# General development sandbox profile
# Usage: sandboxctl create --profile dev

[sandbox]
# default_repo = "my-project"

[workspace]
theme = "Default Dark Modern"
zoom = -1

[repos]
github = [
    # "owner/repo-name",
]
```

### minimal.toml

Bare-minimum profile with empty sections -- no repos, no extras.

```toml
# Minimal sandbox profile — no repos, no extras
# Usage: sandboxctl create --profile minimal

[sandbox]

[workspace]

[repos]
```

!!! tip
    Copy an example profile to your profiles directory and customize it:

    ```bash
    cp examples/profiles/dev.toml ~/.config/sandboxctl/profiles/my-project.toml
    ```

## Gateway Selection

A profile can target a specific openshell gateway (see
[Gateways](index.md#gateways) in the configuration reference):

```toml
# Target the openshell gateway registered as "k8s-prod"
gateway = "k8s-prod"

[sandbox]
image = "ghcr.io/..."
```

- The key must reference a `[gateways.<key>]` entry in `config.toml`; an
  unknown key fails loudly at creation, before any provisioning starts.
- Omit the key to use the CLI's currently active gateway (the default).
- The sandbox→gateway association is recorded at creation, so later
  operations (`open`, `delete`, `restart`, `status`, `doctor`) route to
  that gateway automatically. If `sandboxes.json` exists but cannot be
  read or parsed, gateway resolution fails loudly instead of routing to
  the active gateway; repair or remove the damaged store and retry.
