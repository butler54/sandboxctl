# Configuration

sandboxctl uses an [XDG-compliant](https://specifications.freedesktop.org/basedir-spec/latest/)
configuration directory with TOML files for both global settings and per-profile
overrides.

## Config Location

The configuration directory defaults to `~/.config/sandboxctl/`. Override it by
setting `XDG_CONFIG_HOME`:

```
~/.config/sandboxctl/          # default
$XDG_CONFIG_HOME/sandboxctl/   # when XDG_CONFIG_HOME is set
```

The directory contains:

```
~/.config/sandboxctl/
  config.toml          # global settings
  profiles/            # per-sandbox profile TOML files
    ai-dev.toml
    dev.toml
```

## Config File

The global config file lives at `{config_dir}/config.toml`. Generate it with:

```bash
sandboxctl config init
```

Full template with all available options:

```toml
# sandboxctl configuration
# See: https://github.com/butler54/sandboxctl

[identity]
# Required: your git identity for commits inside sandboxes
# user_name = "Your Name"
# user_email = "you@example.com"

[defaults]
# model = "claude-sonnet-4-20250514"
# theme = "dark"
# zoom = -1
# agent = "opencode"                     # coding agent: "opencode" (default) or "pi"

[providers]
# provider = "anthropic"                  # "anthropic" (default) or "vertex"
# anthropic_api_key = ""                  # API key for direct Anthropic access
# vertex_project_id = ""                  # Google Cloud project (vertex only)
# vertex_region = "global"               # Vertex AI region (vertex only)

[paths]
# ssh_key = "~/.ssh/sandboxctl_ed25519"
# ca_bundle = ""

[keychain]
# github_service = "sandboxctl-github-token"
# gitlab_service = "sandboxctl-gitlab-token"
# Scoped GitLab services (#392) — see docs/configuration/credentials.md:
# gitlab_read_service = "sandboxctl-gitlab-read-{server}"
# gitlab_bootstrap_service = "sandboxctl-gitlab-bootstrap-{server}"
# gitlab_project_service = "sandboxctl-gitlab-project-{server}-{project}"

[herdr]
# Herdr integration (live-validated against herdr 0.9.5): a herdr workspace
# per sandbox — the coding agent alone in a pane by default (layout = "pane"),
# or the 2-pane cockpit with an interactive sandbox shell right of the agent
# (layout = "cockpit", docs/herdr.md).
# enabled = false          # auto-activate for a plain `open` in an agent mode
# layout = "pane"          # "pane" (agent alone, default) or "cockpit" (agent + sandbox shell)
# binary = ""              # explicit herdr binary path
# min_version = "0.9.5"    # required herdr version floor
# right_ratio = 0.38       # width fraction for the right (shell) pane — cockpit layout only
# attach_on_open = true    # attach `herdr --session sandboxctl` after opening
```

### Section Reference

| Section | Key | Default | Description |
|---|---|---|---|
| `[identity]` | `user_name` | `""` | Git author name used inside sandboxes |
| | `user_email` | `""` | Git author email used inside sandboxes |
| `[defaults]` | `model` | `"claude-sonnet-4-20250514"` | Claude model for new sandboxes |
| | `theme` | `"dark"` | VS Code color theme |
| | `zoom` | `-1` | VS Code zoom level |
| | `agent` | `"opencode"` | Default coding agent for profiles that don't set their own `agent` key (`"opencode"` or `"pi"`) |
| `[providers]` | `provider` | `"anthropic"` | Claude API provider (`anthropic` or `vertex`) |
| | `anthropic_api_key` | `""` | API key for direct Anthropic access |
| | `vertex_project_id` | `""` | Google Cloud project (vertex only) |
| | `vertex_region` | `"global"` | Vertex AI region (vertex only) |
| `[paths]` | `ssh_key` | `"~/.ssh/sandboxctl_ed25519"` | Path to SSH private key |
| | `ca_bundle` | `None` | Path to custom CA certificate bundle |
| `[keychain]` | `github_service` | `"sandboxctl-github-token"` | Keychain service name for GitHub token |
| | `gitlab_service` | `"sandboxctl-gitlab-token"` | Keychain service name for GitLab token |
| | `gitlab_read_service` | `"sandboxctl-gitlab-read-{server}"` | Keychain service pattern for a server's GitLab read PAT ([GitLab Scoped Credentials](credentials.md#gitlab-scoped-credentials)) |
| | `gitlab_bootstrap_service` | `"sandboxctl-gitlab-bootstrap-{server}"` | Keychain service pattern for a server's host-only GitLab bootstrap PAT |
| | `gitlab_project_service` | `"sandboxctl-gitlab-project-{server}-{project}"` | Keychain service pattern for a server's per-project GitLab access token |
| `[herdr]` | `enabled` | `false` | Auto-activate herdr integration for a plain `open` in an agent mode (see [Herdr cockpit](#herdr-cockpit)) |
| | `layout` | `"pane"` | Which layout an integration-on `open` builds: `"pane"` (agent alone) or `"cockpit"` (agent + sandbox shell); `--herdr-cockpit` overrides it |
| | `binary` | `""` | Explicit herdr binary path (empty: discover on `PATH`) |
| | `min_version` | `"0.9.5"` | Required herdr version floor |
| | `right_ratio` | `0.38` | Fraction of the terminal width given to the right (shell) pane (0.1–0.9) — cockpit layout only |
| | `attach_on_open` | `true` | Attach `herdr --session sandboxctl` after building/focusing the workspace |

!!! note "Tilde expansion"
    Paths containing `~` are automatically expanded to your home directory at
    load time. Both `ssh_key` and `ca_bundle` support this.

## Environment Variables

Every config value can be set via environment variables using the `SANDBOXCTL_`
prefix. Nested sections use `__` (double underscore) as a delimiter.

### Naming Convention

The pattern is `SANDBOXCTL_<SECTION>__<KEY>`:

```bash
# [identity] section
export SANDBOXCTL_IDENTITY__USER_NAME="Your Name"
export SANDBOXCTL_IDENTITY__USER_EMAIL="you@example.com"

# [defaults] section
export SANDBOXCTL_DEFAULTS__MODEL="claude-sonnet-4-20250514"
export SANDBOXCTL_DEFAULTS__THEME="dark"

# [providers] section
export SANDBOXCTL_PROVIDERS__VERTEX_PROJECT_ID="my-gcp-project"

# [paths] section
export SANDBOXCTL_PATHS__SSH_KEY="~/.ssh/id_ed25519"
```

### Runtime Overrides

Some `SANDBOXCTL_` environment variables are runtime switches rather than
config-file values — they are not mapped into `config.toml` sections.

| Variable | Values | Effect |
|----------|--------|--------|
| `SANDBOXCTL_OPENSHELL_BACKEND` | `auto` (default), `cli` | Selects the backend for non-interactive gateway operations (script execution, delete). `auto` uses the [openshell Python SDK](https://pypi.org/project/openshell/) when installed (enable with `pip install sandboxctl[sdk]`), falling back to the `openshell` CLI; `cli` always uses the CLI — useful for diagnostics and rollback. The choice is made once per invocation. |
| `SANDBOXCTL_HERDR_ENABLED` | boolean | Force the [Herdr workspace](#herdr-cockpit) on (`1`/`true`) or off (`0`/`false`) for `open`, without touching `config.toml`. Beats `[herdr] enabled`; loses to `--herdr`/`--no-herdr` and to `SANDBOXCTL_NO_HERDR`. An explicit `0` also opts out of the `HERDR_ENV=1` in-pane auto-detection — inside a herdr pane, `SANDBOXCTL_HERDR_ENABLED=0` (like `--no-herdr`/`SANDBOXCTL_NO_HERDR`) is the way to keep a plain open. |
| `SANDBOXCTL_NO_HERDR` | boolean | Herdr kill-switch: when truthy, `open` never activates herdr integration, beating `[herdr] enabled`, `SANDBOXCTL_HERDR_ENABLED`, and the `HERDR_ENV=1` in-pane auto-detection. An explicit `--herdr` still wins (a human typing it is the strongest signal); `--no-herdr` always wins regardless. |

See the [installation section](../../README.md#optional-openshell-sdk-backend) for
the `sdk` extra.

## Gateways

Multiple openshell gateways are supported (for example, a local gateway and
an openshell instance on a Kubernetes cluster). Gateways are **referenced by
name**: each entry points at a gateway registered with the openshell CLI
(`openshell` owns endpoints, TLS, and authentication under
`~/.config/openshell/gateways/<name>/`), so sandboxctl never stores
credential material.

```toml
[gateways.k8s-prod]        # key = the name you use in profiles
# openshell_name = "k8s-prod"   # optional: the registered name, if different
kubernetes = true          # optional type hint: enables cluster-access checks in doctor
```

- **Default**: with no `[gateways]` section and no per-profile `gateway`
  key, every operation targets the CLI's currently active gateway — exactly
  the previous behavior.
- **Routing**: a profile's `gateway = "<key>"` records a sandbox→gateway
  association at creation; every later operation (open, delete, restart,
  status, doctor, connect) targets that gateway regardless of the CLI's
  active gateway. A missing or unreachable gateway is a loud error —
  operations never silently fall back to another gateway.
- **Visibility**: `sandboxctl list`, `status`, and `doctor` cover all
  configured gateways plus the active one; each sandbox row identifies its
  gateway, and unreachable gateways are reported rather than omitted.
- **Secrets**: gateway entries hold only names and a type hint. Provider
  credentials continue to flow through the secure credential store.

### Precedence

Configuration sources are loaded in this order, with earlier sources taking
priority:

1. **Init settings** -- code defaults (lowest priority)
2. **Environment variables** -- `SANDBOXCTL_*` vars override defaults
3. **TOML config file** -- `config.toml` values override both

!!! warning "Precedence order"
    The TOML file has the **highest** priority. If a value is set in both an
    environment variable and `config.toml`, the TOML file wins. To use
    environment variables as overrides, leave the corresponding key commented
    out in `config.toml`.

## Custom OpenAI-compatible providers

The `[opencode]` section can register generic OpenAI-compatible inference
endpoints as first-class providers. Each entry is registered with OpenShell
(profile imported, provider created, endpoint enforced) and becomes a
selectable provider in OpenCode's model picker.

> **Migration note:** the `matilda = true` shorthand was removed (the service
> is no longer free). Declare any OpenAI-compatible provider under
> `[opencode.custom_providers.<id>]` instead.

> **Migration note (#203 item 3):** the `[opencode]` `model`, `build_model`,
> and `plan_model` overrides were removed. The staged host OpenCode config
> (`~/.config/opencode/`) is the single source for provider models and
> agent/model selection (#231); per-profile model overrides go in the
> profile's `[opencode.config]` fragment. `openai_accounts` remains the
> supported explicit account wiring.

```toml
[opencode.custom_providers.my-llm]
base_url = "https://host.example.com/api/v1"   # required, HTTPS only
display_name = "My LLM"                        # optional, defaults to the id
models = ["model-id"]                          # optional model allowlist
api_key_env = "MY_LLM_API_KEY"                 # optional, defaults to MY_LLM_API_KEY style
keychain_service = "sandboxctl-my-llm-api-key" # optional, default shown
```

| Key | Default | Description |
|---|---|---|
| `base_url` | *(required)* | Endpoint base URL. HTTPS only — configuration is rejected otherwise |
| `display_name` | provider id | Friendly name shown in OpenCode's model picker |
| `models` | `[]` | Fallback model allowlist (see *Single source for model lists* below) selectable as `<provider-id>/<model-id>` |
| `api_key_env` | `<ID>_API_KEY` (uppercased id, symbols → `_`) | Env var exported into the sandbox holding the API key. Must not collide with a sandboxctl-managed credential/env var (`GITLAB_TOKEN`, `GITHUB_TOKEN`, `MLFLOW_TRACKING_URI`, an OpenAI account alias, …) or another provider's key |
| `keychain_service` | `sandboxctl-<id>-api-key` | Credential-store service name |
| `builtin_override` | `false` | pi only: allow a provider id that collides with a pi built-in id. Off by default because pi overlays `models.json` onto its built-in catalog, which would authenticate and expose built-in models the profile did not configure |

Every **configured** custom provider must have a unique `api_key_env` — including
providers that are currently disabled or out of a profile's scope. A profile can
change without re-reading credentials, so allowing two providers to share one
variable would let a provider switch reuse the previous provider's exported key
for the new endpoint. Reuse is rejected before any credential is injected.

Custom provider ids are also validated against sandboxctl's built-in gateway
provider names and profile ids/types. `github`, `google-vertex-ai`,
`vertex-claude`, `anthropic-direct`, and the upstream `anthropic` profile type
used by `anthropic-direct` are reserved for the managed
GitHub/Vertex/Anthropic integrations: a custom provider that generates one of
those identities is rejected before create writes a provider profile. Only
providers in the active profile/agent scope are validated, so a pi-only
provider cannot block an unrelated OpenCode profile; `sandboxctl setup` skips a
reserved canonical registration with a warning. pi's agent-scoped spelling of
the same id is distinct and remains valid.

`doctor --fix` publishes a provider change in a safe order: it injects the new
provider keys, pushes the regenerated agent config, and only then revokes
out-of-scope exports. If any injection fails, no config is pushed and nothing is
revoked. A config push failure also skips revocation, so the live config keeps
matching its previous credentials. **Already-running shells keep the
environment they had when they started**: `.bashrc` is only read by new shells,
so existing sessions must be re-sourced (`exec bash`) or the sandbox restarted
to observe a changed provider key. The regenerated pi/opencode config is read
per process, but a shell that was started earlier still exports the old value.

pi also reads its own credential store at `/sandbox/.pi/agent/auth.json` and gives
a stored credential precedence over the generated `${<api_key_env>}` reference.
sandboxctl never writes that file, so it fails closed when the store already has
an entry for a generated provider id (including the built-in `openai` account
alias). Remove the entry inside the sandbox (`pi /logout <provider>` or delete
that provider's object from `auth.json`) and configure the provider through
sandboxctl instead of `pi /login`. This prevents a stored key from being sent to
a changed endpoint.

**Single source for model lists.** The host OpenCode config
(`~/.config/opencode/config.json`, `opencode.jsonc`, or `opencode.json` —
the same file staged into the sandbox) is the **single source of truth** for
a custom provider's model list *and* its per-model metadata (`limit`,
`capabilities`, names, …) whenever it declares that provider under
`provider.<id>` (or the plural `providers.<id>`). `config.toml` remains
responsible for credentials, `base_url`, and keychain wiring, and its
`models` allowlist is only a **fallback** for providers the host OpenCode
config does not declare.

Precedence and warnings:

- Host OpenCode config declares the provider → its model list and per-model
  metadata are injected verbatim; `config.toml`'s `models` and
  `context_windows` for that provider are ignored.
- Host OpenCode config does not declare the provider → the `config.toml`
  `models` allowlist applies, with `context_windows` supplying per-model
  context limits.
- Both declare the provider with *different* model lists → sandbox creation
  emits a warning naming the provider (the host OpenCode config wins) and
  `sandboxctl doctor` flags the drift under *Provider model drift*.
- An unparsable host config is never fatal: sandboxctl warns and falls back
  to the `config.toml` model lists. JSONC (comments, trailing commas) is
  tolerated.

**Per-model context windows.** The optional `context_windows` table declares a
context window size (in tokens) per model ID:

```toml
[opencode.custom_providers.my-llm.context_windows]
"model-id" = 1000000  # context window in tokens
```

Without an entry, OpenCode assumes roughly 200k tokens for unknown models —
large-context models get silently truncated, so declare a window for them.
When the provider's `models` allowlist is set, every `context_windows` key
must appear in it (configuration is rejected otherwise); with an empty
allowlist any model ID may be used, since the provider exposes the catalog.
Values must be positive integers.

**Credential storage.** The API key is read from the host credential store
(macOS Keychain; `secret-tool` on Linux) before sandbox creation. Store it
with the corresponding CLI, for example on Linux:

```bash
secret-tool store --label='sandboxctl my-llm' \
  service sandboxctl-my-llm-api-key account "$USER"
```

**Fail closed.** Creating a sandbox fails with an error when a configured
custom provider's credential is missing from the credential store — a
selected provider is never silently skipped. Run `sandboxctl setup` (which
registers any providers whose credentials exist) and `sandboxctl doctor`
reports missing entries under *Custom providers*.

**Credential scoping (#240).** When the sandbox's profile (or the host
`[opencode]` section) sets a non-empty `enabled_providers` allowlist, only the
enabled providers' API keys are injected — out-of-scope keys are never read
from the credential store, and `doctor` does not demand or fix them. With an
empty allowlist every configured credential is injected (backward compatible).
`disabled_providers` wins over the allowlist. See
[Credentials](credentials.md#opencode-providers-and-models).

## Herdr cockpit

The `[herdr]` section configures the
[Herdr](https://herdr.dev/tui/) integration that `sandboxctl open` can
activate: a herdr workspace per sandbox with the coding agent in a pane —
alone by default (`layout = "pane"`), or with an interactive sandbox shell
on the right in the 2-pane cockpit (`layout = "cockpit"`) (see
[the open command](../commands/open.md#herdr-integration-herdr-herdr-cockpit) and the
[Herdr guide](../herdr.md) for installing herdr, the end-to-end
walkthrough, and the known limitations).

> **Migration note (#378):** the default herdr layout flipped. Before the
> single-pane workspace, `[herdr] enabled = true` (and `--herdr`) built the
> 2-pane cockpit, so `right_ratio` sized its shell pane. They now build the
> single-pane workspace; set `layout = "cockpit"` to keep the cockpit. A
> config that sets `right_ratio` without naming a `layout` auto-resolves
> `layout = "cockpit"` at load time (with a warning), so it keeps the
> cockpit it had; a config that enables herdr without an explicit `layout`
> key — or sets `right_ratio` while the layout resolves to `"pane"` — emits
> a load-time warning naming the flip. The `HERDR_ENV=1` in-pane
> auto-activation is a
> related flip: an agent-mode `open` inside a herdr pane now activates
> integration even with `enabled = false`, and the first such activation
> prints a one-time notice naming that change and every opt-out. Both
> flips ship without a deprecation cycle by explicit decision (tracked in
> [#378](https://github.com/butler54/sandboxctl/issues/378)): the
> major-version cut of this release is the migration signal, and the
> opt-outs (`layout = "cockpit"` / `--herdr-cockpit`, `--no-herdr`,
> `SANDBOXCTL_NO_HERDR`, `SANDBOXCTL_HERDR_ENABLED=0`,
> `auto_in_pane = false`) are the escape hatches.

```toml
[herdr]
enabled = false          # auto-activate herdr for a plain `open <name>` in an agent mode
auto_in_pane = true      # HERDR_ENV=1 in-pane auto-detection; `false` keeps in-pane opens plain
layout = "pane"          # "pane" (agent alone, default) or "cockpit" (agent + sandbox shell)
binary = ""              # explicit herdr binary path (default: discover `herdr` on PATH)
min_version = "0.9.5"    # required herdr version floor
right_ratio = 0.38       # fraction of the terminal width given to the right (shell) pane — cockpit only
attach_on_open = true    # attach `herdr --session sandboxctl` after building/focusing the workspace
```

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Auto-activate herdr for a plain `open <name>` in an agent mode (OpenCode, pi, Claude Code). `--shell`, `--code`, `--code-only`, and `--opencode-server` never auto-activate; applies to `sandboxctl open` only — `create`'s auto-open never builds a workspace |
| `auto_in_pane` | `true` | Whether the `HERDR_ENV=1` in-pane auto-detection activates integration (see [precedence](#precedence)). `false` is the persistent opt-out for exactly that layer: an agent-mode `open` inside a herdr pane stays plain unless a stronger layer (`--herdr`/`--herdr-cockpit`, `SANDBOXCTL_HERDR_ENABLED=1`, `enabled = true`) turns integration on. An explicit `--herdr` always works regardless |
| `layout` | `"pane"` | Which layout an integration-on open builds: `"pane"` — the agent alone in the workspace's root pane — or `"cockpit"` — the agent left, a sandbox shell right. The `--herdr-cockpit` flag overrides it per invocation (it implies `--herdr`) |
| `binary` | `""` | Explicit herdr binary — an absolute path or a `PATH` name; `~` is expanded. Empty discovers `herdr` on `PATH` at call time |
| `min_version` | `"0.9.5"` | Required herdr version floor (dotted, at least two components). Only ever raises the built-in 0.9.5 minimum — a lower value is clamped. Applies to every herdr consumer that talks to herdr: `open --herdr`, `herdr status`/`herdr close` once a workspace is recorded, and the `doctor` Herdr section |
| `right_ratio` | `0.38` | Fraction of the terminal width given to the right-hand (shell) pane, cockpit layout only. Must be between 0.1 and 0.9 (inclusive). A config that sets it without naming a `layout` auto-resolves `layout = "cockpit"` at load time (with a warning) — before the single-pane default it was load-bearing; setting it while the layout is explicitly `"pane"` warns that the key is inert |
| `attach_on_open` | `true` | After building (or re-verifying and focusing) the workspace, run the bare TUI `herdr --session sandboxctl` in the current terminal; `open` exits with the TUI's exit status. Skipped when already inside a herdr pane |

### Precedence

Whether one `open` activates herdr integration is resolved before any health
check or herdr call, with this precedence (highest first):

1. **`--no-herdr`** — the explicit opt-out; always wins, silently;
2. **`--herdr` / `--herdr-cockpit`** — the explicit opt-ins; beat every env
   switch (`--herdr-cockpit` implies `--herdr` and selects the cockpit
   layout);
3. **`SANDBOXCTL_NO_HERDR`** — the env kill-switch;
4. **`SANDBOXCTL_HERDR_ENABLED=0`** — an explicit env opt-out, which also
   beats the in-pane auto-detection below (a user who forced herdr off for
   their shell/profile meant it there too);
5. **`HERDR_ENV=1` / `TERM_PROGRAM=herdr`** — auto-detection inside a herdr pane (agent modes
   only): the open runs where herdr is already running, so integration is
   free; `[herdr] auto_in_pane = false` is the persistent opt-out for
   exactly this layer;
6. **`SANDBOXCTL_HERDR_ENABLED=1`** — the env enable-switch;
7. **`[herdr] enabled`** — the config default.

Every *on* decision — the `HERDR_ENV=1` auto-detection included — is gated
on an interactive context (see below); an open inside a real herdr pane is
interactive, so the in-pane flow is unchanged there.

| `[herdr] enabled` | `SANDBOXCTL_HERDR_ENABLED` | `SANDBOXCTL_NO_HERDR` | `HERDR_ENV` | CLI flags | Workspace? |
|---|---|---|---|---|---|
| `false` | – | – | – | – | no |
| `true` | – | – | – | – | **yes** |
| `false` | – | – | – | `--herdr` | **yes** |
| `false` | – | – | – | `--herdr-cockpit` | **yes** (cockpit layout) |
| `false` | – | – | `1` | – | **yes** (agent modes, in-pane, interactive contexts) |
| `false` | `1` | – | – | – | **yes** |
| `false` | `0` | – | `1` | – | no (an explicit off beats in-pane detection) |
| `true` | `0` | – | – | – | no |
| `true` | `0` | – | `1` | – | no (an explicit off beats in-pane detection) |
| `true` | – | `1` | – | – | no |
| `true` | `1` | `1` | – | – | no (kill-switch beats the enable-switch) |
| any | any | `1` | `1` | – | no (kill-switch beats in-pane detection) |
| any | any | any | any | `--herdr` | **yes** (an explicit flag beats every env switch) |
| any | any | any | any | `--no-herdr` | no (always wins) |

A mistyped runtime switch (`SANDBOXCTL_NO_HERDR=maybe`) fails `open` with an
actionable error instead of silently reading as off.

`[herdr] auto_in_pane = false` (default `true`) disables the in-pane
auto-detection row above: with it, an agent-mode `open` inside a herdr pane
stays plain — the persistent, declarative way to decline the in-pane flip
(#380 review) — while every stronger layer (`--herdr`/`--herdr-cockpit`,
`SANDBOXCTL_HERDR_ENABLED=1`, `[herdr] enabled = true`) still turns
integration on.

### Non-TTY and CI contexts

Any *on* decision that would build a workspace — `--herdr` included — is
**inert** when the context is not
an interactive terminal: **both `stdout` and `stdin` must be TTYs** (the
workspace's panes write to stdout and the attached TUI reads stdin), and no CI
environment may be detected. CI is detected via truthy `CI` / `GITLAB_CI` /
`GITHUB_ACTIONS` values — an explicit `CI=0` or `CI=false` means *not* CI
for that variable (each is parsed on its own, so `CI=0` does not veto a
truthy `GITHUB_ACTIONS` on a GitHub runner).
When inert, `open` prints a note and continues with the plain (non-herdr)
open: sandboxctl never force-spawns a herdr server under CI. The note fires
only for opens that could have hosted a workspace (a plain agent open) — a
`--shell`/`--code` open prints nothing. The in-pane `HERDR_ENV=1` layer is
gated the same way as every other *on* decision: an open inside a real
herdr pane is interactive (both streams are TTYs, no CI), so auto-detection
activates there, while a stray `HERDR_ENV=1` in a script or CI context
stays inert — no workspace, no server, and no detection-hint re-exec.
The workspace's own
pane commands carry `--no-herdr`, so the opens running inside its panes
never re-activate integration even with `enabled = true`.

Note that `enabled = true` applies to `sandboxctl open` only: `create`'s
auto-open after a successful create never builds (or attaches) a workspace —
run `sandboxctl open <name>` afterwards to get one.

### Future keys

`extra_panes` (additional panes beyond the layout's own) is **deferred**:
no layout builds extra panes today. The key is accepted by the schema
(a list of pane names) so a config carrying it keeps loading on every
sandboxctl version, and loading such a config emits a clear warning that the
configured panes are ignored — the feature is not implemented yet. When it
is, the panes will be configured through `layout` rather than a separate
key.

## Config Commands

| Command | Description |
|---|---|
| `sandboxctl config init` | Create a default `config.toml` in the config directory |
| `sandboxctl config show` | Display current resolved configuration values |
| `sandboxctl config path` | Print the path to `config.toml` |
