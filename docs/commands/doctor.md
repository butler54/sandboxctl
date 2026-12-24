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
| `--fix` | Re-inject credentials, repair inbound SSH, re-sync the sandbox CA trust bundle, and hot-reload drifted network policy. Filesystem-policy drift requires `sandboxctl restart`. | `False` |
| `--no-recover` | Skip auto-recovery, diagnose only. | `False` |
| `--all` | Check or fix every running sandbox. | `False` |
| `--herdr` | Add Herdr workspace diagnostics: per-pane agent detection summary and agent-manifest parity for every sandbox with a recorded workspace (or `NAME` when given). | `False` |

`doctor --fix` re-reads credentials from the host store and replaces existing
exports in the sandbox profile, so rotated credentials are refreshed without
recreating the sandbox.

## GitHub PAT pair checks

The GitHub PAT check (#391) validates the fine-grained PAT pair per the
profile's `[credentials] github` mode (see
[credentials](../configuration/credentials.md#github-fine-grained-pat-pair-read-write)):

* `"read"` (and the legacy `true`) requires a valid fine-grained Read PAT
  (`sandboxctl-github-read-pat`); `false` disables the check for that
  profile.
* `"merge"` additionally requires the Write PAT
  (`sandboxctl-github-write-pat`) with push coverage of every repo in the
  profile's `[repos]`. Repos the token cannot see (403/404 — typically an
  org personal-access-token policy) are reported distinctly from repos with
  insufficient permission, and the offending repos are listed.
* When a merge-mode profile is in scope, a Write PAT that also grants push
  outside every profile's `[repos]` is reported as an **excess-coverage
  warning** (it widens the write boundary the pair exists to enforce). The
  audit only runs in that configuration: a stored Write PAT that no
  merge-mode profile requires is not validated.
* Recorded expiry metadata (`credentials-meta.json`) warns within 14 days
  of the expiry date and fails once expired.
* A legacy account-wide classic PAT (`sandboxctl-github-token`) stored
  without a Read PAT produces a **deprecation notice** pointing at the
  credentials documentation.

`doctor --fix` injects the Read PAT (falling back to the legacy token for
not-yet-migrated setups) via `gh auth login`.

The host checks include *Provider model drift*: for every custom provider
declared in both `config.toml` and the host OpenCode config, differing model
lists are flagged (the host OpenCode config wins at create time — see *Single
source for model lists* in the [configuration
reference](../configuration/index.md#custom-openai-compatible-providers)).
The check is informational and never fails; with no host OpenCode config it
passes silently.

For profiles with `agent = "pi"`, the profile readiness section runs the
same generation plan as `create`, so doctor cannot report ready when create
would fail. It checks that at least one custom provider or in-scope OpenAI
account is enabled, that every enabled provider has models (configured or
from the optional host `~/.pi/agent/models.json`), and that generated config
validates against pi's schema. Missing models fail with `pi-models-<id>`; a broken host metadata
file fails with `pi-models-json`.

Credential-isolation failures use the same markers as create: duplicate
`api_key_env` values across **all configured custom providers** (not just the
profile's enabled set — a provider switch must never reuse another provider's
exported key), account-alias collisions (account aliases are tracked separately
from custom provider ids, so a custom provider named `openai` cannot borrow an
account key), and `api_key_env` values that collide with a sandboxctl-managed
credential (`GITLAB_TOKEN`, `GITHUB_TOKEN`, `ANTHROPIC_API_KEY`,
`OPENCODE_SERVER_PASSWORD`, ...) report `pi-env-<id>`; a variable that would
authenticate a built-in pi provider reports `pi-builtin-<id>` (shared built-in
variables are always rejected). A custom provider id that collides with a pi
built-in id is rejected unless the provider explicitly sets
`builtin_override = true`, because pi overlays `models.json` onto the built-in
catalog and would leave unconfigured built-in models selectable and
authenticated by the generated key. The managed-variable collision check also
runs for OpenCode sandboxes before any credential fix, so doctor cannot
overwrite a provider key with the GitLab PAT (or vice versa). Host providers
are never copied, so a host endpoint or literal key cannot make readiness
fail; only matching per-model metadata is read.

Settings are validated through the same plan: a stale host `defaultProvider`
is replaced by a generated enabled provider, a built-in `openai` default must
resolve in the OpenAI catalog for the sandbox's detected pi release (a
profile-local Containerfile is unverified before launch, so an unknown
release validates model shape only and warns rather than rejecting against
the wrong catalog), with or without a
scoped `[opencode.openai_models].<account>` list, and symlinked or unreadable
`settings.json`, `advisor.json`, or `APPEND_SYSTEM.md` files are rejected. A
missing scoped OpenAI account credential reports `pi-credential-openai`,
matching create's pre-provisioning check. `doctor --fix` validates the
complete pi plan (providers, env-var uniqueness/collisions, models, defaults,
and the scoped account credential) before it mutates any credential; an
invalid plan fails without changing secrets. It also fails closed when
`/sandbox/.pi/agent/auth.json` already stores a credential for a generated
provider id: pi gives stored credentials precedence over the generated
endpoint-versioned env reference, so a stored key would be used (and could be
sent to a changed endpoint). Remove the entry with `pi /logout <provider>` (or
delete that provider's object from `auth.json`) and configure it through
sandboxctl.

A valid plan is re-staged and the scoped custom-provider and OpenAI account
credentials are re-injected, so rotated keys reach a running pi sandbox. Every
in-scope custom-provider credential is read before any mutation. Provider
credentials and agent config are published in a safe order: inject new keys,
push the regenerated config, then revoke out-of-scope exports. If any
injection fails, doctor aborts before the push and revocation, so the live
config still matches its old credentials.

The pi config push is atomic: models.json and settings.json are uploaded to a
private staging directory and committed together with rollback. The rollback
journal records each file **before** it is moved. Doctor reports the actual
outcome:

- **rolled back** — the commit script verified every touched file was restored;
  the live pair is its previous contents.
- **committed** — the files were committed and a later step failed; the live
  pair already uses the new config.
- **unknown** — a transport failure, a lost commit response, or an
  unverified rollback; inspect `/sandbox/.pi/agent` before relying on either
  the previous or new credential references.

Re-run after fixing the error, or recreate the sandbox. A failure after the
files were committed is reported as **committed**, including a failed
post-commit OpenAI account injection; it is never described as "before
commit".

pi custom-provider credentials are named by provider and endpoint (see
[pi provider credentials](../configuration/credentials.md#pi-provider-credentials-endpoint-versioned)).
OpenShell attaches a sandbox's providers and egress rules at creation time, so
`doctor --fix` refuses an endpoint change, a credential-reference change, or a
provider add/remove on a running sandbox and tells you to recreate it. This
happens before credentials are injected or config is published, so a reported
success can never leave a stale egress rule behind. Same-endpoint key rotation
keeps the same variable name and still applies live. For a rotated key,
already-running shells keep their old environment (`.bashrc` is read only at
shell start): restart or re-source them (`exec bash`).

The same rule applies to OpenCode custom providers. Create records the
provider ids, `baseURL`s, and credential references the gateway attached in
the sandbox association, and doctor compares the desired set against that
record. A provider add/remove, endpoint change, or credential-reference change
on a running sandbox is refused before publishing — including a provider that
was disabled at create: its block may already be declared in the live
`OPENCODE_CONFIG_CONTENT`, but there is no gateway attachment or egress rule
behind it. The record is versioned. Only a current-version record written at
create, with identities verified against the providers the gateway actually
registered, is trusted. A missing, older-schema, or damaged record is
**unknown**. Declared provider blocks, the live provider scope, and the live
config are mutable and are never accepted as attachment evidence. For an
unknown state, any re-push that would declare a gateway-attached custom
provider requires recreation. A push that declares no custom providers has no
attachment *addition* to prove, but it may only proceed if it also removes no
endpoint-bearing provider declared in the live config: without the record, a
removal cannot be proven safe, and the gateway attachment/egress rule (plus
its credential export) would remain behind. Before injecting any provider key, doctor
also compares the live provider mapping: reusing a variable that a different
live provider/endpoint owns is refused, because a later config-push failure
could otherwise hand the new key to the old endpoint.

The profile's `[opencode.config]` fragment is deep-merged after the generated
provider blocks, so doctor validates the managed identity before injecting a
key. A managed provider's `baseURL` and `apiKey` are sandboxctl-owned: a
fragment may change model metadata/limits, but an endpoint or
credential-reference change (including borrowing another provider's or an
OpenAI account's credential, or a trailing-slash alias of another endpoint) is
refused. A new provider block may not alias a managed endpoint/credential
either.

Agent identity comes from the agent persisted in the sandbox association at
creation. Only an explicit `policy sync --profile <profile> --repair-agent`
may replace it; an ordinary `policy sync --profile` preserves the recorded
identity even when the profile was edited. Identity is not inferred from the
absence of `/sandbox/.pi/agent/models.json` and never follows the profile's
current, user-editable `agent` value: a partially staged pi sandbox still
validates and re-stages the pi plan instead of being treated as OpenCode.
Editing a profile from opencode to pi (or back) contradicts the recorded
identity and makes `doctor --fix` fail closed with an `agent identity` result
without changing credentials. Legacy associations without a recorded identity
fall back to the profile, except that explicit OpenCode markers contradicting
a pi profile fail closed until the sandbox is recreated or explicitly
repaired. When the recorded/profile identity and explicit filesystem markers
disagree, or when no identity resolves and no unambiguous marker exists,
`doctor --fix` also fails closed and changes no credentials. `doctor` also logs a warning for a pi profile that sets
`[opencode.config]` — pi reads its own staged `~/.pi/agent` configuration, so
that fragment is silently ignored.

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
from the host, strictly (`StrictHostKeyChecking=yes`, `BatchMode=yes`), and
reports which alias resolved. The strict probe never records or pre-trusts a
key on the diagnostic path. `doctor --fix`:

- regenerates the sandbox's block from `openshell sandbox ssh-config` (fixing
  stale `ProxyCommand` paths and old host-key directives), but only when the
  existing block's route matches the snippet: a different ProxyCommand argv
  (binary path excluded) or different HostName/Port/User is refused and the
  file is left unchanged, because the exact alias can name a sandbox on
  another gateway,
- adds the `# sandboxctl-managed-sandbox: <name>` ownership marker, including
  for a pre-2.x unmarked dotted alias when the live sandbox set proves no
  colliding `<name>.<workspace>` sandbox exists on any configured gateway,
- trusts the host key on first connect (`ssh -o StrictHostKeyChecking=accept-new`)
  into the block's per-sandbox `UserKnownHostsFile`, then verifies the alias
  with a strict probe against the effective SSH config, and
- does **not** prune stale blocks automatically. The shared config spans
  workspaces and gateways, so absence cannot be proven remotely; remove stale
  blocks manually if needed. Automatic pruning is deferred to #367.
- repairs **one named sandbox per invocation**. Fleet SSH repair is not
  automated yet: run `sandboxctl doctor <name> --fix` for each sandbox. A
  scoped fleet sweep is tracked in #368.

An unmarked dotted alias is still refused when a colliding sandbox name
exists; add the ownership marker manually in that case. See
[SSH troubleshooting](../troubleshooting-ssh.md) for the full alias chain and
manual fix steps.

## CA Bundle

For every checked sandbox, doctor reports a *CA Bundle* section covering the
sandbox's trust bundle, `/sandbox/.ca-bundle.pem`. The bundle is composed once
at sandbox creation from the system public roots (`/etc/ssl/certs/ca-certificates.crt`
plus the per-cert stores `/etc/ssl/certs/*.pem` and
`/usr/share/ca-certificates/mozilla/*.crt`), the sandbox's then-current
OpenShell supervisor CA material (`/run/openshell-supervisor-ca/material/ca.crt`
and `ca-bundle.crt`), the
`/etc/openshell-tls` CAs, and the host-configured `[paths] ca_bundle` /
`[tls] ca_paths` files — the same composition as the `doctor --fix` rebuild.
When the supervisor CA rotates afterwards (host
reboot / OpenShell upgrade), existing sandboxes keep trusting the old
generation, so gateway-inspected TLS egress fails verification while the
host-side check stays green (#374).

The section combines two validations:

- a **host-side check** that the configured `ca_bundle` / `ca_paths` files
  exist, and
- a **sandbox freshness probe** that runs inside the sandbox and verifies
  the current supervisor CA against the bundle, and that the bundle still
  carries the sandbox's public CA roots (after a rotation the supervisor can
  replace `/etc/ssl/certs/ca-certificates.crt` with an internal-only bundle,
  which would silently break public passthrough egress).

Possible outcomes per sandbox:

- `✓` — the bundle is present, trusts the current supervisor CA, and retains
  the public roots;
- `✗` — drift: the bundle is missing, stale (supervisor CA no longer
  trusted), or missing its public roots, each with a `--fix` hint;
- `?` — indeterminate: the sandbox has no supervisor CA to compare against
  (the public roots are still verified — only supervisor-CA freshness is
  unverifiable), lacks `openssl` or its `verify` command does not support
  `-no_check_time` (only the public-roots check needs the flag — the
  supervisor-CA check runs first, so a stale supervisor CA is still
  reported as `✗`), or has an empty/unreadable per-cert public-root store,
  so freshness cannot be verified. The check still passes
  (the report is advisory) but is rendered with a distinct symbol so an
  unverifiable bundle is never mistaken for a verified-current one. An
  unreachable sandbox degrades to a note the same way.

`doctor --fix` re-syncs the bundle before the fail-closed
provider-identity/attachment gates, so sandboxes those gates refuse (for
example sandboxes created before the provider-attachment-record feature)
are still repaired when their bundle has actually drifted: a bundle that
still verifies the live supervisor CA and the public roots is left
untouched, and so is a bundle whose freshness could not be verified
(indeterminate probe states — no supervisor CA, missing `openssl`,
unreadable public-root store, an unexpected probe code, or a failed
probe) — the pre-gate rebuild runs only on confirmed drift, so a sandbox
the gates refuse keeps the host CA material it has carried since creation
unless drift is established. Missing public roots is confirmed drift even
when the supervisor CA is absent — the public-root check runs
independently of the supervisor-CA presence, and the rebuild does not
require the supervisor CA. Least-privilege ordering: when drift forces a
pre-gate re-sync it rebuilds the bundle from the platform components only
(system public roots + supervisor CA + `/etc/openshell-tls`); the
host-configured `ca_bundle` / `ca_paths` contents and the
`/sandbox/.bashrc` TLS env-var block are only injected after the gates
pass — and a drift repair that removed previously-present host CA
territory says so in its result (checked against the pre-rebuild bundle,
so a bundle that verifiably carried none of the host-configured material — for
example because `ca_paths` was configured after sandbox creation — is not
reported as losing it; a bundle that carried *any* of it, even an older
subset of a since-grown host CA set, is). The re-sync sources public
roots from the per-cert stores (`/etc/ssl/certs/*.pem`,
`/usr/share/ca-certificates/mozilla/*.crt`) as well as
`/etc/ssl/certs/ca-certificates.crt`, because the supervisor may have
replaced the latter.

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

## Herdr

Every doctor run includes a *Herdr* section for the
[Herdr TUI](herdr.md) (the optional cockpit host), and `--herdr` adds a
per-sandbox agent summary. The section is **advisory**: herdr is optional,
so no herdr state — absent binary, below-floor version, or a down server —
changes the doctor exit status. See the
[Herdr guide](../herdr.md) for installing and validating the right
herdr product and the channel-correct update discipline behind the guidance
below.

The default section checks, in order:

- **Binary presence and version floor.** `herdr --version` is parsed
  against the configured `[herdr] min_version` (never a hardcoded
  constant; see the
  [configuration reference](../configuration/index.md#herdr-cockpit)).
  An absent binary is a single informational line with the install
  channels. A below-floor version (or a `--version` the CLI rejects or
  that cannot be parsed) is a warning whose upgrade guidance follows the
  **install channel**: brew/mise/nix installs are told to update through
  their package manager (`brew upgrade herdr`, `mise upgrade herdr`,
  `nix profile upgrade --all`) — never `herdr update` — while a direct
  install may use `herdr update`; an unknown channel gets the neutral
  https://herdr.dev/tui/docs/install/ page.
- **Server state, as data.** `herdr --session sandboxctl status server
  --json` is parsed for `running` / `version` / `server_binary_stale` —
  never exit codes, which say nothing about readiness. A server that is not
  running is reported with the exact start command (bare `herdr --session
  sandboxctl server`, foreground in a second terminal); a stale server
  binary (the running server predates the CLI) is a separate warning.
  "Binary/version unavailable" and "server not running" are always distinct
  lines.
- **Install-channel awareness.** The *resolved* binary path (symlinks
  followed) names the install channel — Homebrew Cellar, mise, nix store,
  or direct — resolved independently of the version gate, so even a
  below-floor binary gets channel-correct guidance. Package-manager
  channels (and a stale server binary) get the update discipline: update
  through the channel, never `herdr update`, which package-manager
  installs do not support.

The check talks only to the local binary and its local session socket:
the default doctor run makes no network calls for herdr.

### `doctor --herdr`

With `--herdr`, doctor adds a *Herdr Agents* section. It first reports
**agent-manifest parity** — a host-level check that renders even on a
fresh machine with no recorded workspaces: `herdr --session sandboxctl
server agent-manifests --json` is compared against the agent kinds
sandboxctl workspaces launch (`pi` and `opencode`), so a missing manifest
(detection for that kind cannot work) is visible before the first herdr
workspace is ever opened.

Then, for `NAME` when given, otherwise for **every sandbox with a
recorded herdr workspace** (running or not), it reports each workspace
pane's detected agent. The verbs are pane-keyed (`herdr --session
sandboxctl agent get <pane>` / `agent explain <pane>`, matching the [open
documentation](open.md#herdr-integration-herdr-herdr-cockpit)): the agent kind, the
detection state machine's final state, and the manifest source/version
from `agent get` (falling back to the `agent explain` object when the live
`AgentInfo` omits it), plus the detection trail from `agent explain`.

Dead panes (whose listed agent is stale knowledge, not a live
confirmation), gone workspaces (rebuilt on the next `open --herdr`), a
down server, a failed detection listing (per-pane agent state *unknown* —
never misread as "no agent detected"), and an absent binary are all
reported as advisory lines with the exact remediation. Only detection
facts are rendered — never raw herdr payloads — and every herdr-sourced
free text (including the explain conclusion/steps, which may echo pane
process argv/env) passes through sandboxctl's credential redaction.

## Status

Implemented.
