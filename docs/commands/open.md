# sandboxctl open

Open an existing sandbox. By default this launches the coding agent recorded
when the sandbox was created (OpenCode unless the association says `pi`),
resuming the most recent session in the sandbox's default workspace. The
recorded identity wins over the profile's current `agent` key; the profile is
only used for legacy associations with no recorded identity. If a profile was
edited to a different agent, `open` keeps the recorded agent and prints
`--repair-agent` guidance instead of launching an agent the sandbox was not
configured for.

## Usage

```
sandboxctl open NAME [--new] [--shell | --code-only | --claude-only | --pi-only | --code | --opencode-server | --herdr]
```

## Arguments

| Name | Description | Required |
|------|-------------|----------|
| `NAME` | Sandbox name | Yes |

## Options

| Flag | Description |
|------|-------------|
| `--new` | Start a fresh agent session instead of resuming the most recent one |
| `--shell` | Open an interactive shell |
| `--code-only` | Open VS Code only |
| `--claude-only` | Open Claude Code (legacy, deprecated — prefer pi/OpenCode) |
| `--pi-only` | Open the pi coding agent |
| `--code` | Open VS Code and the sandbox's recorded coding agent (OpenCode by default; pi for pi sandboxes) |
| `--opencode-server` | Start the OpenCode server (waits for an authenticated 2xx) and set up an SSH port-forward; requires `OPENCODE_SERVER_PASSWORD` on OpenCode v2 |
| `--herdr` | Open in a [Herdr](https://herdr.dev/tui/) cockpit: the recorded coding agent in one pane, an interactive sandbox shell in the other. Beats `[herdr] enabled` and the `SANDBOXCTL_*` env switches |
| `--no-herdr` | Never open the Herdr cockpit — always wins over `--herdr`, `[herdr] enabled`, and `SANDBOXCTL_HERDR_ENABLED` |

## Session behavior

- **Default** (`sandboxctl open NAME`): the recorded coding agent resumes
  the most recent session in the sandbox's default workspace — OpenCode runs
  `opencode -c` unless the sandbox was created as pi, in which case pi
  runs. An edited profile does not change this; use `--repair-agent` only
  after verifying the sandbox's real agent. If there is no prior session (for example on a freshly created
  sandbox), a new session starts automatically. Claude Code mode behaves the
  same way (`claude --continue`, falling back to a fresh session), and so
  does pi mode (`pi --continue`, falling back to a fresh session).
- **`--code`** (`sandboxctl open NAME --code`): opens VS Code and then the
  sandbox's recorded coding agent in the current terminal — OpenCode by
  default, pi for pi sandboxes. Explicit agent flags (`--pi-only`,
  `--claude-only`) override the recorded agent and launch only that agent;
  `--code-only` launches VS Code alone.
- **`--new`** (`sandboxctl open NAME --new`): a fresh session starts and the
  most recent session is left untouched for later resumption. With
  `--claude-only` or `--pi-only` this skips the resume attempt; with the other
  modes (`--shell`, `--code-only`, `--code`, `--opencode-server`) the flag has
  no effect.
- **Failure fallback**: if OpenCode (or Claude Code, or pi) cannot start, the
  command falls back to an interactive shell and prints the command to run
  manually inside the sandbox.

## OpenCode server mode (`--opencode-server`)

`sandboxctl open NAME --opencode-server` starts `opencode serve` inside the
sandbox (port 4096, bound to 0.0.0.0) and forwards it to the host with
`ssh -fNL`. The lifecycle is hardened so a successful command means a
usable server:

- **Readiness**: after starting `opencode serve`, the command probes
  `http://localhost:4096/api/info` inside the sandbox with backoff (up to
  ~30s) and requires a **2xx** before reporting success. OpenCode v2
  protects `/api/info` and generates a server password by default, so an
  unauthenticated 401/403 means the server is *listening* but not usable.
  When `OPENCODE_SERVER_PASSWORD` is configured the probe sends basic auth
  (`opencode` user) using the caller's host credential, read from stdin so
  the secret never appears in the exec script or output. A rejected
  credential fails the command with guidance (including when an existing
  server was started with a different password) instead of trusting a
  stale password cached in the sandbox `.bashrc`. With no password
  configured, a 401/403 fails immediately with guidance to set
  `OPENCODE_SERVER_PASSWORD` and re-run. On timeout, the command stops the
  server it started, prints a redacted log tail, and exits non-zero.
- **Idempotency**: if a server already answers `/api/info` with a usable
  2xx response, no second `opencode serve` is started — the tunnel is
  simply (re-)established. An existing server that rejects authentication
  fails the command instead of starting a duplicate.
- **Tunnel**: the forward uses `ExitOnForwardFailure=yes` and captures ssh
  stderr, so a failed forward is surfaced (with the failing command)
  instead of silently succeeding. If host port 4096 is already in use, the
  next free host port is selected automatically (the sandbox-side port
  stays 4096); the printed URL always matches the forwarded port.
- **Cleanup on every failure path**: the server spawn, readiness poll,
  tunnel setup, and connect hint all run inside a `try/finally`. Any
  exception or non-zero exit stops the `opencode serve` process this
  launch started and kills any tunnel it established — no daemon or
  forward is left behind. The launch records a per-launch id and PID in
  `/sandbox/.opencode-server.pid`, so cleanup still finds the launched
  server when the exec acknowledgement itself is lost, without pattern-
  killing a pre-existing server.
- **Version-aware connect hint**: the command detects the sandbox's
  `opencode --version` and prints `opencode attach http://localhost:<port>`
  for v1 or `opencode --server http://localhost:<port>` for v2+. If version
  detection fails, both are printed.
- **Authentication**: OpenCode v2's `opencode serve` generates a password
  by default, so `--opencode-server` requires `OPENCODE_SERVER_PASSWORD`
  for a usable connection. Set it in the host environment; it is staged
  into the sandbox's `.bashrc` (base64-encoded, never echoed or logged) so
  `opencode serve` uses it as the server password. sandboxctl never reads
  or prints the generated password. On older builds where server auth is
  off, an unauthenticated 2xx is still accepted.
- **Stopping**: kill the tunnel (`pkill -f 'localhost:<port>:localhost:4096'`)
  and stop the sandbox (`openshell sandbox stop <name>`). See
  [SSH troubleshooting](../troubleshooting-ssh.md#opencode-server-tunnel).

If your OpenShell version provides `openshell forward`, that may be a
preferable way to expose the port; sandboxctl does not depend on it.

## Herdr cockpit (`--herdr`)

> **Preview / experimental.** The herdr CLI shapes sandboxctl drives are
> doc-derived (captured in #313) and have not been validated against a
> live herdr binary yet — live smoke testing is tracked in #319 and may
> change the interop. **Release gate:** the cockpit must not be announced
> as generally available (or enabled by any config default) until #319's
> live smoke test passes against herdr 0.9.5. For a from-zero walkthrough
> (install checklist, verification, known limitations) see the
> [Herdr cockpit guide](../herdr.md).

`sandboxctl open NAME --herdr` opens the sandbox in a
[Herdr TUI](https://herdr.dev/tui/) workspace as a 2-pane cockpit: the
coding agent TUI on the left (~62%) and an interactive shell into the same
sandbox on the right (~38%). The agent is resolved exactly like the default
`open` — the sandbox's recorded agent (OpenCode or pi), overridable with
`--pi-only`/`--claude-only`; `--code`, `--code-only`, `--shell`, and
`--opencode-server` cannot be combined with `--herdr` (the cockpit manages
its own panes).

- **Configuration and precedence.** The `[herdr]` config section
  ([see the configuration reference](../configuration/index.md#herdr-cockpit))
  tunes the cockpit (`binary`, `min_version`, `right_ratio`,
  `attach_on_open`) and can auto-activate it: with
  `[herdr] enabled = true`, a plain `open NAME` in an agent mode builds the
  cockpit with no flag. Whether a cockpit is built resolves before any
  health check or herdr call, with the precedence `--no-herdr` (always
  wins) > `--herdr` > `SANDBOXCTL_NO_HERDR` > `SANDBOXCTL_HERDR_ENABLED` >
  `[herdr] enabled`. Auto-activation is agent-mode only — `--shell`,
  `--code`, `--code-only`, and `--opencode-server` keep their own behavior.
- **Non-TTY / CI**: the cockpit needs the terminal, so any *on* decision
  (an explicit `--herdr` included) is inert when `stdout` **or** `stdin` is
  not a TTY, or a CI environment is detected (truthy `CI`/`GITLAB_CI`/
  `GITHUB_ACTIONS`; `CI=0`/`CI=false` means *not* CI): `open` prints a note
  and continues with the plain open. The note fires only for opens that
  could have hosted a cockpit (a plain agent open) — `--shell`/`--code`
  print nothing. A herdr server is never force-spawned under CI.
- **`create` never builds a cockpit**: the `enabled = true` default applies
  to `sandboxctl open` only — the auto-open after `sandboxctl create` is a
  plain agent open; run `open` afterwards for the cockpit.
- **Attach (`attach_on_open`)**: after building (or re-verifying and
  focusing) the cockpit, `open` runs `herdr --session sandboxctl` (the bare TUI) in
  the current terminal so the cockpit takes over, and exits with the TUI's
  exit status. Set `[herdr] attach_on_open = false` to skip it (the
  cockpit still runs on the `sandboxctl` session — attach manually with
  `herdr --session sandboxctl`). The attach is skipped when the open
  already happens inside a herdr pane.
- **Recursion guard**: both pane commands carry `--no-herdr`, so the opens
  running inside cockpit panes never re-activate the cockpit even with
  `[herdr] enabled = true`.

- **Requirements**: the Herdr TUI CLI (`herdr`) >= 0.9.5. When herdr is
  absent or too old the command fails with an actionable message naming the
  [install page](https://herdr.dev/tui/docs/install/) (`brew install herdr`
  or `curl -fsSL https://herdr.dev/install.sh | sh`); sandboxctl never
  auto-installs anything. When the server is not running, the command
  auto-starts it on the dedicated `sandboxctl` session
  (`herdr --session sandboxctl server`, foreground, normally auto-started detached) and polls readiness —
  attach to that session with `herdr --session sandboxctl` to view and
  drive cockpits.
- **Agent detection**: herdr reads the agent kind from the exec-time
  environment of the process running in a pane, so sandboxctl prefixes the
  agent pane's wrapper command with `env` and an inline
  `HERDR_AGENT=<agent>` assignment — for example
  `env HERDR_AGENT=pi sandboxctl open my-project --pi-only`. The `env`
  prefix works whether herdr types the line into the pane's shell or
  execs the argv directly, and the hint exists only on that one command:
  it is never exported, never written to any config, and never staged
  inside the container. The shell pane (`sandboxctl open NAME --shell`)
  carries no hint. The mapping is derived from the supported agent list,
  so newly supported agents inherit the cockpit automatically.
- **Idempotency and build completion**: workspaces are bound to the
  `(gateway, sandbox)` identity (see `sandboxctl herdr status NAME`). A
  repeat `open --herdr` re-verifies the recorded workspace and focuses it —
  it never duplicates one. A cockpit is only reported ready after both
  pane commands were confirmed launched (a readiness flag in the mapping):
  a build that fails releases the half-built workspace and errors, so the
  next open rebuilds instead of focusing a cockpit whose panes never
  started. Deleting or restarting the sandbox closes and forgets the
  cockpit workspace the same way.
- **In-pane behavior**: herdr sets `HERDR_ENV=1` in its panes. Invoking
  `open --herdr` from inside one splits the *current* pane into the
  cockpit instead of creating a workspace, records no mapping, and does
  not move focus. The split goes to the session that owns the current pane
  (herdr's default socket, or the session herdr exposes as
  `HERDR_SESSION`) — never the `sandboxctl` cockpit session — and no
  server gating runs (the server is necessarily up). The busy current
  pane's command is typed last, after the fresh shell pane's: its shell
  only consumes the line once sandboxctl exits (unverified against a live
  herdr — on #319's smoke checklist).
- **`--new`**: passed through to the agent pane's wrapper command, so the
  cockpit starts a fresh agent session instead of resuming the most
  recent one.
- **Layout**: built with the herdr 0.9.5 primitives (`workspace create
  --no-focus` → `pane split --direction right --ratio 0.38 --no-focus` →
  `pane run`); `layout.apply` does not exist in 0.9.5 and is tracked as a
  future upgrade path in herdr preview. The split ratio comes from
  `[herdr] right_ratio` (default 0.38).
- **Manual verification**: `herdr --session sandboxctl agent list` shows
  the detected agent on the agent pane (live 0.9.5: `result.agents[]` with
  `agent`, `agent_status`, and `pane_id`); `herdr agent get <pane>` /
  `herdr agent explain <pane>` inspect the detection state — the same
  verbs `sandboxctl doctor --herdr` summarizes per pane.

### Known upstream interop (documented, not coded around)

- **Kitty Keyboard Protocol backspace quirk** (herdr#3058, closed as
  spec-compliant; pi-tui#8442 / opencode#51086 have no user-facing
  opt-out): backspace may misbehave in agent TUIs under the Kitty
  protocol depending on the terminal. Verify empirically per terminal.
- **Detection is coarse state, never an approval signal**: herdr's
  screen-scrape detection reports that an agent appears active or idle —
  it cannot prove a prompt was answered or a task completed. Never drive
  approval dialogs (for example pi's codebase-memory trust dialog) from
  detected state; answer them manually in the pane.

## Examples

```bash
# Resume where you left off (default)
sandboxctl open my-project

# Start a fresh session, leaving existing sessions untouched
sandboxctl open my-project --new

# Open an interactive shell instead
sandboxctl open my-project --shell

# Open the pi coding agent explicitly (the default for agent = "pi" profiles)
sandboxctl open my-project --pi-only

# Open a 2-pane Herdr cockpit: agent left, sandbox shell right
sandboxctl open my-project --herdr

# Never a cockpit — even with [herdr] enabled = true in config.toml
sandboxctl open my-project --no-herdr
```

## See also

- `sandboxctl create` — creating a sandbox auto-opens it with the default
  behavior above
- `sandboxctl herdr status` — inspect a sandbox's Herdr cockpit workspace
  (id, pane liveness, identity token)
- [Herdr cockpit guide](../herdr.md) — install the right herdr product,
  end-to-end walkthrough, and known limitations
- [Egress troubleshooting](doctor.md) — `open` prints a warning when the
  sandbox's policy has drifted from its profile; run
  `sandboxctl policy sync NAME` to reconcile
- [SSH troubleshooting](../troubleshooting-ssh.md) — how the inbound SSH
  alias is resolved for VS Code Remote-SSH, the keepalive setup, and what to
  do when `open` warns that no alias resolved
