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
sandboxctl open NAME [--new] [--shell | --code-only | --claude-only | --pi-only | --code | --opencode-server | --herdr | --herdr-cockpit]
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
| `--herdr` | Open in a [Herdr](https://herdr.dev/tui/) workspace: the recorded coding agent alone in a pane (the default single-pane layout). Beats `[herdr] enabled` and the `SANDBOXCTL_*` env switches |
| `--herdr-cockpit` | Open in the 2-pane Herdr cockpit instead: coding agent left, interactive sandbox shell right. Implies `--herdr` and overrides `[herdr] layout`. The layout applies to a fresh build — a ready workspace of the other layout is focused as-is (run `sandboxctl herdr close NAME` first to switch) |
| `--no-herdr` | Never open a Herdr workspace — always wins over `--herdr`, `--herdr-cockpit`, `[herdr] enabled`, and `SANDBOXCTL_HERDR_ENABLED` |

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
- **Terminal identity**: when the host terminal exports `TERM`, `COLORTERM`,
  `TERM_PROGRAM`, or `TERM_PROGRAM_VERSION`, agent TUI launches forward
  them into the sandbox via `openshell sandbox exec --env` so TUIs can
  detect the real host terminal (clickable OSC 8 hyperlinks, true color).
  Support is probed at runtime, not pinned: an OpenShell build without the
  `--env` flag keeps the legacy command line — the launch still works, the
  sandbox just keeps its default `TERM`, so upgrade OpenShell to pick the
  propagation up.
  `TERM` itself is guarded: before forwarding a host value such as
  `xterm-ghostty` the sandbox is probed for that terminfo entry, and when
  the entry is missing (or the probe cannot run) the sandbox keeps its
  default `TERM` (`xterm-256color`) so ncurses programs on the fallback
  shell path (`bash -lc`, `less`, `vim`) cannot fail with `unknown terminal
  type` — the capability variables (`COLORTERM`, `TERM_PROGRAM`,
  `TERM_PROGRAM_VERSION`) are still forwarded, since they carry no
  terminfo dependency. To have an exotic host `TERM` forwarded, install
  its terminfo entry in the sandbox image — and make sure the `infocmp`
  utility itself (e.g. the `ncurses-tools` / `ncurses-bin` package) is
  present in the sandbox too: the probe runs `infocmp` inside the sandbox,
  so an image with the terminfo entry but no `infocmp` binary still keeps
  the default `TERM`.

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

## Herdr integration (`--herdr`, `--herdr-cockpit`)

> **Live-validated against herdr 0.9.5.** The herdr CLI shapes sandboxctl
> drives were checked against a real herdr 0.9.5. The opt-in live smoke
> (manifest parity plus a cockpit build with real detection) passes
> against it, and its new single-pane build test is validated against the
> fake-herdr contract until the live smoke is re-run against a real 0.9.5.
> 0.9.5 is the validated floor and integration stays opt-in
> (`[herdr] enabled` defaults to `false`). The
> [Herdr guide](../herdr.md) is the canonical page: installing and
> validating the right herdr product, the end-to-end walkthrough, the
> agent-detection mechanics, the tmux guard, and the known limitations.

`sandboxctl open NAME --herdr` opens the sandbox in a
[Herdr TUI](https://herdr.dev/tui/) workspace with the recorded coding
agent in its root pane — the **single-pane layout**, the default since the
agent gets herdr presence (working/blocked/idle state) without forcing a
second pane. Add `--herdr-cockpit` (or set `[herdr] layout = "cockpit"`)
for the **cockpit layout**: the coding agent TUI on the left (~62%) and an
interactive shell into the same sandbox on the right (~38%). The agent is
resolved exactly like the default
`open` — the sandbox's recorded agent (OpenCode or pi), overridable with
`--pi-only`/`--claude-only`; `--code`, `--code-only`, `--shell`, and
`--opencode-server` cannot be combined with `--herdr`/`--herdr-cockpit`
(the workspace manages its own panes).

- **Requirements**: the Herdr TUI CLI (`herdr`) >= 0.9.5. When herdr is
  absent or too old the command fails with an actionable message naming the
  [install page](https://herdr.dev/tui/docs/install/) (`brew install herdr`
  or `curl -fsSL https://herdr.dev/install.sh | sh`); sandboxctl never
  auto-installs anything. When the `sandboxctl` session's server is down,
  the command starts it (the bare foreground verb `herdr --session
  sandboxctl server`, spawned detached) and re-reads readiness as data.
- **Configuration and precedence.** The `[herdr]` config section
  ([see the configuration reference](../configuration/index.md#herdr-cockpit))
  tunes the workspace (`binary`, `min_version`, `right_ratio`,
  `attach_on_open`, `layout`, `auto_in_pane`) and can auto-activate it: with
  `[herdr] enabled = true`, a plain `open NAME` in an agent mode opens the
  herdr workspace with no flag. Whether integration activates resolves
  before any health check or herdr call, with the precedence `--no-herdr`
  (always wins) > `--herdr`/`--herdr-cockpit` > `SANDBOXCTL_NO_HERDR` >
  `SANDBOXCTL_HERDR_ENABLED=0` (an explicit off also beats the in-pane
  auto-detection) > `HERDR_ENV=1` (see in-pane below;
  `[herdr] auto_in_pane = false` declines that layer persistently) >
  `SANDBOXCTL_HERDR_ENABLED=1` > `[herdr] enabled`. Auto-activation is
  agent-mode only — `--shell`, `--code`, `--code-only`, and
  `--opencode-server` keep their own behavior.
- **Layout choice**: `--herdr-cockpit` overrides `[herdr] layout` per
  invocation; the default `"pane"` builds the single-pane workspace
  (`workspace create --no-focus` → `pane run` the agent wrapper in the
  root pane → focus), while `"cockpit"` keeps the 2-pane split. The
  `[herdr] right_ratio` key applies only in the cockpit layout. The
  layout applies to a **fresh build**: a ready workspace recorded from the
  other layout is reused and focused as-is — run `sandboxctl herdr close
  NAME` first to switch layouts.
- **Attach (`attach_on_open`)**: after building (or re-verifying and
  focusing) the workspace, `open` attaches the TUI in the current terminal
  (the bare `herdr --session sandboxctl`) and exits with the TUI's exit
  status. Set `[herdr] attach_on_open = false` to skip it (the workspace
  still runs on the `sandboxctl` session — attach manually with
  `herdr --session sandboxctl`). The attach is skipped when the open
  already happens inside a herdr pane.
- **Non-TTY / CI**: a workspace build needs the terminal, so any *on*
  decision that builds one (an explicit `--herdr` included) is inert when
  `stdout` **or** `stdin` is not a TTY, or a CI environment is detected
  (truthy `CI`/`GITLAB_CI`/
  `GITHUB_ACTIONS`; `CI=0`/`CI=false` means *not* CI): `open` prints a note
  and continues with the plain open. The note fires only for opens that
  could have hosted a workspace (a plain agent open) — `--shell`/`--code`
  print nothing. The in-pane `HERDR_ENV=1` auto-detection is gated the
  same way — an open inside a real herdr pane is interactive, so it
  activates there, while a stray `HERDR_ENV=1` in a script or CI context
  stays inert (no workspace, no server, no re-exec). A herdr server is
  never force-spawned under CI.
- **`create` never builds a workspace**: the `enabled = true` default applies
  to `sandboxctl open` only — the auto-open after `sandboxctl create` is a
  plain agent open; run `open` afterwards for the herdr workspace.
- **Recursion guard**: both pane commands carry `--no-herdr`, so the
  opens running inside workspace panes never re-activate integration even
  with `[herdr] enabled = true`.
- **In-pane behavior**: herdr marks its panes with `HERDR_ENV=1` and/or
  `TERM_PROGRAM=herdr`. An
  agent-mode `open` invoked from inside one activates herdr integration
  automatically — regardless of `[herdr] enabled` — and runs the agent
  **in the current pane**: no split, no workspace, no mapping, no focus
  change, and never an attach. Because herdr reads the agent kind from the
  host-side process's exec-time environment, `open` re-execs itself once
  with `HERDR_AGENT=<kind>` set when the hint is absent (never twice — the
  re-exec'd run finds it present; `--no-herdr`/`SANDBOXCTL_NO_HERDR` and
  an explicit `SANDBOXCTL_HERDR_ENABLED=0` still opt out —
  `[herdr] auto_in_pane = false` opts out persistently). The re-exec
  happens before `open`'s recovery and SSH prelude, so none of it runs
  twice; it also carries the already-resolved launch mode — scoped to the
  sandbox being opened and consumed on first read, so it cannot leak into
  the agent's own process tree — and when the re-exec cannot fire at all
  the open remembers the resolved mode in-process, so the agent
  resolution (and any profile-mismatch warning it prints) runs exactly
  once per open, never once per process. An explicit cockpit request
  inside a pane (`--herdr-cockpit`
  or `[herdr] layout = "cockpit"`) instead splits the *current* pane into
  the 2-pane cockpit: the split goes to the session that owns the current
  pane (herdr's default socket, or the session herdr exposes as
  `HERDR_SESSION`) — never the `sandboxctl` session — and no server gating
  runs (the server is necessarily up).
- **`--new`**: passed through to the agent pane's wrapper command, so the
  workspace starts a fresh agent session instead of resuming the most
  recent one.
- **Identity and idempotency**: built with the herdr 0.9.5 primitives
  (`workspace create --no-focus` → `pane run`, plus `pane split` in the
  cockpit layout; `layout.apply` does not exist in 0.9.5).
  Workspaces are bound to the `(gateway, sandbox)` identity (see
  `sandboxctl herdr status NAME`): a repeat `open --herdr` re-verifies the
  recorded workspace and focuses it, never duplicating one. A build that
  fails releases the half-built workspace and errors, so the next open
  rebuilds instead of focusing a workspace whose panes never started;
  `delete`/`restart` close and forget it.
- **Agent detection** is inline-only (`env HERDR_AGENT=<kind> sandboxctl
  open … --no-herdr`) so herdr's exec-time detection sees it — why, and
  what breaks otherwise, is in the
  [guide](../herdr.md#how-agent-detection-works-and-why-herdr_agent-is-inline-only).
- **Manual verification**: `herdr --session sandboxctl agent list` prints
  the JSON envelope (`result.agents[]` keyed `agent`, `agent_status`,
  `pane_id`); `herdr --session sandboxctl agent get <pane>` and `herdr
  --session sandboxctl agent explain <pane>` inspect the detection state —
  the same verbs `sandboxctl doctor --herdr` summarizes per pane. The
  [guide](../herdr.md#detection-guarantees) covers the packaging of that
  state and the known upstream interop (Kitty Keyboard Protocol
  backspace).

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

# Open in a herdr workspace: the agent alone in a pane (the default layout)
sandboxctl open my-project --herdr

# Open the 2-pane Herdr cockpit: agent left, sandbox shell right
sandboxctl open my-project --herdr-cockpit

# Never a herdr workspace — even with [herdr] enabled = true in config.toml
sandboxctl open my-project --no-herdr
```

## See also

- `sandboxctl create` — creating a sandbox auto-opens it with the default
  behavior above
- `sandboxctl herdr status` — inspect a sandbox's Herdr workspace
  (id, pane liveness, identity token)
- [Herdr guide](../herdr.md) — install the right herdr product,
  end-to-end walkthrough, and known limitations
- [Egress troubleshooting](doctor.md) — `open` prints a warning when the
  sandbox's policy has drifted from its profile; run
  `sandboxctl policy sync NAME` to reconcile
- [SSH troubleshooting](../troubleshooting-ssh.md) — how the inbound SSH
  alias is resolved for VS Code Remote-SSH, the keepalive setup, and what to
  do when `open` warns that no alias resolved
