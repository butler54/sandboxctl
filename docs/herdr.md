# Herdr guide

sandboxctl's herdr integration gives every sandbox a [Herdr
TUI](https://herdr.dev/tui/) workspace with the sandbox's coding agent in
it, so herdr knows which agent runs where (working/blocked/idle state).
The default **pane layout** puts the agent alone in the workspace's root
pane — agent presence without a second pane. The **cockpit layout** is a
2-pane workspace: the coding agent TUI on the left (~62%) and an
interactive shell into the same sandbox on the right (~38%). One command —
`sandboxctl open <name> --herdr` (add `--herdr-cockpit` for the cockpit) —
builds it, reuses it on later opens, and wires herdr's agent detection.

> **Live-validated against herdr 0.9.5.** Every command and payload on this
> page was captured from a real herdr 0.9.5. The opt-in end-to-end smoke
> covers three tests — manifest parity, a cockpit build with real
> detection, and a single-pane build with real detection. The first two
> pass against a real 0.9.5; the single-pane build (new with the
> default-layout flip) is validated against the fake-herdr contract until
> the live smoke is re-run — the first live run's findings
> ([butler54/sandboxctl#356](https://github.com/butler54/sandboxctl/issues/356),
> [#360](https://github.com/butler54/sandboxctl/issues/360),
> [#363](https://github.com/butler54/sandboxctl/issues/363)) are fixed in
> the follow-up PRs, and the smoke is re-runnable (see
> [Live smoke tests](commands/herdr.md#live-smoke-tests)).
> 0.9.5 is the validated floor: a newer herdr may still change a shape, and
> the smoke is the check. Integration stays opt-in — `[herdr] enabled`
> defaults to `false` (inside a herdr pane, `HERDR_ENV=1` auto-activates it
> for agent opens).

This page takes you from "no herdr" to a verified workspace — install the
right product, validate the install, open one, verify detection — and
then explains the sharp edges: why `HERDR_AGENT` is inline-only, the tmux
guard, and the known limitations. Command-level reference lives in
[open --herdr](commands/open.md#herdr-integration-herdr-herdr-cockpit) and
[`sandboxctl herdr`](commands/herdr.md).

## The three herdr products (install the right one)

herdr.dev ships **three different products**, and only one of them is what
sandboxctl integrates. Installing the wrong one is a common way to end up
with a "herdr is not installed" error while herdr.dev looks perfectly
installed:

| Product | What it is | Where it comes from | sandboxctl integrates? |
|---|---|---|---|
| Herdr GUI app | the desktop application; it does not provide the `herdr` CLI | the herdr.dev `/download/` page, or `releases.herdr.dev/app/install.sh` | **No** |
| herdr-core | a separate product: the `hc` CLI speaking the OSC 7501 protocol | its own channel | **No** — a different CLI, not the workspace manager |
| **Herdr TUI** | the terminal workspace manager for coding agents — the `herdr` CLI | `brew install herdr`, or `curl -fsSL https://herdr.dev/install.sh \| sh` | **Yes — this one** |

sandboxctl talks only to the TUI's `herdr` CLI (herdrdev/herdr >= 0.9.5) —
never to the GUI app and never to herdr-core/`hc`. A `hc` binary on `PATH`
does not satisfy anything, and the GUI app does not provide the CLI.

Confirm you have the right product by asking the binary itself: the Herdr
TUI's `herdr` answers `herdr --version`, `herdr --session sandboxctl status
server --json`, and carries the `workspace`, `pane`, `agent`, and `server`
subgroups (`herdr --help` lists them). If your `herdr` does not, or if you
only ever installed the app from `/download/`, install the TUI (below) and
make sure it is the `herdr` that resolves first on `PATH`.

### Install and validation checklist

1. **Install the Herdr TUI** (>= 0.9.5):

    ```bash
    brew install herdr
    # or the direct channel:
    curl -fsSL https://herdr.dev/install.sh | sh
    ```

    sandboxctl never auto-installs herdr: an absent binary fails
    `open --herdr` with an actionable message naming
    [the install page](https://herdr.dev/tui/docs/install/).

2. **Check the version floor.** `herdr --version` must report at least
    **0.9.5**. The `[herdr] min_version` config key can only *raise* this
    floor (a lower value is clamped up to 0.9.5).

3. **Read server readiness as data, not exit codes.**

    ```bash
    herdr --session sandboxctl status server --json
    ```

    ```json
    {
      "status": "running",
      "running": true,
      "version": "0.9.5",
      "protocol": 22,
      "capabilities": {
        "live_handoff": true,
        "detached_server_daemon": false,
        "endpoint_protocol_generation": 1,
        "surface_interest": true,
        "health_check": true,
        "ssh_agent_registration": true
      },
      "compatible": true,
      "endpoint_compatible": true,
      "socket": "/Users/you/.config/herdr/sessions/sandboxctl/herdr.sock",
      "session": "sandboxctl",
      "restart_needed": false,
      "server_binary_stale": false
    }
    ```

    `herdr status server` (scoped or not) **exits 0 even when the server
    is not running** — the exit code says nothing about readiness.
    Readiness is the payload's `running` field; a not-yet-started session
    answers the same shape with `"status": "not_running"`, `"running":
    false`, and `null` for `version`/`protocol`/`capabilities`. `running:
    false` is fine at this point: `open --herdr` starts the `sandboxctl`
    session's server when it is down and re-reads readiness until it comes
    up.

4. **Confirm the correct product** with `herdr --help` (the
    `workspace`/`pane`/`agent`/`server` subgroups) — see the table above.

5. **Update through the channel you installed from — and never mix.**

    | Channel | Update with | Update channel |
    |---|---|---|
    | Homebrew | `brew upgrade herdr` | package manager only — no preview channel |
    | mise | `mise upgrade herdr` | package manager only — no preview channel |
    | nix | `nix profile upgrade --all` | package manager only — no preview channel |
    | direct install | `herdr update` | `herdr channel show` / `herdr channel set preview` |

    Direct installs are on the **stable** channel by default; `herdr channel
    show` prints the configured one (it must print `stable` unless you
    opted in), and `herdr channel set preview` opts a direct install into
    preview builds. Package-manager installs never self-update and never use
    the preview channel: updating a brew/mise/nix install with `herdr
    update` leaves the package manager's record stale. Never let a second
    channel shadow the first (for example a direct install layered over a
    brew install): the `herdr` that resolves first on `PATH` wins, and both
    updaters now disagree about who owns it. `sandboxctl doctor` detects the
    install channel from the *resolved* binary path (symlinks followed) and
    prints channel-correct upgrade guidance, so a mistaken update path is
    visible before it bites.

## End-to-end: from no herdr to a verified cockpit

```bash
# 1. Install the TUI (see the checklist above for the other channels)
brew install herdr

# 2. Validate: version floor, then readiness as data
herdr --version                         # >= 0.9.5
herdr --session sandboxctl status server --json   # read "running"; the exit code is always 0

# 3. Optional but recommended: the advisory doctor sections
sandboxctl doctor                    # Herdr: binary, version, server, channel
sandboxctl doctor my-project --herdr # + agent-manifest parity, per-pane agents

# 4. Open the herdr workspace (agent alone in a pane — the default layout)
sandboxctl open my-project --herdr
# or the 2-pane cockpit: agent left, sandbox shell right
sandboxctl open my-project --herdr-cockpit
# or, with auto-activation configured ([herdr] enabled = true):
sandboxctl open my-project
```

What that `open` does:

- gates on herdr availability (absent or below-floor binary → actionable
  error, never an auto-install) and starts the `sandboxctl` session's server
  when it is down — the bare foreground verb `herdr --session sandboxctl
  server`, spawned detached — then re-reads readiness as data within a
  bounded window;
- builds the workspace with the herdr 0.9.5 primitives (`workspace create
  --no-focus` → `pane run <pane> <command...>`; the cockpit layout adds
  `pane split --direction right --ratio 0.38 --no-focus` first;
  `layout.apply` does not exist in 0.9.5, and `pane run` has no `--`
  separator — the command starts with a plain program name);
- types the agent pane's wrapper command
  (`env HERDR_AGENT=<kind> sandboxctl open my-project ... --no-herdr`)
  into the workspace's root pane — plus the shell pane's
  (`sandboxctl open my-project --shell --no-herdr`) in the cockpit layout —
  see
  [below](#how-agent-detection-works-and-why-herdr_agent-is-inline-only) for
  why the hint is inline;
- focuses the workspace and, with `[herdr] attach_on_open = true` (the
  default), attaches the TUI in the current terminal — the bare
  `herdr --session sandboxctl` (equivalently `herdr session attach
  sandboxctl`) — and `open` then exits with the TUI's exit status;
- on a repeat `open --herdr`, re-verifies the recorded workspace and
  focuses it — it never duplicates one.

Then verify detection — this is the bar for a *verified* cockpit:

```bash
herdr --session sandboxctl agent list
```

```json
{
  "id": "cli:agent:list",
  "result": {
    "agents": [
      {
        "agent": "pi",
        "agent_status": "idle",
        "cwd": "/private/tmp/herdr-docscratch",
        "focused": false,
        "foreground_cwd": "/private/tmp/herdr-docscratch",
        "pane_id": "w2:p1",
        "revision": 1,
        "state_change_seq": 1,
        "tab_id": "w2:t1",
        "terminal_id": "term_661ca945769312",
        "terminal_title": "π - herdr-docscratch",
        "terminal_title_stripped": "π - herdr-docscratch",
        "workspace_id": "w2"
      }
    ],
    "type": "agent_list"
  }
}
```

`agent list` always prints this JSON envelope — there is no `--json` flag
and no plain-text line format. For a one-line-per-agent view:

```bash
herdr --session sandboxctl agent list \
  | jq -r '.result.agents[] | "\(.agent) \(.agent_status) \(.pane_id)"'
# pi idle w2:p1
```

The inspection verbs take the pane id from that entry:

```bash
herdr --session sandboxctl agent get <pane>      # detection facts for one pane
herdr --session sandboxctl agent explain <pane>  # the detection trail (--json for the full object)
```

An empty `result.agents` (or `agent get` failing with `agent_not_found`)
means herdr has not detected an agent in that pane. The `agent_status`
shown is herdr's coarse detection state — treat it as described in
[Detection guarantees](#detection-guarantees), not as a completion signal.
`sandboxctl doctor my-project --herdr` summarizes the same verbs per pane
and checks that the server's detection manifests cover `pi` and `opencode`
(the kinds sandboxctl cockpits launch).

From here, read the rest of this page for the mechanics and the known
limitations — the
[troubleshooting table](#troubleshooting) covers the common failure modes.

## How agent detection works (and why `HERDR_AGENT` is inline-only)

herdr detects which coding agent runs in a pane by reading the
**exec-time environment of the host-side process** running in that pane —
on macOS via `KERN_PROCARGS2`, on Linux via `/proc/<pid>/environ`. The
process whose environment matters is the host-side `sandboxctl` wrapper
that the pane runs, *not* anything inside the container.

sandboxctl therefore sets the hint exactly once, inline on the agent pane's
wrapper command. These are the real pane commands a cockpit types:

```bash
# opencode sandbox (the default agent needs no flag):
env HERDR_AGENT=opencode sandboxctl open my-project --no-herdr

# pi sandbox:
env HERDR_AGENT=pi sandboxctl open my-project --pi-only --no-herdr
```

The `env` prefix works whether herdr *types* the line into the pane's shell
(the shell runs `env(1)`) or *execs* the argv directly (`execvp` of `env`
sets the variable for the child). The trailing `--no-herdr` is the
recursion guard: the opens running inside cockpit panes never re-activate
the cockpit, even with `[herdr] enabled = true`. The kind is derived from
sandboxctl's supported agent list (`opencode`, `pi`, plus the legacy
`claude` launch mode), so a newly supported agent inherits the cockpit
without a code change.

Two ways to get this wrong — both are exactly why the hint is inline-only:

- **Setting it inside the container** (for example `export HERDR_AGENT=pi`
  in the sandbox's `.bashrc`): invisible to detection. The environment
  herdr reads belongs to the host-side wrapper process; a container-side
  export never reaches it, and the pane simply reports no agent.
- **Exporting it globally on the host**: every companion shell herdr runs —
  including the cockpit's own shell pane and your plain non-agent panes —
  would carry the hint and be mislabeled as that agent kind.

The hint exists only on that one command: it is never exported, never
written to any config, and never staged inside the container. The shell
pane's command carries no hint at all (detection is agent-only).

## The tmux guard

**herdr inside tmux is supported** — herdr is the inner workspace manager
and does not care what runs outside it. The broken combination is the
opposite one: a tmux session auto-attached *inside* a herdr pane. Detection
never inspects tmux sessions launched inside a pane, and a multiplexer
nested inside herdr's panes causes recursive-shrink rendering bugs (panes
get smaller with every redraw).

If your shell auto-attaches tmux on startup, guard the attach so it never
runs inside a herdr pane:

```bash
# ~/.zshrc or ~/.bashrc — before any tmux auto-attach
if [[ -z "${TMUX:-}" && "${HERDR_ENV:-}" != "1" ]]; then
  tmux attach -t main 2>/dev/null || tmux new -s main
fi
```

- `${TMUX:-}` is unset outside tmux — the usual "don't nest tmux in tmux"
  check;
- `${HERDR_ENV:-}` / `${TERM_PROGRAM:-}` — herdr marks its panes with `HERDR_ENV=1` and `TERM_PROGRAM=herdr` (an interactive 0.9.5 pane shell may carry only the latter), so
  the guard also suppresses the attach inside herdr panes.

The guard is only for *auto-attach* in your shell rc. A machine where you
start tmux manually needs no guard (you simply don't start it in a herdr
pane), and running the cockpit under an outer tmux needs none either. Test
in a **plain, non-tmux terminal first**: get a verified cockpit there (see
the [walkthrough](#end-to-end-from-no-herdr-to-a-verified-cockpit)) before
adding herdr to a tmux-based workflow. If the cockpit works in a plain
terminal but misrenders or misbehaves with tmux in the pane, the guard
above is the fix.

## Sessions, attach, and in-pane opens

All sandboxctl↔herdr traffic — the cockpit, the `sandboxctl herdr`
commands, and the `delete`/`restart` lifecycle hooks — runs on the
dedicated named session `sandboxctl` (socket under
`~/.config/herdr/sessions/sandboxctl/herdr.sock`), so a cockpit never
touches your own herdr sessions. A bare `herdr` (the default session)
**will not show** sandboxctl cockpits — view and drive them with:

```bash
herdr --session sandboxctl              # bare TUI: launch or attach
herdr session attach sandboxctl         # the explicit attach form
```

Every cockpit-state command must carry the session: a bare `herdr status
server` or a bare `herdr agent get <pane>` inspects the *default* socket
and reports `server_not_running` (or `agent_not_found`) while the cockpit
is perfectly healthy.

- **Attach**: `[herdr] attach_on_open = true` (the default) runs the bare
  `herdr --session sandboxctl` in the current terminal after the cockpit is
  built or focused, and `open` exits with the TUI's exit status. Set it to
  `false` to keep your terminal — the cockpit still runs on the
  `sandboxctl` session; attach manually when you want it.
- **Server**: `open --herdr` starts that session's server when it is down
  and polls readiness as data. Manual start (foreground — use a second
  terminal, or let `open` do it detached):
  `herdr --session sandboxctl server`. There is no `start` subcommand —
  the bare verb is the server.
- **In-pane opens**: herdr marks its panes with `HERDR_ENV=1` and/or `TERM_PROGRAM=herdr`. An agent-mode
  `open` invoked from *inside* a herdr pane activates herdr integration
  automatically — regardless of `[herdr] enabled` — and runs the agent
  **in the current pane**: no split, no workspace, no mapping, nothing
  focused, and no attach (the TUI is already up). Because herdr reads the
  agent kind from the host-side process's exec-time environment, `open`
  re-execs itself once with `HERDR_AGENT=<kind>` set when the hint is
  absent (never twice — the re-exec'd run finds it present; the re-exec
  happens before `open`'s recovery and SSH prelude, so no side effect
  runs twice). `--no-herdr`/`SANDBOXCTL_NO_HERDR` and an explicit
  `SANDBOXCTL_HERDR_ENABLED=0` still opt out — `[herdr] auto_in_pane =
  false` opts out persistently. An explicit cockpit
  request inside a pane (`--herdr-cockpit`, or `[herdr] layout =
  "cockpit"`) instead splits the current pane into the 2-pane cockpit:
  the split goes to the session that owns the current pane (herdr's
  default socket, or the session herdr exposes as `HERDR_SESSION`) — never
  the `sandboxctl` session.
- **Non-TTY / CI**: any *on* decision — an explicit `--herdr` included, and
  the in-pane `HERDR_ENV=1` auto-detection too — is
  inert when `stdout` or `stdin` is not a TTY, or a CI environment is
  detected (truthy `CI`/`GITLAB_CI`/`GITHUB_ACTIONS`; `CI=0` or
  `CI=false` means *not* CI). `open` prints a note and continues with the
  plain open; a herdr server is never force-spawned under CI. An open
  inside a real herdr pane is interactive, so in-pane auto-detection
  activates there.

## Configuration

The `[herdr]` section tunes every sandboxctl↔herdr interaction — full
reference in the [configuration reference](configuration/index.md#herdr-cockpit):

```toml
[herdr]
enabled = false          # auto-activate for a plain `open` in an agent mode
auto_in_pane = true      # HERDR_ENV=1 in-pane auto-detection; `false` keeps in-pane opens plain
layout = "pane"          # "pane" (agent alone, default) or "cockpit" (agent + sandbox shell)
binary = ""              # explicit herdr binary path (default: PATH discovery)
min_version = "0.9.5"    # version floor (can only raise the built-in 0.9.5)
right_ratio = 0.38       # width fraction of the right (shell) pane (0.1–0.9) — cockpit layout only
attach_on_open = true    # attach `herdr --session sandboxctl` after opening
```

- `enabled` applies to `sandboxctl open` in an agent mode only — `--shell`,
  `--code`, `--code-only`, and `--opencode-server` never auto-activate, and
  `create`'s auto-open never builds a workspace (run `open` afterwards).
- `auto_in_pane` is the persistent opt-out of the `HERDR_ENV=1` in-pane
  auto-detection: `false` keeps a plain agent-mode `open` inside a herdr
  pane plain; an explicit `--herdr` still works.
- `layout` selects which layout an integration-on open builds: `"pane"`
  puts the agent alone in the workspace's root pane; `"cockpit"` keeps the
  2-pane agent + shell split. The `--herdr-cockpit` flag overrides it per
  invocation (it implies `--herdr`). The layout applies to a fresh build —
  a ready workspace recorded from the other layout is reused and focused
  as-is, so run `sandboxctl herdr close NAME` first to switch layouts.
- `binary` and `min_version` gate every herdr consumer that actually talks
  to herdr: `open --herdr`, `sandboxctl herdr status`/`close` once a
  workspace is recorded, and the doctor Herdr section.
- `right_ratio` only applies in the cockpit layout; `attach_on_open`
  applies to the out-of-pane workspace build (an in-pane open never
  attaches).
- `extra_panes` (additional panes beyond the layout's own) is
  **deferred**: the key is accepted by the schema so a config carrying it
  keeps loading, but it is ignored with a warning — no layout builds
  extra panes today, and when one does they will be configured through
  `layout`.

Whether one `open` activates herdr integration is resolved before any
health check or herdr call, with the precedence `--no-herdr` (always wins)
> `--herdr`/`--herdr-cockpit` > `SANDBOXCTL_NO_HERDR` >
`SANDBOXCTL_HERDR_ENABLED=0` (an explicit off, which also beats in-pane
detection) > `HERDR_ENV=1` (agent-mode auto-detection inside a herdr pane;
`auto_in_pane = false` declines that layer persistently)
> `SANDBOXCTL_HERDR_ENABLED=1` > `[herdr] enabled`. Every *on* decision is
gated on an interactive context. The runtime switches
toggle integration per invocation without touching `config.toml`.

## Detection guarantees

herdr's agent detection is a screen-scrape state machine, and its state is
**coarse**: `working`, `blocked`, `idle`, `done`, or `unknown`. Treat it as
a glance at the pane, never as a protocol:

- It is **not a completion signal**. `done` means the screen looks like a
  finished agent turn — it cannot prove that a task completed or that a
  prompt was answered.
- **`unknown` is not proof of success** (or of anything else): it means
  detection could not classify the pane.
- **Never drive approval dialogs from detected state.** For example, pi's
  codebase-memory trust dialog must be answered manually in the pane — a
  `blocked` or `idle` reading says nothing about whether a dialog is
  waiting for you.

`herdr --session sandboxctl agent get <pane>` and `herdr --session
sandboxctl agent explain <pane>` inspect one pane's detection (kind, final
state, manifest source/version, and the trail that led there);
`sandboxctl doctor <name> --herdr` summarizes the same verbs per pane.

## Known upstream interop

- **Kitty Keyboard Protocol backspace quirk** —
  [herdrdev/herdr#3058](https://github.com/herdrdev/herdr/issues/3058)
  (closed as protocol-conformant: the pane app must keep accepting legacy
  `0x7f` or request all keys as escape codes),
  [earendil-works/pi#8442](https://github.com/earendil-works/pi/issues/8442)
  (closed without an opt-out), and
  [anomalyco/opencode#51086](https://github.com/anomalyco/opencode/issues/51086)
  (closed as not planned; v2 also enables KKP with no opt-out): backspace
  may misbehave in agent TUIs under the Kitty Keyboard Protocol depending
  on the terminal, and neither agent TUI exposes a user-facing opt-out.
  This is **unresolved upstream** — there is no sandboxctl or herdr
  configuration that works around it. Verify empirically per terminal.

## Limitations and non-goals

**Herdr never runs inside the sandbox — host-side by design.** The cockpit
is driven entirely from the host: the herdr binary, its session server, and
the pane commands all run host-side and reach the sandbox over the same
path a plain `open` uses. Consequences:

- **No egress hole**: herdr is never downloaded, installed, or updated
  inside the sandbox, so the sandbox's network policy never changes for the
  cockpit — there is no herdr rule to add or audit.
- **No container-side update checking**: nothing about herdr is staged in
  the container, so there is no herdr manifest or version check to keep
  current there. Updating herdr is always a host-side, per-channel action
  (see the [checklist](#install-and-validation-checklist)).
- **Per-sandbox re-auth does not apply**: unlike remote MCP servers (see
  [mcp-auth](commands/mcp-auth.md)), the cockpit needs no per-sandbox
  authentication — there is nothing to re-auth when a sandbox restarts.
- **Provider and endpoint changes still require recreating the sandbox**:
  OpenShell attaches providers and egress rules at creation time, and the
  cockpit changes nothing about that rule (see [doctor](commands/doctor.md)).

Other limitations:

- **Validated against 0.9.5 only**: the live smoke's manifest-parity and
  cockpit-build tests pass against a real herdr 0.9.5; the single-pane
  build (the default layout) is validated against the fake-herdr contract
  until the live smoke is re-run against a real 0.9.5. 0.9.5 is the
  version floor. A newer herdr may change a CLI shape; re-run the
  [live smoke](commands/herdr.md#live-smoke-tests) after
  upgrading, and keep the cockpit opt-in (`[herdr] enabled = false`) on
  machines you have not validated.
- **Workspace identity caveats**: workspaces are bound to the
  `(gateway, sandbox name)` pair. If sandboxctl's local store is lost, the
  previous workspace id cannot be recovered (the herdr CLI surface
  sandboxctl uses can write workspace metadata but not query it back), so a
  fresh workspace is created; and sandbox names that differ only in
  sanitized-away characters (`my.box` vs `my-box`) share one server-side
  identity token. See
  [`sandboxctl herdr status`](commands/herdr.md#identity-and-limitations).
- **Fixed 2-pane layout**: `extra_panes` is deferred (see
  [Configuration](#configuration)), and `layout.apply` does not exist in
  herdr 0.9.5 — the cockpit is built from `workspace create` /
  `pane split` / `pane run`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `herdr executable 'herdr' not found on PATH` | the TUI is absent (or only the GUI app / `hc` is installed) | Install the TUI: `brew install herdr` or `curl -fsSL https://herdr.dev/install.sh \| sh`, or set `[herdr] binary` to an explicit path |
| `herdr 0.9.4 is older than the required floor 0.9.5` | below-floor binary | Update through the install channel: `brew upgrade herdr` / `mise upgrade herdr` / `nix profile upgrade --all`; only a direct install may use `herdr update` |
| `the herdr server did not come up ...` or doctor reports `herdr server is not running` | the session's server is down and the auto-start failed | `herdr --session sandboxctl server` (foreground, second terminal), then retry; re-read `herdr --session sandboxctl status server --json` and its `running` field, never the exit code |
| `herdr status server` or `herdr agent get` says `server_not_running` / `agent_not_found` while the cockpit is up | the command ran without `--session sandboxctl`, so it inspected the default session | Prefix every cockpit-state command with `--session sandboxctl` |
| `NOTE: the Herdr workspace was not started — no interactive terminal was detected` | non-TTY or CI context | Expected: the workspace is intentionally inert there. Run `sandboxctl open <name> --herdr` from an interactive terminal |
| `ERROR: SSH alias for sandbox '...' is ambiguous` | a conflicting `Host` block in `~/.config/openshell/ssh_config` | Remove the conflicting block or add the `# sandboxctl-managed-sandbox: <name>` marker ([create's preflight checks](commands/create.md#preflight-checks)). The cockpit's pane commands run a full `open`, so they hit the same wall |
| `open --herdr` split your current pane instead of opening a workspace | invoked from inside a herdr pane (`HERDR_ENV=1`) with the cockpit layout requested (`--herdr-cockpit` or `[herdr] layout = "cockpit"`) | Expected in-pane cockpit behavior: the split went to the session owning that pane. Run `open --herdr` from inside the pane (or from a plain terminal) for the single-pane layout instead |
| a bare `herdr` shows no cockpits | wrong session | `herdr --session sandboxctl` — cockpits live on the `sandboxctl` session, never the default one |
| `agent list` shows no agent (or a wrong kind) on the agent pane | detection missed the exec-time hint — for example the pane shell auto-attached tmux and consumed the line — or the server lacks the manifest | Check the [tmux guard](#the-tmux-guard); run `sandboxctl doctor <name> --herdr` for agent-manifest parity and the per-pane detection trail |
