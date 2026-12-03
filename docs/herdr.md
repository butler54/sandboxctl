# Herdr Cockpit Guide

The Herdr cockpit is a 2-pane [Herdr TUI](https://herdr.dev/tui/) workspace
per sandbox: the sandbox's coding agent TUI on the left (~62%) and an
interactive shell into the same sandbox on the right (~38%). One command —
`sandboxctl open <name> --herdr` — builds it, reuses it on later opens, and
wires herdr's agent detection so the cockpit knows which agent runs where.

> **Preview / experimental.** The herdr CLI shapes sandboxctl drives are
> doc-derived (captured in #313) and have not been validated against a live
> herdr binary yet — live smoke testing is opt-in (tracked in #319) and may
> change the interop. **Release gate:** the cockpit must not be announced
> as generally available (or enabled by any config default) until #319's
> live smoke test passes against herdr 0.9.5. `[herdr] enabled` therefore
> defaults to `false`.

This page takes you from "no herdr" to a verified cockpit — install the
right product, validate the install, open a cockpit, verify detection — and
then explains the sharp edges: why `HERDR_AGENT` is inline-only, the tmux
guard, and the known limitations. Command-level reference lives in
[open --herdr](commands/open.md#herdr-cockpit-herdr) and
[`sandboxctl herdr`](commands/herdr.md).

## The three herdr products (install the right one)

herdr.dev ships **three different products**, and only one of them is what
sandboxctl integrates. Installing the wrong one is the single most common
way to end up with a "herdr is not installed" error while herdr.dev looks
perfectly installed:

| Product | What it is | Where it comes from | Integrated? |
|---|---|---|---|
| Herdr GUI app | the desktop application | the herdr.dev `/download/` page, or `releases.herdr.dev/app/install.sh` | **No** |
| herdr-core | a different product entirely: the `hc` CLI speaking the OSC 7501 protocol | its own channel | **No** |
| **Herdr TUI** | the terminal workspace manager for coding agents — the `herdr` CLI | `brew install herdr`, or `curl -fsSL https://herdr.dev/install.sh \| sh` | **Yes — this one** |

sandboxctl talks only to the TUI's `herdr` CLI (herdrdev/herdr >= 0.9.5) —
never to the GUI app and never to herdr-core/`hc`. A `hc` binary on `PATH`
does not satisfy anything, and the GUI app does not provide the CLI.

Confirm you have the right product by asking the binary itself: the Herdr
TUI's `herdr` answers `herdr --version`, `herdr status server --json`, and
carries the `workspace`, `pane`, `agent`, and `server` subgroups
(`herdr --help` lists them). If your `herdr` does not, or if you only ever
installed the app from `/download/`, install the TUI (below) and make sure
it is the `herdr` that resolves first on `PATH`.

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
    herdr status server --json
    ```

    ```json
    {
      "status": "running",
      "running": true,
      "version": "0.9.5",
      "pid": 4242,
      "started_at": "2026-12-03T09:00:00Z"
    }
    ```

    `herdr status server` **exits 0 even when the server is not running** —
    the exit code says nothing about readiness. Readiness is the payload's
    `running` field. `running: false` is fine at this point: `open --herdr`
    auto-starts the `sandboxctl` session's server when it is down.

4. **Confirm the correct product** with `herdr --help` (the
    `workspace`/`pane`/`agent`/`server` subgroups) — see the table above.

5. **Update through the channel you installed from — and never mix.**

    | Channel | Update with |
    |---|---|
    | Homebrew | `brew upgrade herdr` |
    | mise | `mise upgrade herdr` |
    | nix | `nix profile upgrade --all` |
    | direct install | herdr's own stable update path (`herdr update`) |

    Package-manager installs do not support `herdr update` — updating a
    brew/mise/nix install with it leaves the package manager's record
    stale. And never let a second channel shadow the first (for example a
    direct install layered over a brew install): the `herdr` that resolves
    first on `PATH` wins, and both updaters now disagree about who owns it.
    `sandboxctl doctor` detects the install channel from the *resolved*
    binary path (symlinks followed) and prints channel-correct upgrade
    guidance, so a mistaken update path is visible before it bites.

## End-to-end: from no herdr to a verified cockpit

```bash
# 1. Install the TUI (see the checklist above for the other channels)
brew install herdr

# 2. Validate: version floor, then readiness as data
herdr --version             # >= 0.9.5
herdr status server --json  # read the "running" field — the exit code is always 0

# 3. Optional but recommended: the advisory doctor section
sandboxctl doctor                        # Herdr: binary, version, server, channel
sandboxctl doctor my-project --herdr     # + agent-manifest parity, per-pane agents

# 4. Open the cockpit
sandboxctl open my-project --herdr
# or, with auto-activation configured ([herdr] enabled = true):
sandboxctl open my-project
```

What that `open` does:

- gates on herdr availability (absent or below-floor binary → actionable
  error, never an auto-install) and auto-starts the `sandboxctl` session's
  server when it is down, re-reading readiness as data within a bounded
  window;
- builds the workspace with the herdr 0.9.5 primitives (`workspace create
  --no-focus` → `pane split --direction right --ratio 0.38 --no-focus` →
  `pane run`; `layout.apply` does not exist in 0.9.5);
- types the agent pane's wrapper command
  (`env HERDR_AGENT=<kind> sandboxctl open my-project ... --no-herdr`) and
  the shell pane's (`sandboxctl open my-project --shell --no-herdr`) — see
  [below](#how-agent-detection-works-and-why-herdr_agent-is-inline-only) for
  why the hint is inline;
- focuses the workspace and, with `[herdr] attach_on_open = true` (the
  default), attaches the TUI in the current terminal
  (`herdr --session sandboxctl attach`); `open` then exits with the TUI's
  exit status;
- on a repeat `open --herdr`, re-verifies the recorded workspace and
  focuses it — it never duplicates one.

Then verify detection — this is the bar for a *verified* cockpit:

```bash
herdr --session sandboxctl agent list
# opencode idle w1:p1          ← the agent pane: kind, state, workspace:pane

herdr --session sandboxctl agent get <pane>     # detection facts for one pane
herdr --session sandboxctl agent explain <pane> # the detection trail
```

`agent list` renders one line per detected agent as `kind state
<workspace>:<pane>`; the inspection verbs take the pane. The state shown is
herdr's coarse detection state — treat it as described in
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
- `${HERDR_ENV:-}` — herdr sets `HERDR_ENV=1` in every pane it runs, so
  the guard also suppresses the attach inside herdr panes.

Why it matters: herdr does not inspect tmux sessions launched inside its
panes, and a multiplexer nested inside herdr's panes causes
recursive-shrink rendering bugs (panes get smaller with every redraw).
Test in a **plain, non-tmux terminal first**: get a verified cockpit there
(see the [walkthrough](#end-to-end-from-no-herdr-to-a-verified-cockpit))
before adding herdr to a tmux-based workflow. If the cockpit works in a
plain terminal but misrenders or misbehaves with tmux in the pane, the
guard above is the fix.

## Sessions, attach, and in-pane opens

All sandboxctl↔herdr traffic — the cockpit, the `sandboxctl herdr`
commands, and the `delete`/`restart` lifecycle hooks — runs on the
dedicated named session `sandboxctl` (socket under
`~/.config/herdr/sessions/sandboxctl/herdr.sock`), so a cockpit never
touches your own herdr sessions. A bare `herdr` (the default session)
**will not show** sandboxctl cockpits — view and drive them with:

```bash
herdr --session sandboxctl
```

- **Attach**: `[herdr] attach_on_open = true` (the default) runs
  `herdr --session sandboxctl attach` in the current terminal after the
  cockpit is built or focused, and `open` exits with the TUI's exit status.
  Set it to `false` to keep your terminal — the cockpit still runs on the
  `sandboxctl` session; attach manually when you want it.
- **Server**: `open --herdr` auto-starts that session's server when it is
  down and polls readiness as data. Manual start:
  `herdr --session sandboxctl server start`.
- **In-pane opens**: herdr sets `HERDR_ENV=1` in its panes. An
  `open --herdr` invoked from *inside* a herdr pane splits the current pane
  into the cockpit instead of creating a workspace: no mapping is recorded,
  nothing is focused, and no attach runs (the TUI is already up). The split
  goes to the session that owns the current pane (herdr's default socket,
  or the session herdr exposes as `HERDR_SESSION`) — never the `sandboxctl`
  cockpit session.
- **Non-TTY / CI**: any *on* decision — an explicit `--herdr` included — is
  inert when `stdout` or `stdin` is not a TTY, or a CI environment is
  detected (truthy `CI`/`GITLAB_CI`/`GITHUB_ACTIONS`; `CI=0` or
  `CI=false` means *not* CI). `open` prints a note and continues with the
  plain open; a herdr server is never force-spawned under CI.

## Configuration

The `[herdr]` section tunes every sandboxctl↔herdr interaction — full
reference in the [configuration reference](configuration/index.md#herdr-cockpit):

```toml
[herdr]
enabled = false          # auto-activate for a plain `open` in an agent mode
binary = ""              # explicit herdr binary path (default: PATH discovery)
min_version = "0.9.5"    # version floor (can only raise the built-in 0.9.5)
right_ratio = 0.38       # width fraction of the right (shell) pane (0.1–0.9)
attach_on_open = true    # attach `herdr --session sandboxctl` after opening
```

- `enabled` applies to `sandboxctl open` in an agent mode only — `--shell`,
  `--code`, `--code-only`, and `--opencode-server` never auto-activate, and
  `create`'s auto-open never builds a cockpit (run `open` afterwards).
- `binary` and `min_version` gate **every** herdr consumer — the cockpit,
  `sandboxctl herdr status`/`close`, and the doctor section — through the
  same availability check.
- `right_ratio` and `attach_on_open` only affect the cockpit build.
- `extra_panes` (additional panes beyond the agent/shell pair) is
  **deferred**: the key is accepted by the schema so a config carrying it
  keeps loading, but it is ignored with a warning — the cockpit is a fixed
  2-pane layout today.

Whether one `open` builds a cockpit is resolved before any health check or
herdr call, with the precedence `--no-herdr` (always wins) > `--herdr` >
`SANDBOXCTL_NO_HERDR` > `SANDBOXCTL_HERDR_ENABLED` > `[herdr] enabled`.
The runtime switches toggle the cockpit per invocation without touching
`config.toml`.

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

`herdr agent get <pane>` / `herdr agent explain <pane>` inspect one pane's
detection (kind, final state, manifest source/version, and the trail that
led there); `sandboxctl doctor --herdr` summarizes the same verbs per pane.

## Known upstream interop

- **Kitty Keyboard Protocol backspace quirk** —
  [herdr#3058](https://github.com/herdrdev/herdr/issues/3058) (closed as
  spec-compliant), pi-tui#8442, and opencode#51086: backspace may misbehave
  in agent TUIs under the Kitty Keyboard Protocol depending on the
  terminal, and neither agent TUI exposes a user-facing opt-out. This is
  **unresolved upstream** — there is no sandboxctl or herdr configuration
  that works around it. Verify empirically per terminal.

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

- **Preview status / release gate**: the interop is doc-derived and the
  cockpit must not be announced as generally available (or enabled by any
  config default) until the #319 live smoke test passes against herdr
  0.9.5 (see the note at the top of this page).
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
| `the herdr server did not come up ...` or doctor reports `herdr server is not running` | the session's server is down and the auto-start failed | `herdr --session sandboxctl server start`, then retry; check `herdr status server --json` and read the `running` field, never the exit code |
| `NOTE: the Herdr cockpit was not started — no interactive terminal was detected` | non-TTY or CI context | Expected: the cockpit is intentionally inert there. Run `sandboxctl open <name> --herdr` from an interactive terminal |
| `ERROR: SSH alias for sandbox '...' is ambiguous` | a conflicting `Host` block in `~/.config/openshell/ssh_config` | Remove the conflicting block or add the `# sandboxctl-managed-sandbox: <name>` marker ([SSH troubleshooting](troubleshooting-ssh.md)). The cockpit's pane commands run a full `open`, so they hit the same wall |
| `open --herdr` split your current pane instead of opening a workspace | invoked from inside a herdr pane (`HERDR_ENV=1`) | Expected in-pane behavior: the split went to the session owning that pane. Run `open --herdr` from a plain terminal for a dedicated `sandboxctl`-session workspace |
| a bare `herdr` shows no cockpits | wrong session | `herdr --session sandboxctl` — cockpits live on the `sandboxctl` session, never the default one |
| `agent list` shows no agent (or a wrong kind) on the agent pane | detection missed the exec-time hint — for example the pane shell auto-attached tmux and consumed the line — or the server lacks the manifest | Check the [tmux guard](#the-tmux-guard); run `sandboxctl doctor <name> --herdr` for agent-manifest parity and the per-pane detection trail |
