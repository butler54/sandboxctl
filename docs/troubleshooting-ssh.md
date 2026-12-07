# Troubleshooting Inbound SSH (VS Code Remote-SSH)

When `sandboxctl open <name> --code-only` (or `--code`) cannot attach VS Code
to a sandbox — or the connection drops after a network blip — the cause is
almost always on the **host side**: the SSH alias for the sandbox is missing or
stale, or the connection lacks keepalives. This guide explains how sandboxctl
resolves inbound SSH aliases and how to diagnose and fix failures.

## The alias chain

Connecting to a sandbox over SSH relies on three pieces, in order:

1. **`openshell sandbox ssh-config <name>`** — asks the OpenShell gateway for
   the sandbox's SSH entry (host, port, key material) as an `ssh_config`
   snippet.
2. **`~/.config/openshell/ssh_config`** — sandboxctl keeps those snippets
   here (`openshell.update_local_ssh_config`). An existing managed block for
   the sandbox is refreshed in place (stale host/port entries are replaced,
   unrelated entries are preserved); a missing block is appended. Your
   `~/.ssh/config` must `Include` this file:
   ```
   Include ~/.config/openshell/ssh_config
   ```
   Without the Include, the aliases exist but `ssh` never reads them.
3. **The alias itself** — OpenShell has used two shapes across versions:
   - bare: `openshell-<name>`
   - workspace-scoped: `openshell-<name>.<workspace>` (commonly
     `openshell-<name>.default`)

   `sandboxctl` probes both shapes (`health.resolve_ssh_host`) and uses
   whichever is live.

If the entry is missing or stale (for example after the gateway re-issued the
sandbox's port), `open` attempts **one idempotent re-sync** of
`~/.config/openshell/ssh_config` and re-probes. If the alias still does not
resolve, it prints an actionable warning — naming `openshell sandbox
ssh-config <name>`, the Include, and the doctor command — before falling back
to the historical `openshell-<name>` alias.

## Keepalives (VSCODE-04 layer 1)

VS Code Remote-SSH connections die on network blips when nothing keeps the
TCP stream alive (NAT/firewall idle timeouts). Before launching VS Code,
`open` writes an idempotent keepalive block to
`~/.config/openshell/ssh_config`:

```
Host openshell-* openshell-*.*
  ServerAliveInterval 60
  ServerAliveCountMax 3
  TCPKeepAlive yes
  ConnectTimeout 10
```

The `Host` line covers both alias shapes, so workspace-scoped aliases get the
same protection as bare ones. Re-running never duplicates the block.

## VS Code connection reuse

VS Code launches attach with `code --remote ssh-remote+<alias> <workspace>`.
Because VS Code reuses a single SSH **control connection** per host alias for
all its channels (window, extensions, port-forwards), the alias resolving
correctly matters more than any per-channel setting: a stale alias can make
VS Code silently open a window that never finishes connecting. If a VS Code
window is stuck on "Setting up SSH host", close it, re-run
`sandboxctl open <name> --code-only`, and check the warning output — an
unresolved alias is reported there, not hidden.

## Diagnose and fix

Run doctor on the sandbox:

```bash
sandboxctl doctor <name>
```

The **Inbound SSH** section reports which alias resolved:

```
--- Inbound SSH ---
  ✓ my-project: SSH alias resolved: openshell-my-project.default
```

or a failure with the fix hint:

```
--- Inbound SSH ---
  ✗ my-project: No SSH alias for sandbox 'my-project' resolved (neither
    openshell-<name> nor openshell-<name>.<workspace> is reachable)
    Fix: Run: sandboxctl doctor my-project --fix (regenerates
    ~/.config/openshell/ssh_config and trusts the host key on first connect)
```

To repair the SSH config and trust the host key:

```bash
sandboxctl doctor <name> --fix
```

`--fix` handles the three pre-2.x failure layers: it regenerates the block
from `openshell sandbox ssh-config` (live binary path and host-key
directives), adds the ownership marker when the live sandbox set proves there
is no colliding name, and TOFU-trusts the host key into the per-sandbox
`UserKnownHostsFile`. When a colliding sandbox name exists, it refuses the
aliased block and asks for a manual marker. A block for the exact alias whose
route differs from the gateway snippet (ProxyCommand arguments, or
HostName/Port/User when neither block has a ProxyCommand) is also refused and
left untouched: the same alias can name a sandbox on a different gateway, so
remove it manually after verifying where it points. Stale blocks are **not**
pruned automatically (the shared config spans workspaces and gateways, so
absence cannot be proven); remove them manually if needed. Automatic pruning is
deferred to #367. SSH repair is per sandbox (`sandboxctl doctor <name>
--fix`); a scoped fleet sweep is tracked in #368.

Manual fix, step by step:

```bash
# 1. Regenerate the sandbox's SSH entry
openshell sandbox ssh-config <name>

# 2. Verify your ~/.ssh/config includes the OpenShell-managed file
grep -i "^Include .*openshell/ssh_config" ~/.ssh/config

# 3. Trust the host key on first connect (writes the block's known-hosts file)
ssh -o StrictHostKeyChecking=accept-new openshell-<name>.default echo ok

# 4. Probe both alias shapes strictly
ssh -o ConnectTimeout=3 openshell-<name>.default echo ok
ssh -o ConnectTimeout=3 openshell-<name> echo ok
```

If both probes fail but `sandboxctl status <name>` shows the sandbox healthy,
the gateway is likely unreachable from the host (see the Gateways section of
`sandboxctl doctor`) — fix that first; the aliases point at the gateway's
forwarded port.

## OpenCode server tunnel

`sandboxctl open NAME --opencode-server` relies on the same inbound SSH
alias chain as VS Code (including the one-shot re-sync and the keepalive
block). The tunnel itself is an `ssh -fNL` forward from a host port to
`localhost:4096` inside the sandbox:

- **Readiness**: the command only reports success after the server answers
  `/api/info` inside the sandbox with a **2xx** (polled with backoff, ~30s
  cap). OpenCode v2 protects `/api/info` and generates a password by
  default, so an HTTP 401/403 means "listening" but **not usable**. When
  `OPENCODE_SERVER_PASSWORD` is configured the probe sends basic auth using
  the caller's host credential (delivered on stdin, never printed); a
  rejected challenge fails the command, including when an existing server
  was started with a different password. Without a configured password, a
  401/403 fails immediately with guidance to set `OPENCODE_SERVER_PASSWORD`
  and re-run. If the server never comes up, the command stops the
  `opencode serve` process it started and prints a **redacted** tail of
  `/sandbox/.opencode-server.log` — read it for the actual startup error
  (bad port, missing binary, crashed startup). Credentials are never
  printed. Any exception during readiness or tunnel setup also stops the
  server/tunnel this launch created; a per-launch PID file makes that
  cleanup survive a lost launch acknowledgement.
- **Idempotency**: re-running `open --opencode-server` against a sandbox
  whose server is already healthy does **not** start a second server; it
  just re-establishes the tunnel. "Port already in use" errors from the
  tunnel usually mean a stale forward from an earlier run.
- **Port fallback**: if host port 4096 is busy (a stale tunnel, another
  service), the next free host port is chosen automatically and the printed
  URL reflects it. The sandbox-side port stays 4096.
- **Tunnel errors**: ssh runs with `ExitOnForwardFailure=yes` and captured
  stderr, so a failed forward exits non-zero with the ssh error message and
  the failing command, instead of printing a success banner. A failed launch
  also stops any `opencode serve` process it started, so no daemon is left
  behind.
- **Auth**: OpenCode v2's `opencode serve` generates a password by default,
  so set `OPENCODE_SERVER_PASSWORD` in the host environment before running
  `open --opencode-server`; the command requires an authenticated 2xx. The
  password is staged into the sandbox's `.bashrc` (base64-encoded) and is
  never printed or logged. sandboxctl never reads or prints the generated
  password. On older builds where server auth is off, an unauthenticated
  2xx is still accepted.

### Stopping the server

There is no `sandboxctl stop` subcommand for the server; stop it manually:

```bash
# 1. Kill the SSH tunnel (use the host port from the open output, e.g. 4096)
pkill -f 'localhost:4096:localhost:4096'

# 2. Stop the sandbox itself (preserves the workspace)
openshell sandbox stop <name>
```

If your OpenShell version ships `openshell forward`, prefer it for
long-lived port-forwards; `open --opencode-server` does not depend on it.
