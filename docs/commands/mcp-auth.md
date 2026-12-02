# mcp-auth

Complete the OAuth handshake for a remote MCP server inside a sandbox.

```bash
sandboxctl mcp-auth <sandbox> <server> [options]
```

| Argument / Option | Description |
|---|---|
| `<sandbox>` | Sandbox name |
| `<server>` | Remote MCP server name, as declared in the profile's opencode config |
| `--timeout <seconds>` | Seconds to wait for OAuth completion (default: 180) |
| `--no-browser` | Print the authorize URL instead of opening a browser |

## What it does

Remote MCP servers (e.g. Atlassian) are declared in a profile via an
`[opencode.config.mcp.<server>]` fragment (see
[profiles](../configuration/profiles.md#opencodeconfig)). Before opencode can
use such a server, you must complete its OAuth consent flow once — and in a
headless sandbox that flow does not work on its own:

- opencode's headless OAuth flow expects you to paste a callback code back
  into the terminal, but there is no interactive terminal to paste into, so
  the flow stalls;
- the OAuth callback listener binds an **ephemeral** loopback port that
  cannot be pinned in advance, so the browser redirect to
  `127.0.0.1:<port>/callback` never reaches the sandbox.

`sandboxctl mcp-auth` orchestrates the verified workaround end-to-end:

1. launches `opencode mcp auth <server>` **detached** inside the sandbox,
   logging to a per-run `/tmp/opencode-mcp-auth-<server>-<run>.log`;
2. polls that log (up to ~30s) for the authorize URL and parses the ephemeral
   callback port from its `redirect_uri=http://127.0.0.1:<PORT>/callback`
   parameter;
3. starts `openshell forward service --target-port <PORT> <sandbox>` on the
   host through the sandbox's associated gateway, so the browser's redirect
   to `127.0.0.1:<PORT>/callback` reaches the sandbox listener through the
   forward — no paste-back needed;
4. prints (and by default opens in your browser) the original, unmodified
   authorize URL (encoded scopes stay encoded);
5. polls `opencode mcp list` inside the sandbox until the server reports
   `connected` (up to `--timeout` seconds), then stops the forward.

The forward **and** the detached sandbox-side `opencode mcp auth` process are
always stopped when the command finishes — on success, on timeout, and on
error.

## Prerequisites

- The server must be declared in the sandbox's **actual** staged/effective
  opencode config (the flat V1 `mcp` shape inside `[opencode.config]`, merged
  into `OPENCODE_CONFIG_CONTENT`, or the config file staged at create time).
  `mcp-auth` fails fast with a declaration hint if that readable config omits
  it. If the sandbox config cannot be read, the current host config is used
  only as an explicitly-marked fallback; otherwise the check is reported as
  unknown and auth proceeds.
- The sandbox must be running and reachable.
- An `openshell` CLI version that supports `openshell forward service`. If the
  forward fails, the command surfaces the CLI's stderr — upgrade with
  `sandboxctl upgrade` if needed.
- A browser on the host (or `--no-browser` to copy the URL elsewhere).

## Example

```bash
$ sandboxctl mcp-auth my-sandbox atlassian
Starting 'opencode mcp auth atlassian' in sandbox 'my-sandbox'...
Waiting for the OAuth authorize URL...
Callback port: 53912
Forwarding host port to sandbox callback port 53912...

Open this URL in your browser to authorize the MCP server:
  https://auth.atlassian.com/authorize?...

Waiting for 'atlassian' to connect (timeout 180s)...
✓ MCP server 'atlassian' is connected in sandbox 'my-sandbox'.
```

## One-time per sandbox

The resulting OAuth grant (access + refresh token) is stored inside the
sandbox by opencode, so `mcp-auth` is **one-time per sandbox**: after a
successful run, opencode refreshes the session on its own. You need to run it
again only after recreating the sandbox (`sandboxctl restart`) or after the
grant is revoked server-side.

### Lifecycle

- **Auth is per-sandbox.** The OAuth grant lives inside the sandbox (in
  opencode's credential store there), not on the host. A re-created sandbox
  starts with no grant and must be re-authed with `sandboxctl mcp-auth` for
  every remote server it uses.
- **Credential DB staging is intentionally not implemented.** Remote-server
  OAuth grants are not staged from the host keychain into the sandbox (and
  not exported out of it): copying refresh tokens between credential stores
  is unverified and risks silent rotation invalidation (a rotated refresh
  token can invalidate the copy mid-session). Each sandbox completes its own
  handshake.
- **Detecting missing auth.** `sandboxctl doctor <sandbox>` reports a
  *Remote MCP* section from the sandbox's actual staged/effective config
  (live `OPENCODE_CONFIG_CONTENT` and the staged config file): it checks
  `opencode mcp list` inside the sandbox and warns with the exact remediation
  (`sandboxctl mcp-auth <sandbox> <server>`) for any server that is not
  connected. A fully failed declaration probe is reported as unknown rather
  than as "no servers declared"; a partial probe failure is shown alongside
  the servers that could be read. Profile and host configs are used only as
  explicitly-marked fallbacks when the sandbox state is unreadable. The
  warning never fails the doctor run, and no tokens are printed.


## Caveats

- **No credential staging/export.** Unlike local-keychain MCP credentials
  (see [credentials](../configuration/credentials.md#mcp-oauth-credentials)),
  remote-server OAuth grants are *not* staged from the host or exported from
  the sandbox. Copying refresh tokens between credential stores is unverified
  and risks silent rotation invalidation, so it is deliberately not
  implemented; each sandbox completes its own handshake.
- On failure or timeout, the command prints a token-redacted tail of the
  sandbox auth log and a suggested next step.
