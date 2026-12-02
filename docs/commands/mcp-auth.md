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
   logging to `/tmp/opencode-mcp-auth-<server>.log`;
2. polls that log (up to ~30s) for the authorize URL and parses the ephemeral
   callback port from its `redirect_uri=http://127.0.0.1:<PORT>/callback`
   parameter;
3. starts `openshell forward service --target-port <PORT> <sandbox>` on the
   host, so the browser's redirect to `127.0.0.1:<PORT>/callback` reaches the
   sandbox listener through the forward — no paste-back needed;
4. prints (and by default opens in your browser) the authorize URL;
5. polls `opencode mcp list` inside the sandbox until the server reports
   `connected` (up to `--timeout` seconds), then stops the forward.

The forward is always stopped when the command finishes — on success, on
timeout, and on error.

## Prerequisites

- The server must be declared in the sandbox's profile (the flat V1 `mcp`
  shape inside `[opencode.config]`, merged into `OPENCODE_CONFIG_CONTENT`).
  `mcp-auth` fails fast with a declaration hint if it is not.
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

## Caveats

- **No credential staging/export.** Unlike local-keychain MCP credentials
  (see [credentials](../configuration/credentials.md#mcp-oauth-credentials)),
  remote-server OAuth grants are *not* staged from the host or exported from
  the sandbox. Copying refresh tokens between credential stores is unverified
  and risks silent rotation invalidation, so it is deliberately not
  implemented; each sandbox completes its own handshake.
- On failure or timeout, the command prints a token-redacted tail of the
  sandbox auth log and a suggested next step.
