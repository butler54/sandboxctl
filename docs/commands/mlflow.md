# sandboxctl mlflow

Manage the MLflow tracking server used for Claude Code / opencode session
observability.

## Usage

```
sandboxctl mlflow start
sandboxctl mlflow stop
sandboxctl mlflow status
```

## Subcommands

| Command | Description |
|---|---|
| `start` | Start the managed MLflow tracking server (Podman container with bind-mounted storage). No-op in external mode. |
| `stop` | Stop the managed MLflow container. No-op in external mode. |
| `status` | Show server state, tracking URI, and data-directory size (managed), or a reachability probe (external). |

## Configuration

The server is configured via the `[mlflow]` section of `config.toml`:

```toml
[mlflow]
tracking_uri = "http://localhost:5050"   # http/https only
managed = true                            # sandboxctl manages a Podman container
data_dir = "~/.config/sandboxctl/mlflow-data"
port = 5050
```

- **Managed mode** (`managed = true`): sandboxctl runs and lifecycles the MLflow
  container locally, persisting data to `data_dir` (survives Podman VM restarts
  via a bind mount).
- **External mode** (`managed = false`): you provide a reachable `tracking_uri`;
  sandboxctl only validates and injects it — it never starts or stops a
  container.

At `sandboxctl create`, when an **opencode** profile has `mlflow = true`, sandboxctl validates
the server is healthy (starting the managed container and polling with backoff
if needed), then injects `MLFLOW_TRACKING_URI` into the sandbox. If the server
can't be made healthy, create fails closed with a clear error. pi profiles
ignore the `mlflow` toggle (see [Tracing support](#tracing-support) below).

See [Profiles](../configuration/profiles.md) for the per-profile `mlflow` toggle.

## Tracing support

MLflow tracking is **opencode-only and env-only**: sandboxctl injects
`MLFLOW_TRACKING_URI` (plus the server lifecycle above) and nothing else.
Any tool inside the sandbox that reads that env var — the `mlflow` Python
client, your own scripts — logs to the configured server.

Automatic session tracing is currently blocked upstream: the official
[`@mlflow/opencode`](https://www.npmjs.com/package/@mlflow/opencode) plugin
(0.5.0) implements the opencode **v1** plugin API, and the sandbox image pins
`@opencode/cli` 2.3.2 (v2), which does not run v1 plugin implementations.
sandboxctl therefore does not stage the plugin or set `MLFLOW_EXPERIMENT_ID`
(their only consumers would be the unstaged plugin).

The upstream requirement is a port of the plugin to the v2 plugin API
(`Plugin.define` / `setup` entry points). When that ships, sandboxctl will
wire plugin staging and `MLFLOW_EXPERIMENT_ID` injection. Until then,
`@mlflow/*` plugin entries and plugin directories are **always** stripped
from the staged opencode config, regardless of the profile's `mlflow`
toggle: the supported sandbox image is opencode v2, where the v1 plugin
cannot run. If you run a custom opencode v1 image, install the plugin
yourself; sandboxctl will not stage it for you.

## Status

Implemented.
