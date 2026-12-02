# sandboxctl policy

Show and reconcile sandbox policies.

A sandbox keeps the policy it was created with until it is reloaded or
recreated. When a profile's `policy.yaml` is edited after the sandbox was
created, the sandbox's active policy **drifts** from the profile. The `policy`
command group makes that drift visible and reconciles network-only drift
without recreating the sandbox.

## Usage

```
sandboxctl policy show NAME [OPTIONS]
sandboxctl policy sync NAME [OPTIONS]
```

## sandboxctl policy show

Print the drift status of a sandbox: `current`, `network-drift`,
`filesystem-drift`, or `unknown`, with details. For network drift, a compact
added / removed / changed summary of the differing network rules is included.
`show` is read-only and always exits 0.

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--profile, -p` | Profile to compare against (overrides the recorded association). | Recorded association, else the profile matching the sandbox name |

## sandboxctl policy sync

Reload a sandbox's drifted **network** policy from its profile (hot reload, no
recreation). Sync is opt-in: it asks for confirmation before mutating unless
`--yes` is given. Use `--dry-run` to print the pending rule changes without
applying anything.

Filesystem, `filesystem_policy`, and `landlock` drift cannot be hot-reloaded;
sync refuses and tells you to recreate the sandbox with
`sandboxctl restart NAME`.

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--profile, -p` | Profile to reconcile from. Recorded as the sandbox's association so future `open`/`sync` calls don't need the flag. The agent identity captured at creation is preserved, even if the profile's `agent` value was edited. | Recorded association, else the profile matching the sandbox name |
| `--repair-agent` | Explicitly replace the recorded agent identity with the profile's current `agent`. Only use this after verifying (or recreating) the sandbox's real agent; an ordinary sync never changes identity. | `False` |
| `--gateway` | Gateway key to record for the sandbox. Repairs the gateway half of the association pair after a failed create cleanup, so later operations route to the gateway that actually hosts it. | Recorded gateway association |
| `--dry-run` | Show the pending network rule changes without mutating. Writes no profile or gateway association. | `False` |
| `--yes, -y` | Skip the confirmation prompt. | `False` |

Recording a profile with `--profile` does **not** repair agent identity. The
agent recorded when the sandbox was created remains authoritative so an
edited profile cannot silently turn an OpenCode sandbox into a pi sandbox (or
the reverse). If the profile and recorded identity disagree, sync preserves
the record and prints the `--repair-agent` guidance. Legacy associations with
no recorded identity are left **unset** by an ordinary sync; only
`--repair-agent` (after verifying the sandbox's real agent) records one.

## Sandbox → profile and gateway associations

`sandboxctl create` records which profile each sandbox was created from in
`<config-dir>/sandboxes.json`, so sandboxes created with a custom
`--name` are still compared against the right profile. It also records the
gateway (by key) when the profile names one. `sandboxctl delete`
removes the record. `policy show`, `policy sync`, `open`, `list`, and `doctor`
all resolve the profile through this store, falling back to the profile whose
name matches the sandbox.

If a create cannot write its associations and automatic cleanup also fails,
the reported recovery command restores **both** halves, including the gateway:

```
sandboxctl policy sync my-sandbox --profile dev --gateway k8s-prod
```

`--gateway` writes the association immediately, before drift reconciliation,
so a sandbox on a non-active gateway is no longer left misrouted. This is also
the manual repair path when an older create left only the profile association.
The one exception is `--dry-run`: no association — profile or gateway — is
written. A dry run only uses `--gateway` to query that gateway, and its
"run without --dry-run" hint repeats both `--profile` and `--gateway` so the
real run cannot fall back to a same-named sandbox on another gateway.

When the sandbox was created on the active gateway and that gateway is not a
configured `[gateways]` key, recovery does not invent a bogus key. It names
the active gateway explicitly and tells you to remove any stale `gateway`
entry for the sandbox from `sandboxes.json`; no association means "follow the
active gateway". Do that reset **before** running `policy sync`: while the
stale entry is present, sync resolves that gateway and reloads the policy of
its same-named sandbox. Add the gateway under `[gateways]` if you want to
record it by key with `--gateway`.

Only a missing `sandboxes.json` is treated as an empty store. If the file
exists but cannot be read or parsed, commands fail with an actionable error
and leave the file untouched — they never fall back to the name-matching
profile or overwrite the damaged store. Repair or remove the file, then retry.

## Drift visibility elsewhere

- `sandboxctl open NAME` prints a WARNING when the sandbox has drifted.
- `sandboxctl list` shows a Policy column per running sandbox.
- `sandboxctl doctor NAME` reports drift and `doctor --fix` hot-reloads
  network-only drift (see [doctor](doctor.md)).

## Status

Implemented.
