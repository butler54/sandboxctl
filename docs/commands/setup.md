# sandboxctl setup

Initial setup and credential configuration.

Runs the first-run onboarding: prerequisites (openshell, podman, gateway),
bundled profiles and skills, shell completion, SSH key, GitHub/GitLab
credentials, gateway providers, and optional MLflow.

## Usage

```
sandboxctl setup [--adopt-providers] [--gateway KEY]
```

## Options

| Option | Description | Default |
|--------|-------------|---------|
| `--adopt-providers` | Verify configured gateway providers against the live gateway and record trusted identities for pre-2.x providers. Non-destructive: nothing is deleted. | `False` |
| `--gateway KEY` | Gateway key to adopt providers on (with `--adopt-providers`). | Active gateway |

## Adopting pre-2.x providers

Providers created before the versioned identity-label scheme carry no
`sandboxctl-provider-identity` label. Reconciliation refuses to reuse an
unverifiable provider, and the gateway refuses to delete one that running
sandboxes pin — which blocks every new create on that gateway. The
non-destructive migration path is:

```
sandboxctl setup --adopt-providers
```

The command verifies each configured provider identity against the live
gateway (provider type, credential/config references, and the live provider
profile's endpoints) and records a trusted identity for the providers that
match. It reports what was adopted, what still mismatches (with reasons),
and never deletes or replaces anything. See
[credentials](../configuration/credentials.md) for the full provider trust
model.

## Status

Implemented.
