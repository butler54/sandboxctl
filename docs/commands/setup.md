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

## GitHub PAT pair provisioning

The GitHub credential step provisions the fine-grained **PAT pair** (#391,
see [credentials](../configuration/credentials.md#github-fine-grained-pat-pair-read-write))
with a guided flow per token:

1. It prints the exact creation recipe — the settings URL
   (`https://github.com/settings/personal-access-tokens/new`), the
   repository-access choice (*All repositories* for the Read PAT, *Only
   select repositories* covering every merge-mode profile's `[repos]` for
   the Write PAT), the permission matrix, and a recommended 90-day expiry.
2. It prompts for the token (hidden input). Press Enter to skip — `doctor`
   guides you later.
3. It validates **fail-closed**: both slots must be fine-grained PATs
   (`github_pat_` prefix and no `x-oauth-scopes` response header — classic
   PATs are rejected with an actionable message), `GET /user` must return
   200 with a login, and the Write PAT must grant push on every repo in
   every merge-mode profile's `[repos]`. Invalid tokens are never stored;
   the prompt repeats so a typo does not abort the whole setup.
4. On success it stores the token in the keychain
   (`sandboxctl-github-read-pat` / `sandboxctl-github-write-pat`) and asks
   for the expiry configured on GitHub, recording it in
   `credentials-meta.json` so `doctor` can warn before it lapses.

The Read PAT is pushed into the gateway's `github` provider credential. If
no Read PAT is stored but a legacy account-wide classic PAT is, that token
is used (with a deprecation notice) until you migrate.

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
