# sandboxctl setup

Initial setup and credential configuration.

Runs the first-run onboarding: prerequisites (openshell, podman, gateway),
bundled profiles and skills, shell completion, SSH key, GitHub/GitLab
credentials, gateway providers, and optional MLflow.

## Usage

```
sandboxctl setup [--adopt-providers] [--gateway KEY] [--github-token] [--gitlab-token]
```

## Options

| Option | Description | Default |
|--------|-------------|---------|
| `--adopt-providers` | Verify configured gateway providers against the live gateway and record trusted identities for pre-2.x providers. Non-destructive: nothing is deleted. Cannot be combined with either token-recovery flag. | `False` |
| `--gateway KEY` | Gateway key to adopt providers on (with `--adopt-providers`). | Active gateway |
| `--github-token` | Prompt for a replacement GitHub PAT with hidden input, validate it against the GitHub API, and store it under the configured `keychain.github_service`. Skips all first-run steps. May be combined with `--gitlab-token`. | `False` |
| `--gitlab-token` | Prompt for a replacement GitLab PAT with hidden input, validate it against every GitLab server configured in profiles, and store it under the configured `keychain.gitlab_service`. Requires at least one discoverable GitLab server. Skips all first-run steps. May be combined with `--github-token`. | `False` |

## Recovering a GitHub or GitLab token

`sandboxctl doctor` advertises these targeted recovery commands when a stored
PAT is missing, invalid, or expired (for GitLab, when at least one GitLab
server is configured):

```
sandboxctl setup --github-token
sandboxctl setup --gitlab-token
```

Each command prompts with hidden input, validates before storing, and leaves
the other first-run onboarding steps untouched. Pass both flags together to
replace both tokens in one invocation. On success, the command prints the
`sandboxctl doctor <sandbox> --fix` follow-up for re-injecting the token into
running sandboxes.

Tokens are stored in the configured keychain service (`keychain.github_service`
or `keychain.gitlab_service`) under the current `$USER` account. First-run
GitLab setup uses the same `keychain.gitlab_service` entry as doctor and create,
so a token validated during onboarding remains visible to both. When `USER` is
unset, setup, create, recovery, and doctor all use the shared `sandboxctl`
account so the stored token remains visible to `doctor`.

An empty or rejected token is never stored. GitLab validation covers the
effective server set of every readable profile: an explicit
`credentials.gitlab_servers` list overrides that profile's repository keys,
and repository keys are only a fallback when the list is empty. Unreadable
profiles abort the recovery rather than silently reducing validation coverage.
If no GitLab servers are configured, recovery also exits non-zero without
prompting or storing anything, because there is no server against which the
token could be validated. Doctor reports the aggregate GitLab PAT check as not
applicable in that configuration instead of advertising a recovery command
that cannot succeed; a profile that explicitly requires GitLab still fails
readiness until a token is available.

`--adopt-providers` is a separate operation and cannot be combined with either
token-recovery flag.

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
