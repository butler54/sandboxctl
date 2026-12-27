"""OpenShell provider profiles managed by sandboxctl."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

import yaml

from sandboxctl.policy import OPENCODE_POLICY_BINARIES, PI_POLICY_BINARIES

# Bump when the generated gateway provider identity changes in a way that is
# not reusable in place (for example a provider *profile type* change). It is
# part of every agent-scoped gateway name, so a pinned provider created by an
# older naming scheme can coexist with the new one instead of being mistaken
# for a same-name provider whose type/credentials must be replaced.
#
# v3 bounds every generated id to OpenShell's 64-character provider-type limit.
PROVIDER_GATEWAY_ID_VERSION = 3

# OpenShell 0.1.7 rejects a provider *type* longer than 64 characters. A
# sandboxctl-managed gateway provider reuses one generated id as its name,
# type, profile id, and composed ``_provider_<id>`` policy rule, so every one
# of those must be bounded to this single limit.
OPEN_SHELL_PROVIDER_ID_MAX_LENGTH = 64

# Length of the collision digest appended when a configured provider id cannot
# be used verbatim as an OpenShell id. Twelve hex digits keep accidental
# collisions negligible without making the provider name unwieldy.
_PROVIDER_ID_DIGEST_LENGTH = 12

# OpenShell requires lowercase kebab-case provider profile ids (a-z, 0-9 and
# single hyphens). Config ids are more permissive (they allow '.' and '_'), so
# normalize them before they reach a profile file, gateway provider, or policy
# rule.
_PROVIDER_ID_NON_KEBAB_RE = re.compile(r"[^a-z0-9]+")


def bounded_provider_id(provider_id: str, *, suffix: str = "") -> str:
    """Bound a generated provider id to OpenShell's provider-type limit.

    ``suffix`` is the identity-bearing tail of the generated id (an agent
    token, naming-scheme version, and collision digest, for example). When the
    readable prefix must shrink, the suffix is preserved intact so two
    identities that share a long prefix still produce different names. If even
    the suffix would not fit, a digest of the whole candidate becomes the tail.

    Truncation is only applied when needed, so existing short ids keep their
    current names.
    """
    candidate = f"{provider_id}{suffix}"
    if len(candidate) <= OPEN_SHELL_PROVIDER_ID_MAX_LENGTH:
        return candidate
    if suffix and len(suffix) < OPEN_SHELL_PROVIDER_ID_MAX_LENGTH:
        keep = OPEN_SHELL_PROVIDER_ID_MAX_LENGTH - len(suffix)
        prefix = provider_id[:keep].rstrip("-") or "provider"
        bounded = f"{prefix}{suffix}"
        if len(bounded) <= OPEN_SHELL_PROVIDER_ID_MAX_LENGTH:
            return bounded
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:_PROVIDER_ID_DIGEST_LENGTH]
    keep = OPEN_SHELL_PROVIDER_ID_MAX_LENGTH - _PROVIDER_ID_DIGEST_LENGTH - 1
    prefix = provider_id[:keep].rstrip("-") or "provider"
    return f"{prefix}-{digest}"


def kebab_provider_id(provider_id: str) -> str:
    """Return an OpenShell-safe kebab-case id for a configured provider id.

    A canonical id is returned verbatim so existing ``my-llm`` providers keep
    their name. Any id that needs rewriting (for example ``my_llm`` or
    ``my.llm``) gets a digest of its exact spelling. That keeps the rewrite
    collision-safe: ``my_llm`` and ``my-llm`` normalize to different gateway
    ids, and two different ids can never collapse onto the same generated id.

    The result is always bounded to OpenShell's 64-character provider-type
    limit. Rewritten ids keep their exact-spelling digest as the suffix; a
    canonical id that is itself too long gets a digest of its full spelling.
    """
    normalized = _PROVIDER_ID_NON_KEBAB_RE.sub("-", provider_id.lower()).strip("-")
    if not normalized:
        normalized = "provider"
    if normalized == provider_id:
        return bounded_provider_id(provider_id)
    digest = hashlib.sha256(provider_id.encode("utf-8")).hexdigest()[:_PROVIDER_ID_DIGEST_LENGTH]
    return bounded_provider_id(normalized, suffix=f"-{digest}")


#: Gateway provider names owned by sandboxctl's built-in integrations. A
#: custom provider must never register one of these names: its provider create
#: would replace the built-in endpoint/credential (or fail identity
#: verification when a pinned built-in provider is reused). ``vertex-claude``
#: is a provider *name* created from the ``google-vertex-ai`` profile, and
#: ``anthropic-direct`` is the upstream Anthropic provider registered when no
#: Vertex project is configured.
RESERVED_GATEWAY_PROVIDER_NAMES = frozenset(
    {
        "github",  # GITHUB_PROFILE id and built-in provider name
        "google-vertex-ai",  # GOOGLE_VERTEX_AI_PROFILE id
        "vertex-claude",  # provider name created from google-vertex-ai
        "anthropic-direct",  # upstream Anthropic provider name
    }
)

#: Provider *profile ids/types* whose definitions are built in. Custom
#: providers share one global providers directory, so importing a profile
#: with one of these ids replaces the definition (endpoints and credential
#: schema) for every provider of that type — including the built-in
#: ``anthropic-direct`` provider, which is created with the upstream
#: ``anthropic`` profile type. ``github`` and ``google-vertex-ai`` are the
#: sandboxctl-managed profile ids; keep this set in sync with every
#: ``create_type`` used by a built-in provider plan.
RESERVED_PROVIDER_PROFILE_IDS = frozenset(
    {
        "github",  # GITHUB_PROFILE id and create_type
        "google-vertex-ai",  # GOOGLE_VERTEX_AI_PROFILE id and create_type
        "anthropic",  # upstream profile type used by anthropic-direct
    }
)

#: Every built-in provider identity a custom provider must not generate.
RESERVED_PROVIDER_IDS = RESERVED_GATEWAY_PROVIDER_NAMES | RESERVED_PROVIDER_PROFILE_IDS


def reserved_provider_name_collisions(custom_gateway_names: dict[str, str]) -> list[tuple[str, str]]:
    """Return configured ids whose generated name shadows a built-in identity.

    ``custom_gateway_names`` maps each configured provider id to the gateway
    provider/profile id provisioning would create for it. A canonical id is
    identical for all three identities, so checking the generated name also
    protects the built-in profile id/type it would import.
    """
    return [
        (provider_id, gateway_name)
        for provider_id, gateway_name in sorted(custom_gateway_names.items())
        if gateway_name in RESERVED_PROVIDER_IDS
    ]


def validate_reserved_provider_names(
    custom_gateway_names: dict[str, str],
    *,
    context: str = "custom provider",
) -> None:
    """Reject custom providers that shadow a built-in gateway provider.

    Agent-scoped names (pi's versioned ids) are distinct from the built-ins
    and therefore allowed; a canonical OpenCode id that equals a built-in
    provider name, profile id, or profile type is not.

    Callers must pass only providers that are in the active plan. An
    out-of-scope provider is never imported or registered, so it cannot
    overwrite a built-in profile; rejecting it would make one agent's
    otherwise-safe namespaced provider block unrelated profiles.

    Validation happens while building the provider plan and before the first
    gateway mutation, so a rejected configuration writes no provider profile
    and imports nothing.
    """
    collisions = reserved_provider_name_collisions(custom_gateway_names)
    if not collisions:
        return
    details = ", ".join(f"{provider_id!r} -> {gateway_name!r}" for provider_id, gateway_name in collisions)
    reserved = ", ".join(sorted(RESERVED_PROVIDER_IDS))
    raise ValueError(
        f"{context}: custom provider id(s) {details} collide with reserved built-in gateway "
        f"provider name(s) or profile id(s)/type(s) ({reserved}). Rename the custom provider so "
        "it generates a distinct gateway id; reserved identities belong to sandboxctl's managed "
        "GitHub/Vertex/Anthropic providers"
    )


# OpenShell 0.1 no longer ships the Vertex profile with the local gateway. Keep
# this profile in sync with OpenShell's documented google-vertex-ai profile so
# --from-gcloud-adc has the credential schema it requires.
GOOGLE_VERTEX_AI_PROFILE = """\
id: google-vertex-ai
display_name: Google Vertex AI
description: Google Vertex AI inference provider
category: inference
inference_capable: true
credentials:
  - name: service_account_key
    env_vars: [GOOGLE_SERVICE_ACCOUNT_KEY]
    required: false
  - name: service_account_token
    env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN, VERTEX_AI_SERVICE_ACCOUNT_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
  - name: gcloud_adc_token
    env_vars: [GOOGLE_VERTEX_AI_TOKEN, VERTEX_AI_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
    refresh:
      strategy: oauth2_refresh_token
      token_url: https://oauth2.googleapis.com/token
      scopes: [https://www.googleapis.com/auth/cloud-platform]
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      material:
        - name: client_id
          required: true
        - name: client_secret
          required: true
          secret: true
        - name: refresh_token
          required: true
          secret: true
discovery:
  credentials: [service_account_token, gcloud_adc_token]
endpoints:
  - host: "*-aiplatform.googleapis.com"
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.us.rep.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.eu.rep.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""


GITHUB_PROFILE = """\
id: github
display_name: GitHub
description: GitHub API and Git operations
category: source_control
credentials:
  - name: api_token
    description: GitHub token
    env_vars: [GITHUB_TOKEN, GH_TOKEN]
    required: true
    auth_style: bearer
    header_name: authorization
discovery:
  credentials: [api_token]
endpoints:
  # API is read-write: profiles need gh issue/PR creates (osac architect
  # workflow). Per-repo API scoping is not expressible in a provider profile;
  # the GitHub token's scope remains the per-repo authorization.
  - host: api.github.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: api.github.com
    port: 443
    path: /graphql
    protocol: graphql
    access: read-write
    enforcement: enforce
  # Git transport is read-write: pushes go over HTTPS like every other git
  # operation, replacing the SSH port-22 workaround. Egress stays coarse;
  # the GitHub token's scope is the per-repo authorization (fine-grained
  # PATs tracked separately).
  - host: github.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
binaries: [/usr/bin/gh, /usr/local/bin/gh, /usr/bin/git, /usr/local/bin/git]
"""


def custom_provider_profile(provider_id: str, display_name: str, base_url: str, api_key_env: str) -> str:
    """OpenShell provider profile YAML for a custom OpenAI-compatible endpoint (#178, #205).

    The endpoint host and port are parsed from the (config-validated, HTTPS-only)
    base URL rather than interpolated as text, so only the bare hostname — never
    the URL path or any untrusted characters — lands in the profile.

    ``provider_id`` is normalized to OpenShell's kebab-case profile-id grammar
    as a final safety net. Callers normally pass the already-derived gateway id
    so the profile id, provider name, and policy rule are identical.
    """
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        msg = f"custom provider base_url must be an HTTPS URL with a host, got: {base_url!r}"
        raise ValueError(msg)
    profile = {
        "id": kebab_provider_id(provider_id),
        "display_name": display_name,
        "description": "Custom OpenAI-compatible provider (sandboxctl-managed)",
        "category": "inference",
        "inference_capable": True,
        "credentials": [
            {
                "name": "api_key",
                "env_vars": [api_key_env],
                "required": True,
                "auth_style": "bearer",
                "header_name": "authorization",
            }
        ],
        "discovery": {"credentials": ["api_key"]},
        "endpoints": [
            {
                "host": parsed.hostname,
                "port": parsed.port or 443,
                "protocol": "rest",
                "access": "read-write",
                "enforcement": "enforce",
            }
        ],
        # OpenCode + pi launcher/package paths: the profile is agent-agnostic —
        # either coding agent may connect through the custom endpoint (#247).
        "binaries": sorted([*OPENCODE_POLICY_BINARIES, *PI_POLICY_BINARIES]),
    }
    return yaml.safe_dump(profile, sort_keys=False)
