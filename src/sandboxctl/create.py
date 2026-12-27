"""Sandbox creation: staging, build, post-launch setup, repo cloning."""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import uuid
import zlib
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import typer
import yaml

from sandboxctl import associations, mlflow_cmd
from sandboxctl import openshell as osh
from sandboxctl.config import (
    ResolvedCustomProvider,
    SandboxctlConfig,
    resolved_custom_providers,
    validate_openai_account_aliases,
    validate_openai_provider_id_collisions,
)
from sandboxctl.credentials import get_credential, upsert_bashrc_export
from sandboxctl.models import (
    SSH_DEPRECATION_MESSAGE,
    ClaudePermissions,
    ClaudeSettings,
    ClaudeState,
    Profile,
)
from sandboxctl.openshell import SandboxError
from sandboxctl.pi_catalog import (
    PI_VERSION,
    normalize_pi_version,
    openai_catalog_version_for_version,
    openai_model_catalog_for_version,
    supported_pi_versions,
)
from sandboxctl.policy import (
    EndpointIdentity,
    ProviderAttachmentStateError,
    ProviderRuleSpec,
    evaluate_provider_overlap,
    lookup_opencode_provider_attachments,
    prepare_policy_for_apply,
    record_policy_association,
    rule_endpoint_specs,
)
from sandboxctl.provider_adoption import adoption_context
from sandboxctl.provider_profiles import (
    GITHUB_PROFILE,
    GOOGLE_VERTEX_AI_PROFILE,
    PROVIDER_GATEWAY_ID_VERSION,
    RESERVED_GATEWAY_PROVIDER_NAMES,
    RESERVED_PROVIDER_PROFILE_IDS,
    bounded_provider_id,
    custom_provider_profile,
    kebab_provider_id,
    validate_reserved_provider_names,
)

logger = logging.getLogger(__name__)

_REPO_RE = re.compile(r"^[a-zA-Z0-9._/-]+$")

# pi's models.json apiKey form that keeps secrets out of the generated file: a
# provider- and endpoint-versioned env-var reference such as
# ${PI_ENMAAS_ENMAAS_KEY_1a2b3c4d_280c5542_API_KEY}. Pi resolves it from the
# sandbox environment; staging never writes a literal key or a !command value.
_PI_ENV_API_KEY_RE = re.compile(r"^\$(?:\{([^}]+)\}|([A-Za-z_][A-Za-z0-9_]*))$")

# sandboxctl custom providers are OpenAI-compatible gateways. This is the
# pi API identifier from the pinned pi 1.7.0 schema (models.schema.json).
_PI_CUSTOM_PROVIDER_API = "openai-completions"

# Per-model metadata copied from the host ~/.pi/agent/models.json when the
# provider and model ids match an enabled sandboxctl provider. Credential- and
# endpoint-bearing fields (apiKey, headers, api, baseUrl) are deliberately
# never copied: sandboxctl owns the endpoint and the credential reference.
# Only fields whose shape this module validates are merged, so arbitrary host
# data cannot make the generated document invalid for pi.
_PI_MODEL_METADATA_KEYS = (
    "name",
    "reasoning",
    "input",
    "contextWindow",
    "maxTokens",
    "cost",
    "samplingParams",
    "compat",
)

# pi 1.7.0 ProviderCompat allowlist (models.schema.json $defs/ProviderCompat).
# Host compatibility hints are useful for gateways that need a specific
# max-tokens field or thinking format, but the rest of a host entry is not
# safe to copy blindly. Unknown keys and values with the wrong type are
# dropped; the generated document is then re-validated below.
_PI_COMPAT_BOOL_KEYS = frozenset(
    {
        "supportsStore",
        "supportsDeveloperRole",
        "supportsReasoningEffort",
        "supportsUsageInStreaming",
        "supportsFinishReason",
        "requiresToolResultName",
        "requiresAssistantAfterToolResult",
        "requiresNonNullAssistantContent",
        "requiresToolsWithToolHistory",
        "requiresThinkingAsText",
        "requiresReasoningContentOnAssistantMessages",
        "zaiToolStream",
        "supportsThinkingTokenBudget",
        "supportsOpenAIGrammarTools",
        "supportsMidConvoSystemMessages",
        "supportsMidConvoToolAdditions",
        "supportsStrictMode",
        "sendSessionAffinityHeaders",
        "supportsLongCacheRetention",
        "supportsAdditionalTools",
        "supportsToolSearch",
        "supportsExplicitPromptCacheMode",
        "supportsMidConvoEffort",
        "supportsMaxOutputTokens",
        "supportsEagerToolInputStreaming",
        "supportsCacheControlOnTools",
        "supportsTemperature",
        "forceAdaptiveThinking",
        "allowEmptySignature",
        "supportsStrictTools",
        "supportsMidConvoToolChanges",
        "supportsMessageThreads",
        "supportsReasoningReplay",
        "sendImageOptInHeader",
    }
)
_PI_COMPAT_ENUM_KEYS: dict[str, frozenset[str]] = {
    "maxTokensField": frozenset({"max_completion_tokens", "max_tokens"}),
    "thinkingFormat": frozenset(
        {
            "openai",
            "openrouter",
            "deepseek",
            "ant-ling",
            "together",
            "baseten",
            "zai",
            "qwen",
            "chat-template",
            "qwen-chat-template",
            "string-thinking",
        }
    ),
    "thinkingTokenBudgetField": frozenset({"thinking_token_budget", "thinking_budget", "thinking_budget_tokens"}),
    "sessionAffinityFormat": frozenset({"openai", "openai-nosession", "openrouter"}),
    "promptCacheKeyMode": frozenset({"auto", "enabled", "disabled"}),
    "imageInput": frozenset({"assets", "images", "state-image-urls"}),
    # The schema constrains this to the single convention pi implements; an
    # arbitrary string would be staged and ignored (or rejected) at runtime.
    "cacheControlFormat": frozenset({"anthropic"}),
}
_PI_COMPAT_NUMBER_KEYS = frozenset({"vllmPriority"})
_PI_COMPAT_ARRAY_KEYS = frozenset({"allowedFallbackModels"})
_PI_COMPAT_OBJECT_KEYS = frozenset({"chatTemplateKwargs", "chatTemplateArgs"})

_PI_THINKING_VARIABLES = frozenset({"thinking.enabled", "thinking.effort", "thinking.budget"})


def _pi_is_number(value: object) -> bool:
    """JSON Schema ``number`` (bool is an int in Python but not a number in JSON)."""
    return isinstance(value, int | float) and not isinstance(value, bool)


def _pi_is_string_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _pi_chat_template_value_is_valid(value: object) -> bool:
    """Validate one chatTemplateKwargs/chatTemplateArgs value from the pinned schema."""
    if isinstance(value, str | bool) or value is None or _pi_is_number(value):
        return True
    if not isinstance(value, dict):
        return False
    # A pi-controlled variable object requires a known $var; optional
    # omitWhenOff is boolean. Extra properties are allowed by the schema.
    # Type-check before the membership test: a list/dict is unhashable and
    # would raise TypeError instead of being filtered as invalid host data.
    variable = value.get("$var")
    if not isinstance(variable, str) or variable not in _PI_THINKING_VARIABLES:
        return False
    return "omitWhenOff" not in value or isinstance(value["omitWhenOff"], bool)


def _pi_cost_value_is_valid(cost: object) -> bool:
    """Validate a ModelCost value, including nested pricing tiers."""
    required = ("input", "output", "cacheRead", "cacheWrite")
    if not isinstance(cost, dict) or any(not _pi_is_number(cost.get(key)) for key in required):
        return False
    if "imageOutput" in cost and not _pi_is_number(cost["imageOutput"]):
        return False
    if "tiers" in cost:
        tiers = cost["tiers"]
        if not isinstance(tiers, list):
            return False
        for tier in tiers:
            if not isinstance(tier, dict) or any(
                not _pi_is_number(tier.get(key)) for key in ("inputTokensAbove", *required)
            ):
                return False
    return True


def _pi_percentile_map_is_valid(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    return all(key not in value or _pi_is_number(value[key]) for key in ("p50", "p75", "p90", "p99"))


def _pi_openrouter_routing_is_valid(value: object) -> bool:
    """Validate the nested OpenRouter routing object the pinned schema defines."""
    if not isinstance(value, dict):
        return False
    for key in (
        "allow_fallbacks",
        "require_parameters",
        "zdr",
        "enforce_distillable_text",
    ):
        if key in value and not isinstance(value[key], bool):
            return False
    if "data_collection" in value and value["data_collection"] not in ("deny", "allow"):
        return False
    for key in ("order", "only", "ignore", "quantizations"):
        if key in value and not _pi_is_string_list(value[key]):
            return False
    if "sort" in value:
        sort = value["sort"]
        if isinstance(sort, str):
            pass
        elif isinstance(sort, dict):
            if "by" in sort and not isinstance(sort["by"], str):
                return False
            if "partition" in sort and sort["partition"] is not None and not isinstance(sort["partition"], str):
                return False
        else:
            return False
    if "max_price" in value:
        max_price = value["max_price"]
        if not isinstance(max_price, dict):
            return False
        for key in ("prompt", "completion", "image", "audio", "request"):
            if key in max_price and not (isinstance(max_price[key], str) or _pi_is_number(max_price[key])):
                return False
    for key in ("preferred_min_throughput", "preferred_max_latency"):
        if key not in value:
            continue
        setting = value[key]
        if not (_pi_is_number(setting) or _pi_percentile_map_is_valid(setting)):
            return False
    return True


def _pi_vercel_gateway_routing_is_valid(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    return all(key not in value or _pi_is_string_list(value[key]) for key in ("only", "order"))


def _pi_allowed_fallback_models_is_valid(value: object) -> bool:
    """Validate the bounded Anthropic fallback-model array from the pinned schema."""
    if not isinstance(value, list) or len(value) > 3:
        return False
    for entry in value:
        if not isinstance(entry, dict):
            return False
        provider = entry.get("provider")
        model = entry.get("model")
        if not isinstance(provider, str) or not provider or not isinstance(model, str) or not model:
            return False
        if not _pi_cost_value_is_valid(entry.get("cost")):
            return False
    return True


def _pi_compat_value_is_valid(key: str, value: object) -> bool:
    """Whether one ProviderCompat value has the shape the pinned schema allows."""
    if key in _PI_COMPAT_BOOL_KEYS:
        return isinstance(value, bool)
    if key in _PI_COMPAT_ENUM_KEYS:
        return isinstance(value, str) and value in _PI_COMPAT_ENUM_KEYS[key]
    if key in _PI_COMPAT_NUMBER_KEYS:
        return isinstance(value, int | float) and not isinstance(value, bool)
    if key == "allowedFallbackModels":
        return _pi_allowed_fallback_models_is_valid(value)
    if key in _PI_COMPAT_ARRAY_KEYS:
        return _pi_is_string_list(value)
    if key in _PI_COMPAT_OBJECT_KEYS:
        if not isinstance(value, dict):
            return False
        return all(_pi_chat_template_value_is_valid(item) for item in value.values())
    if key == "openRouterRouting":
        return _pi_openrouter_routing_is_valid(value)
    if key == "vercelGatewayRouting":
        return _pi_vercel_gateway_routing_is_valid(value)
    return False


def _pi_sanitize_compat(value: object) -> dict:
    """Keep only known, correctly typed ProviderCompat entries from host data."""
    if not isinstance(value, dict):
        return {}
    compat: dict = {}
    for key, item in value.items():
        if not isinstance(key, str):
            continue
        if _pi_compat_value_is_valid(key, item):
            compat[key] = copy.deepcopy(item)
        else:
            logger.debug("dropping unsupported pi compat setting %r", key)
    return compat


# Environment variables pi's built-in providers auto-discover. A custom
# provider that reuses one of these names would also authenticate the
# built-in provider with the same secret — pi has no per-provider env
# allowlist/disable switch — so staging rejects the collision unless the
# custom provider id IS that built-in provider. Variables shared by more than
# one built-in provider are always rejected: enabling one name would
# authenticate providers outside the profile scope.
# Keep in sync with @earendil-works/pi-ai/dist/env-api-keys.js and the
# provider modules.
_PI_BUILTIN_PROVIDER_ENV_VARS: dict[str, tuple[str, ...]] = {
    "amazon-bedrock": ("AWS_BEARER_TOKEN_BEDROCK",),
    "anthropic": ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_OAUTH_TOKEN"),
    "ant-ling": ("ANT_LING_API_KEY",),
    "azure": ("AZURE_OPENAI_API_KEY",),
    "baseten": ("BASETEN_API_KEY",),
    "cerebras": ("CEREBRAS_API_KEY",),
    "cloudflare-ai-gateway": ("CLOUDFLARE_API_KEY",),
    "cloudflare-workers-ai": ("CLOUDFLARE_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "fireworks": ("FIREWORKS_API_KEY",),
    "github-copilot": ("COPILOT_GITHUB_TOKEN",),
    "google": ("GEMINI_API_KEY",),
    "google-vertex": ("GOOGLE_CLOUD_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "huggingface": ("HF_TOKEN",),
    "kimi-coding": ("KIMI_API_KEY",),
    "meta": ("META_API_KEY",),
    "minimax": ("MINIMAX_API_KEY",),
    "minimax-cn": ("MINIMAX_CN_API_KEY",),
    "mistral": ("MISTRAL_API_KEY",),
    "moonshotai": ("MOONSHOT_API_KEY",),
    "moonshotai-cn": ("MOONSHOT_API_KEY",),
    "nvidia": ("NVIDIA_API_KEY",),
    "openai": ("OPENAI_API_KEY",),
    "opencode": ("OPENCODE_API_KEY",),
    "opencode-go": ("OPENCODE_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "qwen-token-plan": ("QWEN_TOKEN_PLAN_TEAM_API_KEY", "QWEN_TOKEN_PLAN_API_KEY"),
    "qwen-token-plan-cn": ("QWEN_TOKEN_PLAN_TEAM_CN_API_KEY", "QWEN_TOKEN_PLAN_CN_API_KEY"),
    "qwen-token-plan-individual": ("QWEN_TOKEN_PLAN_INDIVIDUAL_API_KEY", "QWEN_TOKEN_PLAN_API_KEY"),
    "qwen-token-plan-individual-cn": ("QWEN_TOKEN_PLAN_INDIVIDUAL_CN_API_KEY", "QWEN_TOKEN_PLAN_CN_API_KEY"),
    "radius": ("RADIUS_API_KEY",),
    "together": ("TOGETHER_API_KEY",),
    "typesafe": ("TYPESAFE_API_KEY",),
    "vercel-ai-gateway": ("AI_GATEWAY_API_KEY",),
    "xai": ("XAI_API_KEY",),
    "xiaomi": ("XIAOMI_API_KEY",),
    "xiaomi-token-plan-ams": ("XIAOMI_TOKEN_PLAN_AMS_API_KEY",),
    "xiaomi-token-plan-cn": ("XIAOMI_TOKEN_PLAN_CN_API_KEY",),
    "xiaomi-token-plan-sgp": ("XIAOMI_TOKEN_PLAN_SGP_API_KEY",),
    "zai": ("ZAI_API_KEY",),
    "zai-coding-cn": ("ZAI_CODING_CN_API_KEY",),
}

# Every provider id shipped by pi 1.7.0 (``dist/providers/*.models.js``).
# ``openai-codex`` is OAuth-only and therefore absent from the env-var map
# above, but it is still a built-in whose models a colliding custom provider
# would silently inherit.
_PI_BUILTIN_PROVIDER_IDS = frozenset(_PI_BUILTIN_PROVIDER_ENV_VARS) | {"openai-codex"}

# Environment variables sandboxctl itself writes into a sandbox. A custom
# provider's ``api_key_env`` must never reuse one of these names: the provider
# key injection would overwrite a sandboxctl-managed credential (for example
# GITLAB_TOKEN), or a later credential refresh would overwrite the provider
# key with an unrelated secret. Either way the coding agent sends the wrong
# credential to the provider endpoint. Built-in pi provider variables are
# handled separately (an intentional built-in override is still allowed), and
# custom-provider/OpenAI-account variables are added dynamically below.
_SANDBOXCTL_MANAGED_ENV_VARS = frozenset(
    {
        # Source-control tokens injected by create/doctor.
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        # Legacy direct-Anthropic provider credential injected by
        # setup_providers/post_launch_setup when no Vertex project is set. A
        # custom provider must not silently take ownership of it; a provider
        # that IS pi's built-in anthropic provider is handled as an intentional
        # override by _validate_provider_env_collisions.
        "ANTHROPIC_API_KEY",
        # Vertex/Claude environment injected by post_launch_setup.
        "CLAUDE_CODE_USE_VERTEX",
        "CLOUD_ML_REGION",
        "ANTHROPIC_VERTEX_PROJECT_ID",
        "GOOGLE_VERTEX_PROJECT",
        "GOOGLE_VERTEX_LOCATION",
        # OpenShell Vertex provider profile credential variables.
        "GOOGLE_SERVICE_ACCOUNT_KEY",
        "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "GOOGLE_VERTEX_AI_TOKEN",
        "VERTEX_AI_TOKEN",
        # Other values sandboxctl exports into the sandbox shell profile.
        "MLFLOW_TRACKING_URI",
        "PI_OFFLINE",
        "PI_TELEMETRY",
        "OPENCODE_PERMISSION",
        "OPENCODE_CONFIG_CONTENT",
        # Optional basic-auth password staged by `open`; a provider key must
        # not overwrite it (or be overwritten by it).
        "OPENCODE_SERVER_PASSWORD",
        "GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND",
        "GIT_SSL_CAINFO",
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "GH_SSL_CAINFO",
    }
)

# Backward-compatible model IDs used when no account-specific list is configured.
# Newer models should be added through [opencode.openai_models] in config.toml.
_OPENAI_CURATED_MODELS = (
    "gpt-5.6",
    "gpt-5.6-sol",
    "gpt-5.6-terra",
    "gpt-5.6-luna",
)

# pi settings.json keys owned by the sandbox image (#247): the image installs
# pi's npm packages, so the staged settings must not carry the host's package
# list or changelog bookkeeping — pi would otherwise try to (re)install or
# update them at runtime. The image records its own build-time declarations
# in /sandbox/.pi/agent/image-settings.json, which _merge_pi_image_settings
# folds back into the staged settings after every staging push.
_PI_SETTINGS_IMAGE_OWNED_KEYS = ("packages", "lastChangelogVersion", "extensionChangelogVersions")

# In-band marker the pi settings read helper echoes when a sandbox file does
# not exist. Keeping the probe script exit-0 in every branch (see
# _read_pi_settings_file) makes a non-zero exec outcome unambiguously an
# exec-infrastructure failure, never "file absent" — the two previously
# shared the empty-stdout signature.
_PI_ABSENT_SENTINEL = "__sandboxctl_pi_file_absent__"
#: Marker for the opencode provider-identity probe. The probe reads only the
#: provider id, base URL, and environment-variable reference from the live
#: OPENCODE_CONFIG_CONTENT (never the secret value) so identity can be
#: compared before any credential is injected or config published.
_OPENCODE_IDENTITY_PROBE_MARKER = "sandboxctl-opencode-identity-probe"
_OPENCODE_ENV_REF_RE = re.compile(r"^(?:\{env:([A-Za-z_][A-Za-z0-9_]*)\}|\$\{([A-Za-z_][A-Za-z0-9_]*)\})$")


def _opencode_env_from_api_key(value: object) -> str | None:
    """Extract the env var name from an OpenCode ``{env:VAR}``/``${VAR}`` ref."""
    if not isinstance(value, str):
        return None
    match = _OPENCODE_ENV_REF_RE.fullmatch(value)
    if match is None:
        return None
    return match.group(1) or match.group(2)


def _canonical_opencode_endpoint(base_url: str | None) -> str | None:
    """Return the endpoint identity without a redundant trailing slash.

    ``https://host/v1`` and ``https://host/v1/`` reach the same endpoint and
    must compare equal; a different host, port, or path still differs.
    """
    if base_url is None:
        return None
    return base_url.rstrip("/")


def _normalize_pi_endpoint(base_url: str) -> str:
    """Return a stable endpoint identity for credential-name derivation.

    The endpoint *is* part of a pi provider's credential identity: a key is
    only meaningful for the exact scheme/host/port/path/query it was issued
    for. Normalizing the pieces that cannot change the destination (scheme and
    host case, a redundant default port, a trailing path slash) keeps the
    derived name deterministic without weakening endpoint separation.
    """
    parsed = urlparse(base_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return urlunparse((scheme, netloc, parsed.path.rstrip("/"), "", parsed.query, ""))


def pi_versioned_api_key_env(base_env: str, base_url: str, provider_id: str) -> str:
    """Derive an endpoint- and provider-specific pi credential variable.

    ``PI_<PROVIDER>_<BASE_ENV>_<provider-hash>_<endpoint-hash>_API_KEY`` ties
    the env var to the canonical provider id, the configured credential name,
    and the exact endpoint. Including the provider id (plus a digest of its
    exact spelling) keeps two distinct providers from converging on one
    variable even when their ``api_key_env`` values normalize to the same
    token. The full ``base_env`` is preserved rather than stripping a
    ``_KEY``/``_API_KEY`` suffix, so ``SHARED_KEY`` and ``SHARED_API_KEY``
    remain distinct identities.

    When an endpoint changes, the generated config references a *new*
    variable, so a stale export (or a stale shell) can never hand the old key
    to the new endpoint — the old variable is simply no longer referenced.
    """
    provider_token = re.sub(r"[^A-Z0-9]+", "_", provider_id.upper()).strip("_") or "PROVIDER"
    provider_digest = hashlib.sha256(provider_id.encode("utf-8")).hexdigest()[:8]
    base_token = re.sub(r"[^A-Z0-9]+", "_", base_env.upper()).strip("_") or "PROVIDER"
    endpoint_digest = hashlib.sha256(_normalize_pi_endpoint(base_url).encode("utf-8")).hexdigest()[:8]
    return f"PI_{provider_token}_{base_token}_{provider_digest}_{endpoint_digest}_API_KEY"


def _provider_api_key_env(provider: ResolvedCustomProvider, agent: str | None) -> str:
    """Credential variable for a provider under a coding agent.

    pi providers use endpoint-versioned names (see
    :func:`pi_versioned_api_key_env`); every other agent keeps the configured
    ``api_key_env`` verbatim so this hardening does not rename opencode
    credentials.
    """
    if agent == "pi":
        return pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider.id)
    return provider.api_key_env


def provider_gateway_name(provider: ResolvedCustomProvider, agent: str | None, env_var: str) -> str:
    """Gateway provider name for a custom provider under ``agent``.

    pi's credential reference is endpoint- and provider-versioned, while
    OpenCode uses the configured ``api_key_env`` verbatim. Both agents may
    target the same endpoint, but a gateway provider is keyed by name and its
    credential *references* are part of that identity: reusing one name for two
    different references forces the second sandbox to either fail verification
    or attach the wrong credential. Keep the configured provider id for the
    canonical reference (OpenCode) and derive a stable, agent-scoped name when
    a different reference is requested. The same value is used as the provider
    profile id, so one agent's profile import cannot rewrite the other's
    credential declaration or endpoint policy.

    The canonical name is also passed through :func:`kebab_provider_id`:
    OpenShell only accepts lowercase kebab-case profile ids, while sandboxctl's
    config ids may contain ``_`` or ``.``. Agent-scoped names additionally
    carry the naming-scheme version, so a provider pinned by an older
    sandboxctl (which used a different profile *type* under the same name) does
    not block a new sandbox from registering the current identity.

    The result is bounded to OpenShell's 64-character provider-type limit.
    Only the readable prefix is truncated; the agent token, naming-scheme
    version, and identity digest suffix are preserved so distinct providers
    and agents cannot collapse onto one name.
    """
    gateway_id = kebab_provider_id(provider.id)
    if env_var == provider.api_key_env:
        return gateway_id
    agent_token = re.sub(r"[^a-z0-9]+", "-", (agent or "agent").lower()).strip("-") or "agent"
    # Include the configured id's exact spelling and the naming-scheme version
    # in the digest. The credential reference is not secret material, but the
    # gateway name is derived from it so two references can never share a
    # provider object. Use a non-cryptographic checksum: this is a naming
    # digest, not password/key derivation (and SHA256 over a credential
    # *reference* trips CodeQL's weak-password-hashing heuristic).
    digest_payload = f"{PROVIDER_GATEWAY_ID_VERSION}\0{agent}\0{provider.id}\0{env_var}".encode()
    digest = f"{zlib.crc32(digest_payload):08x}{zlib.crc32(digest_payload[::-1]):08x}"
    return bounded_provider_id(gateway_id, suffix=f"-{agent_token}-v{PROVIDER_GATEWAY_ID_VERSION}-{digest}")


def custom_provider_gateway_names(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, str]:
    """Map each configured provider id to the gateway name create will use.

    The gateway name can differ from the configured id (kebab-case rewriting
    and agent/version scoping), while attachment records and profile-scope
    checks remain keyed by the configured id. Keeping the mapping in one place
    prevents the two identities from drifting apart.
    """
    agent = profile.agent if profile is not None else None
    return {
        provider_id: provider_gateway_name(provider, agent, _provider_api_key_env(provider, agent))
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
    }


def in_scope_custom_provider_gateway_names(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, str]:
    """Map only the custom providers in this profile's active plan.

    Reserved-name validation must follow the providers that will actually be
    imported and registered. An out-of-scope provider is never planned, so it
    cannot overwrite a built-in profile; validating it would let a pi-only
    provider (whose agent-scoped name is safe) block unrelated OpenCode
    profiles and setup.
    """
    allowlist, disabled = _provider_credential_scope(config, profile)
    agent = profile.agent if profile is not None else None
    return {
        provider_id: provider_gateway_name(provider, agent, _provider_api_key_env(provider, agent))
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
        if _in_scope({provider_id}, allowlist, disabled)
    }


def _validate_repo_ref(value: str) -> str:
    """Validate a server or repo reference for safe shell interpolation."""
    if not _REPO_RE.match(value):
        msg = f"Invalid repo reference: {value}"
        raise ValueError(msg)
    return value


def _missing_credential_message(provider_id: str, service: str) -> str:
    """Fail-closed error for a configured custom provider without a credential (#205)."""
    return (
        f"Custom provider '{provider_id}' is configured but credential {service} "
        "was not found in the credential store. Run: sandboxctl setup"
    )


def _stage_selected(src: Path, dst: Path, allowlist: list[str]) -> None:
    """Copy src → dst. When allowlist is non-empty, copy only the named entries.

    Names match top-level files or directories under src (e.g. skill/agent names).
    Missing names are skipped silently — a profile may list entries not present on
    every host.
    """
    if not allowlist:
        shutil.copytree(src, dst, symlinks=False, dirs_exist_ok=True)
        return
    dst.mkdir(parents=True, exist_ok=True)
    for name in allowlist:
        entry = src / name
        if entry.is_dir():
            shutil.copytree(entry, dst / name, symlinks=False, dirs_exist_ok=True)
        elif entry.exists():
            shutil.copy2(entry, dst / name)


def stage_skills(stage_dir: Path, allowlist: list[str] | None = None) -> int:
    skills_src = Path.home() / ".claude" / "skills"
    if not skills_src.exists():
        return 0
    skills_dst = stage_dir / ".claude" / "skills"
    _stage_selected(skills_src, skills_dst, allowlist or [])
    return len(list(skills_dst.iterdir())) if skills_dst.exists() else 0


def stage_agents(stage_dir: Path, allowlist: list[str] | None = None) -> int:
    agents_src = Path.home() / ".claude" / "agents"
    if not agents_src.exists():
        return 0
    agents_dst = stage_dir / ".claude" / "agents"
    _stage_selected(agents_src, agents_dst, allowlist or [])
    return len(list(agents_dst.iterdir())) if agents_dst.exists() else 0


def stage_claude_settings(stage_dir: Path, profile: Profile, config: SandboxctlConfig) -> None:
    claude_dir = stage_dir / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)

    model = profile.sandbox.model or config.default_model
    theme = profile.workspace.theme or config.default_theme
    settings = ClaudeSettings(
        permissions=ClaudePermissions(),
        theme=theme,
        model=model,
    )
    (claude_dir / "settings.json").write_text(json.dumps(settings.model_dump(), indent=2) + "\n")


def stage_claude_state(stage_dir: Path) -> None:
    state = ClaudeState()
    (stage_dir / ".claude.json").write_text(json.dumps(state.model_dump(), indent=2) + "\n")


_MLFLOW_PLUGIN_PATTERN = re.compile(r"^@mlflow/")


def _strip_mlflow_plugin_entries(value: object) -> object:
    """Remove @mlflow/* entries from a plugin/plugins array value.

    Returns the cleaned value, or the original object untouched when the
    value is not a plain list of strings (mangling a user's structured
    plugin config would be worse than leaving it alone).
    """
    if not isinstance(value, list):
        return value
    if not all(isinstance(item, str) for item in value):
        return value
    kept = [item for item in value if not _MLFLOW_PLUGIN_PATTERN.match(item)]
    return kept if len(kept) != len(value) else value


def _strip_mlflow_plugins_json(data: object) -> bool:
    """Strip @mlflow/* entries from parsed JSON opencode config in place.

    Walks every dict looking for the v1 ``plugin`` and v2 ``plugins`` keys
    (both top-level and nested per-agent blocks). Returns True when
    something was removed.
    """
    removed = False
    if isinstance(data, dict):
        for key, value in data.items():
            if key in ("plugin", "plugins"):
                cleaned = _strip_mlflow_plugin_entries(value)
                if cleaned is not value:
                    data[key] = cleaned
                    removed = True
            elif _strip_mlflow_plugins_json(value):
                removed = True
    elif isinstance(data, list):
        for item in data:
            if _strip_mlflow_plugins_json(item):
                removed = True
    return removed


def stage_opencode_config(stage_dir: Path, config: SandboxctlConfig) -> bool:
    """Stage opencode config from host if present.

    Checks config.json, opencode.jsonc, and opencode.json (opencode reads all three).
    Vertex auth is handled purely via GOOGLE_VERTEX_PROJECT / GOOGLE_VERTEX_LOCATION env
    vars injected by post_launch_setup — no generated config file needed for that path.

    @mlflow/* plugin entries are always stripped from the staged copy (both
    v1 ``plugin`` and v2 ``plugins`` arrays): the upstream
    ``@mlflow/opencode`` plugin implements the v1 plugin API and does not run
    on the opencode v2 binary the sandbox pins, so leaving the entry in place
    only produces boot-time resolution retries. A custom opencode v1 image
    must install the plugin itself. Stripping is structural — JSON and JSONC
    are parsed (comments and trailing commas tolerated), only the plugin
    arrays are rewritten, and anything ambiguous is left untouched with a
    warning rather than mangled.
    """
    opencode_config_dir = Path.home() / ".config" / "opencode"
    for filename in ("config.json", "opencode.jsonc", "opencode.json"):
        host_file = opencode_config_dir / filename
        if host_file.exists():
            dest_dir = stage_dir / ".config" / "opencode"
            dest_dir.mkdir(parents=True, exist_ok=True)
            _stage_stripped_opencode_config(host_file, dest_dir / filename, filename)
            return True
    return False


def _stage_stripped_opencode_config(host_file: Path, dest: Path, filename: str) -> None:
    """Copy an opencode config with @mlflow/* plugin entries removed (#194).

    The config is parsed as JSONC (string-aware comment and trailing-comma
    removal) and only ``plugin``/``plugins`` arrays are rewritten. Unrelated
    keys and values — including a ``"name": "@mlflow/opencode"`` value — are
    preserved, and string contents can never be mistaken for JSON syntax.
    When the file cannot be parsed structurally it is staged unchanged with a
    warning: leaving the plugin entry in place is safe, mangling the user's
    config is not.
    """
    text = host_file.read_text()
    # Always parse before looking for plugin names: JSON decoding resolves
    # escapes such as ``"\u0040mlflow/opencode"`` to the real package name, so
    # a literal-text shortcut would let an escaped entry slip through.
    try:
        data = json.loads(_strip_jsonc(text))
    except (json.JSONDecodeError, ValueError):
        typer.echo(
            f"  Warning: could not parse {filename} as JSONC; staging it unchanged "
            "(the @mlflow plugin entry may still be present)"
        )
        shutil.copy2(host_file, dest)
        return
    if not isinstance(data, dict | list) or not _strip_mlflow_plugins_json(data):
        shutil.copy2(host_file, dest)
        return
    try:
        serialized = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    except ValueError:
        typer.echo(
            f"  Warning: could not safely serialise {filename} after stripping @mlflow plugin entries; "
            "staging it unchanged"
        )
        shutil.copy2(host_file, dest)
        return
    dest.write_text(serialized + "\n")
    typer.echo("  OpenCode config: stripped @mlflow plugin entries")


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments plus trailing commas from JSONC text.

    Two string-aware state machines that never touch characters inside
    string literals, so values containing ``//``, ``/*``, ``",}"`` or
    ``",]"`` survive verbatim. Used to parse host configs and to rewrite
    them structurally; a mis-stripped file degrades to a parse warning
    rather than a mangled config.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and text[i : i + 2] == "//":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and text[i : i + 2] == "/*":
            i += 2
            while i + 1 < n and text[i : i + 2] != "*/":
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return _strip_trailing_commas("".join(out))


def _strip_trailing_commas(text: str) -> str:
    """Drop commas that precede a closing brace/bracket, ignoring strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def load_host_opencode_config() -> dict | None:
    """Parse the host opencode config that stage_opencode_config would stage (#231).

    Returns the parsed object, or None when no host config exists or it cannot
    be parsed. A parse failure emits a warning — callers fall back to the
    config.toml model lists rather than failing the create.
    """
    opencode_config_dir = Path.home() / ".config" / "opencode"
    for filename in ("config.json", "opencode.jsonc", "opencode.json"):
        host_file = opencode_config_dir / filename
        if not host_file.exists():
            continue
        try:
            data = json.loads(_strip_jsonc(host_file.read_text()))
        except (OSError, json.JSONDecodeError):
            typer.echo(
                f"  Warning: could not parse host opencode config {host_file}; falling back to config.toml model lists"
            )
            return None
        return data if isinstance(data, dict) else None
    return None


def host_provider_model_entries(host_config: dict | None) -> dict[str, dict[str, dict]]:
    """Per-provider model maps from a parsed host opencode config (#231).

    Returns ``{provider_id: {model_id: per-model metadata}}`` for every
    provider that declares a non-empty ``models`` object. Per-model values are
    deep-copied so callers can embed them in the injected patch without
    aliasing the parsed host config. Non-dict metadata is normalized to {}
    (it cannot be expressed in the patch shape).
    """
    if not isinstance(host_config, dict):
        return {}
    # opencode accepts both spellings in the wild (the injected patch uses
    # "provider"; ocode-managed host configs use "providers"), so both are
    # honored, "provider" first.
    providers = host_config.get("provider")
    if not isinstance(providers, dict):
        providers = host_config.get("providers")
    if not isinstance(providers, dict):
        return {}
    entries: dict[str, dict[str, dict]] = {}
    for provider_id, provider in providers.items():
        if not isinstance(provider, dict):
            continue
        models = provider.get("models")
        if not isinstance(models, dict) or not models:
            continue
        entries[provider_id] = {
            model: (copy.deepcopy(meta) if isinstance(meta, dict) else {}) for model, meta in models.items()
        }
    return entries


def stage_opencode_plugins(stage_dir: Path) -> int:
    """Stage opencode plugins from host ~/.config/opencode/plugins/.

    Host plugin directories named ``@mlflow*`` are always skipped: the
    upstream plugin targets opencode v1 and does not run on the pinned
    opencode v2 binary. A custom v1 image must install it itself.
    """
    plugins_src = Path.home() / ".config" / "opencode" / "plugins"
    if not plugins_src.exists():
        return 0
    plugins_dst = stage_dir / ".config" / "opencode" / "plugins"
    plugins_dst.mkdir(parents=True, exist_ok=True)
    count = 0
    for entry in sorted(plugins_src.iterdir()):
        if entry.name.startswith("@mlflow"):
            continue
        dest_entry = plugins_dst / entry.name
        if entry.is_dir():
            shutil.copytree(entry, dest_entry, symlinks=False, dirs_exist_ok=True)
        else:
            shutil.copy2(entry, dest_entry)
        count += 1
    return count


def stage_opencode_agents(stage_dir: Path) -> int:
    """Stage opencode custom agents from host ~/.config/opencode/agent(s)/.

    opencode accepts either directory name (`agent` or `agents`) and does not
    auto-discover Claude's ~/.claude/agents (unlike skills), so these must be
    copied explicitly. Returns the count of staged *.md agent files.
    """
    opencode_dir = Path.home() / ".config" / "opencode"
    for dirname in ("agent", "agents"):
        agents_src = opencode_dir / dirname
        if agents_src.exists():
            agents_dst = stage_dir / ".config" / "opencode" / dirname
            agents_dst.mkdir(parents=True, exist_ok=True)
            shutil.copytree(agents_src, agents_dst, symlinks=False, dirs_exist_ok=True)
            return len(list(agents_dst.glob("*.md")))
    return 0


def stage_opencode_commands(stage_dir: Path) -> int:
    """Stage global OpenCode commands from both supported directory names."""
    opencode_dir = Path.home() / ".config" / "opencode"
    count = 0
    for dirname in ("command", "commands"):
        commands_src = opencode_dir / dirname
        if not commands_src.exists():
            continue
        if commands_src.is_symlink() or any(path.is_symlink() for path in commands_src.rglob("*")):
            msg = f"OpenCode command directory contains a symlink: {commands_src}"
            raise ValueError(msg)
        commands_dst = stage_dir / ".config" / "opencode" / dirname
        commands_dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(commands_src, commands_dst, symlinks=False, dirs_exist_ok=True)
        count += len(list(commands_dst.rglob("*.md")))
    return count


class PiModelsJsonError(ValueError):
    """Host models.json metadata is present but unreadable or not valid JSON.

    Carries the doctor readiness marker ``pi-models-json`` so the doctor
    probe can report the failure class without string-matching messages.
    """

    readiness_marker = "pi-models-json"


class PiProviderError(ValueError):
    """The effective enabled provider set cannot produce a usable pi config.

    Carries the doctor readiness marker ``pi-provider`` plus per-provider
    markers in ``markers`` (for example ``pi-models-<id>`` or
    ``pi-env-<id>``) so doctor readiness can report the failure class per
    provider without string-matching messages.
    """

    readiness_marker = "pi-provider"

    def __init__(self, message: str, markers: list[str] | None = None) -> None:
        super().__init__(message)
        self.markers = markers if markers else [self.readiness_marker]


class PiSettingsError(ValueError):
    """The host pi settings.json cannot be staged into the sandbox.

    Carries the doctor readiness marker ``pi-settings`` so readiness follows
    the same staging path as ``create`` instead of reporting ready while
    create would fail on the host settings.
    """

    readiness_marker = "pi-settings"


class PiConfigCommitError(SandboxError):
    """A pi config push failed; ``outcome`` records what is actually live.

    ``outcome`` is one of:

    * ``"rolled-back"`` — the commit script restored every file it touched and
      reported success; the live pair is verified to be its previous contents.
    * ``"committed"`` — the files were committed, then a later step failed; the
      live pair now contains the new config.
    * ``"unknown"`` — the commit script failed without a verified rollback;
      callers must not claim the live config is unchanged.
    """

    def __init__(self, message: str, *, outcome: str) -> None:
        super().__init__(message)
        self.outcome = outcome


@dataclasses.dataclass(frozen=True)
class PiStagingPlan:
    """The exact pi files create writes, computed without touching disk.

    Shared by ``stage_pi_config`` and doctor's readiness probe so the two
    callers can never disagree about what a sandbox will receive.
    """

    models: dict
    settings: dict
    optional_files: tuple[Path, ...] = ()


def _effective_custom_providers(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, ResolvedCustomProvider]:
    """Custom providers whose credentials this profile actually injects.

    Credential injection is scoped by ``enabled_providers``/
    ``disabled_providers`` (#240). Collision checks and pi generation must use
    the same set: an out-of-scope provider is never injected into this
    sandbox, so a same-named env var used by a provider isolated in a
    different profile is not a collision here.
    """
    allowlist, disabled = _provider_credential_scope(config, profile)
    return {
        provider_id: provider
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
        if _in_scope({provider_id}, allowlist, disabled)
    }


def _pi_enabled_custom_providers(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, ResolvedCustomProvider]:
    """Custom providers effectively enabled for a pi sandbox."""
    return _effective_custom_providers(config, profile)


def _pi_builtin_env_owners(variable: str) -> set[str]:
    """Built-in pi provider ids that auto-discover ``variable``."""
    return {provider_id for provider_id, variables in _PI_BUILTIN_PROVIDER_ENV_VARS.items() if variable in variables}


def _managed_env_owners(
    config: SandboxctlConfig,
    providers: dict[str, ResolvedCustomProvider],
) -> dict[str, set[str]]:
    """Map every sandboxctl-managed env var to the owners that would write it.

    Static variables sandboxctl exports (GITLAB_TOKEN, GITHUB_TOKEN, MLflow,
    pi/opencode switches, ...) are owned by ``sandboxctl``. Configured OpenAI
    accounts own their ``OPENAI_API_KEY[_<NAME>]`` aliases, and every custom
    provider owns its ``api_key_env``. A provider whose variable has any owner
    other than itself would overwrite (or be overwritten by) that owner.

    Account-alias owners use a distinct ``account:`` namespace so an account
    alias can never be mistaken for a custom provider with the same id (for
    example the first account's generated ``openai`` alias vs. a custom
    provider literally named ``openai``). Without that separation the two
    owners collapsed into one set entry and a custom provider could silently
    reuse ``OPENAI_API_KEY_<ACCOUNT>``.
    """
    owners: dict[str, set[str]] = {variable: {"sandboxctl"} for variable in _SANDBOXCTL_MANAGED_ENV_VARS}

    accounts = [account for account in getattr(config.opencode, "openai_accounts", []) if isinstance(account, str)]
    for index, account in enumerate(accounts):
        alias_id = _account_alias_provider_id(account, index)
        for variable in _pi_account_env_names(account, first=index == 0):
            owners.setdefault(variable, set()).add(f"account:{alias_id}")

    for provider_id, provider in providers.items():
        owners.setdefault(provider.api_key_env, set()).add(f"provider:{provider_id}")
    return owners


def _account_alias_provider_id(account: str, index: int) -> str:
    """Generated provider id for an OpenAI account alias (first = ``openai``)."""
    return "openai" if index == 0 else re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")


def _managed_credential_env_names(
    config: SandboxctlConfig,
    providers: dict[str, ResolvedCustomProvider] | None = None,
) -> set[str]:
    """All env names reserved/owned by sandboxctl for the given provider set."""
    if providers is None:
        providers = resolved_custom_providers(config.opencode)
    return set(_managed_env_owners(config, providers))


def _validate_provider_env_collisions(
    config: SandboxctlConfig,
    providers: dict[str, ResolvedCustomProvider],
) -> None:
    """Reject provider credentials aliased to sandboxctl-managed variables.

    This is deliberately broader than pi: the same collision overwrites the
    GitLab/GitHub token or a managed provider key on the opencode path too.
    Callers run it before provider registration/injection so an invalid config
    cannot leave a sandbox with a credential pointing at the wrong endpoint.

    Uniqueness is enforced across **all configured** custom providers, not
    only the effective/enabled set. A profile switch can move a provider into
    scope while another provider's key is still exported under the same
    variable; refusing the reuse up front is the only way to guarantee that a
    switch never hands the new endpoint the old provider's secret. Providers
    disabled for this profile are included because the profile can change
    without re-reading credentials.
    """
    configured = resolved_custom_providers(config.opencode)
    by_env: dict[str, list[str]] = {}
    for provider_id, provider in sorted(configured.items()):
        by_env.setdefault(provider.api_key_env, []).append(provider_id)
    for variable, owner_ids in sorted(by_env.items()):
        if len(owner_ids) < 2:
            continue
        ids = ", ".join(owner_ids)
        msg = (
            f"provider credential isolation: env var {variable} is reused by configured "
            f"providers ({ids}); every configured custom provider must have a unique "
            "api_key_env, including providers disabled for this profile, so a provider "
            "switch cannot reuse another provider's exported key"
        )
        raise PiProviderError(msg, [f"pi-env-{provider_id}" for provider_id in owner_ids])

    # Include all configured providers in the owner map so an enabled
    # provider cannot alias a variable owned by a provider that is merely
    # disabled right now (the same switch hazard as above).
    validation_providers = {**configured, **providers}
    owners = _managed_env_owners(config, validation_providers)
    for provider_id, provider in sorted(providers.items()):
        variable = provider.api_key_env
        other_owners = owners.get(variable, set()) - {f"provider:{provider_id}"}
        if not other_owners:
            continue
        provider_owners = sorted(
            owner.removeprefix("provider:") for owner in other_owners if owner.startswith("provider:")
        )
        account_owners = sorted(
            owner.removeprefix("account:") for owner in other_owners if owner.startswith("account:")
        )
        if not provider_owners and not account_owners:
            # A provider id that is itself the built-in pi provider for this
            # variable is an intentional override (e.g. an `anthropic`
            # gateway). It would still overwrite the legacy sandboxctl-injected
            # key, which is exactly what an explicit provider override asks for.
            builtin_owners = _pi_builtin_env_owners(variable)
            if builtin_owners == {provider_id}:
                continue
        markers = [f"pi-env-{pid}" for pid in [provider_id, *provider_owners, *account_owners]]
        if provider_owners and not account_owners:
            ids = ", ".join(sorted({provider_id, *provider_owners}))
            msg = (
                f"provider credential isolation: env var {variable} would be owned by multiple "
                f"providers ({ids}); give each enabled provider a unique api_key_env"
            )
        elif account_owners:
            aliases = ", ".join(account_owners)
            msg = (
                f"provider credential isolation: env var {variable} would be owned by multiple "
                f"owners (OpenAI account alias(es): {aliases}; custom provider: {provider_id}); "
                "an account alias variable is reserved for its generated OpenAI provider — give "
                "the custom provider a dedicated api_key_env"
            )
        else:
            msg = (
                f"provider credential isolation: env var {variable} for provider '{provider_id}' "
                "collides with a sandboxctl-managed credential/configuration variable; choose a "
                "dedicated api_key_env so sandboxctl never overwrites the provider key"
            )
        raise PiProviderError(msg, markers)


def _pi_openai_account(
    config: SandboxctlConfig,
    profile: Profile | None,
    enabled: dict[str, ResolvedCustomProvider],
) -> str | None:
    """The OpenAI account that backs pi's built-in ``openai`` provider.

    Only the first configured account owns ``OPENAI_API_KEY``, matching the
    opencode alias rules. A custom provider named ``openai`` is an explicit
    override: it owns that provider id and no account alias is generated.
    """
    accounts = [account for account in getattr(config.opencode, "openai_accounts", []) if isinstance(account, str)]
    if not accounts or "openai" in enabled:
        return None
    allowlist, disabled = _provider_credential_scope(config, profile)
    if not _in_scope({"openai"}, allowlist, disabled):
        return None
    return accounts[0]


def _pi_account_env_names(account: str, *, first: bool) -> set[str]:
    """Environment variables a configured OpenAI account is allowed to own."""
    suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
    variables = {f"OPENAI_API_KEY_{suffix}"}
    if first:
        variables.add("OPENAI_API_KEY")
    return variables


def _pi_openai_account_service(account: str) -> str:
    """Credential-store service name for a configured OpenAI account."""
    return f"sandboxctl-openai-{account}"


def _pi_missing_openai_credential_message(account: str) -> str:
    """Shared fail-closed message for a missing scoped OpenAI account key."""
    return (
        f"OpenAI account '{account}' backs pi's built-in openai provider but its "
        f"credential ({_pi_openai_account_service(account)}) was not found in the credential "
        "store. Run: sandboxctl setup"
    )


def _pi_missing_openai_account_credential(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> str | None:
    """Return the scoped account whose keychain credential is missing, if any.

    Generated models.json includes a built-in ``openai`` entry whenever the
    first OpenAI account is in scope. That entry is unauthenticated without
    the account key, so create's preflight and doctor's readiness probe must
    agree on the failure instead of discovering it after provisioning.
    """
    enabled = _pi_enabled_custom_providers(config, profile)
    account = _pi_openai_account(config, profile, enabled)
    if account is None:
        return None
    key = get_credential(_pi_openai_account_service(account), os.environ.get("USER", "sandboxctl"))
    return None if key else account


def _require_pi_openai_account_credential(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> None:
    """Raise the shared pi readiness error when the scoped account key is absent."""
    account = _pi_missing_openai_account_credential(config, profile)
    if account is not None:
        raise PiProviderError(_pi_missing_openai_credential_message(account), ["pi-credential-openai"])


def _pi_validate_no_builtin_id_overlay(enabled: dict[str, ResolvedCustomProvider]) -> None:
    """Reject custom provider ids that overlay pi's built-in catalog.

    pi composes models.json on top of its built-in providers: a custom entry
    with the same id keeps the built-in models and applies the generated
    baseUrl/apiKey to them. The provider's credential would therefore
    authenticate every unconfigured built-in model too — models the profile
    never enabled. An explicit ``builtin_override = true`` opts in when using
    the built-in catalog with a different endpoint really is intended.
    """
    collisions = sorted(
        provider_id
        for provider_id, provider in enabled.items()
        if provider_id in _PI_BUILTIN_PROVIDER_IDS and not provider.builtin_override
    )
    if not collisions:
        return
    ids = ", ".join(collisions)
    msg = (
        f"opencode.custom_providers id(s) {ids} collide with pi built-in provider ids. "
        "pi overlays models.json onto its built-in catalog, so the generated key/endpoint "
        "would also authenticate the built-in models this profile did not configure and "
        "they would remain selectable. Use a distinct provider id, or set "
        "`builtin_override = true` on the provider only when replacing the built-in "
        "catalog is intended"
    )
    raise PiProviderError(msg, [f"pi-builtin-id-{provider_id}" for provider_id in collisions])


def _pi_validate_credential_isolation(
    config: SandboxctlConfig,
    profile: Profile | None,
    enabled: dict[str, ResolvedCustomProvider],
) -> None:
    """Reject credential aliases that could authenticate another provider.

    The generated models.json can only reference endpoint-versioned variables
    derived from the enabled providers' ``api_key_env`` (plus the scoped
    OpenAI alias). Isolation is enforced before generation:

    * a provider variable may not collide with a sandboxctl-managed credential
      or configuration variable (GITLAB_TOKEN, GITHUB_TOKEN, ...);
    * two configured providers may not share an ``api_key_env``;
    * two endpoint-versioned names may not collide across all configured
      providers, enabled or disabled (including with another provider's
      configured base name);
    * a variable also owned by an in-scope OpenAI account may only be used by
      that account's generated provider id;
    * a built-in pi provider variable may only be used by that built-in
      provider id, and never when several built-in providers share it.
    """
    _validate_provider_env_collisions(config, enabled)

    # The generated file references derived names, not the configured base
    # names. Validate those exact names across *all configured* providers,
    # including ones disabled for this profile: a profile switch can bring a
    # disabled provider into scope while another provider's derived variable
    # is still the only one exported. A collision that is harmless today must
    # not become an endpoint-crossing alias after the switch.
    configured = resolved_custom_providers(config.opencode)
    validation_providers = {**configured, **enabled}
    managed = _managed_env_owners(config, validation_providers)
    derived_owner: dict[str, str] = {}
    for provider_id, provider in sorted(validation_providers.items()):
        variable = pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider_id)
        previous = derived_owner.get(variable)
        if previous is not None:
            msg = (
                f"pi endpoint-versioned credential variable {variable} is shared by configured "
                f"providers {previous} and {provider_id}; give each provider a unique "
                "api_key_env (providers disabled for this profile still count)"
            )
            raise PiProviderError(msg, [f"pi-env-{previous}", f"pi-env-{provider_id}"])
        derived_owner[variable] = provider_id
        other_owners = managed.get(variable, set()) - {f"provider:{provider_id}"}
        if other_owners:
            owners_text = ", ".join(sorted(other_owners))
            msg = (
                f"pi endpoint-versioned credential variable {variable} (derived from provider "
                f"'{provider_id}') is already owned by {owners_text}; choose a different "
                "api_key_env so the derived name stays isolated"
            )
            raise PiProviderError(msg, [f"pi-env-{provider_id}"])

    for provider_id, provider in sorted(enabled.items()):
        builtin_owners = _pi_builtin_env_owners(provider.api_key_env)
        if not builtin_owners:
            continue
        if len(builtin_owners) > 1:
            owners_text = ", ".join(sorted(builtin_owners))
            msg = (
                f"opencode.custom_providers.{provider_id}.api_key_env {provider.api_key_env} "
                f"authenticates multiple pi built-in providers ({owners_text}); choose a "
                "dedicated variable so only the enabled provider receives the credential"
            )
            raise PiProviderError(msg, [f"pi-builtin-{provider_id}"])
        if provider_id not in builtin_owners:
            owners_text = ", ".join(sorted(builtin_owners))
            msg = (
                f"opencode.custom_providers.{provider_id}.api_key_env {provider.api_key_env} "
                f"also authenticates pi's built-in provider {owners_text}; choose a distinct "
                "env var for the custom provider (or use the built-in provider id for an "
                "intentional override)"
            )
            raise PiProviderError(msg, [f"pi-builtin-{provider_id}"])


def _pi_read_host_models(pi_src: Path) -> dict:
    """Read the optional host models.json used only for per-model metadata.

    The host file is never copied. Missing is fine; an existing file must be
    a regular, readable JSON object so a typo cannot silently discard the
    model limits the user expected to reach the sandbox.
    """
    models_src = pi_src / "models.json"
    if models_src.is_symlink():
        msg = f"pi host metadata file is a symlink: {models_src}"
        raise PiModelsJsonError(msg)
    if not models_src.exists():
        return {}
    if not models_src.is_file() or not os.access(models_src, os.R_OK):
        msg = f"pi host metadata file is not a readable regular file: {models_src}"
        raise PiModelsJsonError(msg)
    try:
        data = json.loads(models_src.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Host pi models.json is not valid JSON: {models_src}"
        raise PiModelsJsonError(msg) from exc
    if not isinstance(data, dict):
        msg = f"Host pi models.json must be a JSON object: {models_src}"
        raise PiModelsJsonError(msg)
    providers = data.get("providers")
    if providers is not None and not isinstance(providers, dict):
        msg = f"Host pi models.json providers must be an object: {models_src}"
        raise PiModelsJsonError(msg)
    return data


def _pi_host_models_for_provider(host_models: dict, provider_id: str) -> dict[str, dict]:
    """Per-model metadata for one provider from the optional host file.

    Only entries with a non-empty string ``id`` are usable. A malformed
    matching entry fails loudly instead of silently dropping model metadata
    the user configured for this provider. Providers not enabled in
    sandboxctl are never inspected or copied.
    """
    providers = host_models.get("providers") if isinstance(host_models, dict) else None
    entry = providers.get(provider_id) if isinstance(providers, dict) else None
    if entry is None:
        return {}
    marker = [f"pi-models-{provider_id}"]
    if not isinstance(entry, dict):
        msg = f"pi host models.json providers.{provider_id} must be an object"
        raise PiProviderError(msg, marker)
    models = entry.get("models")
    if models is None:
        return {}
    if not isinstance(models, list):
        msg = f"pi host models.json providers.{provider_id}.models must be a list"
        raise PiProviderError(msg, marker)
    entries: dict[str, dict] = {}
    for index, model in enumerate(models):
        model_id = model.get("id") if isinstance(model, dict) else None
        if not isinstance(model_id, str) or not model_id.strip():
            msg = (
                f"pi host models.json providers.{provider_id}.models[{index}] must be an "
                "object with a non-empty string 'id'"
            )
            raise PiProviderError(msg, marker)
        entries.setdefault(model_id, model)
    return entries


def _pi_host_provider_compat(host_models: dict, provider_id: str) -> dict:
    """Validated provider-level compat hints for one enabled provider."""
    providers = host_models.get("providers") if isinstance(host_models, dict) else None
    entry = providers.get(provider_id) if isinstance(providers, dict) else None
    if not isinstance(entry, dict):
        return {}
    return _pi_sanitize_compat(entry.get("compat"))


def _pi_model_ids_for_provider(
    provider: ResolvedCustomProvider,
    host_entries: dict[str, dict],
) -> list[str]:
    """Model ids for an enabled provider: configured list first, host second.

    A configured ``[opencode.custom_providers.<id>].models`` list is the
    source of truth and order. When it is empty, matching host models.json
    ids are allowed to supply the list. Having no models anywhere is a clear
    failure: pi cannot select a model for the provider.
    """
    ids = list(provider.models) if provider.models else list(host_entries)
    if not ids:
        msg = (
            f"pi provider '{provider.id}' has no models: add "
            f"[opencode.custom_providers.{provider.id}].models or declare matching models "
            "in the optional host ~/.pi/agent/models.json"
        )
        raise PiProviderError(msg, [f"pi-models-{provider.id}"])
    # De-duplicate while preserving the configured order.
    return list(dict.fromkeys(ids))


def _pi_model_entry(
    provider: ResolvedCustomProvider,
    model_id: str,
    host_model: dict | None,
) -> dict:
    """Build one pi-valid model entry, merging only safe host metadata.

    ``id``, endpoint, api, credentials, and headers are always owned by
    sandboxctl. Host metadata may supply limits, names, costs, sampling, and
    compatibility hints for the exact same provider+model id.
    """
    entry: dict = {}
    if isinstance(host_model, dict):
        for key in _PI_MODEL_METADATA_KEYS:
            if key in host_model and host_model[key] is not None:
                if key == "compat":
                    compat = _pi_sanitize_compat(host_model[key])
                    if compat:
                        entry["compat"] = compat
                else:
                    entry[key] = copy.deepcopy(host_model[key])
    if model_id in provider.context_windows:
        entry["contextWindow"] = provider.context_windows[model_id]
    entry["id"] = model_id
    entry.setdefault("name", model_id)
    return entry


def _pi_generate_models(
    enabled: dict[str, ResolvedCustomProvider],
    host_models: dict,
    openai_account: str | None,
) -> tuple[dict, dict[str, list[str]]]:
    """Generate models.json containing only the enabled providers.

    Every enabled custom provider gets a complete entry with the configured
    base URL verbatim, the exact ``${<api_key_env>}`` reference, pi's
    OpenAI-compatible api id, and its models. Providers from the host file
    that sandboxctl did not enable are never copied. Returns the document and
    per-provider model ids for settings generation.
    """
    providers: dict[str, dict] = {}
    model_ids: dict[str, list[str]] = {}
    for provider_id, provider in sorted(enabled.items()):
        host_entries = _pi_host_models_for_provider(host_models, provider_id)
        ids = _pi_model_ids_for_provider(provider, host_entries)
        provider_entry: dict = {
            "name": provider.display_name,
            "baseUrl": provider.base_url,
            "api": _PI_CUSTOM_PROVIDER_API,
            # Endpoint-versioned reference: a changed endpoint can never reuse
            # a still-exported (or stale-shell) key from the previous endpoint.
            "apiKey": f"${{{pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider.id)}}}",
            "models": [_pi_model_entry(provider, model_id, host_entries.get(model_id)) for model_id in ids],
        }
        provider_compat = _pi_host_provider_compat(host_models, provider_id)
        if provider_compat:
            provider_entry["compat"] = provider_compat
        providers[provider_id] = provider_entry
        model_ids[provider_id] = ids

    if openai_account is not None:
        # Built-in provider: only the credential reference is needed. Its
        # models and API come from pi's own catalog, so sandboxctl does not
        # invent or copy model entries.
        providers["openai"] = {"name": "OpenAI", "apiKey": "${OPENAI_API_KEY}"}

    return {"providers": providers}, model_ids


def _pi_validate_generated_models(
    models_data: object,
    enabled: dict[str, ResolvedCustomProvider],
    openai_account: str | None,
) -> None:
    """Validate the generated document against pi's effective 1.7.0 schema.

    This is a defensive check at the write boundary: the generated document
    must contain exactly the enabled providers, each custom provider must
    carry the configured endpoint verbatim and the exact env-var credential
    reference, and every model must be a pi-valid object. It mirrors the
    pinned schema's required fields and runtime rules (``api`` and
    ``baseUrl`` required for custom models, positive token limits).
    """
    if not isinstance(models_data, dict):
        msg = "generated pi models.json must be an object"
        raise PiModelsJsonError(msg)
    providers = models_data.get("providers")
    if not isinstance(providers, dict) or not providers:
        msg = "generated pi models.json must declare at least one provider"
        raise PiModelsJsonError(msg)

    expected = set(enabled)
    if openai_account is not None:
        expected.add("openai")
    unexpected = sorted(set(providers) - expected)
    missing = sorted(expected - set(providers))
    if unexpected or missing:
        msg = (
            "generated pi models.json provider set mismatch "
            f"(unexpected: {unexpected or 'none'}; missing: {missing or 'none'})"
        )
        raise PiProviderError(msg)

    for provider_id, provider in sorted(enabled.items()):
        entry = providers[provider_id]
        marker = [f"pi-provider-{provider_id}"]
        if not isinstance(entry, dict):
            msg = f"generated pi models.json providers.{provider_id} must be an object"
            raise PiProviderError(msg, marker)
        if entry.get("baseUrl") != provider.base_url:
            msg = (
                f"generated pi models.json providers.{provider_id}.baseUrl must equal the configured base_url verbatim"
            )
            raise PiProviderError(msg, marker)
        if entry.get("api") != _PI_CUSTOM_PROVIDER_API:
            msg = f"generated pi models.json providers.{provider_id}.api must be {_PI_CUSTOM_PROVIDER_API!r}"
            raise PiProviderError(msg, marker)
        expected_key = f"${{{pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider.id)}}}"
        if entry.get("apiKey") != expected_key:
            msg = (
                f"generated pi models.json providers.{provider_id}.apiKey must reference the "
                "endpoint-versioned env var for the configured base_url"
            )
            raise PiProviderError(msg, marker)
        if not isinstance(entry.get("name"), str) or not entry["name"].strip():
            msg = f"generated pi models.json providers.{provider_id}.name must be a non-empty string"
            raise PiProviderError(msg, marker)
        provider_compat = entry.get("compat")
        if provider_compat is not None:
            _pi_validate_generated_compat(provider_compat, f"providers.{provider_id}.compat", marker)
        models = entry.get("models")
        if not isinstance(models, list) or not models:
            msg = f"generated pi models.json providers.{provider_id}.models must be a non-empty list"
            raise PiProviderError(msg, [f"pi-models-{provider_id}"])
        for index, model in enumerate(models):
            _pi_validate_generated_model(model, f"providers.{provider_id}.models[{index}]", marker)

    if openai_account is not None:
        openai_entry = providers["openai"]
        if not isinstance(openai_entry, dict) or openai_entry.get("apiKey") != "${OPENAI_API_KEY}":
            msg = "generated pi models.json openai entry must reference ${OPENAI_API_KEY}"
            raise PiProviderError(msg, ["pi-provider-openai"])


def _pi_validate_generated_compat(compat: object, path: str, marker: list[str]) -> None:
    """Validate a generated ProviderCompat object against the pinned allowlist."""
    if not isinstance(compat, dict):
        msg = f"generated pi models.json {path} must be an object"
        raise PiProviderError(msg, marker)
    for key, value in compat.items():
        if not isinstance(key, str) or not _pi_compat_value_is_valid(key, value):
            msg = f"generated pi models.json {path}.{key} is not a valid pi 1.7.0 compat setting"
            raise PiProviderError(msg, marker)


def _pi_validate_generated_model(model: object, path: str, marker: list[str]) -> None:
    """Validate one generated model entry against pi's model schema subset."""
    if not isinstance(model, dict):
        msg = f"generated pi models.json {path} must be an object"
        raise PiProviderError(msg, marker)
    for key in ("apiKey", "baseUrl", "api", "headers"):
        if key in model:
            msg = f"generated pi models.json {path} must not override {key}"
            raise PiProviderError(msg, marker)
    if not isinstance(model.get("id"), str) or not model["id"].strip():
        msg = f"generated pi models.json {path}.id must be a non-empty string"
        raise PiProviderError(msg, marker)
    if not isinstance(model.get("name"), str) or not model["name"].strip():
        msg = f"generated pi models.json {path}.name must be a non-empty string"
        raise PiProviderError(msg, marker)
    for key in ("contextWindow", "maxTokens"):
        value = model.get(key)
        if value is not None and (not isinstance(value, int | float) or isinstance(value, bool) or value <= 0):
            msg = f"generated pi models.json {path}.{key} must be a positive number"
            raise PiProviderError(msg, marker)
    reasoning = model.get("reasoning")
    if reasoning is not None and not isinstance(reasoning, bool):
        msg = f"generated pi models.json {path}.reasoning must be a boolean"
        raise PiProviderError(msg, marker)
    input_modalities = model.get("input")
    if input_modalities is not None and (
        not isinstance(input_modalities, list) or any(value not in ("text", "image") for value in input_modalities)
    ):
        msg = f"generated pi models.json {path}.input must be a list of 'text'/'image'"
        raise PiProviderError(msg, marker)
    cost = model.get("cost")
    if cost is not None:
        _pi_validate_generated_cost(cost, f"{path}.cost", marker)
    sampling_params = model.get("samplingParams")
    if sampling_params is not None and not isinstance(sampling_params, dict):
        msg = f"generated pi models.json {path}.samplingParams must be an object"
        raise PiProviderError(msg, marker)
    compat = model.get("compat")
    if compat is not None:
        _pi_validate_generated_compat(compat, f"{path}.compat", marker)


def _pi_validate_generated_cost(cost: object, path: str, marker: list[str]) -> None:
    """Validate the complete ModelCost schema, including nested pricing tiers."""
    required = ("input", "output", "cacheRead", "cacheWrite")
    if not isinstance(cost, dict) or any(
        not isinstance(cost.get(key), int | float) or isinstance(cost.get(key), bool) for key in required
    ):
        msg = f"generated pi models.json {path} must define numeric input/output/cacheRead/cacheWrite"
        raise PiProviderError(msg, marker)
    if "imageOutput" in cost and (
        not isinstance(cost["imageOutput"], int | float) or isinstance(cost["imageOutput"], bool)
    ):
        msg = f"generated pi models.json {path}.imageOutput must be a number"
        raise PiProviderError(msg, marker)
    if "tiers" not in cost:
        return
    # An explicit null is not the same as an omitted optional property: pi's
    # ModelCost schema requires an array when the key is present.
    tiers = cost["tiers"]
    if not isinstance(tiers, list):
        msg = f"generated pi models.json {path}.tiers must be a list"
        raise PiProviderError(msg, marker)
    for index, tier in enumerate(tiers):
        tier_path = f"{path}.tiers[{index}]"
        if not isinstance(tier, dict) or any(
            not isinstance(tier.get(key), int | float) or isinstance(tier.get(key), bool)
            for key in ("inputTokensAbove", *required)
        ):
            msg = (
                f"generated pi models.json {tier_path} must define numeric "
                "inputTokensAbove/input/output/cacheRead/cacheWrite"
            )
            raise PiProviderError(msg, marker)


def _load_pi_settings(settings_src: Path) -> dict | None:
    """Read the host pi settings.json, stripping image-owned keys.

    Returns None when the host has no settings file. Raises PiSettingsError
    for a symlink, invalid JSON, or a non-object so doctor's readiness probe
    follows the same path as create.
    """
    if settings_src.is_symlink():
        msg = f"pi config file is a symlink: {settings_src}"
        raise PiSettingsError(msg)
    if not settings_src.exists():
        return None
    if not settings_src.is_file() or not os.access(settings_src, os.R_OK):
        msg = f"pi config file is not a readable regular file: {settings_src}"
        raise PiSettingsError(msg)
    try:
        settings = json.loads(settings_src.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"Host pi settings.json is not valid JSON: {settings_src}"
        raise PiSettingsError(msg) from exc
    if not isinstance(settings, dict):
        msg = f"Host pi settings.json must be a JSON object: {settings_src}"
        raise PiSettingsError(msg)
    for key in _PI_SETTINGS_IMAGE_OWNED_KEYS:
        settings.pop(key, None)
    return settings


def _pi_openai_model_ids(config: SandboxctlConfig, account: str) -> list[str]:
    """Model ids scoped to a built-in openai default, when configured.

    ``[opencode.openai_models].<account>`` is the preferred model list for
    pi's built-in openai provider. When it is absent, the host defaultModel is
    still validated against pi's pinned OpenAI catalog (never left for pi to
    resolve into a different provider at runtime).
    """
    configured = getattr(config.opencode, "openai_models", {})
    if isinstance(configured, dict):
        models = configured.get(account)
        if isinstance(models, list):
            return [model for model in models if isinstance(model, str) and model.strip()]
    return []


def _pi_validate_openai_model_ids(
    account: str,
    model_ids: list[str],
    pi_version: str | None = None,
) -> None:
    """Validate OpenAI model ids against the catalog for the sandbox's pi.

    pi resolves a built-in provider's models from its own bundled catalog; an
    unknown ``openai/<model>`` default makes pi fall back to a different
    model/provider. When the sandbox pi release has a vendored catalog, reject
    the resolution miss explicitly. A release absent from the vendored
    catalogs validates shape only and warns: rejecting against 1.7.0 would be
    a false negative for a custom image running a newer pi.
    """
    invalid = sorted({model for model in model_ids if not isinstance(model, str) or not model.strip()})
    if invalid:
        msg = (
            f"OpenAI account '{account}' configures an empty/invalid model id: "
            f"{', '.join(repr(model) for model in invalid)}"
        )
        raise PiSettingsError(msg)
    catalog = openai_model_catalog_for_version(pi_version)
    if catalog is None:
        logger.warning(
            "pi version %s has no vendored OpenAI model catalog (supported: %s); "
            "validating OpenAI account %r model list shape only",
            repr(pi_version) if pi_version else "unknown",
            ", ".join(supported_pi_versions()),
            account,
        )
        return
    unknown = sorted({model for model in model_ids if model not in catalog})
    if not unknown:
        return
    catalog_version = openai_catalog_version_for_version(pi_version) or PI_VERSION
    if pi_version and normalize_pi_version(pi_version) != catalog_version:
        catalog_text = f"vendored pi {catalog_version} OpenAI catalog (used for pi {pi_version})"
    else:
        catalog_text = f"pinned pi {catalog_version} OpenAI catalog"
    msg = (
        f"OpenAI account '{account}' configures model(s) not in the {catalog_text}: "
        f"{', '.join(unknown)}. Refusing to stage a default pi cannot "
        "resolve (pi would silently select another model/provider); pick a catalog model, "
        "remove the scoped model list, or update the vendored catalog for this pi release"
    )
    raise PiSettingsError(msg)


def _pi_effective_pi_version(profile: Profile | None, pi_version: str | None) -> str | None:
    """Pi version used to select a vendored catalog during host-side staging.

    An explicit caller value (for example ``pi --version`` from a running
    sandbox) always wins. Without one, a profile-based build is UNKNOWN: both
    a pre-built image and a profile-local Containerfile may ship any pi
    release, and the Containerfile is user-editable. Assuming the pinned
    release there would validate against the wrong OpenAI catalog and could
    reject (or silently accept) models the sandbox's real pi cannot resolve.
    Validation is shape-only with a warning until ``post_launch_setup`` (or
    doctor) detects the running release. ``profile is None`` keeps the
    historical host-only pinned assumption used by low-level staging tests.
    """
    if pi_version is not None:
        return pi_version
    if profile is not None:
        return None
    return PI_VERSION


_PI_VERSION_OUTPUT_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)\b")


def _detect_pi_version(sandbox_name: str) -> str | None:
    """Best-effort ``pi --version`` read from a running sandbox.

    Detection is advisory: an unreachable/old sandbox returns None and callers
    validate model shape only. It must never turn an exec failure into an
    invalid-config error (or vice versa).
    """
    try:
        output = osh.sandbox_exec_pipe(sandbox_name, "pi --version 2>/dev/null || true")
    except Exception as exc:  # noqa: BLE001 — detection is advisory
        logger.warning("could not detect the sandbox pi version: %s", exc)
        return None
    if not isinstance(output, str):
        return None
    # Shell/MOTD noise may precede the version line; the last version token is
    # pi's own output.
    matches = _PI_VERSION_OUTPUT_RE.findall(output)
    return matches[-1] if matches else None


def _validate_pi_version_for_sandbox(name: str, config: SandboxctlConfig, profile: Profile) -> str | None:
    """Validate staged config against the pi release the sandbox actually runs.

    Host-side staging can only assume the documented pinned release for the
    default image. Once the sandbox is running, a custom image's real release
    is detected and the plan re-validated against the matching catalog. An
    undetectable release is shape-only with a loud warning, never a rejection
    against the wrong catalog.
    """
    detected = _detect_pi_version(name)
    if detected is None:
        logger.warning("could not determine the sandbox pi version; validating model shape only")
        typer.echo(
            "  WARNING: could not determine the sandbox pi version; OpenAI model ids were validated for shape only"
        )
        return None
    prelaunch = _pi_effective_pi_version(profile, None)
    if detected == prelaunch:
        return detected
    try:
        _plan_pi_staging(Path.home() / ".pi" / "agent", config, profile, pi_version=detected)
    except Exception as exc:  # noqa: BLE001 — surfaced as a create failure
        raise SandboxError(
            f"pi configuration is invalid for sandbox pi {detected}: {exc}. "
            "The sandbox was created but its pi config was not applied."
        ) from exc
    return detected


def _pi_custom_default_provider(
    settings: dict,
    enabled: dict[str, ResolvedCustomProvider],
    model_ids: dict[str, list[str]],
    host_model: object,
    *,
    reason: str,
) -> dict:
    """Explicitly select a generated custom provider/model as the default."""
    chosen = "enmaas" if "enmaas" in enabled else sorted(enabled)[0]
    logger.warning("pi settings.json %s; using generated provider %r", reason, chosen)
    ids = model_ids[chosen]
    selected = host_model if isinstance(host_model, str) and host_model in ids else ids[0]
    settings["defaultProvider"] = chosen
    settings["defaultModel"] = selected
    settings["enabledModels"] = [f"{chosen}/{model_id}" for model_id in ids]
    return settings


def _pi_generate_settings(
    host_settings: dict | None,
    enabled: dict[str, ResolvedCustomProvider],
    model_ids: dict[str, list[str]],
    openai_account: str | None,
    config: SandboxctlConfig,
    pi_version: str | None = None,
) -> dict:
    """Generate pi settings.json for the generated provider set.

    Unrelated host settings are preserved (image-owned keys were already
    stripped). Provider/model selection is always rewritten to a provider and
    model that sandboxctl actually generated: a host default that scope
    removed is explicitly replaced, never left to fall back at runtime.
    """
    settings = dict(host_settings) if host_settings is not None else {}
    if host_settings is None:
        settings["extensions"] = ["-builtin:mcp"]

    host_provider = settings.get("defaultProvider")
    host_model = settings.get("defaultModel")
    candidate_ids = set(enabled)
    if openai_account is not None:
        candidate_ids.add("openai")

    chosen: str
    if isinstance(host_provider, str) and host_provider in candidate_ids:
        chosen = host_provider
    else:
        if isinstance(host_provider, str) and host_provider:
            logger.warning(
                "pi settings.json defaultProvider %r is not an enabled provider; using a generated in-scope provider",
                host_provider,
            )
        # An OpenAI account can be the only enabled provider; prefer it over
        # an empty custom-provider set (sorted() would raise IndexError).
        if "enmaas" in enabled:
            chosen = "enmaas"
        elif enabled:
            chosen = sorted(enabled)[0]
        else:
            chosen = "openai"

    if chosen == "openai" and openai_account is not None:
        openai_ids = _pi_openai_model_ids(config, openai_account)
        if not openai_ids:
            if not isinstance(host_model, str) or not host_model.strip():
                msg = (
                    f"pi settings defaultProvider 'openai' needs a defaultModel: set defaultModel in "
                    f"~/.pi/agent/settings.json or [opencode.openai_models].{openai_account} in config.toml"
                )
                raise PiSettingsError(msg)
            # No scoped list: validate the host default against the catalog
            # for this pi release and keep it. If it is unavailable, fail
            # loudly instead of letting pi resolve another provider at runtime.
            _pi_validate_openai_model_ids(openai_account, [host_model], pi_version)
            settings["defaultProvider"] = "openai"
            settings["defaultModel"] = host_model
            settings["enabledModels"] = [f"openai/{host_model}"]
            return settings
        _pi_validate_openai_model_ids(openai_account, openai_ids, pi_version)
        selected = host_model if isinstance(host_model, str) and host_model in openai_ids else openai_ids[0]
        if host_model is not None and selected != host_model:
            logger.warning(
                "pi settings.json defaultModel %r is not in the scoped openai model list; using %r",
                host_model,
                selected,
            )
        settings["defaultProvider"] = "openai"
        settings["defaultModel"] = selected
        # Ship the validated account model list so pi cannot silently pick a
        # different provider/model outside the scoped set.
        settings["enabledModels"] = [f"openai/{model_id}" for model_id in openai_ids]
        return settings

    ids = model_ids[chosen]
    selected = host_model if isinstance(host_model, str) and host_model in ids else ids[0]
    settings["defaultProvider"] = chosen
    settings["defaultModel"] = selected
    settings["enabledModels"] = [f"{chosen}/{model_id}" for model_id in ids]
    return settings


def _ponytail_config_path() -> Path:
    """Host location of the shared ponytail mode config (pi + opencode)."""
    return Path.home() / ".config" / "ponytail" / "config.json"


def _check_pi_optional_file(path: Path) -> None:
    """Validate an optional pi config file before staging.

    Symlinks (including dangling ones) are rejected like the required files.
    An existing file must also be regular and readable: staging copies it, so
    doctor must report a permission failure here instead of reporting ready
    while ``create`` later fails in ``shutil.copy2``.
    """
    if path.is_symlink():
        msg = f"pi config file is a symlink: {path}"
        raise PiSettingsError(msg)
    if not path.exists():
        return
    if not path.is_file():
        msg = f"pi config file is not a regular file: {path}"
        raise PiSettingsError(msg)
    if not os.access(path, os.R_OK):
        msg = f"pi config file is not readable: {path}"
        raise PiSettingsError(msg)


def _plan_pi_staging(
    pi_src: Path,
    config: SandboxctlConfig,
    profile: Profile | None,
    pi_version: str | None = None,
) -> PiStagingPlan:
    """Plan the exact pi models/settings staged by ``create`` (no writes).

    Shared by ``stage_pi_config`` and doctor's readiness probe so both callers
    agree. Generation only ever includes the profile's effective enabled
    custom providers (plus a scoped built-in OpenAI alias), their configured
    endpoints verbatim, and their configured or host-declared models. Host
    models.json is metadata input only; host providers are never copied.

    ``pi_version`` selects the vendored OpenAI catalog. ``None`` means "derive
    from the profile" (pinned default image), so an explicit unknown version
    must be passed as an empty string.
    """
    enabled = _pi_enabled_custom_providers(config, profile)
    openai_account = _pi_openai_account(config, profile, enabled)
    if not enabled and openai_account is None:
        msg = (
            "agent = 'pi' requires at least one enabled custom provider "
            "([opencode.custom_providers.<id>] in config.toml, not excluded by "
            "enabled_providers/disabled_providers) or an in-scope OpenAI account "
            "([opencode].openai_accounts) — pi consumes the provider's injected "
            "credential (EnMaaS is the typical custom provider)"
        )
        raise PiProviderError(msg, ["pi-provider"])

    _pi_validate_credential_isolation(config, profile, enabled)
    _pi_validate_no_builtin_id_overlay(enabled)
    host_models = _pi_read_host_models(pi_src)
    models, model_ids = _pi_generate_models(enabled, host_models, openai_account)
    _pi_validate_generated_models(models, enabled, openai_account)

    optional_files: list[Path] = []
    for filename in ("advisor.json", "APPEND_SYSTEM.md"):
        optional_path = pi_src / filename
        _check_pi_optional_file(optional_path)
        if optional_path.exists():
            optional_files.append(optional_path)

    # The shared ponytail config is validated here (not staged — it lands
    # under .config/ponytail, not .pi/agent) so doctor's readiness probe
    # reports a symlinked/unreadable file instead of reporting ready while
    # create later fails in stage_pi_ponytail_config.
    _check_pi_optional_file(_ponytail_config_path())

    host_settings = _load_pi_settings(pi_src / "settings.json")
    effective_version = _pi_effective_pi_version(profile, pi_version)
    settings = _pi_generate_settings(
        host_settings,
        enabled,
        model_ids,
        openai_account,
        config,
        effective_version,
    )
    return PiStagingPlan(models=models, settings=settings, optional_files=tuple(optional_files))


def stage_pi_config(
    stage_dir: Path,
    config: SandboxctlConfig,
    profile: Profile | None = None,
    pi_version: str | None = None,
) -> int:
    """Generate the pi agent config staged into the sandbox (#247).

    Writes /sandbox/.pi/agent/models.json and settings.json from the
    profile's effective enabled custom providers. The host models.json is an
    optional metadata source only (per-model limits/names for matching
    provider+model ids) and is never copied; host providers are never staged.
    ``advisor.json`` / ``APPEND_SYSTEM.md`` remain optional and are copied
    only after symlink/readability validation. The pi binary, npm packages,
    and extensions are owned by the sandbox image.

    settings.json preserves unrelated host settings, strips image-owned keys
    (packages/changelog bookkeeping), and always points defaultProvider/
    defaultModel at a provider and model generated here. A host default that
    provider scope removed is replaced explicitly. Returns the number of
    staged files.
    """
    pi_src = Path.home() / ".pi" / "agent"
    plan = _plan_pi_staging(pi_src, config, profile, pi_version)
    dest = stage_dir / ".pi" / "agent"
    dest.mkdir(parents=True, exist_ok=True)

    (dest / "models.json").write_text(json.dumps(plan.models, indent=2) + "\n")
    (dest / "settings.json").write_text(json.dumps(plan.settings, indent=2) + "\n")
    staged = 2
    for optional_src in plan.optional_files:
        _check_pi_optional_file(optional_src)
        shutil.copy2(optional_src, dest / optional_src.name)
        staged += 1
    return staged


def stage_pi_ponytail_config(stage_dir: Path) -> bool:
    """Stage the host's shared ponytail config into a pi sandbox.

    The sandbox image bakes the pi ponytail extension, whose default mode is
    ``full``: without this file a pi sandbox injects that ladder on top of
    the staged ``APPEND_SYSTEM.md`` ladder (~800 wasted tokens per session).
    The host's ``~/.config/ponytail/config.json`` is the shared mode source,
    so it is staged verbatim after the same symlink/readability validation
    the other pi config files get (missing file = fine, like the optional
    files; an unparseable one warns and skips, like the host models.json
    parse fallback).

    pi-only by design: opencode sandboxes drive ponytail through the
    ``~/.config/opencode/.ponytail-active`` state file instead, where the
    plugin's default-full fallback is the desired behavior — staging the
    off-config there would disable ponytail in opencode sandboxes.

    Returns True when the file was staged.
    """
    src = _ponytail_config_path()
    _check_pi_optional_file(src)
    if not src.exists():
        return False
    try:
        # The upstream extension strips a leading UTF-8 BOM before parsing, so
        # validate the same way: utf-8-sig tolerates the BOM, and the staged
        # copy stays verbatim (raw bytes) because upstream copes with it.
        data = json.loads(src.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        typer.echo(
            f"  Warning: could not parse host ponytail config {src}; pi sandbox keeps the image-default ponytail mode"
        )
        return False
    if not (isinstance(data, dict) and data.get("defaultMode") == "off"):
        typer.echo(
            f'  Warning: host ponytail config {src} does not set defaultMode to "off"; '
            "the sandboxed ponytail extension may stack a second ladder on APPEND_SYSTEM.md"
        )
    dest = stage_dir / ".config" / "ponytail" / "config.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    return True


def _inject_opencode_config_content(name: str, patch: dict) -> None:
    """Inject an opencode config patch via the OPENCODE_CONFIG_CONTENT env var.

    opencode merges the JSON in OPENCODE_CONFIG_CONTENT into the user's own config at
    load time, so this adds providers/mcp/etc. without touching (or clobbering) a staged
    host opencode.jsonc. The JSON is base64-encoded into /sandbox/.bashrc to avoid any
    shell-quoting issues.

    Upsert: any existing export line is removed first so a regenerated patch
    (new models, provider changes) propagates to running sandboxes on re-runs
    and `doctor --fix` instead of being skipped by a stale create-time value —
    the same failure mode fixed for rotated credentials in c967321.

    The export line uses the hardened decode-at-source form from
    ``credentials.upsert_bashrc_export``:
    ``export OPENCODE_CONFIG_CONTENT="$(printf %s <base64> | base64 -d)"``
    (the transport script escapes the placeholder as ``%%s`` so the outer
    printf writes a literal ``%s`` into the rc line instead of consuming it).
    The old form appended the decoded JSON between single quotes, so any
    single quote in the payload (e.g. a profile fragment like
    ``description = "Reviewer — don't nitpick"``) terminated the quoting
    early: sourcing .bashrc failed with ``unexpected EOF`` and every
    subsequent export line (OPENCODE_PERMISSION, GITLAB_TOKEN, ...) was
    silently skipped. Only the base64 alphabet — which cannot contain
    quotes, ``$`` or backticks — is written literally.

    Failure-loud: the append is chained with ``&&`` so a failed write to
    .bashrc fails the whole script (the success echo never runs) and the
    outcome is checked (004 FR-002 pattern), because the stdout-only exec
    helper silently discards shell syntax errors. The sed cleanup keeps
    missing-file tolerance via ``2>/dev/null || true``.
    """
    # Choke point: every generated opencode patch is injected here, including
    # a profile ``[opencode.config]`` fragment merged verbatim. Strip the v1
    # @mlflow plugin after merging so no generated path can reintroduce it on
    # the pinned v2 image (host config staging filters its own copy).
    if _strip_mlflow_plugins_json(patch):
        typer.echo("  OpenCode config: stripped @mlflow plugin entries")
    encoded = base64.b64encode(json.dumps(patch).encode()).decode()
    script = (
        "sed -i '/^[[:space:]]*export[[:space:]]\\+OPENCODE_CONFIG_CONTENT=/d' "
        "/sandbox/.bashrc 2>/dev/null || true; "
        f"printf 'export OPENCODE_CONFIG_CONTENT=\"$(printf %%s {encoded} | base64 -d)\"\\n' "
        ">> /sandbox/.bashrc && "
        'echo "OpenCode config content: configured"'
    )
    outcome = osh.sandbox_exec_pipe_result(name, script)
    if outcome.exit_code != 0 or "configured" not in outcome.stdout:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"OPENCODE_CONFIG_CONTENT injection failed (rc={outcome.exit_code})"
        if details:
            msg = f"{msg}: {details[:200]}"
        raise SandboxError(msg)


_OPENCODE_AUTH_PATH = "/sandbox/.local/share/opencode/auth.json"
#: Registry of provider entries sandboxctl itself injected into auth.json.
#: Each line is ``<provider-id> <sha256(canonical JSON entry)>``. The hash is
#: an ownership fingerprint, not a secret; a user-created or later-edited
#: entry never matches and is therefore never deleted.
_OPENCODE_AUTH_REGISTRY_PATH = "/sandbox/.local/share/opencode/.sandboxctl-managed-auth"
_AUTH_PROVIDER_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_AUTH_REMOVED = "removed"
_AUTH_ABSENT = "absent"
_AUTH_NOT_MANAGED = "not-managed"
_AUTH_OWNERSHIP_UNKNOWN = "ownership-unknown"
_AUTH_EDITED = "edited"


@dataclasses.dataclass(frozen=True)
class AuthEntryRemoval:
    """Outcome of an auth.json provider revocation, with explicit ownership."""

    provider_id: str
    status: str
    detail: str

    @property
    def removed(self) -> bool:
        return self.status == _AUTH_REMOVED


def _auth_entry_fingerprint(entry: object) -> str:
    """Hash a canonical provider entry; auth.json values never enter a log."""
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _read_existing_opencode_auth(name: str) -> dict:
    """Read the sandbox's current opencode auth.json without ever losing it.

    Distinguishes "no existing file" (``cat`` exits non-zero with empty
    output) from "could not read it safely": a permission/transport error or
    non-empty output that is not a JSON object raises instead of returning
    ``{}``, because ``_inject_opencode_auth_content`` would then overwrite
    the on-disk credential store — a transient read failure must never
    destroy credentials the user added via ``opencode auth login``.

    Secret contents are never surfaced in logs or error messages.
    """
    read_script = (
        f"f={_OPENCODE_AUTH_PATH}; "
        'if [ -d "$f" ]; then echo "opencode auth.json is not a regular file" >&2; exit 5; fi; '
        'if [ -e "$f" ] && [ ! -r "$f" ]; then echo "opencode auth.json is not readable" >&2; exit 4; fi; '
        'cat "$f" 2>/dev/null'
    )
    try:
        outcome = osh.sandbox_exec_pipe_result(name, read_script)
    except Exception as exc:  # noqa: BLE001 - any transport/exec failure
        raise SandboxError(
            f"could not read existing opencode auth.json in sandbox '{name}' "
            "(exec/transport error); refusing to overwrite it"
        ) from exc
    raw = (outcome.stdout or "").strip()
    details = (outcome.stderr or "").strip()
    if outcome.exit_code != 0:
        if outcome.exit_code == 1 and not raw and not details:
            # cat rc != 0 with no output: the file is simply absent.
            return {}
        message = f"could not read existing opencode auth.json in sandbox '{name}' (rc={outcome.exit_code})"
        if details:
            message = f"{message}: {details[:200]}"
        raise SandboxError(message)
    if not raw:
        return {}
    try:
        existing = json.loads(raw)
    except ValueError as exc:
        raise SandboxError(
            f"existing opencode auth.json in sandbox '{name}' is not valid JSON; refusing to overwrite it"
        ) from exc
    if not isinstance(existing, dict):
        raise SandboxError(
            f"existing opencode auth.json in sandbox '{name}' is not a JSON object; refusing to overwrite it"
        )
    return existing


def _read_managed_auth_registry(name: str) -> tuple[dict[str, str], bool]:
    """Read the auth ownership registry.

    Returns ``(entries, present)``. ``present=False`` distinguishes a
    pre-upgrade sandbox (no registry: ownership cannot be proven) from an
    existing registry with no entry for a provider (user-created). An
    unreadable registry raises rather than silently becoming "unmanaged".
    """
    script = (
        f"registry={_OPENCODE_AUTH_REGISTRY_PATH}; "
        'if [ ! -e "$registry" ]; then echo "__SCTL_AUTH_REGISTRY_MISSING__"; exit 0; fi; '
        'if [ -d "$registry" ] || [ ! -r "$registry" ]; then '
        'echo "managed auth registry is not readable" >&2; exit 1; fi; '
        'cat "$registry"'
    )
    outcome = osh.sandbox_exec_pipe_result(name, script)
    if outcome.exit_code != 0:
        details = (outcome.stderr or outcome.stdout or "").strip()
        message = f"managed auth registry read failed (rc={outcome.exit_code})"
        if details:
            message = f"{message}: {details[:200]}"
        raise SandboxError(message)
    raw = (outcome.stdout or "").strip()
    if raw == "__SCTL_AUTH_REGISTRY_MISSING__":
        return {}, False
    entries: dict[str, str] = {}
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        # A bare legacy entry has no fingerprint and cannot authorize a
        # deletion; keep it with an empty digest so removal reports unknown.
        entries[parts[0]] = parts[1] if len(parts) >= 2 else ""
    return entries, True


def _write_auth_state_script(
    auth: dict,
    registry: dict[str, str],
    *,
    action: str,
    registry_first: bool = True,
) -> str:
    """Build an atomic auth.json + ownership-registry writer.

    Both files are written to temporaries and renamed into place; auth.json
    is never truncated in place. For injection (``registry_first=True``) the
    registry is replaced first so a failed auth write can never leave an
    unrecorded managed secret; for revocation the auth write goes first so a
    registry failure cannot leave a secret whose ownership was just erased.
    Either way the original auth.json is intact when a write fails.
    """
    auth_encoded = base64.b64encode(json.dumps(auth).encode()).decode()
    registry_text = "".join(f"{provider_id} {digest}\n" for provider_id, digest in sorted(registry.items()))
    registry_encoded = base64.b64encode(registry_text.encode()).decode()
    registry_step = (
        'rtmp="${registry}.tmp.$$"; '
        f"printf '%s' '{registry_encoded}' | base64 -d > \"$rtmp\" "
        '&& chmod 600 "$rtmp" && mv "$rtmp" "$registry" '
        '|| { rm -f "$rtmp"; echo "failed to update managed auth registry" >&2; exit 1; }; '
    )
    auth_step = (
        'atmp="${auth}.tmp.$$"; '
        f"printf '%s' '{auth_encoded}' | base64 -d > \"$atmp\" "
        '&& chmod 600 "$atmp" && mv "$atmp" "$auth" '
        '|| { rm -f "$atmp"; echo "failed to write opencode auth.json atomically" >&2; exit 1; }; '
    )
    steps = registry_step + auth_step if registry_first else auth_step + registry_step
    return (
        "opencode_dir=/sandbox/.local/share/opencode; "
        'mkdir -p "$opencode_dir" || { echo "failed to create opencode directory" >&2; exit 1; }; '
        f"auth={_OPENCODE_AUTH_PATH}; registry={_OPENCODE_AUTH_REGISTRY_PATH}; "
        f"{steps}"
        f'echo "OpenCode authentication: {action}"'
    )


def _inject_opencode_auth_content(name: str, auth: dict) -> None:
    """Inject OpenCode auth without copying unrelated host-provider credentials.

    opencode reads credentials from ~/.local/share/opencode/auth.json, not from
    an env var (OPENCODE_AUTH_CONTENT exists nowhere in @opencode/cli) — write
    the file directly, mode 600. Any legacy dead OPENCODE_AUTH_CONTENT export
    from older sandboxctl versions is removed from the shell profile.

    The file is the sandbox's real opencode credential store: a user may have
    run `opencode auth login` for other providers inside a long-lived sandbox.
    Existing entries are therefore merged (new keys win on conflict) instead
    of being silently overwritten by `doctor --fix` re-runs. When the existing
    file cannot be read safely (transport error or unparseable content), the
    write is refused outright rather than clobbering it with only the new
    entries — see ``_read_existing_opencode_auth``.

    Each injected entry is recorded in the ownership registry with a
    fingerprint of its canonical value so a later revocation can prove that
    sandboxctl created that exact entry before deleting it. Writes are
    atomic (temporary file + rename).
    """
    for provider_id in auth:
        if not _AUTH_PROVIDER_ID_RE.fullmatch(str(provider_id)):
            msg = f"Invalid auth provider id: {provider_id!r}"
            raise ValueError(msg)
    existing = _read_existing_opencode_auth(name)
    merged = {**existing, **auth}
    registry, _present = _read_managed_auth_registry(name)
    new_registry = {provider_id: digest for provider_id, digest in registry.items() if provider_id not in auth}
    for provider_id, entry in auth.items():
        new_registry[str(provider_id)] = _auth_entry_fingerprint(entry)
    script = (
        "sed -i '/^export OPENCODE_AUTH_CONTENT=/d' /sandbox/.bashrc 2>/dev/null; "
        f"{_write_auth_state_script(merged, new_registry, action='configured')}"
    )
    outcome = osh.sandbox_exec_pipe_result(name, script)
    if outcome.exit_code != 0 or "configured" not in outcome.stdout:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"opencode auth.json injection failed (rc={outcome.exit_code})"
        if details:
            msg = f"{msg}: {details[:200]}"
        raise SandboxError(msg)


def _remove_opencode_auth_entry(name: str, provider_id: str) -> AuthEntryRemoval:
    """Remove only a verified sandboxctl-managed provider from ``auth.json``.

    Revoking a provider (for example turning ``go`` off or narrowing the
    profile allowlist) must delete the previously injected credential from
    the sandbox's real auth store, not just stop re-injecting it. Entries for
    every other provider are preserved.

    Ownership is proved by comparing the current entry's fingerprint with the
    one recorded when sandboxctl injected it. A user-created entry, a later
    user edit, a legacy sandbox with no registry, and a bare legacy registry
    entry are all left in place with an explicit non-removal status. Writes
    use a temporary file + atomic rename; a failure leaves auth.json intact
    and raises ``SandboxError``.
    """
    if not _AUTH_PROVIDER_ID_RE.fullmatch(provider_id):
        msg = f"Invalid auth provider id: {provider_id!r}"
        raise ValueError(msg)
    existing = _read_existing_opencode_auth(name)
    if provider_id not in existing:
        return AuthEntryRemoval(provider_id, _AUTH_ABSENT, f"no {provider_id} entry present")
    registry, present = _read_managed_auth_registry(name)
    if not present:
        return AuthEntryRemoval(
            provider_id,
            _AUTH_OWNERSHIP_UNKNOWN,
            f"ownership of {provider_id} is unknown (no ownership registry); not removed "
            "(remove it manually, or re-run setup to record ownership)",
        )
    if provider_id not in registry:
        return AuthEntryRemoval(
            provider_id,
            _AUTH_NOT_MANAGED,
            f"{provider_id} was not created by sandboxctl; left in place (not removed)",
        )
    expected = registry[provider_id]
    if not expected:
        return AuthEntryRemoval(
            provider_id,
            _AUTH_OWNERSHIP_UNKNOWN,
            f"ownership of {provider_id} is unknown (legacy registry has no fingerprint); "
            "not removed (remove it manually)",
        )
    if _auth_entry_fingerprint(existing[provider_id]) != expected:
        return AuthEntryRemoval(
            provider_id,
            _AUTH_EDITED,
            f"{provider_id} was modified after sandboxctl created it; ownership is not verified, "
            "so it was left in place (remove it manually)",
        )
    new_auth = {key: value for key, value in existing.items() if key != provider_id}
    new_registry = {key: digest for key, digest in registry.items() if key != provider_id}
    script = _write_auth_state_script(new_auth, new_registry, action="revoked", registry_first=False)
    outcome = osh.sandbox_exec_pipe_result(name, script)
    if outcome.exit_code != 0 or "revoked" not in outcome.stdout:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"opencode auth.json revocation failed (rc={outcome.exit_code})"
        if details:
            msg = f"{msg}: {details[:200]}"
        raise SandboxError(msg)
    verified = _read_existing_opencode_auth(name)
    if provider_id in verified:
        raise SandboxError(
            f"opencode auth.json revocation could not be verified in sandbox '{name}'; {provider_id} is still present"
        )
    return AuthEntryRemoval(provider_id, _AUTH_REMOVED, f"removed verified managed {provider_id} entry")


def _inject_env_secret(name: str, variable: str, value: str) -> None:
    """Upsert a base64-encoded secret export in the sandbox shell profile.

    Replaces any existing export for the variable so rotated credentials
    propagate on re-runs instead of being skipped (see
    credentials.upsert_bashrc_export).
    """
    upsert_bashrc_export(name, variable, value)


def _deep_merge_config(base: dict, overlay: dict) -> dict:
    """Recursively merge ``overlay`` into ``base`` (dicts merge, else replace).

    Used to fold a profile's raw ``[opencode.config]`` fragment into the
    OPENCODE_CONFIG_CONTENT patch: nested dicts (agents, providers, mcp
    servers, model entries) merge key-by-key so a profile can add or refine
    entries without clobbering what sandboxctl or the host config already
    contributed. Lists and scalars replace wholesale.
    """
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge_config(base[key], value)
        else:
            base[key] = value
    return base


def _effective_provider_allowlist(config: SandboxctlConfig, profile: Profile | None = None) -> list[str] | None:
    """Resolve the effective provider allowlist for a sandbox (#240).

    Mirrors the runtime config semantics exactly: the profile's
    ``enabled_providers`` overrides the host's; when both are non-empty the
    intersection is used (and an empty intersection is an error, because the
    profile would enable nothing the host permits). Returns ``None`` when no
    allowlist is configured anywhere — meaning "everything is allowed".
    """
    host_enabled = config.opencode.enabled_providers if isinstance(config.opencode.enabled_providers, list) else []
    profile_enabled = profile.opencode.enabled_providers if profile and profile.opencode else []
    if not host_enabled and not profile_enabled:
        return None
    if host_enabled and profile_enabled:
        allowed = [provider for provider in profile_enabled if provider in host_enabled]
        if not allowed:
            msg = "Profile enabled_providers has no providers permitted by the host allowlist"
            raise ValueError(msg)
        return allowed
    return profile_enabled or host_enabled


def _effective_disabled_providers(config: SandboxctlConfig, profile: Profile | None = None) -> list[str]:
    """Union of host and profile ``disabled_providers`` (disabled wins, #240)."""
    host_disabled = config.opencode.disabled_providers if isinstance(config.opencode.disabled_providers, list) else []
    profile_disabled = profile.opencode.disabled_providers if profile and profile.opencode else []
    return list(dict.fromkeys([*host_disabled, *profile_disabled]))


def _provider_credential_scope(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> tuple[set[str] | None, set[str]]:
    """Return (allowlist, disabled) provider-id sets for credential injection (#240).

    ``allowlist is None`` means no allowlist is configured and every
    credential is in scope (backward compatible). ``disabled`` always wins
    over the allowlist, matching the runtime config semantics.
    """
    allowlist = _effective_provider_allowlist(config, profile)
    disabled = _effective_disabled_providers(config, profile)
    return (set(allowlist) if allowlist is not None else None), set(disabled)


def _openai_account_provider_ids(account: str, index: int) -> set[str]:
    """OpenCode provider ids an OpenAI account's credentials serve (#240).

    Each account generates an ``openai-<name>`` provider block; the first
    account additionally backs opencode's built-in ``openai`` provider via
    OPENAI_API_KEY.
    """
    ids = {re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")}
    if index == 0:
        ids.add("openai")
    return ids


def _assert_opencode_openai_provider_id_collisions(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None = None,
) -> None:
    """Refuse a custom provider id that an OpenAI account alias would shadow.

    The generated ``openai-<account>`` block is merged before custom provider
    blocks, so a custom provider with the same id replaces its endpoint while
    the account's model references and key remain. Reject before provisioning
    or any secret injection. This is an OpenCode-only rule: pi keeps the
    account's built-in ``openai`` entry and custom providers in distinct
    namespaces, so callers gate this check on the agent. It also catches
    in-memory config mutations made after generic config load.

    Only custom providers inside this profile's effective credential scope
    can be active in the generated sandbox config, so a provider isolated in
    another profile must not block creation. An in-scope provider still
    collides even when the account alias is also in scope (the two blocks
    share one provider id).
    """
    scoped_custom_providers = _effective_custom_providers(config, profile)
    try:
        validate_openai_provider_id_collisions(
            list(config.opencode.openai_accounts),
            scoped_custom_providers,
        )
    except ValueError as exc:
        raise SandboxError(f"sandbox '{name}': {exc}. No credentials or config were written.") from exc


def _in_scope(provider_ids: set[str], allowlist: set[str] | None, disabled: set[str]) -> bool:
    """Whether a credential serving these provider ids should be injected (#240).

    Call with a single provider id when checking aliases separately: one
    OpenAI account can back both ``openai-<name>`` and the built-in
    ``openai`` provider, and disabling one must not suppress the other.
    """
    if provider_ids & disabled:
        return False
    return allowlist is None or bool(provider_ids & allowlist)


_OPENCODE_GO_PROVIDER_ID = "opencode-go"
_PROVIDER_SCOPE_KEYS = ("enabled_providers", "disabled_providers")


def _opencode_runtime_config(config: SandboxctlConfig, profile: Profile | None = None) -> dict:
    """Return OpenCode settings controlled by sandboxctl's host config.

    Agent/model overrides are intentionally not emitted (#203 item 3): the
    staged host opencode config is the single source for provider models
    (#231). Users who need per-sandbox model overrides can set them via a
    profile's ``[opencode.config]`` fragment, which is merged into the
    generated config verbatim.
    """
    patch: dict = {}
    enabled_providers = _effective_provider_allowlist(config, profile)
    disabled_providers = _effective_disabled_providers(config, profile)
    if isinstance(enabled_providers, list) and enabled_providers:
        patch["enabled_providers"] = enabled_providers
    if isinstance(disabled_providers, list) and disabled_providers:
        patch["disabled_providers"] = disabled_providers
    return patch


def stage_credentials(stage_dir: Path, config: SandboxctlConfig) -> list[str]:
    staged: list[str] = []

    if config.ssh_key.exists():
        ssh_dst = stage_dir / ".ssh"
        ssh_dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(config.ssh_key, ssh_dst / "id_ed25519")
        (ssh_dst / "id_ed25519").chmod(0o600)
        pub = config.ssh_key.with_suffix(".pub")
        if pub.exists():
            shutil.copy2(pub, ssh_dst / "id_ed25519.pub")
        staged.append("SSH key")

    ssh_config = Path.home() / ".ssh" / "config"
    if ssh_config.exists():
        ssh_dst = stage_dir / ".ssh"
        ssh_dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ssh_config, ssh_dst / "config")
        staged.append("SSH config")

    drawio_src = config.config_dir / "drawio-libs"
    if drawio_src.exists() and any(drawio_src.iterdir()):
        drawio_dst = stage_dir / ".drawio-libs"
        drawio_dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(drawio_src, drawio_dst, dirs_exist_ok=True)
        staged.append("draw.io libraries")

    return staged


def resolve_build_context(
    profile: Profile,
    config: SandboxctlConfig,
) -> tuple[Path | str, Path | None]:
    if profile.sandbox.image:
        return profile.sandbox.image, None

    containerfile = profile.sandbox.containerfile
    profiles_dir = config.profiles_dir or config.config_dir / "profiles"

    # Detect image references used in the containerfile field (e.g. ghcr.io/org/img:tag)
    if "/" in containerfile and ":" in containerfile:
        return containerfile, None

    if containerfile == "Containerfile":
        default_path = profiles_dir / profile.name / "Containerfile"
        if default_path.exists():
            return default_path.parent, None
        msg = f"Containerfile not found: {default_path}"
        raise FileNotFoundError(msg)

    custom_path = profiles_dir / profile.name / containerfile
    if not custom_path.exists():
        msg = f"Containerfile not found: {custom_path}"
        raise FileNotFoundError(msg)

    build_ctx = Path(tempfile.mkdtemp())
    profile_dir = profiles_dir / profile.name
    for item in profile_dir.iterdir():
        dst = build_ctx / item.name
        if item.is_dir():
            shutil.copytree(item, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dst)
    dockerfile = build_ctx / "Dockerfile"
    dockerfile.unlink(missing_ok=True)
    dockerfile.symlink_to(containerfile)
    return build_ctx, build_ctx


def _policy_endpoint_enforcement(policy_path: Path | None) -> dict[tuple[str, int, str], str]:
    """Return enforcement settings keyed by rendered-policy endpoint identity."""
    if policy_path is None or not policy_path.exists():
        return {}
    try:
        policy = yaml.safe_load(policy_path.read_text()) or {}
    except yaml.YAMLError:
        return {}
    network_policies = policy.get("network_policies", {}) if isinstance(policy, dict) else {}
    if not isinstance(network_policies, dict):
        return {}

    enforcement: dict[tuple[str, int, str], str] = {}
    for rule in network_policies.values():
        if not isinstance(rule, dict):
            continue
        endpoints = [rule, *(rule.get("endpoints", []) if isinstance(rule.get("endpoints"), list) else [])]
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                continue
            host, port, mode = endpoint.get("host"), endpoint.get("port"), endpoint.get("enforcement")
            if isinstance(host, str) and isinstance(port, int) and isinstance(mode, str):
                path = endpoint.get("path") if isinstance(endpoint.get("path"), str) else ""
                enforcement[(host, port, path)] = mode
    return enforcement


# Endpoint-level settings synced from a profile's policy into the generated
# OpenShell provider profiles. Beyond enforcement (synced for a long time),
# tls/allow_uninspected_credentials must follow the profile policy too: the
# gateway (>= 0.1.7) rejects endpoint ambiguity when the provider-attached
# section and a profile section for the same host:port disagree on them
# (e.g. terminate-TLS provider sections vs a tls: skip passthrough policy).
_SYNCED_ENDPOINT_KEYS = ("tls", "allow_uninspected_credentials")


def _policy_endpoint_settings(policy_path: Path | None) -> dict[tuple[str, int, str], dict]:
    """Return policy-declared endpoint settings (enforcement + synced keys) by endpoint identity."""
    if policy_path is None or not policy_path.exists():
        return {}
    try:
        policy = yaml.safe_load(policy_path.read_text()) or {}
    except yaml.YAMLError:
        return {}
    network_policies = policy.get("network_policies", {}) if isinstance(policy, dict) else {}
    if not isinstance(network_policies, dict):
        return {}

    settings: dict[tuple[str, int, str], dict] = {}
    for rule in network_policies.values():
        if not isinstance(rule, dict):
            continue
        endpoints = [rule, *(rule.get("endpoints", []) if isinstance(rule.get("endpoints"), list) else [])]
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                continue
            host, port = endpoint.get("host"), endpoint.get("port")
            if not isinstance(host, str) or not isinstance(port, int):
                continue
            path = endpoint.get("path") if isinstance(endpoint.get("path"), str) else ""
            entry = settings.setdefault((host, port, path), {})
            mode = endpoint.get("enforcement")
            if isinstance(mode, str):
                entry["enforcement"] = mode
            for key in _SYNCED_ENDPOINT_KEYS:
                if key in endpoint:
                    entry[key] = endpoint[key]
    return settings


def _existing_endpoint_settings(yaml_path: Path) -> dict[tuple[str, int, str], dict]:
    """Return synced endpoint settings already present in a managed provider profile.

    Provider profiles are global, but the policy sync runs per-create driven by
    the profile being created. Without this carry-over, creating a profile whose
    policy is silent about an endpoint would silently strip keys a previous
    create synced (e.g. ``tls: skip`` for a passthrough provider) — the gateway
    (>= 0.1.7) then fails its startup endpoint-ambiguity preflight against
    sandboxes whose stored policies still declare the old metadata, and
    crash-loops until the profile is repaired.
    """
    if not yaml_path.exists():
        return {}
    try:
        existing = yaml.safe_load(yaml_path.read_text()) or {}
    except yaml.YAMLError:
        return {}
    endpoints = existing.get("endpoints", []) if isinstance(existing, dict) else []
    if not isinstance(endpoints, list):
        return {}
    settings: dict[tuple[str, int, str], dict] = {}
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue
        host, port = endpoint.get("host"), endpoint.get("port")
        if not isinstance(host, str) or not isinstance(port, int):
            continue
        path = endpoint.get("path") if isinstance(endpoint.get("path"), str) else ""
        entry = settings.setdefault((host, port, path), {})
        for key in (*_SYNCED_ENDPOINT_KEYS, "enforcement"):
            if key in endpoint:
                entry[key] = endpoint[key]
    return settings


def _render_provider_yaml(
    config_dir: Path,
    profile_id: str,
    content: str,
    policy_path: Path | None = None,
) -> tuple[Path, str]:
    """Render a sandboxctl-managed OpenShell provider profile without writing it.

    Endpoint settings are merged per key with explicit precedence:
    settings carried from an existing provider profile (synced by an
    earlier create) are preserved for any key the policy is silent
    about, and policy-declared keys override carried keys per key.
    This includes ``enforcement`` — a policy silent about an endpoint
    does not force the template's ``enforcement: enforce`` back over a
    carried value (e.g. ``audit``); only an explicit policy declaration
    overrides it.

    Pure with respect to shared state: the only I/O is reading the existing
    profile. Callers can therefore validate the rendered endpoints (e.g. the
    #218 provider-overlap guard) before any global profile is mutated.
    """
    providers_dir = config_dir / "providers"
    yaml_path = providers_dir / f"{profile_id}.yaml"
    profile = yaml.safe_load(content)
    policy_settings = _policy_endpoint_settings(policy_path)
    existing_settings = _existing_endpoint_settings(yaml_path)
    for endpoint in profile.get("endpoints", []):
        if not isinstance(endpoint, dict):
            continue
        host, port = endpoint.get("host"), endpoint.get("port")
        if not isinstance(host, str) or not isinstance(port, int):
            continue
        path = endpoint.get("path") if isinstance(endpoint.get("path"), str) else ""
        matching = policy_settings.get((host, port, path)) or policy_settings.get((host, port, ""))
        carried = existing_settings.get((host, port, path)) or existing_settings.get((host, port, "")) or {}
        # Merge per key: start from settings an earlier create synced (so
        # silent keys are preserved), then overlay the keys this create's
        # policy declares (so declared keys win). All-or-nothing overlay here
        # would drop previously synced keys when the policy sets only some.
        merged = {**carried, **(matching or {})}
        for key, value in merged.items():
            endpoint[key] = value
    return yaml_path, yaml.safe_dump(profile, sort_keys=False)


def _write_provider_yaml(yaml_path: Path, rendered: str) -> None:
    yaml_path.parent.mkdir(parents=True, exist_ok=True)
    yaml_path.write_text(rendered)


def _ensure_provider_yaml(
    config_dir: Path,
    profile_id: str,
    content: str,
    policy_path: Path | None = None,
) -> Path:
    """Write a sandboxctl-managed OpenShell provider profile."""
    yaml_path, rendered = _render_provider_yaml(config_dir, profile_id, content, policy_path)
    _write_provider_yaml(yaml_path, rendered)
    return yaml_path


def _ensure_vertex_provider_yaml(config_dir: Path, policy_path: Path | None = None) -> Path:
    """Write the OpenShell 0.1 Google Vertex provider profile."""
    return _ensure_provider_yaml(config_dir, "google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE, policy_path)


def _ensure_github_provider_yaml(config_dir: Path, policy_path: Path | None = None) -> Path:
    """Write the OpenShell 0.1 GitHub provider profile."""
    return _ensure_provider_yaml(config_dir, "github", GITHUB_PROFILE, policy_path)


# Provider names registered by setup_providers whose profiles sandboxctl does
# not manage (upstream OpenShell profile types): their composed _provider_*
# endpoints are unknown to sandboxctl, so the overlap check skips them.
_UNMANAGED_PROVIDER_NAMES = {"anthropic-direct"}

# Provider names whose sandboxctl-managed profile file is named differently
# than the registered provider name.
_PROVIDER_PROFILE_FILES = {"vertex-claude": "google-vertex-ai.yaml"}


@dataclasses.dataclass(frozen=True)
class ProviderPlan:
    """A provider registration decided before any shared state is mutated.

    ``profile_id`` is the OpenShell provider profile id to import; ``None``
    means the provider type is an upstream profile sandboxctl does not manage
    (e.g. ``anthropic-direct``). ``rendered`` is the policy-merged profile
    YAML, kept in memory so callers can validate the composed endpoints before
    the global profile file is written or imported. ``skip_message`` produces
    a reported-but-unregistered entry.
    """

    name: str
    create_type: str | None = None
    profile_id: str | None = None
    yaml_path: Path | None = None
    rendered: str | None = None
    credential_service: str | None = None
    credential_account: str | None = None
    env_assignment: str | None = None
    from_gcloud_adc: bool = False
    enable_providers_v2: bool = False
    # In-scope custom providers fail closed when their credential is absent;
    # github/anthropic are optional and skipped instead.
    credential_required: bool = False
    skip_message: str | None = None
    # Gateway name this plan was originally planned under before a pinned
    # provider forced a versioned fallback (#357). ``None`` unless setup
    # registered a new identity because the canonical name is pinned by
    # pre-record sandboxes; attachment records stay keyed by the configured
    # provider id, so the rename must be mapped back when they are written.
    fallback_from: str | None = None


def _plan_credential(service: object, account: str) -> str | None:
    """Read a credential during planning, tolerating an unset config value."""
    if not isinstance(service, str):
        return None
    return get_credential(service, account)


def _provider_plan_credential_keys(plan: ProviderPlan) -> tuple[str, ...]:
    """Credential reference(s) a plan registers on the gateway.

    Explicit credentials are named by ``env_assignment``. ADC providers derive
    their key from the profile through the same helper ``setup`` uses, so a
    pinned provider created by either path stays verifiable.
    """
    if plan.env_assignment:
        return (plan.env_assignment,)
    if not plan.from_gcloud_adc or not plan.rendered:
        return ()
    return osh.adc_credential_keys(plan.rendered)


def _provider_plan_identity(plan: ProviderPlan) -> osh.ProviderIdentity | None:
    """Identity a provider registration will have on the gateway (no secrets)."""
    if plan.create_type is None:
        return None
    return osh.provider_identity_from_profile(
        plan.create_type,
        _provider_plan_credential_keys(plan),
        plan.rendered,
    )


def _profile_endpoint_identities(profile: object) -> set[tuple[str, int | str]]:
    """Return the endpoint identities of a provider profile mapping."""
    endpoints = profile.get("endpoints", []) if isinstance(profile, dict) else []
    if not isinstance(endpoints, list):
        return set()
    identities: set[tuple[str, int | str]] = set()
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue
        host, port = endpoint.get("host"), endpoint.get("port")
        if isinstance(host, str) and (isinstance(port, int) or (isinstance(port, str) and port)):
            identities.add((host, port))
    return identities


def composed_provider_rules_from_plans(
    plans: list[ProviderPlan],
) -> dict[str, set[tuple[str, int | str]]]:
    """Return composed ``_provider_<name>`` endpoint identities from a plan.

    Reads only the in-memory rendered profiles, so the #218 overlap guard can
    run before ``setup_providers`` writes or imports any global profile.
    """
    rules: dict[str, set[tuple[str, int | str]]] = {}
    for plan in plans:
        if plan.skip_message or plan.name in _UNMANAGED_PROVIDER_NAMES or plan.rendered is None:
            continue
        try:
            profile = yaml.safe_load(plan.rendered)
        except yaml.YAMLError:
            continue
        rules[f"_provider_{plan.name}"] = _profile_endpoint_identities(profile)
    return rules


def composed_provider_rule_specs_from_plans(
    plans: list[ProviderPlan],
) -> dict[str, ProviderRuleSpec]:
    """Full composed ``_provider_<name>`` rule specs from a plan (#357).

    Same source as :func:`composed_provider_rules_from_plans` — the in-memory
    rendered profiles — but carries endpoint metadata (protocol,
    enforcement, ...) and the profile's rule-level ``binaries`` so the
    overlap evaluation can tell a semantically identical hand-authored
    stanza (redundant, warning) from a conflicting one (#218, error).
    """
    specs: dict[str, ProviderRuleSpec] = {}
    for plan in plans:
        if plan.skip_message or plan.name in _UNMANAGED_PROVIDER_NAMES or plan.rendered is None:
            continue
        try:
            profile = yaml.safe_load(plan.rendered)
        except yaml.YAMLError:
            continue
        endpoints = profile.get("endpoints") if isinstance(profile, dict) else None
        endpoint_specs: dict[EndpointIdentity, dict] = (
            rule_endpoint_specs({"endpoints": endpoints}) if isinstance(endpoints, list) else {}
        )
        rule_metadata: dict = {}
        binaries = profile.get("binaries") if isinstance(profile, dict) else None
        if isinstance(binaries, list):
            rule_metadata["binaries"] = binaries
        specs[f"_provider_{plan.name}"] = ProviderRuleSpec(endpoints=endpoint_specs, rule_metadata=rule_metadata)
    return specs


def composed_provider_rules(config: SandboxctlConfig, providers: list[str]) -> dict[str, set[tuple[str, int | str]]]:
    """Return composed ``_provider_<name>`` rules from managed profile files (#218).

    Compatibility helper for callers that only have provider names. The
    create path validates via :func:`composed_provider_rules_from_plans`
    instead, so it never depends on files written by ``setup_providers``.
    """
    rules: dict[str, set[tuple[str, int | str]]] = {}
    for name in providers:
        if name in _UNMANAGED_PROVIDER_NAMES:
            continue
        try:
            profile_path = Path(config.config_dir) / "providers" / _PROVIDER_PROFILE_FILES.get(name, f"{name}.yaml")
            if not profile_path.exists():
                continue
            profile = yaml.safe_load(profile_path.read_text()) or {}
        except (OSError, TypeError, ValueError, yaml.YAMLError):
            # Best effort: skip providers whose managed profile cannot be
            # read; the gateway's own ambiguity validation still applies.
            continue
        rules[f"_provider_{name}"] = _profile_endpoint_identities(profile)
    return rules


def _validate_provider_plan_names(
    plans: list[ProviderPlan],
    custom_gateway_names: dict[str, str],
) -> None:
    """Reject reserved or duplicate gateway provider names before any mutation.

    Built-in provider names are reserved even when their plan is skipped for a
    missing credential: a custom provider with the same generated name would
    still overwrite the built-in profile file on the next import. Names are
    checked against the *generated* ids, so pi's agent-scoped/versioned
    spelling of a reserved provider id remains distinct and valid.

    The plan's gateway provider names and profile ids must also be unique: the
    profiles share one global providers directory, and the gateway keys
    providers by name, so two plan entries that agree on either would silently
    replace one another.
    """
    try:
        validate_reserved_provider_names(custom_gateway_names, context="provider plan")
    except ValueError as exc:
        raise SandboxError(f"{exc}. No provider profiles were written.") from exc

    seen_names: dict[str, str] = {}
    seen_profile_ids: dict[str, str] = {}
    for plan in plans:
        if plan.skip_message:
            continue
        owner = plan.create_type or plan.name
        previous = seen_names.get(plan.name)
        if previous is not None:
            raise SandboxError(
                f"provider plan rejected: gateway provider name {plan.name!r} is planned more than "
                f"once ({previous!r} and {owner!r}). Rename the custom provider so it cannot replace "
                "a built-in provider. No provider profiles were written."
            )
        seen_names[plan.name] = owner
        if plan.profile_id is None:
            continue
        previous_profile = seen_profile_ids.get(plan.profile_id)
        if previous_profile is not None:
            raise SandboxError(
                f"provider plan rejected: provider profile id {plan.profile_id!r} is planned more "
                f"than once ({previous_profile!r} and {owner!r}); imports would overwrite one "
                "another. No provider profiles were written."
            )
        seen_profile_ids[plan.profile_id] = owner


def plan_providers(
    config: SandboxctlConfig,
    policy_path: Path | None = None,
    profile: Profile | None = None,
) -> list[ProviderPlan]:
    """Plan provider registrations without mutating any shared state.

    Renders every sandboxctl-managed provider profile in memory and reads
    credentials/scopes exactly as :func:`setup_providers` will, but writes no
    files and calls no OpenShell command. The create path runs the #218
    overlap guard against this plan and only then commits it, so a rejected
    create leaves the global provider profiles untouched.
    """
    plans: list[ProviderPlan] = []
    # Validate only the custom providers in this profile's active plan.
    # Out-of-scope providers are not imported or registered, so they cannot
    # replace a built-in profile; a pi-only provider's namespaced id must not
    # block unrelated OpenCode profiles.
    custom_gateway_names = in_scope_custom_provider_gateway_names(config, profile)
    account_user = os.environ.get("USER", "sandboxctl")
    github_service = config.keychain_github

    github_token = _plan_credential(github_service, account_user)
    if github_token:
        yaml_path, rendered = _render_provider_yaml(config.config_dir, "github", GITHUB_PROFILE, policy_path)
        plans.append(
            ProviderPlan(
                name="github",
                create_type="github",
                profile_id="github",
                yaml_path=yaml_path,
                rendered=rendered,
                credential_service=github_service,
                credential_account=account_user,
                env_assignment="GITHUB_TOKEN",
            )
        )
    else:
        plans.append(ProviderPlan(name="github", skip_message="  GitHub provider: no keychain entry, skipped"))

    if config.vertex_project_id:
        yaml_path, rendered = _render_provider_yaml(
            config.config_dir, "google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE, policy_path
        )
        # Provider type must be a real OpenShell provider profile id
        # ("google-vertex-ai"), not the provider *name* — see setup_providers
        # history. Project ID is exported in post_launch_setup instead.
        plans.append(
            ProviderPlan(
                name="vertex-claude",
                create_type="google-vertex-ai",
                profile_id="google-vertex-ai",
                yaml_path=yaml_path,
                rendered=rendered,
                from_gcloud_adc=True,
                enable_providers_v2=True,
            )
        )
    else:
        api_key = _plan_credential(github_service, "anthropic-api-key")
        if api_key:
            plans.append(
                ProviderPlan(
                    name="anthropic-direct",
                    create_type="anthropic",
                    credential_service=github_service,
                    credential_account="anthropic-api-key",
                    env_assignment="ANTHROPIC_API_KEY",
                )
            )

    # Custom OpenAI-compatible providers (#178, #205): registered like the
    # managed github/vertex profiles above — the profile must be imported
    # before the provider is created from it (#181). Missing credentials fail
    # closed so a selected provider is never silently absent. Registration is
    # scoped (#240): out-of-scope providers are not registered/attached at
    # all, so a missing key for one cannot abort creation for a
    # least-privilege profile.
    allowlist, disabled = _provider_credential_scope(config, profile)
    agent = profile.agent if profile is not None else None
    for provider_id, provider in resolved_custom_providers(config.opencode).items():
        if not _in_scope({provider_id}, allowlist, disabled):
            plans.append(
                ProviderPlan(
                    name=provider_id,
                    skip_message=(f"  {provider.display_name}: provider not enabled for this profile, not registered"),
                )
            )
            continue
        # pi reads/registers the endpoint-versioned credential name; the
        # gateway provider profile and the created provider must agree with
        # the generated models.json reference or pi cannot authenticate.
        env_var = _provider_api_key_env(provider, agent)
        # A gateway provider is created from a provider *profile*; the profile
        # id (and therefore its credential declaration and endpoints) must be
        # part of the agent-scoped identity. Sharing the canonical OpenCode
        # profile id with pi let either agent's create rewrite the other's
        # credential reference and live egress declaration. Keep the canonical
        # id when the reference is canonical (OpenCode) and reuse the
        # agent-scoped gateway name otherwise.
        gateway_name = provider_gateway_name(provider, agent, env_var)
        profile_id = gateway_name
        yaml_path, rendered = _render_provider_yaml(
            config.config_dir,
            profile_id,
            custom_provider_profile(profile_id, provider.display_name, provider.base_url, env_var),
            policy_path,
        )
        plans.append(
            ProviderPlan(
                name=gateway_name,
                create_type=profile_id,
                profile_id=profile_id,
                yaml_path=yaml_path,
                rendered=rendered,
                credential_service=provider.keychain_service,
                credential_account=account_user,
                env_assignment=env_var,
                credential_required=True,
            )
        )
    _validate_provider_plan_names(plans, custom_gateway_names)
    return plans


def _versioned_pinned_provider_name(plan: ProviderPlan, identity: osh.ProviderIdentity) -> str:
    """Deterministic versioned gateway name for a pinned provider (#357).

    Derived from the canonical name and the *desired* identity, so every
    create that cannot reuse the pinned provider converges on the same
    fallback name and reuses it (it carries the identity label like any
    current provider). The naming-scheme version keeps the fallback distinct
    from both the pinned original and older fallback generations.
    """
    payload = f"{PROVIDER_GATEWAY_ID_VERSION}\0pinned\0{plan.name}\0{identity.digest()}".encode()
    digest = f"{zlib.crc32(payload):08x}{zlib.crc32(payload[::-1]):08x}"
    return bounded_provider_id(plan.name, suffix=f"-pin-v{PROVIDER_GATEWAY_ID_VERSION}-{digest}")


def _pinned_provider_fallback_plan(
    config: SandboxctlConfig,
    plan: ProviderPlan,
    identity: osh.ProviderIdentity | None,
) -> ProviderPlan | None:
    """Plan a new versioned identity when the canonical provider is pinned (#357).

    A custom provider whose canonical gateway name is pinned by pre-record
    sandboxes cannot be deleted or replaced, but the new sandbox still needs
    the provider. Registering a new versioned identity (name, profile id, and
    type move together, exactly like the agent-scoped naming scheme) lets old
    sandboxes keep the pinned provider while new sandboxes attach the current
    identity. Built-in/managed provider identities (``github``,
    ``vertex-claude``, ``anthropic-direct``) are reserved and cannot be
    renamed, so no fallback exists for them.
    """
    if (
        plan.profile_id is None
        or plan.create_type != plan.profile_id
        or plan.name != plan.profile_id
        or plan.name in RESERVED_GATEWAY_PROVIDER_NAMES
        or plan.create_type in RESERVED_PROVIDER_PROFILE_IDS
        or plan.rendered is None
        or identity is None
        or plan.fallback_from is not None
    ):
        return None
    try:
        profile = yaml.safe_load(plan.rendered)
    except yaml.YAMLError:
        return None
    if not isinstance(profile, dict):
        return None
    new_name = _versioned_pinned_provider_name(plan, identity)
    profile["id"] = new_name
    rendered = yaml.safe_dump(profile, sort_keys=False)
    yaml_path = Path(config.config_dir) / "providers" / f"{new_name}.yaml"
    return dataclasses.replace(
        plan,
        name=new_name,
        create_type=new_name,
        profile_id=new_name,
        yaml_path=yaml_path,
        rendered=rendered,
        fallback_from=plan.name,
    )


def _pinned_provider_guidance(plan: ProviderPlan, exc: Exception) -> str:
    """Non-destructive failure guidance for a pinned provider (#357)."""
    return (
        f"provider '{plan.name}' is pinned by running sandboxes and its identity could not be "
        f"verified or adopted for this create: {exc} The existing provider was left untouched — "
        "nothing was deleted. Built-in provider identities (github, vertex-claude, "
        "anthropic-direct) cannot be renamed to a versioned fallback: either correct the "
        "configuration so the provider identity matches the pinned provider, or remove the "
        "sandboxes pinning it (each must be recreated), then retry. Providers whose live "
        "identity already matches can be recorded as trusted with 'sandboxctl setup "
        "--adopt-providers'."
    )


def setup_providers(
    config: SandboxctlConfig,
    policy_path: Path | None = None,
    gateway: str | None = None,
    profile: Profile | None = None,
    plans: list[ProviderPlan] | None = None,
) -> list[str]:
    """Register providers with OpenShell. Returns list of provider names to attach.

    ``gateway`` (005): the openshell gateway name to register providers on —
    providers are per-gateway objects, so creation must target the same
    gateway the sandbox will be created on (spec FR-005).

    ``profile`` (#240): custom providers outside the effective provider scope
    are not imported, registered, or attached. Credential scoping happens
    before registration so an out-of-scope provider with no keychain entry
    cannot abort creation; an in-scope provider still fails closed.

    ``plans`` lets the create path commit a set of profiles it already
    validated; otherwise the plan is computed here.

    #357: a provider pinned by pre-record sandboxes is never deleted. When
    its live identity matches the request it is adopted (verified and
    recorded) and reused in place; when it does not, a custom provider gets a
    new versioned identity for the new sandbox so the pinned original keeps
    serving the sandboxes that still depend on it.
    """
    if plans is None:
        plans = plan_providers(config, policy_path, profile=profile)
    else:
        # A caller-supplied plan must satisfy the same reserved/unique-name
        # rules before the first profile import or provider create. Validate
        # the same in-scope set the plan was built from: skipped providers do
        # not mutate shared profiles.
        _validate_provider_plan_names(plans, in_scope_custom_provider_gateway_names(config, profile))

    adoption = adoption_context(config, gateway)
    providers: list[str] = []
    for index, plan in enumerate(plans):
        if plan.skip_message:
            typer.echo(plan.skip_message)
            continue
        identity = _provider_plan_identity(plan)
        # Resolve the credential before any shared state changes. A missing
        # key must not leave a rewritten/imported global provider profile.
        credential: str | None = None
        if plan.credential_service is not None:
            credential = get_credential(plan.credential_service, plan.credential_account or "")
            if not credential:
                if plan.credential_required:
                    raise RuntimeError(_missing_credential_message(plan.name, plan.credential_service))
                typer.echo(f"  {plan.name}: no keychain entry, skipped")
                continue
        # A pinned provider is reused only when its recorded identity matches
        # the request. Verify before enabling settings, writing the profile, or
        # importing/updating it: a rejected endpoint change must leave the
        # running sandbox's gateway profile exactly as it was.
        try:
            reused = osh.verify_provider_reuse(plan.name, identity, gateway=gateway, adoption=adoption)
        except osh.ProviderPinnedError as exc:
            # The pinned provider was NOT deleted. Register a new versioned
            # identity for this sandbox when the plan allows it; built-ins
            # fail closed with guidance instead.
            fallback = _pinned_provider_fallback_plan(config, plan, identity)
            if fallback is None:
                raise SandboxError(_pinned_provider_guidance(plan, exc)) from exc
            plans[index] = fallback
            plan = fallback
            identity = _provider_plan_identity(plan)
            # The renamed plan must satisfy the same reserved/unique-name
            # rules as the original before any profile import or create.
            _validate_provider_plan_names(plans, in_scope_custom_provider_gateway_names(config, profile))
            typer.echo(
                f"  {fallback.fallback_from}: pinned by running sandboxes; using a new "
                f"versioned identity '{fallback.name}' instead (the pinned provider is untouched)"
            )
            reused = osh.verify_provider_reuse(plan.name, identity, gateway=gateway, adoption=adoption)
        if plan.enable_providers_v2:
            # OpenShell 0.1 requires the managed profile to exist before a
            # provider can be created from it.
            osh.settings_set("providers_v2_enabled", "true", gateway=gateway)
        if plan.yaml_path is not None and plan.rendered is not None and plan.profile_id is not None:
            _write_provider_yaml(plan.yaml_path, plan.rendered)
            osh.provider_profile_import(plan.yaml_path, plan.profile_id, gateway=gateway)
        if reused:
            # Verified (labelled, or adopted after live verification) reuse:
            # never delete/recreate the provider. Push the current secret
            # value under the still-valid reference so a rotation is applied
            # in place — the same guarantee the pinned-reuse path in
            # provider_create gives, without attempting a delete first.
            if plan.from_gcloud_adc:
                if identity is None or len(identity.credential_keys) != 1:
                    raise osh.SandboxError(
                        f"provider '{plan.name}' is pinned and its ADC credential reference could "
                        "not be determined, so the current gcloud refresh material cannot be rotated"
                    )
                osh.provider_refresh_adc(plan.name, identity.credential_keys[0], gateway=gateway)
            elif plan.credential_service is not None and plan.env_assignment:
                if credential is None:  # pragma: no cover - resolved above before any state change
                    raise RuntimeError(_missing_credential_message(plan.name, plan.credential_service))
                osh.provider_update_credential(plan.name, f"{plan.env_assignment}={credential}", gateway=gateway)
            providers.append(plan.name)
            continue
        if plan.from_gcloud_adc:
            osh.provider_create(plan.name, plan.create_type, from_gcloud_adc=True, gateway=gateway, identity=identity)
        elif plan.credential_service is not None:
            osh.provider_create(
                plan.name,
                plan.create_type,
                f"{plan.env_assignment}={credential}",
                gateway=gateway,
                identity=identity,
            )
        else:
            osh.provider_create(plan.name, plan.create_type, gateway=gateway, identity=identity)
        providers.append(plan.name)
    return providers


def _inject_custom_provider_secrets(
    name: str, config: SandboxctlConfig, profile: Profile | None = None
) -> dict[str, dict]:
    """Inject API keys for configured custom OpenAI-compatible providers (#178, #205).

    Agent-agnostic (#247): opencode consumes the keys through the provider
    blocks in the OPENCODE_CONFIG_CONTENT patch, pi through its staged
    models.json (``"apiKey":
    "${PI_<PROVIDER>_<BASE_ENV>_<provider-hash>_<endpoint-hash>_API_KEY}"``).
    Returns the opencode provider blocks keyed by provider id for the patch
    (empty when none are configured). Missing credentials fail closed — a
    configured-but-unprovisioned provider must not silently degrade (#205).

    Credential injection is scoped to the profile's provider allowlist
    (#240): when ``enabled_providers`` (profile or host) is non-empty, only
    providers on the list get their API key injected; ``disabled_providers``
    always wins. Provider *blocks* are still generated for every configured
    provider — visibility inside opencode is controlled by the runtime
    allowlist — but an out-of-scope provider's secret never reaches the
    sandbox. An empty allowlist keeps the pre-#240 behavior (inject all).
    """
    account_user = os.environ.get("USER", "sandboxctl")
    allowlist, disabled = _provider_credential_scope(config, profile)
    agent = profile.agent if profile is not None else None
    # Single source of truth for model lists (#231): when the host opencode
    # config (the same file staged into the sandbox) declares a provider's
    # models, that list — with its per-model metadata (limit, capabilities,
    # ...) — is injected verbatim; config.toml's models/context_windows are
    # only a fallback for providers the host config does not declare.
    host_models = host_provider_model_entries(load_host_opencode_config())
    opencode_providers: dict[str, dict] = {}
    for provider_id, provider in resolved_custom_providers(config.opencode).items():
        env_var = _provider_api_key_env(provider, agent)
        if _in_scope({provider_id}, allowlist, disabled):
            key = get_credential(provider.keychain_service, account_user)
            if not key:
                raise RuntimeError(_missing_credential_message(provider_id, provider.keychain_service))
            # The export name must match the generated models.json reference
            # exactly: pi uses the versioned name, opencode the configured one.
            _inject_env_secret(name, env_var, key)
            typer.echo(f"  {provider.display_name}: {env_var} configured")
        else:
            typer.echo(f"  {provider.display_name}: {env_var} skipped (provider not enabled for this profile)")
        declared = host_models.get(provider_id)
        if declared:
            # Host opencode config wins. Drift between the two declarations is
            # surfaced, not fatal — the injected list matches what the staged
            # host config already says.
            if provider.models and set(provider.models) != set(declared):
                typer.echo(
                    f"  Warning: custom provider '{provider_id}' declares different models in "
                    "config.toml and the host opencode config; the host opencode config wins"
                )
            models = declared
        else:
            # Fallback: config.toml models with explicit context limits where
            # configured. opencode's fallback for unknown models assumes 200k,
            # truncating large-context models (EnMaaS free tier is 1M).
            models = {
                model: (
                    {"limit": {"context": provider.context_windows[model]}} if model in provider.context_windows else {}
                )
                for model in provider.models
            }
        # apiKey uses opencode's {env:VAR} interpolation so the secret stays in
        # the env var and never lands in the injected config text.
        opencode_providers[provider_id] = {
            "npm": "@ai-sdk/openai-compatible",
            "name": provider.display_name,
            "options": {"baseURL": provider.base_url, "apiKey": f"{{env:{provider.api_key_env}}}"},
            "models": models,
        }
    return opencode_providers


def _register_codebase_memory_mcp(name: str, opencode_config: dict | None = None) -> None:
    """Register the codebase-memory MCP server when the image ships it (#123).

    Agent-agnostic (#247): /sandbox/.mcp.json is written for every sandbox —
    Claude Code reads it directly, and pi's pi-mcp-adapter also reads the
    standard .mcp.json — so the registration must not be gated on the coding
    agent. The opencode ``mcp`` patch entry, by contrast, is only merged when
    the caller passes the accumulated OPENCODE_CONFIG_CONTENT patch (the
    opencode paths in _refresh_opencode_configuration).
    """
    cbm_bin = "/usr/local/bin/codebase-memory-mcp"
    cbm_present = "present" in osh.sandbox_exec_pipe(name, f"test -x {cbm_bin} && echo present || echo missing")
    if not cbm_present:
        return
    if opencode_config is not None:
        # opencode: merge an mcp entry (verified against opencode's McpLocalConfig schema).
        opencode_config.setdefault("mcp", {})["codebase-memory"] = {
            "type": "local",
            "command": [cbm_bin],
            "enabled": True,
        }
    # Claude Code / pi (via pi-mcp-adapter): write /sandbox/.mcp.json with the
    # equivalent mcpServers entry.
    claude_mcp = json.dumps({"mcpServers": {"codebase-memory": {"command": cbm_bin}}})
    encoded_mcp = base64.b64encode(claude_mcp.encode()).decode()
    osh.sandbox_exec_pipe(
        name,
        f'echo {encoded_mcp} | base64 -d > /sandbox/.mcp.json; echo "codebase-memory MCP: registered"',
    )


def _inject_pi_openai_account_secrets(name: str, config: SandboxctlConfig, profile: Profile | None) -> None:
    """Inject the scoped OpenAI account key for pi's built-in ``openai``.

    pi discovers ``OPENAI_API_KEY`` for its built-in provider, but the pi
    launch path only injected custom-provider keys. When the first OpenAI
    account backs built-in ``openai`` and that provider is in the profile's
    credential scope, generated models.json includes an openai entry — so its
    credential is required. Missing credentials fail closed rather than
    leaving an entry pi cannot authenticate; there is no silent fallback to
    another provider.
    """
    enabled = _pi_enabled_custom_providers(config, profile)
    account = _pi_openai_account(config, profile, enabled)
    if account is None:
        return
    account_user = os.environ.get("USER", "sandboxctl")
    key = get_credential(_pi_openai_account_service(account), account_user)
    if not key:
        raise RuntimeError(_pi_missing_openai_credential_message(account))
    _inject_env_secret(name, "OPENAI_API_KEY", key)
    typer.echo(f"  OpenAI ({account}): OPENAI_API_KEY configured for pi")


def _refresh_opencode_configuration(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
    *,
    check_live_transition: bool = False,
) -> None:
    """Inject the sandbox's opencode credentials, providers, and config patch.

    Extracted from post_launch_setup so ``doctor --fix`` can re-push a
    regenerated OPENCODE_CONFIG_CONTENT into running sandboxes: the injection
    upserts, so model-list additions (e.g. a new free-tier model) propagate
    without recreating the sandbox.

    ``check_live_transition`` makes a re-push fail closed before any
    credential or config write when the live provider endpoint/identity (or
    credential-variable ownership) cannot be preserved. The create path
    leaves it off because there is no prior live config to compare against.
    """
    try:
        validate_openai_account_aliases(list(config.opencode.openai_accounts))
    except ValueError as exc:
        raise SandboxError(f"sandbox '{name}': {exc}. No credentials or config were written.") from exc
    _assert_opencode_openai_provider_id_collisions(name, config, profile)
    if check_live_transition and profile is not None:
        _assert_live_provider_env_ownership(name, config, profile, profile.agent)
        _assert_opencode_live_transition_safe(name, config, profile)
    # The profile [opencode.config] fragment is deep-merged after the generated
    # provider blocks, so validate the *merged* identity before any credential
    # is injected. A fragment that reassigns another provider's endpoint or
    # apiKey would otherwise send this provider's traffic/key to the wrong
    # owner while reporting success. Runs on create too: cross-provider
    # reassignment is never a valid configuration.
    _assert_opencode_merged_provider_ownership(name, config, profile)
    # OpenAI API keys for opencode (#129): stage named accounts from the host keychain
    # as OPENAI_API_KEY_<NAME> env vars (base64 to survive arbitrary key chars). The
    # first account also sets OPENAI_API_KEY (opencode's built-in openai default).
    # Each account also becomes a ready-to-use opencode provider (openai-<name>) so it
    # is selectable in opencode's model picker with zero manual config (see below).
    openai_accounts = list(config.opencode.openai_accounts)
    configured_models = getattr(config.opencode, "openai_models", {})
    if not isinstance(configured_models, dict):
        configured_models = {}
    # Named accounts follow the same source-of-truth rule as custom providers
    # (#231): a model list declared for the generated openai-<name> provider in
    # the host opencode config wins outright; config.toml's openai_models (or
    # the curated fallback) only applies when the host declares none.
    host_models = host_provider_model_entries(load_host_opencode_config())
    account_user = os.environ.get("USER", "sandboxctl")
    allowlist, disabled = _provider_credential_scope(config, profile)
    opencode_providers: dict[str, dict] = {}
    for index, account in enumerate(openai_accounts):
        _validate_repo_ref(account)  # reuse safe-name validation for the env var suffix
        env_suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
        # Credential scoping (#240): an account's key is only injected for the
        # provider ids the profile actually enables. Aliases are evaluated
        # individually: the first account serves both its generated
        # openai-<name> block and opencode's built-in openai provider, so
        # disabling one must not suppress the other. The provider block below
        # is still generated — visibility is the runtime allowlist's job — but
        # an out-of-scope account's secret never reaches the sandbox.
        provider_id = re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")
        account_ids = _openai_account_provider_ids(account, index)
        in_scope_ids = {pid for pid in account_ids if _in_scope({pid}, allowlist, disabled)}
        key = get_credential(f"sandboxctl-openai-{account}", account_user) if in_scope_ids else None
        if in_scope_ids and not key:
            typer.echo(f"  OpenAI ({account}): no keychain entry, skipped")
            continue
        if key:
            var_names: list[str] = []
            if provider_id in in_scope_ids:
                var_names.append(f"OPENAI_API_KEY_{env_suffix}")
            if index == 0 and "openai" in in_scope_ids:
                var_names.append("OPENAI_API_KEY")
            for var in var_names:
                _inject_env_secret(name, var, key)
                typer.echo(f"  OpenAI ({account}): {var} configured")
        else:
            typer.echo(f"  OpenAI ({account}): key skipped (provider not enabled for this profile)")
        # Model list precedence mirrors custom providers (#231): host config
        # wins, configured/curated lists are fallback only.
        declared = host_models.get(provider_id)
        if declared:
            configured = configured_models.get(account)
            if configured and set(configured) != set(declared):
                typer.echo(
                    f"  Warning: OpenAI account '{account}' declares different models in "
                    "config.toml and the host opencode config; the host opencode config wins"
                )
            models = declared
        else:
            models = {model: {} for model in configured_models.get(account, _OPENAI_CURATED_MODELS)}
        # Build a selectable provider block for this account (#129). apiKey uses
        # opencode's {env:VAR} interpolation so the secret stays in the env var.
        opencode_providers[provider_id] = {
            "npm": "@ai-sdk/openai",
            "name": f"OpenAI ({account})",
            "options": {"apiKey": f"{{env:OPENAI_API_KEY_{env_suffix}}}"},
            "models": models,
        }

    if config.opencode.go:
        # Go credentials are scoped like every other provider credential
        # (#240): enabling go = true is not enough when the profile's
        # allowlist excludes the opencode-go provider.
        if _in_scope({_OPENCODE_GO_PROVIDER_ID}, allowlist, disabled):
            go_key = get_credential("sandboxctl-opencode-go", account_user)
            if go_key:
                _inject_opencode_auth_content(name, {_OPENCODE_GO_PROVIDER_ID: {"type": "api", "key": go_key}})
                typer.echo("  OpenCode Go: configured")
            else:
                typer.echo("  OpenCode Go: no keychain entry, skipped")
        else:
            typer.echo("  OpenCode Go: key skipped (provider not enabled for this profile)")

    # Custom OpenAI-compatible providers (#178, #205): shared, agent-agnostic
    # API-key injection plus the opencode provider blocks for the patch below.
    opencode_providers.update(_inject_custom_provider_secrets(name, config, profile))

    # Accumulate all generated opencode config into a single patch so it is injected once
    # (OPENCODE_CONFIG_CONTENT holds one JSON value). Providers (#129) and the MCP server
    # registration below (#123) both contribute to it.
    provider_scope_config = _opencode_runtime_config(config, profile)
    opencode_config = copy.deepcopy(provider_scope_config)
    if opencode_providers:
        opencode_config["provider"] = opencode_providers

    # Profile-level raw opencode config ([opencode.config] in the profile
    # TOML): deep-merged into the patch so profiles can add agents, MCP
    # servers, provider model tweaks, etc. without sandboxctl hardcoding
    # them. Merged after the generated keys so a profile may refine them.
    profile_opencode_raw = profile.opencode.config if profile and profile.opencode else {}
    if profile_opencode_raw:
        _deep_merge_config(opencode_config, profile_opencode_raw)

    # A managed provider's endpoint/credential reference is sandboxctl-owned.
    # The validation above rejected a fragment that changes it; pin the merged
    # block to the declared identity as well so publication, injection, and
    # the recorded gateway attachment cannot diverge (a canonical-equal
    # override such as a trailing-slash variant is safe but normalized here).
    _enforce_opencode_managed_provider_identity(opencode_config, config)

    # Provider filters are reserved (#240): a raw fragment may not replace or
    # weaken the allowlist/denylist computed from the host + profile settings,
    # otherwise the runtime filters could disagree with the credential scope
    # and expose capabilities the profile meant to exclude. Re-assert them
    # after the fragment merge (closing the gap instead of trusting fragments).
    for key in _PROVIDER_SCOPE_KEYS:
        opencode_config.pop(key, None)
    opencode_config.update(provider_scope_config)

    # codebase-memory-mcp (#123): merge the opencode mcp entry into the patch
    # (and write /sandbox/.mcp.json) when the image ships the binary. The
    # registration is agent-agnostic — see _register_codebase_memory_mcp —
    # but the patch entry only applies to opencode sandboxes, so it is merged
    # here, on the opencode-only path (doctor --fix re-push included).
    _register_codebase_memory_mcp(name, opencode_config)

    # Inject the combined opencode config via OPENCODE_CONFIG_CONTENT — opencode merges
    # this JSON env var into the user's own config at load time, so providers and the MCP
    # server are available without editing opencode.jsonc (#123, #129).
    if opencode_config:
        _inject_opencode_config_content(name, opencode_config)


def _export_pi_offline(name: str) -> None:
    """Export PI_OFFLINE=1 and PI_TELEMETRY=0 in the sandbox shell profile (#247).

    pi's startup otherwise phones home (model catalogs, changelogs, extension
    updates, telemetry); the sandbox image owns pi and its packages, so
    updates happen only via the container lifecycle. PI_OFFLINE=1 is pi's
    documented offline switch (same as its --offline flag); PI_TELEMETRY=0
    disables telemetry explicitly. Both are also set inline on every `open`
    launch (see open_cmd) because the exec machinery may not source
    .bashrc.
    """
    upsert_bashrc_export(name, "PI_OFFLINE", "1")
    upsert_bashrc_export(name, "PI_TELEMETRY", "0")


def _parse_pi_json(raw: object) -> dict | None:
    """Parse JSON exec output into an object; None when absent or invalid."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _read_pi_settings_file(name: str, path: str) -> tuple[str, object]:
    """Read a JSON settings file from a sandbox, distinguishing exec failure from absence.

    Returns ``(status, payload)`` where status is one of:

    - ``"ok"`` — payload is the parsed JSON object.
    - ``"absent"`` — the file does not exist in the sandbox (payload None).
    - ``"invalid"`` — the file exists but is not a JSON object (payload is
      the raw stdout).
    - ``"exec-failed"`` — the sandbox exec itself failed (payload holds the
      failure details). The probe script exits 0 in every branch (it echoes
      ``_PI_ABSENT_SENTINEL`` for a missing file), so a raised exception or
      a non-zero exit code can only mean the exec infrastructure failed —
      never that the file is merely absent, which used to be
      indistinguishable from an exec failure by empty stdout.
    """
    script = f"if [ -f {path} ]; then cat {path}; else echo {_PI_ABSENT_SENTINEL}; fi"
    try:
        outcome = osh.sandbox_exec_pipe_result(name, script)
    except Exception as exc:  # noqa: BLE001 — any exec failure is reported, not image age
        return "exec-failed", str(exc)
    if outcome.exit_code != 0:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        message = f"exit {outcome.exit_code}"
        if details:
            message = f"{message}: {details[:200]}"
        return "exec-failed", message
    lines = [line.strip() for line in outcome.stdout.splitlines() if line.strip()]
    if lines and lines[-1] == _PI_ABSENT_SENTINEL:
        return "absent", None
    raw = outcome.stdout.strip()
    parsed = _parse_pi_json(raw)
    if parsed is None:
        return "invalid", raw
    return "ok", parsed


_OPENCODE_IDENTITY_PROBE_BODY = r"""
import json, os, re
raw = os.environ.get("OPENCODE_CONFIG_CONTENT")
if raw is None or not raw.strip():
    print(json.dumps({"status": "absent"}))
else:
    try:
        data = json.loads(raw)
    except Exception:
        data = None
    if not isinstance(data, dict):
        print(json.dumps({"status": "invalid"}))
    else:
        providers = data.get("provider")
        if not isinstance(providers, dict):
            providers = {}
        identity = {}
        for provider_id, entry in providers.items():
            if not isinstance(entry, dict):
                continue
            options = entry.get("options")
            if not isinstance(options, dict):
                options = {}
            base_url = options.get("baseURL")
            api_key = options.get("apiKey")
            env_var = None
            if isinstance(api_key, str):
                match = re.fullmatch(r"\{env:([A-Za-z_][A-Za-z0-9_]*)\}", api_key)
                if match is None:
                    match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", api_key)
                if match is not None:
                    env_var = match.group(1)
            if isinstance(base_url, str) or env_var is not None:
                identity[str(provider_id)] = {
                    "baseURL": base_url if isinstance(base_url, str) else None,
                    "env": env_var,
                }
        # The same patch carries the runtime provider scope that existed when it
        # was published. A pre-upgrade sandbox has no persisted attachment set,
        # but this scope is the only creation-time evidence available: a
        # provider excluded here was not attached even though its block (and
        # credential reference) was still declared. Always emit the object so
        # callers can distinguish "no filters" from an older probe.
        enabled = data.get("enabled_providers")
        disabled = data.get("disabled_providers")
        scope = {
            "enabled": enabled if isinstance(enabled, list) else None,
            "disabled": disabled if isinstance(disabled, list) else [],
        }
        print(json.dumps({"status": "ok", "providers": identity, "scope": scope}))
"""


def _read_opencode_provider_identity(
    name: str,
) -> tuple[
    str,
    dict[str, tuple[str | None, str | None]],
    tuple[set[str] | None, set[str]] | None,
]:
    """Read live OpenCode provider identity and runtime scope without secrets.

    Returns ``(status, providers, scope)`` where status is one of ``"ok"``,
    ``"absent"`` (no generated config), ``"invalid"`` (present but not a JSON
    object), or ``"exec-failed"``. ``providers`` maps provider id to
    ``(baseURL, api-key env var)``. ``scope`` is ``(allowlist, disabled)`` as
    published in the same config patch, or ``None`` when the live config
    predates scope recording and the scope is therefore unknown. Only the
    environment-variable *name* is read from an ``{env:VAR}``/``${VAR}``
    reference, never the key itself.
    """
    script = (
        f"# {_OPENCODE_IDENTITY_PROBE_MARKER}\n"
        "source /sandbox/.bashrc 2>/dev/null\n"
        "python3 - <<'PYEOF'\n" + _OPENCODE_IDENTITY_PROBE_BODY + "PYEOF\n"
    )
    try:
        outcome = osh.sandbox_exec_pipe_result(name, script)
    except Exception:  # noqa: BLE001 — reported as unknown identity, never as absent
        return "exec-failed", {}, None
    if outcome.exit_code != 0:
        return "exec-failed", {}, None
    lines = [line.strip() for line in outcome.stdout.splitlines() if line.strip()]
    if not lines:
        return "invalid", {}, None
    try:
        payload = json.loads(lines[-1])
    except (json.JSONDecodeError, TypeError):
        return "invalid", {}, None
    if not isinstance(payload, dict):
        return "invalid", {}, None
    status = payload.get("status")
    if status == "absent":
        return "absent", {}, None
    if status != "ok":
        return "invalid", {}, None
    raw_providers = payload.get("providers")
    if not isinstance(raw_providers, dict):
        return "invalid", {}, None
    identity: dict[str, tuple[str | None, str | None]] = {}
    for provider_id, entry in raw_providers.items():
        if not isinstance(entry, dict):
            continue
        base_url = entry.get("baseURL")
        env_var = entry.get("env")
        identity[str(provider_id)] = (
            base_url if isinstance(base_url, str) else None,
            env_var if isinstance(env_var, str) else None,
        )
    raw_scope = payload.get("scope")
    scope: tuple[set[str] | None, set[str]] | None = None
    if isinstance(raw_scope, dict):
        raw_enabled = raw_scope.get("enabled")
        raw_disabled = raw_scope.get("disabled")
        enabled = (
            {str(provider) for provider in raw_enabled if isinstance(provider, str)}
            if isinstance(raw_enabled, list)
            else None
        )
        if enabled is not None and not enabled:
            enabled = None
        disabled = (
            {str(provider) for provider in raw_disabled if isinstance(provider, str)}
            if isinstance(raw_disabled, list)
            else set()
        )
        scope = (enabled, disabled)
    return "ok", identity, scope


def _pi_generated_provider_ids(config: SandboxctlConfig, profile: Profile | None) -> set[str]:
    """Provider ids the generated pi models.json will declare."""
    enabled = _pi_enabled_custom_providers(config, profile)
    ids = set(enabled)
    if _pi_openai_account(config, profile, enabled) is not None:
        ids.add("openai")
    return ids


#: pi's persistent credential store (``FileAuthStorageBackend`` in
#: ``pi-coding-agent`` 1.7.0). A stored credential is keyed by provider id and
#: takes precedence over the provider's ``apiKey`` env reference.
_PI_AUTH_STORE_PATH = "/sandbox/.pi/agent/auth.json"


def _assert_pi_auth_store_safe(name: str, provider_ids: set[str]) -> None:
    """Fail closed when pi's stored credential would override generated auth.

    pi 1.7.0 resolves credentials in ``/sandbox/.pi/agent/auth.json`` before
    the provider's generated ``${<api_key_env>}`` reference; a stored entry
    owns the provider and the env var is never consulted. After an endpoint
    change (or a provider id reused for a different gateway) that precedence
    would send the stored key to the new endpoint even though models.json
    references ``${<ENV>}``. sandboxctl never writes this store, so it cannot
    prove ownership of an entry: refuse the push and tell the user to remove
    it. The credential value is never logged.
    """
    if not provider_ids:
        return
    status, payload = _read_pi_settings_file(name, _PI_AUTH_STORE_PATH)
    if status == "absent":
        return
    if status == "exec-failed":
        msg = (
            f"could not read pi's credential store ({_PI_AUTH_STORE_PATH}) in sandbox "
            f"'{name}' ({payload}); refusing to stage provider config that pi's stored "
            "credentials could override"
        )
        raise PiProviderError(msg, ["pi-auth-store"])
    if status == "invalid":
        msg = (
            f"pi's credential store ({_PI_AUTH_STORE_PATH}) in sandbox '{name}' is not a "
            "JSON object. Refusing to stage provider config until the store is fixed or "
            "removed (pi cannot read it either)"
        )
        raise PiProviderError(msg, ["pi-auth-store"])
    conflicts = sorted(provider_id for provider_id in provider_ids if provider_id in payload)
    if not conflicts:
        return
    ids = ", ".join(conflicts)
    msg = (
        f"pi's credential store ({_PI_AUTH_STORE_PATH}) already has a stored credential "
        f"for provider(s) {ids}. pi gives a stored credential precedence over the "
        "generated endpoint-versioned env reference, so the stored key would be used instead — "
        "and could be sent to a changed endpoint. No config was staged. Remove the "
        "stored entry inside the sandbox (`pi /logout <provider>` or delete that "
        "provider's object from /sandbox/.pi/agent/auth.json), then re-run; configure "
        "these providers through sandboxctl, not `pi /login`"
    )
    raise PiProviderError(msg, [f"pi-auth-{provider_id}" for provider_id in conflicts])


def _merge_pi_image_settings(
    name: str,
    settings_path: str = "/sandbox/.pi/agent/settings.json",
) -> None:
    """Merge the image's build-time pi settings into a staged settings.json (#247).

    The container image installs pi's npm packages at build time and records
    the declarations (packages, changelog bookkeeping) in
    /sandbox/.pi/agent/image-settings.json. Staging deliberately strips those
    image-owned keys from the host settings.json so host declarations never
    fight the image — without this merge pi would therefore run with zero
    packages. Reads image-settings.json and ``settings_path`` through the
    sandbox exec machinery, merges the image-owned keys into the staged
    settings, and writes the merged file back.

    ``settings_path`` defaults to the live file (the create path merges after
    the initial upload). Doctor's atomic re-push passes its private staging
    path so the merge happens *before* the two-file commit, never against the
    live file.

    A missing or unreadable image-settings.json is a loud warning, not a hard
    failure: sandboxes on older images keep working, but pi packages are
    unavailable there until the image is rebuilt. A failed sandbox exec, by
    contrast, is an operational error (the sandbox is unreachable or the exec
    machinery failed) and fails loud with a distinct message — it is not
    image age, and telling the user to rebuild the image would be wrong.
    """
    status, image_settings = _read_pi_settings_file(name, "/sandbox/.pi/agent/image-settings.json")
    if status == "exec-failed":
        msg = f"could not read /sandbox/.pi/agent/image-settings.json (sandbox exec failed: {image_settings})"
        raise SandboxError(msg)
    if status != "ok":
        # absent or present-but-invalid: older (or corrupt) image content.
        typer.echo(
            "  WARNING: /sandbox/.pi/agent/image-settings.json is missing or unreadable — "
            "pi packages are unavailable in this sandbox; rebuild the sandbox image to restore them"
        )
        return
    staged_status, staged_settings = _read_pi_settings_file(name, settings_path)
    if staged_status == "exec-failed":
        msg = f"could not read {settings_path} (sandbox exec failed: {staged_settings})"
        raise SandboxError(msg)
    if staged_status != "ok":
        typer.echo(f"  WARNING: could not read {settings_path} — image pi package declarations were not merged")
        return
    merged = False
    for key in _PI_SETTINGS_IMAGE_OWNED_KEYS:
        if key in image_settings:
            staged_settings[key] = image_settings[key]
            merged = True
    if not merged:
        # image-settings.json carries none of the image-owned keys — the
        # staged settings already are the desired end state.
        return
    encoded = base64.b64encode(json.dumps(staged_settings, indent=2).encode()).decode()
    outcome = osh.sandbox_exec_pipe_result(
        name,
        f"echo {encoded} | base64 -d > {settings_path} && echo merged",
    )
    if outcome.exit_code != 0 or "merged" not in outcome.stdout:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"pi image-settings merge failed (rc={outcome.exit_code})"
        if details:
            msg = f"{msg}: {details[:200]}"
        raise SandboxError(msg)


def _pi_provider_credential_refs(models_data: object) -> dict[str, tuple[object, object]]:
    """Map provider id -> (baseUrl, apiKey reference) from a models.json object."""
    if not isinstance(models_data, dict):
        return {}
    providers = models_data.get("providers")
    if not isinstance(providers, dict):
        return {}
    refs: dict[str, tuple[object, object]] = {}
    for provider_id, entry in providers.items():
        if isinstance(entry, dict):
            refs[provider_id] = (entry.get("baseUrl"), entry.get("apiKey"))
    return refs


def _assert_pi_credential_transition_safe(
    name: str,
    live_models: object,
    staged_models: object,
) -> None:
    """Refuse endpoint/provider-identity changes on a running sandbox.

    OpenShell attaches a provider (and its credential variable name) when a
    sandbox is created, and its egress rule is derived from the provider's
    endpoint at the same time. Neither is live-updatable: re-pushing config
    alone would leave the attached provider pointing at the old credential
    name (so injection disappears) or the old endpoint (so the gateway denies
    the new destination). Endpoint and provider-identity changes therefore
    require recreation, not a live rewrite.

    Same-endpoint key *rotation* remains safe: the provider id, endpoint, and
    credential reference are unchanged; only the secret value behind the
    existing variable changes. Anything else fails closed before any config
    is published.
    """
    live = _pi_provider_credential_refs(live_models)
    desired = _pi_provider_credential_refs(staged_models)

    removed = sorted(set(live) - set(desired))
    added = sorted(set(desired) - set(live))
    if removed or added:
        changes: list[str] = []
        if removed:
            changes.append(f"removed {', '.join(removed)}")
        if added:
            changes.append(f"added {', '.join(added)}")
        msg = (
            f"sandbox '{name}': pi provider identity changed on a running sandbox "
            f"({'; '.join(changes)}). The gateway's attached providers and egress rules "
            "were created with the sandbox and cannot be changed live. No config was written. "
            "Recreate the sandbox so the new provider set is registered and attached, then "
            "re-run."
        )
        raise PiProviderError(msg, [f"pi-transition-{provider_id}" for provider_id in sorted({*removed, *added})])

    for provider_id in sorted(live):
        live_url, live_ref = live[provider_id]
        new_url, new_ref = desired[provider_id]
        if live_url != new_url:
            msg = (
                f"sandbox '{name}': pi provider '{provider_id}' changes endpoint "
                f"({live_url!r} -> {new_url!r}) on a running sandbox. The gateway provider's "
                "egress rule still targets the old endpoint and its credential variable name "
                "belongs to the old identity, so a live push would leave requests denied while "
                "reporting success. No config was written. Recreate the sandbox so the "
                "provider, egress rule, and endpoint-versioned credential are created together."
            )
            raise PiProviderError(msg, [f"pi-transition-{provider_id}"])
        if live_ref != new_ref:
            msg = (
                f"sandbox '{name}': pi provider '{provider_id}' changes credential reference "
                f"({live_ref!r} -> {new_ref!r}) on a running sandbox. The gateway provider was "
                "attached with the previous credential name, so a live push would stop "
                "injecting the key. Same-endpoint key rotation keeps the reference and is "
                "still supported; changing the provider identity requires recreation. No "
                "config was written. Recreate the sandbox, then re-run."
            )
            raise PiProviderError(msg, [f"pi-transition-{provider_id}"])


def _assert_pi_live_transition_safe(name: str, staged_models: object) -> None:
    """Compare a running sandbox's live pi config with the staged replacement.

    A live file that cannot be read is not evidence of safety. An exec
    failure, a missing file, or unparseable JSON means the attached provider
    identity is *unknown*: the gateway may still be using an endpoint or
    credential the staged config no longer matches. Fail closed and require
    recreation instead of publishing a change and reporting success.
    """
    live_status, live_models = _read_pi_settings_file(name, "/sandbox/.pi/agent/models.json")
    if live_status == "exec-failed":
        msg = f"could not read /sandbox/.pi/agent/models.json (sandbox exec failed: {live_models})"
        raise SandboxError(msg)
    if live_status != "ok":
        msg = (
            f"sandbox '{name}': the live pi provider identity is unknown "
            f"(/sandbox/.pi/agent/models.json is {live_status}). The gateway's attached "
            "providers and egress rules cannot be verified, so a live re-push could report "
            "success while requests still use a stale endpoint. No config was written. "
            "Recreate the sandbox, then re-run."
        )
        raise PiProviderError(msg, ["pi-transition-unknown"])
    _assert_pi_credential_transition_safe(name, live_models, staged_models)


def _opencode_managed_provider_identities(
    config: SandboxctlConfig,
) -> dict[str, tuple[str | None, str | None]]:
    """Provider id -> (baseURL, api-key env var) that sandboxctl owns.

    Covers every custom-provider block generated for the sandbox and the
    OpenAI account blocks injected from the host credential store (including
    the built-in ``openai`` alias backed by the first account). These
    identities drive gateway registration, secret injection, and the
    attachment record, so a profile fragment may not change them.
    """
    managed: dict[str, tuple[str | None, str | None]] = {
        provider_id: (provider.base_url, provider.api_key_env)
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
    }
    accounts = getattr(config.opencode, "openai_accounts", None)
    if isinstance(accounts, list):
        for index, account in enumerate(accounts):
            if not isinstance(account, str):
                continue
            provider_id = re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")
            env_suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
            managed.setdefault(provider_id, (None, f"OPENAI_API_KEY_{env_suffix}"))
            if index == 0:
                # The first account also backs OpenCode's built-in provider.
                managed.setdefault("openai", (None, "OPENAI_API_KEY"))
    return managed


def _planned_opencode_provider_identity(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, tuple[str | None, str | None]]:
    """Provider id -> (base URL, api-key env var) the next push will publish.

    Custom providers are emitted for every configured id (the profile scope
    only controls secret injection/visibility), so this is the *declared*
    identity set, not the gateway-attached set.

    A managed provider's endpoint and credential reference are sandboxctl-owned:
    ``_assert_opencode_merged_provider_ownership`` rejects a fragment that
    changes them and the merged block is pinned to the declared identity.
    Non-managed provider blocks a fragment adds are mirrored here. Endpoint-
    bearing built-in/account providers are not gateway-attached and are
    intentionally excluded from the returned set.
    """
    managed = _opencode_managed_provider_identities(config)
    planned: dict[str, tuple[str | None, str | None]] = {
        provider_id: (provider.base_url, provider.api_key_env)
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
    }
    fragment = profile.opencode.config if profile is not None and profile.opencode else {}
    fragment_providers = fragment.get("provider") if isinstance(fragment, dict) else None
    if not isinstance(fragment_providers, dict):
        return planned
    for raw_provider_id, entry in fragment_providers.items():
        provider_id = str(raw_provider_id)
        if provider_id in managed:
            # Identity is validation-locked and pinned after the deep merge;
            # never let an override influence the attachment comparison.
            continue
        if not isinstance(entry, dict):
            continue
        options = entry.get("options")
        if not isinstance(options, dict):
            continue
        base_url, env_var = planned.get(provider_id, (None, None))
        if "baseURL" in options:
            base_url = options["baseURL"] if isinstance(options["baseURL"], str) else None
        if "apiKey" in options:
            env_var = _opencode_env_from_api_key(options["apiKey"])
        if base_url is not None or env_var is not None:
            planned[provider_id] = (base_url, env_var)
    return planned


def _assert_opencode_merged_provider_ownership(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
) -> None:
    """Refuse any profile override of a managed provider's identity.

    A ``[opencode.config]`` fragment is deep-merged after the generated provider
    blocks, so it can rewrite ``options.baseURL`` and ``options.apiKey``. Those
    two fields *are* the provider identity owned by sandboxctl: registration,
    credential injection, and the recorded gateway attachment all use the
    declared values. A fragment may still add model metadata/limits or other
    non-identity settings, but an endpoint or credential-reference change is
    rejected before provisioning/injection. Even a same-provider move would
    leave registration/attachment pointing at the old endpoint, and borrowing
    another provider's (or an OpenAI account's) credential or a trailing-slash
    variant of its endpoint would bypass ownership separation entirely.
    """
    managed = _opencode_managed_provider_identities(config)
    if not managed:
        return
    fragment = profile.opencode.config if profile is not None and profile.opencode else {}
    if not isinstance(fragment, dict):
        return
    fragment_providers = fragment.get("provider")
    if fragment_providers is None:
        return
    if not isinstance(fragment_providers, dict):
        msg = (
            f"sandbox '{name}': the profile [opencode.config] 'provider' override must be a table. "
            "No credentials or config were written. Remove the malformed provider override, then "
            "retry."
        )
        raise SandboxError(msg)

    # Managed endpoint/credential owners, canonicalized so a trailing-slash
    # variant cannot hide a cross-owner reference from a *new* provider block.
    endpoint_owners: dict[str, set[str]] = {}
    ref_owners: dict[str, set[str]] = {}
    for provider_id, (base_url, env_var) in managed.items():
        if base_url is not None:
            endpoint_owners.setdefault(_canonical_opencode_endpoint(base_url) or "", set()).add(provider_id)
        if env_var is not None:
            ref_owners.setdefault(env_var, set()).add(provider_id)

    for raw_provider_id, entry in fragment_providers.items():
        provider_id = str(raw_provider_id)
        if not isinstance(entry, dict):
            if provider_id in managed:
                msg = (
                    f"sandbox '{name}': the profile [opencode.config] override for managed OpenCode "
                    f"provider '{provider_id}' must be a table. No credentials or config were written. "
                    "Remove the override; recreate the sandbox if the provider identity must change."
                )
                raise SandboxError(msg)
            continue
        options = entry.get("options")
        if options is None:
            continue
        if not isinstance(options, dict):
            if provider_id in managed:
                msg = (
                    f"sandbox '{name}': the profile [opencode.config] override for managed OpenCode "
                    f"provider '{provider_id}' must expose 'options' as a table. No credentials or "
                    "config were written. Remove the override; recreate the sandbox if the provider "
                    "identity must change."
                )
                raise SandboxError(msg)
            continue
        if provider_id in managed:
            declared_url, declared_ref = managed[provider_id]
            if "baseURL" in options:
                value = options["baseURL"]
                if (
                    declared_url is None
                    or not isinstance(value, str)
                    or _canonical_opencode_endpoint(value) != _canonical_opencode_endpoint(declared_url)
                ):
                    msg = (
                        f"sandbox '{name}': the profile [opencode.config] override changes the "
                        f"baseURL/endpoint of managed OpenCode provider '{provider_id}' "
                        f"({declared_url!r} -> {value!r}). sandboxctl owns that provider's identity, "
                        "and gateway registration/attachment use the declared endpoint. No credentials "
                        "or config were written. Remove the baseURL override; recreate the sandbox if "
                        "the endpoint must change."
                    )
                    raise SandboxError(msg)
            if "apiKey" in options:
                value = options["apiKey"]
                env_var = _opencode_env_from_api_key(value)
                if declared_ref is None or env_var != declared_ref:
                    shown = f"{{env:{env_var}}}" if env_var is not None else "<non-reference value>"
                    msg = (
                        f"sandbox '{name}': the profile [opencode.config] override changes the "
                        f"apiKey/credential reference of managed OpenCode provider '{provider_id}' "
                        f"({declared_ref!r} -> {shown}). sandboxctl owns that provider's identity, so "
                        "an override cannot borrow another provider's or account's credential. No "
                        "credentials or config were written. Remove the apiKey override; recreate the "
                        "sandbox if the credential reference must change."
                    )
                    raise SandboxError(msg)
            continue

        # A fragment may add a new provider, but it may not alias a managed
        # provider's endpoint or credential: that would reuse the managed
        # gateway attachment/egress rule or send a managed key elsewhere.
        if "baseURL" in options and isinstance(options["baseURL"], str):
            canonical = _canonical_opencode_endpoint(options["baseURL"]) or ""
            owners = endpoint_owners.get(canonical, set()) - {provider_id}
            if owners:
                msg = (
                    f"sandbox '{name}': the profile [opencode.config] provider '{provider_id}' uses "
                    f"the endpoint of managed provider(s) {', '.join(sorted(owners))!r}. A new "
                    "provider block may not alias a sandboxctl-managed endpoint. No credentials or "
                    "config were written. Remove the override; recreate the sandbox if the provider "
                    "identity must change."
                )
                raise SandboxError(msg)
        if "apiKey" in options:
            env_var = _opencode_env_from_api_key(options["apiKey"])
            if env_var is not None:
                owners = ref_owners.get(env_var, set()) - {provider_id}
                if owners:
                    msg = (
                        f"sandbox '{name}': the profile [opencode.config] provider '{provider_id}' "
                        f"uses the credential reference of managed provider(s) "
                        f"{', '.join(sorted(owners))!r}. A new provider block may not borrow a "
                        "sandboxctl-managed credential. No credentials or config were written. "
                        "Remove the override; recreate the sandbox if the provider identity must "
                        "change."
                    )
                    raise SandboxError(msg)


def _enforce_opencode_managed_provider_identity(
    opencode_config: dict,
    config: SandboxctlConfig,
) -> None:
    """Pin managed provider blocks to the identity sandboxctl registered.

    Runs after the profile fragment merge so a canonical-equal override (for
    example a redundant trailing slash) cannot leave the published block
    textually different from the endpoint recorded for the gateway
    attachment. Non-identity settings remain whatever the fragment declared.
    """
    providers = opencode_config.get("provider")
    if not isinstance(providers, dict):
        return
    for provider_id, (base_url, env_var) in _opencode_managed_provider_identities(config).items():
        entry = providers.get(provider_id)
        if not isinstance(entry, dict):
            continue
        options = entry.get("options")
        if not isinstance(options, dict):
            continue
        if base_url is None:
            options.pop("baseURL", None)
        else:
            options["baseURL"] = base_url
        if env_var is None:
            options.pop("apiKey", None)
        else:
            options["apiKey"] = f"{{env:{env_var}}}"


def _planned_opencode_attachment_identity(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, tuple[str | None, str | None]]:
    """Provider id -> (base URL, api-key env var) a recreate would attach now.

    OpenShell only registers and attaches custom providers that are inside the
    profile's effective credential scope. The OpenCode patch still declares a
    block for every configured provider (visibility is the runtime allowlist's
    job), so an absent live block or a declared-but-disabled provider proves
    nothing about the gateway attachment. This set is what create persists and
    what a live re-push must compare against.

    Values are the *declared* managed identity. A profile
    ``[opencode.config]`` fragment cannot change a managed provider's endpoint
    or credential reference (``_assert_opencode_merged_provider_ownership``),
    and the published block is pinned to the declared values, so registration,
    injection, and this attachment record all agree. (A pre-fix fragment that
    retargeted a provider is rejected before it can be recorded.)
    """
    allowlist, disabled = _provider_credential_scope(config, profile)
    declared_ids = set(resolved_custom_providers(config.opencode))
    return {
        provider_id: identity
        for provider_id, identity in _planned_opencode_provider_identity(config, profile).items()
        if provider_id in declared_ids and _in_scope({provider_id}, allowlist, disabled)
    }


def _assert_opencode_provider_transition_safe(
    name: str,
    attached: dict[str, tuple[str | None, str | None]],
    desired: dict[str, tuple[str | None, str | None]],
) -> None:
    """Refuse endpoint/provider-identity changes on a running OpenCode sandbox.

    OpenShell attaches custom providers and derives their egress rules at
    creation time, exactly as for pi. Re-pushing OPENCODE_CONFIG_CONTENT with
    a new provider id, endpoint, or credential variable would report success
    while the gateway still targets the old endpoint/credential. Only
    same-endpoint key rotation (identical identity, new secret value) is a
    live operation.
    """
    attached_endpoints = {provider_id: entry for provider_id, entry in attached.items() if entry[0] is not None}
    desired_endpoints = {provider_id: entry for provider_id, entry in desired.items() if entry[0] is not None}

    removed = sorted(set(attached_endpoints) - set(desired_endpoints))
    added = sorted(set(desired_endpoints) - set(attached_endpoints))
    if removed or added:
        changes: list[str] = []
        if removed:
            changes.append(f"removed {', '.join(removed)}")
        if added:
            changes.append(f"added {', '.join(added)}")
        msg = (
            f"sandbox '{name}': OpenCode provider identity changed on a running sandbox "
            f"({'; '.join(changes)}). The gateway's attached providers and egress rules "
            "were created with the sandbox and cannot be changed live. No config was written. "
            "Recreate the sandbox so the new provider set is registered and attached, then "
            "re-run."
        )
        raise SandboxError(msg)

    for provider_id in sorted(attached_endpoints):
        attached_url, attached_ref = attached_endpoints[provider_id]
        new_url, new_ref = desired_endpoints[provider_id]
        if _canonical_opencode_endpoint(attached_url) != _canonical_opencode_endpoint(new_url):
            msg = (
                f"sandbox '{name}': OpenCode provider '{provider_id}' changes endpoint "
                f"({attached_url!r} -> {new_url!r}) on a running sandbox. The gateway provider's "
                "egress rule still targets the old endpoint, so a live push would leave "
                "requests denied while reporting success. No config was written. Recreate the "
                "sandbox so the provider and egress rule are created with the new endpoint."
            )
            raise SandboxError(msg)
        if attached_ref != new_ref:
            msg = (
                f"sandbox '{name}': OpenCode provider '{provider_id}' changes credential "
                f"reference ({attached_ref!r} -> {new_ref!r}) on a running sandbox. The gateway "
                "provider was attached with the previous credential name, so a live push "
                "would stop injecting the key. Same-endpoint key rotation keeps the reference "
                "and is still supported; changing the provider identity requires recreation. "
                "No config was written. Recreate the sandbox, then re-run."
            )
            raise SandboxError(msg)


def _assert_opencode_no_unproven_removal(
    name: str,
    desired: dict[str, tuple[str | None, str | None]],
    *,
    reason: str,
) -> None:
    """Refuse a live push that would remove a potentially attached provider.

    Without a trusted attachment record, a removal cannot be proven safe: the
    gateway attachment and its egress rule (and the provider's credential
    export) were created with the sandbox and are not rewritten by a config
    re-push. Comparing the live declared blocks against the next *attached*
    set is only a *removal signal*, never attachment evidence — the previous
    section already refuses any potential addition. A live block that is
    absent from the next attached set means the re-push would drop its
    endpoint reference (or disable it via scope) while the gateway attachment
    could remain, leaving a stale config/export behind. That requires
    recreation.

    The comparison must use the desired attached set, not every declared
    provider block: a provider stays declared in the generated patch even
    when a scope change disables it, so comparing against declarations would
    let disabling the last custom provider pass while its gateway attachment
    and egress rule remain active.
    """
    desired_endpoints = {provider_id for provider_id, (base_url, _env) in desired.items() if base_url is not None}
    status, live, _scope = _read_opencode_provider_identity(name)
    if status == "absent":
        # No generated config exists, so there is no live provider block to
        # remove (and nothing the gateway could have attached through it).
        return
    if status != "ok":
        msg = (
            f"sandbox '{name}': {reason}, so the gateway's attached providers cannot be verified. "
            "The live OpenCode config could not be read, so sandboxctl cannot rule out that this "
            "push removes an endpoint-bearing provider whose gateway attachment/egress rule would "
            "remain. No config was written. Recreate the sandbox, then re-run."
        )
        raise SandboxError(msg)

    live_endpoints = {provider_id for provider_id, (base_url, _env) in live.items() if base_url is not None}
    removed = sorted(live_endpoints - desired_endpoints)
    if not removed:
        return

    msg = (
        f"sandbox '{name}': {reason}, and the live config declares endpoint-bearing provider(s) "
        f"{', '.join(removed)} that this push would remove or disable. Without a trusted "
        "attachment record, sandboxctl cannot prove those providers were never attached to the "
        "gateway; removing them live would leave the gateway attachment/egress rule (and its "
        "credential export) behind. No config was written. Recreate the sandbox, then re-run."
    )
    raise SandboxError(msg)


def _assert_opencode_live_transition_safe(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
) -> None:
    """Compare the recorded gateway attachments with the next desired set.

    The persisted creation-time attachment set is authoritative: a provider
    enabled after create has no gateway attachment/egress rule even though the
    OpenCode patch declares its block, so enabling it live must not pass.

    Declared provider blocks, the live runtime scope, and the live config are
    *not* attachment evidence. They are mutable and a pre-upgrade ``doctor
    --fix`` may have rewritten them without the gateway attaching anything, so
    they cannot prove which providers the gateway actually registered.

    Without a trusted record there is no baseline to compare against. Any
    desired gateway-attached provider is therefore treated as a potential
    addition and requires recreation. A push that publishes no
    endpoint-bearing custom provider still needs no attachment, but it may
    only proceed when it removes no previously live endpoint-bearing
    provider from the desired attached set: a removal cannot be proven safe
    without the record, and would leave the gateway attachment, egress rule,
    and credential export behind.
    """
    desired = _planned_opencode_attachment_identity(config, profile)
    needs_attachment = any(identity[0] is not None for identity in desired.values())
    try:
        attachments = lookup_opencode_provider_attachments(config, name)
    except ProviderAttachmentStateError as exc:
        if not needs_attachment:
            _assert_opencode_no_unproven_removal(
                name,
                desired,
                reason=f"the OpenCode provider attachment state is unknown ({exc})",
            )
            return
        msg = (
            f"sandbox '{name}': the OpenCode provider attachment state is unknown ({exc}). "
            "The gateway's attached providers cannot be verified, so a live re-push could "
            "report success while requests still use a stale endpoint. No config was written. "
            "Recreate the sandbox, then re-run."
        )
        raise SandboxError(msg) from exc

    if attachments is not None:
        _assert_opencode_provider_transition_safe(name, attachments, desired)
        return

    if not needs_attachment:
        _assert_opencode_no_unproven_removal(
            name,
            desired,
            reason="no trusted creation-time OpenCode provider attachment record exists",
        )
        return

    msg = (
        f"sandbox '{name}': no trusted creation-time OpenCode provider attachment record "
        "exists, so the gateway's attached providers cannot be verified. Declared provider "
        "blocks and the live provider scope are not attachment evidence: a live re-push could "
        "enable a provider that has no gateway attachment or egress rule. No config was "
        "written. Recreate the sandbox, then re-run."
    )
    raise SandboxError(msg)


def _live_provider_env_owners(
    name: str,
    agent: str | None,
) -> tuple[str, dict[str, tuple[str, str | None]]]:
    """Map a live credential env var to the provider/endpoint that currently owns it.

    The live agent config is the only authoritative ownership record: the
    managed-export registry proves sandboxctl wrote a variable, not which
    endpoint it authenticates. ``("ok", {})`` with no entries is a valid
    ownership answer; ``"absent"`` means there is no live agent config to
    compare against (a first push), while ``"invalid"``/``"exec-failed"``
    means ownership is unknown and callers must fail closed.
    """
    if agent == "pi":
        status, models = _read_pi_settings_file(name, "/sandbox/.pi/agent/models.json")
        if status == "absent":
            return "absent", {}
        if status != "ok":
            return status, {}
        owners: dict[str, tuple[str, str | None]] = {}
        for provider_id, (base_url, ref) in _pi_provider_credential_refs(models).items():
            env_var = _api_key_env_from_ref(ref)
            if env_var is None:
                continue
            if env_var in owners:
                return "invalid", {}
            owners[env_var] = (provider_id, base_url if isinstance(base_url, str) else None)
        return "ok", owners

    status, identity, _scope = _read_opencode_provider_identity(name)
    if status == "absent":
        return "absent", {}
    if status != "ok":
        return status, {}
    owners = {}
    for provider_id, (base_url, env_var) in identity.items():
        if env_var is None:
            continue
        if env_var in owners:
            return "invalid", {}
        owners[env_var] = (provider_id, base_url)
    return "ok", owners


def _api_key_env_from_ref(ref: object) -> str | None:
    """Extract the env var name from a ``${VAR}`` pi apiKey reference."""
    if not isinstance(ref, str):
        return None
    match = _PI_ENV_API_KEY_RE.fullmatch(ref)
    if match is None:
        return None
    return match.group(1) or match.group(2)


def _assert_live_provider_env_ownership(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
    agent: str | None,
) -> None:
    """Refuse reusing a live credential variable for a different provider.

    Replacing a removed provider while reusing its env name is unsafe: the
    new key would be injected before the config push. If the push fails, the
    still-live old config references that variable and can send the new key
    to the old endpoint. Compare against live ownership *before* injection
    and allow only the same provider id and endpoint (key rotation).
    """
    planned = resolved_custom_providers(config.opencode)
    if not planned:
        return
    allowlist, disabled = _provider_credential_scope(config, profile)
    status, owners = _live_provider_env_owners(name, agent)
    if status == "absent":
        return
    if status != "ok":
        msg = (
            f"sandbox '{name}': live provider credential ownership is unknown ({status}). "
            "Refusing to inject a provider key that the still-live agent config might use. "
            "No credentials were changed. Recreate the sandbox, then re-run."
        )
        raise SandboxError(msg)
    for provider_id, provider in sorted(planned.items()):
        if not _in_scope({provider_id}, allowlist, disabled):
            continue
        env_var = _provider_api_key_env(provider, agent)
        owner = owners.get(env_var)
        if owner is None:
            continue
        owner_id, owner_url = owner
        if owner_id == provider_id and _canonical_opencode_endpoint(owner_url) == _canonical_opencode_endpoint(
            provider.base_url
        ):
            continue
        if owner_id == provider_id:
            msg = (
                f"sandbox '{name}': OpenCode provider '{provider_id}' changes endpoint "
                f"({owner_url!r} -> {provider.base_url!r}) on a running sandbox. The gateway "
                "provider's egress rule still targets the old endpoint, so a live push would "
                "leave requests denied while reporting success. No config was written. "
                "Recreate the sandbox so the provider and egress rule are created with the new "
                "endpoint."
            )
            raise SandboxError(msg)
        msg = (
            f"sandbox '{name}': credential variable {env_var} is owned by live provider "
            f"{owner_id!r} ({owner_url!r}), but the new configuration would assign it to "
            f"{provider_id!r} ({provider.base_url!r}). Injecting the new key first could hand "
            "it to the old endpoint if the config push fails. No credentials were changed. "
            "Recreate the sandbox (or give the new provider a different api_key_env), then "
            "re-run."
        )
        raise SandboxError(msg)


def _pi_atomic_commit_script(base: str, stage: str, filenames: list[str]) -> str:
    """Shell script that commits staged pi files with all-or-nothing rollback.

    Extracted so tests can execute the exact script against a temporary
    directory. ``base`` is the live agent dir and ``stage`` the private upload
    dir; both are shell-quoted.
    """
    file_args = " ".join(shlex.quote(filename) for filename in filenames)
    return f"""set -u
# sandboxctl-pi-atomic-commit
base={shlex.quote(base)}
stage={shlex.quote(stage)}
backup="$stage/.backup"
journal="$stage/.journal"
mkdir -p "$backup" || {{ echo "pre-commit: could not create backup dir" >&2; exit 1; }}
rollback() {{
  failed=0
  if [ -f "$journal" ]; then
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      if [ -e "$backup/$f" ]; then
        cp -p "$backup/$f" "$base/$f" || {{ failed=1; continue; }}
        cmp -s "$backup/$f" "$base/$f" || failed=1
        rm -f "$backup/$f" || failed=1
      else
        rm -f "$base/$f" || failed=1
        [ ! -e "$base/$f" ] || failed=1
      fi
    done < "$journal"
  fi
  rm -rf "$stage" || failed=1
  if [ "$failed" -ne 0 ]; then
    echo "rollback failed: $1" >&2
    exit 2
  fi
  echo "rolled back: $1" >&2
  exit 1
}}
commit_file() {{
  f="$1"
  [ -e "$stage/$f" ] || return 0
  if [ -e "$base/$f" ]; then
    cp -p "$base/$f" "$backup/$f" || rollback "backup $f"
  fi
  # Journal the intent before the move. If the move or the journal write
  # fails, rollback already knows this file may have been touched.
  printf '%s\\n' "$f" >> "$journal" || rollback "record $f"
  mv -f "$stage/$f" "$base/$f" || rollback "commit $f"
}}
: > "$journal" || rollback "record commit journal"
for f in {file_args}; do commit_file "$f"; done
rm -rf "$stage" || true
echo committed
"""


def _commit_pi_staged_config(name: str, remote_stage: str, filenames: list[str]) -> None:
    """Commit staged pi files into the live agent dir with all-or-nothing rollback.

    Both models.json and settings.json must move together: uploading models
    before settings used to leave a half-updated agent dir when the second
    upload failed, while the error claimed the live config was untouched. The
    files are uploaded to a private staging directory first; this script backs
    up each live file, moves every staged file into place, and restores every
    committed file (and removes any newly created one) if a later move fails.
    """
    script = _pi_atomic_commit_script("/sandbox/.pi/agent", remote_stage, filenames)
    try:
        outcome = osh.sandbox_exec_pipe_result(name, script)
    except Exception as exc:  # noqa: BLE001 — the commit may already have run
        # A transport failure is not evidence of rollback: the remote script
        # may have committed before the response was lost. Report unknown.
        msg = (
            "pi config commit transport failed; the commit may have completed. "
            "Inspect /sandbox/.pi/agent before relying on either the previous or new "
            f"credential references ({exc})"
        )
        raise PiConfigCommitError(msg, outcome="unknown") from exc
    if outcome.exit_code == 0 and "committed" in outcome.stdout:
        return
    details = outcome.stderr.strip() or outcome.stdout.strip()
    if "rolled back:" in outcome.stderr or "pre-commit:" in outcome.stderr:
        # The script verified every touched file was restored, or failed
        # before any file was moved. Either way the live config is unchanged.
        outcome_text = (
            "the commit script verified that every touched file was restored (or failed "
            "before moving any file); the live agent config is its previous contents"
        )
        result = PiConfigCommitError(
            f"pi config commit failed (rc={outcome.exit_code}); {outcome_text}"
            + (f": {details[:200]}" if details else ""),
            outcome="rolled-back",
        )
    elif "committed" in outcome.stdout:
        # The script reported the commit, then failed (a later step or a
        # truncated/lost response). The files are live; never call this a
        # pre-commit failure.
        outcome_text = (
            "the commit script reported the files committed before the failure; the live agent "
            "config already uses the new config"
        )
        result = PiConfigCommitError(
            f"pi config commit failed after commit (rc={outcome.exit_code}); {outcome_text}"
            + (f": {details[:200]}" if details else ""),
            outcome="committed",
        )
    else:
        outcome_text = (
            "rollback was not verified and no commit confirmation was received; inspect "
            "/sandbox/.pi/agent before relying on either the previous or new credential references"
        )
        result = PiConfigCommitError(
            f"pi config commit outcome is unknown (rc={outcome.exit_code}); {outcome_text}"
            + (f": {details[:200]}" if details else ""),
            outcome="unknown",
        )
    raise result


def push_pi_configuration(
    name: str,
    config: SandboxctlConfig,
    profile: Profile | None = None,
    pi_version: str | None = None,
) -> None:
    """Re-push staged pi config into a running sandbox (doctor --fix, #247).

    Mirrors the opencode OPENCODE_CONFIG_CONTENT re-push: re-runs the host →
    /sandbox/.pi/agent staging over the live filesystem so config edits (new
    models, changed defaults) reach running pi sandboxes without recreation,
    re-merges the image's package declarations into the freshly staged
    settings.json, re-asserts PI_OFFLINE/PI_TELEMETRY, and re-registers
    /sandbox/.mcp.json (no opencode config — pi reads it through
    pi-mcp-adapter), matching the opencode path's MCP re-push.

    Uploads are staged in a private directory and models.json/settings.json
    (plus optional files) are committed atomically with rollback, so a
    mid-push failure never leaves the live agent directory half-updated. Any
    live->staged endpoint or provider-identity change is refused before an
    upload starts: the gateway attached that provider and its egress rule at
    creation time, so only same-endpoint key rotation is a live operation.
    A missing or unreadable live models.json means the identity is unknown
    and is refused the same way rather than reported as a successful push.

    ``profile`` scopes the staged providers. Doctor refuses to call this at
    all when the profile cannot be resolved; the optional argument keeps the
    lower-level helper usable while still refusing literal provider keys when
    no scope is supplied (see ``_sanitize_pi_models_scope``).
    """
    with tempfile.TemporaryDirectory() as stage_root:
        stage_dir = Path(stage_root) / "sandbox"
        stage_dir.mkdir()
        stage_pi_config(stage_dir, config, profile, pi_version)
        staged_dir = stage_dir / ".pi" / "agent"
        staged_models = json.loads((staged_dir / "models.json").read_text())
        _assert_pi_auth_store_safe(name, set(staged_models.get("providers", {})))
        _assert_pi_live_transition_safe(name, staged_models)

        osh.sandbox_exec_pipe(name, "mkdir -p /sandbox/.pi/agent")
        remote_stage = f"/sandbox/.pi/agent/.sandboxctl-stage-{uuid.uuid4().hex[:12]}"
        osh.sandbox_exec_pipe(name, f"rm -rf {shlex.quote(remote_stage)}; mkdir -p {shlex.quote(remote_stage)}")
        try:
            names: list[str] = []
            for item in sorted(staged_dir.iterdir()):
                osh.sandbox_upload(name, item, f"{remote_stage}/{item.name}")
                names.append(item.name)
            # Merge the image's package declarations into the *staged* settings
            # so the live file is only ever the pre-merge or fully-merged copy.
            _merge_pi_image_settings(name, settings_path=f"{remote_stage}/settings.json")
            _commit_pi_staged_config(name, remote_stage, names)
        except Exception:
            # Best effort: never leave a private credential-bearing staging
            # directory behind after a failed push.
            try:
                osh.sandbox_exec_pipe(name, f"rm -rf {shlex.quote(remote_stage)}")
            except Exception as cleanup_exc:  # noqa: BLE001 — preserve the original failure
                logger.warning("could not remove pi staging directory after a failed push: %s", cleanup_exc)
            raise
    try:
        _export_pi_offline(name)
        # doctor --fix parity with the opencode path (#123): re-register the
        # agent-agnostic /sandbox/.mcp.json so pi sandboxes get the codebase-
        # memory MCP re-push too. No opencode config is passed — the opencode
        # mcp patch entry only applies to opencode sandboxes.
        _register_codebase_memory_mcp(name)
    except Exception as exc:  # noqa: BLE001 — the config files are already live
        msg = (
            f"pi config was committed, but a post-commit step failed ({exc}); the live pair already uses the new config"
        )
        raise PiConfigCommitError(msg, outcome="committed") from exc


def post_launch_setup(
    name: str,
    profile: Profile,
    config: SandboxctlConfig,
) -> None:
    # Refuse a pi credential-store conflict before any staged config or
    # credential is applied. The staged models.json is already uploaded with
    # the create payload; if pi has its own stored credential for one of the
    # generated provider ids, pi would use it instead of the injected
    # ${<api_key_env>} reference (possibly sending it to a changed endpoint).
    if profile.agent == "pi":
        _assert_pi_auth_store_safe(name, _pi_generated_provider_ids(config, profile))

    typer.echo("Placing uploaded files...")
    osh.sandbox_exec_pipe(
        name,
        "SRC=$(ls -d /sandbox/sandbox 2>/dev/null); "
        'if [ -d "$SRC" ]; then cp -r "$SRC/." /sandbox/ && rm -rf "$SRC" '
        '&& echo "done"; else echo "no staging dir found"; fi',
    )

    # 004 FR-002: the old form ("... 2>/dev/null; echo ok") masked the chmod
    # result — a wrong-permission SSH key is a security-relevant silent
    # failure. Probe form keeps this callable unchanged for every caller
    # that mocks sandbox_exec_pipe, while surfacing the failure loudly.
    chmod_result = osh.sandbox_exec_pipe(
        name, "chmod 600 /sandbox/.ssh/id_ed25519 2>/dev/null && echo ok || echo failed"
    )
    if "failed" in chmod_result:
        typer.echo("  WARNING: could not chmod 600 the sandbox SSH key; SSH may fail")

    from sandboxctl.context import restore_claude_context

    if restore_claude_context(name, config):
        typer.echo("  Claude context: restored from backup")

    # Preserve public roots, then append OpenShell CAs when the runtime provides
    # them. OpenShell 0.1 no longer mounts /etc/openshell-tls in all images.
    # Public roots are sourced from the per-cert stores (/etc/ssl/certs/*.pem
    # and /usr/share/ca-certificates/mozilla/*.crt) as well as the merged
    # ca-certificates.crt, and the supervisor material includes both
    # ca-bundle.crt and ca.crt, exactly matching the doctor freshness probe
    # (sandboxctl.doctor._CA_BUNDLE_PROBE_SCRIPT) and the --fix rebuild
    # (doctor.build_and_inject_ca_bundle): the probe requires every parseable
    # certificate in /etc/ssl/certs/*.pem to verify against the bundle, so a
    # creation-time bundle drawn from ca-certificates.crt alone would flag
    # false drift (probe exit 6) on a freshly created sandbox whose store
    # holds entries the merged file lacks (e.g. ssl-cert-snakeoil.pem), and a
    # creation-time composition missing ca-bundle.crt would silently drop
    # platform CAs the --fix rebuild includes (#375 review).
    #
    # Failure contract (#384): the composition honors failures like its
    # hardened counterpart build_and_inject_ca_bundle — the truncate is
    # guarded, the rebuilt bundle must contain complete PEM certificate
    # material (a BEGIN/END CERTIFICATE pair, so a truncated or corrupt
    # PEM block cannot pass) before any success is reported, and a
    # failure surfaces as a visible WARNING instead of a green success
    # line. Genuinely absent optional sources (the supervisor CA
    # material) stay tolerated but are logged. Failure detection runs
    # through osh.sandbox_exec_pipe_result and the script's exit codes
    # (mirroring build_and_inject_ca_bundle's 3/4/5/6): the stdout-only
    # sandbox_exec_pipe silently discards exit codes and stderr — exactly
    # the silent-failure class openshell.py documents the result helper
    # as existing for (004 FR-002).
    compose_result = osh.sandbox_exec_pipe_result(
        name,
        ": > /sandbox/.ca-bundle.pem || exit 3; "
        "cat /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/*.pem "
        "/usr/share/ca-certificates/mozilla/*.crt "
        ">> /sandbox/.ca-bundle.pem 2>/dev/null || true; "
        "[ -r /run/openshell-supervisor-ca/material/ca.crt ] || "
        "[ -r /run/openshell-supervisor-ca/material/ca-bundle.crt ] || "
        "echo 'note: no OpenShell supervisor CA material present in the sandbox'; "
        "cat /run/openshell-supervisor-ca/material/ca.crt "
        "/run/openshell-supervisor-ca/material/ca-bundle.crt "
        "/etc/openshell-tls/ca-bundle.pem /etc/openshell-tls/openshell-ca.pem "
        ">> /sandbox/.ca-bundle.pem 2>/dev/null || true; "
        "grep -q -- '-----BEGIN CERTIFICATE-----' /sandbox/.ca-bundle.pem "
        "&& grep -q -- '-----END CERTIFICATE-----' /sandbox/.ca-bundle.pem "
        "|| exit 4",
    )
    ca_setup_failed = compose_result.exit_code != 0
    # Append custom CAs from config
    ca_sources: list[Path] = []
    if config.ca_bundle and config.ca_bundle.exists():
        ca_sources.append(config.ca_bundle)
    ca_sources.extend(p for p in config.ca_paths if p.exists())
    if ca_sources:
        combined = "\n".join(p.read_text() for p in ca_sources)
        encoded_ca = base64.b64encode(combined.encode()).decode()
        append_result = osh.sandbox_exec_pipe_result(
            name,
            f"echo {encoded_ca} | base64 -d >> /sandbox/.ca-bundle.pem || exit 5; "
            f'echo "CA bundle: +{len(ca_sources)} custom CA(s)"',
        )
        ca_setup_failed = ca_setup_failed or append_result.exit_code != 0
    env_result = osh.sandbox_exec_pipe_result(
        name,
        "grep -q GIT_SSL_CAINFO /sandbox/.bashrc 2>/dev/null || "
        'echo "export GIT_SSL_CAINFO=/sandbox/.ca-bundle.pem\n'
        "export SSL_CERT_FILE=/sandbox/.ca-bundle.pem\n"
        "export CURL_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
        "export REQUESTS_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
        'export GH_SSL_CAINFO=/sandbox/.ca-bundle.pem" >> /sandbox/.bashrc '
        "|| exit 6",
    )
    ca_setup_failed = ca_setup_failed or env_result.exit_code != 0
    if ca_setup_failed:
        typer.echo(
            f"  WARNING: CA bundle setup inside {name} failed or was incomplete "
            "(bundle not built or empty, custom CAs unappended, or env vars unwritable); "
            f"TLS egress may fail verification — run `sandboxctl doctor {name} --fix` to re-sync"
        )
    else:
        typer.echo("  CA bundle: system + OpenShell CAs")
    for line in compose_result.stdout.splitlines():
        if line.startswith("note: "):
            typer.echo(f"  CA bundle: {line.removeprefix('note: ')}")

    if config.vertex_project_id:
        vertex_region = config.vertex_region
        vertex_project_id = config.vertex_project_id
        osh.sandbox_exec_pipe(
            name,
            "grep -q CLAUDE_CODE_USE_VERTEX /sandbox/.bashrc 2>/dev/null || "
            'echo "export CLAUDE_CODE_USE_VERTEX=1\n'
            f"export CLOUD_ML_REGION={vertex_region}\n"
            f"export ANTHROPIC_VERTEX_PROJECT_ID={vertex_project_id}\n"
            # OpenCode reads GOOGLE_VERTEX_PROJECT / GOOGLE_VERTEX_LOCATION to
            # auto-detect the google-vertex-anthropic provider — no config file needed.
            f"export GOOGLE_VERTEX_PROJECT={vertex_project_id}\n"
            f'export GOOGLE_VERTEX_LOCATION={vertex_region}"'
            " >> /sandbox/.bashrc; "
            'echo "Vertex AI env: configured"',
        )

    # Coding-agent-specific configuration (#247). opencode (default): the YOLO
    # permission export plus the generated credentials/config patch. pi: its
    # config was staged at create time (stage_pi_config) and it runs offline —
    # only the endpoint-versioned custom-provider API keys are injected here,
    # plus the merge of the image's package declarations into the staged
    # settings.json. Claude Code staging above stays unconditional for both
    # agents.
    if profile.agent == "pi":
        # Detect the image's actual pi release and re-validate before any
        # credential is injected: a custom image may ship a pi version whose
        # OpenAI catalog differs from the pinned default.
        _validate_pi_version_for_sandbox(name, config, profile)
        _inject_custom_provider_secrets(name, config, profile)
        _inject_pi_openai_account_secrets(name, config, profile)
        _export_pi_offline(name)
        # F1/#247: staging strips the image-owned keys from the host
        # settings.json; the image's own declarations live in
        # image-settings.json and must be merged back or pi runs with zero
        # packages.
        _merge_pi_image_settings(name)
    else:
        # OpenCode autonomous ("YOLO") mode (#128): auto-approve all tool actions inside
        # the isolated sandbox. opencode reads OPENCODE_PERMISSION as JSON; "*" applies to
        # every tool. Mirrors Claude Code's staged defaultMode=bypassPermissions.
        osh.sandbox_exec_pipe(
            name,
            "grep -q OPENCODE_PERMISSION /sandbox/.bashrc 2>/dev/null || "
            'echo "export OPENCODE_PERMISSION=\'{\\"*\\":\\"allow\\"}\'" >> /sandbox/.bashrc; '
            'echo "OpenCode YOLO: configured"',
        )

        # OpenCode provider/model configuration: credentials, provider blocks,
        # and the OPENCODE_CONFIG_CONTENT patch. Extracted so doctor --fix can
        # re-push a regenerated patch into running sandboxes.
        _refresh_opencode_configuration(name, config, profile)

    # codebase-memory MCP (#123): agent-agnostic registration — the
    # /sandbox/.mcp.json write serves Claude Code (which reads it directly)
    # and pi (pi-mcp-adapter reads the standard .mcp.json) alike. opencode
    # sandboxes registered above through _refresh_opencode_configuration,
    # which also merges the mcp patch entry into OPENCODE_CONFIG_CONTENT;
    # this unconditional call is idempotent for them.
    _register_codebase_memory_mcp(name)

    # Deprecated (#198): [ssh] blocks are ignored. The ProxyCommand they
    # generated targeted a CONNECT proxy that no longer exists on
    # OpenShell >= 0.1.7; see SSH_DEPRECATION_MESSAGE for the migration.
    if profile.ssh:
        typer.echo(f"Warning: {SSH_DEPRECATION_MESSAGE}", err=True)

    osh.sandbox_exec_pipe(
        name,
        'gh auth setup-git 2>/dev/null && echo "GitHub git: configured"',
    )

    # Git identity injection (#80) — inject from [identity] config when set
    if config.git_user_name:
        osh.sandbox_exec_pipe(
            name,
            f'git config --global user.name "{config.git_user_name}" && '
            f'git config --global user.email "{config.git_user_email}" && '
            "git config --global gpg.format ssh && "
            "git config --global commit.gpgsign true && "
            "git config --global user.signingkey /sandbox/.ssh/id_ed25519 && "
            'echo "Git identity: configured"',
        )

    gitlab_token = get_credential(config.keychain_gitlab, os.environ.get("USER", "sandboxctl"))
    if gitlab_token:
        # Upsert (rather than append-if-missing) so rotated tokens propagate on
        # create/re-attach; the helper also keeps the plaintext out of .bashrc.
        upsert_bashrc_export(name, "GITLAB_TOKEN", gitlab_token)
        osh.sandbox_exec_pipe(name, 'echo "GitLab token: configured"')
        gitlab_servers = list(profile.credentials.gitlab_servers)
        if not gitlab_servers:
            gitlab_servers = [s for s in profile.repos if s != "github"]
        for server in gitlab_servers:
            _validate_repo_ref(server)
            osh.sandbox_exec_pipe(
                name,
                f"git config --global credential.https://{server}.helper "
                '\'!f() { echo "username=oauth2"; echo "password=$GITLAB_TOKEN"; }; f\' && '
                f'echo "  GitLab git ({server}): configured"',
            )

    # MLflow tracking server integration (MLFLOW-05: validate-then-start +
    # fail-closed URI injection). opencode-only (#194): MLflow tracing is
    # wired through env vars the opencode agent reads; pi has no MLflow
    # integration, so a pi profile with mlflow = true gets a notice and
    # nothing is injected.
    if profile.mlflow and profile.agent == "pi":
        typer.echo("MLflow tracking requires opencode; skipping for pi agent")
    elif profile.mlflow:
        if config.mlflow.managed:
            # Managed mode: health-check localhost, (re)start if down, fail if still down
            tracking_uri_check = f"http://localhost:{config.mlflow.port}"
            if not mlflow_cmd.check_mlflow_health(tracking_uri_check):
                typer.echo("MLflow tracking server is down, attempting to start...")
                mlflow_cmd.start_mlflow_container(config.mlflow.data_dir, config.mlflow.port)
                # Poll with backoff — the container takes a few seconds to bind and serve
                # its port after start, so an immediate re-check races the server (#122).
                if not mlflow_cmd.wait_for_mlflow_health(tracking_uri_check):
                    msg = (
                        f"MLflow tracking server is not responding at {tracking_uri_check} "
                        "after start attempt. Create aborted (fail-closed)."
                    )
                    raise RuntimeError(msg)
            # Inject host-gateway hostname (not localhost, not 10.200.0.1 — that address only
            # forwards the supervisor's own proxy port, not arbitrary ports; see #138).
            # host.openshell.internal is the gvproxy host-gateway hostname, genuinely routable
            # from inside the sandbox to the macOS host (resolves to 192.168.127.254).
            injected_uri = f"http://host.openshell.internal:{config.mlflow.port}"
        else:
            # External mode (D-12): health-check user URI, fail if unreachable, inject user URI
            if not mlflow_cmd.check_mlflow_health(config.mlflow.tracking_uri):
                msg = f"External MLflow server ({config.mlflow.tracking_uri}) is not reachable. Create aborted."
                raise RuntimeError(msg)
            injected_uri = config.mlflow.tracking_uri

        # Upsert injection (D-08): a changed managed port or external URI
        # must propagate on re-create, matching the GITLAB_TOKEN semantics
        # of credentials.upsert_bashrc_export.
        upsert_bashrc_export(name, "MLFLOW_TRACKING_URI", injected_uri)
        osh.sandbox_exec_pipe(name, 'echo "MLflow tracking: configured"')

    # Stage gcloud ADC for Vertex AI
    adc_path = Path.home() / ".config" / "gcloud" / "application_default_credentials.json"
    if adc_path.exists():
        osh.sandbox_exec_pipe(name, "mkdir -p /sandbox/.config/gcloud")
        osh.sandbox_upload(name, adc_path, "/sandbox/.config/gcloud/application_default_credentials.json")
        typer.echo("  gcloud ADC: staged")

    # Stage GWS credentials
    gws_client_secret = Path.home() / ".config" / "gws" / "client_secret.json"
    if shutil.which("gws") and gws_client_secret.exists():
        osh.sandbox_exec_pipe(name, "mkdir -p /sandbox/.config/gws")
        osh.sandbox_upload(name, gws_client_secret, "/sandbox/.config/gws/client_secret.json")
        try:
            export_result = subprocess.run(
                ["gws", "auth", "export", "--unmasked"],
                capture_output=True,
                text=True,
                check=True,
            )
            if export_result.stdout.strip():
                with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
                    f.write(export_result.stdout)
                    creds_tmp = Path(f.name)
                try:
                    osh.sandbox_upload(name, creds_tmp, "/sandbox/.config/gws/credentials.json")
                finally:
                    creds_tmp.unlink(missing_ok=True)
                typer.echo("  GWS credentials: staged (live export)")
            else:
                typer.echo("  GWS credentials: client_secret only (export empty)")
        except (subprocess.CalledProcessError, FileNotFoundError):
            typer.echo("  GWS credentials: client_secret only (auth export failed)")
        osh.sandbox_exec_pipe(
            name,
            "grep -q GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND /sandbox/.bashrc 2>/dev/null || "
            'echo "export GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND=file" >> /sandbox/.bashrc; '
            'echo "  GWS keyring backend: configured"',
        )

    # Stage MCP OAuth credentials
    mcp_servers = list(profile.credentials.mcp.servers)
    if mcp_servers:
        from sandboxctl.mcp_credentials import stage_mcp_credentials

        staged = stage_mcp_credentials(name, mcp_servers)
        if staged:
            typer.echo(f"  MCP OAuth: staged ({', '.join(staged)})")
        else:
            typer.echo("  MCP OAuth: no credentials found in host keychain")

    # GSD runtime — opt-in via profile.gsd.enabled (#111)
    if profile.gsd.enabled:
        gsd_check = osh.sandbox_exec_pipe(name, "test -d /sandbox/.claude/gsd-core && echo 'present' || echo 'missing'")
        if "present" in gsd_check:
            typer.echo("  GSD runtime: present")
        else:
            typer.echo("  GSD runtime: installing...")
            osh.sandbox_exec_pipe(
                name,
                "npx -y @opengsd/gsd-core@latest --claude --global 2>&1 | tail -1",
            )

        if profile.gsd.model_profile:
            defaults = json.dumps({"model_profile": profile.gsd.model_profile})
            osh.sandbox_exec_pipe(
                name,
                f"mkdir -p /sandbox/.gsd && printf '%s' '{defaults}' > /sandbox/.gsd/defaults.json && "
                f'echo "GSD model profile: {profile.gsd.model_profile}"',
            )


def clone_repos(name: str, profile: Profile) -> list[str]:
    if not profile.repos:
        return []

    typer.echo("\nCloning repos...")
    osh.sandbox_exec_pipe(name, "mkdir -p /sandbox/workspace")

    repo_names: list[str] = []
    for server, repos in profile.repos.items():
        for repo in repos:
            repo_name = repo.rsplit("/", 1)[-1]
            repo_names.append(repo_name)
            typer.echo(f"  [{server}] {repo}...")

            if server == "github":
                osh.sandbox_exec(
                    name,
                    ["gh", "repo", "clone", repo, f"/sandbox/workspace/{repo_name}"],
                )
            else:
                _validate_repo_ref(server)
                _validate_repo_ref(repo)
                osh.sandbox_exec_pipe(
                    name,
                    "source /sandbox/.bashrc && "
                    "GIT_SSL_CAINFO=/sandbox/.ca-bundle.pem "
                    f'git clone "https://{server}/{repo}.git" '
                    f'"/sandbox/workspace/{repo_name}" 2>&1',
                )
    return repo_names


def generate_workspace(
    name: str,
    sandbox_name: str,
    profile: Profile,
    repo_names: list[str],
) -> None:
    if not repo_names:
        return

    workspace_path = f"/sandbox/workspace/{sandbox_name}.code-workspace"
    typer.echo(f"\nGenerating workspace: {workspace_path}")
    folders = [{"name": n, "path": n} for n in repo_names]
    settings: dict[str, object] = {}
    if profile.workspace.theme:
        settings["workbench.colorTheme"] = profile.workspace.theme
    if profile.workspace.zoom != -1:
        settings["window.zoomLevel"] = profile.workspace.zoom

    # Remote-SSH settings for reconnection (VSCODE-05)
    settings["remote.SSH.connectTimeout"] = 120
    settings["remote.SSH.useLocalServer"] = False

    # Extension recommendations: full declared list (remote + local per D-06)
    extensions = {"recommendations": list(profile.extensions.extensions_list)}

    workspace = json.dumps({"folders": folders, "settings": settings, "extensions": extensions})
    encoded_ws = base64.b64encode(workspace.encode()).decode()
    osh.sandbox_exec_pipe(
        name,
        f"echo {encoded_ws} | base64 -d > {workspace_path}",
    )
    typer.echo(f"  Workspace: {len(repo_names)} folders")


def _association_failure_recovery(
    name: str,
    config: SandboxctlConfig,
    *,
    profile_name: str,
    gateway: str | None,
    gateway_key: str | None = None,
    gateway_recorded: bool = False,
    previous_gateway_key: str | None = None,
) -> str:
    """Recover from a post-create association write failure.

    The sandbox was created by this call, so deleting it is safe and
    idempotent. ``gateway`` is the *actual* gateway used for creation and is
    passed explicitly with association resolution disabled: a stale same-name
    association may point at another gateway, and re-resolving the name here
    would delete the wrong sandbox.

    If deletion also fails, return an actionable message that identifies the
    orphaned sandbox and how to restore *both* associations (profile and
    gateway) rather than leaving the user with a silently misrouted sandbox.
    """
    try:
        osh.sandbox_delete(name, gateway=gateway, resolve_association=False)
        # Deletion is asynchronous on some backends, and the CLI delete path
        # can exit 0 even when the gateway rejects the request. Wait until the
        # name is gone before claiming the sandbox was cleaned up; a failed
        # probe that is not a confirmed not-found raises instead.
        osh.sandbox_wait_deleted(name, gateway=gateway, resolve_association=False)
    except Exception as exc:  # noqa: BLE001 — report, never mask the write error
        sync_command = f"sandboxctl policy sync {name} --profile {profile_name}"
        resolved_gateway_key = gateway_key
        if resolved_gateway_key is None and gateway is not None:
            from sandboxctl.gateways import gateway_key_for_name

            resolved_gateway_key = gateway_key_for_name(config, gateway)
        if resolved_gateway_key:
            sync_command += f" --gateway {resolved_gateway_key}"
            guidance = f"restore its profile and gateway associations with '{sync_command}'"
        else:
            # The sandbox was created on the CLI's active gateway, which is not
            # necessarily a configured key. Recommending `--gateway <name>`
            # here would record an association that later resolution rejects,
            # so spell out the active-gateway reset instead: dropping the stale
            # entry restores the "no association = active gateway" default.
            active = f"the active gateway '{gateway}'" if gateway else "the CLI's active gateway"
            store = associations.path(config)
            guidance = (
                f"remove any stale 'gateway' entry for '{name}' from {store} so it "
                f"follows {active}, and only then restore its profile association "
                f"with '{sync_command}'. Reset the gateway first: running "
                f"'policy sync' while the stale entry is still present resolves "
                f"that gateway and reloads the policy of its same-named sandbox"
            )
        return (
            f"automatic cleanup failed ({exc}); sandbox '{name}' still exists. "
            f"Repair the association store, then {guidance}, "
            f"or delete and re-create it with 'sandboxctl create --profile {profile_name} --name {name}'"
        )
    # Only touch the gateway association when this create actually wrote one.
    # A create on the active gateway has no gateway key, and a failed gateway
    # write left the store untouched; deleting the association in either case
    # would corrupt a same-name sandbox on another gateway.
    if gateway_recorded:
        try:
            if previous_gateway_key and previous_gateway_key != gateway_key:
                from sandboxctl.gateways import record_gateway_association

                record_gateway_association(config, name, previous_gateway_key)
            else:
                from sandboxctl.gateways import remove_gateway_association

                remove_gateway_association(config, name)
        except Exception:  # noqa: BLE001, S110 — stale entry cleanup is best-effort
            pass
    return (
        f"sandbox '{name}' was deleted to avoid leaving it unassociated; "
        f"re-create it with 'sandboxctl create --profile {profile_name} --name {name}' "
        "after repairing the association store"
    )


def preflight_ssh_alias(name: str, profile_name: str, *, retry_command: str | None = None) -> None:
    """Fail before provisioning when the local SSH alias is ambiguous.

    ``update_local_ssh_config`` runs after the sandbox exists and raises
    :class:`~sandboxctl.openshell.SshAliasAmbiguityError` for a legacy unmarked
    block it cannot attribute. Without this preflight the sandbox was created
    and associated, then create aborted before setup and repository cloning —
    leaving a partially configured sandbox that conflicted on retry. The
    check is read-only and uses the same classifier as ``open``/health.
    """
    ambiguity = osh.ssh_alias_ambiguity(name)
    if ambiguity is None:
        return
    retry = retry_command or f"sandboxctl create --profile {profile_name} --name {name}"
    raise SandboxError(
        f"SSH alias for sandbox '{name}' is ambiguous: {ambiguity}. "
        "Resolve the conflicting Host block in ~/.config/openshell/ssh_config: "
        "if the block belongs to a live sandbox, run 'sandboxctl doctor <that-sandbox> --fix'; "
        "otherwise inspect the block and remove it if stale, or add a "
        "'# sandboxctl-managed-sandbox: <name>' ownership marker manually. "
        f"Then retry '{retry}'."
    )


def preflight_providers(
    profile: Profile,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    retry_command: str | None = None,
) -> None:
    """Fail before a restart destroys the sandbox if providers cannot be set up.

    ``restart`` deletes the sandbox and re-creates it from the profile; a
    provider failure during the re-create (a pinned provider that cannot be
    adopted and has no versioned fallback, or a missing required credential)
    would leave no replacement. This preflight mirrors the create path's
    provider reconciliation decision without mutating anything: plans are
    rendered in memory, credentials resolved read-only, and each existing
    gateway provider verified live. Only outcomes that would abort the
    re-create are fatal — an unattached mismatched provider is legitimately
    replaced at create, and a pinned custom provider takes the versioned
    fallback, so neither fails here.

    ``gateway`` is the resolved openshell gateway name (as ``create_sandbox``
    resolves it); ``None`` means the CLI-active gateway.
    """
    retry = retry_command or f"sandboxctl create --profile {profile.name}"
    plans = plan_providers(config, profile=profile)
    adoption = adoption_context(config, gateway)
    for plan in plans:
        if plan.skip_message:
            continue
        if plan.credential_service is not None:
            credential = get_credential(plan.credential_service, plan.credential_account or "")
            if not credential:
                if plan.credential_required:
                    raise SandboxError(
                        f"restart would fail after deleting the sandbox: "
                        f"{_missing_credential_message(plan.name, plan.credential_service)} "
                        f"(retry after fixing it, or with '{retry}')"
                    )
                continue
        identity = _provider_plan_identity(plan)
        if identity is None:
            continue
        try:
            existing = osh.provider_read(plan.name, gateway=gateway)
        except osh.SandboxError as exc:
            raise SandboxError(
                f"restart would fail after deleting the sandbox: the gateway providers could not "
                f"be read ({exc}). Retry, or use '{retry}' after the gateway is reachable."
            ) from exc
        if existing is None:
            continue  # created fresh at re-create time
        verified, _problems = osh.verify_provider_identity(plan.name, identity, gateway=gateway, adoption=adoption)
        if verified:
            continue
        # Not verifiable: fatal only when the provider is pinned (the gateway
        # refuses deletion) AND no versioned fallback exists (built-ins).
        try:
            attached = osh.provider_attached_sandboxes(plan.name, gateway=gateway)
        except osh.SandboxError as exc:
            raise SandboxError(
                f"restart would fail after deleting the sandbox: provider attachment could not "
                f"be checked for '{plan.name}' ({exc}). Retry, or use '{retry}'."
            ) from exc
        if not attached:
            continue  # create replaces the unpinned provider as before
        if _pinned_provider_fallback_plan(config, plan, identity) is not None:
            continue  # create registers the versioned fallback
        raise SandboxError(
            f"restart would fail after deleting the sandbox: provider '{plan.name}' is pinned by "
            f"running sandboxes ({', '.join(attached)}) and its identity could not be verified or "
            "adopted for this profile. The sandbox was NOT deleted. Record a matching provider "
            "with 'sandboxctl setup --adopt-providers', correct the provider configuration, or "
            f"remove the sandboxes pinning it — then retry. Or recreate directly with '{retry}' "
            "once resolved."
        )


def create_sandbox(
    profile: Profile,
    config: SandboxctlConfig,
    sandbox_name: str | None = None,
    ephemeral: bool = False,
    open_editor: bool = True,
) -> str:
    name = sandbox_name or profile.name

    # Fail closed before any provisioning: a damaged association store would
    # otherwise let create provision a sandbox it can never associate, leaving
    # a partially created, unassociated sandbox behind.
    associations.load(config)

    # OpenAI account names are normalized into provider ids and credential
    # variable names. Distinct names (``work-us``/``work_us``) can collapse
    # onto the same alias and silently overwrite each other, so reject that
    # before any provider registration or secret injection.
    try:
        validate_openai_account_aliases(list(config.opencode.openai_accounts))
    except ValueError as exc:
        raise SandboxError(f"sandbox '{name}': {exc}. No credentials or config were written.") from exc
    if profile.agent != "pi":
        # Account aliases and custom provider ids share OpenCode's provider
        # namespace only; pi keeps them as distinct providers, so a pi-only
        # config must not be rejected for a name that is unambiguous there.
        # The check is scoped to this profile: a custom provider that is not
        # enabled for the sandbox is not injected and cannot shadow an alias.
        _assert_opencode_openai_provider_id_collisions(name, config, profile)

    # Likewise fail before provisioning when a legacy unmarked SSH block makes
    # the alias ambiguous: the post-create SSH update would raise only after
    # the sandbox exists, skipping setup and repo cloning.
    preflight_ssh_alias(name, profile.name)

    from sandboxctl import gateways

    # Remember any existing gateway association for this name so a failed
    # create can restore it instead of deleting another sandbox's routing.
    previous_gateway_key = gateways.lookup_gateway_association(config, name)

    # Validate the effective provider scope before any provisioning side
    # effects (#240): a profile whose allowlist is disjoint from the host's
    # cannot be honored, and must fail before provider registration or
    # sandbox creation instead of leaving a partially provisioned sandbox.
    _provider_credential_scope(config, profile)

    # A custom provider's api_key_env must never alias a sandboxctl-managed
    # credential (GITLAB_TOKEN, GITHUB_TOKEN, ...) or another provider/account
    # key: setup_providers and post_launch_setup would overwrite each other
    # and send the wrong secret to the provider endpoint. Enforce for every
    # agent, not just pi, before provider registration mutates shared state.
    # Only this profile's effective providers are injected into this sandbox,
    # so a provider isolated in another profile is not a collision here.
    _validate_provider_env_collisions(config, _effective_custom_providers(config, profile))

    # A profile [opencode.config] fragment must not rewrite a managed
    # provider's endpoint/credential reference. Validate the merged identity
    # here, before provider registration or sandbox creation mutates shared
    # state; a partially provisioned sandbox would otherwise exist before
    # post-launch setup discovers the override. pi ignores this fragment.
    if profile.agent != "pi":
        _assert_opencode_merged_provider_ownership(name, config, profile)

    if profile.agent == "pi":
        # pi's generated models.json can include a scoped built-in openai
        # entry, so its account credential is required. Check it before any
        # provisioning: post-launch injection would otherwise strand a
        # partially created sandbox whose pi config cannot authenticate.
        _require_pi_openai_account_credential(config, profile)

    model = profile.sandbox.model or config.default_model
    typer.echo(f"{'=' * 40}")
    typer.echo(f"Creating sandbox: {name}")
    typer.echo(f"Profile: {profile.name}")
    if profile.agent == "pi":
        # pi selects its model from the staged models.json/settings.json —
        # the Claude/opencode model line would be misleading (#247).
        typer.echo("Agent: pi")
    else:
        typer.echo(f"Model: {model}")
        if config.opencode.openai_accounts:
            typer.echo(f"OpenCode configured accounts: {', '.join(config.opencode.openai_accounts)}")
    typer.echo(f"{'=' * 40}\n")

    with tempfile.TemporaryDirectory() as stage_root, tempfile.TemporaryDirectory() as policy_root:
        stage_dir = Path(stage_root) / "sandbox"
        stage_dir.mkdir()

        typer.echo("Staging upload contents...")
        skill_count = stage_skills(stage_dir, profile.skills)
        if skill_count:
            typer.echo(f"  Skills: {skill_count} (symlinks dereferenced)")

        agent_count = stage_agents(stage_dir, profile.agents)
        if agent_count:
            typer.echo(f"  Agents: {agent_count} (symlinks dereferenced)")

        stage_claude_settings(stage_dir, profile, config)
        typer.echo(f"  Claude settings: staged (model: {model})")

        stage_claude_state(stage_dir)
        typer.echo("  Claude state: staged (skip onboarding)")

        if profile.agent == "pi":
            # pi (#247): stage the host pi agent config; the sandbox image
            # owns the pi binary, npm packages, and extensions.
            n_pi_files = stage_pi_config(stage_dir, config, profile)
            typer.echo(f"  pi agent config: {n_pi_files} staged")
            # The baked pi ponytail extension must not double up on the
            # staged APPEND_SYSTEM.md ladder (see stage_pi_ponytail_config).
            if stage_pi_ponytail_config(stage_dir):
                typer.echo("  pi ponytail config: staged")
        else:
            if stage_opencode_config(stage_dir, config):
                typer.echo("  OpenCode config: staged")
            n_oc_plugins = stage_opencode_plugins(stage_dir)
            if n_oc_plugins:
                typer.echo(f"  OpenCode plugins: {n_oc_plugins} staged")
            n_oc_agents = stage_opencode_agents(stage_dir)
            if n_oc_agents:
                typer.echo(f"  OpenCode agents: {n_oc_agents} staged")
            n_oc_commands = stage_opencode_commands(stage_dir)
            if n_oc_commands:
                typer.echo(f"  OpenCode commands: {n_oc_commands} staged")

        creds = stage_credentials(stage_dir, config)
        for c in creds:
            typer.echo(f"  {c}: staged")

        build_from, cleanup_dir = resolve_build_context(profile, config)
        profiles_dir = config.profiles_dir or config.config_dir / "profiles"
        policy_path = profiles_dir / profile.name / profile.sandbox.policy
        policy_path = prepare_policy_for_apply(policy_path, profiles_dir, Path(policy_root))

        # 005 multi-gateway: resolve the profile's gateway once (loud on
        # unknown keys, FR-008) and verify reachability before any
        # provisioning starts (research R-4) — never a partial create on the
        # wrong or dead gateway.
        gateway_name = gateways.resolve_openshell_name(config, profile.gateway) if profile.gateway else None
        # Capture the gateway this create actually targets. Cleanup must use
        # this value explicitly instead of re-resolving the sandbox name: an
        # existing same-name association may point at a different gateway.
        creation_gateway = gateway_name if gateway_name is not None else gateways.active_gateway_name()
        if gateway_name is not None:
            typer.echo(f"  Gateway: {gateway_name}")
            osh.gateway_status(gateway_name)  # loud SandboxError on failure

        # Fail closed before mutating shared state: a hand-authored rule
        # overlapping a composed _provider_* rule passes the gateway's
        # ambiguity validation when metadata differs subtly (L4 vs REST,
        # absent vs present) yet breaks clients at runtime (#218). The plan
        # renders the would-be provider profiles in memory, so a rejected
        # create never writes or imports a global provider profile.
        plans = plan_providers(config, policy_path, profile=profile)
        try:
            policy_data = yaml.safe_load(policy_path.read_text()) if policy_path.exists() else {}
        except (OSError, yaml.YAMLError):
            policy_data = {}
        overlap = evaluate_provider_overlap(
            policy_data,
            composed_provider_rules_from_plans(plans),
            composed_provider_rule_specs_from_plans(plans),
        )
        if overlap.error:
            raise SandboxError(f"policy rejected: {overlap.error}")
        if overlap.warning:
            # #357 migration friction: a hand-authored stanza that matches the
            # composed rule exactly is redundant, not conflicting. Surface it
            # so the profile gets cleaned up instead of blocking the create.
            typer.echo(f"  Warning: {overlap.warning}")

        providers = setup_providers(config, policy_path, gateway=gateway_name, profile=profile, plans=plans)
        typer.echo(f"  Providers: {', '.join(providers)}")

        typer.echo("\nCreating sandbox...")
        try:
            osh.sandbox_create(
                name=name,
                from_path=build_from,
                policy=policy_path,
                providers=providers,
                upload=stage_dir,
                no_keep=ephemeral,
                restart_policy=profile.sandbox.restart_policy,
                gateway=gateway_name,
            )
        finally:
            if cleanup_dir:
                shutil.rmtree(cleanup_dir, ignore_errors=True)

        # Record the gateway association as soon as the sandbox exists so all
        # subsequent setup operations (exec/upload/policy) route to it —
        # including the facade's automatic association resolution (R-2/R-4).
        if profile.gateway:
            try:
                gateways.record_gateway_association(config, name, profile.gateway)
            except Exception as exc:  # noqa: BLE001 — associate or clean up
                recovery = _association_failure_recovery(
                    name,
                    config,
                    profile_name=profile.name,
                    gateway=creation_gateway,
                    gateway_key=profile.gateway,
                    previous_gateway_key=previous_gateway_key,
                )
                raise SandboxError(
                    f"could not record the gateway association for sandbox '{name}': {exc}; {recovery}"
                ) from exc

        if policy_path.exists():
            osh.policy_set(name, policy_path, gateway=gateway_name)
            typer.echo("  Policy re-applied (TLS directives active)")

    typer.echo(f"\nSandbox '{name}' created.")

    # Record the sandbox → profile association so drift checks, `open`, and
    # `policy sync` can resolve the profile even for custom --name sandboxes.
    # The same write records the provider identities the gateway actually
    # attached: a later live re-push must compare against this set, not the
    # (broader) set of provider blocks declared in OPENCODE_CONFIG_CONTENT —
    # enabling a provider that was disabled at create has no gateway
    # attachment or egress rule to go with it.
    # Never report success without it: clean up the just-created sandbox, or
    # name it and the recovery command when cleanup is not possible.
    # Attachment records stay keyed by configured provider id even when the
    # gateway provider name differs (kebab-case rewrite or agent/version
    # scoping). Map through the same naming helper setup_providers used so an
    # attachment is not silently lost for a valid-but-non-kebab config id.
    gateway_names = custom_provider_gateway_names(config, profile)
    # #357: setup_providers may register a versioned fallback name when the
    # canonical provider is pinned by pre-record sandboxes. Map the recorded
    # fallback back onto the configured provider id so the attachment record
    # reflects what the gateway actually attached for this provider.
    fallback_renames = {plan.fallback_from: plan.name for plan in plans if plan.fallback_from is not None}
    if fallback_renames:
        gateway_names = {
            provider_id: fallback_renames.get(gateway_name, gateway_name)
            for provider_id, gateway_name in gateway_names.items()
        }
    attached_providers = (
        {
            provider_id: identity
            for provider_id, identity in _planned_opencode_attachment_identity(config, profile).items()
            if gateway_names.get(provider_id) in providers
        }
        if profile.agent == "opencode"
        else None
    )
    try:
        record_policy_association(
            config,
            name,
            profile.name,
            profile.agent,
            opencode_provider_attachments=attached_providers,
        )
    except Exception as exc:  # noqa: BLE001 — associate or clean up
        recovery = _association_failure_recovery(
            name,
            config,
            profile_name=profile.name,
            gateway=creation_gateway,
            gateway_key=profile.gateway,
            gateway_recorded=bool(profile.gateway),
            previous_gateway_key=previous_gateway_key,
        )
        raise SandboxError(f"could not record the profile association for sandbox '{name}': {exc}; {recovery}") from exc

    ssh_config_updated = False
    try:
        changed, aliases, _snippet = osh.update_local_ssh_config(name, gateway=gateway_name)
    except (osh.SandboxError, OSError, UnicodeDecodeError) as exc:
        # Defense in depth for a block that appeared (or was not visible to the
        # preflight) after provisioning started, and for a gateway whose SSH
        # config cannot be generated: the sandbox exists, so finish setting it
        # up instead of aborting with a partially configured sandbox that
        # conflicts on retry. `open` re-syncs the alias after the fix.
        typer.echo(f"  WARNING: SSH config not updated: {exc}")
        typer.echo(
            f"  The sandbox is fully configured; run 'sandboxctl doctor {name} --fix', then 'sandboxctl open {name}'."
        )
    else:
        if aliases:
            ssh_config_updated = True
            typer.echo("  SSH config: updated" if changed else "  SSH config: already current")
        else:
            typer.echo("  WARNING: SSH config not updated: the gateway returned no usable SSH alias")
            typer.echo(
                f"  The sandbox is fully configured; run 'sandboxctl doctor {name} --fix', "
                f"then 'sandboxctl open {name}'."
            )

    post_launch_setup(name, profile, config)
    repo_names = clone_repos(name, profile)
    generate_workspace(name, name, profile, repo_names)

    typer.echo(f"\n{'=' * 40}")
    typer.echo(f"Sandbox ready: {name}")
    typer.echo(f"{'=' * 40}\n")
    typer.echo(f"Connect:  sandboxctl open {name}")
    typer.echo(f"Shell:    sandboxctl open {name} --shell")
    typer.echo(f"Delete:   sandboxctl delete {name}")

    if open_editor and ssh_config_updated:
        from sandboxctl.open_cmd import open_sandbox

        # no_herdr: the [herdr] enabled default applies to `sandboxctl
        # open` only. Create's auto-open must never build (and attach) a
        # cockpit — the user gets a plain agent open and can run `open`
        # afterwards for the cockpit (#317 review decision).
        open_sandbox(name, config, no_herdr=True)
    elif open_editor:
        typer.echo("Auto-open skipped while the SSH alias is ambiguous; fix the SSH config, then open the sandbox.")

    return name
