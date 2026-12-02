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
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import typer
import yaml

from sandboxctl import associations, mlflow_cmd
from sandboxctl import openshell as osh
from sandboxctl.config import ResolvedCustomProvider, SandboxctlConfig, resolved_custom_providers
from sandboxctl.credentials import get_credential, upsert_bashrc_export
from sandboxctl.models import (
    SSH_DEPRECATION_MESSAGE,
    ClaudePermissions,
    ClaudeSettings,
    ClaudeState,
    Profile,
)
from sandboxctl.openshell import SandboxError
from sandboxctl.policy import (
    find_provider_overlap,
    prepare_policy_for_apply,
    record_policy_association,
)
from sandboxctl.provider_profiles import GITHUB_PROFILE, GOOGLE_VERTEX_AI_PROFILE, custom_provider_profile

logger = logging.getLogger(__name__)

_REPO_RE = re.compile(r"^[a-zA-Z0-9._/-]+$")

# pi's models.json apiKey forms that keep secrets out of the staged file: an
# env-var reference such as ${ENMAAS_KEY} or $ENMAAS_KEY is resolved by pi from
# the sandbox environment; anything else (including pi's literal $$ / $!
# escapes and !command forms) is copied verbatim. The captured group is the
# variable name so staging can verify that the reference is owned by the
# provider rather than borrowed from another one. Both interpolation spellings
# must be recognized: otherwise $ACME_KEY on an unconfigured provider would
# bypass the ownership check and still deliver Acme's key.
_PI_ENV_API_KEY_RE = re.compile(r"^\$(?:\{([^}]+)\}|([A-Za-z_][A-Za-z0-9_]*))$")

# Built-in provider ids pi can resolve without a models.json entry. A host
# settings.json may name one as its defaultProvider even when the provider is
# not declared (or was dropped as unowned); create replaces it with a
# validated in-scope provider instead of failing on the built-in name.
_PI_BUILTIN_PROVIDERS = frozenset(
    {
        "amazon-bedrock",
        "anthropic",
        "ant-ling",
        "azure",
        "azure-openai-responses",
        "baseten",
        "cerebras",
        "cloudflare-ai-gateway",
        "cloudflare-workers-ai",
        "deepseek",
        "fireworks",
        "github-copilot",
        "google",
        "google-vertex",
        "groq",
        "huggingface",
        "kimi-coding",
        "meta",
        "minimax",
        "minimax-cn",
        "mistral",
        "moonshotai",
        "moonshotai-cn",
        "nvidia",
        "openai",
        "openai-codex",
        "opencode",
        "opencode-go",
        "openrouter",
        "qwen-token-plan",
        "qwen-token-plan-cn",
        "qwen-token-plan-individual",
        "qwen-token-plan-individual-cn",
        "radius",
        "together",
        "typesafe",
        "vercel-ai-gateway",
        "xai",
        "xiaomi",
        "xiaomi-token-plan-ams",
        "xiaomi-token-plan-cn",
        "xiaomi-token-plan-sgp",
        "zai",
        "zai-coding-cn",
    }
)

# model-level keys that can override a provider's base URL. pi's canonical
# spelling is baseUrl; the other forms are accepted defensively so an
# alternate spelling cannot smuggle the key past endpoint validation.
_PI_MODEL_URL_KEYS = ("baseUrl", "baseURL", "base_url", "url")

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

# Default EnMaaS model ids for the minimal pi settings fallback (#247) —
# used only when the enmaas provider is the fallback and neither the staged
# models.json nor the provider config declares a models list. These ids are
# EnMaaS-specific and must never be applied to another provider. Refresh
# this list when the EnMaaS catalog's default set changes.
_PI_DEFAULT_MODELS = (
    "rits/zai-org/glm-5-3",
    "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
    "rits/meta-models/Muse-Spark-Open-816B-A42B-NVFP4",
)

# In-band marker the pi settings read helper echoes when a sandbox file does
# not exist. Keeping the probe script exit-0 in every branch (see
# _read_pi_settings_file) makes a non-zero exec outcome unambiguously an
# exec-infrastructure failure, never "file absent" — the two previously
# shared the empty-stdout signature.
_PI_ABSENT_SENTINEL = "__sandboxctl_pi_file_absent__"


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


def _pi_provider_model_ids(models_data: object, provider_id: str) -> list[str]:
    """Model ids declared by a provider in a parsed models.json.

    pi's models.json schema requires every ``models`` entry to be an object
    with a non-empty string ``id`` (plain strings are rejected by pi). Ids are
    collected so the minimal-settings fallback can mirror what pi actually
    reads.

    Malformed definitions fail loudly instead of being silently ignored: a
    provider whose ``models`` is not a list, or whose entry has no non-empty
    string ``id`` / is not an object, cannot be loaded by pi. Staging it would
    leave doctor reporting ready while pi has no usable model.
    """
    providers = models_data.get("providers") if isinstance(models_data, dict) else None
    entry = providers.get(provider_id) if isinstance(providers, dict) else None
    models = entry.get("models") if isinstance(entry, dict) else None
    if models is None:
        return []
    if not isinstance(models, list):
        msg = f"pi models.json providers.{provider_id}.models must be a list"
        raise PiProviderError(msg, [f"pi-models-{provider_id}"])
    ids: list[str] = []
    for index, model in enumerate(models):
        model_id = model.get("id") if isinstance(model, dict) else None
        if not isinstance(model_id, str) or not model_id.strip():
            msg = (
                f"pi models.json providers.{provider_id}.models[{index}] must be an object with a non-empty string 'id'"
            )
            raise PiProviderError(msg, [f"pi-models-{provider_id}"])
        ids.append(model_id)
    return ids


def _pi_synthesize_models(provider: ResolvedCustomProvider, model_ids: list[str]) -> list[dict]:
    """Synthesize pi-valid model entries for a provider's fallback model ids.

    A configured fallback (``[opencode.custom_providers.<id>].models`` or the
    EnMaaS curated defaults) is written into ``settings.json`` as
    defaultModel/enabledModels. pi also needs the same models registered in
    ``models.json``; without them the settings name models pi cannot resolve.
    The synthesized entries use pi's object form and are validated by the
    same ``_pi_provider_model_ids`` parser before staging.
    """
    entries: list[dict] = []
    for model_id in model_ids:
        entry: dict = {"id": model_id, "name": model_id}
        context_window = provider.context_windows.get(model_id)
        if context_window is not None:
            entry["contextWindow"] = context_window
        entries.append(entry)
    return entries


def _pi_url_identity(value: object) -> tuple[str, str, int] | None:
    """Return (scheme, host, port) for an HTTP(S) URL, or None when invalid.

    Only the endpoint identity is compared (not the path): pi is allowed to
    use a different path on the configured host, but a credential must never
    travel to a different scheme/host/port than the provider config declares.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower() if parsed.hostname else ""
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _pi_provider_endpoint_mismatch(entry: dict, provider: ResolvedCustomProvider) -> bool:
    """Whether a provider entry (or a model override) targets another endpoint.

    The provider-level ``baseUrl`` must match the configured endpoint's
    scheme/host/port. Every model that declares its own URL must match too:
    a model-level override is an effective endpoint change and would receive
    the injected credential even when the provider-level URL looks correct.
    """
    expected = _pi_url_identity(provider.base_url)
    if expected is None:
        return True
    if _pi_url_identity(entry.get("baseUrl")) != expected:
        return True
    models = entry.get("models")
    if not isinstance(models, list):
        return False
    for model in models:
        if not isinstance(model, dict):
            continue
        for key in _PI_MODEL_URL_KEYS:
            if key in model and _pi_url_identity(model.get(key)) != expected:
                return True
    return False


def _pi_settings_model_ids(models_data: object, provider: ResolvedCustomProvider) -> list[str]:
    """Model ids usable for a provider's pi settings, never another provider's.

    Preference order: the provider's models list in the staged models.json
    (what pi actually reads), then the provider's configured
    ``[opencode.custom_providers.<id>].models`` list (an explicit fallback),
    then — only for EnMaaS — the curated free-tier defaults. Any other
    provider with no model definitions returns an empty list so validation
    fails clearly instead of borrowing EnMaaS ids.
    """
    declared = _pi_provider_model_ids(models_data, provider.id)
    if declared:
        return declared
    if provider.models:
        return list(provider.models)
    if provider.id == "enmaas":
        return list(_PI_DEFAULT_MODELS)
    return []


def _pi_model_selection(provider_id: str, model_ids: list[str]) -> dict:
    """defaultModel/enabledModels for ``provider_id`` from its own model ids.

    ``enabledModels`` entries carry the ``<provider_id>/`` provider qualifier
    (pi expects qualified ids there, matching a real host settings.json),
    while ``defaultModel`` stays unqualified — pi reads it against the
    default provider.
    """
    if not model_ids:
        msg = f"pi provider '{provider_id}' has no usable model definitions"
        raise PiProviderError(msg)
    default = "rits/zai-org/glm-5-3" if "rits/zai-org/glm-5-3" in model_ids else model_ids[0]
    return {
        "defaultModel": default,
        "enabledModels": [f"{provider_id}/{model_id}" for model_id in model_ids],
    }


def _pi_minimal_settings(model_ids: list[str], provider_id: str) -> dict:
    """Minimal pi settings staged when the host has no ~/.pi/agent/settings.json.

    Model selection only — the sandbox image owns package installation.
    ``model_ids`` are the selected provider's own models (see
    ``_pi_settings_model_ids``), so the fallback never invents EnMaaS model
    ids for a different provider. ``extensions`` disables pi's builtin MCP
    client — the sandbox image ships pi-mcp-adapter, which reads the standard
    /sandbox/.mcp.json written by post-launch setup instead.
    """
    settings = {"defaultProvider": provider_id, **_pi_model_selection(provider_id, model_ids)}
    settings["extensions"] = ["-builtin:mcp"]
    return settings


def _reject_pi_symlink(path: Path) -> None:
    """Reject a symlinked pi config file — including dangling symlinks.

    Deliberate divergence from the opencode staging functions, which follow
    symlinks (shutil.copy2/copytree): pi's config files feed a strict JSON
    validation path that must fail loud on surprises, and a dangling symlink
    must not be mistaken for an absent file — that would silently fall back
    to the minimal settings and mask the host's broken state. is_symlink()
    is therefore checked before exists(): a symlink pointing nowhere still
    reads as a symlink, not as "missing".
    """
    if path.is_symlink():
        msg = f"pi config file is a symlink: {path}"
        raise ValueError(msg)


def _pi_api_key_env_name(entry: object) -> str | None:
    """The environment variable named by an apiKey reference, or None.

    Returns None for literals and other pi key forms (``$$``, ``$!``,
    ``!command``). The variable name is not a secret; the apiKey value itself
    never leaves this function.
    """
    if not isinstance(entry, dict):
        return None
    api_key = entry.get("apiKey")
    if not isinstance(api_key, str):
        return None
    match = _PI_ENV_API_KEY_RE.match(api_key)
    if match is None:
        return None
    return match.group(1) or match.group(2)


def _has_literal_api_key(entry: object) -> bool:
    """Whether a provider entry declares a literal (non env-ref) apiKey.

    Only a boolean leaves this function: the secret-bearing read is kept out
    of the caller's scope so no apiKey-derived value can reach a log sink.
    """
    if not isinstance(entry, dict):
        return False
    api_key = entry.get("apiKey")
    if not isinstance(api_key, str) or not api_key:
        return False
    return not _PI_ENV_API_KEY_RE.match(api_key)


def _warn_pi_literal_api_keys(
    providers: dict,
    models_src: Path,
    exclude: set[str] | None = None,
) -> None:
    """Warn (non-fatally) about literal apiKey values in pi providers.

    Staging copies the host models.json verbatim, so any provider declaring a
    literal apiKey (not an env-var reference such as ``${ENMAAS_KEY}``) carries
    that secret into the sandbox. Providers in ``exclude`` were already
    validated as env-var references by ``validate_pi_models_json``. This is
    the user's own host file, so a literal is reported, never staged as an
    error: the sandbox still starts,
    and the user is told which provider to fix.

    The message deliberately names only the provider id and the host file:
    never the key, and never the configured api_key_env (a field CodeQL treats
    as a credential-shaped source, which is why it is not interpolated here).
    """
    # Collect ids from the mapping's keys and reduce each entry to a boolean:
    # the warning below never consumes a value read out of the dict that holds
    # the apiKey.
    literal_providers = _literal_pi_provider_ids(providers, exclude)
    for provider_id in literal_providers:
        logger.warning(
            "pi models.json provider %r declares a literal apiKey; it will be "
            "copied into the sandbox verbatim — replace it with an env "
            "reference such as ${MY_PROVIDER_API_KEY} so the secret stays out "
            "of the staged file (%s)",
            provider_id,
            models_src,
        )


class PiModelsJsonError(ValueError):
    """models.json missing, unreadable, not valid JSON, or not an object.

    Carries the doctor readiness marker ``pi-models-json`` so the doctor
    probe can report the failure class without string-matching messages.
    """

    readiness_marker = "pi-models-json"


class PiProviderError(ValueError):
    """models.json has no present-and-valid entry for any enabled provider.

    Carries the doctor readiness marker ``pi-provider`` plus per-provider
    markers in ``markers`` (``pi-provider-<id>`` for a missing entry,
    ``pi-apikey-<id>`` for an apiKey mismatch, ``pi-endpoint-<id>`` for a
    base URL/model endpoint mismatch, ``pi-models-<id>`` for a provider with
    no usable or malformed model definitions), so doctor readiness can report
    the failure class per provider without string-matching messages.
    """

    readiness_marker = "pi-provider"

    def __init__(self, message: str, markers: list[str] | None = None) -> None:
        super().__init__(message)
        self.markers = markers if markers else [self.readiness_marker]


class PiSettingsError(ValueError):
    """The host pi settings.json cannot be staged into the sandbox.

    Carries the doctor readiness marker ``pi-settings`` so readiness follows
    the same staging path as ``create`` instead of reporting ready while
    create would fail on the host default provider.
    """

    readiness_marker = "pi-settings"


@dataclasses.dataclass(frozen=True)
class _PiProviderStatus:
    """Per-provider validation outcome for the enabled custom providers."""

    valid: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    mismatched: tuple[str, ...] = ()
    endpoint_mismatched: tuple[str, ...] = ()
    unusable: tuple[str, ...] = ()


def _classify_pi_providers(
    models_data: object,
    providers: dict[str, ResolvedCustomProvider],
) -> _PiProviderStatus:
    """Classify every enabled custom provider against the parsed models.json.

    A provider is valid only when its entry exists, its ``apiKey`` is exactly
    ``${<api_key_env>}``, its effective endpoint matches the configured
    ``base_url`` (including model-level URL overrides), and it declares
    usable model definitions (see ``_pi_settings_model_ids``). Mismatched
    entries are never staged because either the injected credential belongs
    to a different provider or it would travel to an endpoint this provider
    does not own.
    """
    entries = models_data.get("providers") if isinstance(models_data, dict) else None
    entries = entries if isinstance(entries, dict) else {}
    valid: list[str] = []
    missing: list[str] = []
    mismatched: list[str] = []
    endpoint_mismatched: list[str] = []
    unusable: list[str] = []
    for provider_id, provider in providers.items():
        entry = entries.get(provider_id)
        if not isinstance(entry, dict):
            missing.append(provider_id)
        elif entry.get("apiKey") != f"${{{provider.api_key_env}}}":
            mismatched.append(provider_id)
        elif _pi_provider_endpoint_mismatch(entry, provider):
            endpoint_mismatched.append(provider_id)
        elif not _pi_settings_model_ids(models_data, provider):
            unusable.append(provider_id)
        else:
            valid.append(provider_id)
    return _PiProviderStatus(
        valid=tuple(valid),
        missing=tuple(missing),
        mismatched=tuple(mismatched),
        endpoint_mismatched=tuple(endpoint_mismatched),
        unusable=tuple(unusable),
    )


def _load_and_validate_pi_models_json(
    models_src: Path,
    providers: dict[str, ResolvedCustomProvider],
) -> tuple[dict, _PiProviderStatus]:
    """Parse models.json and classify the enabled custom providers.

    Requires ``models_src`` to exist, be valid JSON, and be a JSON object.
    Fails (``PiProviderError``) only when NONE of the enabled providers is
    present, credential-matched, and has usable model definitions — pi needs
    at least one provider it can authenticate with and select a model from.
    Every other enabled provider only warns (non-fatal) while another enabled
    provider is valid. The apiKey value is never echoed: a mismatch may be a
    real pasted key.
    """
    if not models_src.exists():
        msg = (
            f"pi agent requires a host models.json at {models_src} — pi cannot "
            "reach any model without it (see butler54/settings docs/pi.md)"
        )
        raise FileNotFoundError(msg)
    try:
        models_data = json.loads(models_src.read_text())
    except json.JSONDecodeError as exc:
        msg = f"Host pi models.json is not valid JSON: {models_src}"
        raise PiModelsJsonError(msg) from exc
    if not isinstance(models_data, dict):
        msg = f"Host pi models.json must be a JSON object: {models_src}"
        raise PiModelsJsonError(msg)
    status = _classify_pi_providers(models_data, providers)
    if not status.valid:
        # Never interpolate a configured apiKey value here: a mismatch may
        # be a real pasted key, and echoing it would leak the secret to the
        # terminal and CI logs.
        details = [
            *(f"providers.{provider_id}: no entry in models.json" for provider_id in sorted(status.missing)),
            *(
                f"providers.{provider_id}.apiKey must be exactly "
                f"'${{{providers[provider_id].api_key_env}}}' so pi consumes the "
                f"injected {providers[provider_id].api_key_env} credential, but it "
                "is not the expected env-var reference"
                for provider_id in sorted(status.mismatched)
            ),
            *(
                f"providers.{provider_id}: effective endpoint does not match the "
                f"configured base_url {providers[provider_id].base_url!r} "
                "(provider-level baseUrl and model-level URL overrides must use "
                "the same scheme/host/port)"
                for provider_id in sorted(status.endpoint_mismatched)
            ),
            *(
                f"providers.{provider_id}: no usable models list in models.json and no "
                "configured models for the provider (add the models pi should use)"
                for provider_id in sorted(status.unusable)
            ),
        ]
        enabled = ", ".join(sorted(providers)) or "none"
        msg = (
            f"Host pi models.json has no usable entry for any enabled custom "
            f"provider (enabled: {enabled}): {models_src} — " + "; ".join(details)
        )
        raise PiProviderError(
            msg,
            [f"pi-provider-{p}" for p in sorted(status.missing)]
            + [f"pi-apikey-{p}" for p in sorted(status.mismatched)]
            + [f"pi-endpoint-{p}" for p in sorted(status.endpoint_mismatched)]
            + [f"pi-models-{p}" for p in sorted(status.unusable)],
        )
    # At least one enabled provider is present and valid: the remaining
    # enabled providers are a warning, not a failure (pi can run on the
    # valid one).
    for provider_id in status.missing:
        logger.warning(
            "pi models.json has no providers.%s entry; the enabled provider is not staged for pi (%s)",
            provider_id,
            models_src,
        )
    for provider_id in status.mismatched:
        logger.warning(
            "pi models.json providers.%s.apiKey is not the expected env-var "
            "reference; the provider is not staged for pi (%s)",
            provider_id,
            models_src,
        )
    for provider_id in status.endpoint_mismatched:
        logger.warning(
            "pi models.json providers.%s effective endpoint does not match its "
            "configured base_url; the provider is not staged for pi (%s)",
            provider_id,
            models_src,
        )
    for provider_id in status.unusable:
        logger.warning(
            "pi models.json providers.%s declares no usable models and no configured "
            "models; the provider cannot be pi's default (%s)",
            provider_id,
            models_src,
        )
    return models_data, status


def validate_pi_models_json(
    models_src: Path,
    providers: dict[str, ResolvedCustomProvider],
) -> tuple[dict, list[str]]:
    """Parse and validate the host pi models.json (#247).

    Shared by ``stage_pi_config`` (the staging path, which lets the
    exceptions propagate so create fails loud) and doctor's profile
    readiness probe (which maps each failure to a marker via the exception
    subclasses' ``readiness_marker``/``markers``) — one validation, no drift
    between the two callers.

    A provider passes when it is present in ``models.json`` with an
    ``apiKey`` of exactly ``${<api_key_env>}``, an effective endpoint matching
    the configured ``base_url`` (provider-level and model-level URLs), and
    usable model definitions (its models.json ``models`` list, its configured
    models, or — for EnMaaS only — the curated defaults). Returns
    ``(models_data, valid_provider_ids)``. Raises FileNotFoundError (missing
    file), PiModelsJsonError (bad JSON / not an object), or PiProviderError
    (no usable enabled provider). The apiKey value is never echoed: a
    mismatch may be a real pasted key.
    """
    models_data, status = _load_and_validate_pi_models_json(models_src, providers)
    return models_data, list(status.valid)


def _pi_enabled_custom_providers(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> dict[str, ResolvedCustomProvider]:
    """Custom providers effectively enabled for a pi sandbox.

    pi consumes a custom provider's injected credential, so the provider set
    it validates against is the profile's effective enabled custom-provider
    set — the same ``enabled_providers``/``disabled_providers`` scoping the
    credential injection uses (#240). Any enabled custom provider qualifies
    (EnMaaS is the typical one, not a requirement).
    """
    allowlist, disabled = _provider_credential_scope(config, profile)
    return {
        provider_id: provider
        for provider_id, provider in resolved_custom_providers(config.opencode).items()
        if _in_scope({provider_id}, allowlist, disabled)
    }


def _literal_pi_provider_ids(providers: dict, exclude: set[str] | None = None) -> list[str]:
    """Provider ids (not already validated as env refs) with a literal apiKey."""
    excluded = exclude or set()
    return [
        provider_id
        for provider_id in providers
        if provider_id not in excluded and _has_literal_api_key(providers[provider_id])
    ]


def _pi_credential_env_owners(config: SandboxctlConfig) -> dict[str, set[str]]:
    """Map every sandboxctl-managed credential env var to the provider ids it backs.

    Custom providers own their configured ``api_key_env``. OpenAI accounts own
    ``OPENAI_API_KEY_<NAME>`` for the generated ``openai-<name>`` provider, and
    the first account also owns the built-in ``openai`` provider's
    ``OPENAI_API_KEY`` alias. Staging checks this map so an unconfigured
    provider cannot reference a variable that belongs to somebody else.
    """
    owners: dict[str, set[str]] = {}
    for provider_id, provider in resolved_custom_providers(config.opencode).items():
        owners.setdefault(provider.api_key_env, set()).add(provider_id)
    accounts = getattr(config.opencode, "openai_accounts", [])
    if isinstance(accounts, list):
        for index, account in enumerate(accounts):
            if not isinstance(account, str):
                continue
            suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
            generated_id = re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")
            owners.setdefault(f"OPENAI_API_KEY_{suffix}", set()).add(generated_id)
            if index == 0:
                owners.setdefault("OPENAI_API_KEY", set()).add("openai")
    return owners


def _pi_credential_reference_issue(
    provider_id: str,
    entry: object,
    configured_provider_ids: set[str],
    owners: dict[str, set[str]],
) -> str | None:
    """Why an unconfigured provider's apiKey env reference must not be staged.

    A configured provider's reference was already validated against its own
    ``api_key_env``. An unconfigured provider may only use a managed variable
    when the same provider id owns it (an explicit alias, e.g. an OpenAI
    account backing built-in ``openai``). A reference to another provider's
    variable is borrowed and would send that provider's secret to this
    endpoint; a variable sandboxctl does not manage is unowned and cannot be
    verified. Both are refused (None means the reference is acceptable).
    """
    variable = _pi_api_key_env_name(entry)
    if variable is None:
        return None
    if provider_id in configured_provider_ids:
        return None
    if provider_id in owners.get(variable, set()):
        return None
    if variable in owners:
        other_owners = ", ".join(sorted(owners[variable]))
        return f"references {variable}, which belongs to {other_owners} (borrowed credential)"
    return f"references {variable}, which sandboxctl does not manage for this provider (unowned credential)"


def _sanitize_pi_models_scope(
    models_data: dict,
    config: SandboxctlConfig,
    profile: Profile | None,
    models_src: Path,
    exclude: set[str] | None = None,
) -> bool:
    """Keep staged pi providers inside the resolved credential scope.

    Staging copies the host ``models.json``, so any provider it declares is
    visible inside the sandbox. Providers in ``exclude`` (enabled providers
    whose apiKey does not match their configured ``${<api_key_env>}`` or whose
    effective endpoint differs) are always dropped: their injected credential
    belongs to a different provider or would travel to an endpoint this
    provider does not own, so staging them would let one provider's secret
    authenticate against another's endpoint. With a resolved profile,
    providers outside the effective allowlist/denylist are dropped too so a pi
    re-stage can never widen credential availability. With no profile the
    scope is unknown, so literal ``apiKey`` values are refused outright.

    Every remaining provider — configured or not — is also checked against
    the managed credential-ownership map: an env reference borrowed from a
    different provider, or a variable sandboxctl does not manage for it, is
    dropped with a warning. Configuring pi must never attach another
    provider's secret to an arbitrary endpoint.

    Returns True when the models data was modified.
    """
    providers = models_data.get("providers")
    if not isinstance(providers, dict):
        return False

    excluded = exclude or set()
    configured_ids = set(resolved_custom_providers(config.opencode))
    owners = _pi_credential_env_owners(config)
    drop_reasons: dict[str, str] = {}

    allowlist, disabled = _provider_credential_scope(config, profile)
    for provider_id, entry in providers.items():
        if provider_id in excluded:
            drop_reasons[provider_id] = "mismatched apiKey or endpoint"
            continue
        if profile is not None and not _in_scope({provider_id}, allowlist, disabled):
            drop_reasons[provider_id] = "outside the profile credential scope"
            continue
        issue = _pi_credential_reference_issue(provider_id, entry, configured_ids, owners)
        if issue is not None:
            drop_reasons[provider_id] = issue

    for provider_id, reason in drop_reasons.items():
        providers.pop(provider_id, None)
        logger.warning(
            "pi models.json provider %r was not staged: %s (%s)",
            provider_id,
            reason,
            models_src,
        )

    if profile is None:
        literal = _literal_pi_provider_ids(providers)
        if literal:
            declared = ", ".join(sorted(literal))
            msg = (
                "pi credential scope is unknown; refusing to stage literal "
                f"apiKey value(s) declared by {models_src} (providers: {declared}). "
                "Associate a profile with the sandbox (or recreate it) so the "
                "provider scope is known, or use env-var references such as "
                "${MY_PROVIDER_API_KEY} instead of literal apiKey values."
            )
            raise ValueError(msg)
    return bool(drop_reasons)


def _select_pi_default_provider(valid_provider_ids: list[str]) -> str:
    """Pick a deterministic in-scope validated provider for staged defaults.

    EnMaaS stays the preferred default when it is enabled and valid, matching
    the historical pi setup; otherwise the first provider id in sorted order
    wins, so re-staging the same config is stable.
    """
    if not valid_provider_ids:
        msg = "pi staging requires at least one validated in-scope custom provider"
        raise PiProviderError(msg)
    if "enmaas" in valid_provider_ids:
        return "enmaas"
    return sorted(valid_provider_ids)[0]


def _pi_default_is_stageable(
    provider_id: str,
    staged_provider_ids: set[str],
    valid_provider_ids: list[str],
    configured_provider_ids: set[str],
) -> bool:
    """Whether a host ``settings.json`` defaultProvider can stay staged.

    Non-configurable providers that remain in models.json (built-in providers
    such as ``openai``) are left alone. A configured provider must also be
    validated — present, credential-matched, endpoint-matched, and with usable
    models — so a host default that ``create`` can never use is replaced
    instead of staged. A built-in name that models.json never declares is
    handled by the caller as a replaceable default, not a hard failure.
    """
    if provider_id not in staged_provider_ids:
        return False
    if provider_id in configured_provider_ids and provider_id not in valid_provider_ids:
        return False
    return True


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
    try:
        settings = json.loads(settings_src.read_text())
    except json.JSONDecodeError as exc:
        msg = f"Host pi settings.json is not valid JSON: {settings_src}"
        raise PiSettingsError(msg) from exc
    if not isinstance(settings, dict):
        msg = f"Host pi settings.json must be a JSON object: {settings_src}"
        raise PiSettingsError(msg)
    for key in _PI_SETTINGS_IMAGE_OWNED_KEYS:
        settings.pop(key, None)
    return settings


def _plan_pi_staging(
    pi_src: Path,
    config: SandboxctlConfig,
    profile: Profile | None,
) -> tuple[dict, dict, bool]:
    """Plan the exact pi models/settings staged by ``create`` (no writes).

    Shared by ``stage_pi_config`` and doctor's readiness probe so both callers
    agree: only validated in-scope providers are staged, a host defaultProvider
    that would be dropped (including a built-in name absent from models.json)
    is replaced by a validated in-scope provider with that provider's own
    model selection, fallback models are synthesized into models.json, and
    optional config symlinks are rejected. Returns
    ``(models_data, settings, models_modified)``.
    """
    custom_providers = _pi_enabled_custom_providers(config, profile)
    if not custom_providers:
        msg = (
            "agent = 'pi' requires at least one enabled custom provider "
            "([opencode.custom_providers.<id>] in config.toml, not excluded by "
            "enabled_providers/disabled_providers) — pi consumes the provider's "
            "injected credential (EnMaaS is the typical one)"
        )
        raise PiProviderError(msg, ["pi-provider"])

    models_src = pi_src / "models.json"
    if models_src.is_symlink():
        msg = f"pi config file is a symlink: {models_src}"
        raise PiModelsJsonError(msg)
    # Optional files are validated in the shared plan too: doctor must report
    # the same symlink failure create would hit instead of reporting ready.
    for filename in ("advisor.json", "APPEND_SYSTEM.md"):
        _reject_pi_symlink(pi_src / filename)
    models_data, status = _load_and_validate_pi_models_json(models_src, custom_providers)
    original_provider_ids = set(models_data["providers"]) if isinstance(models_data.get("providers"), dict) else set()
    models_modified = _sanitize_pi_models_scope(
        models_data,
        config,
        profile,
        models_src,
        exclude=set(status.mismatched) | set(status.endpoint_mismatched),
    )
    staged_providers = models_data.get("providers")
    staged_provider_ids = set(staged_providers) if isinstance(staged_providers, dict) else set()
    valid_provider_ids = [provider_id for provider_id in status.valid if provider_id in staged_provider_ids]
    if not valid_provider_ids:
        # Defensive: validation only accepts in-scope providers, and scope
        # sanitation keeps them. Fail loud rather than stage an unusable file.
        msg = "pi staging dropped every validated custom provider from the staged models.json"
        raise PiProviderError(msg, ["pi-provider"])

    # A staged provider with malformed model definitions would make pi reject
    # the file (or expose no model at all): validate every remaining provider,
    # not just the configured ones.
    if isinstance(staged_providers, dict):
        for provider_id in sorted(staged_providers):
            _pi_provider_model_ids(models_data, provider_id)

    # A provider validated through its configured fallback models still needs
    # those models registered in models.json for pi to resolve them. Synthesize
    # pi-valid object entries and record that the staged file changed.
    if isinstance(staged_providers, dict):
        for provider_id in valid_provider_ids:
            if _pi_provider_model_ids(models_data, provider_id):
                continue
            model_ids = _pi_settings_model_ids(models_data, custom_providers[provider_id])
            staged_providers[provider_id]["models"] = _pi_synthesize_models(custom_providers[provider_id], model_ids)
            models_modified = True

    _warn_pi_literal_api_keys(
        staged_providers if isinstance(staged_providers, dict) else {},
        models_src,
        exclude=set(status.valid),
    )

    settings = _load_pi_settings(pi_src / "settings.json")
    if settings is None:
        chosen = _select_pi_default_provider(valid_provider_ids)
        model_ids = _pi_settings_model_ids(models_data, custom_providers[chosen])
        return models_data, _pi_minimal_settings(model_ids, chosen), models_modified

    default_provider = settings.get("defaultProvider")
    if (
        isinstance(default_provider, str)
        and default_provider
        and not _pi_default_is_stageable(
            default_provider,
            staged_provider_ids,
            valid_provider_ids,
            set(custom_providers),
        )
    ):
        if default_provider not in original_provider_ids and default_provider not in _PI_BUILTIN_PROVIDERS:
            declared = ", ".join(sorted(staged_provider_ids)) or "none"
            msg = (
                f"Host pi settings.json defaultProvider '{default_provider}' is not a "
                f"provider declared in models.json (providers: {declared})"
            )
            raise PiSettingsError(msg)
        chosen = _select_pi_default_provider(valid_provider_ids)
        model_ids = _pi_settings_model_ids(models_data, custom_providers[chosen])
        settings = dict(settings)
        settings["defaultProvider"] = chosen
        settings.update(_pi_model_selection(chosen, model_ids))
        logger.warning(
            "pi settings.json defaultProvider %r is not stageable for this profile; "
            "using validated in-scope provider %r instead",
            default_provider,
            chosen,
        )
    return models_data, settings, models_modified


def stage_pi_config(stage_dir: Path, config: SandboxctlConfig, profile: Profile | None = None) -> int:
    """Stage host pi agent config into the sandbox (#247).

    Copies ~/.pi/agent/{models.json,settings.json,advisor.json,APPEND_SYSTEM.md}
    into /sandbox/.pi/agent/. models.json is required — pi cannot reach any
    model without it — and validated against the profile's effective
    enabled custom providers: at least one of them must be present in the
    file's ``providers`` with an ``apiKey`` of exactly ``${<api_key_env>}``,
    an effective endpoint matching the configured base_url, and usable model
    definitions (see ``_pi_enabled_custom_providers``). Mismatched,
    endpoint-mismatched, borrowed-credential, and out-of-scope providers are
    dropped from the staged models.json; a host defaultProvider that would be
    dropped (including a built-in name absent from models.json) is replaced
    by a validated in-scope provider, and fallback models are synthesized
    into models.json. advisor.json / APPEND_SYSTEM.md are optional (skipped
    silently when absent), but a symlink to either is rejected.

    settings.json is copied with the image-owned keys (packages, changelog
    bookkeeping) stripped — the image's own declarations live in
    /sandbox/.pi/agent/image-settings.json and are merged back after every
    staging push (see _merge_pi_image_settings); when the host has none, a
    minimal one for the first usable provider is written. The pi binary,
    its npm packages, and the extensions/ tree are owned by the sandbox
    image and are never staged.

    Pi works with any enabled custom provider (EnMaaS is the typical one,
    not a requirement): its models.json consumes the provider's api_key_env
    injected by the shared custom-provider machinery, so a host with no
    enabled custom provider fails loud instead of staging config that can
    never authenticate. Other providers in the file are copied as-is when
    they are inside the resolved profile credential scope (see
    ``_sanitize_pi_models_scope``); a literal (non ``${VAR}``) apiKey still
    warns because that secret lands in the sandbox. With no resolved profile,
    literal provider keys are refused outright. Returns the number of staged
    files.
    """
    pi_src = Path.home() / ".pi" / "agent"
    models_data, settings, models_modified = _plan_pi_staging(pi_src, config, profile)
    dest = stage_dir / ".pi" / "agent"
    staged = 0

    models_src = pi_src / "models.json"
    dest.mkdir(parents=True, exist_ok=True)
    if models_modified:
        (dest / "models.json").write_text(json.dumps(models_data, indent=2) + "\n")
    else:
        shutil.copy2(models_src, dest / "models.json")
    staged += 1

    (dest / "settings.json").write_text(json.dumps(settings, indent=2) + "\n")
    staged += 1

    for filename in ("advisor.json", "APPEND_SYSTEM.md"):
        optional_src = pi_src / filename
        _reject_pi_symlink(optional_src)
        if not optional_src.exists():
            continue
        shutil.copy2(optional_src, dest / filename)
        staged += 1

    return staged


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


def _plan_credential(service: object, account: str) -> str | None:
    """Read a credential during planning, tolerating an unset config value."""
    if not isinstance(service, str):
        return None
    return get_credential(service, account)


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
    for provider_id, provider in resolved_custom_providers(config.opencode).items():
        if not _in_scope({provider_id}, allowlist, disabled):
            plans.append(
                ProviderPlan(
                    name=provider_id,
                    skip_message=(f"  {provider.display_name}: provider not enabled for this profile, not registered"),
                )
            )
            continue
        yaml_path, rendered = _render_provider_yaml(
            config.config_dir,
            provider_id,
            custom_provider_profile(provider_id, provider.display_name, provider.base_url, provider.api_key_env),
            policy_path,
        )
        plans.append(
            ProviderPlan(
                name=provider_id,
                create_type=provider_id,
                profile_id=provider_id,
                yaml_path=yaml_path,
                rendered=rendered,
                credential_service=provider.keychain_service,
                credential_account=account_user,
                env_assignment=provider.api_key_env,
                credential_required=True,
            )
        )
    return plans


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
    """
    if plans is None:
        plans = plan_providers(config, policy_path, profile=profile)

    providers: list[str] = []
    for plan in plans:
        if plan.skip_message:
            typer.echo(plan.skip_message)
            continue
        if plan.enable_providers_v2:
            # OpenShell 0.1 requires the managed profile to exist before a
            # provider can be created from it.
            osh.settings_set("providers_v2_enabled", "true", gateway=gateway)
        if plan.yaml_path is not None and plan.rendered is not None and plan.profile_id is not None:
            _write_provider_yaml(plan.yaml_path, plan.rendered)
            osh.provider_profile_import(plan.yaml_path, plan.profile_id, gateway=gateway)
        if plan.from_gcloud_adc:
            osh.provider_create(plan.name, plan.create_type, from_gcloud_adc=True, gateway=gateway)
        elif plan.credential_service is not None:
            credential = get_credential(plan.credential_service, plan.credential_account or "")
            if not credential:
                if plan.credential_required:
                    raise RuntimeError(_missing_credential_message(plan.name, plan.credential_service))
                typer.echo(f"  {plan.name}: no keychain entry, skipped")
                continue
            osh.provider_create(plan.name, plan.create_type, f"{plan.env_assignment}={credential}", gateway=gateway)
        else:
            osh.provider_create(plan.name, plan.create_type, gateway=gateway)
        providers.append(plan.name)
    return providers


def _inject_custom_provider_secrets(
    name: str, config: SandboxctlConfig, profile: Profile | None = None
) -> dict[str, dict]:
    """Inject API keys for configured custom OpenAI-compatible providers (#178, #205).

    Agent-agnostic (#247): opencode consumes the keys through the provider
    blocks in the OPENCODE_CONFIG_CONTENT patch, pi through its staged
    models.json (``"apiKey": "${ENMAAS_KEY}"``). Returns the opencode provider
    blocks keyed by provider id for the patch (empty when none are configured).
    Missing credentials fail closed — a configured-but-unprovisioned provider
    must not silently degrade (#205).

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
    # Single source of truth for model lists (#231): when the host opencode
    # config (the same file staged into the sandbox) declares a provider's
    # models, that list — with its per-model metadata (limit, capabilities,
    # ...) — is injected verbatim; config.toml's models/context_windows are
    # only a fallback for providers the host config does not declare.
    host_models = host_provider_model_entries(load_host_opencode_config())
    opencode_providers: dict[str, dict] = {}
    for provider_id, provider in resolved_custom_providers(config.opencode).items():
        if _in_scope({provider_id}, allowlist, disabled):
            key = get_credential(provider.keychain_service, account_user)
            if not key:
                raise RuntimeError(_missing_credential_message(provider_id, provider.keychain_service))
            _inject_env_secret(name, provider.api_key_env, key)
            typer.echo(f"  {provider.display_name}: {provider.api_key_env} configured")
        else:
            typer.echo(
                f"  {provider.display_name}: {provider.api_key_env} skipped (provider not enabled for this profile)"
            )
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


def _refresh_opencode_configuration(name: str, config: SandboxctlConfig, profile: Profile | None) -> None:
    """Inject the sandbox's opencode credentials, providers, and config patch.

    Extracted from post_launch_setup so ``doctor --fix`` can re-push a
    regenerated OPENCODE_CONFIG_CONTENT into running sandboxes: the injection
    upserts, so model-list additions (e.g. a new free-tier model) and provider
    changes propagate without recreating the sandbox.
    """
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


def _merge_pi_image_settings(name: str) -> None:
    """Merge the image's build-time pi settings into the staged settings.json (#247).

    The container image installs pi's npm packages at build time and records
    the declarations (packages, changelog bookkeeping) in
    /sandbox/.pi/agent/image-settings.json. Staging deliberately strips those
    image-owned keys from the host settings.json so host declarations never
    fight the image — without this merge pi would therefore run with zero
    packages. Reads image-settings.json and the staged settings.json through
    the sandbox exec machinery, merges the image-owned keys into the staged
    settings, and writes the merged file back.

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
    staged_status, staged_settings = _read_pi_settings_file(name, "/sandbox/.pi/agent/settings.json")
    if staged_status == "exec-failed":
        msg = f"could not read /sandbox/.pi/agent/settings.json (sandbox exec failed: {staged_settings})"
        raise SandboxError(msg)
    if staged_status != "ok":
        typer.echo(
            "  WARNING: could not read /sandbox/.pi/agent/settings.json — image pi package declarations were not merged"
        )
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
        f"echo {encoded} | base64 -d > /sandbox/.pi/agent/settings.json && echo merged",
    )
    if outcome.exit_code != 0 or "merged" not in outcome.stdout:
        details = outcome.stderr.strip() or outcome.stdout.strip()
        msg = f"pi image-settings merge failed (rc={outcome.exit_code})"
        if details:
            msg = f"{msg}: {details[:200]}"
        raise SandboxError(msg)


def push_pi_configuration(name: str, config: SandboxctlConfig, profile: Profile | None = None) -> None:
    """Re-push staged pi config into a running sandbox (doctor --fix, #247).

    Mirrors the opencode OPENCODE_CONFIG_CONTENT re-push: re-runs the host →
    /sandbox/.pi/agent staging over the live filesystem so config edits (new
    models, changed defaults) reach running pi sandboxes without recreation,
    re-merges the image's package declarations into the freshly staged
    settings.json, re-asserts PI_OFFLINE/PI_TELEMETRY, and re-registers
    /sandbox/.mcp.json (no opencode config — pi reads it through
    pi-mcp-adapter), matching the opencode path's MCP re-push.

    ``profile`` scopes the staged providers. Doctor refuses to call this at
    all when the profile cannot be resolved; the optional argument keeps the
    lower-level helper usable while still refusing literal provider keys when
    no scope is supplied (see ``_sanitize_pi_models_scope``).
    """
    with tempfile.TemporaryDirectory() as stage_root:
        stage_dir = Path(stage_root) / "sandbox"
        stage_dir.mkdir()
        stage_pi_config(stage_dir, config, profile)
        osh.sandbox_exec_pipe(name, "mkdir -p /sandbox/.pi/agent")
        staged_dir = stage_dir / ".pi" / "agent"
        for item in sorted(staged_dir.iterdir()):
            osh.sandbox_upload(name, item, f"/sandbox/.pi/agent/{item.name}")
    _merge_pi_image_settings(name)
    _export_pi_offline(name)
    # doctor --fix parity with the opencode path (#123): re-register the
    # agent-agnostic /sandbox/.mcp.json so pi sandboxes get the codebase-
    # memory MCP re-push too. No opencode config is passed — the opencode
    # mcp patch entry only applies to opencode sandboxes.
    _register_codebase_memory_mcp(name)


def post_launch_setup(
    name: str,
    profile: Profile,
    config: SandboxctlConfig,
) -> None:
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
    osh.sandbox_exec_pipe(
        name,
        "if [ -r /etc/ssl/certs/ca-certificates.crt ]; then "
        "cat /etc/ssl/certs/ca-certificates.crt > /sandbox/.ca-bundle.pem; "
        "else : > /sandbox/.ca-bundle.pem; fi; "
        "cat /run/openshell-supervisor-ca/material/ca.crt "
        "/etc/openshell-tls/ca-bundle.pem /etc/openshell-tls/openshell-ca.pem "
        ">> /sandbox/.ca-bundle.pem 2>/dev/null || true; "
        'echo "CA bundle: system + OpenShell CAs"',
    )
    # Append custom CAs from config
    ca_sources: list[Path] = []
    if config.ca_bundle and config.ca_bundle.exists():
        ca_sources.append(config.ca_bundle)
    ca_sources.extend(p for p in config.ca_paths if p.exists())
    if ca_sources:
        combined = "\n".join(p.read_text() for p in ca_sources)
        encoded_ca = base64.b64encode(combined.encode()).decode()
        osh.sandbox_exec_pipe(
            name,
            f"echo {encoded_ca} | base64 -d >> /sandbox/.ca-bundle.pem; "
            f'echo "CA bundle: +{len(ca_sources)} custom CA(s)"',
        )
    osh.sandbox_exec_pipe(
        name,
        "grep -q GIT_SSL_CAINFO /sandbox/.bashrc 2>/dev/null || "
        'echo "export GIT_SSL_CAINFO=/sandbox/.ca-bundle.pem\n'
        "export SSL_CERT_FILE=/sandbox/.ca-bundle.pem\n"
        "export CURL_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
        "export REQUESTS_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
        'export GH_SSL_CAINFO=/sandbox/.ca-bundle.pem" >> /sandbox/.bashrc; '
        'echo "CA env vars: configured"',
    )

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
    # only the shared custom-provider API keys (ENMAAS_KEY) are injected here,
    # plus the merge of the image's package declarations into the staged
    # settings.json. Claude Code staging above stays unconditional for both
    # agents.
    if profile.agent == "pi":
        _inject_custom_provider_secrets(name, config, profile)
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
        "Resolve the conflicting Host block in ~/.config/openshell/ssh_config "
        "(remove it, or add a '# sandboxctl-managed-sandbox: <name>' ownership marker), "
        f"then retry '{retry}'."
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
        overlap = find_provider_overlap(policy_data, composed_provider_rules_from_plans(plans))
        if overlap:
            raise SandboxError(f"policy rejected: {overlap}")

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
    # Never report success without it: clean up the just-created sandbox, or
    # name it and the recovery command when cleanup is not possible.
    try:
        record_policy_association(config, name, profile.name)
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

    ssh_config_updated = True
    try:
        osh.update_local_ssh_config(name, gateway=gateway_name)
        typer.echo("  SSH config: updated")
    except osh.SshAliasAmbiguityError as exc:
        # Defense in depth for a block that appeared (or was not visible to the
        # preflight) after provisioning started: the sandbox exists, so finish
        # setting it up instead of aborting with a partially configured sandbox
        # that conflicts on retry. `open` re-syncs the alias after the fix.
        ssh_config_updated = False
        typer.echo(f"  WARNING: SSH config not updated: {exc}")
        typer.echo(
            f"  The sandbox is fully configured; fix ~/.config/openshell/ssh_config, then run 'sandboxctl open {name}'."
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

        open_sandbox(name, config)
    elif open_editor:
        typer.echo("Auto-open skipped while the SSH alias is ambiguous; fix the SSH config, then open the sandbox.")

    return name
