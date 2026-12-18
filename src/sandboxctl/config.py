"""XDG-compliant configuration using pydantic-settings."""

from __future__ import annotations

import dataclasses
import os
import re
import shutil
import sys
import urllib.parse
import warnings
from collections.abc import Iterable
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, TomlConfigSettingsSource


def _default_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "sandboxctl"
    return Path.home() / ".config" / "sandboxctl"


def gitlab_server_host(server: str) -> str:
    """Reduce a GitLab server reference to a bare host (``gitlab.com:8443``).

    Accepts a bare hostname (``gitlab.com``) or a URL
    (``https://gitlab.com/``) and returns the host with any scheme prefix and
    path stripped. Unlike :func:`gitlab_server_key` the dots are preserved, so
    the result can be embedded in URLs and git ``credential.<url>`` keys.
    """
    host = server.strip()
    for scheme in ("https://", "http://"):
        if host.startswith(scheme):
            host = host[len(scheme) :]
            break
    return host.split("/", 1)[0].strip(".")


def gitlab_server_key(server: str) -> str:
    """Normalize a GitLab server reference to a keychain/service key.

    Accepts a bare hostname (``gitlab.com``) or a URL
    (``https://gitlab.com/``) and returns the hostname with dots replaced by
    hyphens (``gitlab-com``), matching the documented legacy service-name
    convention (``sandboxctl-gitlab-gitlab-com``).

    The mapping is not injective (``gitlab.com`` and ``gitlab-com`` collapse
    onto the same key), so configurations with colliding servers must be
    rejected — see :func:`gitlab_server_key_collision`.
    """
    return gitlab_server_host(server).replace(".", "-")


def gitlab_server_env_suffix(server: str) -> str:
    """Derive the staged ``GITLAB_TOKEN_*`` env-var suffix for a server.

    Used by ``doctor --fix`` for multi-server profiles: non-alphanumeric
    characters (a port's ``:``) collapse to underscores and the result is
    upper-cased so the variable name is always a valid shell identifier.
    This map is strictly more collapsing than :func:`gitlab_server_key`
    (it also folds case), so it needs its own collision check — see
    :func:`gitlab_server_key_collision`.
    """
    return re.sub(r"[^A-Za-z0-9_]", "_", gitlab_server_key(server).upper())


def gitlab_server_key_collision(servers: Iterable[str]) -> tuple[str, str, str, str] | None:
    """Detect distinct GitLab servers that would collapse onto one key.

    ``gitlab_server_key`` maps both ``.`` and ``-`` to ``-``, so the distinct
    hosts ``gitlab.com`` and ``gitlab-com`` normalize to the same keychain
    service. The staged env-var suffix
    (:func:`gitlab_server_env_suffix`) collapses even more — it also folds
    case, so ``gitlab.com`` and ``GITLAB.COM`` share a ``GITLAB_TOKEN_*``
    variable — so both namespaces are compared: either collision crosses
    credentials between instances (one instance's read PAT echoed by the
    other host's credential helper). Returns ``(first_server, second_server,
    shared_value, shared_kind)`` for the first colliding pair — where
    ``shared_kind`` is ``"keychain service"`` or ``"staged env var"`` — or
    ``None`` when all servers stay distinct. Callers reject the
    configuration instead of crossing credentials between instances.
    """
    seen: dict[str, str] = {}
    suffixes: dict[str, str] = {}
    hosts: set[str] = set()
    for server in sorted(set(servers)):
        host = gitlab_server_host(server)
        if host in hosts:
            # Same server in two spellings (bare vs URL form) — not a
            # collision, it genuinely is one instance.
            continue
        key = gitlab_server_key(server)
        if key in seen:
            return seen[key], server, key, "keychain service"
        suffix = gitlab_server_env_suffix(server)
        if suffix in suffixes:
            return suffixes[suffix], server, suffix, "staged env var"
        seen[key] = server
        suffixes[suffix] = server
        hosts.add(host)
    return None


def gitlab_project_key(project: str) -> str:
    """Encode a GitLab project path (``group/sub/project``) for service names.

    The path is percent-encoded (``/`` → ``%2F``) so distinct projects can
    never collide onto one keychain service — ``team/one`` and ``team-one``
    stay distinct keys. Leading/trailing slashes are stripped.
    """
    return urllib.parse.quote(project.strip("/"), safe="-._~")


class _SubConfig(BaseModel):
    """Base for nested config sections.

    Deliberately a plain BaseModel, not BaseSettings: nested sections are data
    populated by the TOML source and the parent's documented
    ``SANDBOXCTL_<SECTION>__<FIELD>`` env interface. As BaseSettings they
    additionally read *bare* env vars matching field names — an unrelated
    ``AGENT=1`` exported by a coding-agent harness leaked into
    ``[defaults].agent`` and broke every profile load (#247).
    """

    model_config = SettingsConfigDict(extra="ignore")


class IdentityConfig(_SubConfig):
    user_name: str = ""
    user_email: str = ""


class GatewayEntry(_SubConfig):
    """A named gateway reference (005 multi-gateway).

    References a gateway registered with openshell (which owns endpoint,
    TLS, and OIDC material in ~/.config/openshell/gateways/<name>/) —
    deliberately carries no endpoint/credential fields (constitution III).
    """

    # openshell-registered gateway name; default: the [gateways] key itself.
    openshell_name: str | None = None
    # Type hint: Kubernetes-hosted gateway (drives diagnostics/derivation).
    kubernetes: bool = False


class DefaultsConfig(_SubConfig):
    model: str = "claude-sonnet-4-20250514"
    theme: str = "dark"
    zoom: int = -1
    # Host-wide coding agent for profiles that don't set their own `agent`
    # key (#247): "opencode" (default) or "pi". Validated when merged into a
    # Profile at load time.
    agent: str = "opencode"


class ProvidersConfig(_SubConfig):
    vertex_project_id: str = ""
    vertex_region: str = "global"


class PathsConfig(_SubConfig):
    ssh_key: Path = Field(default_factory=lambda: Path.home() / ".ssh" / "sandboxctl_ed25519")
    ca_bundle: Path | None = None

    @model_validator(mode="after")
    def _expand_paths(self) -> PathsConfig:
        if "~" in str(self.ssh_key):
            object.__setattr__(self, "ssh_key", self.ssh_key.expanduser())
        if self.ca_bundle and "~" in str(self.ca_bundle):
            object.__setattr__(self, "ca_bundle", self.ca_bundle.expanduser())
        return self


class KeychainConfig(_SubConfig):
    github_service: str = "sandboxctl-github-token"
    gitlab_service: str = "sandboxctl-gitlab-token"
    # Scoped GitLab credential services (#392): per-server patterns.
    # ``{server}`` is the GitLab hostname with dots replaced by hyphens;
    # ``{project}`` is the project path with ``/`` percent-encoded as ``%2F``.
    gitlab_read_service: str = "sandboxctl-gitlab-read-{server}"
    gitlab_bootstrap_service: str = "sandboxctl-gitlab-bootstrap-{server}"
    gitlab_project_service: str = "sandboxctl-gitlab-project-{server}-{project}"

    @model_validator(mode="after")
    def _validate_gitlab_patterns(self) -> KeychainConfig:
        """Fail closed on patterns missing their placeholders.

        A ``gitlab_read_service`` without ``{server}`` would collapse every
        server onto one keychain entry, silently crossing credentials between
        instances — reject the configuration instead. Unknown placeholders
        (e.g. ``{env}``) are rejected too: they pass this check but raise
        ``KeyError`` when the pattern is formatted inside doctor/setup.
        """
        for field_name, pattern, required in (
            ("gitlab_read_service", self.gitlab_read_service, {"server"}),
            ("gitlab_bootstrap_service", self.gitlab_bootstrap_service, {"server"}),
            ("gitlab_project_service", self.gitlab_project_service, {"server", "project"}),
        ):
            if "{{" in pattern or "}}" in pattern:
                # Escaped braces slip past the ``{\w+}`` scan below but render
                # literally at format() time, collapsing every server onto one
                # keychain service — reject them so the gate stays fail-closed.
                msg = (
                    f"keychain.{field_name} must not contain escaped braces "
                    f"('{{' or '}}') — use single braces around placeholders: {pattern!r}"
                )
                raise ValueError(msg)
            found = set(re.findall(r"\{(\w+)\}", pattern))
            # Unbalanced braces (``{server}-}``) pass the placeholder scan
            # but raise an unhandled ValueError when the pattern is
            # formatted at runtime — reject them here so a hand-edited
            # misconfiguration fails at config-load time instead.
            residual = re.sub(r"\{\w+\}", "", pattern)
            if "{" in residual or "}" in residual:
                msg = (
                    f"keychain.{field_name} contains an unbalanced brace — every brace "
                    f"must belong to a recognized placeholder: {pattern!r}"
                )
                raise ValueError(msg)
            missing = required - found
            if missing:
                msg = f"keychain.{field_name} must contain '{{{sorted(missing)[0]}}}': {pattern!r}"
                raise ValueError(msg)
            unknown = found - required
            if unknown:
                msg = (
                    f"keychain.{field_name} contains unsupported placeholder(s) "
                    f"{sorted(unknown)}; only {sorted(required)} are supported: {pattern!r}"
                )
                raise ValueError(msg)
        return self


class TlsConfig(_SubConfig):
    ca_paths: list[Path] = Field(default_factory=list)

    @model_validator(mode="after")
    def _expand_paths(self) -> TlsConfig:
        expanded = [p.expanduser() if "~" in str(p) else p for p in self.ca_paths]
        object.__setattr__(self, "ca_paths", expanded)
        return self


class BackupConfig(_SubConfig):
    extra_paths: list[str] = Field(default_factory=list)


class MlflowConfig(_SubConfig):
    tracking_uri: str = "http://localhost:5050"
    managed: bool = True
    data_dir: Path = Field(default_factory=lambda: Path.home() / ".config" / "sandboxctl" / "mlflow-data")
    port: int = 5050

    @model_validator(mode="after")
    def _validate_and_expand(self) -> MlflowConfig:
        from urllib.parse import urlparse

        # Expand tilde in data_dir
        if "~" in str(self.data_dir):
            object.__setattr__(self, "data_dir", self.data_dir.expanduser())

        # Reject parent traversal in data_dir
        for part in self.data_dir.parts:
            if part == "..":
                msg = f"data_dir cannot contain parent directory traversal: {self.data_dir}"
                raise ValueError(msg)

        # Validate port range
        if not (1 <= self.port <= 65535):
            msg = f"port must be between 1 and 65535, got {self.port}"
            raise ValueError(msg)

        # Validate tracking_uri scheme
        parsed = urlparse(self.tracking_uri)
        if parsed.scheme not in ("http", "https"):
            msg = f"tracking_uri scheme must be http or https, got {parsed.scheme}"
            raise ValueError(msg)

        return self


class HerdrConfig(_SubConfig):
    """The ``[herdr]`` section: herdr integration settings and opt-outs (#317, #378).

    ``enabled`` defaults to false — herdr integration stays opt-in even
    though the interop is live-validated against 0.9.5 (the end-to-end live
    smoke is itself opt-in via ``SANDBOXCTL_HERDR_LIVE``). Whether one
    ``open`` invocation activates integration is resolved by
    :func:`resolve_herdr_enabled` with the precedence
    ``[herdr] enabled`` < ``SANDBOXCTL_HERDR_ENABLED`` /
    ``SANDBOXCTL_NO_HERDR`` < ``--herdr`` / ``--no-herdr`` (the explicit
    ``--no-herdr`` always wins) — plus a ``HERDR_ENV=1`` / ``TERM_PROGRAM=herdr`` auto-detection
    layer (#378) that activates integration for an agent-mode open run
    inside a herdr pane regardless of this flag (an explicit
    ``SANDBOXCTL_HERDR_ENABLED=0`` still opts out of it, as does the
    persistent ``auto_in_pane = false``). The ``layout``
    key picks which layout an integration-on open builds: ``"pane"``
    (the default, #378) puts the agent alone in the workspace's root
    pane; ``"cockpit"`` keeps the 2-pane agent + sandbox shell layout
    (#314).
    """

    # Auto-activate herdr integration for a plain `open <name>` in an agent
    # mode (opencode/pi/claude). Non-agent modes (--shell, --code, ...) never do.
    enabled: bool = False
    # Persistent opt-out of the `HERDR_ENV=1` / `TERM_PROGRAM=herdr` in-pane auto-detection (#380
    # review): `false` keeps a plain agent-mode open inside a herdr pane
    # plain — no per-invocation env switch needed. An explicit
    # `--herdr`/`--herdr-cockpit` still works; a human typing it is the
    # strongest signal.
    auto_in_pane: bool = True
    # Which layout an integration-on open builds (#378): "pane" puts the
    # agent alone in the workspace's root pane (the default herdr mode);
    # "cockpit" keeps the 2-pane agent + sandbox shell layout. The
    # `--herdr-cockpit` flag overrides it per invocation.
    layout: str = "pane"
    # Explicit herdr binary — an absolute path or a PATH name. Empty (the
    # default) discovers `herdr` on PATH at call time.
    binary: str = ""
    # Minimum herdr version the cockpit requires (dotted, >= 2 components).
    min_version: str = "0.9.5"
    # Fraction of the terminal width given to the right-hand (shell) pane —
    # cockpit layout only: explicitly setting it while the layout resolves
    # to "pane" warns at load time (the key is inert there, #380 review).
    right_ratio: float = 0.38
    # Attach the herdr TUI (the bare `herdr --session sandboxctl`) in the
    # current terminal after building/focusing the workspace.
    attach_on_open: bool = True
    # Deferred future key (#317 review): extra panes beyond the layout's
    # fixed panes. Accepted by the schema so a config carrying it keeps
    # working, and warned about — never silently honored. When implemented
    # it folds into `layout` (#378): layout is the single key that will
    # describe the pane configuration.
    extra_panes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_and_expand(self) -> HerdrConfig:
        if self.layout not in ("pane", "cockpit"):
            raise ValueError(
                f"herdr.layout must be 'pane' (agent alone, the default) or 'cockpit' "
                f"(agent + sandbox shell), got {self.layout!r}"
            )
        if not 0.1 <= self.right_ratio <= 0.9:
            raise ValueError(
                f"herdr.right_ratio must be between 0.1 and 0.9 (the fraction of the "
                f"terminal width given to the right-hand shell pane), got {self.right_ratio}"
            )
        if not re.fullmatch(r"\d+(?:\.\d+)+", self.min_version):
            raise ValueError(
                f"herdr.min_version must be a dotted version with at least two components "
                f"(e.g. '0.9.5'), got {self.min_version!r}"
            )
        auto_resolved_cockpit = "right_ratio" in self.model_fields_set and "layout" not in self.model_fields_set
        if auto_resolved_cockpit:
            # `right_ratio` only sizes the cockpit layout's shell pane, and
            # before the single-pane flip (#378) it was load-bearing for
            # every integration-on open: a config that sets it without
            # naming a layout had the 2-pane cockpit. Auto-resolve the
            # cockpit so the config's shape does not silently change (#380
            # review), and disclose the auto-resolution — with the way to
            # adopt the single-pane workspace — at load time.
            object.__setattr__(self, "layout", "cockpit")
            warnings.warn(
                "herdr.right_ratio only sizes the cockpit layout, and no herdr.layout was named — "
                'herdr.layout was auto-resolved to "cockpit" so the config keeps building the '
                '2-pane cockpit it had before the single-pane default; set herdr.layout = "pane" '
                "for the single-pane workspace",
                UserWarning,
                stacklevel=2,
            )
        if self.enabled and "layout" not in self.model_fields_set and not auto_resolved_cockpit:
            # Migration notice (#378): before the single-pane workspace became
            # the default, `[herdr] enabled = true` built the 2-pane cockpit —
            # and `right_ratio` sized its shell pane. A config that enabled
            # herdr without naming a layout silently changes shape, so the
            # flip is disclosed at load time with the way to keep the cockpit.
            # (A config whose cockpit was auto-resolved from `right_ratio`
            # above keeps its old shape, so its disclosure is that warning.)
            warnings.warn(
                "herdr.enabled = true now builds the single-pane workspace (the agent alone "
                'by default; it used to build the 2-pane cockpit) — set herdr.layout = "cockpit" '
                "to keep the cockpit layout",
                UserWarning,
                stacklevel=2,
            )
        if "right_ratio" in self.model_fields_set and self.layout == "pane":
            # `right_ratio` only sizes the cockpit layout's shell pane, so it
            # is inert while the layout resolves to "pane" — previously it was
            # load-bearing for every integration-on open (#380 review). Warn
            # whenever the key is explicitly set, regardless of `enabled`: a
            # config that disables herdr would otherwise learn the key does
            # nothing only after flipping herdr on later. (A config that names
            # neither key never gets here: `right_ratio` alone auto-resolves
            # the cockpit above instead.)
            warnings.warn(
                "herdr.right_ratio only sizes the cockpit layout's shell pane; it has no effect "
                'while herdr.layout is "pane" (the default) — set herdr.layout = "cockpit" '
                "for it to apply",
                UserWarning,
                stacklevel=2,
            )
        if self.binary:
            if any(character in self.binary for character in "\x00\n\r\t"):
                raise ValueError(f"herdr.binary must be a path string without control characters, got {self.binary!r}")
            if self.binary.startswith("~"):
                object.__setattr__(self, "binary", str(Path(self.binary).expanduser()))
        if self.extra_panes:
            # Deferred, not rejected: a config carrying the future key must
            # keep loading on every sandboxctl version — but the user must
            # also learn it does nothing yet (#317 review).
            warnings.warn(
                "herdr.extra_panes is not implemented yet; ignoring the configured panes — "
                "when implemented they will fold into herdr.layout (a layout is 'pane': "
                "agent alone (the default), or 'cockpit': agent + sandbox shell)",
                UserWarning,
                stacklevel=2,
            )
        return self


class CustomProviderConfig(_SubConfig):
    """A generic OpenAI-compatible inference provider (#178, #205)."""

    # Endpoint base URL. HTTPS only — API keys must never traverse plaintext HTTP.
    base_url: str
    # Friendly name shown in OpenCode's model picker. Defaults to the provider id.
    display_name: str = ""
    # Optional allowlist of model IDs selectable as <provider-id>/<model-id>.
    models: list[str] = Field(default_factory=list)
    # Optional per-model context window sizes (tokens). Without these,
    # opencode's fallback assumes 200k for unknown models — silently
    # truncating planning for large-context models (e.g. the 1M-context
    # EnMaaS free tier) inside sandboxes.
    context_windows: dict[str, int] = Field(default_factory=dict)
    # Env var injected into the sandbox holding the API key. Defaults to the
    # uppercased provider id (non-alphanumeric → "_") plus "_API_KEY".
    api_key_env: str = ""
    # Credential-store service name. Defaults to sandboxctl-<id>-api-key.
    keychain_service: str = ""
    # Opt in to a pi built-in provider id (for example ``anthropic`` or
    # ``openai``). Without this, pi staging rejects a colliding id because
    # pi overlays models.json onto its built-in catalog: the provider's key
    # and endpoint would also authenticate the built-in models that the
    # profile never configured.
    builtin_override: bool = False


def normalized_openai_account_alias(account: str) -> tuple[str, str]:
    """Return the provider id and env-var suffix an OpenAI account name produces.

    Account names are not used verbatim: the generated provider id lowercases
    the name and replaces every non-``[a-z0-9-]`` character with ``-``, while
    the injected credential suffix uppercases it and replaces every
    non-``[A-Z0-9]`` character with ``_``. Distinct names can therefore
    collapse onto the same provider/env, so callers must compare the
    normalized values, not the raw strings.
    """
    provider_id = re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")
    env_suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
    return provider_id, env_suffix


def validate_openai_account_aliases(accounts: list[str]) -> None:
    """Reject OpenAI account names that normalize to the same alias.

    ``work-us`` and ``work_us`` are different raw names but generate the same
    ``openai-work-us`` provider block and ``OPENAI_API_KEY_WORK_US`` variable.
    Generating both would make the second account silently overwrite the
    first. Validation happens before any provisioning or secret injection.
    """
    by_provider: dict[str, str] = {}
    by_env: dict[str, str] = {}
    for account in accounts:
        provider_id, env_suffix = normalized_openai_account_alias(account)
        provider_owner = by_provider.get(provider_id)
        if provider_owner is not None:
            raise ValueError(
                f"opencode.openai_accounts entries {provider_owner!r} and {account!r} normalize to "
                f"the same provider id {provider_id!r}; account names must remain distinct after "
                "lowercasing and replacing non-alphanumeric characters with '-'"
            )
        env_owner = by_env.get(env_suffix)
        if env_owner is not None:
            raise ValueError(
                f"opencode.openai_accounts entries {env_owner!r} and {account!r} normalize to the "
                f"same credential variable OPENAI_API_KEY_{env_suffix}; account names must remain "
                "distinct after uppercasing and replacing non-alphanumeric characters with '_'"
            )
        by_provider[provider_id] = account
        by_env[env_suffix] = account


def validate_openai_provider_id_collisions(
    accounts: list[str],
    custom_provider_ids: Iterable[str],
) -> None:
    """Reject custom providers that collide with an OpenAI account's alias.

    An account ``work`` generates the OpenCode provider id ``openai-work``.
    A custom provider with the same id would be merged after the generated
    account block and silently replace its endpoint, so that account's model
    references would route to the custom endpoint while its key stayed in the
    account's environment variable. Reject the collision before provisioning
    or secret injection; renaming either the account or the provider keeps
    both independently addressable.
    """
    custom_ids = set(custom_provider_ids or {})
    for account in accounts:
        provider_id, _ = normalized_openai_account_alias(account)
        if provider_id in custom_ids:
            raise ValueError(
                f"opencode.custom_providers.{provider_id} collides with the provider id generated "
                f"from opencode.openai_accounts entry {account!r}; both resolve to provider id "
                f"{provider_id!r}, so the custom endpoint would silently receive that account's "
                "provider traffic. Rename the custom provider or the OpenAI account so they remain "
                "distinct before provisioning"
            )


class OpencodeConfig(_SubConfig):
    # Named OpenAI accounts. Each name maps to a host keychain entry
    # "sandboxctl-openai-<name>"; the key is injected into the sandbox as
    # OPENAI_API_KEY_<NAME> (uppercased), and the first account also sets
    # OPENAI_API_KEY (opencode's built-in openai provider default). #129
    openai_accounts: list[str] = Field(default_factory=list)
    # Optional per-account model IDs exposed by generated OpenCode providers.
    # Accounts without an entry use the backward-compatible curated list.
    openai_models: dict[str, list[str]] = Field(default_factory=dict)
    # Stage the OpenCode Go API key from the host credential store.
    go: bool = False
    # Generic OpenAI-compatible inference providers keyed by provider id (#178, #205).
    custom_providers: dict[str, CustomProviderConfig] = Field(default_factory=dict)
    # Restrict auto-discovered providers. enabled_providers is an allowlist;
    # disabled_providers wins when an id appears in both lists.
    enabled_providers: list[str] = Field(default_factory=list)
    disabled_providers: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_openai_models(self) -> OpencodeConfig:
        account_pattern = re.compile(r"^[a-zA-Z0-9._/-]+$")
        model_pattern = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
        accounts = self.openai_accounts
        if len(accounts) != len(set(accounts)):
            raise ValueError("opencode.openai_accounts must not contain duplicates")
        invalid_accounts = [account for account in accounts if not account_pattern.fullmatch(account)]
        if invalid_accounts:
            raise ValueError(f"Invalid OpenAI account name(s): {', '.join(invalid_accounts)}")
        validate_openai_account_aliases(accounts)

        unknown_accounts = sorted(set(self.openai_models) - set(accounts))
        if unknown_accounts:
            raise ValueError(
                "opencode.openai_models contains accounts not listed in openai_accounts: " + ", ".join(unknown_accounts)
            )
        for account, models in self.openai_models.items():
            if not models:
                raise ValueError(f"opencode.openai_models.{account} must contain at least one model ID")
            if len(models) != len(set(models)):
                raise ValueError(f"opencode.openai_models.{account} must not contain duplicate model IDs")
            invalid_models = [model for model in models if not model_pattern.fullmatch(model)]
            if invalid_models:
                raise ValueError(f"Invalid OpenAI model ID(s) for account '{account}': {', '.join(invalid_models)}")
        return self

    @model_validator(mode="after")
    def _validate_custom_providers(self) -> OpencodeConfig:
        from urllib.parse import urlparse

        id_pattern = re.compile(r"^[a-z0-9]([a-z0-9._-]{1,31})$")
        # Custom provider model IDs may contain "/" and uppercase — namespaced
        # upstream IDs such as EnMaaS's "rits/zai-org/glm-5-3" and
        # "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017" are sent verbatim to
        # the endpoint, and OpenCode's model references allow slashes in the
        # part after the provider prefix.
        model_pattern = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$")
        env_pattern = re.compile(r"^[A-Z][A-Z0-9_]*$")
        service_pattern = re.compile(r"^[a-zA-Z0-9._/-]+$")

        invalid_ids = [pid for pid in self.custom_providers if not id_pattern.fullmatch(pid)]
        if invalid_ids:
            raise ValueError(f"Invalid custom provider id(s): {', '.join(invalid_ids)}")
        # An account alias and a custom provider id are only ambiguous on the
        # OpenCode path (generated ``openai-<account>`` blocks share its
        # provider namespace). pi treats the account as a built-in ``openai``
        # entry and each custom provider as a distinct provider, so the
        # collision is enforced at OpenCode create/doctor staging rather than
        # here, where it would reject an otherwise valid pi-only config.
        for pid, provider in self.custom_providers.items():
            parsed = urlparse(provider.base_url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError(
                    f"opencode.custom_providers.{pid}.base_url must be an HTTPS URL with a host "
                    f"(e.g. https://host.example.com/api/v1), got '{provider.base_url}'"
                )
            if len(provider.models) != len(set(provider.models)):
                raise ValueError(f"opencode.custom_providers.{pid}.models must not contain duplicate model IDs")
            invalid_models = [model for model in provider.models if not model_pattern.fullmatch(model)]
            if invalid_models:
                raise ValueError(f"Invalid model ID(s) for custom provider '{pid}': {', '.join(invalid_models)}")
            if provider.api_key_env and not env_pattern.fullmatch(provider.api_key_env):
                raise ValueError(
                    f"opencode.custom_providers.{pid}.api_key_env must be an uppercase env var name "
                    f"([A-Z][A-Z0-9_]*), got '{provider.api_key_env}'"
                )
            if provider.keychain_service and not service_pattern.fullmatch(provider.keychain_service):
                raise ValueError(f"Invalid keychain_service for custom provider '{pid}': {provider.keychain_service}")
            for model, window in provider.context_windows.items():
                if window <= 0:
                    raise ValueError(
                        f"opencode.custom_providers.{pid}.context_windows.{model} must be a positive integer "
                        f"(tokens), got {window!r}"
                    )
            if provider.models:
                unknown = sorted(set(provider.context_windows) - set(provider.models))
                if unknown:
                    raise ValueError(
                        f"opencode.custom_providers.{pid}.context_windows contains model(s) not listed in "
                        f"opencode.custom_providers.{pid}.models: {', '.join(unknown)}"
                    )
        return self


@dataclasses.dataclass(frozen=True)
class ResolvedCustomProvider:
    """A custom OpenAI-compatible provider with all defaults materialized."""

    id: str
    display_name: str
    base_url: str
    models: tuple[str, ...]
    api_key_env: str
    keychain_service: str
    # Per-model context window sizes (tokens); empty when unconfigured.
    context_windows: dict[str, int] = dataclasses.field(default_factory=dict)
    # Explicit opt-in for a pi built-in provider id (see CustomProviderConfig).
    builtin_override: bool = False


def resolved_custom_providers(opencode: OpencodeConfig) -> dict[str, ResolvedCustomProvider]:
    """Materialize custom OpenAI-compatible providers for an opencode config (#178, #205).

    An explicit ``[opencode.custom_providers.<id>]`` declaration is resolved with its
    defaults filled in.
    """
    custom_providers = getattr(opencode, "custom_providers", {})
    if not isinstance(custom_providers, dict):
        custom_providers = {}
    resolved: dict[str, ResolvedCustomProvider] = {}
    for provider_id, provider in custom_providers.items():
        api_key_env = provider.api_key_env or re.sub(r"[^A-Z0-9]", "_", provider_id.upper()) + "_API_KEY"
        resolved[provider_id] = ResolvedCustomProvider(
            id=provider_id,
            display_name=provider.display_name or provider_id,
            base_url=provider.base_url,
            models=tuple(provider.models),
            api_key_env=api_key_env,
            keychain_service=provider.keychain_service or f"sandboxctl-{provider_id}-api-key",
            context_windows=dict(getattr(provider, "context_windows", {}) or {}),
            builtin_override=bool(getattr(provider, "builtin_override", False)),
        )
    return resolved


class SandboxctlConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SANDBOXCTL_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    config_dir: Path = Field(default_factory=_default_config_dir)
    profiles_dir: Path | None = None

    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    gateways: dict[str, GatewayEntry] = Field(default_factory=dict)
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    providers: ProvidersConfig = Field(default_factory=ProvidersConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    keychain: KeychainConfig = Field(default_factory=KeychainConfig)
    tls: TlsConfig = Field(default_factory=TlsConfig)
    backup: BackupConfig = Field(default_factory=BackupConfig)
    mlflow: MlflowConfig = Field(default_factory=MlflowConfig)
    opencode: OpencodeConfig = Field(default_factory=OpencodeConfig)
    herdr: HerdrConfig = Field(default_factory=HerdrConfig)

    _config_dir_override: ClassVar[Path | None] = None

    @model_validator(mode="after")
    def _resolve_profiles_dir(self) -> SandboxctlConfig:
        if self.profiles_dir is None:
            object.__setattr__(self, "profiles_dir", self.config_dir / "profiles")
        return self

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: Any,
        env_settings: Any,
        dotenv_settings: Any,
        file_secret_settings: Any,
    ) -> tuple[Any, ...]:
        # An explicitly supplied config_dir must also select its TOML source.
        # Without this, SandboxctlConfig(config_dir=...) still read the host's
        # default config.toml, surprising callers and contaminating tests.
        init_values = getattr(init_settings, "init_kwargs", {})
        config_dir = init_values.get("config_dir")
        toml_path = Path(config_dir) / "config.toml" if config_dir else cls._resolve_toml_path()
        sources = [init_settings, env_settings]
        if toml_path and toml_path.is_file():
            sources.append(TomlConfigSettingsSource(settings_cls, toml_file=toml_path))
        return tuple(sources)

    @classmethod
    def _resolve_toml_path(cls) -> Path | None:
        if cls._config_dir_override:
            return cls._config_dir_override / "config.toml"
        return _default_config_dir() / "config.toml"

    # Convenience accessors for flat access patterns used by callers
    @property
    def git_user_name(self) -> str:
        return self.identity.user_name

    @property
    def git_user_email(self) -> str:
        return self.identity.user_email

    @property
    def default_model(self) -> str:
        return self.defaults.model

    @property
    def default_theme(self) -> str:
        return self.defaults.theme

    @property
    def default_zoom(self) -> int:
        return self.defaults.zoom

    @property
    def vertex_project_id(self) -> str:
        return self.providers.vertex_project_id

    @property
    def vertex_region(self) -> str:
        return self.providers.vertex_region

    @property
    def ssh_key(self) -> Path:
        return self.paths.ssh_key

    @property
    def ca_bundle(self) -> Path | None:
        return self.paths.ca_bundle

    @property
    def keychain_github(self) -> str:
        return self.keychain.github_service

    @property
    def keychain_gitlab(self) -> str:
        return self.keychain.gitlab_service

    def keychain_gitlab_read(self, server: str) -> str:
        """Keychain service for a server's read PAT (staged as GITLAB_TOKEN)."""
        return self.keychain.gitlab_read_service.format(server=gitlab_server_key(server))

    def keychain_gitlab_bootstrap(self, server: str) -> str:
        """Keychain service for a server's host-only bootstrap PAT (never staged)."""
        return self.keychain.gitlab_bootstrap_service.format(server=gitlab_server_key(server))

    def keychain_gitlab_project(self, server: str, project: str) -> str:
        """Keychain service for a server's per-project access token."""
        return self.keychain.gitlab_project_service.format(
            server=gitlab_server_key(server),
            project=gitlab_project_key(project),
        )

    @property
    def ca_paths(self) -> list[Path]:
        return self.tls.ca_paths

    @property
    def backup_extra_paths(self) -> list[str]:
        return self.backup.extra_paths

    @property
    def mlflow_tracking_uri(self) -> str:
        return self.mlflow.tracking_uri


# ---------------------------------------------------------------------------
# Herdr cockpit resolution (#317)
# ---------------------------------------------------------------------------

#: Runtime kill-switch: when truthy, no `open` builds a Herdr workspace
#: (beats `[herdr] enabled` and `SANDBOXCTL_HERDR_ENABLED`; the explicit
#: ``--herdr`` CLI flag still wins — a human typing it is the strongest
#: possible signal). A runtime switch, not a config key.
HERDR_ENV_KILL_SWITCH = "SANDBOXCTL_NO_HERDR"

#: Runtime enable-switch: force the workspace on without touching config.toml.
HERDR_ENV_ENABLED_SWITCH = "SANDBOXCTL_HERDR_ENABLED"

#: herdr sets ``HERDR_ENV=1`` in every pane it runs (#378), and always
#: identifies its panes with ``TERM_PROGRAM=herdr``. An agent-mode ``open``
#: that sees either signal is running inside a herdr pane, so herdr
#: integration auto-activates there regardless of ``[herdr] enabled`` —
#: the user is already inside herdr, and agent presence is free.
HERDR_ENV_VAR = "HERDR_ENV"

#: The terminal-identity signal herdr sets in its panes. Some herdr builds
#: (0.9.5 observed) do not export ``HERDR_ENV`` to an interactive pane
#: shell, so ``TERM_PROGRAM=herdr`` is the reliable in-pane signal (#387).
TERM_PROGRAM_VAR = "TERM_PROGRAM"
HERDR_TERM_PROGRAM = "herdr"

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSEY_ENV_VALUES = frozenset({"0", "false", "no", "off"})

#: The note printed when a requested workspace was suppressed because the
#: context is non-interactive: a workspace is never spawned there.
HERDR_INERT_NOTE = (
    "NOTE: the Herdr workspace was not started — no interactive terminal was detected "
    "(non-TTY or CI context), and a workspace is never spawned there. "
    "Run `sandboxctl open <name> --herdr` from an interactive terminal to use it."
)


@dataclasses.dataclass(frozen=True)
class HerdrOpenDecision:
    """The effective Herdr decision for one ``open`` invocation.

    ``source`` names the highest-precedence layer that expressed an opinion:
    ``"cli-no-herdr"``, ``"cli-herdr"``, ``"env-kill-switch"``,
    ``"herdr-env"``, ``"env"``, ``"config"``, or ``"default"`` (nothing
    asked for integration).

    ``layout`` is the layout dimension (#378): ``"pane"`` — the agent alone
    in the workspace's root pane (the default herdr mode) — or
    ``"cockpit"`` — the 2-pane agent + sandbox shell layout. Resolved from
    ``--herdr-cockpit`` over ``[herdr] layout``; only meaningful when
    ``enabled``.
    """

    enabled: bool
    source: str
    #: Set when a requested workspace was suppressed by the non-TTY/CI gate:
    #: the caller prints it so the silence is explained, never mysterious.
    note: str | None = None
    #: ``"pane"`` or ``"cockpit"`` — which layout an integration-on open
    #: builds (#378).
    layout: str = "pane"


def _env_bool(name: str) -> bool | None:
    """Parse a runtime env switch: ``True``/``False``, or ``None`` when unset.

    A value that is neither a recognized truthy nor falsey string is a loud
    ``ValueError`` — a mistyped kill-switch must never silently read as off.
    """
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return None
    value = raw.strip().lower()
    if value in _TRUTHY_ENV_VALUES:
        return True
    if value in _FALSEY_ENV_VALUES:
        return False
    raise ValueError(f"{name} must be a boolean (1/true/yes/on or 0/false/no/off), got {raw!r}")


def in_herdr_pane() -> bool:
    """Whether this process is running inside one of the user's herdr panes.

    ``HERDR_ENV=1`` is herdr's documented marker, but herdr 0.9.5 does not
    export it to an interactive pane shell in every build — the terminal
    identity it always sets is ``TERM_PROGRAM=herdr``. Accept either, with
    an explicit ``HERDR_ENV=0`` still winning as an opt-out (#387).

    Only the host-side process matters: this is consulted by ``open``
    before it launches anything, never inside the sandbox.
    """
    raw = os.environ.get(HERDR_ENV_VAR)
    if raw is not None and raw.strip():
        return raw.strip().lower() in _TRUTHY_ENV_VALUES
    return os.environ.get(TERM_PROGRAM_VAR, "").strip().lower() == HERDR_TERM_PROGRAM


def _stdout_isatty() -> bool:
    """Whether stdout is an interactive terminal (injectable for tests)."""
    return bool(sys.stdout.isatty())


def _stdin_isatty() -> bool:
    """Whether stdin is an interactive terminal (injectable for tests)."""
    return bool(sys.stdin.isatty())


#: CI environments export these; any truthy one means "never spawn a workspace".
_CI_ENV_VARS = ("CI", "GITLAB_CI", "GITHUB_ACTIONS")


def _ci_detected() -> bool:
    """Whether a CI environment is detected (injectable for tests).

    A falsey value (``CI=0``, ``CI=false``, ...) explicitly means *not* CI —
    the same boolean parsing as the herdr runtime switches — while any other
    non-empty value (``true``, a runner name, ...) counts as CI.
    """
    for name in _CI_ENV_VARS:
        raw = os.environ.get(name)
        if raw is None or raw.strip() == "":
            continue
        if raw.strip().lower() in _FALSEY_ENV_VALUES:
            continue
        return True
    return False


def _gate_herdr_interactive(
    is_tty: bool | None,
    ci: bool | None,
    source: str,
    layout: str = "pane",
) -> HerdrOpenDecision:
    """Gate an *on* decision on an interactive context.

    A workspace build needs the terminal — its panes write to stdout and the
    attached TUI reads stdin — so **both** must be TTYs, and a
    non-interactive context must never end up auto-starting a herdr server.
    Any layer that resolves *on* — an explicit ``--herdr`` included — is
    therefore inert with a printable note instead.
    """
    if is_tty is None:
        is_tty = _stdout_isatty() and _stdin_isatty()
    if ci is None:
        ci = _ci_detected()
    if not is_tty or ci:
        return HerdrOpenDecision(False, source, note=HERDR_INERT_NOTE, layout=layout)
    return HerdrOpenDecision(True, source, layout=layout)


def resolve_herdr_enabled(
    config: SandboxctlConfig,
    cli_herdr: bool = False,
    cli_no_herdr: bool = False,
    *,
    cli_cockpit: bool = False,
    agent_mode: bool = True,
    is_tty: bool | None = None,
    ci: bool | None = None,
) -> HerdrOpenDecision:
    """Resolve whether this ``open`` invocation activates herdr integration (#317, #378).

    Precedence, highest first:

    1. ``--no-herdr`` — the explicit opt-out, always wins;
    2. ``--herdr`` / ``--herdr-cockpit`` — the explicit opt-ins (beat every
       env switch);
    3. ``SANDBOXCTL_NO_HERDR`` — the env kill-switch;
    4. ``SANDBOXCTL_HERDR_ENABLED=0`` — an explicit env opt-out, which also
       beats the in-pane auto-detection below (a user who forced herdr off
       for their shell/profile meant it there too);
    5. ``HERDR_ENV=1`` / ``TERM_PROGRAM=herdr`` — auto-detection (#378): agent-mode only, inside a
       herdr pane; ``[herdr] auto_in_pane = false`` is the persistent
       opt-out for exactly this layer;
    6. ``SANDBOXCTL_HERDR_ENABLED=1`` — the env enable-switch;
    7. ``[herdr] enabled`` — the config default.

    Every layer that resolves *on* — the ``HERDR_ENV`` auto-detection
    included — is then gated on an interactive context (stdout **and**
    stdin must both be TTYs, and no CI environment may be detected):
    non-TTY or CI stays inert (``enabled=False`` plus a printable
    ``note``) and never spawns a herdr server or re-execs for the
    detection hint. An open inside a real herdr pane is interactive, so
    the in-pane flow is unchanged there. Raises ``ValueError`` for an
    unparseable runtime env value so a mistyped switch fails loudly.

    The layout dimension (#378): ``"cockpit"`` when ``--herdr-cockpit`` is
    given or ``[herdr] layout = "cockpit"``, else ``"pane"`` — the flag
    beats the config like every other CLI flag.
    """
    layout = "cockpit" if cli_cockpit or config.herdr.layout == "cockpit" else "pane"
    if cli_no_herdr:
        return HerdrOpenDecision(False, "cli-no-herdr", layout=layout)
    if cli_herdr or cli_cockpit:
        return _gate_herdr_interactive(is_tty, ci, "cli-herdr", layout=layout)
    if _env_bool(HERDR_ENV_KILL_SWITCH) is True:
        return HerdrOpenDecision(False, "env-kill-switch", layout=layout)
    env_enabled = _env_bool(HERDR_ENV_ENABLED_SWITCH)
    if env_enabled is False:
        # An explicit env opt-out beats the in-pane auto-detection below:
        # `SANDBOXCTL_HERDR_ENABLED=0` is the documented force-off switch,
        # so silently ignoring it inside a herdr pane would strand a user
        # who cannot reach for --no-herdr there.
        return HerdrOpenDecision(False, "env", layout=layout)
    if agent_mode and config.herdr.auto_in_pane and in_herdr_pane():
        # Inside a herdr pane (#378): integration is free — the server is
        # up and an in-pane open never spawns or attaches anything — so it
        # auto-activates regardless of [herdr] enabled. It passes through
        # the interactive gate like every other *on* layer, so a stray
        # HERDR_ENV=1 in a non-TTY/CI context can never trigger the
        # downstream re-exec either; a real herdr pane is interactive.
        # `[herdr] auto_in_pane = false` is the persistent opt-out for this
        # layer alone (#380 review): a user who disabled herdr in config
        # can decline the in-pane flip declaratively, without reaching for
        # a per-invocation env switch — the layers below still work.
        return _gate_herdr_interactive(is_tty, ci, "herdr-env", layout=layout)
    if env_enabled is not None:
        return _gate_herdr_interactive(is_tty, ci, "env", layout=layout)
    if config.herdr.enabled:
        return _gate_herdr_interactive(is_tty, ci, "config", layout=layout)
    return HerdrOpenDecision(False, "default", layout=layout)


def load_config(config_dir: Path | None = None) -> SandboxctlConfig:
    """Load config with optional config_dir override (mainly for testing)."""
    SandboxctlConfig._config_dir_override = config_dir
    try:
        kwargs: dict[str, Any] = {}
        if config_dir:
            kwargs["config_dir"] = config_dir
            kwargs["profiles_dir"] = config_dir / "profiles"
        return SandboxctlConfig(**kwargs)
    finally:
        SandboxctlConfig._config_dir_override = None


def ensure_config_dir(config: SandboxctlConfig) -> None:
    """Create config and profiles directories if they don't exist."""
    config.config_dir.mkdir(parents=True, exist_ok=True)
    if config.profiles_dir:
        config.profiles_dir.mkdir(parents=True, exist_ok=True)


CONFIG_TEMPLATE = """\
# sandboxctl configuration
# See: https://github.com/butler54/sandboxctl

[identity]
# Required: your git identity for commits inside sandboxes
# user_name = "Your Name"
# user_email = "you@example.com"

[defaults]
# model = "claude-sonnet-4-20250514"
# theme = "dark"
# zoom = -1
# agent = "opencode"  # coding agent for sandboxes: "opencode" (default) or "pi" (#247)

[providers]
# vertex_project_id = ""
# vertex_region = "global"

[paths]
# ssh_key = "~/.ssh/sandboxctl_ed25519"
# ca_bundle = ""

[keychain]
# github_service = "sandboxctl-github-token"
# gitlab_service = "sandboxctl-gitlab-token"
# Scoped GitLab credentials (#392). {server} is the GitLab hostname with
# dots replaced by hyphens; {project} is the project path with `/`
# percent-encoded as `%2F` (e.g. group%2Fsub%2Fproject).
# gitlab_read_service = "sandboxctl-gitlab-read-{server}"
# gitlab_bootstrap_service = "sandboxctl-gitlab-bootstrap-{server}"
# gitlab_project_service = "sandboxctl-gitlab-project-{server}-{project}"

[tls]
# ca_paths = ["~/.config/certs/custom-ca.pem"]

[backup]
# extra_paths = [".some-plugin"]

[herdr]
# Herdr integration (live-validated against herdr 0.9.5): a herdr workspace
# per sandbox — the coding agent alone in a pane by default (layout = "pane"),
# or the 2-pane cockpit with an interactive sandbox shell right of the agent
# (layout = "cockpit", docs/herdr.md).
# Precedence for whether `open` activates it: [herdr] enabled <
# SANDBOXCTL_HERDR_ENABLED / SANDBOXCTL_NO_HERDR < --herdr / --no-herdr
# (--no-herdr always wins). Inside a herdr pane (HERDR_ENV=1 or
# TERM_PROGRAM=herdr) an agent-mode
# open auto-activates regardless (SANDBOXCTL_HERDR_ENABLED=0 still opts
# out, and auto_in_pane = false declines it persistently). Non-TTY/CI
# contexts never activate one.
# enabled = false          # auto-activate herdr for a plain `open <name>` in an agent mode
# auto_in_pane = true      # in-pane auto-detection; false keeps in-pane opens plain
# layout = "pane"          # "pane" (agent alone, default) or "cockpit" (agent + sandbox shell)
# binary = ""              # explicit herdr binary path (default: discover `herdr` on PATH)
# min_version = "0.9.5"    # required herdr version floor
# right_ratio = 0.38       # fraction of the terminal width given to the right (shell) pane — cockpit layout only
# attach_on_open = true    # attach `herdr --session sandboxctl` after building/focusing the workspace

[opencode]
# openai_accounts = ["work"]
# [opencode.openai_models]
# work = ["gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna", "gpt-6-astra"]
# go = false
#
# Custom OpenAI-compatible inference providers. Each entry is registered with
# OpenShell and becomes a selectable OpenCode provider. The API key is read
# from the credential store (default service sandboxctl-<id>-api-key) and
# exported into the sandbox; creating a sandbox fails closed if it is missing.
# [opencode.custom_providers.my-llm]
# base_url = "https://host.example.com/api/v1"  # required, HTTPS only
# display_name = "My LLM"        # optional, defaults to the id
# models = ["model-id"]          # optional allowlist for model selection
# api_key_env = "MY_LLM_API_KEY" # optional, defaults to MY_LLM_API_KEY style
# keychain_service = "sandboxctl-my-llm-api-key"  # optional credential-store name
# [opencode.custom_providers.my-llm.context_windows]
# "model-id" = 1000000  # per-model context window in tokens

# [mlflow]
# MLflow tracking server configuration
# tracking_uri = "http://localhost:5050"
# managed = true  # If false, sandboxctl will not manage the container (external MLflow)
# data_dir = "~/.config/sandboxctl/mlflow-data"
# port = 5050
"""


def find_vscode_bin() -> Path | None:
    """Find the VS Code binary, checking PATH then platform-specific locations."""
    path = shutil.which("code")
    if path:
        return Path(path)
    mac_path = Path("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code")
    if mac_path.exists():
        return mac_path
    return None


def find_terminal_app() -> str | None:
    """Detect the terminal app to use for spawning a Claude Code session.

    Returns the app name suitable for osascript ("iTerm" or "Terminal"), NOT a full path.
    User can override via config [workspace] terminal_app field.

    Priority: infer from the CURRENT terminal environment first so the new window
    opens in the same app the user is already in. Only fall back to installed-app
    detection if the environment gives no signal.
    """
    import subprocess

    # 1. Current-terminal inference via environment variables.
    #    These are set by the terminal app itself and survive tmux sessions.
    iterm_session = os.environ.get("ITERM_SESSION_ID")
    term_program = os.environ.get("TERM_PROGRAM", "")

    if iterm_session or "iterm" in term_program.lower():
        return "iTerm"

    if term_program == "Apple_Terminal":
        return "Terminal"

    # 2. Installed-app fallback (no useful env signal — e.g. launched from a
    #    script or CI context). Check common locations and mdfind.
    for iterm_path in (
        Path("/Applications/iTerm.app"),
        Path.home() / "Applications" / "iTerm.app",
    ):
        if iterm_path.exists():
            return "iTerm"

    try:
        result = subprocess.run(
            ["mdfind", "kMDItemCFBundleIdentifier == 'com.googlecode.iterm2'"],
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        if result.returncode == 0 and result.stdout.strip():
            return "iTerm"
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    if Path("/System/Applications/Utilities/Terminal.app").exists():
        return "Terminal"

    return None  # No terminal found — caller prints manual command
