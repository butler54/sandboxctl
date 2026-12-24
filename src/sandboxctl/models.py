"""Pydantic models for profiles, Claude settings, and sandbox state."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

# Coding agents selectable via a profile's `agent` key (#247).
SUPPORTED_AGENTS = ("opencode", "pi")


class SandboxConfig(BaseModel):
    """Per-sandbox settings within a profile."""

    containerfile: str = "Containerfile"
    image: str = ""
    policy: str = "policy.yaml"
    default_repo: str = ""
    model: str = ""
    # OpenShell restart policy passed to `openshell sandbox create
    # --restart-policy` (never | on-failure | always). Empty = CLI default
    # (never). "always" makes the gateway re-assert the running intent after
    # a gateway/podman restart instead of leaving sandboxes in Error.
    restart_policy: str = ""

    model_config = {"extra": "ignore"}

    @model_validator(mode="after")
    def _check_image_or_containerfile(self) -> SandboxConfig:
        if self.image and self.containerfile != "Containerfile":
            msg = "Cannot set both 'image' and a custom 'containerfile' — they are mutually exclusive"
            raise ValueError(msg)
        return self


class WorkspaceConfig(BaseModel):
    """VS Code workspace preferences."""

    theme: str = ""
    zoom: int = -1
    terminal_app: str = ""  # "iTerm", "Terminal", or "" (auto-detect)

    model_config = {"extra": "ignore"}


SSH_DEPRECATION_MESSAGE = (
    "[ssh] profile blocks are deprecated and ignored: the generated "
    "ProxyCommand targeted a CONNECT proxy (10.200.0.1:3128) that no longer "
    "exists on OpenShell >= 0.1.7, where port 22 routes transparently for "
    "policy-approved hosts. Move Host entries into the host ~/.ssh/config "
    "(staged into every sandbox) and keep port-22 endpoints and binaries in "
    "the profile policy. The [ssh] fields still parse for compatibility and "
    "will be removed in a future major release."
)


class SshHostConfig(BaseModel):
    """SSH host proxy configuration.

    .. deprecated::
        ``[ssh]`` profile blocks are deprecated and ignored at create time
        (the CONNECT proxy they targeted no longer exists on OpenShell
        >= 0.1.7). Kept only so existing profiles keep parsing; see
        ``SSH_DEPRECATION_MESSAGE``. Will be removed in a future major
        release.
    """

    user: str = "root"
    proxy_host: str = ""

    model_config = {"extra": "ignore"}


class McpServerConfig(BaseModel):
    """MCP server OAuth credential staging configuration."""

    servers: list[str] = Field(default_factory=list)
    model_config = {"extra": "ignore"}


class CredentialConfig(BaseModel):
    """Per-profile credential requirements.

    ``github`` (#391) is the GitHub credential mode:

    * ``true`` / ``"true"`` (legacy, still accepted) — same as ``"read"``;
    * ``false`` / ``"false"`` — GitHub credentials off for this profile;
    * ``"read"`` — requires the fine-grained Read PAT
      (``sandboxctl-github-read-pat``);
    * ``"merge"`` — requires the Read PAT **and** the fine-grained Write PAT
      (``sandboxctl-github-write-pat``), whose coverage must include every
      repo in the profile's ``[repos]``.

    .. note:: (#397 review) The field previously held a ``bool``; code
       reading it programmatically must not use truthiness — the mode
       string ``"off"`` is truthy. Use the :attr:`github_enabled`
       property for the previous boolean semantics.
    """

    github: str = "read"
    gitlab: bool = False
    gitlab_servers: list[str] = Field(default_factory=list)
    gcloud_adc: bool = False
    gws: bool = False
    ssh_key: bool = True
    mcp: McpServerConfig = Field(default_factory=McpServerConfig)
    model_config = {"extra": "ignore"}

    @field_validator("github", mode="before")
    @classmethod
    def _normalize_github_mode(cls, value: object) -> str:
        """Normalize the legacy boolean forms and validate the mode names."""
        if value is True:
            return "read"
        if value is False:
            return "off"
        if isinstance(value, str):
            mode = value.strip().lower()
            if mode in ("read", "merge", "off"):
                return mode
            if mode in ("true", "false"):
                # Pydantic v2 previously coerced these string literals to
                # bool; keep accepting them so profiles that loaded before
                # the mode change do not fail on upgrade (#397 review).
                return "read" if mode == "true" else "off"
        msg = f'credentials.github must be true/false or "read"/"merge"/"off", got {value!r}'
        raise ValueError(msg)

    @property
    def github_enabled(self) -> bool:
        """Whether GitHub credentials are enabled for this profile.

        Compatibility accessor for the mode change (#397 review): ``github``
        holds the mode string (``"read"``/``"merge"``/``"off"``), so legacy
        truthiness checks (``if creds.github:``) would treat ``"off"`` as
        enabled. Use this property for the previous boolean semantics.
        """
        return self.github != "off"


class Extensions(BaseModel):
    """VS Code extension declarations."""

    extensions_list: list[str] = Field(default_factory=list, alias="list")
    local_only: list[str] = Field(default_factory=list)

    model_config = {"extra": "ignore", "populate_by_name": True}


class GsdConfig(BaseModel):
    """GSD runtime settings staged at sandbox creation."""

    enabled: bool = False
    model_profile: str = ""

    model_config = {"extra": "ignore"}


class OpencodeProfileConfig(BaseModel):
    """Optional profile-specific OpenCode settings that override host defaults."""

    enabled_providers: list[str] = Field(default_factory=list)
    disabled_providers: list[str] = Field(default_factory=list)
    # Agent/model overrides belong in the [opencode.config] fragment (merged
    # into the generated OpenCode config) or the host opencode config, which
    # is the single source for provider models (#231, #203 item 3).
    config: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "ignore"}

    @field_validator("config", mode="before")
    @classmethod
    def _validate_config_fragment(cls, value: Any) -> Any:
        """Reject a non-table ``[opencode.config]`` fragment early.

        The fragment is merged into the generated opencode config and injected
        as JSON, so a scalar/array (``config = "..."``) can never be valid.
        Catch that at profile-load time with a clear message instead of
        failing later inside the sandbox. Keys/values must also be
        JSON-compatible (TOML datetime/date/time values are not), but this is
        deliberately not a full opencode schema check: unknown but
        JSON-compatible keys still fail only when opencode loads the config.
        """
        if value is None:
            return {}
        if not isinstance(value, dict):
            msg = (
                "[opencode.config] must be a TOML table (mapping), e.g. "
                "add 'config' as a table with sub-keys — not a scalar or array"
            )
            raise ValueError(msg)

        def _check_json_compatible(node: Any, path: str) -> None:
            if isinstance(node, dict):
                for key, item in node.items():
                    if not isinstance(key, str):
                        msg = f"[opencode.config] key at {path} must be a string, got {type(key).__name__}"
                        raise ValueError(msg)
                    _check_json_compatible(item, f"{path}.{key}")
            elif isinstance(node, list):
                for index, item in enumerate(node):
                    _check_json_compatible(item, f"{path}[{index}]")
            elif node is None or isinstance(node, str | int | float | bool):
                return
            else:
                msg = (
                    f"[opencode.config] value at {path} has unsupported type "
                    f"{type(node).__name__}; use strings, numbers, booleans, "
                    "arrays, or tables"
                )
                raise ValueError(msg)

        _check_json_compatible(value, "opencode.config")
        return value


class Profile(BaseModel):
    """Sandbox profile loaded from TOML."""

    name: str
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    # 005: gateway key referencing a [gateways] entry in config.toml;
    # None = the CLI-active gateway (spec FR-001).
    gateway: str | None = None
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    repos: dict[str, list[str]] = Field(default_factory=dict)
    # Deprecated (#198): parsed for compatibility but ignored at create
    # time; see SSH_DEPRECATION_MESSAGE. Removal planned for a future
    # major release.
    ssh: dict[str, SshHostConfig] = Field(default_factory=dict)
    credentials: CredentialConfig = Field(default_factory=CredentialConfig)
    extensions: Extensions = Field(default_factory=Extensions)
    mlflow: bool = False
    gsd: GsdConfig = Field(default_factory=GsdConfig)
    opencode: OpencodeProfileConfig = Field(default_factory=OpencodeProfileConfig)
    # Coding agent for this profile (#247): "opencode" (default) or "pi".
    # The host [defaults].agent value applies when the profile is silent
    # (merged in load_profile).
    agent: str = "opencode"
    # Per-profile staging allowlists (empty = stage all, preserving default behavior).
    # Entries are directory/file names under ~/.claude/skills and ~/.claude/agents.
    skills: list[str] = Field(default_factory=list)
    agents: list[str] = Field(default_factory=list)

    @field_validator("agent")
    @classmethod
    def _validate_agent(cls, value: str) -> str:
        if value not in SUPPORTED_AGENTS:
            msg = f"agent must be one of {', '.join(repr(a) for a in SUPPORTED_AGENTS)}, got {value!r}"
            raise ValueError(msg)
        return value


class ClaudePermissions(BaseModel):
    """Claude Code permission settings."""

    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    ask: list[str] = Field(default_factory=list)
    defaultMode: str = "bypassPermissions"


class ClaudeSettings(BaseModel):
    """Claude Code settings staged into sandboxes."""

    permissions: ClaudePermissions = Field(default_factory=ClaudePermissions)
    theme: str = ""
    model: str = ""
    skipWorkflowUsageWarning: bool = True


class ClaudeState(BaseModel):
    """Claude Code state flags for skip-onboarding behavior."""

    numStartups: int = 1
    hasCompletedOnboarding: bool = True
    hasSeenTasksHint: bool = True
    autoUpdates: bool = False
    tipsHistory: dict[str, int] = Field(default_factory=lambda: {"new-user-warmup": 1, "theme-command": 1})
