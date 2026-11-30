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


class SshHostConfig(BaseModel):
    """SSH host proxy configuration."""

    user: str = "root"
    proxy_host: str = ""

    model_config = {"extra": "ignore"}


class McpServerConfig(BaseModel):
    """MCP server OAuth credential staging configuration."""

    servers: list[str] = Field(default_factory=list)
    model_config = {"extra": "ignore"}


class CredentialConfig(BaseModel):
    github: bool = True
    gitlab: bool = False
    gitlab_servers: list[str] = Field(default_factory=list)
    gcloud_adc: bool = False
    gws: bool = False
    ssh_key: bool = True
    mcp: McpServerConfig = Field(default_factory=McpServerConfig)
    model_config = {"extra": "ignore"}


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
    model: str = ""
    build_model: str = ""
    plan_model: str = ""
    config: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "ignore"}


class Profile(BaseModel):
    """Sandbox profile loaded from TOML."""

    name: str
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    # 005: gateway key referencing a [gateways] entry in config.toml;
    # None = the CLI-active gateway (spec FR-001).
    gateway: str | None = None
    workspace: WorkspaceConfig = Field(default_factory=WorkspaceConfig)
    repos: dict[str, list[str]] = Field(default_factory=dict)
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
