"""TOML profile loading, listing, and skeleton creation."""

from __future__ import annotations

import tomllib
from pathlib import Path

from sandboxctl.config import SandboxctlConfig
from sandboxctl.models import (
    CredentialConfig,
    Extensions,
    OpencodeProfileConfig,
    Profile,
    SandboxConfig,
    SshHostConfig,
    WorkspaceConfig,
)


def load_profile(name: str, config: SandboxctlConfig) -> Profile:
    path = config.profiles_dir / f"{name}.toml"
    if not path.exists():
        msg = f"Profile not found: {path}"
        raise FileNotFoundError(msg)

    with path.open("rb") as f:
        data = tomllib.load(f)

    sandbox = SandboxConfig(**data.get("sandbox", {}))
    gateway: str | None = data.get("gateway")
    workspace = WorkspaceConfig(**data.get("workspace", {}))
    repos: dict[str, list[str]] = data.get("repos", {})
    ssh: dict[str, SshHostConfig] = {host: SshHostConfig(**cfg) for host, cfg in data.get("ssh", {}).items()}
    credentials = CredentialConfig(**data.get("credentials", {}))
    extensions = Extensions(**data.get("extensions", {}))
    opencode = OpencodeProfileConfig(**data.get("opencode", {}))
    mlflow: bool = data.get("mlflow", False)
    skills: list[str] = data.get("skills", [])
    agents: list[str] = data.get("agents", [])
    # Coding agent (#247): a profile key overrides the host [defaults].agent
    # value; both are validated by the Profile model.
    agent = data.get("agent") or config.defaults.agent

    if not sandbox.model:
        sandbox = sandbox.model_copy(update={"model": config.default_model})

    return Profile(
        name=name,
        sandbox=sandbox,
        gateway=gateway,
        workspace=workspace,
        repos=repos,
        ssh=ssh,
        credentials=credentials,
        extensions=extensions,
        opencode=opencode,
        mlflow=mlflow,
        skills=skills,
        agents=agents,
        agent=agent,
    )


def list_profiles(config: SandboxctlConfig) -> list[str]:
    if not config.profiles_dir.exists():
        return []
    return sorted(p.stem for p in config.profiles_dir.glob("*.toml"))


_SKELETON = """\
# Sandbox profile: {name}
# Usage: sandboxctl create --profile {name}

# Coding agent launched by `sandboxctl open`: "opencode" (default) or "pi"
# (needs an enabled custom provider; EnMaaS is the typical one — see
# docs/configuration/profiles.md).
# agent = "opencode"

[sandbox]
# Build from a local Containerfile (default)
# containerfile = "Containerfile"

# OR use a pre-built container image (mutually exclusive with containerfile)
# image = "ghcr.io/org/sandbox:latest"

# policy = "policy.yaml"
# default_repo = ""
# model = ""

[workspace]
# theme = "Cobalt2"
# zoom = -1

[repos]
github = [
    # "owner/repo-name",
]

# "gitlab.com" = [
#     "group/repo-name",
# ]

# [ssh]
# "hostname.example.com" = {{ user = "root" }}

[credentials]
# GitHub credential mode (#391): true (back-compat, same as "read"), false
# (no GitHub credential), "read" (fine-grained Read PAT), or "merge"
# (Read + Write PATs; the Write PAT must cover this profile's [repos]).
# github = "read"
# gitlab = false
# gitlab_servers = []
# gcloud_adc = false
# gws = false
# ssh_key = true
"""


def init_profile(name: str, config: SandboxctlConfig) -> Path:
    config.profiles_dir.mkdir(parents=True, exist_ok=True)
    path = config.profiles_dir / f"{name}.toml"
    if path.exists():
        msg = f"Profile already exists: {path}"
        raise FileExistsError(msg)
    path.write_text(_SKELETON.format(name=name))
    return path
