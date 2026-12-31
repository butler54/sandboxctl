"""Discover GitLab servers consistently across setup, create, and doctor."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sandboxctl.profile import list_profiles, load_profile

if TYPE_CHECKING:
    from sandboxctl.config import SandboxctlConfig
    from sandboxctl.models import Profile

ProfileLister = Callable[["SandboxctlConfig"], list[str]]
ProfileLoader = Callable[[str, "SandboxctlConfig"], "Profile"]


@dataclass(frozen=True)
class GitLabServerDiscovery:
    """GitLab servers found in profiles, plus profiles that could not be read."""

    servers: tuple[str, ...] = ()
    failed_profiles: tuple[str, ...] = ()


def discover_gitlab_servers(
    config: SandboxctlConfig,
    *,
    profile_lister: ProfileLister | None = None,
    profile_loader: ProfileLoader | None = None,
) -> GitLabServerDiscovery:
    """Discover GitLab servers from every readable profile.

    Both repository keys containing ``gitlab`` and explicit
    ``credentials.gitlab_servers`` entries count. Callers that need to
    distinguish a genuinely empty configuration from incomplete discovery can
    inspect ``failed_profiles`` instead of silently treating both as "no
    servers configured".

    ``profile_lister`` and ``profile_loader`` are injection points for callers
    that keep their own patchable module-level profile imports.
    """
    list_profiles_fn = profile_lister if profile_lister is not None else list_profiles
    load_profile_fn = profile_loader if profile_loader is not None else load_profile

    servers: set[str] = set()
    failed_profiles: list[str] = []
    for profile_name in list_profiles_fn(config):
        try:
            profile = load_profile_fn(profile_name, config)
        except Exception:  # noqa: BLE001, S112
            failed_profiles.append(profile_name)
            continue
        for server_key in profile.repos:
            if "gitlab" in server_key.lower():
                servers.add(server_key)
        servers.update(profile.credentials.gitlab_servers)
    return GitLabServerDiscovery(tuple(sorted(servers)), tuple(failed_profiles))
