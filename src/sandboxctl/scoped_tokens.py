"""Scoped Git token validation for GitHub and GitLab per-profile credentials.

GitHub (#391) uses a fail-closed **fine-grained PAT pair**:

* **Read PAT** (``github_pat_`` prefix, all-repository access,
  Contents:Read / Issues:Read-write / Pull requests:Read-write /
  Metadata:Read) — the ambient credential.
* **Write PAT** (``github_pat_`` prefix, only the repositories listed in the
  profiles' ``[repos]``, Contents:Read-write / Issues:Read-write /
  Pull requests:Read-write / Workflows:Read-write / Metadata:Read) — push
  and ``gh pr merge`` on explicit repos only.

Validation rejects classic PATs (no ``github_pat_`` prefix, or a non-empty
``x-oauth-scopes`` response header on ``GET /user``) because classic PATs
cannot be scoped the way the pair requires.
"""

from __future__ import annotations

import json
import re
import urllib.request
import warnings
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sandboxctl.http_utils import GitHubApiResult, github_api_get

if TYPE_CHECKING:
    from sandboxctl.config import SandboxctlConfig

#: Fine-grained PATs carry this token prefix; classic PATs do not.
GITHUB_FINE_GRAINED_PREFIX = "github_pat_"

#: Guidance appended to every classic-PAT rejection so the error is actionable.
CLASSIC_PAT_GUIDANCE = "classic PATs cannot be scoped — create a fine-grained PAT per docs/configuration/credentials.md"

#: GitHub repository identifiers are ``owner/name`` using only letters,
#: digits, ``.``, ``_``, and ``-``. Anything else (path traversal, query
#: strings, fragments, a trailing newline) must never be interpolated into
#: a request path that carries the Write PAT. The anchor is ``\Z`` (not
#: ``$``, which also matches just before a single trailing newline), and
#: dot-only segments (``.``, ``..``) match the character class, so
#: :func:`_valid_repo_name` rejects them separately — dot-segment path
#: traversal must never reach the request path either.
_REPO_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


def _valid_repo_name(repo: str) -> bool:
    """Whether ``repo`` is a GitHub ``owner/name`` safe to interpolate.

    The pattern rejects query strings, fragments, and multi-slash forms;
    the segment check additionally rejects ``.``/``..`` segments, which the
    character class alone would admit (e.g. ``../user``).
    """
    if not _REPO_NAME_PATTERN.match(repo):
        return False
    return all(segment not in (".", "..") for segment in repo.split("/"))


class TokenValidationError(Exception):
    """A token failed fail-closed validation.

    The message is actionable and safe to print: it names the token slot,
    the reason, and how to fix it. It never includes the token value.
    """


class TokenUnreachableError(TokenValidationError):
    """GitHub could not be reached while validating a token (transport failure).

    Distinct from a rejected token (#397 review): the stored token may be
    perfectly fine behind a flaky network or proxy, so callers should report
    a reachability problem and suggest re-running — not tell the user to
    re-provision. Subclasses :class:`TokenValidationError` so existing
    ``except TokenValidationError`` handling keeps working.
    """


@dataclass
class ScopedToken:
    """A scoped access token for a Git provider."""

    provider: str
    token: str
    repos: list[str]
    scope_description: str


class GitHubTokenManager:
    """Fail-closed validation of the GitHub fine-grained PAT pair.

    All checks hit the GitHub REST API directly (via
    :func:`sandboxctl.http_utils.github_api_get`); nothing here shells out to
    the ``gh`` CLI. Fine-grained PATs structurally cannot create repositories
    or touch account settings — those restrictions come from the GitHub
    permission model itself.
    """

    def __init__(self, timeout: int = 10) -> None:
        self.timeout = timeout

    def _get(self, token: str, path: str) -> GitHubApiResult:
        try:
            return github_api_get(token, path, timeout=self.timeout)
        except OSError as exc:
            msg = f"could not reach api.github.com ({exc})"
            raise TokenUnreachableError(msg) from exc

    def _require_fine_grained(self, token: str, role: str) -> str:
        """Validate the token's *shape* and identity; return the login.

        Fail-closed on both classic-PAT signals: the ``github_pat_`` prefix
        (structural) and a non-empty ``x-oauth-scopes`` response header on
        ``GET /user`` (belt-and-suspenders — classic PATs set it).
        """
        if not token.startswith(GITHUB_FINE_GRAINED_PREFIX):
            msg = (
                f"the GitHub {role} PAT must be a fine-grained PAT "
                f"(expected a {GITHUB_FINE_GRAINED_PREFIX!r} prefix) — {CLASSIC_PAT_GUIDANCE}"
            )
            raise TokenValidationError(msg)
        result = self._get(token, "/user")
        scopes = result.headers.get("x-oauth-scopes", "")
        if scopes:
            msg = f"the GitHub {role} PAT is a classic PAT (x-oauth-scopes: {scopes}) — {CLASSIC_PAT_GUIDANCE}"
            raise TokenValidationError(msg)
        body = result.body if isinstance(result.body, dict) else {}
        login = body.get("login")
        if result.status != 200 or not isinstance(login, str) or not login:
            msg = (
                f"GitHub rejected the {role} PAT (HTTP {result.status}) — check the token "
                "value, its expiry, and that it has not been revoked"
            )
            raise TokenValidationError(msg)
        return login

    def validate_read_token(self, token: str) -> str:
        """Validate the Read PAT; return the authenticated login.

        Requires a fine-grained PAT whose ``GET /user`` returns 200 with a
        login. Raises :class:`TokenValidationError` otherwise.
        """
        return self._require_fine_grained(token, "Read")

    def validate_write_token(self, token: str, repos: list[str]) -> str:
        """Validate the Write PAT against ``repos``; return the login.

        Every repo must be visible (``GET /repos/{repo}`` → 200) **and** grant
        ``permissions.push == true``. Repos the token cannot see at all
        (403/404 — typically an org personal-access-token policy) are
        reported distinctly from repos that are visible but not pushable.
        """
        login = self._require_fine_grained(token, "Write")
        insufficient: list[str] = []
        inaccessible: list[str] = []
        for repo in repos:
            if not _valid_repo_name(repo):
                msg = (
                    f"invalid repository name {repo!r} in the profile's [repos] — expected "
                    "'owner/name' built from letters, digits, '.', '_', and '-' (dot-only "
                    "segments are not allowed); fix the profile"
                )
                raise TokenValidationError(msg)
            result = self._get(token, f"/repos/{repo}")
            if result.status in (403, 404):
                inaccessible.append(repo)
                continue
            body = result.body if isinstance(result.body, dict) else {}
            permissions = body.get("permissions")
            pushable = isinstance(permissions, dict) and permissions.get("push") is True
            if result.status != 200 or not pushable:
                insufficient.append(repo)
        if inaccessible:
            msg = (
                "the Write PAT cannot access: "
                f"{', '.join(inaccessible)} — inaccessible with this token (org PAT policy?); "
                "the repos must be selected on the PAT (or allowlisted by the org)"
            )
            raise TokenValidationError(msg)
        if insufficient:
            msg = (
                "the Write PAT does not grant push on: "
                f"{', '.join(insufficient)} — select these repositories on the PAT and give it "
                "Contents:Read-write (see docs/configuration/credentials.md)"
            )
            raise TokenValidationError(msg)
        return login

    def list_pushable_repos(self, token: str) -> list[str]:
        """Repos the token can see with push permission (``GET /user/repos``).

        A fine-grained PAT with "only select repositories" access only ever
        lists those repositories, so this is the token's effective write
        coverage. Used by doctor to warn about *excess* coverage. Follows
        GitHub's pagination (100 per page).
        """
        pushable: set[str] = set()
        page = 1
        while True:
            result = self._get(token, f"/user/repos?per_page=100&page={page}")
            if result.status != 200 or not isinstance(result.body, list):
                msg = f"could not list the Write PAT's repositories (HTTP {result.status})"
                raise TokenValidationError(msg)
            entries = result.body
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                permissions = entry.get("permissions")
                if isinstance(permissions, dict) and permissions.get("push") is True:
                    full_name = entry.get("full_name")
                    if isinstance(full_name, str):
                        pushable.add(full_name)
            if len(entries) < 100:
                break
            page += 1
        return sorted(pushable)

    # -- Deprecated aliases (#397 review) ---------------------------------
    # The pre-PAT-pair helpers were removed with the PAT-pair change; these
    # shims keep the names importable for one release cycle so downstream
    # code fails with an actionable error at call time instead of an
    # ImportError at import time.

    def validate_repos(self, repos: list[str]) -> list[str]:
        """Deprecated: removed with the PAT-pair change; kept one release.

        Use :meth:`validate_write_token` (which reports the repos a Write PAT
        cannot see or push) instead.
        """
        _warn_removed("GitHubTokenManager.validate_repos")
        msg = (
            "GitHubTokenManager.validate_repos() is no longer implemented — use "
            "validate_write_token(token, repos) to validate Write PAT coverage; " + _DEPRECATION_GUIDANCE
        )
        raise NotImplementedError(msg)

    def get_authenticated_user(self) -> str:
        """Deprecated: removed with the PAT-pair change; kept one release.

        Use :meth:`validate_read_token` (which returns the authenticated
        login) instead.
        """
        _warn_removed("GitHubTokenManager.get_authenticated_user")
        msg = (
            "GitHubTokenManager.get_authenticated_user() is no longer implemented — use "
            "validate_read_token(token) to validate the Read PAT and get the login; " + _DEPRECATION_GUIDANCE
        )
        raise NotImplementedError(msg)


class GitLabTokenManager:
    """Generate and manage GitLab project/group access tokens.

    Supports both gitlab.com and private GitLab instances.
    Token strategy (project vs group) is determined by the profile.
    """

    def __init__(self, server: str = "https://gitlab.com", token: str = "") -> None:
        if not server.startswith("https://"):
            server = f"https://{server}"
        self.server = server.rstrip("/")
        self.token = token

    def _api(self, endpoint: str, method: str = "GET", data: dict | None = None) -> dict | list:
        """Call the GitLab REST API."""
        url = f"{self.server}/api/v4{endpoint}"
        headers = {"PRIVATE-TOKEN": self.token, "Content-Type": "application/json"}
        body = json.dumps(data).encode() if data else None
        req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
        with urllib.request.urlopen(req) as resp:  # noqa: S310
            return json.loads(resp.read().decode())

    def validate_server(self) -> bool:
        """Check connectivity to the GitLab instance."""
        try:
            result = self._api("/user")
            return isinstance(result, dict) and "id" in result
        except Exception:
            return False

    def validate_projects(self, projects: list[str]) -> list[str]:
        """Validate project paths exist. Returns list of invalid projects."""
        import urllib.parse

        invalid = []
        for project in projects:
            try:
                encoded = urllib.parse.quote(project, safe="")
                self._api(f"/projects/{encoded}")
            except Exception:
                invalid.append(project)
        return invalid


@dataclass(frozen=True)
class GithubRepoBaseline:
    """Result of :func:`collect_github_repos` (#397 review).

    ``unloadable`` is always collected — never an optional out-parameter —
    so no caller can validate Write PAT coverage against a baseline that
    silently shrank because a profile failed to load: the names are part of
    the return value and callers fail the coverage gate closed while any
    is present (an unloadable profile could be the only merge-mode one).
    """

    repos: list[str]
    unloadable: list[str]


def collect_github_repos(
    config: SandboxctlConfig,
    *,
    merge_only: bool = False,
) -> GithubRepoBaseline:
    """Union of the GitHub ``[repos]`` entries of every loadable profile.

    Shared by setup (Write PAT coverage validation) and doctor (excess-
    coverage warning): the Write PAT is a single host-wide credential, so its
    coverage baseline is the union across all profiles, not one profile's
    list. ``merge_only=True`` restricts the baseline to the profiles whose
    ``[credentials] github`` mode is ``"merge"`` — the mode contract makes
    only those repos *required* Write PAT coverage. Profiles that fail to
    load are excluded from the baseline and always reported via
    :attr:`GithubRepoBaseline.unloadable` so the exclusion is impossible to
    miss (#397 review): callers fail the Write PAT coverage gate closed
    while any profile is unloadable — an unloadable profile could be
    merge-mode, so the gate must not pass against the reduced baseline
    (doctor reports broken profiles via profile readiness separately).
    The profile import is deferred inside the function to keep this module
    free of a config/profile import cycle at load time.
    """
    from sandboxctl.profile import list_profiles, load_profile

    repos: set[str] = set()
    unloadable: list[str] = []
    for profile_name in list_profiles(config):
        try:
            profile = load_profile(profile_name, config)
        except Exception:  # noqa: BLE001, S112 — an unloadable profile is
            # excluded from the baseline but ALWAYS named in the result so
            # the exclusion is visible; it must not abort the baseline
            # collection here
            unloadable.append(profile_name)
            continue
        if merge_only and profile.credentials.github != "merge":
            continue
        for server in ("github", "github.com"):
            repos.update(profile.repos.get(server, []))
    return GithubRepoBaseline(repos=sorted(repos), unloadable=unloadable)


# ---------------------------------------------------------------------------
# Shared legacy-token validation (#397 review)
# ---------------------------------------------------------------------------


def validate_legacy_token(token: str, *, timeout: int = 10) -> str:
    """Validate a stored legacy account-wide GitHub token; return the login.

    Shared by doctor's ``fix()`` fallback and setup's provider-credential
    push so the two flows handle one exception family instead of duplicating
    the inline ``github_api_get`` + ``OSError`` status/login check (#397
    review): transport failures raise :class:`TokenUnreachableError` (a
    reachability problem — the token may be fine) and a rejected token
    raises :class:`TokenValidationError`. Unlike the PAT-pair validation this
    deliberately accepts classic ``ghp_`` tokens: the legacy credential is
    the deprecated pre-pair fallback, kept so not-yet-migrated setups keep
    working.
    """
    try:
        result = github_api_get(token, "/user", timeout=timeout)
    except OSError as exc:
        msg = f"could not reach api.github.com ({exc})"
        raise TokenUnreachableError(msg) from exc
    body = result.body if isinstance(result.body, dict) else {}
    login = body.get("login")
    if result.status != 200 or not isinstance(login, str) or not login:
        msg = "the legacy GitHub token was rejected (invalid, expired, or revoked)"
        raise TokenValidationError(msg) from None
    return login


# ---------------------------------------------------------------------------
# Deprecated alias (#397 review)
# ---------------------------------------------------------------------------

#: Guidance attached to every deprecated-alias error so the migration path
#: is actionable.
_DEPRECATION_GUIDANCE = (
    "the GitHub fine-grained PAT pair (#391) replaces scoped-token resolution; see docs/configuration/credentials.md"
)


def _warn_removed(name: str) -> None:
    """Emit the DeprecationWarning for a removed compatibility alias."""
    warnings.warn(
        f"sandboxctl.scoped_tokens.{name} is deprecated and will be removed in a "
        f"future release — {_DEPRECATION_GUIDANCE}",
        DeprecationWarning,
        stacklevel=3,
    )


def resolve_token_strategy(
    repos: dict[str, list[str]],
    github_token_manager: GitHubTokenManager | None = None,
    gitlab_managers: dict[str, GitLabTokenManager] | None = None,
) -> list[ScopedToken]:
    """Deprecated: removed with the PAT-pair change; kept one release.

    The pre-PAT-pair generic-credential fallback was replaced by the
    fine-grained Read/Write PAT pair; this alias keeps the import working
    for one release cycle, warns, and raises a clear error instead of
    silently returning tokens with different semantics.
    """
    _warn_removed("resolve_token_strategy")
    msg = f"resolve_token_strategy() is no longer implemented — {_DEPRECATION_GUIDANCE}"
    raise NotImplementedError(msg)
