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
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from sandboxctl.http_utils import GitHubApiResult, github_api_get

if TYPE_CHECKING:
    from sandboxctl.config import SandboxctlConfig

#: Fine-grained PATs carry this token prefix; classic PATs do not.
GITHUB_FINE_GRAINED_PREFIX = "github_pat_"

#: Guidance appended to every classic-PAT rejection so the error is actionable.
CLASSIC_PAT_GUIDANCE = "classic PATs cannot be scoped — create a fine-grained PAT per docs/configuration/credentials.md"

#: Host-side JSON file (under ``config_dir``) recording the user-declared
#: expiry of each provisioned credential service: ``{service: expires_at}``.
CREDENTIALS_META_FILENAME = "credentials-meta.json"

#: Doctor warns when a recorded expiry is this many days away or closer.
EXPIRY_WARNING_DAYS = 14

#: GitHub repository identifiers are ``owner/name`` using only letters,
#: digits, ``.``, ``_``, and ``-``. Anything else (path traversal, query
#: strings, fragments) must never be interpolated into a request path that
#: carries the Write PAT. Dot-only segments (``.``, ``..``) match the
#: character class, so :func:`_valid_repo_name` rejects them separately —
#: dot-segment path traversal must never reach the request path either.
_REPO_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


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
            raise TokenValidationError(msg) from exc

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


def collect_github_repos(
    config: SandboxctlConfig,
    *,
    merge_only: bool = False,
    unloadable: list[str] | None = None,
) -> list[str]:
    """Union of the GitHub ``[repos]`` entries of every loadable profile.

    Shared by setup (Write PAT coverage validation) and doctor (excess-
    coverage warning): the Write PAT is a single host-wide credential, so its
    coverage baseline is the union across all profiles, not one profile's
    list. ``merge_only=True`` restricts the baseline to the profiles whose
    ``[credentials] github`` mode is ``"merge"`` — the mode contract makes
    only those repos *required* Write PAT coverage. Profiles that fail to
    load are excluded from the baseline; pass ``unloadable`` to receive
    their names so callers can surface the exclusion (doctor reports broken
    profiles via profile readiness separately) instead of silently
    shrinking the coverage requirement. Callers fail the Write PAT
    coverage gate closed while any profile is unloadable (#397 review):
    an unloadable profile could be merge-mode, so the gate must not pass
    against the reduced baseline. The profile import is deferred inside
    the function to keep this module free of a config/profile import
    cycle at load time.
    """
    from sandboxctl.profile import list_profiles, load_profile

    repos: set[str] = set()
    for profile_name in list_profiles(config):
        try:
            profile = load_profile(profile_name, config)
        except Exception:  # noqa: BLE001, S112 — an unloadable profile is
            # excluded from the baseline and reported separately (doctor
            # reports it via profile readiness and the caller's warning);
            # it must not abort the baseline collection here
            if unloadable is not None:
                unloadable.append(profile_name)
            continue
        if merge_only and profile.credentials.github != "merge":
            continue
        for server in ("github", "github.com"):
            repos.update(profile.repos.get(server, []))
    return sorted(repos)


# ---------------------------------------------------------------------------
# Credential expiry metadata (#391)
# ---------------------------------------------------------------------------


def credentials_meta_path(config_dir: Path) -> Path:
    """Path of the host-side credential expiry metadata file."""
    return Path(config_dir) / CREDENTIALS_META_FILENAME


def load_credential_expiry(config_dir: Path, service: str) -> date | None:
    """The recorded expiry for ``service``, or None when unknown.

    Unknown covers a missing file/entry, damaged JSON, and an unparseable
    date: expiry metadata is advisory bookkeeping, never a hard dependency.
    """
    path = credentials_meta_path(config_dir)
    try:
        data = json.loads(path.read_text())
    except (OSError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    raw = data.get(service)
    if not isinstance(raw, str):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


def record_credential_expiry(config_dir: Path, service: str, expires_at: date | str) -> None:
    """Record the user-declared expiry for ``service`` in the metadata file.

    Writes ``{service: "YYYY-MM-DD"}`` atomically, preserving other services'
    entries. Raises ``ValueError`` for an unparseable date or a damaged
    existing file (which must not be silently overwritten — it may hold
    other services' expiries).
    """
    if isinstance(expires_at, str):
        try:
            parsed = date.fromisoformat(expires_at.strip())
        except ValueError as exc:
            msg = f"invalid expiry date {expires_at!r} — use the YYYY-MM-DD form GitHub shows"
            raise ValueError(msg) from exc
    else:
        parsed = expires_at

    path = credentials_meta_path(config_dir)
    try:
        raw_text = path.read_text()
    except OSError:
        raw_text = None
    if raw_text is None:
        data = {}
    else:
        try:
            data = json.loads(raw_text)
        except ValueError as exc:
            msg = f"{path} is damaged (not valid JSON); fix or remove it so expiry metadata can be recorded"
            raise ValueError(msg) from exc
        if not isinstance(data, dict):
            msg = f"{path} is damaged (not a JSON object); fix or remove it so expiry metadata can be recorded"
            raise ValueError(msg)

    data[service] = parsed.isoformat()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    tmp.replace(path)


def credential_expiry_status(config_dir: Path, service: str, today: date | None = None) -> str:
    """Classify a recorded expiry: ``"unknown"``, ``"ok"``, ``"warn"``, ``"expired"``.

    Doctor warns at :data:`EXPIRY_WARNING_DAYS` days or closer and treats an
    expired credential as an error.
    """
    expires_at = load_credential_expiry(config_dir, service)
    if expires_at is None:
        return "unknown"
    today = today or date.today()
    if expires_at < today:
        return "expired"
    if (expires_at - today).days <= EXPIRY_WARNING_DAYS:
        return "warn"
    return "ok"
