"""Scoped token generation for GitHub and GitLab per-profile credentials."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from datetime import date, timedelta

from sandboxctl.credentials import get_credential
from sandboxctl.http_utils import (
    GitLabAPIError,
    GitLabTokenStatus,
    gitlab_request,
    validate_gitlab_bootstrap_pat,
    validate_gitlab_project_token,
    validate_gitlab_read_pat,
)

#: Scopes granted to minted project access tokens: ``api`` only, so the token
#: can push and open merge requests on its project and nothing else.
GITLAB_PROJECT_TOKEN_SCOPES = ["api"]

#: GitLab ``access_level`` 30 = Developer role, the minimum that can push.
GITLAB_PROJECT_TOKEN_ACCESS_LEVEL = 30

#: Lifetime of minted project access tokens (days).
GITLAB_PROJECT_TOKEN_LIFETIME_DAYS = 90

#: A stored project token is rotated when its recorded expiry is nearer than
#: this many days.
GITLAB_ROTATE_WITHIN_DAYS = 14

#: Name prefix identifying project access tokens this tooling owns; cleanup
#: only ever deletes tokens with this prefix.
GITLAB_TOKEN_NAME_PREFIX = "sandboxctl-"  # noqa: S105 — a name prefix, not a secret


@dataclass
class ScopedToken:
    """A scoped access token for a Git provider."""

    provider: str
    token: str
    repos: list[str]
    scope_description: str


class GitHubTokenManager:
    """Generate and manage GitHub fine-grained PATs scoped to profile repos.

    Requires the `gh` CLI to be authenticated.
    Fine-grained PATs provide repo-level read/write for listed repos
    and read-only access elsewhere.
    """

    def _gh_api(self, endpoint: str, method: str = "GET", data: dict | None = None) -> dict | list:
        """Call the GitHub API via gh CLI."""
        cmd = ["gh", "api", endpoint, "--method", method]
        if data:
            cmd.extend(["--input", "-"])
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            input=json.dumps(data) if data else None,
        )
        return json.loads(result.stdout)

    def validate_repos(self, repos: list[str]) -> list[str]:
        """Validate that repos exist and are accessible. Returns list of invalid repos."""
        invalid = []
        for repo in repos:
            try:
                self._gh_api(f"/repos/{repo}")
            except (subprocess.CalledProcessError, json.JSONDecodeError):
                invalid.append(repo)
        return invalid

    def get_authenticated_user(self) -> str:
        """Get the authenticated GitHub username."""
        result = self._gh_api("/user")
        if isinstance(result, dict):
            return result.get("login", "")
        return ""


class GitLabTokenManager:
    """Generate and manage GitLab project/group access tokens.

    Supports both gitlab.com and private GitLab instances. Token strategy
    (project vs group) is determined by the profile.

    Two host-side credential roles (#392) drive project-token minting:

    - ``token`` — the server's read PAT (``read_api``, ``read_repository``),
      the ambient ``GITLAB_TOKEN`` staged into sandboxes.
    - ``bootstrap_token`` — the server's host-only ``api`` PAT that mints and
      rotates project access tokens. It never enters a sandbox.
    """

    def __init__(self, server: str = "https://gitlab.com", token: str = "", bootstrap_token: str = "") -> None:
        # Bare hostnames get the https:// default; an explicit http:// is
        # preserved verbatim (not mangled into "https://http://…") so the
        # token-bearing calls fail closed in gitlab_request with the
        # plaintext-HTTP error instead of a confusing transport failure.
        if not server.startswith(("https://", "http://")):
            server = f"https://{server}"
        self.server = server.rstrip("/")
        self.token = token
        self.bootstrap_token = bootstrap_token

    def _api(
        self,
        endpoint: str,
        method: str = "GET",
        data: dict | None = None,
        *,
        token: str | None = None,
    ) -> dict | list:
        """Call the GitLab REST API, raising GitLabAPIError on failure."""
        effective = token if token is not None else self.token
        return gitlab_request(self.server, endpoint, effective, method=method, data=data)

    def _bootstrap_api(self, endpoint: str, method: str = "GET", data: dict | None = None) -> dict | list:
        """Call the GitLab REST API with the bootstrap PAT (host-only role).

        Privileged operations (mint/list/revoke) must never silently run
        with the sandbox-staged read PAT (#392): a missing bootstrap PAT
        fails closed instead of falling back to ``self.token``.
        """
        if not self.bootstrap_token:
            msg = "no bootstrap PAT configured for this GitLab server"
            raise GitLabMintError(msg)
        return self._api(endpoint, method, data, token=self.bootstrap_token)

    @staticmethod
    def _urlencoded_project(project: str) -> str:
        import urllib.parse

        return urllib.parse.quote(project, safe="")

    def validate_server(self) -> bool:
        """Check connectivity to the GitLab instance."""
        try:
            result = self._api("/user")
            return isinstance(result, dict) and "id" in result
        except Exception:  # noqa: BLE001
            return False

    def validate_projects(self, projects: list[str]) -> list[str]:
        """Validate project paths exist. Returns list of invalid projects."""
        invalid = []
        for project in projects:
            try:
                self._api(f"/projects/{self._urlencoded_project(project)}")
            except Exception:  # noqa: BLE001
                invalid.append(project)
        return invalid

    # --
    # Scoped credential validation (#392). Each validator fails closed and
    # reports a clear message instead of a bare boolean.
    # --

    def validate_read_pat(self) -> GitLabTokenStatus:
        """Validate the read PAT (GET /user + capability probe)."""
        return validate_gitlab_read_pat(self.server, self.token)

    def validate_bootstrap_pat(self) -> GitLabTokenStatus:
        """Validate the bootstrap PAT (GET /user)."""
        return validate_gitlab_bootstrap_pat(self.server, self.bootstrap_token)

    def validate_project_token(self, project: str, token: str) -> GitLabTokenStatus:
        """Validate a per-project access token against its project."""
        return validate_gitlab_project_token(self.server, token, project)

    # --
    # Project access token minting / rotation / cleanup (bootstrap PAT only)
    # --

    def list_project_access_tokens(self, project: str) -> list[dict]:
        """List the project's access tokens (via the bootstrap PAT)."""
        result = self._bootstrap_api(f"/projects/{self._urlencoded_project(project)}/access_tokens")
        return [entry for entry in result if isinstance(entry, dict)] if isinstance(result, list) else []

    def mint_project_token(
        self,
        project: str,
        *,
        name: str,
        expires_at: date | None = None,
    ) -> dict:
        """Mint a project access token (Developer role, api scope, 90 days).

        Uses the bootstrap PAT. Instance policies (maximum token lifetime,
        allowed roles for project tokens) can reject the request — the API
        error is re-raised verbatim in a :class:`GitLabMintError` with the
        manual fallback documented alongside it.
        """
        if expires_at is None:
            expires_at = date.today() + timedelta(days=GITLAB_PROJECT_TOKEN_LIFETIME_DAYS)
        payload = {
            "name": name,
            "scopes": list(GITLAB_PROJECT_TOKEN_SCOPES),
            "expires_at": expires_at.isoformat(),
            "access_level": GITLAB_PROJECT_TOKEN_ACCESS_LEVEL,
        }
        try:
            result = self._bootstrap_api(
                f"/projects/{self._urlencoded_project(project)}/access_tokens",
                method="POST",
                data=payload,
            )
        except GitLabAPIError as exc:
            msg = (
                f"GitLab refused to mint a project access token for {project} on {self.server}: {exc} "
                "Instance policies (maximum token lifetime, allowed roles for project tokens) can reject "
                "minting. Fallback: create a project access token manually (role Developer, api scope) per "
                "docs/configuration/credentials.md and re-run 'sandboxctl setup' to store it."
            )
            raise GitLabMintError(msg) from exc
        if not isinstance(result, dict) or not result.get("token"):
            msg = f"GitLab returned no token for {project} on {self.server}"
            raise GitLabMintError(msg)
        if "id" not in result:
            # Without the token id, cleanup cannot preserve the freshly
            # minted token — fail closed instead of revoking it later.
            msg = f"GitLab mint response for {project} on {self.server} omitted the token id"
            raise GitLabMintError(msg)
        return result

    def revoke_project_token(self, project: str, token_id: int) -> bool:
        """Revoke one project access token by id (bootstrap PAT)."""
        try:
            self._bootstrap_api(
                f"/projects/{self._urlencoded_project(project)}/access_tokens/{token_id}",
                method="DELETE",
            )
        except GitLabAPIError:
            return False
        return True

    def cleanup_owned_tokens(self, project: str, *, keep_token_id: int | None = None) -> list[str]:
        """Delete stale project access tokens this tooling owns.

        Only tokens whose name starts with the ``sandboxctl-`` prefix are
        considered owned; everything else is left untouched. The token minted
        in the current rotation (``keep_token_id``) is preserved.
        Returns the names of the deleted tokens.
        """
        deleted: list[str] = []
        for entry in self.list_project_access_tokens(project):
            token_id = entry.get("id")
            token_name = entry.get("name")
            if not isinstance(token_name, str) or not token_name.startswith(GITLAB_TOKEN_NAME_PREFIX):
                continue
            if keep_token_id is not None and token_id == keep_token_id:
                continue
            if self.revoke_project_token(project, token_id):
                deleted.append(token_name)
        return deleted


class GitLabMintError(Exception):
    """Minting a GitLab project access token failed (fail-closed)."""


def resolve_token_strategy(
    repos: dict[str, list[str]],
    github_token_manager: GitHubTokenManager | None = None,
    gitlab_managers: dict[str, GitLabTokenManager] | None = None,
) -> list[ScopedToken]:
    """Resolve scoped tokens for all providers in a profile's repo list.

    Falls back to generic credentials from the credential backend
    when scoped token generation is unavailable.
    """
    tokens: list[ScopedToken] = []

    for server, repo_list in repos.items():
        if server == "github" or server == "github.com":
            generic = get_credential("sandboxctl-github-token", "default")
            if generic:
                tokens.append(
                    ScopedToken(
                        provider="github",
                        token=generic,
                        repos=repo_list,
                        scope_description="generic PAT (scoped tokens require gh CLI auth)",
                    )
                )
        else:
            service_name = f"sandboxctl-gitlab-{server.replace('.', '-')}"
            generic = get_credential(service_name, "default")
            if not generic:
                generic = get_credential("sandboxctl-gitlab-token", "default")
            if generic:
                tokens.append(
                    ScopedToken(
                        provider=f"gitlab:{server}",
                        token=generic,
                        repos=repo_list,
                        scope_description=f"generic PAT for {server}",
                    )
                )

    return tokens
