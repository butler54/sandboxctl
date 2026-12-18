"""HTTP utilities for credential validation using stdlib."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass


def validate_github_token(token: str, timeout: int = 10) -> str | None:
    req = urllib.request.Request(
        "https://api.github.com/user",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "sandboxctl",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode())
            return data.get("login")
    except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, TimeoutError, OSError):
        return None


def validate_gitlab_token(server: str, token: str, timeout: int = 10) -> bool:
    url = f"https://{server}/api/v4/user"
    req = urllib.request.Request(  # noqa: S310
        url,
        headers={
            "PRIVATE-TOKEN": token,
            "User-Agent": "sandboxctl",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.status == 200
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return False


# ---------------------------------------------------------------------------
# GitLab REST API plumbing and scoped-token validation (#392)
# ---------------------------------------------------------------------------


class GitLabAPIError(Exception):
    """A GitLab REST API call failed.

    Carries the HTTP status (0 for transport-level failures) and the verbatim
    API error message so instance-policy rejections (maximum token lifetime,
    allowed roles for project tokens, ...) can be surfaced to the operator
    unchanged.
    """

    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class GitLabTokenStatus:
    """Outcome of validating one GitLab credential against its server."""

    ok: bool
    login: str = ""
    message: str = ""


def gitlab_request(
    server: str,
    endpoint: str,
    token: str,
    method: str = "GET",
    data: dict | None = None,
    timeout: int = 10,
) -> dict | list:
    """Call the GitLab REST API and return the parsed JSON body of a 2xx response.

    ``server`` is a bare hostname or a base URL; ``endpoint`` is the API path
    below ``/api/v4``. Raises :class:`GitLabAPIError` on transport failures and
    on non-2xx responses (with the server's verbatim error message), so
    callers fail closed with actionable diagnostics.
    """
    base = server if server.startswith(("https://", "http://")) else f"https://{server}"
    url = f"{base.rstrip('/')}/api/v4{endpoint}"
    headers = {"PRIVATE-TOKEN": token, "Content-Type": "application/json", "User-Agent": "sandboxctl"}
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read().decode()
    except urllib.error.HTTPError as exc:
        api_message = ""
        try:
            api_message = str(json.loads(exc.read().decode()).get("message", ""))
        except (OSError, ValueError, AttributeError):
            api_message = ""
        detail = f": {api_message}" if api_message else ""
        msg = f"GitLab API request to {url} failed (HTTP {exc.code}){detail}"
        raise GitLabAPIError(msg, status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        msg = f"could not reach GitLab server {base}: {exc}"
        raise GitLabAPIError(msg) from exc
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = f"GitLab API request to {url} returned a non-JSON body"
        raise GitLabAPIError(msg) from exc


def validate_gitlab_read_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
    """Validate a server's read PAT: ``GET /user`` plus a capability probe.

    Token-scope introspection is not reliably exposed across GitLab versions,
    so after authenticating the user the token is probed with
    ``GET /projects?membership=true`` — a token without ``read_api`` fails
    there, and the failure is reported clearly instead of silently passing.
    """
    try:
        user = gitlab_request(server, "/user", token, timeout=timeout)
    except GitLabAPIError as exc:
        return GitLabTokenStatus(ok=False, message=str(exc))
    login = user.get("username") or user.get("login") or "" if isinstance(user, dict) else ""
    try:
        gitlab_request(server, "/projects?membership=true&per_page=1", token, timeout=timeout)
    except GitLabAPIError as exc:
        return GitLabTokenStatus(
            ok=False,
            login=login,
            message=f"authenticated as {login}, but the capability probe failed (token may lack read_api): {exc}",
        )
    return GitLabTokenStatus(ok=True, login=login)


def validate_gitlab_bootstrap_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
    """Validate a server's bootstrap PAT: ``GET /user`` must return 200.

    Role/permission problems are not detectable here — GitLab surfaces them
    at mint time, where the API error is reported verbatim.
    """
    try:
        user = gitlab_request(server, "/user", token, timeout=timeout)
    except GitLabAPIError as exc:
        return GitLabTokenStatus(ok=False, message=str(exc))
    login = user.get("username") or user.get("login") or "" if isinstance(user, dict) else ""
    return GitLabTokenStatus(ok=True, login=login)


def validate_gitlab_project_token(
    server: str,
    token: str,
    project: str,
    timeout: int = 10,
) -> GitLabTokenStatus:
    """Validate a per-project access token: ``GET /projects/{path}`` → 200.

    A 200 proves the token can *read* the project. GitLab does not expose
    reliable role/scope introspection for access tokens, so the Developer
    role and ``api`` scope (needed to push) cannot be probed here — push
    capability is verified on first use. The validation still fails closed:
    a token without any access to the project is rejected.
    """
    encoded = urllib.parse.quote(project, safe="")
    try:
        result = gitlab_request(server, f"/projects/{encoded}", token, timeout=timeout)
    except GitLabAPIError as exc:
        return GitLabTokenStatus(
            ok=False,
            message=(
                f"token does not grant read access to project {project} "
                f"(push capability is verified on first use): {exc}"
            ),
        )
    if not isinstance(result, dict) or "id" not in result:
        return GitLabTokenStatus(ok=False, message=f"unexpected response for project {project}")
    return GitLabTokenStatus(ok=True)
