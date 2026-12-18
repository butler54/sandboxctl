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
    *,
    method: str = "GET",
    data: dict | None = None,
    timeout: int = 10,
) -> dict | list:
    """Call the GitLab REST API and return the parsed JSON body of a 2xx response.

    ``server`` is a bare hostname or a base URL; ``endpoint`` is the API path
    below ``/api/v4``. ``method``/``data``/``timeout`` are keyword-only, so an
    accidental method/data swap cannot pass as a positional argument.
    Raises :class:`GitLabAPIError` on transport failures and on non-2xx
    responses (with the server's verbatim error message), so callers fail
    closed with actionable diagnostics.
    """
    base = server if server.startswith(("https://", "http://")) else f"https://{server}"
    if base.startswith("http://"):
        # Token-bearing API calls must never transmit the PRIVATE-TOKEN
        # header in plaintext — refuse http:// servers instead of silently
        # sending credentials unencrypted during validation/setup/minting.
        msg = (
            f"GitLab server {base!r} uses plaintext http:// — refusing to send the token "
            "unencrypted; use an https:// server"
        )
        raise GitLabAPIError(msg)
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


#: Scopes that grant write access on a GitLab instance — a read PAT carrying
#: any of them is over-scoped for the sandbox-staged role (#392).
GITLAB_WRITE_SCOPES = frozenset({"api", "write_api", "write_repository"})


def _gitlab_token_scopes(server: str, token: str, timeout: int) -> list[str] | None:
    """Return the token's declared scopes via self-introspection.

    ``GET /personal_access_tokens/self`` is only available on recent GitLab
    versions, so a failure yields ``None`` ("not verifiable on this instance")
    rather than an error — callers treat that as a documented limitation.
    """
    try:
        info = gitlab_request(server, "/personal_access_tokens/self", token, timeout=timeout)
    except GitLabAPIError:
        return None
    if not isinstance(info, dict) or not isinstance(info.get("scopes"), list):
        return None
    return [str(scope) for scope in info["scopes"]]


def validate_gitlab_read_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
    """Validate a server's read PAT: ``GET /user`` plus a capability probe.

    Token-scope introspection is not reliably exposed across GitLab versions,
    so after authenticating the user the token is probed with
    ``GET /projects?membership=true`` — a token without ``read_api`` fails
    there, and the failure is reported clearly instead of silently passing.
    Where the instance supports it (``GET /personal_access_tokens/self``),
    over-scoped tokens carrying write scopes (``api``, ``write_api``,
    ``write_repository``) are rejected fail-closed: an account-wide token
    must never occupy the read-PAT slot that is staged into sandboxes.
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
    scopes = _gitlab_token_scopes(server, token, timeout=timeout)
    if scopes is not None:
        over_scoped = sorted(GITLAB_WRITE_SCOPES.intersection(scopes))
        if over_scoped:
            return GitLabTokenStatus(
                ok=False,
                login=login,
                message=(
                    f"token is over-scoped for the read-PAT role (write scope(s): "
                    f"{', '.join(over_scoped)}) — create a PAT with only "
                    "read_api/read_repository, never an account-wide api token"
                ),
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

    A 200 proves the token can *read* the project. The stored credential's
    role is then verified against the intended project-scoped bot identity:
    ``GET /user`` with the token must authenticate as the project's bot user
    (``project_{id}_bot…``), so a personal account-wide PAT, a group token, or
    another project's token is rejected instead of silently occupying the
    project slot (the Developer role and ``api`` scope needed to push are
    still verified on first use). When ``GET /user`` is unavailable the check
    degrades to the read-access-only probe — the validation still fails
    closed: a token without any access to the project is rejected.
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
    project_id = result["id"]
    # RBAC verification (#392): read access alone is not enough for the
    # project slot — a human user's PAT or another project's token must not
    # be stored under this project's service. Project access tokens
    # authenticate as the project's bot user (``project_{id}_bot…``).
    try:
        user = gitlab_request(server, "/user", token, timeout=timeout)
    except GitLabAPIError:
        return GitLabTokenStatus(ok=True)
    username = user.get("username") or "" if isinstance(user, dict) else ""
    if not username:
        return GitLabTokenStatus(ok=True)
    if str(username).startswith(f"project_{project_id}_bot"):
        return GitLabTokenStatus(ok=True)
    return GitLabTokenStatus(
        ok=False,
        message=(
            f"token authenticates as {username!r}, not project {project}'s bot user "
            f"(project_{project_id}_bot…) — the project slot requires a project access "
            "token with the Developer role"
        ),
    )
