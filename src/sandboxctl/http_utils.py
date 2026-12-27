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


#: Scopes permitted on a read PAT — the sandbox-staged role (#392). When
#: introspection is available, any scope outside this set — write access
#: (``api``, ``write_api``, ``write_repository``, ``write_registry``, …) or
#: admin escalation (``sudo``, ``admin_mode``) — makes the token
#: over-scoped for the read-PAT slot and is rejected fail-closed.
GITLAB_READ_SCOPES = frozenset({"read_api", "read_repository", "read_user", "read_registry", "read_runner"})


def _gitlab_token_scopes(server: str, token: str, timeout: int) -> tuple[list[str] | None, str]:
    """Return the token's declared scopes plus an introspection caveat.

    ``GET /personal_access_tokens/self`` is only available on recent GitLab
    versions, so an explicitly unavailable endpoint (HTTP 403/404) yields
    ``(None, caveat)`` — callers surface the caveat so the operator knows
    the over-scope guarantee did not hold on this instance (mirroring the
    legacy-token caveat) instead of silently skipping the check. Any other
    failure — transport errors (status 0) and 5xx server errors included —
    is re-raised so callers fail closed: a flaky network must not silently
    disable the over-scope enforcement (mirroring the project-token
    gate's transient handling).
    """
    try:
        info = gitlab_request(server, "/personal_access_tokens/self", token, timeout=timeout)
    except GitLabAPIError as exc:
        if exc.status in (403, 404):
            return None, f"scope not verified — token introspection is unavailable on this instance (HTTP {exc.status})"
        raise
    if not isinstance(info, dict) or not isinstance(info.get("scopes"), list):
        return None, "scope not verified — token introspection returned no scopes"
    return [str(scope) for scope in info["scopes"]], ""


def validate_gitlab_read_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
    """Validate a server's read PAT: ``GET /user`` plus a capability probe.

    Token-scope introspection is not reliably exposed across GitLab versions,
    so after authenticating the user the token is probed with
    ``GET /projects?membership=true`` — a token without ``read_api`` fails
    there, and the failure is reported clearly instead of silently passing.
    Where the instance supports it (``GET /personal_access_tokens/self``),
    over-scoped tokens carrying any scope outside
    :data:`GITLAB_READ_SCOPES` (write access like ``api``/``write_api``/
    ``write_repository``/``write_registry``, or admin escalation like
    ``sudo``/``admin_mode``) are rejected fail-closed: an account-wide or
    admin-capable token must never occupy the read-PAT slot that is staged
    into sandboxes. When introspection is explicitly unavailable (HTTP
    403/404) the validation still passes, but the status message carries a
    caveat so doctor/setup can warn the operator that the over-scope
    guarantee did not hold; a transient introspection failure (transport
    error, 5xx) fails closed instead — a flaky network must not silently
    disable the over-scope enforcement.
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
    try:
        scopes, caveat = _gitlab_token_scopes(server, token, timeout=timeout)
    except GitLabAPIError as exc:
        # Transport failures (status 0) and 5xx server errors: fail closed —
        # a transient failure must not silently disable the over-scope gate
        # (mirrors validate_gitlab_project_token's transient handling).
        return GitLabTokenStatus(
            ok=False,
            login=login,
            message=(
                "token scope could not be verified (transient introspection failure) — "
                "re-run validation when the server is reachable; an unverified token is "
                f"not accepted into the read-PAT slot: {exc}"
            ),
        )
    if scopes is not None:
        over_scoped = sorted(set(scopes) - GITLAB_READ_SCOPES)
        if over_scoped:
            return GitLabTokenStatus(
                ok=False,
                login=login,
                message=(
                    f"token is over-scoped for the read-PAT role (scope(s) outside "
                    f"{', '.join(sorted(GITLAB_READ_SCOPES))}: {', '.join(over_scoped)}) — create a "
                    "PAT with only read_api/read_repository, never an account-wide or "
                    "admin-capable token"
                ),
            )
    return GitLabTokenStatus(ok=True, login=login, message=caveat)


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
    still verified on first use). A token refused by ``/user`` (401/403) and
    a token whose identity cannot be checked because of a transient failure
    (transport errors, 5xx) fail closed — a flaky network must not silently
    bypass the RBAC check. Only an explicitly unavailable endpoint (404)
    degrades to the read-access-only probe, with a note in the status
    message so doctor/setup can surface the degraded outcome.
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
    except GitLabAPIError as exc:
        if exc.status == 404:
            # Endpoint unavailable (proxied or older instances): degrade to
            # the read-access-only probe, with an explicit note so the
            # degraded outcome is surfaced in doctor/setup output.
            return GitLabTokenStatus(
                ok=True,
                message="bot identity not verified — /user is unavailable on this instance (404)",
            )
        if exc.status in (401, 403):
            # The token reads the project but is refused /user — it is not
            # the project's bot identity. Fail closed: a personal/group
            # token must not silently occupy the project slot.
            return GitLabTokenStatus(
                ok=False,
                message=(
                    f"token is refused by /user (HTTP {exc.status}) — the project slot requires "
                    f"a project access token authenticating as the project's bot user: {exc}"
                ),
            )
        # Transport failures (status 0) and 5xx: a transient error must not
        # silently skip the RBAC check — fail closed with a retryable note.
        return GitLabTokenStatus(
            ok=False,
            message=(
                f"bot identity could not be verified (transient failure: {exc}) — "
                "re-run validation when the server is reachable"
            ),
        )
    username = user.get("username") or "" if isinstance(user, dict) else ""
    if not username:
        # /user answered without an identity — fail closed rather than
        # silently skipping the bot-identity comparison.
        return GitLabTokenStatus(
            ok=False,
            message=(
                "token authenticated without a user identity — the project slot requires "
                "a project access token authenticating as the project's bot user"
            ),
        )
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
