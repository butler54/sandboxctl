"""HTTP utilities for credential validation using stdlib."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class GitHubApiResult:
    """One GitHub REST API response.

    HTTP error statuses (403/404, ...) are returned as results rather than
    raised, so callers can distinguish "token cannot see this repo" (an org
    personal-access-token policy) from transport failures. Only
    transport-level errors (URLError/TimeoutError/OSError) propagate.

    ``headers`` keys are lowercased so ``x-oauth-scopes`` lookups are
    case-insensitive like the wire protocol.
    """

    status: int
    headers: dict[str, str]
    body: dict | list | None


def _decode_body(resp: http.client.HTTPResponse | urllib.error.HTTPError) -> str:
    """Read and decode a response body as text.

    ``read()`` can raise :class:`http.client.IncompleteRead` (an
    :class:`http.client.HTTPException`, not an ``OSError``) when the body is
    truncated mid-transfer; re-raise it as ``OSError`` so callers' transport
    handling sees one exception family — ``GitHubTokenManager._get``
    converts it to ``TokenUnreachableError`` (#397 review) instead of it
    escaping past every ``TokenValidationError`` handler.
    """
    try:
        return resp.read().decode()
    except http.client.HTTPException as exc:
        raise OSError(f"truncated response body ({exc})") from exc


def _parse_json_body(raw: str) -> dict | list | None:
    """Parse ``raw`` as JSON; a non-JSON body fails closed as ``None``."""
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        # A 2xx body that is not JSON (captive portal, proxy interception)
        # must fail closed like an error status, not raise past the caller's
        # TokenValidationError handling.
        return None


def github_api_get(token: str, path: str, timeout: int = 10) -> GitHubApiResult:
    """GET ``https://api.github.com<path>`` authenticated with ``token``.

    Never raises for HTTP error statuses: the status, headers, and decoded
    JSON body (when parseable) are returned instead. Use
    :func:`validate_github_token` for the simple "is this token valid"
    question; this helper exists for fail-closed validation that must inspect
    response headers (``x-oauth-scopes``) and error statuses (403/404).
    """
    req = urllib.request.Request(  # noqa: S310
        f"https://api.github.com{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "sandboxctl",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = _parse_json_body(_decode_body(resp))
            return GitHubApiResult(status=resp.status, headers=headers, body=body)
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = _parse_json_body(_decode_body(exc))
        return GitHubApiResult(status=exc.code, headers=headers, body=body)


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
