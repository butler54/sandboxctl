"""Tests for HTTP validation utilities."""

from __future__ import annotations

import http.client
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.http_utils import GitHubApiResult, github_api_get, validate_github_token, validate_gitlab_token


class TestGithubApiGet:
    """The fail-closed GitHub REST helper (#391)."""

    def test_success_returns_status_headers_and_body(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"X-OAuth-Scopes": "", "Content-Type": "application/json"}
        mock_resp.read.return_value = b'{"login": "testuser"}'
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("sandboxctl.http_utils.urllib.request.urlopen", return_value=mock_resp) as mock_open:
            result = github_api_get("github_pat_test", "/user")
        assert isinstance(result, GitHubApiResult)
        assert result.status == 200
        # Header keys are lowercased so x-oauth-scopes lookups are reliable.
        assert result.headers == {"x-oauth-scopes": "", "content-type": "application/json"}
        assert result.body == {"login": "testuser"}
        request = mock_open.call_args[0][0]
        assert request.full_url == "https://api.github.com/user"
        assert request.headers["Authorization"] == "Bearer github_pat_test"

    def test_success_with_non_json_body_fails_closed(self) -> None:
        """A 2xx with a non-JSON body (captive portal, proxy interception)
        returns body=None so callers' status/login checks fail closed
        instead of raising past their TokenValidationError handling."""
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"Content-Type": "text/html"}
        mock_resp.read.return_value = b"<html>Sign in to the network</html>"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("sandboxctl.http_utils.urllib.request.urlopen", return_value=mock_resp):
            result = github_api_get("github_pat_test", "/user")
        assert result.status == 200
        assert result.body is None

    def test_http_error_status_is_returned_not_raised(self) -> None:
        error = urllib.error.HTTPError(
            "https://api.github.com/repos/owner/hidden",
            404,
            "Not Found",
            {"x-github-request-id": "abc"},
            None,
        )
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=error):
            result = github_api_get("github_pat_test", "/repos/owner/hidden")
        assert result.status == 404
        assert result.headers == {"x-github-request-id": "abc"}
        assert result.body is None

    def test_http_error_with_json_body(self) -> None:
        import io

        error = urllib.error.HTTPError(
            "https://api.github.com/user",
            401,
            "Unauthorized",
            {},
            io.BytesIO(b'{"message": "Bad credentials"}'),
        )
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=error):
            result = github_api_get("github_pat_test", "/user")
        assert result.status == 401
        assert result.body == {"message": "Bad credentials"}

    def test_transport_error_propagates(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            try:
                github_api_get("github_pat_test", "/user")
            except OSError as exc:
                assert "connection refused" in str(exc)
            else:
                raise AssertionError("transport errors must propagate as OSError")

    def test_truncated_response_body_raises_oserror(self) -> None:
        """An IncompleteRead (an http.client.HTTPException, not an OSError)
        mid-transfer is re-raised as OSError so callers' transport handling
        (GitHubTokenManager._get → TokenUnreachableError) sees one exception
        family instead of a raw crash (#397 review)."""
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.headers = {"Content-Type": "application/json"}
        mock_resp.read.side_effect = http.client.IncompleteRead(b'{"login": ')  # type: ignore[arg-type]
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("sandboxctl.http_utils.urllib.request.urlopen", return_value=mock_resp):
            with pytest.raises(OSError, match="truncated response body"):
                github_api_get("github_pat_test", "/user")

    def test_truncated_http_error_body_raises_oserror(self) -> None:
        """The HTTPError branch reads its body too; a truncated body there
        must surface as OSError, not escape as http.client.HTTPException
        (#397 review)."""
        error = urllib.error.HTTPError(
            "https://api.github.com/user",
            403,
            "Forbidden",
            {},
            None,
        )
        error.read = MagicMock(side_effect=http.client.IncompleteRead(b"forbid"))
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=error):
            with pytest.raises(OSError, match="truncated response body"):
                github_api_get("github_pat_test", "/user")


class TestValidateGithubToken:
    def test_valid_token(self) -> None:
        mock_resp = MagicMock()
        mock_resp.read.return_value = b'{"login": "testuser"}'
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("sandboxctl.http_utils.urllib.request.urlopen", return_value=mock_resp):
            assert validate_github_token("ghp_test") == "testuser"

    def test_invalid_token(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=urllib.error.HTTPError("", 401, "", {}, None),
        ):
            assert validate_github_token("bad") is None

    def test_network_error(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            assert validate_github_token("ghp_test") is None


class TestValidateGitlabToken:
    def test_valid_token(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=False)
        with patch("sandboxctl.http_utils.urllib.request.urlopen", return_value=mock_resp):
            assert validate_gitlab_token("gitlab.com", "glpat-test") is True

    def test_invalid_token(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=urllib.error.HTTPError("", 401, "", {}, None),
        ):
            assert validate_gitlab_token("gitlab.com", "bad") is False
