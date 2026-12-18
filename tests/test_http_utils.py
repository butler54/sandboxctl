"""Tests for HTTP validation utilities."""

from __future__ import annotations

import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.http_utils import (
    GitLabAPIError,
    GitLabTokenStatus,
    gitlab_request,
    validate_github_token,
    validate_gitlab_bootstrap_pat,
    validate_gitlab_project_token,
    validate_gitlab_read_pat,
    validate_gitlab_token,
)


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


def _gitlab_response(payload: object, status: int = 200) -> MagicMock:
    """Build a urlopen mock returning a JSON payload."""
    mock_resp = MagicMock()
    mock_resp.status = status
    if isinstance(payload, dict | list):
        mock_resp.read.return_value = json.dumps(payload).encode()
    else:
        mock_resp.read.return_value = payload
    mock_resp.__enter__ = MagicMock(return_value=mock_resp)
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _gitlab_http_error(status: int, message: str) -> urllib.error.HTTPError:
    """Build an HTTPError whose body carries GitLab's error message."""
    body = json.dumps({"message": message}).encode()
    return urllib.error.HTTPError("https://gitlab.test/api/v4/x", status, "err", {}, io.BytesIO(body))


class TestGitlabRequest:
    def test_returns_parsed_json(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response({"id": 7, "username": "tester"}),
        ) as mock_open:
            result = gitlab_request("gitlab.test", "/user", "glpat-x")
        assert result == {"id": 7, "username": "tester"}
        req = mock_open.call_args.args[0]
        assert req.full_url == "https://gitlab.test/api/v4/user"
        assert req.headers["Private-token"] == "glpat-x"

    def test_accepts_full_url_server(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response({}),
        ) as mock_open:
            gitlab_request("https://gitlab.test/", "/user", "glpat-x")
        assert mock_open.call_args.args[0].full_url == "https://gitlab.test/api/v4/user"

    def test_http_error_raises_with_verbatim_message(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=_gitlab_http_error(400, '{"error":"max_lifetime"} is invalid'),
        ):
            with pytest.raises(GitLabAPIError) as exc_info:
                gitlab_request("gitlab.test", "/projects/g/access_tokens", "glpat-x", method="POST", data={})
        assert exc_info.value.status == 400
        assert "max_lifetime" in str(exc_info.value)
        assert "HTTP 400" in str(exc_info.value)

    def test_network_error_raises(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=urllib.error.URLError("connection refused"),
        ):
            with pytest.raises(GitLabAPIError) as exc_info:
                gitlab_request("gitlab.test", "/user", "glpat-x")
        assert exc_info.value.status == 0
        assert "could not reach" in str(exc_info.value)

    def test_post_payload_serialized(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response({"token": "abc"}),
        ) as mock_open:
            gitlab_request("gitlab.test", "/projects/g/access_tokens", "glpat-x", method="POST", data={"name": "n"})
        req = mock_open.call_args.args[0]
        assert json.loads(req.data.decode()) == {"name": "n"}
        assert req.get_method() == "POST"


class TestValidateGitlabReadPat:
    def test_valid_with_capability_probe(self) -> None:
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses) as mock_open:
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is True
        assert status.login == "tester"
        assert mock_open.call_count == 2
        assert "membership=true" in mock_open.call_args_list[1].args[0].full_url

    def test_probe_failure_reports_clearly(self) -> None:
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_http_error(403, "insufficient_scope"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-narrow")
        assert status.ok is False
        assert status.login == "tester"
        assert "capability probe failed" in status.message
        assert "read_api" in status.message

    def test_user_failure_fails_closed(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=_gitlab_http_error(401, "401 Unauthorized"),
        ):
            status = validate_gitlab_read_pat("gitlab.test", "bad")
        assert status.ok is False
        assert status.login == ""


class TestValidateGitlabBootstrapPat:
    def test_valid(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response({"id": 1, "username": "admin"}),
        ):
            status = validate_gitlab_bootstrap_pat("gitlab.test", "glpat-boot")
        assert status.ok is True
        assert status.login == "admin"

    def test_invalid(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=_gitlab_http_error(401, "401 Unauthorized"),
        ):
            status = validate_gitlab_bootstrap_pat("gitlab.test", "bad")
        assert status.ok is False


class TestValidateGitlabProjectToken:
    def test_valid(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response({"id": 5, "path": "group/proj"}),
        ) as mock_open:
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/sub/proj")
        assert status.ok is True
        assert "group%2Fsub%2Fproj" in mock_open.call_args.args[0].full_url

    def test_invalid(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            side_effect=_gitlab_http_error(403, "insufficient_scope"),
        ):
            status = validate_gitlab_project_token("gitlab.test", "bad", "group/proj")
        assert status.ok is False
        assert "group/proj" in status.message

    def test_unexpected_body_fails_closed(self) -> None:
        with patch(
            "sandboxctl.http_utils.urllib.request.urlopen",
            return_value=_gitlab_response(b'"not-a-dict"'),
        ):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is False


class TestGitLabTokenStatus:
    def test_defaults(self) -> None:
        status = GitLabTokenStatus(ok=True)
        assert status.login == ""
        assert status.message == ""
