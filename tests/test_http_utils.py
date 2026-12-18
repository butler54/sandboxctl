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

    def test_optional_parameters_are_keyword_only(self) -> None:
        """method/data/timeout must be passed by keyword — positional calls
        would silently swap the method and data arguments."""
        with pytest.raises(TypeError):
            gitlab_request("gitlab.test", "/user", "glpat-x", "POST")

    def test_plaintext_http_server_refused(self) -> None:
        """A token must never travel over plaintext http://."""
        with pytest.raises(GitLabAPIError) as exc_info:
            gitlab_request("http://gitlab.test", "/user", "glpat-x")
        assert "plaintext http://" in str(exc_info.value)
        assert "https" in str(exc_info.value)


class TestValidateGitlabReadPat:
    def test_valid_with_capability_probe(self) -> None:
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_response({"id": 2, "scopes": ["read_api", "read_repository"]}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses) as mock_open:
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is True
        assert status.login == "tester"
        assert mock_open.call_count == 3
        assert "membership=true" in mock_open.call_args_list[1].args[0].full_url
        assert "/personal_access_tokens/self" in mock_open.call_args_list[2].args[0].full_url

    def test_over_scoped_token_rejected_via_introspection(self) -> None:
        """An account-wide api PAT must never pass as the read PAT (#392)."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_response({"id": 2, "scopes": ["api", "read_api"]}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-wide")
        assert status.ok is False
        assert status.login == "tester"
        assert "over-scoped" in status.message
        assert "api" in status.message

    def test_write_api_scope_rejected_via_introspection(self) -> None:
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_response({"id": 2, "scopes": ["read_api", "write_repository"]}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-write")
        assert status.ok is False
        assert "write_repository" in status.message

    def test_sudo_scope_rejected_via_introspection(self) -> None:
        """An admin-capable (sudo) PAT must never pass as the read PAT."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_response({"id": 2, "scopes": ["read_api", "sudo"]}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-sudo")
        assert status.ok is False
        assert "sudo" in status.message

    def test_admin_mode_scope_rejected_via_introspection(self) -> None:
        """admin_mode (act-as-admin) is outside the read-PAT scope set."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_response({"id": 2, "scopes": ["read_api", "admin_mode"]}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-admin")
        assert status.ok is False
        assert "admin_mode" in status.message

    def test_introspection_unavailable_still_validates(self) -> None:
        """Instances without /personal_access_tokens/self fall back to the
        probe-only validation — but with a caveat in the status message so
        doctor/setup can warn that the over-scope guarantee did not hold."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_http_error(404, "Not Found"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses) as mock_open:
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is True
        assert "scope not verified" in status.message
        assert mock_open.call_count == 3

    def test_introspection_forbidden_adds_caveat(self) -> None:
        """A 403 from introspection is unavailability, not a token failure —
        the caveat must still warn the operator."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_http_error(403, "insufficient_scope"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is True
        assert "scope not verified" in status.message

    def test_transient_introspection_failure_fails_closed(self) -> None:
        """A transport failure during introspection must not silently
        disable the over-scope gate — fail closed with a retryable note,
        mirroring the project-token gate's transient handling."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            urllib.error.URLError("connection reset"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is False
        assert status.login == "tester"
        assert "transient introspection failure" in status.message

    def test_server_error_introspection_fails_closed(self) -> None:
        """A 5xx from introspection is transient — fail closed rather than
        degrade to a pass-with-caveat."""
        responses = [
            _gitlab_response({"id": 1, "username": "tester"}),
            _gitlab_response([{"id": 3}]),
            _gitlab_http_error(502, "Bad Gateway"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_read_pat("gitlab.test", "glpat-read")
        assert status.ok is False
        assert "transient introspection failure" in status.message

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
            side_effect=[
                _gitlab_response({"id": 5, "path": "group/proj"}),
                _gitlab_response({"id": 55, "username": "project_5_bot7"}),
            ],
        ) as mock_open:
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/sub/proj")
        assert status.ok is True
        assert "group%2Fsub%2Fproj" in mock_open.call_args_list[0].args[0].full_url

    def test_project_bot_identity_verified(self) -> None:
        """A token authenticating as the project's bot user is accepted."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_response({"id": 55, "username": "project_5_bot42"}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses) as mock_open:
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is True
        assert "/api/v4/user" in mock_open.call_args_list[1].args[0].full_url

    def test_human_user_token_rejected(self) -> None:
        """A personal PAT with read access must not occupy the project slot."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_response({"id": 1, "username": "alice"}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "glpat-human", "group/proj")
        assert status.ok is False
        assert "alice" in status.message
        assert "project access token" in status.message

    def test_other_projects_bot_rejected(self) -> None:
        """A bot user of a *different* project is not this project's token."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_response({"id": 2, "username": "project_999_bot1"}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-other", "group/proj")
        assert status.ok is False
        assert "project_999_bot1" in status.message

    def test_user_endpoint_unavailable_degrades_with_note(self) -> None:
        """A 404 from /user (endpoint unavailable) degrades to the
        read-access-only probe — with an explicit note in the status."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_http_error(404, "Not Found"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is True
        assert "bot identity not verified" in status.message

    def test_refused_user_endpoint_fails_closed(self) -> None:
        """A token that reads the project but is refused /user (403) is not
        the project's bot identity — it must not silently pass."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_http_error(403, "insufficient_scope"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is False
        assert "refused by /user" in status.message

    def test_transient_user_failure_fails_closed(self) -> None:
        """A transport failure during the RBAC check must not silently
        bypass it — fail closed with a retryable diagnosis."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            urllib.error.URLError("connection reset"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is False
        assert "transient failure" in status.message

    def test_server_error_user_failure_fails_closed(self) -> None:
        """A 5xx from /user is transient — fail closed rather than degrade."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_http_error(502, "Bad Gateway"),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is False
        assert "transient failure" in status.message

    def test_missing_username_fails_closed(self) -> None:
        """A 200 from /user without a username cannot verify the bot
        identity — fail closed instead of silently passing."""
        responses = [
            _gitlab_response({"id": 5, "path": "group/proj"}),
            _gitlab_response({"id": 7}),
        ]
        with patch("sandboxctl.http_utils.urllib.request.urlopen", side_effect=responses):
            status = validate_gitlab_project_token("gitlab.test", "gpat-x", "group/proj")
        assert status.ok is False
        assert "without a user identity" in status.message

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
