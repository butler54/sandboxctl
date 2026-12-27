"""Tests for scoped token management."""

from __future__ import annotations

import io
import json
import urllib.error
from datetime import date, timedelta
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.scoped_tokens import (
    GITLAB_PROJECT_TOKEN_ACCESS_LEVEL,
    GITLAB_PROJECT_TOKEN_LIFETIME_DAYS,
    GitHubTokenManager,
    GitLabMintError,
    GitLabTokenManager,
    ScopedToken,
    resolve_token_strategy,
)


class TestScopedToken:
    """Tests for the ScopedToken data class."""

    def test_creation(self) -> None:
        token = ScopedToken(
            provider="github",
            token="ghp_test",
            repos=["owner/repo1"],
            scope_description="test token",
        )
        assert token.provider == "github"
        assert token.repos == ["owner/repo1"]


class TestGitHubTokenManager:
    """Tests for GitHub token manager."""

    def test_get_authenticated_user(self) -> None:
        mgr = GitHubTokenManager()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout='{"login": "testuser"}')
            assert mgr.get_authenticated_user() == "testuser"

    def test_validate_repos_all_valid(self) -> None:
        mgr = GitHubTokenManager()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout='{"full_name": "owner/repo"}')
            invalid = mgr.validate_repos(["owner/repo"])
            assert invalid == []

    def test_validate_repos_some_invalid(self) -> None:
        mgr = GitHubTokenManager()
        from subprocess import CalledProcessError

        def side_effect(*args: object, **kwargs: object) -> MagicMock:
            cmd = args[0]
            if isinstance(cmd, list) and "/repos/owner/bad" in " ".join(cmd):
                raise CalledProcessError(1, cmd)
            return MagicMock(stdout='{"full_name": "owner/good"}')

        with patch("subprocess.run", side_effect=side_effect):
            invalid = mgr.validate_repos(["owner/good", "owner/bad"])
            assert invalid == ["owner/bad"]


class TestGitLabTokenManager:
    """Tests for GitLab token manager."""

    def test_validate_server_success(self) -> None:
        mgr = GitLabTokenManager(server="https://gitlab.com", token="test")
        with patch("urllib.request.urlopen") as mock_open:
            mock_resp = MagicMock()
            mock_resp.read.return_value = b'{"id": 1, "username": "test"}'
            mock_resp.__enter__ = lambda s: s
            mock_resp.__exit__ = MagicMock(return_value=False)
            mock_open.return_value = mock_resp
            assert mgr.validate_server() is True

    def test_validate_server_failure(self) -> None:
        mgr = GitLabTokenManager(server="https://bad.example.com", token="test")
        with patch("urllib.request.urlopen", side_effect=Exception("Connection refused")):
            assert mgr.validate_server() is False

    def test_private_instance(self) -> None:
        mgr = GitLabTokenManager(server="https://gitlab.internal.example.com", token="glpat-test")
        assert mgr.server == "https://gitlab.internal.example.com"

    def test_bare_hostname_normalized_to_https(self) -> None:
        mgr = GitLabTokenManager(server="gitlab.example.com", token="glpat-test")
        assert mgr.server == "https://gitlab.example.com"

    def test_plaintext_http_server_fails_closed(self) -> None:
        """An http:// server must not silently send tokens unencrypted."""
        from sandboxctl.http_utils import GitLabAPIError

        mgr = GitLabTokenManager(server="http://gitlab.example.com", token="glpat-test")
        assert mgr.server == "http://gitlab.example.com"  # preserved, not mangled
        with pytest.raises(GitLabAPIError) as exc_info:
            mgr._api("/user")
        assert "plaintext http://" in str(exc_info.value)


class TestResolveTokenStrategy:
    """Tests for token resolution from profile repos."""

    def test_github_with_credential(self) -> None:
        repos = {"github": ["owner/repo1", "owner/repo2"]}
        with patch("sandboxctl.scoped_tokens.get_credential", return_value="ghp_stored"):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 1
            assert tokens[0].provider == "github"
            assert tokens[0].token == "ghp_stored"
            assert len(tokens[0].repos) == 2

    def test_github_no_credential(self) -> None:
        repos = {"github": ["owner/repo1"]}
        with patch("sandboxctl.scoped_tokens.get_credential", return_value=None):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 0

    def test_gitlab_with_server_specific_credential(self) -> None:
        repos = {"gitlab.example.com": ["group/project"]}

        def mock_get(service: str, account: str) -> str | None:
            if service == "sandboxctl-gitlab-gitlab-example-com":
                return "glpat-specific"
            return None

        with patch("sandboxctl.scoped_tokens.get_credential", side_effect=mock_get):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 1
            assert tokens[0].provider == "gitlab:gitlab.example.com"

    def test_gitlab_falls_back_to_generic(self) -> None:
        repos = {"gitlab.com": ["group/project"]}

        def mock_get(service: str, account: str) -> str | None:
            if service == "sandboxctl-gitlab-token":
                return "glpat-generic"
            return None

        with patch("sandboxctl.scoped_tokens.get_credential", side_effect=mock_get):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 1
            assert "generic PAT" in tokens[0].scope_description

    def test_mixed_providers(self) -> None:
        repos = {
            "github": ["owner/repo"],
            "gitlab.com": ["group/project"],
        }
        with patch("sandboxctl.scoped_tokens.get_credential", return_value="token123"):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 2
            providers = {t.provider for t in tokens}
            assert "github" in providers
            assert "gitlab:gitlab.com" in providers

    def test_github_dot_com_alias(self) -> None:
        repos = {"github.com": ["owner/repo"]}
        with patch("sandboxctl.scoped_tokens.get_credential", return_value="ghp_test"):
            tokens = resolve_token_strategy(repos)
            assert len(tokens) == 1
            assert tokens[0].provider == "github"

    def test_empty_repos(self) -> None:
        tokens = resolve_token_strategy({})
        assert tokens == []


class TestGitLabValidateProjects:
    """Tests for GitLab project validation."""

    def test_valid_projects(self) -> None:
        mgr = GitLabTokenManager(server="https://gitlab.com", token="test")
        with patch("urllib.request.urlopen") as mock_open:
            mock_resp = MagicMock()
            mock_resp.read.return_value = b'{"id": 1}'
            mock_resp.__enter__ = lambda s: s
            mock_resp.__exit__ = MagicMock(return_value=False)
            mock_open.return_value = mock_resp
            invalid = mgr.validate_projects(["group/project"])
            assert invalid == []

    def test_invalid_projects(self) -> None:
        mgr = GitLabTokenManager(server="https://gitlab.com", token="test")
        with patch("urllib.request.urlopen", side_effect=Exception("404")):
            invalid = mgr.validate_projects(["group/nonexistent"])
            assert invalid == ["group/nonexistent"]


def _gitlab_response(payload: object) -> MagicMock:
    mock_resp = MagicMock()
    if isinstance(payload, dict | list):
        mock_resp.read.return_value = json.dumps(payload).encode()
    else:
        mock_resp.read.return_value = payload
    mock_resp.__enter__ = MagicMock(return_value=mock_resp)
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _gitlab_http_error(status: int, message: str) -> urllib.error.HTTPError:
    body = json.dumps({"message": message}).encode()
    return urllib.error.HTTPError("https://gitlab.test/api/v4/x", status, "err", {}, io.BytesIO(body))


class TestGitLabProjectTokenMinting:
    """Mint / rotate / cleanup of project access tokens (#392)."""

    def _manager(self) -> GitLabTokenManager:
        return GitLabTokenManager(
            server="https://gitlab.test",
            token="glpat-read",
            bootstrap_token="glpat-bootstrap",
        )

    def test_mint_posts_expected_payload(self) -> None:
        mgr = self._manager()
        expires_at = date(2027, 3, 18)
        with patch(
            "urllib.request.urlopen", return_value=_gitlab_response({"id": 9, "token": "gpat-new"})
        ) as mock_open:
            minted = mgr.mint_project_token("group/proj", name="sandboxctl-group-proj", expires_at=expires_at)
        req = mock_open.call_args.args[0]
        assert req.full_url == "https://gitlab.test/api/v4/projects/group%2Fproj/access_tokens"
        assert req.get_method() == "POST"
        assert req.headers["Private-token"] == "glpat-bootstrap"
        payload = json.loads(req.data.decode())
        assert payload == {
            "name": "sandboxctl-group-proj",
            "scopes": ["api"],
            "expires_at": "2027-03-18",
            "access_level": GITLAB_PROJECT_TOKEN_ACCESS_LEVEL,
        }
        assert minted["token"] == "gpat-new"

    def test_mint_default_expiry_is_90_days(self) -> None:
        mgr = self._manager()
        with patch("urllib.request.urlopen", return_value=_gitlab_response({"id": 9, "token": "gpat"})) as mock_open:
            mgr.mint_project_token("group/proj", name="sandboxctl-x")
        payload = json.loads(mock_open.call_args.args[0].data.decode())
        expected = (date.today() + timedelta(days=GITLAB_PROJECT_TOKEN_LIFETIME_DAYS)).isoformat()
        assert payload["expires_at"] == expected

    def test_mint_instance_policy_rejection_surfaces_verbatim(self) -> None:
        mgr = self._manager()
        with patch(
            "urllib.request.urlopen",
            side_effect=_gitlab_http_error(400, "{lifetime} cannot be greater than 60 days"),
        ):
            with pytest.raises(GitLabMintError) as exc_info:
                mgr.mint_project_token("group/proj", name="sandboxctl-x")
        message = str(exc_info.value)
        assert "cannot be greater than 60 days" in message
        assert "docs/configuration/credentials.md" in message
        assert "sandboxctl setup" in message

    def test_mint_without_bootstrap_fails_closed(self) -> None:
        mgr = GitLabTokenManager(server="https://gitlab.test", token="", bootstrap_token="")
        with pytest.raises(GitLabMintError, match="no bootstrap PAT"):
            mgr.mint_project_token("group/proj", name="sandboxctl-x")

    def test_mint_response_without_token_fails(self) -> None:
        mgr = self._manager()
        with patch("urllib.request.urlopen", return_value=_gitlab_response({"id": 9})):
            with pytest.raises(GitLabMintError, match="no token"):
                mgr.mint_project_token("group/proj", name="sandboxctl-x")

    def test_cleanup_deletes_only_owned_tokens(self) -> None:
        mgr = self._manager()
        listing = [
            {"id": 1, "name": "sandboxctl-old"},
            {"id": 2, "name": "operator-owned"},
            {"id": 3, "name": "sandboxctl-kept"},
            {"id": 4, "name": "unrelated"},
        ]
        responses = [_gitlab_response(listing)] + [_gitlab_response({}) for _ in range(2)]
        with patch("urllib.request.urlopen", side_effect=responses) as mock_open:
            deleted = mgr.cleanup_owned_tokens("group/proj", keep_token_id=3)
        assert deleted == ["sandboxctl-old"]
        delete_calls = [c.args[0] for c in mock_open.call_args_list if c.args[0].get_method() == "DELETE"]
        assert len(delete_calls) == 1
        assert delete_calls[0].full_url == "https://gitlab.test/api/v4/projects/group%2Fproj/access_tokens/1"

    def test_cleanup_tolerates_revocation_failure(self) -> None:
        mgr = self._manager()
        listing = [{"id": 1, "name": "sandboxctl-stale"}]
        responses = [_gitlab_response(listing), _gitlab_http_error(403, "not allowed")]
        with patch("urllib.request.urlopen", side_effect=responses):
            assert mgr.cleanup_owned_tokens("group/proj") == []

    def test_validate_project_token_delegates(self) -> None:
        mgr = self._manager()
        with patch(
            "sandboxctl.scoped_tokens.validate_gitlab_project_token",
            return_value=MagicMock(ok=True),
        ) as mock_validate:
            mgr.validate_project_token("group/proj", "gpat-x")
        mock_validate.assert_called_once_with("https://gitlab.test", "gpat-x", "group/proj")

    def test_validate_read_pat_delegates(self) -> None:
        mgr = self._manager()
        with patch(
            "sandboxctl.scoped_tokens.validate_gitlab_read_pat",
            return_value=MagicMock(ok=True, login="tester"),
        ) as mock_validate:
            mgr.validate_read_pat()
        mock_validate.assert_called_once_with("https://gitlab.test", "glpat-read")

    def test_validate_bootstrap_pat_delegates(self) -> None:
        mgr = self._manager()
        with patch(
            "sandboxctl.scoped_tokens.validate_gitlab_bootstrap_pat",
            return_value=MagicMock(ok=True),
        ) as mock_validate:
            mgr.validate_bootstrap_pat()
        mock_validate.assert_called_once_with("https://gitlab.test", "glpat-bootstrap")
