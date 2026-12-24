"""Tests for scoped token management (GitHub fine-grained PAT pair, GitLab)."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.credentials import (
    CREDENTIALS_META_FILENAME,
    EXPIRY_WARNING_DAYS,
    credential_expiry_status,
    load_credential_expiry,
    record_credential_expiry,
)
from sandboxctl.http_utils import GitHubApiResult
from sandboxctl.scoped_tokens import (
    GitHubTokenManager,
    GitLabTokenManager,
    ScopedToken,
    TokenUnreachableError,
    TokenValidationError,
    collect_github_repos,
    resolve_token_strategy,
    validate_legacy_token,
)

FINE_GRAINED = "github_pat_finegrained123"
CLASSIC = "ghp_classic123"


def _api_result(
    status: int = 200,
    body: dict | list | None = None,
    headers: dict[str, str] | None = None,
) -> GitHubApiResult:
    return GitHubApiResult(status=status, headers=headers or {}, body=body)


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


class TestFineGrainedValidation:
    """Fail-closed token-shape checks for both PAT slots."""

    def test_rejects_missing_fine_grained_prefix(self) -> None:
        mgr = GitHubTokenManager()
        with pytest.raises(TokenValidationError) as excinfo:
            mgr.validate_read_token(CLASSIC)
        # The rejection must be actionable: it names the fix.
        assert "fine-grained" in str(excinfo.value)
        assert "docs/configuration/credentials.md" in str(excinfo.value)
        # No HTTP call is needed to reject a structurally classic token.
        assert not hasattr(excinfo, "__cause__")

    def test_rejects_classic_pat_via_oauth_scopes_header(self) -> None:
        mgr = GitHubTokenManager()
        with patch(
            "sandboxctl.scoped_tokens.github_api_get",
            return_value=_api_result(
                body={"login": "testuser"},
                headers={"x-oauth-scopes": "repo, gist"},
            ),
        ) as mock_get:
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_read_token(FINE_GRAINED)
        mock_get.assert_called_once()
        assert "classic PAT" in str(excinfo.value)
        assert "x-oauth-scopes" in str(excinfo.value)

    def test_rejects_non_200_user_response(self) -> None:
        mgr = GitHubTokenManager()
        with patch(
            "sandboxctl.scoped_tokens.github_api_get",
            return_value=_api_result(status=401, body={"message": "Bad credentials"}),
        ):
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_read_token(FINE_GRAINED)
        assert "401" in str(excinfo.value)

    def test_rejects_200_without_login(self) -> None:
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=_api_result(body={})):
            with pytest.raises(TokenValidationError):
                mgr.validate_read_token(FINE_GRAINED)

    def test_valid_read_token_returns_login(self) -> None:
        mgr = GitHubTokenManager()
        with patch(
            "sandboxctl.scoped_tokens.github_api_get",
            return_value=_api_result(body={"login": "testuser"}),
        ):
            assert mgr.validate_read_token(FINE_GRAINED) == "testuser"

    def test_transport_error_is_actionable(self) -> None:
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=OSError("refused")):
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_read_token(FINE_GRAINED)
        # Position-anchored: the host is where the error message says it is,
        # not merely somewhere inside it (CodeQL: incomplete URL substring
        # sanitization).
        assert str(excinfo.value).startswith("could not reach api.github.com")


class TestValidateWriteToken:
    """Write PAT coverage validation: 200 + push == true on every repo."""

    @staticmethod
    def _user_result() -> GitHubApiResult:
        return _api_result(body={"login": "testuser"})

    def test_full_coverage_passes(self) -> None:
        mgr = GitHubTokenManager()

        def fake_get(token: str, path: str, timeout: int = 10) -> GitHubApiResult:
            if path == "/user":
                return TestValidateWriteToken._user_result()
            assert path.startswith("/repos/")
            return _api_result(body={"permissions": {"push": True, "pull": True}})

        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=fake_get):
            assert mgr.validate_write_token(FINE_GRAINED, ["owner/one", "owner/two"]) == "testuser"

    def test_missing_push_is_reported(self) -> None:
        mgr = GitHubTokenManager()

        def fake_get(token: str, path: str, timeout: int = 10) -> GitHubApiResult:
            if path == "/user":
                return TestValidateWriteToken._user_result()
            return _api_result(body={"permissions": {"push": False}})

        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=fake_get):
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["owner/readonly", "owner/missing"])
        message = str(excinfo.value)
        assert "does not grant push" in message
        assert "owner/readonly" in message
        assert "owner/missing" in message

    def test_inaccessible_repos_reported_distinctly(self) -> None:
        mgr = GitHubTokenManager()

        def fake_get(token: str, path: str, timeout: int = 10) -> GitHubApiResult:
            if path == "/user":
                return TestValidateWriteToken._user_result()
            if path.endswith("/repos/owner/hidden"):
                return _api_result(status=404, body={"message": "Not Found"})
            if path.endswith("/repos/owner/orgblocked"):
                return _api_result(status=403, body={"message": "Forbidden"})
            return _api_result(body={"permissions": {"push": True}})

        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=fake_get):
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["owner/hidden", "owner/orgblocked"])
        message = str(excinfo.value)
        assert "inaccessible with this token (org PAT policy?)" in message
        assert "owner/hidden" in message
        assert "owner/orgblocked" in message

    def test_no_repos_required_trivially_passes(self) -> None:
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=self_user()):
            assert mgr.validate_write_token(FINE_GRAINED, []) == "testuser"

    def test_malformed_repo_name_is_rejected_before_any_request(self) -> None:
        """Repo strings from profiles must never reach the request path
        unsanitized (path traversal, query injection)."""
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=self_user()) as mock_get:
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["owner/repo?per_page=1", "owner/../user"])
        mock_get.assert_called_once()  # only the /user shape check; no /repos call
        message = str(excinfo.value)
        assert "invalid repository name" in message
        assert "owner/repo?per_page=1" in message
        assert "[repos]" in message

    def test_path_traversal_repo_name_is_rejected(self) -> None:
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=self_user()) as mock_get:
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["owner/../user"])
        mock_get.assert_called_once()  # only the /user shape check; no /repos call
        assert "owner/../user" in str(excinfo.value)

    def test_dot_segment_repo_name_is_rejected(self) -> None:
        """Single-slash dot-segment names (../user, owner/..) match the
        character class but must never reach the request path (#397 review)."""
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=self_user()) as mock_get:
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["../user", "owner/..", "./repo"])
        mock_get.assert_called_once()  # only the /user shape check; no /repos call
        message = str(excinfo.value)
        assert "invalid repository name" in message
        assert "dot-only" in message
        assert "'../user'" in message

    def test_repo_name_with_trailing_newline_is_rejected(self) -> None:
        """A trailing newline passes the ``$`` anchor (which matches just
        before one) but must never reach the request path: urllib would
        silently strip it and validate a different repo (#397 review)."""
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=self_user()) as mock_get:
            with pytest.raises(TokenValidationError) as excinfo:
                mgr.validate_write_token(FINE_GRAINED, ["owner/name\n"])
        mock_get.assert_called_once()  # only the /user shape check; no /repos call
        message = str(excinfo.value)
        assert "invalid repository name" in message
        assert "owner/name" in message


def self_user() -> GitHubApiResult:
    return _api_result(body={"login": "testuser"})


class TestListPushableRepos:
    """The Write PAT's effective coverage via GET /user/repos."""

    @staticmethod
    def _repo(full_name: str, push: bool = True) -> dict:
        return {"full_name": full_name, "permissions": {"push": push, "pull": True}}

    def test_lists_pushable_repos_across_pages(self) -> None:
        mgr = GitHubTokenManager()
        pages = {
            "/user/repos?per_page=100&page=1": [TestListPushableRepos._repo(f"owner/r{i}") for i in range(100)],
            "/user/repos?per_page=100&page=2": [
                TestListPushableRepos._repo("owner/extra"),
                TestListPushableRepos._repo("owner/nopush", push=False),
            ],
        }

        def fake_get(token: str, path: str, timeout: int = 10) -> GitHubApiResult:
            return _api_result(body=pages[path])

        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=fake_get):
            pushable = mgr.list_pushable_repos(FINE_GRAINED)
        assert pushable == sorted({*[f"owner/r{i}" for i in range(100)], "owner/extra"})

    def test_api_error_raises_validation_error(self) -> None:
        mgr = GitHubTokenManager()
        with patch("sandboxctl.scoped_tokens.github_api_get", return_value=_api_result(status=403)):
            with pytest.raises(TokenValidationError):
                mgr.list_pushable_repos(FINE_GRAINED)


class TestCollectGithubRepos:
    """The union of every profile's [repos] is the coverage baseline."""

    def test_unions_all_profiles(self, tmp_path: Path) -> None:
        from sandboxctl.config import SandboxctlConfig

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "a.toml").write_text('[repos]\ngithub = ["owner/one"]\n"github.com" = ["owner/shared"]\n')
        (profiles_dir / "b.toml").write_text('[repos]\ngithub = ["owner/two"]\n')
        (profiles_dir / "broken.toml").write_text("not = [valid toml")
        config = SandboxctlConfig(config_dir=tmp_path, profiles_dir=profiles_dir)

        baseline = collect_github_repos(config)
        assert baseline.repos == ["owner/one", "owner/shared", "owner/two"]
        # The broken profile is always named — never silently skipped.
        assert baseline.unloadable == ["broken"]

    def test_no_profiles(self, tmp_path: Path) -> None:
        from sandboxctl.config import SandboxctlConfig

        config = SandboxctlConfig(config_dir=tmp_path, profiles_dir=tmp_path / "profiles")
        baseline = collect_github_repos(config)
        assert baseline.repos == []
        assert baseline.unloadable == []

    def test_merge_only_restricts_the_required_baseline(self, tmp_path: Path) -> None:
        """Only merge-mode profiles' repos are required Write PAT coverage
        (the baseline setup and doctor both enforce)."""
        from sandboxctl.config import SandboxctlConfig

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "merge.toml").write_text(
            '[credentials]\ngithub = "merge"\n\n[repos]\ngithub = ["owner/merge-repo"]\n'
        )
        (profiles_dir / "read.toml").write_text(
            '[credentials]\ngithub = "read"\n\n[repos]\ngithub = ["owner/read-repo"]\n'
        )
        config = SandboxctlConfig(config_dir=tmp_path, profiles_dir=profiles_dir)

        merge_baseline = collect_github_repos(config, merge_only=True)
        assert merge_baseline.repos == ["owner/merge-repo"]
        all_baseline = collect_github_repos(config)
        assert all_baseline.repos == ["owner/merge-repo", "owner/read-repo"]

    def test_unloadable_profiles_are_always_reported(self, tmp_path: Path) -> None:
        """A profile that fails to load is excluded from the baseline but its
        name is always part of the result — never an optional out-parameter —
        so no caller can silently validate against the shrunken baseline
        (#397 review)."""
        from sandboxctl.config import SandboxctlConfig

        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "a.toml").write_text('[repos]\ngithub = ["owner/one"]\n')
        (profiles_dir / "broken.toml").write_text("not = [valid toml")
        config = SandboxctlConfig(config_dir=tmp_path, profiles_dir=profiles_dir)

        baseline = collect_github_repos(config)
        assert baseline.repos == ["owner/one"]
        assert baseline.unloadable == ["broken"]


class TestValidateLegacyToken:
    """The shared legacy-token validation used by doctor and setup (#397)."""

    def test_valid_token_returns_login(self) -> None:
        with patch(
            "sandboxctl.scoped_tokens.github_api_get",
            return_value=_api_result(body={"login": "legacyuser"}),
        ):
            assert validate_legacy_token("ghp_legacy") == "legacyuser"

    def test_rejected_token_raises_validation_error(self) -> None:
        with patch(
            "sandboxctl.scoped_tokens.github_api_get",
            return_value=_api_result(status=401, body={"message": "Bad credentials"}),
        ):
            with pytest.raises(TokenValidationError, match="rejected"):
                validate_legacy_token("ghp_stale")

    def test_transport_failure_raises_unreachable_error(self) -> None:
        """A transport failure is a reachability problem, distinct from a
        rejected token — but still a TokenValidationError for existing
        callers (#397 review)."""
        with patch("sandboxctl.scoped_tokens.github_api_get", side_effect=OSError("connection refused")):
            with pytest.raises(TokenUnreachableError, match="could not reach api.github.com"):
                validate_legacy_token("ghp_legacy")

    def test_unreachable_error_is_a_validation_error(self) -> None:
        assert issubclass(TokenUnreachableError, TokenValidationError)


class TestExpiryMetadata:
    """credentials-meta.json: {service: expires_at} (#391)."""

    def test_record_and_load_roundtrip(self, tmp_path: Path) -> None:
        record_credential_expiry(tmp_path, "sandboxctl-github-read-pat", "2027-01-31")
        record_credential_expiry(tmp_path, "sandboxctl-github-write-pat", date(2027, 2, 28))
        assert load_credential_expiry(tmp_path, "sandboxctl-github-read-pat") == date(2027, 1, 31)
        assert load_credential_expiry(tmp_path, "sandboxctl-github-write-pat") == date(2027, 2, 28)
        raw = json.loads((tmp_path / CREDENTIALS_META_FILENAME).read_text())
        assert raw == {
            "sandboxctl-github-read-pat": "2027-01-31",
            "sandboxctl-github-write-pat": "2027-02-28",
        }

    def test_missing_file_and_entry_are_unknown(self, tmp_path: Path) -> None:
        assert load_credential_expiry(tmp_path, "any") is None
        record_credential_expiry(tmp_path, "known", "2027-01-31")
        assert load_credential_expiry(tmp_path, "unknown") is None

    def test_damaged_file_loads_as_unknown(self, tmp_path: Path) -> None:
        (tmp_path / CREDENTIALS_META_FILENAME).write_text("{not json")
        assert load_credential_expiry(tmp_path, "any") is None

    def test_record_rejects_damaged_file(self, tmp_path: Path) -> None:
        (tmp_path / CREDENTIALS_META_FILENAME).write_text("{not json")
        with pytest.raises(ValueError, match="damaged"):
            record_credential_expiry(tmp_path, "any", "2027-01-31")

    def test_record_rejects_unparseable_date(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="YYYY-MM-DD"):
            record_credential_expiry(tmp_path, "any", "not-a-date")

    def test_status_unknown_ok_warn_expired(self, tmp_path: Path) -> None:
        service = "sandboxctl-github-read-pat"
        today = date(2027, 1, 1)
        assert credential_expiry_status(tmp_path, service, today=today) == "unknown"

        record_credential_expiry(tmp_path, service, today + timedelta(days=90))
        assert credential_expiry_status(tmp_path, service, today=today) == "ok"

        record_credential_expiry(tmp_path, service, today + timedelta(days=EXPIRY_WARNING_DAYS))
        assert credential_expiry_status(tmp_path, service, today=today) == "warn"

        record_credential_expiry(tmp_path, service, today - timedelta(days=1))
        assert credential_expiry_status(tmp_path, service, today=today) == "expired"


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


class TestDeprecatedAliases:
    """Removed pre-PAT-pair names stay importable one release cycle (#397
    review): they warn and raise an actionable error instead of breaking
    downstream imports."""

    def test_resolve_token_strategy_warns_and_raises(self) -> None:
        with pytest.deprecated_call():
            with pytest.raises(NotImplementedError, match="PAT pair"):
                resolve_token_strategy({"github": ["owner/repo"]})

    def test_validate_repos_warns_and_raises(self) -> None:
        mgr = GitHubTokenManager()
        with pytest.deprecated_call():
            with pytest.raises(NotImplementedError, match="validate_write_token"):
                mgr.validate_repos(["owner/repo"])

    def test_get_authenticated_user_warns_and_raises(self) -> None:
        mgr = GitHubTokenManager()
        with pytest.deprecated_call():
            with pytest.raises(NotImplementedError, match="validate_read_token"):
                mgr.get_authenticated_user()
