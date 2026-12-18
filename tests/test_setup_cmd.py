"""Tests for setup_cmd module (onboarding steps, including MLflow)."""

from __future__ import annotations

from unittest.mock import MagicMock

from sandboxctl.config import SandboxctlConfig
from sandboxctl.http_utils import GitLabTokenStatus


def test_setup_mlflow_prompted() -> None:
    """Setup prompts for optional MLflow tracking server installation."""
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from sandboxctl.config import MlflowConfig, SandboxctlConfig
    from sandboxctl.setup_cmd import _setup_mlflow

    # Scenario 1: user opts in, container not running → start called
    with tempfile.TemporaryDirectory() as tmpdir:
        mlflow_cfg = MlflowConfig(managed=True, port=5050, data_dir=Path(tmpdir))
        config = SandboxctlConfig(config_dir=Path(tmpdir), mlflow=mlflow_cfg)

        with (
            patch("sandboxctl.setup_cmd.typer.confirm", return_value=True) as mock_confirm,
            patch("sandboxctl.mlflow_cmd.is_mlflow_running", return_value=False),
            patch("sandboxctl.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            _setup_mlflow(config)

            # Confirm was called
            mock_confirm.assert_called_once()
            # Start was called
            mock_start.assert_called_once_with(Path(tmpdir), 5050)

    # Scenario 2: user opts in, container already running → skip start
    with tempfile.TemporaryDirectory() as tmpdir:
        mlflow_cfg = MlflowConfig(managed=True, port=5050, data_dir=Path(tmpdir))
        config = SandboxctlConfig(config_dir=Path(tmpdir), mlflow=mlflow_cfg)

        with (
            patch("sandboxctl.setup_cmd.typer.confirm", return_value=True),
            patch("sandboxctl.mlflow_cmd.is_mlflow_running", return_value=True),
            patch("sandboxctl.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            _setup_mlflow(config)

            # Start was not called
            mock_start.assert_not_called()

    # Scenario 3: user declines → no start
    with tempfile.TemporaryDirectory() as tmpdir:
        mlflow_cfg = MlflowConfig(managed=True, port=5050, data_dir=Path(tmpdir))
        config = SandboxctlConfig(config_dir=Path(tmpdir), mlflow=mlflow_cfg)

        with (
            patch("sandboxctl.setup_cmd.typer.confirm", return_value=False),
            patch("sandboxctl.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            _setup_mlflow(config)

            # Start was not called
            mock_start.assert_not_called()

    # Scenario 4: external mode (managed=False) → skip without prompting
    with tempfile.TemporaryDirectory() as tmpdir:
        mlflow_cfg = MlflowConfig(managed=False, tracking_uri="https://external.mlflow.example.com")
        config = SandboxctlConfig(config_dir=Path(tmpdir), mlflow=mlflow_cfg)

        with (
            patch("sandboxctl.setup_cmd.typer.confirm") as mock_confirm,
            patch("sandboxctl.mlflow_cmd.start_mlflow_container") as mock_start,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            _setup_mlflow(config)

            # No prompt
            mock_confirm.assert_not_called()
            # No start
            mock_start.assert_not_called()


# =========================================================================
# GitLab scoped credentials setup (#392)
# =========================================================================


def _gitlab_setup_config(tmpdir: str) -> SandboxctlConfig:
    """A real SandboxctlConfig pointed at a temp config dir."""
    from pathlib import Path

    return SandboxctlConfig(config_dir=Path(tmpdir))


def _profile_with_gitlab(server: str, project: str) -> MagicMock:
    """A minimal profile MagicMock with one GitLab server and project."""
    profile = MagicMock()
    profile.repos = {server: [project]}
    profile.credentials.gitlab_servers = []
    return profile


class TestGitlabServerProjects:
    def test_discovers_servers_and_projects(self) -> None:
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _gitlab_server_projects

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        other = MagicMock()
        other.repos = {"github": ["owner/repo"], "gitlab.example.com": ["group/another"]}
        other.credentials.gitlab_servers = ["gitlab.second.com"]
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["a", "b"]),
                patch("sandboxctl.setup_cmd.load_profile", side_effect=[profile, other]),
            ):
                result = _gitlab_server_projects(config)
        assert result == {
            "gitlab.example.com": ["group/another", "group/project"],
            "gitlab.second.com": [],
        }

    def test_discovers_projects_for_servers_without_gitlab_substring(self) -> None:
        """A server declared via credentials.gitlab_servers discovers its
        [repos] projects even when its name does not contain "gitlab"
        (matching doctor's _discover_projects contract)."""
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _gitlab_server_projects

        profile = MagicMock()
        profile.repos = {"git.corp": ["group/proj"], "github": ["owner/repo"]}
        profile.credentials.gitlab_servers = ["git.corp", "source.internal"]
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            ):
                result = _gitlab_server_projects(config)
        assert result == {"git.corp": ["group/proj"], "source.internal": []}

    def test_no_servers(self) -> None:
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _gitlab_server_projects

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            with patch("sandboxctl.setup_cmd.list_profiles", return_value=[]):
                assert _gitlab_server_projects(config) == {}


class TestSetupGitlabPats:
    """Guided three-role provisioning: read PAT, bootstrap, project tokens."""

    def _run(
        self,
        tmpdir: str,
        *,
        profiles: dict[str, MagicMock],
        credentials: dict[str, str],
        prompts: list[str],
        validator_results: dict[tuple, GitLabTokenStatus] | None = None,
        manager: MagicMock | None = None,
    ) -> tuple:
        """Run _setup_gitlab_pats with patched I/O and credential lookups."""
        from datetime import date, timedelta
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        validator_results = validator_results or {}
        config = _gitlab_setup_config(tmpdir)
        stored = dict(credentials)
        if manager is None:
            manager = MagicMock()
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)
            manager.mint_project_token.return_value = {
                "id": 1,
                "token": "gpat-minted",
                "expires_at": (date.today() + timedelta(days=90)).isoformat(),
            }
            manager.cleanup_owned_tokens.return_value = []

        def fake_get(service: str, account: str) -> str | None:
            return stored.get(service)

        def fake_store(service: str, account: str, secret: str) -> None:
            stored[service] = secret

        # Validator result lookup keyed by (server, token).
        def fake_read_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
            return validator_results.get(("read", server, token))

        def fake_bootstrap_pat(server: str, token: str, timeout: int = 10) -> GitLabTokenStatus:
            return validator_results.get(("bootstrap", server, token))

        def fake_project_token(server: str, token: str, project: str, timeout: int = 10) -> GitLabTokenStatus:
            return validator_results.get(("project", server, token, project))

        prompt_iter = iter(prompts)

        def fake_prompt(message: str, **kwargs: object) -> str:
            return next(prompt_iter)

        with (
            patch("sandboxctl.setup_cmd.list_profiles", return_value=list(profiles)),
            patch("sandboxctl.setup_cmd.load_profile", side_effect=list(profiles.values())),
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
            patch("sandboxctl.setup_cmd.typer.prompt", side_effect=fake_prompt),
            patch("sandboxctl.setup_cmd.typer.echo"),
            patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
            patch("sandboxctl.http_utils.validate_gitlab_read_pat", side_effect=fake_read_pat),
            patch("sandboxctl.http_utils.validate_gitlab_bootstrap_pat", side_effect=fake_bootstrap_pat),
            patch("sandboxctl.http_utils.validate_gitlab_project_token", side_effect=fake_project_token),
        ):
            result = _setup_gitlab_pats(config)
        return config, result, stored

    def test_full_flow_stores_three_roles(self) -> None:
        import json
        import tempfile
        from datetime import date, timedelta

        from sandboxctl.http_utils import GitLabTokenStatus

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            expires_at = (date.today() + timedelta(days=90)).isoformat()
            # Prompts: read PAT, read expiry, bootstrap PAT, bootstrap expiry.
            # The project token is minted via the bootstrap — no prompt.
            config, result, stored = self._run(
                tmpdir,
                profiles={"dev": profile},
                credentials={},
                prompts=["glpat-read", expires_at, "glpat-boot", expires_at],
                validator_results={
                    ("read", "gitlab.example.com", "glpat-read"): GitLabTokenStatus(ok=True, login="tester"),
                    ("bootstrap", "gitlab.example.com", "glpat-boot"): GitLabTokenStatus(ok=True, login="tester"),
                },
            )
            assert result == {"gitlab.example.com": "glpat-read"}
            assert stored["sandboxctl-gitlab-read-gitlab-example-com"] == "glpat-read"
            assert stored["sandboxctl-gitlab-bootstrap-gitlab-example-com"] == "glpat-boot"
            # Minted project token stored under its project slot.
            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "gpat-minted"
            meta = json.loads((config.config_dir / "credentials-meta.json").read_text())
            assert meta["sandboxctl-gitlab-read-gitlab-example-com"] == expires_at
            assert meta["sandboxctl-gitlab-bootstrap-gitlab-example-com"] == expires_at
            assert meta["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == expires_at

    def test_invalid_read_pat_never_stored(self) -> None:
        import tempfile

        from sandboxctl.http_utils import GitLabTokenStatus

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config, result, stored = self._run(
                tmpdir,
                profiles={"dev": profile},
                credentials={},
                prompts=["bad-read", "glpat-boot", "2099-01-01"],
                validator_results={
                    ("read", "gitlab.example.com", "bad-read"): GitLabTokenStatus(ok=False, message="401 Unauthorized"),
                    ("bootstrap", "gitlab.example.com", "glpat-boot"): GitLabTokenStatus(ok=True, login="tester"),
                },
            )
            assert result == {"gitlab.example.com": None}
            assert "sandboxctl-gitlab-read-gitlab-example-com" not in stored
            # The bootstrap still worked; the project token was minted.
            assert stored["sandboxctl-gitlab-bootstrap-gitlab-example-com"] == "glpat-boot"

    def test_manual_fallback_stores_project_token_in_mint_slot(self) -> None:
        import tempfile

        from sandboxctl.http_utils import GitLabTokenStatus

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        manager = MagicMock()
        manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)
        with tempfile.TemporaryDirectory() as tmpdir:
            config, result, stored = self._run(
                tmpdir,
                profiles={"dev": profile},
                credentials={"sandboxctl-gitlab-read-gitlab-example-com": "glpat-read"},
                prompts=["", "gpat-manual", "2099-01-01"],
                # Skip bootstrap (empty prompt), then paste a manual project token.
                validator_results={
                    ("read", "gitlab.example.com", "glpat-read"): GitLabTokenStatus(ok=True, login="tester"),
                    ("project", "gitlab.example.com", "gpat-manual", "group/project"): GitLabTokenStatus(ok=True),
                },
                manager=manager,
            )
            assert result == {"gitlab.example.com": "glpat-read"}
            assert "sandboxctl-gitlab-bootstrap-gitlab-example-com" not in stored
            # The manual token occupies the same slot a minted token would.
            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "gpat-manual"
            manager.mint_project_token.assert_not_called()

    def test_bootstrap_never_staged_into_sandbox(self) -> None:
        """Acceptance 5: the bootstrap PAT is never staged into any sandbox.

        Setup is host-side only: it must never touch the sandbox export
        helpers. The staged GITLAB_TOKEN role belongs to the read PAT.
        """
        import tempfile
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        manager = MagicMock()
        manager.mint_project_token.return_value = {"id": 1, "token": "gpat-new", "expires_at": "2027-03-18"}
        manager.cleanup_owned_tokens.return_value = []
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            }

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.store_credential") as mock_store,
                patch("sandboxctl.setup_cmd.typer.prompt"),
                patch("sandboxctl.setup_cmd.typer.echo"),
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
                patch("sandboxctl.credentials.upsert_bashrc_export") as mock_upsert,
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)
            # No sandbox staging happened at all: host-side only.
            mock_upsert.assert_not_called()
            for call in mock_store.call_args_list:
                assert "bootstrap" not in call.args[0]

    def test_rotation_on_unreadable_expiry_re_records(self) -> None:
        """A corrupt (non-ISO) recorded expiry must trigger rotation so the
        metadata is re-recorded — a regression that rotated on every run or
        never would go unnoticed without this."""
        import json
        import tempfile
        from datetime import date, timedelta
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            # Corrupt expiry for a stored, still-valid token → must rotate.
            from sandboxctl.credentials import record_credential_expiry

            record_credential_expiry(
                config.config_dir,
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject",
                "someday",
            )
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject": "gpat-valid",
            }
            minted_expiry = (date.today() + timedelta(days=90)).isoformat()

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            def fake_store(service: str, account: str, secret: str) -> None:
                stored[service] = secret

            manager = MagicMock()
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)
            manager.mint_project_token.return_value = {"id": 7, "token": "gpat-new", "expires_at": minted_expiry}
            manager.cleanup_owned_tokens.return_value = []

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
                patch("sandboxctl.setup_cmd.typer.prompt"),
                patch("sandboxctl.setup_cmd.typer.echo"),
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)

            # Rotation was triggered: the still-valid token was replaced and
            # its (previously unreadable) expiry re-recorded.
            manager.mint_project_token.assert_called_once_with("group/project", name="sandboxctl-group%2Fproject")
            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "gpat-new"
            meta = json.loads((config.config_dir / "credentials-meta.json").read_text())
            assert meta["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == minted_expiry

    def test_corrupt_meta_file_rotates_to_re_record(self) -> None:
        """A corrupt credentials-meta.json must not silently disable
        rotation (every expiry reading as MISSING, which never rotates):
        stored tokens are treated as having unreadable expiries and rotated
        so the metadata is re-recorded, repairing the file."""
        import json
        import tempfile
        from datetime import date, timedelta
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            config.config_dir.mkdir(parents=True, exist_ok=True)
            # Corrupt the metadata file: a stored, still-valid token must
            # read as INVALID (rotate to re-record), not MISSING.
            (config.config_dir / "credentials-meta.json").write_text("{not json")
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject": "gpat-valid",
            }
            minted_expiry = (date.today() + timedelta(days=90)).isoformat()

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            def fake_store(service: str, account: str, secret: str) -> None:
                stored[service] = secret

            manager = MagicMock()
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)
            manager.mint_project_token.return_value = {"id": 7, "token": "***", "expires_at": minted_expiry}
            manager.cleanup_owned_tokens.return_value = []

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
                patch("sandboxctl.setup_cmd.typer.prompt"),
                patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)

            # Rotation was triggered despite the still-valid stored token.
            manager.mint_project_token.assert_called_once_with("group/project", name="sandboxctl-group%2Fproject")
            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "***"
            # The metadata file was repaired with the re-recorded expiry.
            meta = json.loads((config.config_dir / "credentials-meta.json").read_text())
            assert meta["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == minted_expiry
            # The operator was told why the rotation happened.
            echoed = "\n".join(str(call.args[0]) for call in mock_echo.call_args_list)
            assert "credentials-meta.json is present but unreadable" in echoed

    def test_valid_project_token_without_recorded_expiry_is_not_rotated(self) -> None:
        """A missing (unknown) expiry must not churn tokens on every run."""
        import tempfile
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject": "gpat-valid",
            }

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            manager = MagicMock()
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.typer.echo"),
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)

            manager.mint_project_token.assert_not_called()

    def test_colliding_server_names_refuse_provisioning(self) -> None:
        """gitlab.com and gitlab-com collapse onto one service — refuse
        instead of crossing credentials between instances."""
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = MagicMock()
        profile.repos = {"gitlab.com": ["group/a"], "gitlab-com": ["group/b"]}
        profile.credentials.gitlab_servers = []
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential") as mock_get,
                patch("sandboxctl.setup_cmd.store_credential") as mock_store,
                patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
                patch("sandboxctl.setup_cmd.typer.prompt") as mock_prompt,
            ):
                result = _setup_gitlab_pats(config)
            assert result == {}
            mock_get.assert_not_called()
            mock_store.assert_not_called()
            mock_prompt.assert_not_called()
            echoed = " ".join(str(call.args[0]) for call in mock_echo.call_args_list)
            assert "map to the same" in echoed
            assert "keychain service" in echoed

    def test_prompt_expiry_warns_on_past_date(self) -> None:
        """A past expiry is recorded but the operator is warned that doctor
        will report it as expired (typo guard, 2007-01-01 etc.)."""
        import tempfile
        from unittest.mock import patch

        from sandboxctl.credentials import load_credentials_meta
        from sandboxctl.setup_cmd import _prompt_expiry

        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            with (
                patch("sandboxctl.setup_cmd.typer.prompt", return_value="2007-01-01"),
                patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
            ):
                _prompt_expiry(config, "sandboxctl-gitlab-read-gitlab-example-com")
            echoed = " ".join(str(call.args[0]) for call in mock_echo.call_args_list)
            assert "in the past" in echoed
            assert "recorded anyway" in echoed
            meta = load_credentials_meta(config.config_dir)
            assert meta["sandboxctl-gitlab-read-gitlab-example-com"] == "2007-01-01"

    def test_rotation_via_bootstrap_mints_and_records_expiry(self) -> None:
        import json
        import tempfile
        from datetime import date, timedelta
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            # Stored project token is already expired → must rotate.
            stale_expiry = (date.today() - timedelta(days=5)).isoformat()
            from sandboxctl.credentials import record_credential_expiry

            record_credential_expiry(
                config.config_dir,
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject",
                stale_expiry,
            )
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
                "sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject": "gpat-stale",
            }
            minted_expiry = (date.today() + timedelta(days=90)).isoformat()

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            def fake_store(service: str, account: str, secret: str) -> None:
                stored[service] = secret

            manager = MagicMock()
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)
            manager.mint_project_token.return_value = {"id": 42, "token": "gpat-new", "expires_at": minted_expiry}
            manager.cleanup_owned_tokens.return_value = ["sandboxctl-group%2Fproject"]

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
                patch("sandboxctl.setup_cmd.typer.prompt"),
                patch("sandboxctl.setup_cmd.typer.echo"),
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager) as mock_mgr,
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)

            # The stale token was rotated with the minted one.
            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "gpat-new"
            manager.mint_project_token.assert_called_once_with("group/project", name="sandboxctl-group%2Fproject")
            manager.cleanup_owned_tokens.assert_called_once_with("group/project", keep_token_id=42)
            meta = json.loads((config.config_dir / "credentials-meta.json").read_text())
            assert meta["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == minted_expiry
            assert mock_mgr.call_args.kwargs["bootstrap_token"] == "glpat-boot"

    def test_mint_failure_falls_back_to_manual(self) -> None:
        import tempfile
        from unittest.mock import patch

        from sandboxctl.http_utils import GitLabTokenStatus
        from sandboxctl.scoped_tokens import GitLabMintError
        from sandboxctl.setup_cmd import _setup_gitlab_pats

        profile = _profile_with_gitlab("gitlab.example.com", "group/project")
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _gitlab_setup_config(tmpdir)
            stored = {
                "sandboxctl-gitlab-read-gitlab-example-com": "glpat-read",
                "sandboxctl-gitlab-bootstrap-gitlab-example-com": "glpat-boot",
            }

            def fake_get(service: str, account: str) -> str | None:
                return stored.get(service)

            def fake_store(service: str, account: str, secret: str) -> None:
                stored[service] = secret

            manager = MagicMock()
            manager.mint_project_token.side_effect = GitLabMintError("instance policy rejected minting")
            manager.validate_project_token.return_value = GitLabTokenStatus(ok=True)

            with (
                patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
                patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
                patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
                patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
                patch("sandboxctl.setup_cmd.typer.prompt", side_effect=["gpat-manual", "2099-01-01"]),
                patch("sandboxctl.setup_cmd.typer.echo"),
                patch("sandboxctl.setup_cmd.GitLabTokenManager", return_value=manager),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_read_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
                patch(
                    "sandboxctl.http_utils.validate_gitlab_bootstrap_pat",
                    return_value=GitLabTokenStatus(ok=True, login="tester"),
                ),
            ):
                _setup_gitlab_pats(config)

            assert stored["sandboxctl-gitlab-project-gitlab-example-com-group%2Fproject"] == "gpat-manual"


class TestGitlabRecipeUrls:
    """Printed token-creation recipes must use the bare host (#392)."""

    def test_pat_recipe_normalizes_url_form_server(self) -> None:
        """A URL-form server reference must not produce a malformed
        https://https://... recipe URL."""
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _gitlab_pat_recipe

        with tempfile.TemporaryDirectory():
            with patch("sandboxctl.setup_cmd.typer.echo") as mock_echo:
                _gitlab_pat_recipe(
                    "https://gitlab.example.com/",
                    ["read_api", "read_repository"],
                    purpose="testing",
                )
            echoed = "\n".join(str(call.args[0]) for call in mock_echo.call_args_list)
            assert "https://gitlab.example.com/-/user_settings/personal_access_tokens" in echoed
            assert "https://https://" not in echoed

    def test_manual_project_recipe_normalizes_url_form_server(self) -> None:
        import tempfile
        from unittest.mock import patch

        from sandboxctl.setup_cmd import _gitlab_manual_project_recipe

        with tempfile.TemporaryDirectory():
            with patch("sandboxctl.setup_cmd.typer.echo") as mock_echo:
                _gitlab_manual_project_recipe("https://gitlab.example.com/", "group/project")
            echoed = "\n".join(str(call.args[0]) for call in mock_echo.call_args_list)
            assert "https://gitlab.example.com/group/project/-/settings/access_tokens" in echoed
            assert "https://https://" not in echoed
