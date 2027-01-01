"""Tests for setup and restart commands."""

from __future__ import annotations

import inspect
import re
import tomllib
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest
import typer
from typer.testing import CliRunner

from sandboxctl.bundled_profiles import PROFILES
from sandboxctl.cli import app
from sandboxctl.credentials import keychain_account
from sandboxctl.openshell import PROVIDER_IDENTITY_LABEL, ProviderPinnedError, SandboxError
from sandboxctl.provider_adoption import trusted_digest
from sandboxctl.provider_profiles import GITHUB_PROFILE
from sandboxctl.setup_cmd import (
    _check_prerequisites,
    _install_bundled_skills,
    _install_profiles,
    _install_shell_completion,
    _setup_github_pat,
    _setup_gitlab_pats,
    _setup_providers,
    _setup_ssh_key,
    run_github_token_recovery,
    run_gitlab_token_recovery,
)

runner = CliRunner()


class TestSetupHelp:
    def test_setup_help(self) -> None:
        result = runner.invoke(app, ["setup", "--help"])
        assert result.exit_code == 0
        assert "setup" in result.output.lower()
        assert "prerequisites" in result.output.lower() or "first-time" in result.output.lower()


class TestCheckPrerequisites:
    def test_check_prerequisites_all_present(self) -> None:
        def which_side_effect(name: str) -> str | None:
            if name == "openshell":
                return "/usr/local/bin/openshell"
            if name == "podman":
                return "/usr/bin/podman"
            return None

        mock_openshell_result = MagicMock(
            stdout="openshell 1.2.3",
            stderr="",
        )
        mock_podman_result = MagicMock(
            stdout="podman version 4.0.0",
            stderr="",
        )

        def run_side_effect(cmd: list[str], **kwargs: object) -> MagicMock:
            if cmd == ["openshell", "version"]:
                return mock_openshell_result
            if cmd == ["podman", "--version"]:
                return mock_podman_result
            return MagicMock(stdout="", stderr="")

        with (
            patch("sandboxctl.setup_cmd.shutil.which", side_effect=which_side_effect),
            patch("sandboxctl.setup_cmd.subprocess.run", side_effect=run_side_effect),
            patch(
                "sandboxctl.setup_cmd.gateway_status",
                return_value={"status": "Connected"},
            ),
        ):
            # Should not raise
            _check_prerequisites()

    def test_check_prerequisites_missing_openshell(self) -> None:
        def which_side_effect(name: str) -> str | None:
            if name == "podman":
                return "/usr/bin/podman"
            return None

        with (
            patch("sandboxctl.setup_cmd.shutil.which", side_effect=which_side_effect),
            patch("sandboxctl.setup_cmd.subprocess.run"),
            patch("sandboxctl.setup_cmd.gateway_status", return_value={"status": "Connected"}),
            pytest.raises((SystemExit, RuntimeError)),
        ):
            _check_prerequisites()

    def test_check_prerequisites_missing_podman(self) -> None:
        def which_side_effect(name: str) -> str | None:
            if name == "openshell":
                return "/usr/local/bin/openshell"
            return None

        with (
            patch("sandboxctl.setup_cmd.shutil.which", side_effect=which_side_effect),
            patch(
                "sandboxctl.setup_cmd.subprocess.run",
                return_value=MagicMock(stdout="openshell 1.0", stderr=""),
            ),
            patch("sandboxctl.setup_cmd.gateway_status", return_value={"status": "Connected"}),
            pytest.raises((SystemExit, RuntimeError)),
        ):
            _check_prerequisites()


class TestInstallProfiles:
    def test_install_profiles_fresh(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        cfg = MagicMock(profiles_dir=profiles_dir)

        _install_profiles(cfg)

        for name in PROFILES:
            dest = profiles_dir / f"{name}.toml"
            assert dest.exists(), f"Profile {name} was not installed"
            content = dest.read_text()
            # Verify valid TOML
            tomllib.loads(content)

    def test_install_profiles_idempotent(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        cfg = MagicMock(profiles_dir=profiles_dir)

        # Pre-create profile files with known content
        original_contents: dict[str, str] = {}
        for name, content in PROFILES.items():
            dest = profiles_dir / f"{name}.toml"
            dest.write_text(content)
            original_contents[name] = content

        _install_profiles(cfg)

        for name in PROFILES:
            dest = profiles_dir / f"{name}.toml"
            assert dest.read_text() == original_contents[name], (
                f"Profile {name} was modified when it should have been left unchanged"
            )


class TestInstallShellCompletion:
    def test_installs_completion(self) -> None:
        mock_result = MagicMock(returncode=0, stderr="")
        with (
            patch.dict("os.environ", {"SHELL": "/bin/zsh"}),
            patch("sandboxctl.setup_cmd.subprocess.run", return_value=mock_result) as mock_run,
        ):
            _install_shell_completion()
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        assert args == ["sandboxctl", "--install-completion", "zsh"]

    def test_skips_when_no_shell(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            _install_shell_completion()

    def test_handles_missing_binary(self) -> None:
        with (
            patch.dict("os.environ", {"SHELL": "/bin/bash"}),
            patch("sandboxctl.setup_cmd.subprocess.run", side_effect=FileNotFoundError),
        ):
            _install_shell_completion()


class TestInstallBundledSkills:
    def test_installs_bundled_skills(self, tmp_path: Path) -> None:
        with patch("sandboxctl.setup_cmd.Path.home", return_value=tmp_path / "home"):
            home = tmp_path / "home"
            claude_skills = home / ".claude" / "skills"
            # Patch Path.home so _install_bundled_skills writes to tmp
            with patch("sandboxctl.setup_cmd.Path.home", return_value=home):
                _install_bundled_skills()
            assert claude_skills.exists()
            installed = [d.name for d in claude_skills.iterdir() if d.is_dir()]
            assert "sandbox-network-debug" in installed
            assert "sandbox-policy-lint" in installed
            assert (claude_skills / "sandbox-network-debug" / "SKILL.md").exists()
            assert (claude_skills / "sandbox-policy-lint" / "SKILL.md").exists()

    def test_idempotent_no_overwrite(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        claude_skills = home / ".claude" / "skills"
        claude_skills.mkdir(parents=True)
        marker = claude_skills / "sandbox-network-debug"
        marker.mkdir()
        (marker / "SKILL.md").write_text("user-modified content")
        with patch("sandboxctl.setup_cmd.Path.home", return_value=home):
            _install_bundled_skills()
        assert (marker / "SKILL.md").read_text() == "user-modified content"


class TestSetupSshKey:
    def test_setup_ssh_key_exists(self, tmp_path: Path) -> None:
        key_path = tmp_path / "test_key"
        key_path.write_text("existing key")
        cfg = MagicMock(ssh_key=key_path)

        with patch("sandboxctl.setup_cmd.subprocess.run") as mock_run:
            _setup_ssh_key(cfg)
            # ssh-keygen should NOT be called when the key already exists
            mock_run.assert_not_called()

    def test_setup_ssh_key_generated(self, tmp_path: Path) -> None:
        key_path = tmp_path / "nonexistent_key"
        cfg = MagicMock(ssh_key=key_path)

        with patch("sandboxctl.setup_cmd.subprocess.run") as mock_run:
            _setup_ssh_key(cfg)
            mock_run.assert_called_once()
            call_args = mock_run.call_args
            cmd = call_args[0][0]
            assert "ssh-keygen" in cmd
            assert str(key_path) in cmd


class TestSetupGithubPat:
    def test_github_pat_valid_in_keychain(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value="ghp_testtoken"),
            patch("sandboxctl.http_utils.validate_github_token", return_value="testuser"),
        ):
            token = _setup_github_pat(cfg)
            assert token == "ghp_testtoken"

    def test_github_pat_skip(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
        ):
            token = _setup_github_pat(cfg)
            assert token is None


class TestGithubTokenRecovery:
    """`sandboxctl setup --github-token` (the path doctor's fix hints advertise)."""

    def test_valid_token_stored_under_configured_service(self) -> None:
        cfg = MagicMock(keychain_github="custom-github-service")

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_newtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value="newuser"),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            run_github_token_recovery(cfg)

        mock_store.assert_called_once_with("custom-github-service", keychain_account(), "ghp_newtoken")

    def test_invalid_token_rejected_and_not_stored(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_badtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            with pytest.raises(typer.Exit):
                run_github_token_recovery(cfg)

        mock_store.assert_not_called()

    def test_empty_prompt_rejects_and_does_not_store(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
            patch("sandboxctl.setup_cmd._validate_github_token") as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            with pytest.raises(typer.Exit):
                run_github_token_recovery(cfg)

        mock_validate.assert_not_called()
        mock_store.assert_not_called()

    def test_cli_setup_github_token_stores_and_exits_zero(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_newtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value="newuser"),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
        ):
            result = runner.invoke(app, ["setup", "--github-token"])

        assert result.exit_code == 0
        mock_store.assert_called_once_with("sandboxctl-github-token", keychain_account(), "ghp_newtoken")

    def test_cli_setup_github_token_invalid_exits_nonzero(self) -> None:
        cfg = MagicMock(keychain_github="sandboxctl-github-token")

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_badtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
        ):
            result = runner.invoke(app, ["setup", "--github-token"])

        assert result.exit_code == 1
        mock_store.assert_not_called()

    def test_recovered_token_passes_doctor_check(self) -> None:
        """End-to-end: a token stored by recovery makes doctor's check pass."""
        from sandboxctl.doctor import GitHubPATCheck

        cfg = MagicMock(keychain_github="custom-github-service")
        store: dict[tuple[str, str], str] = {}

        def fake_store(service: str, account: str, secret: str) -> None:
            store[(service, account)] = secret

        def fake_get(service: str, account: str) -> str | None:
            return store.get((service, account))

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_newtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value="newuser"),
            patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
            patch("sandboxctl.setup_cmd.typer.echo"),
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.http_utils.validate_github_token", return_value="newuser"),
        ):
            run_github_token_recovery(cfg)
            result = GitHubPATCheck().check(cfg)

        assert result.passed is True
        assert result.details == "Authenticated as newuser"
        assert store == {("custom-github-service", keychain_account()): "ghp_newtoken"}

    def test_user_unset_recovery_and_doctor_share_account(self) -> None:
        """Regression: recovery and doctor must key the same account with USER unset."""
        from sandboxctl.doctor import GitHubPATCheck

        cfg = MagicMock(keychain_github="custom-github-service")
        store: dict[tuple[str, str], str] = {}

        def fake_store(service: str, account: str, secret: str) -> None:
            store[(service, account)] = secret

        def fake_get(service: str, account: str) -> str | None:
            return store.get((service, account))

        with (
            patch.dict("os.environ", {}, clear=True),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="ghp_newtoken"),
            patch("sandboxctl.setup_cmd._validate_github_token", return_value="newuser"),
            patch("sandboxctl.setup_cmd.store_credential", side_effect=fake_store),
            patch("sandboxctl.setup_cmd.typer.echo"),
            patch("sandboxctl.doctor.get_credential", side_effect=fake_get),
            patch("sandboxctl.http_utils.validate_github_token", return_value="newuser"),
        ):
            run_github_token_recovery(cfg)
            result = GitHubPATCheck().check(cfg)

        assert store == {("custom-github-service", "sandboxctl"): "ghp_newtoken"}
        assert result.passed is True


class TestSetupGitlabPat:
    def test_explicit_servers_override_repo_keys(self) -> None:
        """Recovery must validate the same server set create will configure."""
        cfg = MagicMock(keychain_gitlab="custom-gitlab-service")
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = ["gitlab.internal.example.com"]

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new"),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            tokens = _setup_gitlab_pats(cfg)

        assert [invocation.args for invocation in mock_validate.call_args_list] == [
            ("gitlab.internal.example.com", "glpat-new"),
        ]
        mock_store.assert_called_once_with("custom-gitlab-service", keychain_account(), "glpat-new")
        assert tokens == {"gitlab.internal.example.com": "glpat-new"}

    def test_repo_key_without_gitlab_substring_is_discovered(self) -> None:
        """Create treats any non-github repo key as GitLab when no override exists."""
        cfg = MagicMock(keychain_gitlab="custom-gitlab-service")
        profile = MagicMock()
        profile.repos = {"git.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new"),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            _setup_gitlab_pats(cfg)

        mock_validate.assert_called_once_with("git.example.com", "glpat-new")

    def test_explicit_credentials_valid_token_reused(self) -> None:
        cfg = MagicMock(keychain_gitlab="custom-gitlab-service")
        profile = MagicMock()
        profile.repos = {"github.com": ["repo1"]}
        profile.credentials.gitlab_servers = ["gitlab.internal.example.com"]

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value="glpat-stored"),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            tokens = _setup_gitlab_pats(cfg)

        assert tokens == {"gitlab.internal.example.com": "glpat-stored"}
        mock_store.assert_not_called()


class TestGitlabTokenRecovery:
    """`sandboxctl setup --gitlab-token` (the path doctor's fix hints advertise)."""

    def test_valid_token_validated_and_stored(self) -> None:
        cfg = MagicMock(keychain_gitlab="custom-gitlab-service")
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new"),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            run_gitlab_token_recovery(cfg)

        mock_validate.assert_called_once_with("gitlab.example.com", "glpat-new")
        mock_store.assert_called_once_with("custom-gitlab-service", keychain_account(), "glpat-new")

    def test_explicit_credential_servers_are_validated(self) -> None:
        cfg = MagicMock(keychain_gitlab="custom-gitlab-service")
        profile = MagicMock()
        profile.repos = {"github.com": ["repo1"]}
        profile.credentials.gitlab_servers = ["gitlab.internal.example.com"]

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new"),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=True) as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            run_gitlab_token_recovery(cfg)

        mock_validate.assert_called_once_with("gitlab.internal.example.com", "glpat-new")
        mock_store.assert_called_once_with("custom-gitlab-service", keychain_account(), "glpat-new")

    def test_invalid_token_rejected_and_not_stored(self) -> None:
        cfg = MagicMock(keychain_gitlab="sandboxctl-gitlab-token")
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-bad"),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.http_utils.validate_gitlab_token", return_value=False),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            with pytest.raises(typer.Exit):
                run_gitlab_token_recovery(cfg)

        mock_store.assert_not_called()

    def test_no_servers_fails_closed_without_prompting_or_storing(self) -> None:
        cfg = MagicMock(keychain_gitlab="sandboxctl-gitlab-token")

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new") as mock_prompt,
            patch("sandboxctl.setup_cmd.list_profiles", return_value=[]),
            patch("sandboxctl.http_utils.validate_gitlab_token") as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
        ):
            with pytest.raises(typer.Exit) as exc_info:
                run_gitlab_token_recovery(cfg)

        assert exc_info.value.exit_code == 1
        mock_prompt.assert_not_called()
        mock_validate.assert_not_called()
        mock_store.assert_not_called()
        assert any("cannot be validated" in call.args[0] for call in mock_echo.call_args_list)

    def test_unreadable_profile_fails_closed_without_storing(self) -> None:
        cfg = MagicMock(keychain_gitlab="sandboxctl-gitlab-token")
        readable = MagicMock()
        readable.repos = {"gitlab.example.com": ["repo1"]}
        readable.credentials.gitlab_servers = []

        def load_profile_side_effect(name: str, _config: object) -> MagicMock:
            if name == "broken":
                raise ValueError("invalid profile")
            return readable

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new"),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev", "broken"]),
            patch("sandboxctl.setup_cmd.load_profile", side_effect=load_profile_side_effect),
            patch("sandboxctl.http_utils.validate_gitlab_token") as mock_validate,
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
        ):
            with pytest.raises(typer.Exit) as exc_info:
                run_gitlab_token_recovery(cfg)

        assert exc_info.value.exit_code == 1
        mock_validate.assert_not_called()
        mock_store.assert_not_called()
        assert any("broken" in call.args[0] for call in mock_echo.call_args_list)

    def test_empty_prompt_rejects_and_does_not_store(self) -> None:
        cfg = MagicMock(keychain_gitlab="sandboxctl-gitlab-token")
        profile = MagicMock()
        profile.repos = {"gitlab.example.com": ["repo1"]}
        profile.credentials.gitlab_servers = []

        with (
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
            patch("sandboxctl.setup_cmd.list_profiles", return_value=["dev"]),
            patch("sandboxctl.setup_cmd.load_profile", return_value=profile),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.typer.echo"),
        ):
            with pytest.raises(typer.Exit):
                run_gitlab_token_recovery(cfg)

        mock_store.assert_not_called()

    def test_cli_setup_gitlab_token_without_servers_exits_nonzero(self) -> None:
        cfg = MagicMock(keychain_gitlab="sandboxctl-gitlab-token")

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="glpat-new") as mock_prompt,
            patch("sandboxctl.setup_cmd.list_profiles", return_value=[]),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
        ):
            result = runner.invoke(app, ["setup", "--gitlab-token"])

        assert result.exit_code == 1
        mock_prompt.assert_not_called()
        mock_store.assert_not_called()


class TestTokenRecoveryCliValidation:
    @pytest.mark.parametrize(
        "recovery_flags",
        [
            ["--github-token"],
            ["--gitlab-token"],
            ["--github-token", "--gitlab-token"],
        ],
    )
    def test_adopt_providers_rejects_token_recovery_flags(self, recovery_flags: list[str]) -> None:
        """The adopt path returns before recovery, so reject the ambiguous combination."""
        with (
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
            patch("sandboxctl.setup_cmd.run_provider_adoption") as mock_adopt,
            patch("sandboxctl.setup_cmd.run_github_token_recovery") as mock_github,
            patch("sandboxctl.setup_cmd.run_gitlab_token_recovery") as mock_gitlab,
        ):
            result = runner.invoke(app, ["setup", "--adopt-providers", *recovery_flags])

        assert result.exit_code == 2
        mock_adopt.assert_not_called()
        mock_github.assert_not_called()
        mock_gitlab.assert_not_called()

    def test_both_recovery_flags_run_in_one_invocation(self) -> None:
        cfg = MagicMock()
        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.setup_cmd.run_github_token_recovery") as mock_github,
            patch("sandboxctl.setup_cmd.run_gitlab_token_recovery") as mock_gitlab,
        ):
            result = runner.invoke(app, ["setup", "--github-token", "--gitlab-token"])

        assert result.exit_code == 0
        mock_github.assert_called_once_with(cfg)
        mock_gitlab.assert_called_once_with(cfg)


class TestDoctorFixHintParserGuard:
    """Every `sandboxctl setup --<flag>` doctor advertises must parse.

    Regression guard for the hints-vs-command divergence (#403): doctor
    recommended `setup --github-token` / `--gitlab-token` while the flags did
    not exist. Scanning the doctor source (not a hand-copied list) keeps the
    guard honest when new hints are added.
    """

    def test_setup_flags_in_doctor_fix_hints_are_accepted_options(self) -> None:
        from sandboxctl import doctor as doctor_module

        source = inspect.getsource(doctor_module)
        hinted_flags = set(re.findall(r"sandboxctl setup (--[a-z0-9-]+)", source))
        # The guard must have something to guard: both recovery flags are
        # advertised today.
        assert {"--github-token", "--gitlab-token"} <= hinted_flags

        from typer.main import get_command

        setup_command = get_command(app).commands["setup"]
        accepted = {opt for param in setup_command.params for opt in param.opts}
        for flag in sorted(hinted_flags):
            assert flag in accepted, f"doctor advertises '{flag}' but 'sandboxctl setup' does not accept it"


class TestRestartCommand:
    def test_restart_help(self) -> None:
        result = runner.invoke(app, ["restart", "--help"])
        assert result.exit_code == 0
        assert "restart" in result.output.lower() or "recreate" in result.output.lower()

    def test_restart_confirmation_abort(self) -> None:
        cfg = MagicMock()
        prof = MagicMock()
        prof.gateway = None

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.profile.load_profile", return_value=prof),
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.preflight_providers"),
            patch("sandboxctl.openshell.sandbox_delete") as mock_delete,
        ):
            result = runner.invoke(app, ["restart", "mybox"], input="n\n")
            assert result.exit_code == 1
            mock_delete.assert_not_called()

    def test_restart_yes_flag(self) -> None:
        cfg = MagicMock()
        prof = MagicMock()
        prof.gateway = None

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.profile.load_profile", return_value=prof),
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.preflight_providers"),
            patch("sandboxctl.openshell.sandbox_delete") as mock_delete,
            patch("sandboxctl.openshell.sandbox_wait_deleted"),
            patch("sandboxctl.create.create_sandbox") as mock_create,
        ):
            result = runner.invoke(app, ["restart", "mybox", "--yes"])
            assert result.exit_code == 0
            mock_delete.assert_called_once_with("mybox")
            mock_create.assert_called_once()

    def test_restart_ambiguous_alias_fails_before_delete(self) -> None:
        """R7: an unusable legacy alias must not leave the sandbox deleted."""
        cfg = MagicMock()
        prof = MagicMock()
        prof.name = "mybox"

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.profile.load_profile", return_value=prof),
            patch(
                "sandboxctl.create.osh.ssh_alias_ambiguity",
                return_value="Host block uses alias(es) openshell-mybox (ambiguous)",
            ),
            patch("sandboxctl.openshell.sandbox_delete") as mock_delete,
            patch("sandboxctl.openshell.sandbox_wait_deleted") as mock_wait,
            patch("sandboxctl.create.create_sandbox") as mock_create,
        ):
            result = runner.invoke(app, ["restart", "mybox", "--yes"])

        assert result.exit_code == 1
        assert "SSH alias for sandbox 'mybox' is ambiguous" in result.output
        assert "sandboxctl restart mybox" in result.output
        assert "was not deleted; it still exists" in result.output
        mock_delete.assert_not_called()
        mock_wait.assert_not_called()
        mock_create.assert_not_called()

    def test_restart_failed_delete_does_not_recreate(self) -> None:
        cfg = MagicMock()
        prof = MagicMock()
        prof.gateway = None

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.profile.load_profile", return_value=prof),
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.preflight_providers"),
            patch(
                "sandboxctl.openshell.sandbox_delete",
                side_effect=SandboxError("sandbox delete failed (exit 1): gateway unavailable"),
            ),
            patch("sandboxctl.create.create_sandbox") as mock_create,
        ):
            result = runner.invoke(app, ["restart", "mybox", "--yes"])
        assert result.exit_code == 1
        assert "Could not delete sandbox" in result.output
        assert "not re-created" in result.output
        mock_create.assert_not_called()

    def test_restart_missing_profile(self) -> None:
        cfg = MagicMock()

        with (
            patch("sandboxctl.cli.load_config", return_value=cfg),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError("not found")),
            patch("sandboxctl.profile.list_profiles", return_value=[]),
        ):
            result = runner.invoke(app, ["restart", "nonexistent", "--yes"])
            assert result.exit_code == 1
            assert "not found" in result.output.lower()


class TestBundledProfiles:
    def test_bundled_profiles_parse(self) -> None:
        assert len(PROFILES) == 3
        for name, content in PROFILES.items():
            parsed = tomllib.loads(content)
            assert isinstance(parsed, dict), f"Profile '{name}' did not parse to a dict"


class TestSetupProviders:
    def test_vertex_provider_yaml_generated(self, tmp_path: Path) -> None:
        """Test that setup installs the OpenShell 0.1 Vertex provider profile first."""
        config = MagicMock(
            config_dir=tmp_path,
            providers=MagicMock(vertex_project_id="my-test-project"),
        )

        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False),
            patch("sandboxctl.setup_cmd.provider_create"),
            patch("sandboxctl.setup_cmd.provider_profile_import") as mock_import,
        ):
            _setup_providers(config, None)

        # Verify provider_profile_import was called
        mock_import.assert_called_once()
        yaml_path = mock_import.call_args[0][0]
        assert mock_import.call_args[0][1] == "google-vertex-ai"

        # Verify the YAML file exists and contains required content
        assert yaml_path.exists()
        yaml_content = yaml_path.read_text()
        assert "id: google-vertex-ai" in yaml_content
        assert "gcloud_adc_token" in yaml_content

    def test_vertex_setup_identity_matches_create_adc_identity(self, tmp_path: Path) -> None:
        """setup and create derive the same ADC reference, so a pinned provider verifies."""
        from sandboxctl.config import ProvidersConfig, SandboxctlConfig
        from sandboxctl.create import _provider_plan_identity, plan_providers
        from sandboxctl.models import Profile

        config = SandboxctlConfig(
            config_dir=tmp_path,
            providers=ProvidersConfig(vertex_project_id="my-test-project"),
        )

        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.provider_profile_import"),
        ):
            _setup_providers(config, None)

        setup_identity = mock_create.call_args.kwargs["identity"]
        assert setup_identity.credential_keys == ("GOOGLE_VERTEX_AI_TOKEN",)
        assert "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN" not in setup_identity.credential_keys

        with patch("sandboxctl.create.get_credential", return_value=None):
            plans = plan_providers(config, profile=Profile(name="test"))
        vertex_plan = next(plan for plan in plans if plan.name == "vertex-claude")
        assert setup_identity == _provider_plan_identity(vertex_plan)

    def test_github_provider_profile_installed_before_create(self, tmp_path: Path) -> None:
        config = MagicMock(config_dir=tmp_path, providers=MagicMock(vertex_project_id=""))
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.provider_profile_import") as mock_import,
        ):
            _setup_providers(config, "token")

        profile_path = mock_import.call_args[0][0]
        assert mock_import.call_args[0][1] == "github"
        assert "id: github" in profile_path.read_text()
        mock_create.assert_called_once_with("github", "github", "GITHUB_TOKEN=token", identity=ANY, adoption=ANY)


class TestSetupProviderAdoption:
    """#357 review: plain `sandboxctl setup` adopts pre-label providers too.

    The adoption context must be wired through ``verify_provider_reuse`` and
    ``provider_create``, and a verified provider must be reused in place
    (credential update, no delete/recreate) exactly like the create path.
    """

    def _github_config(self, tmp_path: Path) -> MagicMock:
        return MagicMock(config_dir=tmp_path, providers=MagicMock(vertex_project_id=""))

    def _pre_label_provider(self) -> dict:
        """A pre-2.x github provider: correct fields, no identity label."""
        return {
            "name": "github",
            "type": "github",
            "credential_keys": ["GITHUB_TOKEN"],
            "config_keys": [],
        }

    def test_pre_label_provider_is_adopted_and_reused_in_place(self, tmp_path: Path) -> None:
        """A matching pre-2.x provider is adopted by plain setup, not deleted."""
        from sandboxctl.openshell import provider_identity_from_profile

        config = self._github_config(tmp_path)
        identity = provider_identity_from_profile("github", ("GITHUB_TOKEN",), GITHUB_PROFILE)
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch(
                "sandboxctl.openshell._lookup_existing_provider",
                return_value=self._pre_label_provider(),
            ),
            # The live profile export verifies the endpoints.
            patch(
                "sandboxctl.openshell._run",
                return_value=MagicMock(returncode=0, stdout=GITHUB_PROFILE, stderr=""),
            ) as mock_run,
            patch("sandboxctl.setup_cmd.provider_profile_import"),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.provider_update_credential") as mock_update,
        ):
            _setup_providers(config, "token")

        # Reused in place: no delete/recreate, the current token is pushed.
        mock_create.assert_not_called()
        mock_update.assert_called_once_with("github", "GITHUB_TOKEN=token")
        assert not any("delete" in call.args[0] for call in mock_run.call_args_list)
        # The verified identity was recorded locally as adoption evidence.
        assert trusted_digest(config, None, "github") == identity.digest()

    def test_adoption_context_is_passed_to_verification_and_create(self, tmp_path: Path) -> None:
        """Removing the adoption wiring must fail this test, not silently #357."""
        config = self._github_config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False) as mock_verify,
            patch("sandboxctl.setup_cmd.provider_profile_import"),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
        ):
            _setup_providers(config, "token")

        assert mock_verify.call_count >= 1
        for call in mock_verify.call_args_list:
            assert call.kwargs.get("adoption") is not None
        # The create path also carries the context (already-exists race).
        assert mock_create.call_args.kwargs.get("adoption") is not None

    def test_labelled_mismatch_in_setup_is_replaced_not_blind_deleted(self, tmp_path: Path) -> None:
        """An unattached mismatched provider keeps the replace behavior."""
        config = self._github_config(tmp_path)
        stale = {
            "name": "github",
            "type": "github",
            "credential_keys": ["GITHUB_TOKEN"],
            "config_keys": [],
            "labels": {PROVIDER_IDENTITY_LABEL: "obsolete-digest"},
        }
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.openshell._lookup_existing_provider", side_effect=[stale, None]),
            patch("sandboxctl.openshell.provider_attached_sandboxes", return_value=[]),
            patch("sandboxctl.openshell._run", return_value=MagicMock(returncode=0, stdout="", stderr="")),
            patch("sandboxctl.setup_cmd.provider_profile_import"),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
        ):
            _setup_providers(config, "token")

        mock_create.assert_called_once()

    def test_pinned_mismatch_in_setup_fails_closed_without_deletion(self, tmp_path: Path) -> None:
        """A pinned, unverifiable provider aborts setup with guidance — no blind delete."""
        config = self._github_config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch(
                "sandboxctl.openshell._lookup_existing_provider",
                return_value=self._pre_label_provider(),
            ),
            patch(
                "sandboxctl.openshell._run",
                # Live profile serves different endpoints: adoption impossible.
                return_value=MagicMock(
                    returncode=0, stdout="endpoints:\n  - host: other.example.com\n    port: 443\n", stderr=""
                ),
            ) as mock_run,
            patch(
                "sandboxctl.openshell.provider_attached_sandboxes",
                return_value=["aicoe", "fw"],
            ),
            patch("sandboxctl.setup_cmd.provider_profile_import"),
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            pytest.raises(ProviderPinnedError, match="aicoe, fw"),
        ):
            _setup_providers(config, "token")

        mock_create.assert_not_called()
        delete_calls = [call for call in mock_run.call_args_list if "delete" in call.args[0]]
        assert delete_calls == []
