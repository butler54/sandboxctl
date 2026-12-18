"""Tests for setup and restart commands."""

from __future__ import annotations

import tomllib
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest
from typer.testing import CliRunner

from sandboxctl.bundled_profiles import PROFILES
from sandboxctl.cli import app
from sandboxctl.credentials import record_credential_expiry
from sandboxctl.http_utils import GitHubApiResult
from sandboxctl.openshell import PROVIDER_IDENTITY_LABEL, ProviderPinnedError, SandboxError
from sandboxctl.provider_adoption import trusted_digest
from sandboxctl.provider_profiles import GITHUB_PROFILE
from sandboxctl.scoped_tokens import GitHubRepoBaseline, TokenUnreachableError, TokenValidationError
from sandboxctl.setup_cmd import (
    GITHUB_PAT_SETTINGS_URL,
    _check_prerequisites,
    _install_bundled_skills,
    _install_profiles,
    _install_shell_completion,
    _setup_github_pats,
    _setup_providers,
    _setup_ssh_key,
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


class TestSetupGithubPats:
    """Guided provisioning of the GitHub fine-grained PAT pair (#391)."""

    @staticmethod
    def _config(tmp_path: Path) -> MagicMock:
        return MagicMock(
            config_dir=tmp_path,
            keychain_github="sandboxctl-github-token",
            keychain_github_read="sandboxctl-github-read-pat",
            keychain_github_write="sandboxctl-github-write-pat",
        )

    def test_existing_valid_tokens_are_reused(self, tmp_path: Path) -> None:
        cfg = self._config(tmp_path)
        # Expiry metadata already recorded for both slots: a stored, valid
        # PAT must not prompt again (the prompt is only for missing
        # metadata, #397 review).
        record_credential_expiry(tmp_path, "sandboxctl-github-read-pat", "2099-01-01")
        record_credential_expiry(tmp_path, "sandboxctl-github-write-pat", "2099-01-01")

        def fake_get(service: str, account: str) -> str | None:
            return {
                "sandboxctl-github-read-pat": "github_pat_read",
                "sandboxctl-github-write-pat": "github_pat_write",
            }.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token", return_value="testuser"),
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token", return_value="testuser"),
            patch("sandboxctl.setup_cmd.typer.prompt") as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token == "github_pat_read"
        mock_store.assert_not_called()
        mock_prompt.assert_not_called()

    def test_stored_valid_tokens_without_expiry_metadata_prompt_for_expiry(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """doctor's "expiry is unknown" warning prescribes re-running setup;
        setup must therefore offer to record the expiry for an already-stored
        PAT — otherwise the warning is unclearable without deleting the
        token (#397 review)."""
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {
                "sandboxctl-github-read-pat": "github_pat_read",
                "sandboxctl-github-write-pat": "github_pat_write",
            }.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token", return_value="testuser"),
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token", return_value="testuser"),
            patch("sandboxctl.setup_cmd.typer.prompt", side_effect=["", ""]) as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token == "github_pat_read"
        mock_store.assert_not_called()
        # Both expiry prompts ran (Read then Write) and were skipped.
        assert mock_prompt.call_count == 2
        output = capsys.readouterr().out
        assert "Expiry not recorded" in output

    def test_stored_read_pat_reachability_failure_is_visible(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A transport failure validating the stored Read PAT is a
        reachability problem, not a dead token: the user is not walked
        through re-provisioning a possibly-fine PAT, and the provider
        credential is not pushed unvalidated (#397 review)."""
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {
                "sandboxctl-github-read-pat": "github_pat_read",
                "sandboxctl-github-write-pat": "github_pat_write",
            }.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token",
                side_effect=TokenUnreachableError("could not reach api.github.com (connection refused)"),
            ),
            patch("sandboxctl.setup_cmd.typer.prompt") as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        mock_prompt.assert_not_called()
        mock_store.assert_not_called()
        output = capsys.readouterr().out
        assert "could not reach api.github.com" in output
        assert "provider credential was not pushed" in output
        assert "check connectivity and re-run sandboxctl setup" in output
        assert "invalid or expired" not in output

    def test_stored_write_pat_reachability_failure_keeps_stored_token(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Same reachability treatment on the stored Write PAT path: the
        stored token is kept (it may be fine behind a flaky network) and no
        re-provisioning prompt runs (#397 review)."""
        cfg = self._config(tmp_path)
        record_credential_expiry(tmp_path, "sandboxctl-github-read-pat", "2099-01-01")

        def fake_get(service: str, account: str) -> str | None:
            return {
                "sandboxctl-github-read-pat": "github_pat_read",
                "sandboxctl-github-write-pat": "github_pat_write",
            }.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token", return_value="testuser"),
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token",
                side_effect=TokenUnreachableError("could not reach api.github.com (connection refused)"),
            ),
            patch("sandboxctl.setup_cmd.typer.prompt") as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        # The valid Read PAT is still pushed as the provider credential.
        assert token == "github_pat_read"
        mock_prompt.assert_not_called()
        mock_store.assert_not_called()
        output = capsys.readouterr().out
        assert "could not reach api.github.com" in output
        assert "stored token was kept" in output
        assert "check connectivity and re-run sandboxctl setup" in output
        assert "invalid" not in output

    def test_prompted_pat_reachability_failure_is_not_stored(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """In the guided prompt a transport failure is reported as
        reachability (not 'invalid or expired'), the pasted token is never
        stored, and the prompt loop stops instead of retrying a network
        problem (#397 review)."""
        cfg = self._config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token",
                side_effect=TokenUnreachableError("could not reach api.github.com (connection refused)"),
            ),
            patch("sandboxctl.setup_cmd.typer.prompt", side_effect=["github_pat_read", ""]) as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        mock_store.assert_not_called()
        # The Read prompt ran once (no retry loop); the Write prompt was skipped over.
        assert mock_prompt.call_count == 2
        output = capsys.readouterr().out
        assert "could not reach api.github.com" in output
        assert "the token was NOT stored" in output
        assert "check connectivity and re-run sandboxctl setup" in output
        assert "invalid" not in output

    def test_invalid_stored_tokens_trigger_guided_prompt(self, tmp_path: Path) -> None:
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {
                "sandboxctl-github-read-pat": "github_pat_stale",
                "sandboxctl-github-write-pat": "github_pat_stale",
            }.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token",
                side_effect=TokenValidationError("stale"),
            ),
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token",
                side_effect=TokenValidationError("stale"),
            ),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="") as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        # Both slots were prompted (guided flow), nothing was stored.
        assert mock_prompt.call_count == 2
        mock_store.assert_not_called()

    def test_invalid_classic_pat_is_never_stored(self, tmp_path: Path) -> None:
        cfg = self._config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch(
                "sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token",
                side_effect=TokenValidationError("classic PATs cannot be scoped"),
            ),
            patch("sandboxctl.setup_cmd.typer.prompt", side_effect=["ghp_classic", "", "", ""]),
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        mock_store.assert_not_called()

    def test_prompted_tokens_are_validated_stored_and_expiry_recorded(self, tmp_path: Path) -> None:
        cfg = self._config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token", return_value="testuser"),
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token", return_value="testuser"),
            patch(
                "sandboxctl.setup_cmd.typer.prompt",
                side_effect=["github_pat_read", "2027-01-31", "github_pat_write", ""],
            ),
        ):
            token = _setup_github_pats(cfg)
        assert token == "github_pat_read"
        stored_services = [call.args[0] for call in mock_store.call_args_list]
        assert stored_services == ["sandboxctl-github-read-pat", "sandboxctl-github-write-pat"]
        # Expiry metadata is recorded host-side next to the config.
        from sandboxctl.credentials import CREDENTIALS_META_FILENAME, load_credential_expiry

        assert load_credential_expiry(tmp_path, "sandboxctl-github-read-pat").isoformat() == "2027-01-31"
        assert (tmp_path / CREDENTIALS_META_FILENAME).exists()

    def test_legacy_token_is_the_deprecated_fallback(self, tmp_path: Path) -> None:
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {"sandboxctl-github-token": "ghp_legacy"}.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
            patch(
                "sandboxctl.scoped_tokens.github_api_get",
                return_value=GitHubApiResult(status=200, headers={}, body={"login": "legacyuser"}),
            ),
        ):
            token = _setup_github_pats(cfg)
        assert token == "ghp_legacy"

    def test_legacy_token_reachability_failure_is_visible(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A transient network failure validating the legacy token must be
        reported, not silently drop the provider credential push (#397)."""
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {"sandboxctl-github-token": "ghp_legacy"}.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
            patch("sandboxctl.scoped_tokens.github_api_get", side_effect=OSError("connection refused")),
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        output = capsys.readouterr().out
        assert "could not validate the legacy GitHub token (network:" in output
        assert "provider credential was not pushed" in output

    def test_invalid_legacy_token_is_reported_not_silent(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A rejected legacy token also says why the push did not happen."""
        cfg = self._config(tmp_path)

        def fake_get(service: str, account: str) -> str | None:
            return {"sandboxctl-github-token": "ghp_stale"}.get(service)

        with (
            patch("sandboxctl.setup_cmd.get_credential", side_effect=fake_get),
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
            patch(
                "sandboxctl.scoped_tokens.github_api_get",
                return_value=GitHubApiResult(status=401, headers={}, body={"message": "Bad credentials"}),
            ),
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        output = capsys.readouterr().out
        assert "invalid or expired" in output
        assert "provider credential was not pushed" in output

    def test_expiry_recording_failure_does_not_abort_setup(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """record_credential_expiry's OSError (read-only config dir, disk
        full) must warn and let setup continue — expiry metadata is advisory
        bookkeeping, never a hard dependency (#397 review)."""
        cfg = self._config(tmp_path)

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_read_token", return_value="testuser"),
            patch("sandboxctl.scoped_tokens.GitHubTokenManager.validate_write_token", return_value="testuser"),
            patch(
                "sandboxctl.setup_cmd.typer.prompt",
                side_effect=["github_pat_read", "2027-01-31", "github_pat_write", "2030-01-31"],
            ),
            patch(
                "sandboxctl.setup_cmd.record_credential_expiry",
                side_effect=OSError("read-only filesystem"),
            ),
        ):
            token = _setup_github_pats(cfg)
        # Setup continued past the failed metadata write: both PATs were
        # stored and the Read PAT is returned as the provider credential.
        assert token == "github_pat_read"
        output = capsys.readouterr().out
        assert "could not record the expiry metadata" in output
        assert "read-only filesystem" in output
        assert "setup continues" in output

    def test_broken_profile_defers_write_pat_provisioning(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """While a profile fails to load, the Write PAT coverage baseline is
        incomplete, so the coverage check fails closed (#397 review)."""
        cfg = self._config(tmp_path)

        def fake_collect(config: object, *, merge_only: bool = False) -> GitHubRepoBaseline:
            return GitHubRepoBaseline(repos=["owner/repo"], unloadable=["broken"])

        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential") as mock_store,
            patch("sandboxctl.setup_cmd.collect_github_repos", side_effect=fake_collect),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value="") as mock_prompt,
        ):
            token = _setup_github_pats(cfg)
        assert token is None
        output = capsys.readouterr().out
        assert "Write PAT provisioning skipped" in output
        assert "broken" in output
        assert "coverage baseline is incomplete" in output
        # Only the Read PAT was prompted; nothing was stored.
        assert mock_prompt.call_count == 1
        mock_store.assert_not_called()

    def test_recipes_are_printed_with_permission_matrices(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        cfg = self._config(tmp_path)
        with (
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.store_credential"),
            patch("sandboxctl.setup_cmd.typer.prompt", return_value=""),
        ):
            _setup_github_pats(cfg)
        output = capsys.readouterr().out
        assert GITHUB_PAT_SETTINGS_URL in output
        assert "All repositories" in output
        assert "Only select repositories" in output
        assert "Workflows: Read and write" in output
        assert "Recommended expiry: 90 days" in output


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
