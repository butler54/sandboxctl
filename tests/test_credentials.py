"""Tests for credential abstraction."""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.credentials import (
    EnvVarBackend,
    LinuxSecretToolBackend,
    MacOSKeychainBackend,
    _detect_backend,
    delete_credential,
    get_credential,
    store_credential,
)


class TestEnvVarBackend:
    """Tests for the environment variable fallback backend."""

    def test_get_existing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SANDBOXCTL_GITHUB_TOKEN", "ghp_test123")
        backend = EnvVarBackend()
        assert backend.get("sandboxctl-github-token", "user") == "ghp_test123"

    def test_get_missing(self) -> None:
        backend = EnvVarBackend()
        assert backend.get("nonexistent-service", "user") is None

    def test_store_raises(self) -> None:
        backend = EnvVarBackend()
        with pytest.raises(RuntimeError, match="Cannot persist"):
            backend.store("service", "user", "secret")

    def test_delete_existing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TEST_SERVICE", "value")
        backend = EnvVarBackend()
        assert backend.delete("test-service", "user") is True

    def test_delete_missing(self) -> None:
        backend = EnvVarBackend()
        assert backend.delete("nonexistent-service", "user") is False

    def test_name(self) -> None:
        assert EnvVarBackend().name == "environment variables"

    def test_env_key_conversion(self) -> None:
        backend = EnvVarBackend()
        assert backend._env_key("sandboxctl-github-token", "user") == "SANDBOXCTL_GITHUB_TOKEN"


class TestBackendDetection:
    """Tests for auto-detection of credential backend."""

    def test_linux_with_secret_tool(self) -> None:
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "linux"
            mock_shutil.which.return_value = "/usr/bin/secret-tool"
            backend = _detect_backend()
            assert backend.name == "secret-tool (libsecret)"

    def test_darwin_with_security(self) -> None:
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "darwin"
            mock_shutil.which.return_value = "/usr/bin/security"
            backend = _detect_backend()
            assert backend.name == "macOS Keychain"

    def test_fallback_to_env(self) -> None:
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "linux"
            mock_shutil.which.return_value = None
            backend = _detect_backend()
            assert backend.name == "environment variables"


class TestMacOSKeychainBackend:
    """Tests for macOS keychain backend (mocked subprocess)."""

    def test_get_not_found(self) -> None:
        backend = MacOSKeychainBackend()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            assert backend.get("service", "account") is None

    def test_delete_not_found(self) -> None:
        backend = MacOSKeychainBackend()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            assert backend.delete("service", "account") is False

    def test_get_success(self) -> None:
        backend = MacOSKeychainBackend()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="my-secret\n")
            assert backend.get("service", "account") == "my-secret"

    def test_store_deletes_first(self) -> None:
        backend = MacOSKeychainBackend()
        with patch("subprocess.run"):
            backend.store("service", "account", "secret")


class TestLinuxSecretToolBackend:
    """Tests for Linux secret-tool backend (mocked subprocess)."""

    def test_get_success(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="my-secret\n")
            assert backend.get("service", "account") == "my-secret"

    def test_get_empty(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="")
            assert backend.get("service", "account") is None

    def test_get_not_found(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            assert backend.get("service", "account") is None

    def test_store(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run") as mock_run:
            backend.store("service", "account", "secret")
            mock_run.assert_called_once()
            assert mock_run.call_args[1]["input"] == "secret"

    def test_delete_success(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run"):
            assert backend.delete("service", "account") is True

    def test_delete_not_found(self) -> None:
        backend = LinuxSecretToolBackend()
        with patch("subprocess.run", side_effect=FileNotFoundError):
            assert backend.delete("service", "account") is False

    def test_name(self) -> None:
        assert LinuxSecretToolBackend().name == "secret-tool (libsecret)"


class TestModuleLevelFunctions:
    """Tests for the convenience module-level functions."""

    def test_get_credential(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SANDBOXCTL_GITHUB_TOKEN", "ghp_test")
        import sandboxctl.credentials

        sandboxctl.credentials._backend = None
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "linux"
            mock_shutil.which.return_value = None
            result = get_credential("sandboxctl-github-token", "default")
            assert result == "ghp_test"
        sandboxctl.credentials._backend = None

    def test_store_credential_env_raises(self) -> None:
        import sandboxctl.credentials

        sandboxctl.credentials._backend = None
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "linux"
            mock_shutil.which.return_value = None
            with pytest.raises(RuntimeError):
                store_credential("service", "account", "secret")
        sandboxctl.credentials._backend = None

    def test_delete_credential(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TEST_SVC", "val")
        import sandboxctl.credentials

        sandboxctl.credentials._backend = None
        with (
            patch("sandboxctl.credentials.sys") as mock_sys,
            patch("sandboxctl.credentials.shutil") as mock_shutil,
        ):
            mock_sys.platform = "linux"
            mock_shutil.which.return_value = None
            assert delete_credential("test-svc", "default") is True
        sandboxctl.credentials._backend = None


def _localize_script(script: str, rc_path: Path, registry_path: Path) -> str:
    """Point a generated script's sandbox paths at temporary test files."""
    return script.replace("/sandbox/.bashrc", str(rc_path)).replace(
        "/sandbox/.sandboxctl-managed-exports", str(registry_path)
    )


def _run_upsert_script(script: str, rc_path: Path, registry_path: Path) -> None:
    """Execute a generated upsert script against a temporary .bashrc."""
    subprocess.run(
        ["bash", "-c", _localize_script(script, rc_path, registry_path)],
        check=True,
        capture_output=True,
        text=True,
    )


def _source_var(rc_path: Path, variable: str) -> str:
    """Source a temporary .bashrc in bash and print the variable's exact value."""
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; printf "%s" "${!2}"', "_", str(rc_path), variable],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


class TestUpsertBashrcExport:
    """Tests for the .bashrc export upsert used for credential injection."""

    def test_script_replaces_existing_export(self) -> None:
        from sandboxctl.credentials import upsert_bashrc_export

        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        script = mock_pipe.call_args.args[1]
        assert mock_pipe.call_args.args[0] == "mybox"
        # Existing export lines (including indented variants) are deleted
        # first so rotation propagates.
        assert (
            r"sed -i '/^[[:space:]]*export[[:space:]]\+MY_LLM_API_KEY=/d'"
            " /sandbox/.bashrc" in script
        )
        # The value travels base64-encoded and is decoded at source time;
        # the plaintext never appears in the transport script.
        encoded = base64.b64encode(b"sk-x").decode()
        assert encoded in script
        assert "sk-x" not in script
        assert "base64 -d" in script
        assert f"$(printf %%s {encoded} | base64 -d)" in script
        # Ownership is recorded explicitly for later reconciliation.
        assert "/sandbox/.sandboxctl-managed-exports" in script
        assert "grep -qxF -- 'MY_LLM_API_KEY'" in script

    @pytest.mark.parametrize(
        "value",
        [
            "sk-x",
            "single'quote",
            'double"quote',
            "$HOME ${VAR} $(id)",
            "back`tick` `id`",
            "spaces and\ttabs",
            "shell; meta && chars | & ;",
            "back\\slash and % percent",
            "unicode-\u00e9\u4e2d",
        ],
    )
    def test_round_trip_sources_exact_value(self, tmp_path: Path, value: str) -> None:
        """Executing the script then sourcing .bashrc yields the exact value."""
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("")
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", value)
        script = mock_pipe.call_args.args[1]

        _run_upsert_script(script, rc_path, registry_path)

        assert _source_var(rc_path, "MY_LLM_API_KEY") == value
        contents = rc_path.read_text()
        # The plaintext secret is never written to the profile.
        assert value not in contents
        assert value not in script

    def test_replaces_indented_and_legacy_exports(self, tmp_path: Path) -> None:
        """Indented and legacy double-quoted exports are both replaced."""
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text(
            '  export MY_LLM_API_KEY="stale-indented"\nexport MY_LLM_API_KEY="stale-legacy"\nexport OTHER_VAR=keep-me\n'
        )
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "fresh")
        script = mock_pipe.call_args.args[1]

        _run_upsert_script(script, rc_path, registry_path)

        contents = rc_path.read_text()
        assert "stale-indented" not in contents
        assert "stale-legacy" not in contents
        assert "export OTHER_VAR=keep-me" in contents
        matching = [line for line in contents.splitlines() if "MY_LLM_API_KEY=" in line]
        assert len(matching) == 1
        assert _source_var(rc_path, "MY_LLM_API_KEY") == "fresh"

    def test_invalid_variable_name_rejected(self) -> None:
        from sandboxctl.credentials import upsert_bashrc_export

        with pytest.raises(ValueError, match="Invalid environment variable name"):
            upsert_bashrc_export("mybox", "EVIL; rm -rf", "sk-x")


def _run_remove_script(script: str, rc_path: Path, registry_path: Path) -> None:
    """Execute a generated removal script against temporary sandbox files."""
    subprocess.run(
        ["bash", "-c", _localize_script(script, rc_path, registry_path)],
        check=True,
        capture_output=True,
        text=True,
    )


def _ok_outcome() -> MagicMock:
    return MagicMock(exit_code=0, stdout="bashrc export: removed\n", stderr="")


class TestRemoveBashrcExport:
    """Tests for revoking managed .bashrc exports (profile narrowing)."""

    def test_removes_only_managed_named_exports_and_is_idempotent(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text(
            'export ENMAAS_KEY="keep"\n'
            '  export MY_LLM_API_KEY="revoke-indented"\n'
            'export OPENAI_API_KEY_BETA="revoke"\n'
            "export UNRELATED=keep-me\n"
        )
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text("MY_LLM_API_KEY\nOPENAI_API_KEY_BETA\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_outcome()) as mock_exec:
            removed = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY", "OPENAI_API_KEY_BETA", "MY_LLM_API_KEY"])

        assert removed == ["MY_LLM_API_KEY", "OPENAI_API_KEY_BETA"]
        scripts = [call.args[1] for call in mock_exec.call_args_list]
        assert len(scripts) == 2
        # Idempotent: running the same removals again changes nothing.
        for _ in range(2):
            for script in scripts:
                _run_remove_script(script, rc_path, registry_path)
            contents = rc_path.read_text()
            assert 'export ENMAAS_KEY="keep"' in contents
            assert "export UNRELATED=keep-me" in contents
            assert "MY_LLM_API_KEY" not in contents
            assert "OPENAI_API_KEY_BETA" not in contents
        assert registry_path.read_text() == ""

    def test_user_owned_export_with_matching_name_is_never_removed(self, tmp_path: Path) -> None:
        """Configured variable names do not establish ownership: only the
        registry does."""
        from sandboxctl.credentials import remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="user-owned"\nexport OTHER=keep\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text("SOME_OTHER_MANAGED_VAR\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_outcome()) as mock_exec:
            remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        _run_remove_script(mock_exec.call_args.args[1], rc_path, registry_path)

        assert 'export MY_LLM_API_KEY="user-owned"' in rc_path.read_text()
        assert "export OTHER=keep" in rc_path.read_text()

    def test_missing_registry_is_a_noop(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="legacy"\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_outcome()) as mock_exec:
            remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        _run_remove_script(mock_exec.call_args.args[1], rc_path, registry_path)

        assert 'export MY_LLM_API_KEY="legacy"' in rc_path.read_text()

    def test_removal_exec_failure_is_visible(self) -> None:
        """A non-zero removal command must raise, never report success."""
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export

        failed = MagicMock(exit_code=1, stdout="", stderr="permission denied")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=failed):
            with pytest.raises(BashrcExportError, match="permission denied"):
                remove_bashrc_export("mybox", "MY_LLM_API_KEY")

    def test_invalid_variable_rejected_before_any_exec(self) -> None:
        from sandboxctl.credentials import remove_bashrc_exports

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            with pytest.raises(ValueError, match="Invalid environment variable name"):
                remove_bashrc_exports("mybox", ["GOOD_VAR", "EVIL; rm -rf"])
        mock_exec.assert_not_called()
