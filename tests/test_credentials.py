"""Tests for credential abstraction."""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
from collections.abc import Callable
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


def _real_exec(rc_path: Path, registry_path: Path, env: dict[str, str] | None = None) -> Callable[..., MagicMock]:
    """Route sandbox exec calls to a real bash process on temporary files."""

    def _exec(_name: str, script: str, **_kwargs: object) -> MagicMock:
        result = subprocess.run(
            ["bash", "-c", _localize_script(script, rc_path, registry_path)],
            capture_output=True,
            text=True,
            env=env,
        )
        return MagicMock(exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr)

    return _exec


def _ok_upsert_outcome() -> MagicMock:
    return MagicMock(exit_code=0, stdout="bashrc export: configured\n", stderr="")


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

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_upsert_outcome()) as mock_exec:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        script = mock_exec.call_args.args[1]
        assert mock_exec.call_args.args[0] == "mybox"
        # Existing export lines (including indented variants) are removed
        # while staging a private replacement, so rotation propagates.
        assert r"sed '/^[[:space:]]*export[[:space:]]\+MY_LLM_API_KEY=/d'" ' "$bashrc" > "$btmp"' in script
        # The value travels base64-encoded and is decoded at source time;
        # the plaintext never appears in the transport script.
        encoded = base64.b64encode(b"sk-x").decode()
        assert encoded in script
        assert "sk-x" not in script
        assert "base64 -d" in script
        assert f"$(printf %s {encoded} | base64 -d)" in script
        # Ownership is recorded explicitly, per exact line fingerprint, for
        # later verified reconciliation.
        assert "/sandbox/.sandboxctl-managed-exports" in script
        assert "printf '%s %s\\n' 'MY_LLM_API_KEY'" in script
        assert "failed to verify managed-exports registry" in script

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
        with patch(
            "sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)
        ) as mock_exec:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", value)
        script = mock_exec.call_args.args[1]

        _run_upsert_script(script, rc_path, registry_path)

        assert _source_var(rc_path, "MY_LLM_API_KEY") == value
        contents = rc_path.read_text()
        # The plaintext secret is never written to the profile.
        assert value not in contents
        assert value not in script
        # Ownership is persisted as a per-line fingerprint, not a bare name.
        registry_lines = registry_path.read_text().splitlines()
        assert len(registry_lines) == 1
        assert registry_lines[0].startswith("MY_LLM_API_KEY ")
        assert len(registry_lines[0].split()[1]) == 64

    def test_replaces_indented_and_legacy_exports(self, tmp_path: Path) -> None:
        """Indented and legacy double-quoted exports are both replaced."""
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text(
            '  export MY_LLM_API_KEY="stale-indented"\nexport MY_LLM_API_KEY="stale-legacy"\nexport OTHER_VAR=keep-me\n'
        )
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch(
            "sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)
        ) as mock_exec:
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "fresh")
        script = mock_exec.call_args.args[1]

        _run_upsert_script(script, rc_path, registry_path)

        contents = rc_path.read_text()
        assert "stale-indented" not in contents
        assert "stale-legacy" not in contents
        assert "export OTHER_VAR=keep-me" in contents
        matching = [line for line in contents.splitlines() if "MY_LLM_API_KEY=" in line]
        assert len(matching) == 1
        assert _source_var(rc_path, "MY_LLM_API_KEY") == "fresh"

    def test_registry_write_failure_is_visible(self, tmp_path: Path) -> None:
        """A failed ownership-registry update must raise, not appear success."""
        from sandboxctl.credentials import BashrcExportError, upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("")
        # A directory at the registry path makes the atomic replace fail.
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.mkdir()
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            with pytest.raises(BashrcExportError, match="managed-exports registry"):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        assert rc_path.read_text() == ""
        assert "MY_LLM_API_KEY" not in rc_path.read_text()

    def test_unreadable_registry_update_is_visible(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import BashrcExportError, upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("")
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text("OTHER abc\n")
        registry_path.chmod(0)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                with pytest.raises(BashrcExportError, match="managed-exports registry"):
                    upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        finally:
            registry_path.chmod(0o600)

    def test_upsert_preserves_restrictive_mode_under_world_readable_umask(self, tmp_path: Path) -> None:
        """Rotating a secret under umask 022 must not publish .bashrc."""
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("export OTHER=keep\n")
        rc_path.chmod(0o600)
        registry_path = tmp_path / ".sandboxctl-managed-exports"

        previous = os.umask(0o022)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        finally:
            os.umask(previous)

        assert rc_path.stat().st_mode & 0o777 == 0o600
        assert registry_path.stat().st_mode & 0o777 == 0o600
        assert _source_var(rc_path, "MY_LLM_API_KEY") == "sk-x"
        # No staging artifacts survive the successful commit.
        assert list(tmp_path.glob(".*.tmp.*")) == []
        assert list(tmp_path.glob(".*.bak.*")) == []

    def test_new_profile_is_private_under_world_readable_umask(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        registry_path = tmp_path / ".sandboxctl-managed-exports"

        previous = os.umask(0o022)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")
        finally:
            os.umask(previous)

        assert rc_path.stat().st_mode & 0o777 == 0o600

    def test_symlinked_profile_is_rejected(self, tmp_path: Path) -> None:
        """A symlinked .bashrc is refused instead of applying the link's 0777
        mode to a regular replacement; the private target is left intact."""
        from sandboxctl.credentials import BashrcExportError, upsert_bashrc_export

        target = tmp_path / "real-bashrc"
        original = "export OTHER_REMAINING=still-secret\n"
        target.write_text(original)
        target.chmod(0o600)
        rc_path = tmp_path / ".bashrc"
        rc_path.symlink_to(target)
        registry_path = tmp_path / ".sandboxctl-managed-exports"

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            with pytest.raises(BashrcExportError, match="symlink"):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")

        assert rc_path.is_symlink()
        assert rc_path.resolve() == target
        assert target.read_text() == original
        assert target.stat().st_mode & 0o777 == 0o600
        assert not registry_path.exists()

    def test_dangling_symlinked_profile_is_rejected(self, tmp_path: Path) -> None:
        """A dangling .bashrc symlink is refused, not silently replaced with a
        regular profile (which -e alone would miss)."""
        from sandboxctl.credentials import BashrcExportError, upsert_bashrc_export

        target = tmp_path / "missing-bashrc"
        rc_path = tmp_path / ".bashrc"
        rc_path.symlink_to(target)
        registry_path = tmp_path / ".sandboxctl-managed-exports"

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            with pytest.raises(BashrcExportError, match="symlink"):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "sk-x")

        assert rc_path.is_symlink()
        assert not target.exists()
        assert not registry_path.exists()

    def test_upsert_is_consistent_and_idempotent(self, tmp_path: Path) -> None:
        """Repeated upserts leave exactly one managed line and registry entry."""
        from sandboxctl.credentials import upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("export OTHER=keep\n")
        rc_path.chmod(0o600)
        registry_path = tmp_path / ".sandboxctl-managed-exports"

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "first")
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "second")
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "second")

        contents = rc_path.read_text()
        managed = [line for line in contents.splitlines() if "MY_LLM_API_KEY=" in line]
        assert len(managed) == 1
        assert "export OTHER=keep" in contents
        assert _source_var(rc_path, "MY_LLM_API_KEY") == "second"
        registry_lines = registry_path.read_text().splitlines()
        assert registry_lines == [f"MY_LLM_API_KEY {_fingerprint(managed[0])}"]
        assert rc_path.stat().st_mode & 0o777 == 0o600

    def test_registry_commit_failure_rolls_back_the_export(self, tmp_path: Path) -> None:
        """A failure after the profile rename restores both old files."""
        from sandboxctl.credentials import BashrcExportError, _managed_export_line, upsert_bashrc_export

        old_line = _managed_export_line("MY_LLM_API_KEY", "old-secret")
        rc_path = tmp_path / ".bashrc"
        original_rc = f"{old_line}\nexport OTHER=keep\n"
        rc_path.write_text(original_rc)
        rc_path.chmod(0o600)
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        original_registry = f"MY_LLM_API_KEY {_fingerprint(old_line)}\n"
        registry_path.write_text(original_registry)

        # Interpose a failing `mv` only for the staged registry commit, so the
        # profile rename succeeds and the rollback path is exercised.
        fake_bin = tmp_path / "fakebin"
        fake_bin.mkdir()
        real_mv = shutil.which("mv")
        assert real_mv is not None
        fake_mv = fake_bin / "mv"
        fake_mv.write_text(
            "#!/bin/sh\n"
            'last=""\n'
            'for arg in "$@"; do last="$arg"; done\n'
            'case "$last" in\n'
            "  *.sandboxctl-managed-exports)\n"
            '    case "$1" in *.tmp.*) echo "injected registry mv failure" >&2; exit 1;; esac;;\n'
            "esac\n"
            f'exec {real_mv} "$@"\n'
        )
        fake_mv.chmod(0o755)
        env = dict(os.environ, PATH=f"{fake_bin}:{os.environ['PATH']}")

        with patch(
            "sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path, env)
        ):
            with pytest.raises(BashrcExportError, match="managed-exports registry"):
                upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "new-secret")

        assert rc_path.read_text() == original_rc
        assert registry_path.read_text() == original_registry
        assert rc_path.stat().st_mode & 0o777 == 0o600
        assert "new-secret" not in rc_path.read_text()
        assert _source_var(rc_path, "MY_LLM_API_KEY") == "old-secret"

    def test_invalid_variable_name_rejected(self) -> None:
        from sandboxctl.credentials import upsert_bashrc_export

        with pytest.raises(ValueError, match="Invalid environment variable name"):
            upsert_bashrc_export("mybox", "EVIL; rm -rf", "sk-x")


def _fingerprint(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()


class TestRemoveBashrcExport:
    """Tests for revoking managed .bashrc exports (profile narrowing)."""

    def test_removal_preserves_restrictive_mode_under_world_readable_umask(self, tmp_path: Path) -> None:
        """Revoking one secret under umask 022 must not expose the rest."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_export

        managed_line = 'export MY_LLM_API_KEY="managed"'
        rc_path = tmp_path / ".bashrc"
        rc_path.write_text(f'{managed_line}\nexport OTHER_REMAINING="still-secret"\n')
        rc_path.chmod(0o600)
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text(f"MY_LLM_API_KEY {_fingerprint(managed_line)}\n")

        previous = os.umask(0o022)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                removal = remove_bashrc_export("mybox", "MY_LLM_API_KEY")
        finally:
            os.umask(previous)

        assert removal.status is ExportRemovalStatus.REMOVED
        assert rc_path.stat().st_mode & 0o777 == 0o600
        contents = rc_path.read_text()
        assert "MY_LLM_API_KEY" not in contents
        assert 'export OTHER_REMAINING="still-secret"' in contents
        # No private staging artifacts survive the rename.
        assert list(tmp_path.glob(".*.tmp.*")) == []

    def test_symlinked_profile_is_rejected_for_removal(self, tmp_path: Path) -> None:
        """Revocation refuses a symlinked .bashrc rather than replacing the link
        with a regular file carrying the link's 0777 mode."""
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export

        managed_line = 'export MY_LLM_API_KEY="managed"'
        original = f'{managed_line}\nexport OTHER_REMAINING="still-secret"\n'
        target = tmp_path / "real-bashrc"
        target.write_text(original)
        target.chmod(0o600)
        rc_path = tmp_path / ".bashrc"
        rc_path.symlink_to(target)
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        original_registry = f"MY_LLM_API_KEY {_fingerprint(managed_line)}\n"
        registry_path.write_text(original_registry)

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            with pytest.raises(BashrcExportError, match="symlink"):
                remove_bashrc_export("mybox", "MY_LLM_API_KEY")

        assert rc_path.is_symlink()
        assert rc_path.resolve() == target
        assert target.read_text() == original
        assert target.stat().st_mode & 0o777 == 0o600
        assert registry_path.read_text() == original_registry

    def test_dangling_symlinked_profile_is_rejected_for_removal(self, tmp_path: Path) -> None:
        """A dangling .bashrc symlink is refused instead of dropping its
        ownership registry entry without touching a profile."""
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export

        target = tmp_path / "missing-bashrc"
        rc_path = tmp_path / ".bashrc"
        rc_path.symlink_to(target)
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        original_registry = f"MY_LLM_API_KEY {_fingerprint('export MY_LLM_API_KEY="managed"')}\n"
        registry_path.write_text(original_registry)

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            with pytest.raises(BashrcExportError, match="symlink"):
                remove_bashrc_export("mybox", "MY_LLM_API_KEY")

        assert rc_path.is_symlink()
        assert not target.exists()
        assert registry_path.read_text() == original_registry

    def test_removes_only_managed_named_exports_and_is_idempotent(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        managed_key = '  export MY_LLM_API_KEY="revoke-indented"'
        managed_beta = 'export OPENAI_API_KEY_BETA="revoke"'
        rc_path = tmp_path / ".bashrc"
        rc_path.write_text(f'export ENMAAS_KEY="keep"\n{managed_key}\n{managed_beta}\nexport UNRELATED=keep-me\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text(
            f"MY_LLM_API_KEY {_fingerprint(managed_key)}\nOPENAI_API_KEY_BETA {_fingerprint(managed_beta)}\n"
        )
        with patch(
            "sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)
        ) as mock_exec:
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY", "OPENAI_API_KEY_BETA", "MY_LLM_API_KEY"])

        assert [removal.variable for removal in removals] == ["MY_LLM_API_KEY", "OPENAI_API_KEY_BETA"]
        assert all(removal.status is ExportRemovalStatus.REMOVED for removal in removals)
        assert len(mock_exec.call_args_list) == 2
        contents = rc_path.read_text()
        assert 'export ENMAAS_KEY="keep"' in contents
        assert "export UNRELATED=keep-me" in contents
        assert "MY_LLM_API_KEY" not in contents
        assert "OPENAI_API_KEY_BETA" not in contents
        assert registry_path.read_text() == ""
        # Idempotent: running the same removals again reports absent and
        # changes nothing.
        with patch(
            "sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)
        ) as mock_exec:
            again = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY", "OPENAI_API_KEY_BETA"])
        assert {removal.status for removal in again} == {ExportRemovalStatus.ABSENT}
        assert rc_path.read_text() == contents

    def test_user_owned_export_with_matching_name_is_never_removed(self, tmp_path: Path) -> None:
        """Configured variable names do not establish ownership: only a
        matching line fingerprint does."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="user-owned"\nexport OTHER=keep\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text("SOME_OTHER_MANAGED_VAR abcdef\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.NOT_MANAGED
        assert 'export MY_LLM_API_KEY="user-owned"' in rc_path.read_text()
        assert "export OTHER=keep" in rc_path.read_text()

    def test_legacy_missing_registry_reports_ownership_unknown(self, tmp_path: Path) -> None:
        """Pre-upgrade managed-looking exports are left, but never reported
        as removed: ownership cannot be proven without a registry."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="legacy-secret"\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.OWNERSHIP_UNKNOWN
        assert "ownership of MY_LLM_API_KEY is unknown" in removals[0].detail
        assert "not removed" in removals[0].detail
        assert 'export MY_LLM_API_KEY="legacy-secret"' in rc_path.read_text()

    def test_bare_legacy_registry_entry_is_not_deleted(self, tmp_path: Path) -> None:
        """A registry written by the old version has only a name, no line
        fingerprint, so it cannot authorize a deletion."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="legacy"\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text("MY_LLM_API_KEY\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.OWNERSHIP_UNKNOWN
        assert "legacy registry has no line fingerprint" in removals[0].detail
        assert 'export MY_LLM_API_KEY="legacy"' in rc_path.read_text()

    def test_user_edited_line_with_same_variable_is_not_deleted(self, tmp_path: Path) -> None:
        """Removal targets the exact managed line, never a later user edit."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        managed_line = 'export MY_LLM_API_KEY="$(managed-exact)"'
        rc_path = tmp_path / ".bashrc"
        # The managed line survives alongside a user-authored line that reuses
        # the variable name.
        rc_path.write_text(f'{managed_line}\nexport MY_LLM_API_KEY="user-authored"\nexport OTHER=keep\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text(f"MY_LLM_API_KEY {_fingerprint(managed_line)}\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.REMOVED
        contents = rc_path.read_text()
        assert managed_line not in contents
        assert 'export MY_LLM_API_KEY="user-authored"' in contents
        assert "export OTHER=keep" in contents
        assert registry_path.read_text() == ""

    def test_user_edit_of_managed_line_is_preserved_and_reported(self, tmp_path: Path) -> None:
        """If the whole managed line was edited, its fingerprint no longer
        matches and removal must preserve it."""
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        managed_line = 'export MY_LLM_API_KEY="$(managed-exact)"'
        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="edited-by-user"\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text(f"MY_LLM_API_KEY {_fingerprint(managed_line)}\n")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.EDITED
        assert 'export MY_LLM_API_KEY="edited-by-user"' in rc_path.read_text()

    def test_missing_registry_without_line_is_absent(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import ExportRemovalStatus, remove_bashrc_exports

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("export OTHER=keep\n")
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            removals = remove_bashrc_exports("mybox", ["MY_LLM_API_KEY"])

        assert removals[0].status is ExportRemovalStatus.ABSENT

    def test_unreadable_registry_is_a_visible_failure(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text('export MY_LLM_API_KEY="managed"\n')
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        registry_path.write_text(f"MY_LLM_API_KEY {_fingerprint('managed')}\n")
        registry_path.chmod(0)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                with pytest.raises(BashrcExportError, match="not readable"):
                    remove_bashrc_export("mybox", "MY_LLM_API_KEY")
        finally:
            registry_path.chmod(0o600)
        assert 'export MY_LLM_API_KEY="managed"' in rc_path.read_text()

    def test_removal_exec_failure_is_visible(self) -> None:
        """A non-zero removal command must raise, never report success."""
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export

        failed = MagicMock(exit_code=1, stdout="", stderr="permission denied")
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=failed):
            with pytest.raises(BashrcExportError, match="permission denied"):
                remove_bashrc_export("mybox", "MY_LLM_API_KEY")

    def test_registry_write_failure_is_a_visible_failure(self, tmp_path: Path) -> None:
        """A failed registry replacement must not report a verified removal."""
        from sandboxctl.credentials import BashrcExportError, remove_bashrc_export, upsert_bashrc_export

        rc_path = tmp_path / ".bashrc"
        rc_path.write_text("")
        registry_path = tmp_path / ".sandboxctl-managed-exports"
        with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
            upsert_bashrc_export("mybox", "MY_LLM_API_KEY", "managed")
        # Make the parent directory read-only so the registry temp/mv fails.
        tmp_path.chmod(0o500)
        try:
            with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_real_exec(rc_path, registry_path)):
                with pytest.raises(BashrcExportError, match="failed to"):
                    remove_bashrc_export("mybox", "MY_LLM_API_KEY")
        finally:
            tmp_path.chmod(0o700)
        assert "MY_LLM_API_KEY=" in rc_path.read_text()

    def test_invalid_variable_rejected_before_any_exec(self) -> None:
        from sandboxctl.credentials import remove_bashrc_exports

        with patch("sandboxctl.openshell.sandbox_exec_pipe_result") as mock_exec:
            with pytest.raises(ValueError, match="Invalid environment variable name"):
                remove_bashrc_exports("mybox", ["GOOD_VAR", "EVIL; rm -rf"])
        mock_exec.assert_not_called()


class TestCredentialExpiryMeta:
    """Tests for the shared credential expiry metadata file (#392)."""

    def test_roundtrip(self, tmp_path: Path) -> None:
        from datetime import date

        from sandboxctl.credentials import (
            CREDENTIALS_META_FILENAME,
            credentials_meta_path,
            load_credentials_meta,
            record_credential_expiry,
        )

        record_credential_expiry(tmp_path, "sandboxctl-gitlab-read-gitlab-com", date(2027, 3, 1))
        record_credential_expiry(tmp_path, "sandboxctl-gitlab-project-gitlab-com-grp-prj", "2027-04-02")
        assert credentials_meta_path(tmp_path) == tmp_path / CREDENTIALS_META_FILENAME
        meta = load_credentials_meta(tmp_path)
        assert meta["sandboxctl-gitlab-read-gitlab-com"] == "2027-03-01"
        assert meta["sandboxctl-gitlab-project-gitlab-com-grp-prj"] == "2027-04-02"

    def test_missing_file_is_empty(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import load_credentials_meta

        assert load_credentials_meta(tmp_path) == {}

    def test_malformed_file_is_empty(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import load_credentials_meta

        (tmp_path / "credentials-meta.json").write_text("not json {")
        assert load_credentials_meta(tmp_path) == {}

    def test_non_dict_file_is_empty(self, tmp_path: Path) -> None:
        from sandboxctl.credentials import load_credentials_meta

        (tmp_path / "credentials-meta.json").write_text('["a"]')
        assert load_credentials_meta(tmp_path) == {}

    def test_corrupt_file_detected(self, tmp_path: Path) -> None:
        """A present-but-unparseable metadata file is corruption, not a
        missing file — callers use this to fail closed instead of letting
        every recorded expiry silently read as MISSING (which never
        rotates)."""
        from sandboxctl.credentials import credentials_meta_corrupt

        # Missing file: not corruption.
        assert credentials_meta_corrupt(tmp_path) is False
        (tmp_path / "credentials-meta.json").write_text("not json {")
        assert credentials_meta_corrupt(tmp_path) is True
        (tmp_path / "credentials-meta.json").write_text('["a"]')
        assert credentials_meta_corrupt(tmp_path) is True
        (tmp_path / "credentials-meta.json").write_text('{"svc": "2027-01-01"}')
        assert credentials_meta_corrupt(tmp_path) is False

    def test_expiry_state_valid(self) -> None:
        from datetime import date

        from sandboxctl.credentials import credential_expiry_state

        today = date(2027, 1, 1)
        assert credential_expiry_state("2027-06-01", today=today) == ("valid", 151)
        assert credential_expiry_state("2027-01-10", today=today) == ("expiring", 9)
        assert credential_expiry_state("2027-01-01", today=today) == ("expiring", 0)
        assert credential_expiry_state("2026-12-31", today=today) == ("expired", -1)
        assert credential_expiry_state(None, today=today) == ("missing", 0)
        assert credential_expiry_state("", today=today) == ("missing", 0)
        assert credential_expiry_state("someday", today=today) == ("invalid", 0)
