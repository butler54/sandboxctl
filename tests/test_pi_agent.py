"""Tests for the pi coding agent alternative to opencode (#247)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from sandboxctl.config import CustomProviderConfig, OpencodeConfig, SandboxctlConfig, load_config
from sandboxctl.create import post_launch_setup, push_pi_configuration, stage_pi_config
from sandboxctl.models import Profile
from sandboxctl.open_cmd import open_sandbox
from sandboxctl.policy import render_policy
from sandboxctl.profile import load_profile
from sandboxctl.provider_profiles import custom_provider_profile

ENMAAS_MODELS = [
    "rits/zai-org/glm-5-3",
    "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
    "rits/meta-models/Muse-Spark-Open-816B-A42B-NVFP4",
]

ENMAAS = CustomProviderConfig(
    base_url="https://api.enmaas.devshift.net/v1",
    display_name="EnMaaS Gateway",
    models=list(ENMAAS_MODELS),
    api_key_env="ENMAAS_KEY",
    keychain_service="sandboxctl-enmaas-key",
)


def _pi_config(tmp_path: Path) -> SandboxctlConfig:
    return SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS}),
    )


def _write_pi_host(
    tmp_path: Path,
    *,
    models: str = '{"providers": {}}',
    settings: dict | None = None,
    advisor: bool = True,
    append_system: bool = True,
) -> Path:
    """Create a fake host home with ~/.pi/agent files; returns the home dir."""
    home = tmp_path / "home"
    pi_dir = home / ".pi" / "agent"
    pi_dir.mkdir(parents=True)
    (pi_dir / "models.json").write_text(models)
    if settings is not None:
        (pi_dir / "settings.json").write_text(json.dumps(settings))
    if advisor:
        (pi_dir / "advisor.json").write_text('{"enabled": true}')
    if append_system:
        (pi_dir / "APPEND_SYSTEM.md").write_text("# extra system prompt")
    return home


# ---------------------------------------------------------------------------
# Profile agent field
# ---------------------------------------------------------------------------


class TestProfileAgent:
    def test_default_agent_is_opencode(self) -> None:
        assert Profile(name="test").agent == "opencode"

    def test_invalid_agent_rejected(self) -> None:
        with pytest.raises(ValueError, match="agent must be one of"):
            Profile(name="test", agent="cursor")

    def test_load_profile_parses_agent(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "dev.toml").write_text('agent = "pi"\n\n[sandbox]\n')
        profile = load_profile("dev", load_config(config_dir=tmp_path))
        assert profile.agent == "pi"

    def test_load_profile_defaults_to_opencode(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "dev.toml").write_text("[sandbox]\n")
        profile = load_profile("dev", load_config(config_dir=tmp_path))
        assert profile.agent == "opencode"

    def test_load_profile_rejects_invalid_agent(self, tmp_path: Path) -> None:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "dev.toml").write_text('agent = "cursor"\n\n[sandbox]\n')
        with pytest.raises(ValueError, match="agent must be one of"):
            load_profile("dev", load_config(config_dir=tmp_path))

    def test_host_default_agent_applies_when_profile_silent(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text('[defaults]\nagent = "pi"\n')
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "dev.toml").write_text("[sandbox]\n")
        profile = load_profile("dev", load_config(config_dir=tmp_path))
        assert profile.agent == "pi"

    def test_profile_agent_overrides_host_default(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text('[defaults]\nagent = "pi"\n')
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir()
        (profiles_dir / "dev.toml").write_text('agent = "opencode"\n\n[sandbox]\n')
        profile = load_profile("dev", load_config(config_dir=tmp_path))
        assert profile.agent == "opencode"

    def test_bare_agent_env_var_does_not_leak(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A coding-agent harness exporting AGENT=1 must not corrupt [defaults].agent."""
        monkeypatch.setenv("AGENT", "1")
        cfg = load_config(config_dir=tmp_path)
        assert cfg.defaults.agent == "opencode"


# ---------------------------------------------------------------------------
# stage_pi_config
# ---------------------------------------------------------------------------


class TestStagePiConfig:
    def test_stages_all_config_files(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = _pi_config(tmp_path)

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, config)

        dest = stage_dir / ".pi" / "agent"
        assert staged == 4
        assert (dest / "models.json").read_text() == '{"providers": {}}'
        assert json.loads((dest / "settings.json").read_text()) == {"defaultProvider": "enmaas"}
        assert (dest / "advisor.json").read_text() == '{"enabled": true}'
        assert (dest / "APPEND_SYSTEM.md").read_text() == "# extra system prompt"

    def test_settings_strips_image_owned_keys(self, tmp_path: Path) -> None:
        home = _write_pi_host(
            tmp_path,
            settings={
                "defaultProvider": "enmaas",
                "defaultModel": "rits/zai-org/glm-5-3",
                "packages": ["npm:pi-web-access"],
                "lastChangelogVersion": "1.6.1",
                "extensionChangelogVersions": {"pi-web-access": "1.0.0"},
            },
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings == {"defaultProvider": "enmaas", "defaultModel": "rits/zai-org/glm-5-3"}
        assert "packages" not in settings
        assert "lastChangelogVersion" not in settings
        assert "extensionChangelogVersions" not in settings

    def test_minimal_settings_when_host_settings_missing(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings == {
            "defaultProvider": "enmaas",
            "defaultModel": "rits/zai-org/glm-5-3",
            "enabledModels": list(ENMAAS_MODELS),
        }

    def test_minimal_settings_fall_back_to_default_models(self, tmp_path: Path) -> None:
        """Without an enmaas models list, the curated free-tier defaults apply."""
        home = _write_pi_host(tmp_path, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"enmaas": CustomProviderConfig(base_url="https://api.enmaas.devshift.net/v1")}
            ),
        )

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, config)

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["enabledModels"] == [
            "rits/zai-org/glm-5-3",
            "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "rits/meta-models/Muse-Spark-Open-816B-A42B-NVFP4",
        ]

    def test_missing_models_json_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models="{}")
        (home / ".pi" / "agent" / "models.json").unlink()
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(FileNotFoundError, match="models.json"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_missing_enmaas_provider_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = SandboxctlConfig(config_dir=tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="enmaas"),
        ):
            stage_pi_config(stage_dir, config)

    def test_does_not_stage_extensions_or_npm(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        pi_dir = home / ".pi" / "agent"
        (pi_dir / "extensions" / "plan-mode").mkdir(parents=True)
        (pi_dir / "extensions" / "plan-mode" / "index.js").write_text("// image-owned")
        (pi_dir / "npm").mkdir()
        (pi_dir / "npm" / "package.json").write_text("{}")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        dest = stage_dir / ".pi" / "agent"
        assert sorted(p.name for p in dest.iterdir()) == [
            "APPEND_SYSTEM.md",
            "advisor.json",
            "models.json",
            "settings.json",
        ]

    def test_optional_files_skipped_silently(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"}, advisor=False, append_system=False)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, _pi_config(tmp_path))

        dest = stage_dir / ".pi" / "agent"
        assert staged == 2
        assert not (dest / "advisor.json").exists()
        assert not (dest / "APPEND_SYSTEM.md").exists()

    def test_symlinked_models_json_rejected(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        pi_dir = home / ".pi" / "agent"
        (pi_dir / "models.json").unlink()
        outside = tmp_path / "outside.json"
        outside.write_text("{}")
        (pi_dir / "models.json").symlink_to(outside)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_invalid_settings_json_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        (home / ".pi" / "agent" / "settings.json").write_text("{not json")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="not valid JSON"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))


# ---------------------------------------------------------------------------
# post_launch_setup gating
# ---------------------------------------------------------------------------


def _post_launch_config(tmp_path: Path) -> MagicMock:
    config = MagicMock(
        vertex_project_id="",
        vertex_region="global",
        providers=MagicMock(vertex_region="global"),
        ca_bundle=None,
        ca_paths=[],
        keychain_gitlab="sandboxctl-gitlab-token",
    )
    config.opencode = OpencodeConfig(custom_providers={"enmaas": ENMAAS})
    return config


class TestPostLaunchPiGating:
    def _run(self, tmp_path: Path, profile: Profile) -> tuple[list[str], MagicMock]:
        config = _post_launch_config(tmp_path)

        def credential_for(service: str, account: str) -> str | None:
            return "enmaas-secret" if service == "sandboxctl-enmaas-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list]
        return scripts, mock_result

    def test_pi_skips_opencode_injections(self, tmp_path: Path) -> None:
        """agent = 'pi': no OPENCODE_PERMISSION, no OPENCODE_CONFIG_CONTENT."""
        scripts, mock_result = self._run(tmp_path, Profile(name="test", mlflow=False, agent="pi"))

        assert not any("OPENCODE_PERMISSION" in s for s in scripts)
        assert not any("OPENCODE_CONFIG_CONTENT" in s for s in scripts)
        assert not any("OPENCODE_CONFIG_CONTENT" in str(c) for c in mock_result.call_args_list)

    def test_pi_injects_enmaas_key(self, tmp_path: Path) -> None:
        """The shared custom-provider secret injection stays for pi sandboxes."""
        scripts, _ = self._run(tmp_path, Profile(name="test", mlflow=False, agent="pi"))

        env_scripts = [s for s in scripts if "export ENMAAS_KEY=" in s]
        assert len(env_scripts) == 1
        # The key never appears in plaintext (base64 transport).
        assert "enmaas-secret" not in env_scripts[0]

    def test_pi_exports_pi_offline(self, tmp_path: Path) -> None:
        scripts, _ = self._run(tmp_path, Profile(name="test", mlflow=False, agent="pi"))

        offline_scripts = [s for s in scripts if "export PI_OFFLINE=" in s]
        assert len(offline_scripts) == 1

    def test_opencode_default_still_injects(self, tmp_path: Path) -> None:
        """agent unset (default opencode): YOLO permission still exported."""
        scripts, _ = self._run(tmp_path, Profile(name="test", mlflow=False))

        perm_scripts = [s for s in scripts if "OPENCODE_PERMISSION" in s]
        assert len(perm_scripts) == 1
        assert '\\"*\\":\\"allow\\"' in perm_scripts[0]
        assert not any("PI_OFFLINE" in s for s in scripts)


# ---------------------------------------------------------------------------
# push_pi_configuration (doctor --fix re-push)
# ---------------------------------------------------------------------------


class TestPushPiConfiguration:
    def test_restages_files_and_exports_offline(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
        ):
            push_pi_configuration("mybox", config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list]
        assert any("mkdir -p /sandbox/.pi/agent" in s for s in scripts)
        assert any("export PI_OFFLINE=" in s for s in scripts)

        uploaded = {call.args[2] for call in mock_upload.call_args_list}
        assert uploaded == {
            "/sandbox/.pi/agent/APPEND_SYSTEM.md",
            "/sandbox/.pi/agent/advisor.json",
            "/sandbox/.pi/agent/models.json",
            "/sandbox/.pi/agent/settings.json",
        }

    def test_missing_enmaas_provider_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        config = SandboxctlConfig(config_dir=tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            pytest.raises(ValueError, match="enmaas"),
        ):
            push_pi_configuration("mybox", config)


# ---------------------------------------------------------------------------
# open_cmd pi mode
# ---------------------------------------------------------------------------


class TestOpenPiMode:
    def test_resumes_with_continue_flag(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="pi")

        # F11: inline PI_OFFLINE/PI_TELEMETRY — bash -lc may not source .bashrc.
        mock_exec.assert_called_once_with("mybox", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue")

    def test_falls_back_to_fresh_when_continue_fails(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", side_effect=[1, 0]) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="pi")

        assert mock_exec.call_count == 2
        first_cmd = mock_exec.call_args_list[0][0][1]
        second_cmd = mock_exec.call_args_list[1][0][1]
        assert first_cmd == "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue"
        assert second_cmd == "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi"

    def test_new_session_skips_continue_flag(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="pi", new_session=True)

        mock_exec.assert_called_once_with("mybox", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi")

    def test_uses_default_repo_when_set(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = "my-project"

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="pi")

        cmd = mock_exec.call_args[0][1]
        assert "my-project" in cmd
        assert "pi --continue" in cmd
        assert "PI_OFFLINE=1 PI_TELEMETRY=0" in cmd

    def test_falls_back_to_shell_on_failure(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", side_effect=[1, 1]),
            patch("sandboxctl.open_cmd.osh.sandbox_connect") as mock_connect,
        ):
            open_sandbox("mybox", config, mode="pi")

        mock_connect.assert_called_once_with("mybox")


# ---------------------------------------------------------------------------
# Agent-aware default open mode (F3)
# ---------------------------------------------------------------------------


class TestOpenDefaultMode:
    def test_default_mode_resolves_pi_for_pi_profile(self) -> None:
        """F3: `open` with no mode flag launches the profile's agent."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)  # no mode arg

        mock_exec.assert_called_once_with("mybox", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue")

    def test_default_mode_resolves_opencode_when_profile_missing(self) -> None:
        """F3: no profile to consult → historical opencode default."""
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)  # no mode arg

        cmd = mock_exec.call_args[0][1]
        assert "opencode -c" in cmd

    def test_default_mode_resolves_opencode_for_opencode_profile(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.agent = "opencode"
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)

        cmd = mock_exec.call_args[0][1]
        assert "opencode -c" in cmd

    def test_explicit_mode_overrides_profile_agent(self) -> None:
        """Explicit flags never consult the profile's agent."""
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.sandbox.default_repo = ""

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="claude")

        cmd = mock_exec.call_args[0][1]
        assert "claude --continue" in cmd

    def test_auto_open_after_create_launches_pi(self, tmp_path: Path) -> None:
        """F3: create's auto-open resolves the profile's agent — a pi
        profile's sandbox auto-opens pi, not opencode."""
        from sandboxctl.create import create_sandbox
        from sandboxctl.models import SandboxConfig

        profile = Profile(name="test", agent="pi", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"), mlflow=False)
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")

        open_profile = MagicMock()
        open_profile.agent = "pi"
        open_profile.sandbox.default_repo = ""

        config = MagicMock(
            default_model="claude-sonnet-4-20250514",
            default_theme="dark",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            keychain_github="svc",
            keychain_gitlab="svc",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.stage_pi_config", return_value=2),
            patch("sandboxctl.create.setup_providers", return_value=[]),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch("sandboxctl.create.osh.update_local_ssh_config"),
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
            patch("sandboxctl.open_cmd.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.profile.load_profile", return_value=open_profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            create_sandbox(profile, config, open_editor=True)

        mock_exec.assert_called_once_with("test", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue")


# ---------------------------------------------------------------------------
# doctor agent-aware re-push
# ---------------------------------------------------------------------------


class TestDoctorAgentAwarePush:
    def test_pi_profile_repushes_pi_config(self) -> None:
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        mock_push.assert_called_once_with("mybox", cfg)
        mock_refresh.assert_not_called()
        assert results[-1].success is True
        assert results[-1].name == "pi config"
        assert "re-staged" in results[-1].details

    def test_opencode_profile_keeps_opencode_repush(self) -> None:
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "opencode"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        mock_refresh.assert_called_once_with("mybox", cfg, profile)
        mock_push.assert_not_called()
        assert results[-1].success is True
        assert results[-1].name == "opencode config"
        assert "OPENCODE_CONFIG_CONTENT re-injected" in results[-1].details

    def test_pi_push_failure_is_reported(self) -> None:
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.create.push_pi_configuration", side_effect=RuntimeError("upload failed")),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert results[-1].success is False
        assert results[-1].name == "pi config"
        assert "upload failed" in results[-1].details


# ---------------------------------------------------------------------------
# Policy / provider profile / egress
# ---------------------------------------------------------------------------


class TestPolicyPiBinaries:
    def test_render_policy_adds_pi_package_globs(self, tmp_path: Path) -> None:
        profiles = tmp_path / "profiles"
        profile = profiles / "dev"
        profiles.mkdir()
        profile.mkdir()
        policy = profile / "policy.yaml"
        policy.write_text("network_policies:\n  pi: {binaries: [{path: /usr/bin/pi}]}\n")

        rendered = render_policy(policy, profiles)
        assert rendered.count("/usr/lib/node_modules/@earendil-works/**") == 1
        assert rendered.count("/sandbox/.pi/agent/npm/node_modules/**") == 1

    def test_usr_bin_pi_triggers_expansion(self, tmp_path: Path) -> None:
        """F2: /usr/bin/pi is the launcher path in the image (npm prefix
        /usr) — it must trigger the package-glob expansion."""
        profiles = tmp_path / "profiles"
        profile = profiles / "dev"
        profiles.mkdir()
        profile.mkdir()
        policy = profile / "policy.yaml"
        policy.write_text("network_policies:\n  pi: {binaries: [{path: /usr/bin/pi}]}\n")

        rendered = render_policy(policy, profiles)
        assert "/usr/lib/node_modules/@earendil-works/**" in rendered
        assert "/sandbox/.pi/agent/npm/node_modules/**" in rendered

    def test_local_bin_pi_triggers_expansion(self, tmp_path: Path) -> None:
        """F2: /usr/local/bin/pi (locally installed hosts) still triggers it."""
        profiles = tmp_path / "profiles"
        profile = profiles / "dev"
        profiles.mkdir()
        profile.mkdir()
        policy = profile / "policy.yaml"
        policy.write_text("network_policies:\n  pi: {binaries: [{path: /usr/local/bin/pi}]}\n")

        rendered = render_policy(policy, profiles)
        assert "/usr/lib/node_modules/@earendil-works/**" in rendered
        assert "/sandbox/.pi/agent/npm/node_modules/**" in rendered

    def test_pi_expansion_emits_exact_paths(self, tmp_path: Path) -> None:
        """F7: the allowlist under the user-writable pi agent dir is exactly
        npm/node_modules — the functional minimum, not the whole npm tree."""
        for launcher in ("/usr/bin/pi", "/usr/local/bin/pi"):
            profiles = tmp_path / f"profiles-{launcher.replace('/', '_')}"
            profile = profiles / "dev"
            profiles.mkdir()
            profile.mkdir()
            policy = profile / "policy.yaml"
            policy.write_text(f"network_policies:\n  pi: {{binaries: [{{path: {launcher}}}]}}\n")

            data = yaml.safe_load(render_policy(policy, profiles))
            paths = [entry["path"] for entry in data["network_policies"]["pi"]["binaries"]]
            assert paths == [
                launcher,
                "/usr/lib/node_modules/@earendil-works/**",
                "/sandbox/.pi/agent/npm/node_modules/**",
            ]

    def test_pi_expansion_does_not_touch_opencode_rules(self, tmp_path: Path) -> None:
        profiles = tmp_path / "profiles"
        profile = profiles / "dev"
        profiles.mkdir()
        profile.mkdir()
        policy = profile / "policy.yaml"
        policy.write_text("network_policies:\n  opencode: {binaries: [{path: /usr/local/bin/opencode}]}\n")

        rendered = render_policy(policy, profiles)
        assert "/usr/local/bin/pi" not in rendered
        assert "/usr/bin/pi" not in rendered
        assert "@earendil-works" not in rendered

    def test_provider_profile_carries_pi_binaries(self) -> None:
        profile = yaml.safe_load(
            custom_provider_profile("enmaas", "EnMaaS Gateway", "https://api.enmaas.devshift.net/v1", "ENMAAS_KEY")
        )
        binaries = profile["binaries"]
        assert "/usr/local/bin/pi" in binaries
        assert "/usr/bin/pi" in binaries
        assert "/usr/lib/node_modules/@earendil-works/**" in binaries
        assert "/sandbox/.pi/agent/npm/node_modules/**" in binaries
        # The whole npm tree is deliberately NOT allowlisted (F7).
        assert "/sandbox/.pi/agent/npm/**" not in binaries
        # The opencode paths are still carried (agent-agnostic profile).
        assert "/usr/local/bin/opencode" in binaries

    def test_egress_probes_pi_launcher(self) -> None:
        from sandboxctl.egress import _LAUNCHERS

        assert "pi" in _LAUNCHERS


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------


class TestCliPiOnly:
    def test_open_help_lists_pi_only(self) -> None:
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        runner = CliRunner()
        result = runner.invoke(app, ["open", "--help"])
        assert result.exit_code == 0
        assert "--pi-only" in result.output

    def test_open_pi_only_maps_to_pi_mode(self) -> None:
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        runner = CliRunner()
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["open", "mybox", "--pi-only"])

        assert result.exit_code == 0
        mock_exec.assert_called_once_with("mybox", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue")

    def test_open_default_resolves_pi_for_pi_profile(self) -> None:
        """F3: bare `sandboxctl open NAME` launches the profile's agent."""
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        runner = CliRunner()
        report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"
        profile.sandbox.default_repo = ""
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0
        mock_exec.assert_called_once_with("mybox", "cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue")

    def test_open_default_resolves_opencode_without_profile(self) -> None:
        from typer.testing import CliRunner

        from sandboxctl.cli import app

        runner = CliRunner()
        report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0
        cmd = mock_exec.call_args[0][1]
        assert "opencode -c" in cmd
