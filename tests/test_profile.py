"""Tests for profile loading and management."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from sandboxctl.config import load_config
from sandboxctl.profile import init_profile, list_profiles, load_profile


def test_load_profile(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "dev.toml").write_text('[sandbox]\ndefault_repo = "my-repo"\n\n[repos]\ngithub = ["owner/repo"]\n')
    cfg = load_config(config_dir=tmp_path)
    profile = load_profile("dev", cfg)
    assert profile.name == "dev"
    assert profile.sandbox.default_repo == "my-repo"
    assert "github" in profile.repos


def test_load_profile_not_found(tmp_path: Path) -> None:
    cfg = load_config(config_dir=tmp_path)
    with pytest.raises(FileNotFoundError):
        load_profile("nonexistent", cfg)


def test_load_profile_fills_default_model(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text("[sandbox]\n")
    cfg = load_config(config_dir=tmp_path)
    profile = load_profile("test", cfg)
    assert profile.sandbox.model == cfg.default_model


def test_load_profile_opencode_settings(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text('[opencode]\nenabled_providers = ["openai"]\n')
    profile = load_profile("test", load_config(config_dir=tmp_path))
    assert profile.opencode.enabled_providers == ["openai"]


def test_load_profile_opencode_model_via_config_fragment(tmp_path: Path) -> None:
    """Model overrides moved to [opencode.config] fragments (#203 item 3)."""
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text(
        '[opencode]\n\n[opencode.config]\nmodel = "openai/gpt-5.6"\n\n'
        '[opencode.config.agent.build]\nmodel = "openai/gpt-5.6"\n'
    )
    profile = load_profile("test", load_config(config_dir=tmp_path))
    assert profile.opencode.config["model"] == "openai/gpt-5.6"
    assert profile.opencode.config["agent"]["build"]["model"] == "openai/gpt-5.6"


def test_load_profile_opencode_config_fragment(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text(
        '[opencode]\n\n[opencode.config]\n\n[opencode.config.agent.reviewer]\nmode = "subagent"\n'
    )
    profile = load_profile("test", load_config(config_dir=tmp_path))
    assert profile.opencode.config["agent"]["reviewer"]["mode"] == "subagent"


def test_load_profile_opencode_config_rejects_non_mapping(tmp_path: Path) -> None:
    """A scalar/array [opencode.config] fragment is rejected at load time."""
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text('[opencode]\nconfig = "not-a-table"\n')
    with pytest.raises(ValidationError, match=r"\[opencode\.config\] must be a TOML table"):
        load_profile("test", load_config(config_dir=tmp_path))


def test_load_profile_opencode_config_rejects_non_json_value(tmp_path: Path) -> None:
    """TOML datetime values cannot be injected as JSON, so fail early."""
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text("[opencode.config]\nwhen = 2020-01-01T00:00:00Z\n")
    with pytest.raises(ValidationError, match="unsupported type"):
        load_profile("test", load_config(config_dir=tmp_path))


def test_list_profiles(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "alpha.toml").touch()
    (profiles_dir / "beta.toml").touch()
    cfg = load_config(config_dir=tmp_path)
    assert list_profiles(cfg) == ["alpha", "beta"]


def test_list_profiles_empty(tmp_path: Path) -> None:
    cfg = load_config(config_dir=tmp_path)
    assert list_profiles(cfg) == []


def test_init_profile(tmp_path: Path) -> None:
    cfg = load_config(config_dir=tmp_path)
    path = init_profile("newprofile", cfg)
    assert path.exists()
    assert "sandboxctl" in path.read_text()


def test_load_profile_skills_agents(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    (profiles_dir / "test.toml").write_text('skills = ["general-purpose"]\nagents = []\n[sandbox]\n')
    profile = load_profile("test", load_config(config_dir=tmp_path))
    assert profile.skills == ["general-purpose"]
    assert profile.agents == []


def test_bundled_example_profiles_load(tmp_path: Path) -> None:
    """Every shipped example profile must load through the real parser."""
    examples_dir = Path(__file__).resolve().parent.parent / "examples" / "profiles"
    assert examples_dir.is_dir()
    example_files = sorted(examples_dir.glob("*.toml"))
    assert example_files, "no example profiles found"

    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    cfg = load_config(config_dir=tmp_path)
    for example in example_files:
        shutil.copy(example, profiles_dir / example.name)
        profile = load_profile(example.stem, cfg)
        assert profile.name == example.stem


def test_init_profile_already_exists(tmp_path: Path) -> None:
    cfg = load_config(config_dir=tmp_path)
    init_profile("existing", cfg)
    with pytest.raises(FileExistsError):
        init_profile("existing", cfg)
