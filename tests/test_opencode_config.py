"""Tests for sandboxctl-controlled OpenCode runtime configuration."""

import base64
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.config import OpencodeConfig, SandboxctlConfig, load_config
from sandboxctl.create import _inject_opencode_auth_content, _opencode_runtime_config
from sandboxctl.models import OpencodeProfileConfig, Profile


def test_runtime_config_is_empty_by_default(tmp_path: Path) -> None:
    assert _opencode_runtime_config(SandboxctlConfig(config_dir=tmp_path)) == {}


def test_runtime_config_limits_providers(tmp_path: Path) -> None:
    """Provider allow/deny lists survive; model overrides are retired (#203 item 3)."""
    config = SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(
            enabled_providers=["vertex", "openai-work"],
            disabled_providers=["github-copilot"],
        ),
    )

    assert _opencode_runtime_config(config) == {
        "enabled_providers": ["vertex", "openai-work"],
        "disabled_providers": ["github-copilot"],
    }


def test_runtime_config_no_model_overrides(tmp_path: Path) -> None:
    """Retired model/build/plan overrides never reach the patch (#203 item 3).

    Stale config.toml entries are ignored (extra="ignore"), and the patch
    must not carry a `model` key or `agent` build/plan model entries.
    """
    (tmp_path / "config.toml").write_text(
        '[opencode]\nmodel = "vertex/claude-sonnet"\n'
        'build_model = "openai-work/gpt-5.6"\nplan_model = "vertex/claude-opus"\n'
    )
    config = load_config(config_dir=tmp_path)
    patch_obj = _opencode_runtime_config(config)
    assert patch_obj == {}


def test_profile_runtime_config_overrides_host_settings(tmp_path: Path) -> None:
    config = SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(disabled_providers=["github-copilot"]),
    )
    profile = Profile(
        name="test",
        opencode=OpencodeProfileConfig(
            enabled_providers=["openai"],
            config={"model": "openai/gpt-5.6", "agent": {"build": {"model": "openai/gpt-5.6"}}},
        ),
    )

    # Provider filters are composed; the [opencode.config] fragment (model
    # overrides) is merged later by _refresh_opencode_configuration — see
    # test_profile_opencode_config_merges_into_patch in tests/test_create.py.
    assert _opencode_runtime_config(config, profile) == {
        "enabled_providers": ["openai"],
        "disabled_providers": ["github-copilot"],
    }


def test_profile_provider_settings_cannot_weaken_host_restrictions(tmp_path: Path) -> None:
    config = SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(enabled_providers=["vertex"], disabled_providers=["github-copilot"]),
    )
    profile = Profile(
        name="test",
        opencode=OpencodeProfileConfig(enabled_providers=["vertex", "openai"], disabled_providers=["openai"]),
    )

    assert _opencode_runtime_config(config, profile) == {
        "enabled_providers": ["vertex"],
        "disabled_providers": ["github-copilot", "openai"],
    }


def test_disjoint_profile_provider_allowlist_is_rejected(tmp_path: Path) -> None:
    config = SandboxctlConfig(config_dir=tmp_path, opencode=OpencodeConfig(enabled_providers=["vertex"]))
    profile = Profile(name="test", opencode=OpencodeProfileConfig(enabled_providers=["openai"]))

    with pytest.raises(ValueError, match="no providers permitted"):
        _opencode_runtime_config(config, profile)


def test_runtime_config_ignores_partial_mock_attributes() -> None:
    """Existing callers may provide a partial config mock while testing setup."""
    config = MagicMock()
    config.opencode.openai_accounts = []

    assert _opencode_runtime_config(config) == {}


def test_go_auth_uses_opencode_runtime_auth_override() -> None:
    ok = MagicMock(exit_code=0, stdout="OpenCode authentication: configured\n", stderr="")
    absent = MagicMock(exit_code=1, stdout="", stderr="")

    def _exec(name: str, script: str, **kwargs: object) -> MagicMock:
        # Missing registry, and no existing auth file.
        if ".sandboxctl-managed-auth" in script and "cat " in script:
            return MagicMock(exit_code=0, stdout="__SCTL_AUTH_REGISTRY_MISSING__\n", stderr="")
        if "opencode/auth.json" in script and "cat " in script:
            return absent
        return ok

    with patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_exec) as sandbox_exec:
        _inject_opencode_auth_content("test", {"opencode-go": {"type": "api", "key": "secret"}})

    script = sandbox_exec.call_args.args[1]
    payloads = [
        json.loads(base64.b64decode(blob))
        for blob in re.findall(r"printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d >", script)
        if base64.b64decode(blob).lstrip().startswith(b"{")
    ]
    assert payloads == [{"opencode-go": {"type": "api", "key": "secret"}}]
    # opencode reads credentials from auth.json, not an env var.
    assert "/sandbox/.local/share/opencode/auth.json" in script
    assert "chmod 600" in script
