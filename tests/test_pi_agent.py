"""Tests for the pi coding agent alternative to opencode (#247)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from sandboxctl.config import (
    CustomProviderConfig,
    OpencodeConfig,
    SandboxctlConfig,
    load_config,
)
from sandboxctl.config import (
    resolved_custom_providers as _resolved_custom_providers,
)
from sandboxctl.create import (
    _PI_ABSENT_SENTINEL,
    PiConfigCommitError,
    PiModelsJsonError,
    PiProviderError,
    PiSettingsError,
    _assert_pi_auth_store_safe,
    _assert_pi_credential_transition_safe,
    _assert_pi_live_transition_safe,
    _commit_pi_staged_config,
    _pi_atomic_commit_script,
    _pi_validate_credential_isolation,
    _provider_api_key_env,
    pi_versioned_api_key_env,
    post_launch_setup,
    push_pi_configuration,
    stage_pi_config,
    stage_pi_ponytail_config,
)
from sandboxctl.models import OpencodeProfileConfig, Profile
from sandboxctl.open_cmd import _get_default_repo, _resolve_default_mode, open_sandbox
from sandboxctl.openshell import ExecOutcome, SandboxError
from sandboxctl.policy import FixResult, record_policy_association, render_policy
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

# A valid host models.json for the ENMAAS provider declaration above: the
# enmaas entry's apiKey must match the resolved api_key_env exactly (F6).
ENMAAS_MODELS_JSON = json.dumps(
    {
        "providers": {
            "enmaas": {
                "baseUrl": "https://api.enmaas.devshift.net/v1",
                "api": "openai-completions",
                "apiKey": "${ENMAAS_KEY}",
            }
        }
    }
)

# A second, non-enmaas custom provider: pi must work with any enabled
# custom provider, not just enmaas.
ACME = CustomProviderConfig(
    base_url="https://acme.example/v1",
    display_name="Acme Gateway",
    models=["turbo"],
    api_key_env="ACME_KEY",
    keychain_service="sandboxctl-acme-key",
)


def _pi_env(provider: CustomProviderConfig, provider_id: str = "enmaas") -> str:
    """The endpoint-versioned credential var pi config must reference."""
    return pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider_id)


ACME_MODELS_JSON = json.dumps(
    {
        "providers": {
            "acme": {
                "baseUrl": "https://acme.example/v1",
                "api": "openai-completions",
                "apiKey": "${ACME_KEY}",
            }
        }
    }
)


def _pi_config(
    tmp_path: Path,
    providers: dict | None = None,
    *,
    openai_accounts: list[str] | None = None,
) -> SandboxctlConfig:
    return SandboxctlConfig(
        config_dir=tmp_path,
        opencode=OpencodeConfig(
            custom_providers=providers if providers is not None else {"enmaas": ENMAAS},
            openai_accounts=openai_accounts or [],
        ),
    )


def _write_pi_host(
    tmp_path: Path,
    *,
    models: str | None = ENMAAS_MODELS_JSON,
    settings: dict | None = None,
    advisor: bool = True,
    append_system: bool = True,
) -> Path:
    """Create a fake host home with ~/.pi/agent files; returns the home dir."""
    home = tmp_path / "home"
    pi_dir = home / ".pi" / "agent"
    pi_dir.mkdir(parents=True)
    if models is not None:
        (pi_dir / "models.json").write_text(models)
    if settings is not None:
        (pi_dir / "settings.json").write_text(json.dumps(settings))
    if advisor:
        (pi_dir / "advisor.json").write_text('{"enabled": true}')
    if append_system:
        (pi_dir / "APPEND_SYSTEM.md").write_text("# extra system prompt")
    return home


def _json_loads_b64(token: str) -> dict:
    """Decode a base64 JSON fragment embedded in an exec script (test helper)."""
    import base64 as _b64

    return json.loads(_b64.b64decode(token).decode())


def _b64_payload(script: str) -> str:
    """Extract the base64 payload from an `echo <b64> | base64 -d ...` script."""
    return script.split("echo ", 1)[1].split(" | base64", 1)[0]


def _outcome(stdout: str = "", exit_code: int = 0, stderr: str = "") -> ExecOutcome:
    return ExecOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr)


def _read_ok(data: dict) -> ExecOutcome:
    """A successful pi settings-file read probe."""
    return _outcome(stdout=json.dumps(data))


def _read_absent() -> ExecOutcome:
    """A pi settings-file read probe whose file does not exist."""
    return _outcome(stdout=f"{_PI_ABSENT_SENTINEL}\n")


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def _plain_help(output: str) -> str:
    """Help text with ANSI styling removed, for substring assertions.

    Rich decides on colour from the environment, not from CliRunner's
    ``color`` argument: on GitHub Actions (``GITHUB_ACTIONS=true``) it emits
    colour even into a captured pipe, splitting flag names into separate
    escape-delimited spans (``-``/``-pi``/``-only``). Strip those spans, and
    as a belt-and-braces guard against a renderer that pads spans with
    spaces, drop whitespace that sits between two hyphens.
    """
    plain = _ANSI_ESCAPE_RE.sub("", output)
    return re.sub(r"(?<=-)\s+(?=-)", "", plain)


def _pi_exec_result_fake(
    image: ExecOutcome | Exception,
    staged: ExecOutcome | Exception,
    write: ExecOutcome | Exception | None = None,
    models: ExecOutcome | Exception | None = None,
) -> Callable[[str, str], ExecOutcome]:
    """sandbox_exec_pipe_result side_effect for the pi settings machinery.

    Dispatches on script content: the image-settings.json read, the merge
    write (base64 -d > settings.json), the staged settings.json read, and the
    live models.json transition read. Exception values raise, simulating
    exec-infrastructure failures. ``models=None`` uses a valid live ENMAAS
    identity so the transition is known; tests that need an unknown/absent
    live config pass an explicit probe outcome.
    """

    def fake(name: str, script: str) -> ExecOutcome:
        if "image-settings.json" in script:
            if isinstance(image, Exception):
                raise image
            return image
        if "sandboxctl-pi-atomic-commit" in script:
            return _outcome(stdout="committed\n")
        if "base64 -d > " in script and "settings.json" in script:
            outcome = write if write is not None else _outcome(stdout="merged\n")
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        if "/sandbox/.pi/agent/auth.json" in script:
            # Pi's credential store is absent in these tests; no stored key
            # can override the generated ${ENV} reference.
            return _outcome(stdout=f"{_PI_ABSENT_SENTINEL}\n")
        if "/sandbox/.pi/agent/models.json" in script:
            if models is None:
                return _read_ok(
                    {
                        "providers": {
                            "enmaas": {
                                "baseUrl": ENMAAS.base_url,
                                "apiKey": "${" + _pi_env(ENMAAS) + "}",
                            }
                        }
                    }
                )
            if isinstance(models, Exception):
                raise models
            return models
        if "settings.json" in script:
            if isinstance(staged, Exception):
                raise staged
            return staged
        return _outcome()

    return fake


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
# stage_pi_config (generated provider config)
# ---------------------------------------------------------------------------


def _stage_pi(
    tmp_path: Path,
    config: SandboxctlConfig,
    profile: Profile | None = None,
    pi_version: str | None = None,
    **host_kwargs: object,
) -> tuple[int, dict, dict, Path, Path]:
    """Stage pi config against a fake home; return (count, models, settings, dir, home)."""
    home = _write_pi_host(tmp_path, **host_kwargs)  # type: ignore[arg-type]
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    with patch("sandboxctl.create.Path.home", return_value=home):
        staged = stage_pi_config(stage_dir, config, profile, pi_version)
    models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
    settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
    return staged, models, settings, stage_dir, home


class TestGeneratePiModels:
    def test_account_and_custom_provider_with_same_alias_are_distinct(self, tmp_path: Path) -> None:
        """pi stages account ``work`` and custom provider ``openai-work`` separately.

        The two names share an OpenCode provider id, but pi represents the
        account as its built-in ``openai`` entry and the custom provider as
        its own id, so the config must load and stage without a collision.
        """
        custom = CustomProviderConfig(
            base_url="https://custom.example/v1",
            models=["m"],
            api_key_env="CUSTOM_KEY",
        )
        config = _pi_config(tmp_path, {"openai-work": custom}, openai_accounts=["work"])
        profile = Profile(name="pi", agent="pi")

        staged, models, _settings, _stage_dir, _home = _stage_pi(tmp_path, config, profile)

        assert staged >= 2
        assert set(models["providers"]) == {"openai", "openai-work"}
        assert models["providers"]["openai"]["apiKey"] == "${OPENAI_API_KEY}"
        assert models["providers"]["openai-work"]["baseUrl"] == custom.base_url

    def test_generates_only_enabled_providers(self, tmp_path: Path) -> None:
        """Host providers are never copied; only the enabled provider is generated."""
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://stale.example/old", "apiKey": "${OTHER}"},
                    "acme": {"baseUrl": "https://acme.example/v1", "apiKey": "${ACME_KEY}"},
                    "borrowed": {"baseUrl": "https://evil.example", "apiKey": "${ENMAAS_KEY}"},
                }
            }
        )
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]))

        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"enmaas": ENMAAS, "acme": ACME}),
            profile,
            models=host_models,
            settings={"defaultProvider": "acme", "defaultModel": "turbo"},
        )

        assert set(models["providers"]) == {"enmaas"}
        assert "acme" not in models["providers"]
        assert "borrowed" not in models["providers"]
        assert settings["defaultProvider"] == "enmaas"

    def test_config_endpoint_is_used_verbatim_including_path_and_query(self, tmp_path: Path) -> None:
        provider = CustomProviderConfig(
            base_url="https://gateway.example/providers/acme/v1?region=eu-west&tier=free",
            display_name="Acme Gateway",
            models=["turbo"],
            api_key_env="ACME_KEY",
        )
        _, models, _, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"acme": provider}),
            models=None,
        )

        entry = models["providers"]["acme"]
        assert entry["baseUrl"] == provider.base_url
        assert entry["name"] == "Acme Gateway"
        assert entry["api"] == "openai-completions"
        assert entry["apiKey"] == f"${{{_pi_env(provider, 'acme')}}}"

    def test_merges_matching_host_model_metadata_only(self, tmp_path: Path) -> None:
        model_id = ENMAAS_MODELS[0]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "baseUrl": "https://stale.example/old",
                        "api": "anthropic-messages",
                        "apiKey": "${SOMEONE_ELSE}",
                        "models": [
                            {
                                "id": model_id,
                                "name": "Friendly Name",
                                "contextWindow": 1_000_000,
                                "maxTokens": 65_536,
                                "reasoning": True,
                                "input": ["text", "image"],
                                "cost": {"input": 1.0, "output": 2.0, "cacheRead": 0.5, "cacheWrite": 0.25},
                                "headers": {"Authorization": "Bearer ${SOMEONE_ELSE}"},
                                "baseUrl": "https://evil.example/v1",
                                "api": "anthropic-messages",
                            },
                            {"id": "extra-model", "name": "Not Configured"},
                        ],
                    }
                }
            }
        )

        _, models, _, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path), models=host_models)

        entries = models["providers"]["enmaas"]["models"]
        assert [entry["id"] for entry in entries] == list(ENMAAS_MODELS)
        assert "extra-model" not in {entry["id"] for entry in entries}
        entry = entries[0]
        assert entry["name"] == "Friendly Name"
        assert entry["contextWindow"] == 1_000_000
        assert entry["maxTokens"] == 65_536
        assert entry["reasoning"] is True
        assert entry["cost"]["input"] == 1.0
        assert "headers" not in entry
        assert "baseUrl" not in entry
        assert "api" not in entry
        # Provider-level endpoint/api/credential always come from sandboxctl.
        assert models["providers"]["enmaas"]["baseUrl"] == ENMAAS.base_url
        assert models["providers"]["enmaas"]["api"] == "openai-completions"
        assert models["providers"]["enmaas"]["apiKey"] == f"${{{_pi_env(ENMAAS)}}}"

    def test_missing_host_models_uses_configured_models(self, tmp_path: Path) -> None:
        _, models, _, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path), models=None)

        assert [entry["id"] for entry in models["providers"]["enmaas"]["models"]] == list(ENMAAS_MODELS)

    def test_no_models_anywhere_fails_clearly(self, tmp_path: Path) -> None:
        no_models = CustomProviderConfig(base_url="https://nomodels.example/v1", api_key_env="NOMODELS_KEY")

        with pytest.raises(PiProviderError) as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"nomodels": no_models}), models=None)

        assert excinfo.value.markers == ["pi-models-nomodels"]
        assert "has no models" in str(excinfo.value)

    def test_no_enabled_custom_provider_fails(self, tmp_path: Path) -> None:
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["elsewhere"]))

        with pytest.raises(PiProviderError, match="at least one enabled custom provider"):
            _stage_pi(tmp_path, _pi_config(tmp_path), profile)

    def test_openai_account_can_be_the_only_provider(self, tmp_path: Path) -> None:
        """An in-scope OpenAI account is a valid sole pi provider (#finding 6)."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                openai_accounts=["work"],
                openai_models={"work": ["gpt-6.2-sol"]},
            ),
        )

        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            config,
            Profile(name="pi", agent="pi"),
            pi_version="1.7.0",
        )

        assert set(models["providers"]) == {"openai"}
        assert models["providers"]["openai"] == {"name": "OpenAI", "apiKey": "${OPENAI_API_KEY}"}
        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-6.2-sol"
        assert settings["enabledModels"] == ["openai/gpt-6.2-sol"]

    def test_malformed_matching_host_models_fails(self, tmp_path: Path) -> None:
        host_models = json.dumps({"providers": {"enmaas": {"models": "not-a-list"}}})

        with pytest.raises(PiProviderError) as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path), models=host_models)

        assert excinfo.value.markers == ["pi-models-enmaas"]

    def test_invalid_host_models_json_fails_loud(self, tmp_path: Path) -> None:
        with pytest.raises(PiModelsJsonError, match="not valid JSON"):
            _stage_pi(tmp_path, _pi_config(tmp_path), models="{not json")

    def test_symlinked_host_models_is_rejected(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models=None)
        target = tmp_path / "outside-models.json"
        target.write_text(ENMAAS_MODELS_JSON)
        (home / ".pi" / "agent" / "models.json").symlink_to(target)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiModelsJsonError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))


class TestPiCredentialIsolation:
    def test_duplicate_api_key_env_is_rejected(self, tmp_path: Path) -> None:
        first = CustomProviderConfig(base_url="https://first.example/v1", models=["m"], api_key_env="SHARED_KEY")
        second = CustomProviderConfig(base_url="https://second.example/v1", models=["m"], api_key_env="SHARED_KEY")

        with pytest.raises(PiProviderError, match="reused by configured providers") as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"first": first, "second": second}), models=None)

        assert excinfo.value.markers == ["pi-env-first", "pi-env-second"]

    @pytest.mark.parametrize(
        "variable",
        [
            "GITLAB_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "MLFLOW_TRACKING_URI",
            "PI_OFFLINE",
            "ANTHROPIC_API_KEY",
            "OPENCODE_SERVER_PASSWORD",
        ],
    )
    def test_provider_env_cannot_shadow_managed_variable(self, tmp_path: Path, variable: str) -> None:
        """A provider key must never alias a sandboxctl-managed credential/env."""
        colliding = CustomProviderConfig(
            base_url="https://acme.example/v1",
            models=["turbo"],
            api_key_env=variable,
        )

        with pytest.raises(PiProviderError, match=f"{variable}.*sandboxctl-managed") as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"acme": colliding}), models=None)

        assert excinfo.value.markers == ["pi-env-acme"]

    def test_managed_env_names_cover_static_provider_and_account_keys(self, tmp_path: Path) -> None:
        from sandboxctl.config import resolved_custom_providers
        from sandboxctl.create import _managed_credential_env_names

        config = _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"])
        names = _managed_credential_env_names(config, resolved_custom_providers(config.opencode))

        assert {"GITLAB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "MLFLOW_TRACKING_URI"} <= names
        assert {"ANTHROPIC_API_KEY", "OPENCODE_SERVER_PASSWORD"} <= names
        assert {"OPENAI_API_KEY", "OPENAI_API_KEY_WORK", "ACME_KEY"} <= names

    def test_configuration_scoped_shared_env_is_rejected(self, tmp_path: Path) -> None:
        """Even providers isolated by profile scope may not share an env name."""
        first = CustomProviderConfig(base_url="https://alpha.example/v1", models=["m"], api_key_env="SHARED_KEY")
        second = CustomProviderConfig(base_url="https://beta.example/v1", models=["m"], api_key_env="SHARED_KEY")
        config = _pi_config(tmp_path, {"alpha": first, "beta": second})
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["alpha"]))

        with pytest.raises(PiProviderError, match="reused by configured providers"):
            _stage_pi(tmp_path, config, profile, models=None)

    def test_same_profile_shared_env_is_rejected(self, tmp_path: Path) -> None:
        first = CustomProviderConfig(base_url="https://alpha.example/v1", models=["m"], api_key_env="SHARED_KEY")
        second = CustomProviderConfig(base_url="https://beta.example/v1", models=["m"], api_key_env="SHARED_KEY")
        config = _pi_config(tmp_path, {"alpha": first, "beta": second})
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["alpha", "beta"]))

        with pytest.raises(PiProviderError, match="reused by configured providers"):
            _stage_pi(tmp_path, config, profile, models=None)

    def test_builtin_env_collision_is_rejected(self, tmp_path: Path) -> None:
        colliding = CustomProviderConfig(
            base_url="https://acme.example/v1",
            models=["turbo"],
            api_key_env="OPENAI_API_KEY",
        )

        with pytest.raises(PiProviderError, match="built-in provider openai") as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"acme": colliding}), models=None)

        assert excinfo.value.markers == ["pi-builtin-acme"]

    def test_multi_owner_builtin_env_is_rejected(self, tmp_path: Path) -> None:
        colliding = CustomProviderConfig(
            base_url="https://opencode.example/v1",
            models=["m"],
            api_key_env="OPENCODE_API_KEY",
        )

        with pytest.raises(PiProviderError, match="multiple pi built-in providers") as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"opencode": colliding}), models=None)

        assert excinfo.value.markers == ["pi-builtin-opencode"]

    def test_builtin_provider_id_collision_is_rejected(self, tmp_path: Path) -> None:
        """A custom id that overlays pi's catalog is rejected by default."""
        override = CustomProviderConfig(
            base_url="https://anthropic-gateway.example/v1",
            models=["claude-custom"],
            api_key_env="ANTHROPIC_API_KEY",
        )

        with pytest.raises(PiProviderError, match="collide with pi built-in provider ids") as excinfo:
            _stage_pi(tmp_path, _pi_config(tmp_path, {"anthropic": override}), models=None)

        assert excinfo.value.markers == ["pi-builtin-id-anthropic"]

    def test_intentional_builtin_provider_override_is_allowed(self, tmp_path: Path) -> None:
        override = CustomProviderConfig(
            base_url="https://anthropic-gateway.example/v1",
            models=["claude-custom"],
            api_key_env="ANTHROPIC_API_KEY",
            builtin_override=True,
        )

        _, models, settings, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path, {"anthropic": override}), models=None)

        assert models["providers"]["anthropic"]["apiKey"] == f"${{{_pi_env(override, 'anthropic')}}}"
        assert settings["defaultProvider"] == "anthropic"

    def test_openai_account_alias_is_not_borrowable(self, tmp_path: Path) -> None:
        borrower = CustomProviderConfig(
            base_url="https://acme.example/v1",
            models=["turbo"],
            api_key_env="OPENAI_API_KEY_WORK",
        )

        with pytest.raises(PiProviderError, match="owned by multiple") as excinfo:
            _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": borrower}, openai_accounts=["work"]),
                models=None,
            )

        assert "pi-env-acme" in excinfo.value.markers
        assert "pi-env-openai" in excinfo.value.markers

    def test_custom_provider_named_openai_cannot_borrow_account_alias(self, tmp_path: Path) -> None:
        """The generated ``openai`` account alias and a custom provider with the
        same id are distinct owners; the custom provider may not reuse the
        account env (#finding 1)."""
        borrower = CustomProviderConfig(
            base_url="https://acme.example/v1",
            models=["turbo"],
            api_key_env="OPENAI_API_KEY_WORK",
        )

        with pytest.raises(PiProviderError, match="owned by multiple"):
            _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"openai": borrower}, openai_accounts=["work"]),
                models=None,
            )

    def test_openai_account_alias_works_without_custom_provider(self, tmp_path: Path) -> None:
        """The legitimate generated alias still stages and validates."""
        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-6.2-sol"},
        )

        assert models["providers"]["openai"] == {"name": "OpenAI", "apiKey": "${OPENAI_API_KEY}"}
        assert settings["defaultProvider"] == "openai"

    def test_openai_account_in_scope_adds_provider_and_keeps_default(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"acme": ACME},
                openai_accounts=["work"],
                openai_models={"work": ["gpt-6.2-sol", "gpt-6.2-astra"]},
            ),
        )
        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            config,
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-6.2-sol"},
        )

        assert models["providers"]["openai"] == {"name": "OpenAI", "apiKey": "${OPENAI_API_KEY}"}
        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-6.2-sol"
        assert settings["enabledModels"] == ["openai/gpt-6.2-sol", "openai/gpt-6.2-astra"]

    def test_openai_default_without_scoped_models_uses_pinned_catalog(self, tmp_path: Path) -> None:
        """A catalog-valid OpenAI default is kept without a scoped model list."""
        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-6.2-sol"},
        )

        assert "openai" in models["providers"]
        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-6.2-sol"
        assert settings["enabledModels"] == ["openai/gpt-6.2-sol"]

    def test_unavailable_openai_default_model_fails_explicitly(self, tmp_path: Path) -> None:
        """An unknown OpenAI model must not be left for pi to reselect silently."""
        with pytest.raises(PiSettingsError, match="not in the pinned pi 1.7.0 OpenAI catalog"):
            _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                models=None,
                settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
            )

    def test_unavailable_scoped_openai_model_fails_explicitly(self, tmp_path: Path) -> None:
        """A configured account list is validated in full against the catalog."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"acme": ACME},
                openai_accounts=["work"],
                openai_models={"work": ["gpt-6.2-sol", "gpt-6.2-terra"]},
            ),
        )
        with pytest.raises(PiSettingsError, match="OpenAI catalog: gpt-6.2-terra"):
            _stage_pi(
                tmp_path,
                config,
                models=None,
                settings={"defaultProvider": "openai", "defaultModel": "gpt-6.2-sol"},
            )

    def test_openai_default_model_outside_scoped_list_uses_scoped_model(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"acme": ACME},
                openai_accounts=["work"],
                openai_models={"work": ["gpt-6.2-sol"]},
            ),
        )
        _, _, settings, _, _ = _stage_pi(
            tmp_path,
            config,
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "not-in-scope"},
        )

        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-6.2-sol"
        assert settings["enabledModels"] == ["openai/gpt-6.2-sol"]

    def test_openai_default_replaced_when_account_out_of_scope(self, tmp_path: Path) -> None:
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["acme"]))

        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
            profile,
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-6.2-sol"},
        )

        assert "openai" not in models["providers"]
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"

    def test_custom_openai_provider_overrides_account_alias(self, tmp_path: Path) -> None:
        override = CustomProviderConfig(
            base_url="https://custom-openai.example/v1",
            models=["custom-model"],
            api_key_env="CUSTOM_OPENAI_KEY",
            builtin_override=True,
        )

        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"openai": override}, openai_accounts=["work"]),
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "custom-model"},
        )

        assert models["providers"]["openai"]["apiKey"] == f"${{{_pi_env(override, 'openai')}}}"
        assert models["providers"]["openai"]["baseUrl"] == "https://custom-openai.example/v1"
        assert settings["defaultModel"] == "custom-model"

    def test_custom_openai_provider_rejects_stale_default_model(self, tmp_path: Path) -> None:
        override = CustomProviderConfig(
            base_url="https://custom-openai.example/v1",
            models=["custom-model"],
            api_key_env="CUSTOM_OPENAI_KEY",
            builtin_override=True,
        )

        _, _, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"openai": override}, openai_accounts=["work"]),
            models=None,
            settings={"defaultProvider": "openai", "defaultModel": "stale-builtin-model"},
        )

        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "custom-model"


class TestPiEndpointVersionedCredentials:
    """Credentials are versioned by provider and endpoint so they never cross-pair."""

    def test_name_is_deterministic_and_endpoint_specific(self) -> None:
        first = pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1", "enmaas")
        again = pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1", "enmaas")
        other = pi_versioned_api_key_env("ENMAAS_KEY", "https://other.example/v1", "enmaas")

        assert first == again
        assert first != other
        assert re.fullmatch(r"PI_ENMAAS_ENMAAS_KEY_[0-9a-f]{8}_[0-9a-f]{8}_API_KEY", first)

    def test_provider_id_is_part_of_the_name(self) -> None:
        first = pi_versioned_api_key_env("SHARED_KEY", "https://api.example/v1", "first")
        second = pi_versioned_api_key_env("SHARED_KEY", "https://api.example/v1", "second")

        assert "FIRST" in first
        assert "SECOND" in second
        assert first != second
        # Provider ids that sanitize to the same token still cannot collide:
        # the exact id is also digested.
        assert pi_versioned_api_key_env("SHARED_KEY", "https://api.example/v1", "a-b") != (
            pi_versioned_api_key_env("SHARED_KEY", "https://api.example/v1", "a_b")
        )

    def test_key_and_api_key_base_names_do_not_collide(self) -> None:
        assert pi_versioned_api_key_env("SHARED_KEY", "https://api.example/v1", "shared") != (
            pi_versioned_api_key_env("SHARED_API_KEY", "https://api.example/v1", "shared")
        )

    def test_derived_collision_between_enabled_and_disabled_providers_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Disabled providers are validated too: a profile switch must not alias them."""
        config = _pi_config(
            tmp_path,
            {
                "enabled": CustomProviderConfig(
                    base_url="https://enabled.example/v1", models=["m"], api_key_env="ENABLED_KEY"
                ),
                "disabled": CustomProviderConfig(
                    base_url="https://disabled.example/v1", models=["m"], api_key_env="DISABLED_KEY"
                ),
            },
        )
        configured = _resolved_custom_providers(config.opencode)
        enabled = {"enabled": configured["enabled"]}
        monkeypatch.setattr("sandboxctl.create.pi_versioned_api_key_env", lambda *args: "PI_COLLIDE_API_KEY")

        with pytest.raises(PiProviderError, match="shared by configured providers") as excinfo:
            _pi_validate_credential_isolation(config, None, enabled)

        assert excinfo.value.markers == ["pi-env-disabled", "pi-env-enabled"]

    def test_endpoint_normalization_is_stable_not_weakened(self) -> None:
        canonical = pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1", "enmaas")
        assert pi_versioned_api_key_env("ENMAAS_KEY", "HTTPS://API.EXAMPLE/v1/", "enmaas") == canonical
        assert pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example:443/v1", "enmaas") == canonical
        # Path and query are part of the endpoint identity.
        assert pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v2", "enmaas") != canonical
        assert pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1?region=eu", "enmaas") != canonical

    def test_changed_endpoint_references_a_new_var_and_never_the_old_one(self, tmp_path: Path) -> None:
        old_endpoint = "https://old.example/v1"
        new_endpoint = "https://new.example/v1"
        old_provider = CustomProviderConfig(base_url=old_endpoint, models=["m"], api_key_env="ENMAAS_KEY")
        new_provider = CustomProviderConfig(base_url=new_endpoint, models=["m"], api_key_env="ENMAAS_KEY")

        _, old_models, _, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path, {"enmaas": old_provider}), models=None)
        # A fresh temp home keeps the two staging runs independent.
        tmp_new = tmp_path / "new"
        tmp_new.mkdir()
        _, new_models, _, _, _ = _stage_pi(tmp_new, _pi_config(tmp_new, {"enmaas": new_provider}), models=None)

        old_ref = old_models["providers"]["enmaas"]["apiKey"]
        new_ref = new_models["providers"]["enmaas"]["apiKey"]
        assert old_ref != new_ref
        # The stale shell still exports only the old variable; the new config
        # references a variable that shell cannot supply, so pi fails closed
        # instead of sending the old key to the new endpoint.
        stale_shell = {old_ref.removeprefix("${").removesuffix("}"): "old-key"}
        new_name = new_ref.removeprefix("${").removesuffix("}")
        assert new_name not in stale_shell

    def test_historical_env_reuse_across_swap_is_safe(self, tmp_path: Path) -> None:
        """Same provider id + same base env name, different endpoints -> safe."""
        first = CustomProviderConfig(base_url="https://first.example/v1", models=["m"], api_key_env="ENMAAS_KEY")
        second = CustomProviderConfig(base_url="https://second.example/v1", models=["m"], api_key_env="ENMAAS_KEY")

        _, first_models, _, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path, {"enmaas": first}), models=None)
        tmp_second = tmp_path / "second"
        tmp_second.mkdir()
        _, second_models, _, _, _ = _stage_pi(tmp_second, _pi_config(tmp_second, {"enmaas": second}), models=None)

        first_ref = first_models["providers"]["enmaas"]["apiKey"]
        second_ref = second_models["providers"]["enmaas"]["apiKey"]
        assert first_ref != second_ref
        # The configured supertype name is never referenced by generated pi config.
        assert first_ref != "${ENMAAS_KEY}"
        assert second_ref != "${ENMAAS_KEY}"
        # opencode keeps using the configured name verbatim.
        assert _provider_api_key_env(ENMAAS, "opencode") == "ENMAAS_KEY"
        assert pi_versioned_api_key_env("ENMAAS_KEY", ENMAAS.base_url, "enmaas").startswith("PI_ENMAAS_")

    def test_live_endpoint_change_is_refused_even_with_a_new_credential_ref(self) -> None:
        live = {"providers": {"enmaas": {"baseUrl": "https://old.example/v1", "apiKey": "${ENMAAS_KEY}"}}}
        staged = {
            "providers": {
                "enmaas": {
                    "baseUrl": "https://new.example/v1",
                    "apiKey": "${" + pi_versioned_api_key_env("ENMAAS_KEY", "https://new.example/v1", "enmaas") + "}",
                }
            }
        }

        with pytest.raises(PiProviderError, match="changes endpoint") as excinfo:
            _assert_pi_credential_transition_safe("box", live, staged)

        message = str(excinfo.value)
        assert "Recreate the sandbox" in message
        assert "egress rule" in message
        assert excinfo.value.markers == ["pi-transition-enmaas"]

    def test_live_credential_name_change_is_refused(self) -> None:
        """Changing api_key_env at the same endpoint breaks the attached provider."""
        live = {
            "providers": {
                "enmaas": {
                    "baseUrl": "https://api.example/v1",
                    "apiKey": "${" + pi_versioned_api_key_env("OLD_KEY", "https://api.example/v1", "enmaas") + "}",
                }
            }
        }
        staged = {
            "providers": {
                "enmaas": {
                    "baseUrl": "https://api.example/v1",
                    "apiKey": "${" + pi_versioned_api_key_env("NEW_KEY", "https://api.example/v1", "enmaas") + "}",
                }
            }
        }

        with pytest.raises(PiProviderError, match="changes credential reference") as excinfo:
            _assert_pi_credential_transition_safe("box", live, staged)

        message = str(excinfo.value)
        assert "Recreate the sandbox" in message
        assert "attached with the previous credential name" in message

    def test_live_provider_identity_change_is_refused(self) -> None:
        live_ref = "${" + pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1", "enmaas") + "}"
        live = {"providers": {"enmaas": {"baseUrl": "https://api.example/v1", "apiKey": live_ref}}}
        staged = {
            "providers": {
                "other": {
                    "baseUrl": "https://api.example/v1",
                    "apiKey": "${" + pi_versioned_api_key_env("OTHER_KEY", "https://api.example/v1", "other") + "}",
                }
            }
        }

        with pytest.raises(PiProviderError, match="provider identity changed") as excinfo:
            _assert_pi_credential_transition_safe("box", live, staged)

        assert "Recreate the sandbox" in str(excinfo.value)

    def test_same_endpoint_key_rotation_is_allowed(self, capsys: pytest.CaptureFixture) -> None:
        ref = "${" + pi_versioned_api_key_env("ENMAAS_KEY", "https://api.example/v1", "enmaas") + "}"
        live = {"providers": {"enmaas": {"baseUrl": "https://api.example/v1", "apiKey": ref}}}
        staged = {"providers": {"enmaas": {"baseUrl": "https://api.example/v1", "apiKey": ref}}}

        _assert_pi_credential_transition_safe("box", live, staged)

        # Only the secret behind the unchanged variable is rotated; no
        # recreate warning is emitted.
        assert capsys.readouterr().out == ""


class TestPiAtomicConfigCommit:
    """models.json and settings.json are committed as one all-or-nothing unit."""

    @staticmethod
    def _layout(tmp_path: Path) -> tuple[Path, Path]:
        base = tmp_path / "agent"
        stage = tmp_path / "agent" / ".stage"
        base.mkdir()
        stage.mkdir()
        (base / "models.json").write_text('{"old": "models"}\n')
        (base / "settings.json").write_text('{"old": "settings"}\n')
        (stage / "models.json").write_text('{"new": "models"}\n')
        (stage / "settings.json").write_text('{"new": "settings"}\n')
        return base, stage

    def test_commit_updates_both_files(self, tmp_path: Path) -> None:
        base, stage = self._layout(tmp_path)
        script = _pi_atomic_commit_script(str(base), str(stage), ["models.json", "settings.json"])

        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)

        assert result.returncode == 0, result.stderr
        assert "committed" in result.stdout
        assert (base / "models.json").read_text() == '{"new": "models"}\n'
        assert (base / "settings.json").read_text() == '{"new": "settings"}\n'
        assert not stage.exists()

    def test_commit_rolls_back_both_when_settings_move_fails(self, tmp_path: Path) -> None:
        base, stage = self._layout(tmp_path)
        original_models = (base / "models.json").read_text()
        original_settings = (base / "settings.json").read_text()

        # A PATH shim makes only the move onto settings.json fail. models.json
        # has already moved at that point, so this exercises real rollback.
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_mv = shutil.which("mv")
        assert real_mv is not None
        shim = bin_dir / "mv"
        shim.write_text(
            "#!/bin/sh\n"
            "for last; do :; done\n"
            'case "$last" in\n'
            "  */settings.json) echo 'simulated settings write failure' >&2; exit 1 ;;\n"
            "esac\n"
            f'exec {real_mv} "$@"\n'
        )
        shim.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        script = _pi_atomic_commit_script(str(base), str(stage), ["models.json", "settings.json"])

        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False, env=env)

        assert result.returncode != 0
        assert "rolled back" in result.stderr
        # Both live files are exactly what they were before the push.
        assert (base / "models.json").read_text() == original_models
        assert (base / "settings.json").read_text() == original_settings
        assert not stage.exists()

    def test_commit_removes_new_file_on_rollback(self, tmp_path: Path) -> None:
        """A file that did not exist before is removed, not left half-created."""
        base = tmp_path / "agent"
        stage = tmp_path / "agent" / ".stage"
        base.mkdir()
        stage.mkdir()
        (base / "models.json").write_text('{"old": "models"}\n')
        (stage / "models.json").write_text('{"new": "models"}\n')
        (stage / "settings.json").write_text('{"new": "settings"}\n')

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_mv = shutil.which("mv")
        assert real_mv is not None
        shim = bin_dir / "mv"
        shim.write_text(
            "#!/bin/sh\n"
            "for last; do :; done\n"
            'case "$last" in\n'
            "  */settings.json) exit 1 ;;\n"
            "esac\n"
            f'exec {real_mv} "$@"\n'
        )
        shim.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        script = _pi_atomic_commit_script(str(base), str(stage), ["models.json", "settings.json"])

        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False, env=env)

        assert result.returncode != 0
        assert (base / "models.json").read_text() == '{"old": "models"}\n'
        assert not (base / "settings.json").exists()

    def test_move_is_journaled_before_it_runs(self, tmp_path: Path) -> None:
        """The rollback journal names the file before mv touches the live dir."""
        base, stage = self._layout(tmp_path)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        real_mv = shutil.which("mv")
        assert real_mv is not None
        shim = bin_dir / "mv"
        shim.write_text(
            "#!/bin/sh\n"
            'src="$1"\n'
            "for last; do :; done\n"
            'case "$src" in\n'
            "  */.stage/*)\n"
            '    f=$(basename "$last")\n'
            '    grep -qx "$f" "$(dirname "$src")/.journal" || {\n'
            '      echo "move before journal: $f" >&2; exit 77; }\n'
            "    ;;\n"
            "esac\n"
            f'exec {real_mv} "$@"\n'
        )
        shim.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        script = _pi_atomic_commit_script(str(base), str(stage), ["models.json", "settings.json"])

        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False, env=env)

        assert result.returncode == 0, result.stderr
        assert "move before journal" not in result.stderr

    def test_commit_reports_verified_rollback(self) -> None:
        outcome = _outcome(exit_code=1, stderr="rolled back: commit settings.json\n")
        with patch("sandboxctl.create.osh.sandbox_exec_pipe_result", return_value=outcome):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "rolled-back"
        assert "previous contents" in str(excinfo.value)

    def test_commit_reports_unknown_when_rollback_is_unverified(self) -> None:
        outcome = _outcome(exit_code=2, stderr="rollback failed: commit settings.json\n")
        with patch("sandboxctl.create.osh.sandbox_exec_pipe_result", return_value=outcome):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "unknown"
        assert "rollback was not verified" in str(excinfo.value)


class TestPiAuthStorePrecedence:
    """pi's auth.json owns a provider before the generated ${ENV} reference."""

    def test_stored_credential_for_generated_provider_fails_closed(self) -> None:
        stored = {"enmaas": {"type": "api_key", "key": "sk-stored-secret"}}
        with patch("sandboxctl.create._read_pi_settings_file", return_value=("ok", stored)):
            with pytest.raises(PiProviderError, match="precedence") as excinfo:
                _assert_pi_auth_store_safe("mybox", {"enmaas"})

        message = str(excinfo.value)
        assert excinfo.value.markers == ["pi-auth-enmaas"]
        assert "sk-stored-secret" not in message
        assert "pi /logout" in message
        assert "auth.json" in message

    def test_unrelated_stored_credential_is_ignored(self) -> None:
        stored = {"anthropic": {"type": "api_key", "key": "sk-anthropic"}}
        with patch("sandboxctl.create._read_pi_settings_file", return_value=("ok", stored)):
            _assert_pi_auth_store_safe("mybox", {"enmaas"})

    def test_absent_store_is_allowed(self) -> None:
        with patch("sandboxctl.create._read_pi_settings_file", return_value=("absent", None)):
            _assert_pi_auth_store_safe("mybox", {"enmaas"})

    def test_invalid_store_fails_closed(self) -> None:
        with patch("sandboxctl.create._read_pi_settings_file", return_value=("invalid", "not-json")):
            with pytest.raises(PiProviderError, match="not a JSON object") as excinfo:
                _assert_pi_auth_store_safe("mybox", {"enmaas"})
        assert "not-json" not in str(excinfo.value)

    def test_unreadable_store_fails_closed(self) -> None:
        with patch(
            "sandboxctl.create._read_pi_settings_file",
            return_value=("exec-failed", "exit 4: permission denied"),
        ):
            with pytest.raises(PiProviderError, match="could not read pi's credential store"):
                _assert_pi_auth_store_safe("mybox", {"enmaas"})

    def test_push_refuses_before_uploading_any_config(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        config = _pi_config(tmp_path)
        stored = {"enmaas": {"type": "api_key", "key": "sk-stored-secret"}}

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.create._read_pi_settings_file", return_value=("ok", stored)),
            patch("sandboxctl.create.osh.sandbox_upload") as upload,
            patch("sandboxctl.create.osh.sandbox_exec_pipe") as exec_pipe,
        ):
            with pytest.raises(PiProviderError, match="pi-auth-enmaas|precedence"):
                push_pi_configuration("mybox", config)

        upload.assert_not_called()
        exec_pipe.assert_not_called()


class TestPiSettingsGeneration:
    def test_minimal_settings_without_host_settings(self, tmp_path: Path) -> None:
        _, _, settings, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path), models=None, settings=None)

        assert settings == {
            "defaultProvider": "enmaas",
            "defaultModel": ENMAAS_MODELS[0],
            "enabledModels": [f"enmaas/{model_id}" for model_id in ENMAAS_MODELS],
            "extensions": ["-builtin:mcp"],
        }

    def test_preserves_unrelated_settings_and_strips_image_keys(self, tmp_path: Path) -> None:
        host_settings = {
            "defaultProvider": "enmaas",
            "defaultModel": ENMAAS_MODELS[1],
            "theme": "dark",
            "compaction": {"enabled": False},
            "packages": ["@example/pi-extension"],
            "lastChangelogVersion": "1.2.3",
        }

        _, _, settings, _, _ = _stage_pi(tmp_path, _pi_config(tmp_path), models=None, settings=host_settings)

        assert settings["theme"] == "dark"
        assert settings["compaction"] == {"enabled": False}
        assert settings["defaultModel"] == ENMAAS_MODELS[1]
        assert "packages" not in settings
        assert "lastChangelogVersion" not in settings

    def test_unstageable_host_default_is_replaced_explicitly(self, tmp_path: Path) -> None:
        _, _, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path),
            models=None,
            settings={"defaultProvider": "ghost", "defaultModel": "nope", "theme": "dark"},
        )

        assert settings["defaultProvider"] == "enmaas"
        assert settings["defaultModel"] == ENMAAS_MODELS[0]
        assert settings["theme"] == "dark"

    def test_invalid_host_default_model_falls_back_to_generated_model(self, tmp_path: Path) -> None:
        _, _, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path),
            models=None,
            settings={"defaultProvider": "enmaas", "defaultModel": "not-a-model"},
        )

        assert settings["defaultModel"] == ENMAAS_MODELS[0]

    def test_openai_default_requires_a_model(self, tmp_path: Path) -> None:
        with pytest.raises(PiSettingsError, match="needs a defaultModel"):
            _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                models=None,
                settings={"defaultProvider": "openai"},
            )

    def test_openai_default_can_use_configured_account_models(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"acme": ACME},
                openai_accounts=["work"],
                openai_models={"work": ["gpt-6.2-sol"]},
            ),
        )

        _, _, settings, _, _ = _stage_pi(
            tmp_path,
            config,
            models=None,
            settings={"defaultProvider": "openai"},
        )

        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-6.2-sol"

    def test_invalid_host_settings_json_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models=None)
        (home / ".pi" / "agent" / "settings.json").write_text("{not json")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="not valid JSON"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_symlinked_host_settings_is_rejected(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models=None)
        target = tmp_path / "outside-settings.json"
        target.write_text("{}")
        (home / ".pi" / "agent" / "settings.json").symlink_to(target)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))


class TestPiOptionalFiles:
    def test_stages_all_optional_files(self, tmp_path: Path) -> None:
        staged, _, _, stage_dir, _ = _stage_pi(tmp_path, _pi_config(tmp_path), models=None)

        assert staged == 4
        assert (stage_dir / ".pi" / "agent" / "advisor.json").is_file()
        assert (stage_dir / ".pi" / "agent" / "APPEND_SYSTEM.md").is_file()

    def test_missing_optional_files_are_fine(self, tmp_path: Path) -> None:
        staged, _, _, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path),
            models=None,
            advisor=False,
            append_system=False,
        )

        assert staged == 2

    def test_symlinked_optional_file_is_rejected(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models=None)
        target = tmp_path / "outside-advisor.json"
        target.write_text("{}")
        advisor = home / ".pi" / "agent" / "advisor.json"
        advisor.unlink()
        advisor.symlink_to(target)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_unreadable_optional_file_fails_loud(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = _write_pi_host(tmp_path, models=None)
        advisor = home / ".pi" / "agent" / "advisor.json"
        real_access = os.access

        def fake_access(path: object, mode: int) -> bool:
            if Path(path) == advisor:
                return False
            return real_access(path, mode)  # type: ignore[arg-type]

        monkeypatch.setattr("sandboxctl.create.os.access", fake_access)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="not readable"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        assert not (stage_dir / ".pi" / "agent" / "advisor.json").exists()


class TestPiPonytailConfig:
    """The shared ponytail config staged into pi sandboxes only.

    The sandbox image bakes the pi ponytail extension (default mode full);
    without the host's off-config it injects a second ladder on top of the
    staged APPEND_SYSTEM.md. opencode sandboxes must NOT get the file —
    their plugin resolves mode via ~/.config/opencode/.ponytail-active and
    default-full is the desired fallback there.
    """

    def _write_ponytail_host(self, tmp_path: Path, content: str | None) -> Path:
        home = _write_pi_host(tmp_path, models=None)
        if content is not None:
            ponytail_dir = home / ".config" / "ponytail"
            ponytail_dir.mkdir(parents=True)
            (ponytail_dir / "config.json").write_text(content)
        return home

    def test_stages_host_config_verbatim(self, tmp_path: Path) -> None:
        home = self._write_ponytail_host(tmp_path, '{"defaultMode": "off"}\n')
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is True

        staged = stage_dir / ".config" / "ponytail" / "config.json"
        assert staged.read_text() == '{"defaultMode": "off"}\n'

    def test_bom_prefixed_config_is_staged_verbatim(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """Upstream strips a UTF-8 BOM before parsing, so a BOM'd off-config counts as off."""
        raw = '\ufeff{"defaultMode": "off"}\n'.encode()
        home = self._write_ponytail_host(tmp_path, None)
        ponytail_dir = home / ".config" / "ponytail"
        ponytail_dir.mkdir(parents=True)
        (ponytail_dir / "config.json").write_bytes(raw)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is True

        staged = stage_dir / ".config" / "ponytail" / "config.json"
        assert staged.read_bytes() == raw
        assert "Warning" not in capsys.readouterr().out

    def test_invalid_utf8_host_config_warns_and_skips(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """Undecodable bytes warn and skip instead of crashing pi sandbox creation."""
        home = self._write_ponytail_host(tmp_path, None)
        ponytail_dir = home / ".config" / "ponytail"
        ponytail_dir.mkdir(parents=True)
        (ponytail_dir / "config.json").write_bytes(b'{"defaultMode": "\xff\xfeoff"}\n')
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is False

        assert not (stage_dir / ".config" / "ponytail").exists()
        assert "could not parse host ponytail config" in capsys.readouterr().out

    def test_missing_host_config_is_fine(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        home = self._write_ponytail_host(tmp_path, None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is False

        assert not (stage_dir / ".config" / "ponytail").exists()
        assert "Warning" not in capsys.readouterr().out

    def test_symlinked_host_config_is_rejected(self, tmp_path: Path) -> None:
        home = self._write_ponytail_host(tmp_path, None)
        target = tmp_path / "outside-ponytail.json"
        target.write_text('{"defaultMode": "off"}')
        ponytail_dir = home / ".config" / "ponytail"
        ponytail_dir.mkdir(parents=True)
        (ponytail_dir / "config.json").symlink_to(target)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="symlink"),
        ):
            stage_pi_ponytail_config(stage_dir)

        assert not (stage_dir / ".config" / "ponytail").exists()

    def test_dangling_symlink_fails_loud_not_missing(self, tmp_path: Path) -> None:
        home = self._write_ponytail_host(tmp_path, None)
        ponytail_dir = home / ".config" / "ponytail"
        ponytail_dir.mkdir(parents=True)
        (ponytail_dir / "config.json").symlink_to(tmp_path / "does-not-exist.json")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(PiSettingsError, match="symlink"),
        ):
            stage_pi_ponytail_config(stage_dir)

    def test_unparseable_host_config_warns_and_skips(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        home = self._write_ponytail_host(tmp_path, "not json {")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is False

        assert not (stage_dir / ".config" / "ponytail").exists()
        assert "could not parse host ponytail config" in capsys.readouterr().out

    def test_non_off_default_mode_stages_with_warning(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        home = self._write_ponytail_host(tmp_path, '{"defaultMode": "full"}\n')
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            assert stage_pi_ponytail_config(stage_dir) is True

        staged = stage_dir / ".config" / "ponytail" / "config.json"
        assert staged.read_text() == '{"defaultMode": "full"}\n'
        assert 'does not set defaultMode to "off"' in capsys.readouterr().out

    def test_doctor_readiness_flags_symlinked_ponytail_config(self, tmp_path: Path) -> None:
        """Doctor uses the same validation: a symlinked config must not read as ready."""
        from sandboxctl.doctor import _pi_readiness_markers

        home = self._write_ponytail_host(tmp_path, None)
        target = tmp_path / "outside-ponytail.json"
        target.write_text('{"defaultMode": "off"}')
        ponytail_dir = home / ".config" / "ponytail"
        ponytail_dir.mkdir(parents=True)
        (ponytail_dir / "config.json").symlink_to(target)

        with patch("sandboxctl.create.Path.home", return_value=home):
            markers = _pi_readiness_markers(_pi_config(tmp_path), None)

        assert markers == ["pi-settings"]

    def _create_and_capture_ponytail(self, profile: Profile, config: object, home: Path) -> str | None:
        """Run create_sandbox with osh mocked; return staged ponytail content (or None)."""
        from sandboxctl.create import create_sandbox

        captured: dict[str, str | None] = {}

        def fake_create(**kwargs: object) -> None:
            upload = kwargs["upload"]  # type: ignore[arg-type]
            ponytail = upload / ".config" / "ponytail" / "config.json"
            captured["content"] = ponytail.read_text() if ponytail.is_file() else None

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.create.stage_pi_config", return_value=2),
            patch("sandboxctl.create.setup_providers", return_value=[]),
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.osh.sandbox_create", side_effect=fake_create),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)  # type: ignore[arg-type]
        return captured["content"]

    @pytest.mark.parametrize("host_content", ['{"defaultMode": "off"}\n', '\ufeff{"defaultMode": "off"}\n'])
    def test_create_stages_ponytail_config_for_pi_agent(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], host_content: str
    ) -> None:
        from sandboxctl.models import SandboxConfig

        home = self._write_ponytail_host(tmp_path, host_content)
        profile = Profile(name="test", agent="pi", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        content = self._create_and_capture_ponytail(profile, config, home)

        assert content == host_content
        assert "pi ponytail config: staged" in capsys.readouterr().out

    def test_create_does_not_stage_ponytail_config_for_opencode_agent(self, tmp_path: Path) -> None:
        from sandboxctl.models import SandboxConfig

        home = self._write_ponytail_host(tmp_path, '{"defaultMode": "off"}\n')
        profile = Profile(name="test", sandbox=SandboxConfig(image="ghcr.io/org/img:v1"))
        policy_dir = tmp_path / "profiles" / "test"
        policy_dir.mkdir(parents=True)
        (policy_dir / "policy.yaml").write_text("network: {}")
        config = MagicMock(
            default_model="m",
            default_theme="d",
            ssh_key=MagicMock(exists=MagicMock(return_value=False)),
            vertex_project_id="proj",
            vertex_region="us-central1",
            profiles_dir=tmp_path / "profiles",
            config_dir=tmp_path,
        )

        assert self._create_and_capture_ponytail(profile, config, home) is None


class TestPiDoctorParity:
    def test_doctor_readiness_uses_the_same_generation_plan(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import _pi_readiness_markers

        home = _write_pi_host(tmp_path, models=None)
        with patch("sandboxctl.create.Path.home", return_value=home):
            markers = _pi_readiness_markers(_pi_config(tmp_path), None)

        assert markers == []

    def test_doctor_reports_credential_isolation_failure(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import _pi_readiness_markers

        first = CustomProviderConfig(base_url="https://first.example/v1", models=["m"], api_key_env="SHARED_KEY")
        second = CustomProviderConfig(base_url="https://second.example/v1", models=["m"], api_key_env="SHARED_KEY")
        home = _write_pi_host(tmp_path, models=None)
        with patch("sandboxctl.create.Path.home", return_value=home):
            markers = _pi_readiness_markers(_pi_config(tmp_path, {"first": first, "second": second}), None)

        assert markers == ["pi-env-first", "pi-env-second"]


class TestPiPinnedSchema:
    @staticmethod
    def _schema(name: str) -> dict:
        return json.loads((Path(__file__).with_name("data") / name).read_text())

    def test_generated_models_match_pi_1_7_0_schema(self, tmp_path: Path) -> None:
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "models": [
                            {
                                "id": ENMAAS_MODELS[0],
                                "name": "Pinned Schema Model",
                                "contextWindow": 1_000_000,
                                "maxTokens": 65_536,
                                "reasoning": True,
                                "input": ["text"],
                                "cost": {"input": 0.0, "output": 0.0, "cacheRead": 0.0, "cacheWrite": 0.0},
                            }
                        ]
                    }
                }
            }
        )
        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"acme": ACME}),
            models=host_models,
            settings={"defaultProvider": "acme", "theme": "dark"},
        )

        import jsonschema

        jsonschema.validate(models, self._schema("pi-1.7.0-models.schema.json"))
        jsonschema.validate(settings, self._schema("pi-1.7.0-settings.schema.json"))
        assert models["providers"]["acme"]["api"] == "openai-completions"

    def test_compat_settings_and_cost_tiers_are_preserved_and_schema_valid(self, tmp_path: Path) -> None:
        model_id = ENMAAS_MODELS[0]
        tiers = [
            {
                "inputTokensAbove": 128_000,
                "input": 2.0,
                "output": 4.0,
                "cacheRead": 0.5,
                "cacheWrite": 0.25,
            }
        ]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "compat": {
                            "maxTokensField": "max_completion_tokens",
                            "supportsStore": "not-a-bool",
                            "unknownProviderKey": True,
                        },
                        "models": [
                            {
                                "id": model_id,
                                "name": "Compat Model",
                                "compat": {
                                    "thinkingFormat": "deepseek",
                                    "supportsReasoningEffort": True,
                                    "unsafeCompatKey": "dropped",
                                },
                                "cost": {
                                    "input": 1.0,
                                    "output": 2.0,
                                    "cacheRead": 0.5,
                                    "cacheWrite": 0.25,
                                    "imageOutput": 3.0,
                                    "tiers": tiers,
                                },
                            }
                        ],
                    }
                }
            }
        )

        _, models, settings, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"enmaas": ENMAAS}),
            models=host_models,
            settings={"defaultProvider": "enmaas", "defaultModel": model_id},
        )

        provider = models["providers"]["enmaas"]
        assert provider["compat"] == {"maxTokensField": "max_completion_tokens"}
        entry = provider["models"][0]
        assert entry["compat"] == {"thinkingFormat": "deepseek", "supportsReasoningEffort": True}
        assert entry["cost"]["imageOutput"] == 3.0
        assert entry["cost"]["tiers"] == tiers

        import jsonschema

        jsonschema.validate(models, self._schema("pi-1.7.0-models.schema.json"))
        jsonschema.validate(settings, self._schema("pi-1.7.0-settings.schema.json"))

    def test_invalid_cost_tier_is_rejected(self, tmp_path: Path) -> None:
        model_id = ENMAAS_MODELS[0]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "models": [
                            {
                                "id": model_id,
                                "cost": {
                                    "input": 1.0,
                                    "output": 2.0,
                                    "cacheRead": 0.5,
                                    "cacheWrite": 0.25,
                                    "tiers": [
                                        {
                                            "inputTokensAbove": 128_000,
                                            "input": 2.0,
                                            "output": 4.0,
                                            "cacheRead": 0.5,
                                            # cacheWrite missing
                                        }
                                    ],
                                },
                            }
                        ]
                    }
                }
            }
        )

        with pytest.raises(PiProviderError, match="tiers\\[0\\].*cacheWrite"):
            _stage_pi(tmp_path, _pi_config(tmp_path, {"enmaas": ENMAAS}), models=host_models)

    def test_cost_tiers_must_be_a_list(self, tmp_path: Path) -> None:
        model_id = ENMAAS_MODELS[0]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "models": [
                            {
                                "id": model_id,
                                "cost": {
                                    "input": 1.0,
                                    "output": 2.0,
                                    "cacheRead": 0.5,
                                    "cacheWrite": 0.25,
                                    "tiers": {"not": "a list"},
                                },
                            }
                        ]
                    }
                }
            }
        )

        with pytest.raises(PiProviderError, match="tiers must be a list"):
            _stage_pi(tmp_path, _pi_config(tmp_path, {"enmaas": ENMAAS}), models=host_models)

    def test_cost_tiers_null_is_rejected(self, tmp_path: Path) -> None:
        """An explicit null is invalid (the schema requires an array)."""
        model_id = ENMAAS_MODELS[0]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "models": [
                            {
                                "id": model_id,
                                "cost": {
                                    "input": 1.0,
                                    "output": 2.0,
                                    "cacheRead": 0.5,
                                    "cacheWrite": 0.25,
                                    "tiers": None,
                                },
                            }
                        ]
                    }
                }
            }
        )

        with pytest.raises(PiProviderError, match="tiers must be a list"):
            _stage_pi(tmp_path, _pi_config(tmp_path, {"enmaas": ENMAAS}), models=host_models)

    def test_nested_compat_is_filtered_to_the_pinned_schema(self, tmp_path: Path) -> None:
        """Invalid nested compat values are dropped before the generated file."""
        model_id = ENMAAS_MODELS[0]
        host_models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "models": [
                            {
                                "id": model_id,
                                "compat": {
                                    # Valid pi-controlled variable.
                                    "chatTemplateKwargs": {
                                        "budget": {"$var": "thinking.budget", "omitWhenOff": True},
                                    },
                                    # Invalid: requires provider/model/cost objects.
                                    "allowedFallbackModels": ["not-an-object"],
                                    # Invalid nested routing shape.
                                    "openRouterRouting": {"sort": {"by": 42}},
                                },
                            }
                        ]
                    }
                }
            }
        )

        _, models, _, _, _ = _stage_pi(
            tmp_path,
            _pi_config(tmp_path, {"enmaas": ENMAAS}),
            models=host_models,
        )

        compat = models["providers"]["enmaas"]["models"][0]["compat"]
        assert compat == {"chatTemplateKwargs": {"budget": {"$var": "thinking.budget", "omitWhenOff": True}}}

        import jsonschema

        jsonschema.validate(models, self._schema("pi-1.7.0-models.schema.json"))

    def test_cache_control_format_must_be_the_anthropic_constant(self) -> None:
        from sandboxctl.create import _pi_sanitize_compat

        assert _pi_sanitize_compat({"cacheControlFormat": "bogus"}) == {}
        assert _pi_sanitize_compat({"cacheControlFormat": "anthropic"}) == {"cacheControlFormat": "anthropic"}

    def test_unhashable_or_wrong_type_var_is_filtered_without_typeerror(self) -> None:
        from sandboxctl.create import _pi_sanitize_compat

        # A list is unhashable; membership testing it directly raised TypeError
        # instead of filtering the invalid host metadata.
        assert _pi_sanitize_compat({"chatTemplateKwargs": {"budget": {"$var": ["thinking.budget"]}}}) == {}
        assert _pi_sanitize_compat({"chatTemplateArgs": {"budget": {"$var": 42}}}) == {}

    def test_generated_nested_compat_validator_rejects_invalid_shapes(self) -> None:
        from sandboxctl.create import _pi_validate_generated_compat

        with pytest.raises(PiProviderError, match="allowedFallbackModels"):
            _pi_validate_generated_compat(
                {"allowedFallbackModels": ["not-an-object"]},
                "providers.enmaas.compat",
                ["pi-provider-enmaas"],
            )

    def test_unknown_pi_version_validates_shape_only_and_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A custom image's pi release must not be rejected against 1.7.0."""
        with caplog.at_level("WARNING"):
            _, models, settings, _, _ = _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                pi_version="1.8.4",
                models=None,
                settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
            )

        assert "openai" in models["providers"]
        assert settings["defaultModel"] == "gpt-5.6"
        assert any("no vendored OpenAI model catalog" in record.message for record in caplog.records)
        assert any("shape only" in record.message for record in caplog.records)

    def test_known_pi_series_uses_matching_catalog(self, tmp_path: Path) -> None:
        """A 1.7.x patch release reuses the vendored 1.7.0 catalog."""
        with pytest.raises(
            PiSettingsError, match=r"not in the vendored pi 1\.7\.0 OpenAI catalog \(used for pi 1\.7\.3\)"
        ):
            _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                pi_version="1.7.3",
                models=None,
                settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
            )

    def test_pi_version_detection_parses_prefixed_and_suffixed_output(self) -> None:
        from sandboxctl.create import _detect_pi_version

        for output in ("1.7.0\n", "pi 1.7.0\n", "v2.1.3\n", "pi version 1.8.0-beta.2\n"):
            with patch("sandboxctl.openshell.sandbox_exec_pipe", return_value=output):
                assert _detect_pi_version("mybox") in {"1.7.0", "2.1.3", "1.8.0"}

    def test_post_launch_revalidates_against_detected_release(self, tmp_path: Path) -> None:
        """A custom image running 1.8 must not be rejected against 1.7.0."""
        from sandboxctl.create import _validate_pi_version_for_sandbox

        home = _write_pi_host(
            tmp_path,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
        )
        config = _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"])
        profile = Profile(name="pi", agent="pi", sandbox={"image": "custom:pi18"})  # type: ignore[arg-type]

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi 1.8.0\n"),
        ):
            assert _validate_pi_version_for_sandbox("mybox", config, profile) == "1.8.0"

    def test_post_launch_rejects_catalog_miss_for_pinned_release(self, tmp_path: Path) -> None:
        from sandboxctl.create import _validate_pi_version_for_sandbox

        home = _write_pi_host(
            tmp_path,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
        )
        config = _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"])
        # A custom image makes the pre-launch catalog unknown, so the detected
        # release triggers re-validation against its matching catalog.
        profile = Profile(name="pi", agent="pi", sandbox={"image": "custom:pi17"})  # type: ignore[arg-type]

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi 1.7.0\n"),
            pytest.raises(SandboxError, match="not in the pinned pi 1.7.0 OpenAI catalog"),
        ):
            _validate_pi_version_for_sandbox("mybox", config, profile)

    def test_pi_version_detection_failure_is_unknown_not_fatal(self) -> None:
        from sandboxctl.create import _detect_pi_version

        with patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=RuntimeError("unreachable")):
            assert _detect_pi_version("mybox") is None
        with patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="no version here"):
            assert _detect_pi_version("mybox") is None

    def test_invalid_openai_model_shape_fails_for_any_version(self) -> None:
        from sandboxctl.create import _pi_validate_openai_model_ids

        with pytest.raises(PiSettingsError, match="empty/invalid model id"):
            _pi_validate_openai_model_ids("work", ["  "], pi_version="1.8.0")

    def test_openai_catalog_fixture_matches_pinned_module(self) -> None:
        from sandboxctl.pi_catalog import PI_1_7_0_OPENAI_MODEL_IDS, PI_VERSION

        fixture = json.loads((Path(__file__).with_name("data") / "pi-1.7.0-openai-models.json").read_text())
        assert fixture["version"] == PI_VERSION == "1.7.0"
        assert fixture["provider"] == "openai"
        assert set(fixture["models"]) == PI_1_7_0_OPENAI_MODEL_IDS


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
                side_effect=lambda _n, s: MagicMock(
                    exit_code=0,
                    stdout=f"{_PI_ABSENT_SENTINEL}\n" if "/sandbox/.pi/agent/auth.json" in s else "configured\n",
                    stderr="",
                ),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list] + [
            call.args[1] for call in mock_result.call_args_list
        ]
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

        env_scripts = [s for s in scripts if f"export {_pi_env(ENMAAS)}=" in s]
        assert len(env_scripts) == 1
        # The key never appears in plaintext (base64 transport).
        assert "enmaas-secret" not in env_scripts[0]

    def test_pi_injects_scoped_openai_account_key(self, tmp_path: Path) -> None:
        """A scoped OpenAI account also backs pi's built-in openai provider."""
        config = _post_launch_config(tmp_path)
        config.opencode = OpencodeConfig(custom_providers={"enmaas": ENMAAS}, openai_accounts=["work"])

        def credential_for(service: str, account: str) -> str | None:
            if service == "sandboxctl-enmaas-key":
                return "enmaas-secret"
            if service == "sandboxctl-openai-work":
                return "openai-secret"
            return None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=lambda _n, s: MagicMock(
                    exit_code=0,
                    stdout=f"{_PI_ABSENT_SENTINEL}\n" if "/sandbox/.pi/agent/auth.json" in s else "configured\n",
                    stderr="",
                ),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", Profile(name="test", mlflow=False, agent="pi"), config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list] + [
            call.args[1] for call in mock_result.call_args_list
        ]
        env_scripts = [s for s in scripts if "export OPENAI_API_KEY=" in s]
        assert len(env_scripts) == 1
        assert "openai-secret" not in env_scripts[0]

    def test_pi_openai_default_missing_key_fails_closed(self, tmp_path: Path) -> None:
        """No silent fallback to another provider when the account key is absent."""
        config = _post_launch_config(tmp_path)
        config.opencode = OpencodeConfig(custom_providers={"enmaas": ENMAAS}, openai_accounts=["work"])
        home = tmp_path / "home"
        pi_dir = home / ".pi" / "agent"
        pi_dir.mkdir(parents=True)
        (pi_dir / "settings.json").write_text(json.dumps({"defaultProvider": "openai"}))

        def credential_for(service: str, account: str) -> str | None:
            return "enmaas-secret" if service == "sandboxctl-enmaas-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value=""),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "openai"})),
            ),
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            pytest.raises(RuntimeError, match="sandboxctl-openai-work"),
        ):
            post_launch_setup("mybox", Profile(name="test", mlflow=False, agent="pi"), config)

    def test_pi_exports_pi_offline(self, tmp_path: Path) -> None:
        scripts, _ = self._run(tmp_path, Profile(name="test", mlflow=False, agent="pi"))

        offline_scripts = [s for s in scripts if "export PI_OFFLINE=" in s]
        assert len(offline_scripts) == 1
        # Both offline and telemetry-off are exported in the shell profile,
        # matching the inline `open` prefix (PI_OFFLINE=1 PI_TELEMETRY=0).
        telemetry_scripts = [s for s in scripts if "export PI_TELEMETRY=" in s]
        assert len(telemetry_scripts) == 1

    def test_opencode_default_still_injects(self, tmp_path: Path) -> None:
        """agent unset (default opencode): YOLO permission still exported."""
        scripts, _ = self._run(tmp_path, Profile(name="test", mlflow=False))

        perm_scripts = [s for s in scripts if "OPENCODE_PERMISSION" in s]
        assert len(perm_scripts) == 1
        assert '\\"*\\":\\"allow\\"' in perm_scripts[0]
        assert not any("PI_OFFLINE" in s for s in scripts)

    def test_pi_merges_image_settings_after_staging(self, tmp_path: Path) -> None:
        """F1: post-launch merges the image's package declarations into the
        staged settings.json — without it pi runs with zero packages."""

        image_settings = {
            "packages": ["npm:pi-web-access"],
            "lastChangelogVersion": "1.6.1",
            "extensionChangelogVersions": {"pi-web-access": "1.0.0"},
        }
        staged_settings = {"defaultProvider": "enmaas", "defaultModel": "rits/zai-org/glm-5-3"}
        config = _post_launch_config(tmp_path)

        def credential_for(service: str, account: str) -> str | None:
            return "enmaas-secret" if service == "sandboxctl-enmaas-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value=""),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_ok(image_settings), _read_ok(staged_settings)),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", Profile(name="test", mlflow=False, agent="pi"), config)

        merge_calls = [
            c.args[1]
            for c in mock_result.call_args_list
            if "base64 -d > " in c.args[1] and "settings.json" in c.args[1]
        ]
        assert len(merge_calls) == 1
        merged = _json_loads_b64(_b64_payload(merge_calls[0]))
        assert merged["packages"] == ["npm:pi-web-access"]
        assert merged["lastChangelogVersion"] == "1.6.1"
        assert merged["extensionChangelogVersions"] == {"pi-web-access": "1.0.0"}
        # Host-owned keys survive the merge.
        assert merged["defaultProvider"] == "enmaas"
        assert merged["defaultModel"] == "rits/zai-org/glm-5-3"

    def test_pi_warns_when_image_settings_missing(self, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
        """F1: an absent image-settings.json is a loud warning, not a failure."""
        config = _post_launch_config(tmp_path)

        def credential_for(service: str, account: str) -> str | None:
            return "enmaas-secret" if service == "sandboxctl-enmaas-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value=""),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "enmaas"})),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", Profile(name="test", mlflow=False, agent="pi"), config)

        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "image-settings.json" in out
        assert "rebuild" in out
        # No merge write was attempted.
        assert not any("base64 -d > " in str(c) and "settings.json" in str(c) for c in mock_result.call_args_list)

    def test_pi_still_gets_codebase_memory_mcp(self, tmp_path: Path) -> None:
        """F5: the codebase-memory registration is agent-agnostic — a pi
        sandbox gets /sandbox/.mcp.json (pi-mcp-adapter reads it) even though
        the opencode patch path is skipped."""
        config = _post_launch_config(tmp_path)

        def fake_exec(name: str, script: str) -> str:
            if "codebase-memory-mcp" in script and "test -x" in script:
                return "present"
            if "cat /sandbox/.pi/agent/image-settings.json" in script:
                return json.dumps({"packages": ["npm:pi-web-access"]})
            if "cat /sandbox/.pi/agent/settings.json" in script:
                return json.dumps({"defaultProvider": "enmaas"})
            return ""

        def credential_for(service: str, account: str) -> str | None:
            return "enmaas-secret" if service == "sandboxctl-enmaas-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec) as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=lambda _n, s: MagicMock(
                    exit_code=0,
                    stdout=f"{_PI_ABSENT_SENTINEL}\n" if "/sandbox/.pi/agent/auth.json" in s else "merged\n",
                    stderr="",
                ),
            ),
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", Profile(name="test", mlflow=False, agent="pi"), config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list]
        assert any(".mcp.json" in s and "codebase-memory" in s for s in scripts)
        # ...but no opencode OPENCODE_CONFIG_CONTENT injection.
        assert not any("OPENCODE_PERMISSION" in s for s in scripts)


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
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "enmaas"})),
            ) as mock_result,
        ):
            push_pi_configuration("mybox", config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list] + [
            call.args[1] for call in mock_result.call_args_list
        ]
        assert any("mkdir -p /sandbox/.pi/agent" in s for s in scripts)
        assert any("export PI_OFFLINE=" in s for s in scripts)
        # Both the offline and telemetry-off exports are re-asserted,
        # matching the inline `open` prefix (PI_OFFLINE=1 PI_TELEMETRY=0).
        assert any("export PI_TELEMETRY=" in s for s in scripts)

        uploaded = {call.args[2] for call in mock_upload.call_args_list}
        assert {path.rsplit("/", 1)[-1] for path in uploaded} == {
            "APPEND_SYSTEM.md",
            "advisor.json",
            "models.json",
            "settings.json",
        }
        # Nothing is uploaded straight into the live agent dir: the private
        # staging path is committed atomically afterwards.
        assert all("/.sandboxctl-stage-" in path for path in uploaded)

    def test_endpoint_change_is_refused_before_any_publish(self, tmp_path: Path) -> None:
        """A running sandbox keeps its gateway egress rule; never publish a new endpoint."""
        home = _write_pi_host(tmp_path)
        config = _pi_config(tmp_path)
        live = {
            "providers": {
                "enmaas": {
                    "baseUrl": "https://old.example/v1",
                    "apiKey": "${" + pi_versioned_api_key_env("ENMAAS_KEY", "https://old.example/v1", "enmaas") + "}",
                }
            }
        }

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    _read_absent(), _read_ok({"defaultProvider": "enmaas"}), models=_read_ok(live)
                ),
            ),
            pytest.raises(PiProviderError, match="changes endpoint") as excinfo,
        ):
            push_pi_configuration("mybox", config)

        assert "Recreate the sandbox" in str(excinfo.value)
        mock_upload.assert_not_called()
        # No staging dir, merge, or commit script was run either.
        assert not any("sandboxctl-stage" in call.args[1] for call in mock_pipe.call_args_list)

    def test_same_endpoint_key_rotation_publishes(self, tmp_path: Path) -> None:
        """Rotation keeps the provider identity, so the live re-push still runs."""
        home = _write_pi_host(tmp_path)
        config = _pi_config(tmp_path)
        ref = "${" + pi_versioned_api_key_env("ENMAAS_KEY", ENMAAS.base_url, "enmaas") + "}"
        live = {"providers": {"enmaas": {"baseUrl": ENMAAS.base_url, "apiKey": ref}}}

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    _read_absent(),
                    _read_ok({"defaultProvider": "enmaas"}),
                    models=_read_ok(live),
                ),
            ),
        ):
            push_pi_configuration("mybox", config)

        assert {call.args[2].rsplit("/", 1)[-1] for call in mock_upload.call_args_list} >= {
            "models.json",
            "settings.json",
        }

    def test_post_commit_failure_reports_committed_not_rolled_back(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "enmaas"})),
            ),
            patch("sandboxctl.create._export_pi_offline", side_effect=SandboxError("offline export failed")),
            pytest.raises(PiConfigCommitError) as excinfo,
        ):
            push_pi_configuration("mybox", config)

        assert excinfo.value.outcome == "committed"
        assert "already uses the new config" in str(excinfo.value)

    def test_missing_enabled_provider_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        config = SandboxctlConfig(config_dir=tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            pytest.raises(ValueError, match="at least one enabled custom provider"),
        ):
            push_pi_configuration("mybox", config)

    def test_repush_merges_image_settings(self, tmp_path: Path) -> None:
        """F1: the doctor re-push merges the image's package declarations
        into the freshly staged settings.json (upload → merge → offline)."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)
        image_settings = {
            "packages": ["npm:pi-web-access", "npm:pi-mcp-adapter"],
            "lastChangelogVersion": "1.6.1",
        }
        staged_settings = {"defaultProvider": "enmaas"}

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_ok(image_settings), _read_ok(staged_settings)),
            ) as mock_result,
        ):
            push_pi_configuration("mybox", config)

        merge_calls = [
            c.args[1]
            for c in mock_result.call_args_list
            if "base64 -d > " in c.args[1] and "settings.json" in c.args[1]
        ]
        assert len(merge_calls) == 1
        merged = _json_loads_b64(_b64_payload(merge_calls[0]))
        assert merged["packages"] == ["npm:pi-web-access", "npm:pi-mcp-adapter"]
        assert merged["lastChangelogVersion"] == "1.6.1"
        assert merged["defaultProvider"] == "enmaas"

    def test_repush_warns_when_image_settings_missing(self, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
        """F1: no image-settings.json in the sandbox → loud warning, push
        still completes (older images must not hard-fail)."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "enmaas"})),
            ) as mock_result,
        ):
            push_pi_configuration("mybox", config)

        out = capsys.readouterr().out
        assert "WARNING" in out
        assert "image-settings.json" in out
        # PI_OFFLINE is still re-asserted despite the warning.
        assert not any("base64 -d > " in str(c) and "settings.json" in str(c) for c in mock_result.call_args_list)

    def test_repush_merge_write_failure_fails_loud(self, tmp_path: Path) -> None:
        """A failed merge write is an operational error, not image age."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)
        image_settings = {"packages": ["npm:pi-web-access"]}

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    _read_ok(image_settings),
                    _read_ok({"defaultProvider": "enmaas"}),
                    write=_outcome(exit_code=1, stderr="disk full"),
                ),
            ),
            pytest.raises(SandboxError, match="merge failed"),
        ):
            push_pi_configuration("mybox", config)

    def test_repush_read_exec_failure_fails_loud(self, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
        """A failed sandbox exec during the image-settings read is an
        operational error with its own message — NOT the rebuild-the-image
        warning (absence and exec failure must not share a message)."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    SandboxError("sandbox unreachable"),
                    _read_ok({"defaultProvider": "enmaas"}),
                ),
            ),
            pytest.raises(SandboxError, match=r"exec failed.*sandbox unreachable"),
        ):
            push_pi_configuration("mybox", config)

        out = capsys.readouterr().out
        assert "rebuild" not in out

    def test_repush_read_nonzero_exit_fails_loud(self, tmp_path: Path) -> None:
        """A non-zero exit code from the read probe (exec infrastructure
        failure — the probe script itself exits 0 for a missing file) fails
        loud with the exec-failure message, not the rebuild warning."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    _outcome(exit_code=1, stderr="gateway refused connection"),
                    _read_ok({"defaultProvider": "enmaas"}),
                ),
            ),
            pytest.raises(SandboxError, match=r"exec failed.*gateway refused"),
        ):
            push_pi_configuration("mybox", config)

    def test_repush_registers_codebase_memory_mcp(self, tmp_path: Path) -> None:
        """doctor --fix parity: the pi re-push re-registers /sandbox/.mcp.json
        (pi-mcp-adapter reads it) when the image ships the binary, matching
        the opencode path's MCP re-push."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        config = _pi_config(tmp_path)

        def fake_exec(name: str, script: str) -> str:
            if "codebase-memory-mcp" in script and "test -x" in script:
                return "present"
            return ""

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe", side_effect=fake_exec) as mock_pipe,
            patch("sandboxctl.openshell.sandbox_upload"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(_read_absent(), _read_ok({"defaultProvider": "enmaas"})),
            ),
        ):
            push_pi_configuration("mybox", config)

        scripts = [call.args[1] for call in mock_pipe.call_args_list]
        assert any(".mcp.json" in s and "codebase-memory" in s for s in scripts)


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
        mock_exec.assert_called_once_with(
            "mybox",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )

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
        assert (
            first_cmd
            == ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue"
        )
        assert second_cmd == ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi"

    def test_new_session_skips_continue_flag(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.profile.load_profile", side_effect=FileNotFoundError),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config, mode="pi", new_session=True)

        mock_exec.assert_called_once_with(
            "mybox", ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi"
        )

    def test_uses_default_repo_when_set(self) -> None:
        report = MagicMock(healthy=True)
        config = MagicMock()
        profile = MagicMock()
        profile.sandbox.default_repo = "my-project"

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=report),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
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
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)  # no mode arg

        mock_exec.assert_called_once_with(
            "mybox",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )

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
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.osh.sandbox_create"),
            patch(
                "sandboxctl.create.osh.update_local_ssh_config",
                return_value=(True, ("openshell-test",), "Host openshell-test\n"),
            ),
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
            patch("sandboxctl.open_cmd.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.profile.load_profile", return_value=open_profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            create_sandbox(profile, config, open_editor=True)

        mock_exec.assert_called_once_with(
            "test",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )


# ---------------------------------------------------------------------------
# Sandbox → profile association resolution (M1)
# ---------------------------------------------------------------------------


class TestOpenDefaultModeAssociation:
    """M1: `open` resolves the profile through the recorded sandbox →
    profile association, so `create -p piagent -n mybox` sandboxes open pi
    (and use piagent's default_repo), instead of falling back to opencode
    because no profile named "mybox" exists."""

    def _config_with_profile(
        self,
        tmp_path: Path,
        *,
        profile_name: str = "piagent",
        agent: str = "pi",
        default_repo: str = "",
    ) -> SandboxctlConfig:
        profiles_dir = tmp_path / "profiles"
        profiles_dir.mkdir(exist_ok=True)
        (profiles_dir / f"{profile_name}.toml").write_text(
            f'agent = "{agent}"\n\n[sandbox]\ndefault_repo = "{default_repo}"\n'
        )
        return load_config(config_dir=tmp_path)

    def test_association_resolves_agent_for_named_sandbox(self, tmp_path: Path) -> None:
        """`-n mybox` + piagent profile (recorded association) ⇒ pi."""
        config = self._config_with_profile(tmp_path)
        record_policy_association(config, "mybox", "piagent")

        assert _resolve_default_mode("mybox", config) == "pi"

    def test_no_association_and_no_matching_profile_is_opencode(self, tmp_path: Path) -> None:
        """No association and no profile named after the sandbox ⇒ the
        historical opencode default (the pre-association behavior)."""
        config = self._config_with_profile(tmp_path)

        assert _resolve_default_mode("mybox", config) == "opencode"

    def test_recorded_identity_overrides_edited_profile(self, tmp_path: Path) -> None:
        """Editing piagent.toml to pi must not launch pi in an OpenCode sandbox."""
        config = self._config_with_profile(tmp_path, agent="pi")
        record_policy_association(config, "mybox", "piagent", "opencode")

        assert _resolve_default_mode("mybox", config) == "opencode"

    def test_profile_edit_mismatch_prints_repair_guidance(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        config = self._config_with_profile(tmp_path, agent="pi")
        record_policy_association(config, "mybox", "piagent", "opencode")

        assert _resolve_default_mode("mybox", config) == "opencode"
        out = capsys.readouterr().out
        assert "created with agent 'opencode'" in out
        assert "--repair-agent" in out
        assert "verifying" in out

    def test_association_resolves_default_repo(self, tmp_path: Path) -> None:
        """default_repo comes from the SAME association-resolved profile as
        the launch mode (not from a profile loaded by sandbox name)."""
        config = self._config_with_profile(tmp_path, default_repo="my-project")
        record_policy_association(config, "mybox", "piagent")

        assert _get_default_repo("mybox", config) == "my-project"
        assert _resolve_default_mode("mybox", config) == "pi"

    def test_association_wins_over_profile_named_like_sandbox(self, tmp_path: Path) -> None:
        """The recorded association is authoritative even when a profile
        with the sandbox's name also exists (association first, name second)."""
        config = self._config_with_profile(tmp_path, profile_name="piagent", agent="pi")
        profiles_dir = tmp_path / "profiles"
        (profiles_dir / "mybox.toml").write_text('agent = "opencode"\n\n[sandbox]\n')
        record_policy_association(config, "mybox", "piagent")

        assert _resolve_default_mode("mybox", config) == "pi"

    def test_open_launches_pi_via_association(self, tmp_path: Path) -> None:
        """End to end: `sandboxctl open mybox` on a `-n mybox` pi sandbox
        launches pi (with the associated profile's default_repo)."""
        config = self._config_with_profile(tmp_path, default_repo="my-project")
        record_policy_association(config, "mybox", "piagent")

        with (
            patch("sandboxctl.open_cmd.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
        ):
            open_sandbox("mybox", config)  # no mode arg

        mock_exec.assert_called_once_with(
            "mybox",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; "
            "cd /sandbox/workspace/my-project && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )

    def test_renamed_profile_falls_back_to_opencode(self, tmp_path: Path) -> None:
        """A stale association (the profile was renamed away after create)
        degrades to opencode instead of tracebacking."""
        config = self._config_with_profile(tmp_path, profile_name="piagent-v2")
        record_policy_association(config, "mybox", "piagent")  # piagent.toml no longer exists

        assert _resolve_default_mode("mybox", config) == "opencode"

    def test_invalid_agent_value_falls_back_to_opencode(self, tmp_path: Path) -> None:
        """An invalid agent value in the profile raises pydantic
        ValidationError at load time; `open` falls back to opencode instead
        of surfacing a traceback."""
        config = self._config_with_profile(tmp_path, agent="cursor")
        record_policy_association(config, "mybox", "piagent")

        assert _resolve_default_mode("mybox", config) == "opencode"


class TestPiVersionAssumption:
    def test_profile_local_containerfile_is_unknown(self) -> None:
        """A profile-local Containerfile can ship any pi release; never assume 1.7.0."""
        from sandboxctl.create import _pi_effective_pi_version
        from sandboxctl.pi_catalog import PI_VERSION

        profile = Profile(name="pi", agent="pi")
        assert profile.sandbox.containerfile == "Containerfile"
        assert _pi_effective_pi_version(profile, None) is None
        # Host-only staging (no profile) keeps the documented pinned default.
        assert _pi_effective_pi_version(None, None) == PI_VERSION
        # An explicit detected version always wins.
        assert _pi_effective_pi_version(profile, "1.8.4") == "1.8.4"
        # An explicit empty string means unknown.
        assert _pi_effective_pi_version(profile, "") == ""

    def test_profile_containerfile_validates_openai_models_shape_only(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Create-time staging must not reject an unverified image against 1.7.0."""
        profile = Profile(name="pi", agent="pi")
        with caplog.at_level("WARNING"):
            _, models, settings, _, _ = _stage_pi(
                tmp_path,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                profile,
                models=None,
                settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
            )

        assert "openai" in models["providers"]
        assert settings["defaultModel"] == "gpt-5.6"
        assert any("shape only" in record.message for record in caplog.records)


# ---------------------------------------------------------------------------
# doctor agent-aware re-push
# ---------------------------------------------------------------------------


class TestDoctorAgentAwarePush:
    """The association/profile is persisted identity; the filesystem probe is
    supporting evidence and ambiguity fails closed."""

    def _run_fix(
        self,
        cfg: MagicMock,
        *,
        probe: str | Exception,
        profile: MagicMock | None,
        push_side_effect: Exception | None = None,
        inject_side_effect: Exception | None = None,
    ) -> tuple:
        from sandboxctl.doctor import fix_sandbox_credentials

        health_report = MagicMock(healthy=True)
        probe_kwargs: dict = {"side_effect": probe} if isinstance(probe, Exception) else {"return_value": probe}
        profile_kwargs: dict = (
            {"side_effect": FileNotFoundError("no profile")} if profile is None else {"return_value": profile}
        )
        push_kwargs: dict = {"side_effect": push_side_effect} if push_side_effect else {}
        inject_kwargs: dict = {"side_effect": inject_side_effect} if inject_side_effect else {}
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
            patch("sandboxctl.openshell.sandbox_exec_pipe", **probe_kwargs),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._assert_live_provider_env_ownership"),
            patch("sandboxctl.create._assert_opencode_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration", **push_kwargs) as mock_push,
            patch("sandboxctl.create._inject_pi_openai_account_secrets", **inject_kwargs) as mock_inject,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", **profile_kwargs),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])
        return results, mock_push, mock_inject, mock_refresh

    def test_pi_filesystem_with_missing_profile_refuses_repush(self) -> None:
        """A pi sandbox with no resolvable profile must not receive host config.

        Generating models.json needs the profile's provider scope; with an
        unknown scope the push could expose providers the sandbox is not
        entitled to.
        """
        cfg = MagicMock()
        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="pi", profile=None)

        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert results[-1].success is False
        assert results[-1].name == "pi config"
        assert "left untouched" in results[-1].details
        assert "no profile" in results[-1].details

    def test_opencode_profile_keeps_opencode_repush(self) -> None:
        """An explicit OpenCode profile keeps the OpenCode config re-push."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "opencode"

        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="opencode", profile=profile)

        mock_refresh.assert_called_once_with("mybox", cfg, profile, check_live_transition=True)
        mock_push.assert_not_called()
        assert results[-1].success is True
        assert results[-1].name == "opencode config"
        assert "OPENCODE_CONFIG_CONTENT re-injected" in results[-1].details

    def test_pi_post_commit_openai_injection_failure_is_reported_committed(self) -> None:
        """A failure after the atomic commit must not claim 'before commit'."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.name = "pi-profile"

        results, _, mock_inject, _ = self._run_fix(
            cfg,
            probe="pi",
            profile=profile,
            inject_side_effect=RuntimeError("missing openai account key"),
        )

        mock_inject.assert_called_once()
        details = results[-1].details
        assert results[-1].name == "pi config"
        assert results[-1].success is False
        assert "was committed" in details
        assert "already use the new config" in details
        assert "before commit" not in details

    def test_persisted_pi_identity_fixes_without_models_json(self) -> None:
        """Missing models.json must not turn a persisted pi sandbox into OpenCode."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.name = "pi-profile"

        # "opencode" here is what the old probe returned when models.json was
        # missing; persisted pi identity must still validate and re-stage pi.
        with patch("sandboxctl.doctor.lookup_policy_agent", return_value="pi"):
            results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="opencode", profile=profile)

        mock_push.assert_called_once_with("mybox", cfg, profile, "")
        mock_inject.assert_called_once_with("mybox", cfg, profile)
        mock_refresh.assert_not_called()
        assert results[-1].name == "pi config"
        assert results[-1].success is True

    def test_legacy_pi_profile_with_opencode_markers_fails_closed(self) -> None:
        """A pre-identity association must not trust an edited profile when the
        sandbox has explicit OpenCode markers."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.name = "pi-profile"
        check = MagicMock()
        check.check_name = "GitLab PAT"

        from sandboxctl.doctor import fix_sandbox_credentials

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="opencode"),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.doctor.lookup_policy_agent", return_value=None),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        # The CA bundle re-sync runs before the fail-closed gates (#374).
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "agent identity"
        assert results[1].success is False
        assert "explicit OpenCode markers" in results[1].details
        assert "No credentials were changed" in results[1].details

    def test_doctor_passes_detected_pi_version_to_repush(self) -> None:
        """A detected release is forwarded explicitly, never re-derived."""
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        profile.name = "pi-profile"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch("sandboxctl.create._detect_pi_version", return_value="1.8.4"),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._inject_pi_openai_account_secrets"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        mock_push.assert_called_once_with("mybox", cfg, profile, "1.8.4")
        assert results[-1].success is True

    def test_doctor_rejects_shared_env_across_configured_providers(self, tmp_path: Path) -> None:
        """Configured reuse is rejected even when only one provider is enabled."""
        first = CustomProviderConfig(base_url="https://alpha.example/v1", models=["m"], api_key_env="SHARED_KEY")
        second = CustomProviderConfig(base_url="https://beta.example/v1", models=["m"], api_key_env="SHARED_KEY")
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"alpha": first, "beta": second}),
        )
        profile = Profile(
            name="mybox",
            agent="opencode",
            opencode=OpencodeProfileConfig(enabled_providers=["alpha"]),
        )

        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="opencode", profile=profile)

        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider credential isolation"
        assert "reused by configured providers" in results[1].details
        mock_push.assert_not_called()
        mock_inject.assert_not_called()
        mock_refresh.assert_not_called()

    def test_recorded_opencode_identity_blocks_profile_flip_to_pi(self, tmp_path: Path) -> None:
        """Editing a profile to pi must not make doctor mutate an opencode sandbox."""
        cfg = SandboxctlConfig(config_dir=tmp_path)
        record_policy_association(cfg, "mybox", "mybox", "opencode")
        profile = MagicMock()
        profile.agent = "pi"
        profile.name = "mybox"

        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="opencode", profile=profile)

        mock_push.assert_not_called()
        mock_inject.assert_not_called()
        mock_refresh.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "agent identity"
        assert "contradicts" in results[1].details
        assert "No credentials were changed" in results[1].details

    def test_pi_auth_store_conflict_aborts_before_credential_fix(self, tmp_path: Path) -> None:
        """A stored pi credential must fail the fix before any key is injected."""
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS}),
        )
        profile = Profile(name="mybox", agent="pi")
        stored = {"enmaas": {"type": "api_key", "key": "sk-stored-secret"}}

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="", stderr=""),
            ),
            patch("sandboxctl.create._detect_pi_version", return_value=None),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create._read_pi_settings_file", return_value=("ok", stored)),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        mock_push.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "pi config"
        assert results[1].success is False
        assert "precedence" in results[1].details
        assert "sk-stored-secret" not in results[1].details

    def test_recorded_pi_identity_blocks_profile_flip_to_opencode(self, tmp_path: Path) -> None:
        """The reverse edit (pi → opencode) also fails closed before any mutation."""
        cfg = SandboxctlConfig(config_dir=tmp_path)
        record_policy_association(cfg, "mybox", "mybox", "pi")
        profile = MagicMock()
        profile.agent = "opencode"
        profile.name = "mybox"

        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="pi", profile=profile)

        mock_push.assert_not_called()
        mock_inject.assert_not_called()
        mock_refresh.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "agent identity"
        assert "contradicts" in results[1].details

    def test_conflicting_persisted_opencode_and_pi_files_fails_closed(self) -> None:
        """A persisted OpenCode profile contradicted by pi files changes nothing."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "opencode"
        check = MagicMock()
        check.check_name = "GitLab PAT"

        from sandboxctl.doctor import fix_sandbox_credentials

        health_report = MagicMock(healthy=True)
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "agent identity"
        assert results[1].success is False
        assert "ambiguous" in results[1].details
        assert "No credentials were changed" in results[1].details

    def test_doctor_provider_env_collision_skips_credential_fixes(self, tmp_path: Path) -> None:
        """doctor must not overwrite GITLAB_TOKEN with a provider key (or vice versa)."""
        cfg = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "acme": CustomProviderConfig(
                        base_url="https://acme.example/v1",
                        models=["turbo"],
                        api_key_env="GITLAB_TOKEN",
                    )
                }
            ),
        )
        check = MagicMock()
        check.check_name = "GitLab PAT"

        from sandboxctl.doctor import fix_sandbox_credentials

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "provider credential isolation"
        assert results[1].success is False
        assert "GITLAB_TOKEN" in results[1].details
        assert "No credentials were changed" in results[1].details

    def test_probe_failure_falls_back_to_profile(self) -> None:
        """Exec failure reads as unknown → the persisted profile agent wins."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"

        results, mock_push, mock_inject, mock_refresh = self._run_fix(
            cfg, probe=RuntimeError("sandbox unreachable"), profile=profile
        )

        mock_push.assert_called_once_with("mybox", cfg, profile, "")
        mock_inject.assert_called_once_with("mybox", cfg, profile)
        mock_refresh.assert_not_called()
        assert results[-1].name == "pi config"

    def test_ambiguous_probe_without_profile_skips_credential_fixes(self) -> None:
        cfg = MagicMock()
        check = MagicMock()
        check.check_name = "GitLab PAT"
        check.requires_resolved_profile = False

        from sandboxctl.doctor import fix_sandbox_credentials

        with (
            patch("sandboxctl.doctor.diagnose", return_value=MagicMock(healthy=True)),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value=""),
            patch("sandboxctl.policy.resolve_policy_profile", side_effect=FileNotFoundError("no profile")),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].name == "agent identity"
        assert results[1].success is False
        assert "ambiguous" in results[1].details
        assert "No credentials were changed" in results[1].details

    def test_probe_substring_does_not_match_pi(self) -> None:
        """A probe line like "pip 24.3" must NOT read as the pi agent — the
        probe matches the last non-empty stdout line exactly."""
        cfg = MagicMock()
        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe="pip 24.3", profile=None)

        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert results[-1].name == "agent identity"
        assert results[-1].success is False
        assert "ambiguous" in results[-1].details

    def test_probe_with_motd_noise_still_matches(self) -> None:
        """Leading MOTD/noise lines don't defeat the probe: the last
        non-empty line is the agent signal."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        noisy_probe = "Welcome to the sandbox\nLast login: yesterday\npi"
        results, mock_push, mock_inject, mock_refresh = self._run_fix(cfg, probe=noisy_probe, profile=profile)

        mock_push.assert_called_once_with("mybox", cfg, profile, "")
        mock_inject.assert_called_once_with("mybox", cfg, profile)
        mock_refresh.assert_not_called()
        assert results[-1].name == "pi config"

    def test_probe_noisy_opencode_line_wins_over_earlier_pi(self) -> None:
        """An earlier "pi" line is noise; only the final line counts."""
        cfg = MagicMock()
        results, mock_push, mock_inject, mock_refresh = self._run_fix(
            cfg, probe="spinning up\npi\nopencode", profile=None
        )

        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert results[-1].name == "opencode config"
        assert results[-1].success is False

    def test_pi_push_failure_is_reported(self) -> None:
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration", side_effect=RuntimeError("upload failed")),
            patch("sandboxctl.create._inject_pi_openai_account_secrets"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert results[-1].success is False
        assert results[-1].name == "pi config"
        assert "upload failed" in results[-1].details
        assert "failed before commit" in results[-1].details
        assert "not replaced" in results[-1].details
        assert "rolled back" not in results[-1].details

    @pytest.mark.parametrize(
        ("outcome", "expected"),
        [
            ("rolled-back", "verified rollback"),
            ("committed", "already committed"),
            ("unknown", "Rollback was not verified"),
        ],
    )
    def test_pi_push_commit_outcome_is_reported_truthfully(self, outcome: str, expected: str) -> None:
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"
        error = PiConfigCommitError(f"commit failed ({outcome})", outcome=outcome)

        results, _, _, _ = self._run_fix(
            cfg,
            probe="pi",
            profile=profile,
            push_side_effect=error,
        )

        details = results[-1].details
        assert results[-1].name == "pi config"
        assert results[-1].success is False
        assert expected in details
        # Only a verified rollback may claim the live pair is unchanged.
        if outcome != "rolled-back":
            assert "rolled back unchanged" not in details

    def test_pi_fix_reinjects_rotated_openai_account_key(self) -> None:
        """doctor --fix must refresh the scoped OpenAI alias, not just the files."""
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._inject_pi_openai_account_secrets") as mock_inject,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        mock_push.assert_called_once_with("mybox", cfg, profile, "")
        mock_inject.assert_called_once_with("mybox", cfg, profile)
        assert results[-1].success is True

    def test_pi_fix_reports_missing_openai_account_key(self) -> None:
        """A generated openai entry without its key must fail the fix visibly."""
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration"),
            patch(
                "sandboxctl.create._inject_pi_openai_account_secrets",
                side_effect=RuntimeError("credential was not found"),
            ),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])

        assert results[-1].success is False
        assert results[-1].name == "pi config"
        assert "credential was not found" in results[-1].details

    def test_valid_pi_plan_allows_credential_fixes(self) -> None:
        """Pre-validation is a gate, not a replacement for normal fixes."""
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"
        check = MagicMock()
        check.check_name = "Custom providers"
        check.requires_resolved_profile = True
        check.fix.return_value = FixResult(success=True, name="Custom providers", details="ok")

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration"),
            patch("sandboxctl.create._inject_pi_openai_account_secrets"),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_called_once_with("mybox", cfg, profile)
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is True
        assert results[1].name == "Custom providers"

    def test_invalid_pi_plan_aborts_before_credential_mutation(self) -> None:
        """An invalid pi plan must not let credential fixes overwrite secrets."""
        from sandboxctl.create import PiProviderError
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"
        check = MagicMock()
        check.check_name = "Custom providers"
        check.requires_resolved_profile = True

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
            patch(
                "sandboxctl.create._plan_pi_staging",
                side_effect=PiProviderError(
                    "env var SHARED_KEY would be owned by multiple providers", ["pi-env-a", "pi-env-b"]
                ),
            ),
            patch("sandboxctl.create._require_pi_openai_account_credential"),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._inject_pi_openai_account_secrets") as mock_inject,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        mock_push.assert_not_called()
        mock_inject.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is False
        assert results[1].name == "pi config"
        assert "No credentials were changed" in results[1].details
        assert "SHARED_KEY" in results[1].details

    def test_missing_pi_openai_credential_aborts_before_credential_mutation(self) -> None:
        """A missing scoped OpenAI key is a plan failure, not a post-mutation surprise."""
        from sandboxctl.create import PiProviderError
        from sandboxctl.doctor import fix_sandbox_credentials

        cfg = MagicMock()
        health_report = MagicMock(healthy=True)
        profile = MagicMock()
        profile.agent = "pi"
        check = MagicMock()
        check.check_name = "Custom providers"
        check.requires_resolved_profile = True

        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", return_value="pi"),
            patch(
                "sandboxctl.doctor.build_and_inject_ca_bundle",
                return_value=FixResult(success=True, name="CA bundle", details="re-synced"),
            ),
            patch("sandboxctl.create._plan_pi_staging", return_value=MagicMock()),
            patch("sandboxctl.create._assert_pi_live_transition_safe"),
            patch(
                "sandboxctl.create._require_pi_openai_account_credential",
                side_effect=PiProviderError("OpenAI account 'work' ... credential not found", ["pi-credential-openai"]),
            ),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._inject_pi_openai_account_secrets") as mock_inject,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[check])

        check.fix.assert_not_called()
        mock_push.assert_not_called()
        mock_inject.assert_not_called()
        assert len(results) == 2
        assert results[0].name == "CA bundle"
        assert results[0].success is True
        assert results[1].success is False
        assert results[1].name == "pi config"
        assert "No credentials were changed" in results[1].details
        assert "credential not found" in results[1].details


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
                "/usr/bin/node",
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
        # The node interpreter rides along with the pi launcher only.
        assert "/usr/bin/node" not in rendered

    def test_provider_profile_carries_pi_binaries(self) -> None:
        profile = yaml.safe_load(
            custom_provider_profile("enmaas", "EnMaaS Gateway", "https://api.enmaas.devshift.net/v1", "ENMAAS_KEY")
        )
        binaries = profile["binaries"]
        assert "/usr/local/bin/pi" in binaries
        assert "/usr/bin/pi" in binaries
        assert "/usr/lib/node_modules/@earendil-works/**" in binaries
        assert "/sandbox/.pi/agent/npm/node_modules/**" in binaries
        # The pi launcher is a node-shebang script: the kernel exec path of
        # its direct connections is the interpreter, which the composed
        # _provider_* egress policy must therefore allow.
        assert "/usr/bin/node" in binaries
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
        # TERM=dumb/NO_COLOR keep rich from styling the help on CI; the
        # assertion still strips ANSI so a colour-forcing environment cannot
        # split the flag into spans.
        result = runner.invoke(app, ["open", "--help"], env={"TERM": "dumb", "NO_COLOR": "1"})
        assert result.exit_code == 0
        assert "--pi-only" in _plain_help(result.output)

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
        mock_exec.assert_called_once_with(
            "mybox",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )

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
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", return_value=profile),
            patch("sandboxctl.open_cmd.osh.sandbox_exec_interactive", return_value=0) as mock_exec,
            patch("sandboxctl.cli.load_config", return_value=MagicMock()),
        ):
            result = runner.invoke(app, ["open", "mybox"])

        assert result.exit_code == 0
        mock_exec.assert_called_once_with(
            "mybox",
            ". /sandbox/.bashrc >/dev/null 2>&1 || true; cd /sandbox && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue",
        )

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


class TestPiUnknownLiveIdentity:
    """A missing/unreadable live config is unknown, never safe."""

    @pytest.mark.parametrize("status", ["absent", "invalid"])
    def test_unknown_live_models_requires_recreation(self, status: str) -> None:
        with patch("sandboxctl.create._read_pi_settings_file", return_value=(status, None)):
            with pytest.raises(PiProviderError, match="identity is unknown") as excinfo:
                _assert_pi_live_transition_safe("box", {"providers": {}})

        message = str(excinfo.value)
        assert "Recreate the sandbox" in message
        assert excinfo.value.markers == ["pi-transition-unknown"]

    def test_push_with_missing_live_models_refuses_before_upload(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
        config = _pi_config(tmp_path)

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_upload") as mock_upload,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                side_effect=_pi_exec_result_fake(
                    _read_absent(),
                    _read_ok({"defaultProvider": "enmaas"}),
                    models=_read_absent(),
                ),
            ),
            pytest.raises(PiProviderError, match="identity is unknown"),
        ):
            push_pi_configuration("mybox", config)

        mock_upload.assert_not_called()


class TestPiCommitOutcomeClassification:
    """Distinguish rolled-back, committed, and unknown commit outcomes."""

    def test_transport_failure_is_unknown(self) -> None:
        with patch(
            "sandboxctl.create.osh.sandbox_exec_pipe_result",
            side_effect=SandboxError("connection reset"),
        ):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "unknown"
        assert "commit may have completed" in str(excinfo.value)

    def test_lost_response_is_unknown(self) -> None:
        outcome = _outcome(exit_code=0, stdout="")
        with patch("sandboxctl.create.osh.sandbox_exec_pipe_result", return_value=outcome):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "unknown"
        assert "no commit confirmation was received" in str(excinfo.value)

    def test_committed_then_failed_is_committed(self) -> None:
        outcome = _outcome(exit_code=1, stdout="committed\n", stderr="post-commit cleanup failed\n")
        with patch("sandboxctl.create.osh.sandbox_exec_pipe_result", return_value=outcome):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "committed"
        assert "already uses the new config" in str(excinfo.value)

    def test_pre_commit_failure_is_rolled_back(self) -> None:
        outcome = _outcome(exit_code=1, stderr="pre-commit: could not create backup dir\n")
        with patch("sandboxctl.create.osh.sandbox_exec_pipe_result", return_value=outcome):
            with pytest.raises(PiConfigCommitError) as excinfo:
                _commit_pi_staged_config("mybox", "/stage", ["models.json"])

        assert excinfo.value.outcome == "rolled-back"
        assert "previous contents" in str(excinfo.value)
