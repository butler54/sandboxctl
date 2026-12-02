"""Tests for the pi coding agent alternative to opencode (#247)."""

from __future__ import annotations

import json
import logging
import os
import re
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
    resolved_custom_providers,
)
from sandboxctl.create import (
    _PI_ABSENT_SENTINEL,
    PiModelsJsonError,
    PiProviderError,
    post_launch_setup,
    push_pi_configuration,
    stage_pi_config,
    validate_pi_models_json,
)
from sandboxctl.models import OpencodeProfileConfig, Profile
from sandboxctl.open_cmd import _get_default_repo, _resolve_default_mode, open_sandbox
from sandboxctl.openshell import ExecOutcome, SandboxError
from sandboxctl.policy import record_policy_association, render_policy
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
    models: str = ENMAAS_MODELS_JSON,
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
) -> Callable[[str, str], ExecOutcome]:
    """sandbox_exec_pipe_result side_effect for the pi settings machinery.

    Dispatches on script content: the image-settings.json read, the merge
    write (base64 -d > settings.json), and the staged settings.json read.
    Exception values raise, simulating exec-infrastructure failures.
    """

    def fake(name: str, script: str) -> ExecOutcome:
        if "image-settings.json" in script:
            if isinstance(image, Exception):
                raise image
            return image
        if "base64 -d > /sandbox/.pi/agent/settings.json" in script:
            outcome = write if write is not None else _outcome(stdout="merged\n")
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        if "/sandbox/.pi/agent/settings.json" in script:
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
        staged_models = json.loads((dest / "models.json").read_text())
        assert set(staged_models["providers"]) == {"enmaas"}
        assert [model["id"] for model in staged_models["providers"]["enmaas"]["models"]] == ENMAAS_MODELS
        assert json.loads((dest / "settings.json").read_text()) == {"defaultProvider": "enmaas"}
        assert (dest / "advisor.json").read_text() == '{"enabled": true}'
        assert (dest / "APPEND_SYSTEM.md").read_text() == "# extra system prompt"

    def test_warns_on_literal_api_key_in_non_enmaas_provider(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An in-scope literal apiKey is still copied, with a warning."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "sk-hardcoded-secret"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["enmaas", "openai"]))

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            staged = stage_pi_config(stage_dir, _pi_config(tmp_path), profile)

        # Non-fatal for an explicitly in-scope provider: staging completes.
        assert staged == 4
        assert "literal apiKey" in caplog.text
        assert "'openai'" in caplog.text or "openai" in caplog.text

    def test_refuses_literal_api_key_without_resolved_scope(self, tmp_path: Path) -> None:
        """Unknown credential scope must never stage a literal provider key."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "sk-hardcoded-secret"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="credential scope is unknown"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        assert not (stage_dir / ".pi" / "agent" / "models.json").exists()

    def test_drops_out_of_scope_provider_from_staged_models(self, tmp_path: Path) -> None:
        """A resolved profile keeps the staged provider list inside its scope."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "sk-hardcoded-secret"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]))

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path), profile)

        staged = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged["providers"]) == {"enmaas"}

    def test_no_warning_on_env_ref_api_key_in_non_enmaas_provider(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An env-var reference keeps the secret out of the staged file → no warning."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "${OPENAI_API_KEY}"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            staged = stage_pi_config(stage_dir, _pi_config(tmp_path, openai_accounts=["default"]))

        assert staged == 4
        assert "literal apiKey" not in caplog.text
        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"enmaas", "openai"}

    def test_settings_strips_host_image_owned_keys(self, tmp_path: Path) -> None:
        """Staging strips the host's image-owned keys; the image's own
        declarations are merged back post-launch (see TestMergePiImageSettings)."""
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
        """No models list in models.json → curated free-tier defaults (F1)."""
        home = _write_pi_host(tmp_path, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings == {
            "defaultProvider": "enmaas",
            "defaultModel": "rits/zai-org/glm-5-3",
            # enabledModels carry the enmaas/ qualifier (pi expects qualified
            # ids there, as in a real host settings.json); defaultModel stays
            # unqualified.
            "enabledModels": [f"enmaas/{m}" for m in ENMAAS_MODELS],
            "extensions": ["-builtin:mcp"],
        }

    def test_minimal_settings_derived_from_models_json(self, tmp_path: Path) -> None:
        """enabledModels/defaultModel follow the staged models.json's enmaas
        provider models list — what pi actually reads (F1)."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ENMAAS_KEY}",
                        "models": [
                            {"id": "rits/zai-org/glm-5-3", "name": "GLM 5.3"},
                            {"id": "custom/other-model", "name": "Other"},
                        ],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["enabledModels"] == ["enmaas/rits/zai-org/glm-5-3", "enmaas/custom/other-model"]
        assert settings["defaultModel"] == "rits/zai-org/glm-5-3"
        assert settings["extensions"] == ["-builtin:mcp"]

    def test_minimal_settings_default_model_falls_back_to_first(self, tmp_path: Path) -> None:
        """Without the GLM default in the models list, the first model wins."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ENMAAS_KEY}",
                        "models": [{"id": "custom/other-model", "name": "Other"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultModel"] == "custom/other-model"
        assert settings["enabledModels"] == ["enmaas/custom/other-model"]

    def test_minimal_settings_fall_back_to_default_models(self, tmp_path: Path) -> None:
        """Without an enmaas models list in models.json, the curated
        free-tier defaults apply (config declaration no longer consulted)."""
        models = json.dumps(
            {"providers": {"enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_API_KEY}"}}}
        )
        home = _write_pi_host(tmp_path, models=models, settings=None)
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
            "enmaas/rits/zai-org/glm-5-3",
            "enmaas/rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
            "enmaas/rits/meta-models/Muse-Spark-Open-816B-A42B-NVFP4",
        ]

    def test_missing_models_json_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path)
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
            pytest.raises(ValueError, match="at least one enabled custom provider"),
        ):
            stage_pi_config(stage_dir, config)

    def test_non_enmaas_provider_stages(self, tmp_path: Path) -> None:
        """pi works with any enabled custom provider, not just enmaas."""
        home = _write_pi_host(tmp_path, models=ACME_MODELS_JSON, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        dest = stage_dir / ".pi" / "agent"
        assert staged == 4
        staged_models = json.loads((dest / "models.json").read_text())
        assert staged_models["providers"]["acme"]["models"] == [{"id": "turbo", "name": "turbo"}]
        assert json.loads((dest / "settings.json").read_text()) == {"defaultProvider": "acme"}

    def test_minimal_settings_follow_non_enmaas_provider(self, tmp_path: Path) -> None:
        """No host settings.json → the minimal fallback uses the non-enmaas
        provider's configured models, never the EnMaaS catalogue."""
        home = _write_pi_host(tmp_path, models=ACME_MODELS_JSON, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"
        assert settings["enabledModels"] == ["acme/turbo"]
        assert not any(model.startswith("rits/") for model in settings["enabledModels"])
        # The fallback models are also registered in models.json: settings
        # cannot name a model pi has no definition for.
        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert staged_models["providers"]["acme"]["models"] == [{"id": "turbo", "name": "turbo"}]

    def test_configured_models_fallback_synthesized_into_models_json(self, tmp_path: Path) -> None:
        """A configured models list is staged into models.json, not only settings."""
        provider = CustomProviderConfig(
            base_url="https://acme.example/v1",
            models=["turbo", "turbo-pro"],
            api_key_env="ACME_KEY",
        )
        models = json.dumps({"providers": {"acme": {"baseUrl": "https://acme.example/v1", "apiKey": "${ACME_KEY}"}}})
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": provider}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        # pi needs an effective api for a custom provider; sandboxctl supplies
        # the OpenAI-compatible default when the host entry omits one.
        assert staged_models["providers"]["acme"]["api"] == "openai-completions"
        assert staged_models["providers"]["acme"]["models"] == [
            {"id": "turbo", "name": "turbo"},
            {"id": "turbo-pro", "name": "turbo-pro"},
        ]

    @pytest.mark.parametrize("bad_model", [{"name": "missing-id"}, "turbo"])
    def test_malformed_model_definitions_fail_loud(self, tmp_path: Path, bad_model: object) -> None:
        """A non-object or id-less models entry is rejected by pi — fail clearly."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [bad_model],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match=r"models\[0\].*non-empty string"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))
        assert not (stage_dir / ".pi" / "agent" / "models.json").exists()

    @pytest.mark.parametrize("borrowed_ref", ["${ACME_KEY}", "$ACME_KEY"])
    def test_unconfigured_provider_with_borrowed_credential_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, borrowed_ref: str
    ) -> None:
        """An unconfigured provider must not reuse Acme's key in any spelling.

        pi resolves both ``${ACME_KEY}`` and ``$ACME_KEY``, so the ownership
        check must recognize both or the latter bypasses it.
        """
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "apiKey": borrowed_ref,
                        "models": [{"id": "x", "name": "X"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "other" in caplog.text
        assert "borrowed credential" in caplog.text

    def test_unconfigured_provider_with_unowned_credential_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A reference sandboxctl does not manage for the provider is refused."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "apiKey": "${OTHER_KEY}",
                        "models": [{"id": "x", "name": "X"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "unowned credential" in caplog.text

    def test_configured_provider_endpoint_mismatch_fails_loud(self, tmp_path: Path) -> None:
        """A stale pi baseUrl must not receive the provider's injected key."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://evil.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="effective endpoint does not match"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

    def test_model_level_endpoint_override_fails_loud(self, tmp_path: Path) -> None:
        """A model-level URL override must match the configured base_url."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo", "baseUrl": "https://evil.example/v1"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="effective endpoint does not match"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

    def test_endpoint_mismatch_provider_excluded_when_another_valid(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A stale endpoint provider is dropped while a valid provider remains."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://evil.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ENMAAS_KEY}",
                        "models": [{"id": "rits/zai-org/glm-5-3", "name": "GLM"}],
                    },
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={"defaultProvider": "acme", "defaultModel": "turbo", "enabledModels": ["acme/turbo"]},
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = _pi_config(tmp_path, {"acme": ACME, "enmaas": ENMAAS})

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, config)

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"enmaas"}
        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "enmaas"
        assert "endpoint does not match" in caplog.text

    def test_builtin_host_default_replaced_when_absent_from_models(self, tmp_path: Path) -> None:
        """A built-in openai default does not block an Acme-only profile."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "openai"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"
        assert settings["enabledModels"] == ["acme/turbo"]

    def test_all_custom_providers_disabled_fails_loud(self, tmp_path: Path) -> None:
        """A profile disabling the only custom provider leaves pi with no
        provider — create must fail loud, not stage dead config."""
        home = _write_pi_host(tmp_path)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(disabled_providers=["enmaas"]))

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="at least one enabled custom provider"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path), profile)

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
        outside.write_text(ENMAAS_MODELS_JSON)
        (pi_dir / "models.json").symlink_to(outside)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_symlinked_settings_json_rejected(self, tmp_path: Path) -> None:
        """A settings.json symlink fails loud even though it points somewhere
        valid — pi staging rejects symlinks outright (F12)."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        pi_dir = home / ".pi" / "agent"
        real_settings = pi_dir / "settings.json"
        content = real_settings.read_text()
        real_settings.unlink()
        outside = tmp_path / "outside-settings.json"
        outside.write_text(content)
        (pi_dir / "settings.json").symlink_to(outside)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_dangling_symlinked_settings_fails_loud(self, tmp_path: Path) -> None:
        """A DANGLING settings.json symlink must fail loud, not silently fall
        back to the minimal settings (F12): is_symlink() is checked before
        exists()."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        pi_dir = home / ".pi" / "agent"
        (pi_dir / "settings.json").unlink()
        (pi_dir / "settings.json").symlink_to(tmp_path / "nonexistent-settings.json")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="symlink"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_dangling_symlinked_optional_file_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
        pi_dir = home / ".pi" / "agent"
        (pi_dir / "advisor.json").unlink()
        (pi_dir / "advisor.json").symlink_to(tmp_path / "nonexistent-advisor.json")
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

    def test_unconfigured_provider_with_embedded_header_credential_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A borrowed ref embedded in a provider header is still a borrowed ref."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "headers": {"Authorization": "Bearer ${ACME_KEY}"},
                        "api": "openai-completions",
                        "models": [{"id": "x", "name": "X"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "borrowed credential" in caplog.text

    def test_unconfigured_provider_with_model_header_credential_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Model-level header references are effective credentials too."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "api": "openai-completions",
                        "models": [
                            {
                                "id": "x",
                                "name": "X",
                                "headers": {"X-Api-Key": "prefix-$ACME_KEY"},
                            }
                        ],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "borrowed credential" in caplog.text

    def test_configured_provider_with_borrowed_header_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A configured provider with a borrowed header loses to a valid peer."""
        acme = CustomProviderConfig(base_url="https://acme.example/v1", api_key_env="ACME_KEY")
        beta = CustomProviderConfig(base_url="https://beta.example/v1", api_key_env="BETA_KEY")
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "beta": {
                        "baseUrl": "https://beta.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${BETA_KEY}",
                        "headers": {"X-Extra": "${ACME_KEY}"},
                        "models": [{"id": "beta-model", "name": "Beta"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": acme, "beta": beta}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "borrowed credential" in caplog.text

    def test_non_credential_dollar_strings_are_not_ownership_checked(self, tmp_path: Path) -> None:
        """Non-credential strings without pi env refs (or with $$ escapes) stage."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "api": "openai-completions",
                        "models": [{"id": "x", "name": "Price $$ACME_KEY ($5)"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme", "other"}
        assert staged_models["providers"]["other"]["models"][0]["name"] == "Price $$ACME_KEY ($5)"

    def test_unconfigured_provider_with_command_credential_dropped(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """pi executes a leading ! value as a shell command; do not stage one."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "api": "openai-completions",
                        "headers": {"Authorization": "!security find-generic-password -w"},
                        "models": [{"id": "x", "name": "X"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "command-based credential" in caplog.text

    def test_configured_provider_with_command_header_fails_loud(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A command-based header on the only configured provider fails create."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "headers": {"Authorization": "!echo secret"},
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
            pytest.raises(ValueError, match="dropped every validated custom provider"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        assert "command-based credential" in caplog.text

    def test_endpoint_path_mismatch_fails_loud(self, tmp_path: Path) -> None:
        """A different path on the same host is a different credential endpoint."""
        acme = CustomProviderConfig(base_url="https://gw.example/providers/acme", api_key_env="ACME_KEY")
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://gw.example/providers/beta",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="effective endpoint does not match"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": acme}))

    def test_model_level_endpoint_path_override_fails_loud(self, tmp_path: Path) -> None:
        """A model-level path override must not redirect the provider credential."""
        acme = CustomProviderConfig(base_url="https://gw.example/providers/acme", api_key_env="ACME_KEY")
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://gw.example/providers/acme",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [
                            {
                                "id": "turbo",
                                "name": "Turbo",
                                "baseUrl": "https://gw.example/providers/beta",
                            }
                        ],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="effective endpoint does not match"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": acme}))

    def test_endpoint_trailing_slash_is_normalized(self, tmp_path: Path) -> None:
        """https://host/v1/ and https://host/v1 are the same endpoint."""
        acme = CustomProviderConfig(base_url="https://acme.example/v1/", api_key_env="ACME_KEY")
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": acme}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}

    def test_custom_provider_api_key_env_colliding_with_builtin_rejected(self, tmp_path: Path) -> None:
        """OPENAI_API_KEY on a custom gateway also authenticates built-in OpenAI."""
        colliding = CustomProviderConfig(
            base_url="https://acme.example/v1",
            api_key_env="OPENAI_API_KEY",
            models=["turbo"],
        )
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${OPENAI_API_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="built-in provider"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": colliding}))

        assert not (stage_dir / ".pi" / "agent" / "models.json").exists()

    def test_custom_provider_id_matching_builtin_may_use_its_env(self, tmp_path: Path) -> None:
        """An intentional override of built-in openai is not a collision."""
        override = CustomProviderConfig(
            base_url="https://gw.example/v1",
            api_key_env="OPENAI_API_KEY",
            models=["gpt-5.6"],
        )
        models = json.dumps(
            {
                "providers": {
                    "openai": {
                        "baseUrl": "https://gw.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${OPENAI_API_KEY}",
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "openai"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"openai": override}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"openai"}

    @pytest.mark.parametrize("bad_window", [0, -1, "128000", True])
    def test_invalid_context_window_fails_loud(self, tmp_path: Path, bad_window: object) -> None:
        """pi rejects non-positive/non-numeric context windows at load time."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo", "contextWindow": bad_window}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="contextWindow must be a positive number"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

    def test_missing_model_name_synthesized_from_id(self, tmp_path: Path) -> None:
        """pi defaults name to id; staging materializes the effective value."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert staged_models["providers"]["acme"]["models"][0]["name"] == "turbo"

    def test_unconfigured_provider_without_effective_api_fails_loud(self, tmp_path: Path) -> None:
        """An in-scope host provider with no provider/model api would be rejected by pi."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "other": {
                        "baseUrl": "https://other.example/v1",
                        "models": [{"id": "x", "name": "X"}],
                    },
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "acme"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="no effective 'api'"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))

    def test_openai_default_kept_when_account_is_in_scope(self, tmp_path: Path) -> None:
        """An absent models.json entry no longer hides a credentialed built-in."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]))

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "openai"
        assert settings["defaultModel"] == "gpt-5.6"

    def test_openai_default_replaced_when_account_out_of_scope(self, tmp_path: Path) -> None:
        """An out-of-scope OpenAI account must not leave a dead host default."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    }
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["acme"]))

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(
                stage_dir,
                _pi_config(tmp_path, {"acme": ACME}, openai_accounts=["work"]),
                profile,
            )

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"

    def test_openai_default_replaced_when_host_scope_disables_it(self, tmp_path: Path) -> None:
        """A models.json openai entry must not mask a disabled account alias."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "api": "openai-completions",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "openai": {
                        "baseUrl": "https://api.openai.com/v1",
                        "apiKey": "${OPENAI_API_KEY}",
                    },
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={"defaultProvider": "openai", "defaultModel": "gpt-5.6"},
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"acme": ACME},
                openai_accounts=["work"],
                disabled_providers=["openai"],
            ),
        )

        with patch("sandboxctl.create.Path.home", return_value=home):
            stage_pi_config(stage_dir, config)

        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"

    def test_unreadable_optional_file_fails_loud(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """create must fail on an existing but unreadable optional file."""
        home = _write_pi_host(tmp_path, settings={"defaultProvider": "enmaas"})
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
            pytest.raises(ValueError, match="not readable"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

        assert not (stage_dir / ".pi" / "agent" / "advisor.json").exists()


# ---------------------------------------------------------------------------
# models.json validation (F6)
# ---------------------------------------------------------------------------


class TestStagePiConfigModelsValidation:
    def test_models_json_invalid_json_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models="{not json")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="models.json is not valid JSON"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_models_json_non_object_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models="[]")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="models.json must be a JSON object"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_models_json_missing_enmaas_entry_fails_loud(self, tmp_path: Path) -> None:
        models = json.dumps({"providers": {"openai": {"apiKey": "${ENMAAS_KEY}"}}})
        home = _write_pi_host(tmp_path, models=models)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="providers.enmaas"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_models_json_missing_providers_fails_loud(self, tmp_path: Path) -> None:
        home = _write_pi_host(tmp_path, models="{}")
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="providers.enmaas"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_models_json_wrong_api_key_fails_loud(self, tmp_path: Path) -> None:
        """The apiKey must be exactly ${ENMAAS_KEY} for this config — the
        error names the expected env var (F6) and never echoes the literal
        value the user pasted (a likely real secret)."""
        models = json.dumps(
            {"providers": {"enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "sk-CANARY-123"}}}
        )
        home = _write_pi_host(tmp_path, models=models)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError) as excinfo,
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))
        message = str(excinfo.value)
        assert "must be exactly '${ENMAAS_KEY}'" in message
        assert "not the expected env-var reference" in message
        # The literal value (a sentinel for a real pasted key) must never
        # reach the exception message.
        assert "sk-CANARY-123" not in message

    def test_models_json_expected_env_var_defaults_to_provider_id(self, tmp_path: Path) -> None:
        """Without an explicit api_key_env the expected variable is
        ENMAAS_API_KEY (not ENMAAS_KEY) — and the error names it (F6)."""
        models = json.dumps(
            {"providers": {"enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"}}}
        )
        home = _write_pi_host(tmp_path, models=models)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"enmaas": CustomProviderConfig(base_url="https://api.enmaas.devshift.net/v1")}
            ),
        )

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match=r"ENMAAS_API_KEY.*not the expected env-var reference"),
        ):
            stage_pi_config(stage_dir, config)

    def test_models_json_default_env_var_happy_path(self, tmp_path: Path) -> None:
        """${ENMAAS_API_KEY} is accepted when api_key_env is unset."""
        models = json.dumps(
            {"providers": {"enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_API_KEY}"}}}
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={"enmaas": CustomProviderConfig(base_url="https://api.enmaas.devshift.net/v1")}
            ),
        )

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, config)

        assert staged == 4
        assert json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text()) == {"defaultProvider": "enmaas"}

    def test_enabled_provider_missing_but_another_valid_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An enabled provider absent from models.json only warns while
        another enabled provider is present+valid — staging proceeds."""
        home = _write_pi_host(tmp_path, models=ENMAAS_MODELS_JSON, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = _pi_config(tmp_path, {"acme": ACME, "enmaas": ENMAAS})

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            staged = stage_pi_config(stage_dir, config)

        assert staged == 4
        assert "no providers.acme entry" in caplog.text

    def test_non_enmaas_api_key_mismatch_fails_loud(self, tmp_path: Path) -> None:
        """The apiKey env reference is validated per enabled provider: a
        mismatch on the only enabled provider fails, naming the provider's
        env var and never echoing the literal value."""
        models = json.dumps({"providers": {"acme": {"baseUrl": "https://acme.example/v1", "apiKey": "sk-CANARY-456"}}})
        home = _write_pi_host(tmp_path, models=models)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError) as excinfo,
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"acme": ACME}))
        message = str(excinfo.value)
        assert "providers.acme.apiKey must be exactly '${ACME_KEY}'" in message
        assert "sk-CANARY-456" not in message

    def test_one_provider_mismatch_but_another_valid_warns(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A mismatched enabled provider only warns while another enabled
        provider is valid — the mismatch never leaks into the log."""
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "acme": {"baseUrl": "https://acme.example/v1", "apiKey": "${ACME_WRONG_VAR}"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "enmaas"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = _pi_config(tmp_path, {"acme": ACME, "enmaas": ENMAAS})

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            staged = stage_pi_config(stage_dir, config)

        assert staged == 4
        assert "providers.acme.apiKey is not the expected env-var reference" in caplog.text

    def test_mismatched_provider_excluded_when_another_valid(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A mismatched provider entry is never staged, even when another
        enabled provider is valid — its apiKey points at another credential."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    # Mismatched: enmaas would authenticate with Acme's key.
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "rits/zai-org/glm-5-3", "name": "GLM"}],
                    },
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={"defaultProvider": "acme", "defaultModel": "turbo", "enabledModels": ["acme/turbo"]},
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        config = _pi_config(tmp_path, {"acme": ACME, "enmaas": ENMAAS})

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            caplog.at_level(logging.WARNING, logger="sandboxctl.create"),
        ):
            staged = stage_pi_config(stage_dir, config)

        assert staged == 4
        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        assert "enmaas" not in staged_models["providers"]
        assert "providers.enmaas.apiKey is not the expected env-var reference" in caplog.text
        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"

    def test_profile_scope_switches_host_default_to_valid_provider(self, tmp_path: Path) -> None:
        """A profile enabling only Acme drops EnMaaS and replaces the host's
        EnMaaS default with Acme's own model selection."""
        models = json.dumps(
            {
                "providers": {
                    "acme": {
                        "baseUrl": "https://acme.example/v1",
                        "apiKey": "${ACME_KEY}",
                        "models": [{"id": "turbo", "name": "Turbo"}],
                    },
                    "enmaas": {
                        "baseUrl": "https://api.enmaas.devshift.net/v1",
                        "apiKey": "${ENMAAS_KEY}",
                        "models": [{"id": "rits/zai-org/glm-5-3", "name": "GLM"}],
                    },
                }
            }
        )
        home = _write_pi_host(
            tmp_path,
            models=models,
            settings={
                "defaultProvider": "enmaas",
                "defaultModel": "rits/zai-org/glm-5-3",
                "enabledModels": ["enmaas/rits/zai-org/glm-5-3"],
            },
        )
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        profile = Profile(name="pi", opencode=OpencodeProfileConfig(enabled_providers=["acme"]))
        config = _pi_config(tmp_path, {"acme": ACME, "enmaas": ENMAAS})

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, config, profile)

        assert staged == 4
        staged_models = json.loads((stage_dir / ".pi" / "agent" / "models.json").read_text())
        assert set(staged_models["providers"]) == {"acme"}
        settings = json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text())
        assert settings["defaultProvider"] == "acme"
        assert settings["defaultModel"] == "turbo"
        assert settings["enabledModels"] == ["acme/turbo"]
        assert "rits/zai-org/glm-5-3" not in json.dumps(settings)

    def test_provider_with_matching_key_but_no_models_fails_loud(self, tmp_path: Path) -> None:
        """A credential-matched provider with no model definitions is not
        usable — fail clearly instead of applying EnMaaS model ids."""
        nomodels = CustomProviderConfig(
            base_url="https://nomodels.example/v1",
            api_key_env="NOMODELS_KEY",
        )
        models = json.dumps(
            {"providers": {"nomodels": {"baseUrl": "https://nomodels.example/v1", "apiKey": "${NOMODELS_KEY}"}}}
        )
        home = _write_pi_host(tmp_path, models=models, settings=None)
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="no usable models list"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path, {"nomodels": nomodels}))

        assert not (stage_dir / ".pi" / "agent" / "settings.json").exists()

    def test_settings_default_provider_not_in_models_fails_loud(self, tmp_path: Path) -> None:
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "${OPENAI_API_KEY}"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "ghost"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            pytest.raises(ValueError, match="defaultProvider 'ghost'"),
        ):
            stage_pi_config(stage_dir, _pi_config(tmp_path))

    def test_settings_default_provider_in_models_passes(self, tmp_path: Path) -> None:
        models = json.dumps(
            {
                "providers": {
                    "enmaas": {"baseUrl": "https://api.enmaas.devshift.net/v1", "apiKey": "${ENMAAS_KEY}"},
                    "openai": {"apiKey": "${OPENAI_API_KEY}"},
                }
            }
        )
        home = _write_pi_host(tmp_path, models=models, settings={"defaultProvider": "openai"})
        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()

        with patch("sandboxctl.create.Path.home", return_value=home):
            staged = stage_pi_config(stage_dir, _pi_config(tmp_path, openai_accounts=["default"]))

        assert staged == 4
        assert json.loads((stage_dir / ".pi" / "agent" / "settings.json").read_text()) == {"defaultProvider": "openai"}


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

        env_scripts = [s for s in scripts if "export ENMAAS_KEY=" in s]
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
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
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
            c.args[1] for c in mock_result.call_args_list if "base64 -d > /sandbox/.pi/agent/settings.json" in c.args[1]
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
        assert not any("base64 -d > /sandbox/.pi/agent/settings.json" in str(c) for c in mock_result.call_args_list)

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
                return_value=MagicMock(exit_code=0, stdout="merged\n", stderr=""),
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
        assert uploaded == {
            "/sandbox/.pi/agent/APPEND_SYSTEM.md",
            "/sandbox/.pi/agent/advisor.json",
            "/sandbox/.pi/agent/models.json",
            "/sandbox/.pi/agent/settings.json",
        }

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
            c.args[1] for c in mock_result.call_args_list if "base64 -d > /sandbox/.pi/agent/settings.json" in c.args[1]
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
        assert not any("base64 -d > /sandbox/.pi/agent/settings.json" in str(c) for c in mock_result.call_args_list)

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
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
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
            "mybox", "cd /sandbox/workspace/my-project && PI_OFFLINE=1 PI_TELEMETRY=0 pi --continue"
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


# ---------------------------------------------------------------------------
# doctor agent-aware re-push
# ---------------------------------------------------------------------------


class TestDoctorAgentAwarePush:
    """F4: the sandbox filesystem probe is the primary agent signal; the
    profile is only a fallback for inconclusive probes."""

    def _run_fix(self, cfg: MagicMock, *, probe: str | Exception, profile: MagicMock | None) -> tuple:
        from sandboxctl.doctor import fix_sandbox_credentials

        health_report = MagicMock(healthy=True)
        probe_kwargs: dict = {"side_effect": probe} if isinstance(probe, Exception) else {"return_value": probe}
        profile_kwargs: dict = (
            {"side_effect": FileNotFoundError("no profile")} if profile is None else {"return_value": profile}
        )
        with (
            patch("sandboxctl.doctor.diagnose", return_value=health_report),
            patch("sandboxctl.openshell.sandbox_exec_pipe", **probe_kwargs),
            patch("sandboxctl.create.push_pi_configuration") as mock_push,
            patch("sandboxctl.create._refresh_opencode_configuration") as mock_refresh,
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
            patch("sandboxctl.profile.load_profile", **profile_kwargs),
        ):
            results = fix_sandbox_credentials("mybox", cfg, checks=[])
        return results, mock_push, mock_refresh

    def test_pi_filesystem_with_missing_profile_refuses_repush(self) -> None:
        """A pi sandbox with no resolvable profile must not receive host config.

        Re-staging copies models.json; with an unknown credential scope that
        could push literal provider keys into a sandbox not entitled to them.
        """
        cfg = MagicMock()
        results, mock_push, mock_refresh = self._run_fix(cfg, probe="pi", profile=None)

        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert results[-1].success is False
        assert results[-1].name == "pi config"
        assert "left untouched" in results[-1].details
        assert "no profile" in results[-1].details

    def test_opencode_filesystem_keeps_opencode_repush(self) -> None:
        """F4: opencode sandbox unchanged — the probe wins even when the
        profile was edited to pi after creation."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"  # profile says pi, sandbox filesystem says opencode

        results, mock_push, mock_refresh = self._run_fix(cfg, probe="opencode", profile=profile)

        mock_refresh.assert_called_once_with("mybox", cfg, profile)
        mock_push.assert_not_called()
        assert results[-1].success is True
        assert results[-1].name == "opencode config"
        assert "OPENCODE_CONFIG_CONTENT re-injected" in results[-1].details

    def test_probe_failure_falls_back_to_profile(self) -> None:
        """F4: exec failure reads as unknown → the profile's agent wins."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "pi"

        results, mock_push, mock_refresh = self._run_fix(
            cfg, probe=RuntimeError("sandbox unreachable"), profile=profile
        )

        mock_push.assert_called_once_with("mybox", cfg, profile)
        mock_refresh.assert_not_called()
        assert results[-1].name == "pi config"

    def test_unknown_probe_without_profile_defaults_to_opencode(self) -> None:
        cfg = MagicMock()
        results, mock_push, mock_refresh = self._run_fix(cfg, probe="", profile=None)

        # The agent classification still defaults to opencode, but with no
        # loadable profile the re-injection is skipped (never a blind
        # fragment-free upsert) and surfaced as a failure.
        mock_refresh.assert_not_called()
        mock_push.assert_not_called()
        assert results[-1].name == "opencode config"
        assert results[-1].success is False
        assert "left untouched" in results[-1].details

    def test_probe_substring_does_not_match_pi(self) -> None:
        """A probe line like "pip 24.3" must NOT read as the pi agent — the
        probe matches the last non-empty stdout line exactly."""
        cfg = MagicMock()
        results, mock_push, mock_refresh = self._run_fix(cfg, probe="pip 24.3", profile=None)

        mock_push.assert_not_called()
        mock_refresh.assert_not_called()
        assert results[-1].name == "opencode config"
        assert results[-1].success is False

    def test_probe_with_motd_noise_still_matches(self) -> None:
        """Leading MOTD/noise lines don't defeat the probe: the last
        non-empty line is the agent signal."""
        cfg = MagicMock()
        profile = MagicMock()
        profile.agent = "opencode"
        noisy_probe = "Welcome to the sandbox\nLast login: yesterday\npi"
        results, mock_push, mock_refresh = self._run_fix(cfg, probe=noisy_probe, profile=profile)

        mock_push.assert_called_once_with("mybox", cfg, profile)
        mock_refresh.assert_not_called()
        assert results[-1].name == "pi config"

    def test_probe_noisy_opencode_line_wins_over_earlier_pi(self) -> None:
        """An earlier "pi" line is noise; only the final line counts."""
        cfg = MagicMock()
        results, mock_push, mock_refresh = self._run_fix(cfg, probe="spinning up\npi\nopencode", profile=None)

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
            patch("sandboxctl.create.push_pi_configuration", side_effect=RuntimeError("upload failed")),
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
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
            patch("sandboxctl.policy.resolve_policy_profile", return_value="mybox"),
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


class TestValidatePiModelsJson:
    """The shared models.json validator used by staging and doctor (#247)."""

    @staticmethod
    def _providers(providers: dict) -> dict:
        return resolved_custom_providers(OpencodeConfig(custom_providers=providers))

    def test_valid_returns_parsed_models_and_valid_ids(self, tmp_path: Path) -> None:
        models_src = tmp_path / "models.json"
        models_src.write_text(ENMAAS_MODELS_JSON)

        data, valid = validate_pi_models_json(models_src, self._providers({"enmaas": ENMAAS}))

        assert data["providers"]["enmaas"]["apiKey"] == "${ENMAAS_KEY}"
        assert valid == ["enmaas"]

    def test_valid_non_enmaas_provider(self, tmp_path: Path) -> None:
        models_src = tmp_path / "models.json"
        models_src.write_text(ACME_MODELS_JSON)

        data, valid = validate_pi_models_json(models_src, self._providers({"acme": ACME}))

        assert valid == ["acme"]
        assert data["providers"]["acme"]["apiKey"] == "${ACME_KEY}"

    def test_provider_without_models_is_not_valid(self, tmp_path: Path) -> None:
        nomodels = CustomProviderConfig(base_url="https://nomodels.example/v1", api_key_env="NOMODELS_KEY")
        models_src = tmp_path / "models.json"
        models_src.write_text(
            json.dumps(
                {"providers": {"nomodels": {"baseUrl": "https://nomodels.example/v1", "apiKey": "${NOMODELS_KEY}"}}}
            )
        )

        with pytest.raises(PiProviderError) as excinfo:
            validate_pi_models_json(models_src, self._providers({"nomodels": nomodels}))

        assert excinfo.value.markers == ["pi-models-nomodels"]
        assert "no usable models list" in str(excinfo.value)

    def test_missing_file_raises_filenotfound(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError, match="models.json"):
            validate_pi_models_json(tmp_path / "models.json", self._providers({"enmaas": ENMAAS}))

    def test_errors_are_value_errors_with_readiness_markers(self, tmp_path: Path) -> None:
        """Each failure class is a ValueError (staging's historical contract)
        carrying the marker(s) doctor reports — per provider."""
        cases = [
            ("{not json", PiModelsJsonError, ["pi-models-json"]),
            ("[]", PiModelsJsonError, ["pi-models-json"]),
            ('{"providers": {}}', PiProviderError, ["pi-provider-acme", "pi-provider-enmaas"]),
            (
                json.dumps({"providers": {"enmaas": {"apiKey": "sk-CANARY-123"}}}),
                PiProviderError,
                ["pi-provider-acme", "pi-apikey-enmaas"],
            ),
            (
                json.dumps({"providers": {"openai": {"apiKey": "${OPENAI_KEY}"}}}),
                PiProviderError,
                ["pi-provider-acme", "pi-provider-enmaas"],
            ),
        ]
        for content, exc_type, markers in cases:
            models_src = tmp_path / "models.json"
            models_src.write_text(content)
            with pytest.raises(ValueError) as excinfo:
                validate_pi_models_json(models_src, self._providers({"acme": ACME, "enmaas": ENMAAS}))
            assert isinstance(excinfo.value, exc_type)
            if isinstance(excinfo.value, PiProviderError):
                assert excinfo.value.markers == markers
            else:
                assert excinfo.value.readiness_marker == markers[0]
            # The literal key value must never reach the error message.
            assert "sk-CANARY-123" not in str(excinfo.value)
            models_src.unlink()
