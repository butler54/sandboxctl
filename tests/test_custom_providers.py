"""Tests for generic custom OpenAI-compatible providers (#178, #205)."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import zlib
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import pytest
import yaml

from sandboxctl.config import (
    CustomProviderConfig,
    OpencodeConfig,
    ResolvedCustomProvider,
    SandboxctlConfig,
    load_config,
    resolved_custom_providers,
)
from sandboxctl.create import (
    _planned_opencode_attachment_identity,
    _provider_plan_identity,
    composed_provider_rules_from_plans,
    create_sandbox,
    custom_provider_gateway_names,
    pi_versioned_api_key_env,
    plan_providers,
    post_launch_setup,
    provider_gateway_name,
    setup_providers,
)
from sandboxctl.doctor import CustomProvidersCheck
from sandboxctl.models import OpencodeProfileConfig, Profile
from sandboxctl.openshell import _PROVIDER_IDENTITY_LABEL, ProviderIdentity, SandboxError
from sandboxctl.provider_profiles import (
    OPEN_SHELL_PROVIDER_ID_MAX_LENGTH,
    PROVIDER_GATEWAY_ID_VERSION,
    bounded_provider_id,
    custom_provider_profile,
    kebab_provider_id,
)


@pytest.fixture(autouse=True)
def _benign_exec_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default success outcome for osh.sandbox_exec_pipe_result.

    Failure-loud injections (OPENCODE_CONFIG_CONTENT, auth.json) check the
    exec outcome; tests that don't care get a benign success so unpatched
    calls never reach a real gateway.
    """
    from sandboxctl import openshell as osh

    ok = MagicMock(exit_code=0, stdout="configured\n", stderr="")
    monkeypatch.setattr(osh, "sandbox_exec_pipe_result", MagicMock(return_value=ok))


MY_LLM = CustomProviderConfig(
    base_url="https://host.example.com/api/v1",
    display_name="My LLM",
    models=["llm-1", "llm-2"],
)


# ---------------------------------------------------------------------------
# Config parsing and validation
# ---------------------------------------------------------------------------


class TestCustomProviderConfig:
    def test_custom_provider_parses(self) -> None:
        oc = OpencodeConfig(
            custom_providers={
                "my-llm": CustomProviderConfig(
                    base_url="https://host.example.com/api/v1",
                    display_name="My LLM",
                    models=["llm-1"],
                    api_key_env="MY_OWN_KEY",
                    keychain_service="custom-service",
                )
            }
        )
        provider = oc.custom_providers["my-llm"]
        assert provider.base_url == "https://host.example.com/api/v1"
        assert provider.api_key_env == "MY_OWN_KEY"
        assert provider.keychain_service == "custom-service"

    def test_custom_provider_from_toml(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text(
            "[opencode]\n"
            "[opencode.custom_providers.my-llm]\n"
            'base_url = "https://host.example.com/api/v1"\n'
            'display_name = "My LLM"\n'
            'models = ["llm-1", "llm-2"]\n'
            "[opencode.custom_providers.other]\n"
            'base_url = "https://other.example.com:8443/v1"\n'
        )
        cfg = load_config(config_dir=tmp_path)
        assert cfg.opencode.custom_providers["my-llm"].models == ["llm-1", "llm-2"]
        assert cfg.opencode.custom_providers["other"].base_url == "https://other.example.com:8443/v1"

    def test_http_base_url_rejected(self) -> None:
        with pytest.raises(ValueError, match="must be an HTTPS URL"):
            OpencodeConfig(custom_providers={"my-llm": CustomProviderConfig(base_url="http://host.example.com/v1")})

    def test_url_without_host_rejected(self) -> None:
        with pytest.raises(ValueError, match="must be an HTTPS URL"):
            OpencodeConfig(custom_providers={"my-llm": CustomProviderConfig(base_url="https://")})

    def test_invalid_provider_id_rejected(self) -> None:
        with pytest.raises(ValueError, match="Invalid custom provider id"):
            OpencodeConfig(custom_providers={"My-LLM": CustomProviderConfig(base_url="https://host.example.com/v1")})
        with pytest.raises(ValueError, match="Invalid custom provider id"):
            OpencodeConfig(custom_providers={"a": CustomProviderConfig(base_url="https://host.example.com/v1")})
        with pytest.raises(ValueError, match="Invalid custom provider id"):
            OpencodeConfig(custom_providers={"a" * 40: CustomProviderConfig(base_url="https://host.example.com/v1")})

    def test_bad_api_key_env_rejected(self) -> None:
        with pytest.raises(ValueError, match="api_key_env"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(base_url="https://host.example.com/v1", api_key_env="lowercase")
                }
            )

    def test_bad_keychain_service_rejected(self) -> None:
        with pytest.raises(ValueError, match="keychain_service"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(
                        base_url="https://host.example.com/v1", keychain_service="svc; rm -rf"
                    )
                }
            )

    def test_invalid_model_ids_rejected(self) -> None:
        with pytest.raises(ValueError, match="Invalid model ID"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(base_url="https://host.example.com/v1", models=["Bad Model"])
                }
            )

    def test_namespaced_model_ids_accepted(self) -> None:
        """Namespaced upstream IDs (e.g. EnMaaS rits/zai-org/glm-5-3) are valid."""
        oc = OpencodeConfig(
            custom_providers={
                "enmaas": CustomProviderConfig(
                    base_url="https://api.enmaas.devshift.net/v1",
                    models=["rits/zai-org/glm-5-3", "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017"],
                )
            }
        )
        assert oc.custom_providers["enmaas"].models == [
            "rits/zai-org/glm-5-3",
            "rits/deepseek-ai/DeepSeek-V4.1-Flash-1017",
        ]

    def test_duplicate_model_ids_rejected(self) -> None:
        with pytest.raises(ValueError, match="must not contain duplicate"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(base_url="https://host.example.com/v1", models=["m", "m"])
                }
            )

    def test_zero_context_window_rejected(self) -> None:
        with pytest.raises(ValueError, match=r"context_windows\.llm-1.*positive integer"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(base_url="https://host.example.com/v1", context_windows={"llm-1": 0})
                }
            )

    def test_negative_context_window_rejected(self) -> None:
        with pytest.raises(ValueError, match=r"context_windows\.llm-1.*positive integer"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(
                        base_url="https://host.example.com/v1", context_windows={"llm-1": -1000000}
                    )
                }
            )

    def test_context_window_key_not_in_models_rejected(self) -> None:
        with pytest.raises(ValueError, match="not listed in.*models: llm-9"):
            OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(
                        base_url="https://host.example.com/v1",
                        models=["llm-1"],
                        context_windows={"llm-9": 1000000},
                    )
                }
            )

    def test_context_window_arbitrary_key_valid_without_models(self) -> None:
        oc = OpencodeConfig(
            custom_providers={
                "my-llm": CustomProviderConfig(
                    base_url="https://host.example.com/v1", context_windows={"any-model": 1000000}
                )
            }
        )
        assert oc.custom_providers["my-llm"].context_windows == {"any-model": 1000000}

    def test_context_window_valid_subset_accepted(self) -> None:
        oc = OpencodeConfig(
            custom_providers={
                "my-llm": CustomProviderConfig(
                    base_url="https://host.example.com/v1",
                    models=["llm-1", "llm-2"],
                    context_windows={"llm-1": 1000000},
                )
            }
        )
        provider = resolved_custom_providers(oc)["my-llm"]
        assert provider.context_windows == {"llm-1": 1000000}

    def test_model_dump_round_trip(self) -> None:
        oc = OpencodeConfig(
            custom_providers={"my-llm": MY_LLM},
        )
        data = json.loads(oc.model_dump_json())
        restored = OpencodeConfig(**data)
        assert restored.custom_providers["my-llm"].base_url == "https://host.example.com/api/v1"
        assert restored.custom_providers["my-llm"].models == ["llm-1", "llm-2"]


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


class TestResolvedCustomProviders:
    def test_defaults_materialized(self) -> None:
        oc = OpencodeConfig(custom_providers={"my-llm": CustomProviderConfig(base_url="https://host.example.com/v1")})
        provider = resolved_custom_providers(oc)["my-llm"]
        assert provider.display_name == "my-llm"
        assert provider.api_key_env == "MY_LLM_API_KEY"
        assert provider.keychain_service == "sandboxctl-my-llm-api-key"

    def test_matilda_flag_no_longer_materializes_builtin(self) -> None:
        """The legacy `matilda = true` shorthand was removed; it resolves nothing."""
        assert resolved_custom_providers(OpencodeConfig(matilda=True)) == {}

    def test_explicit_matilda_declaration_still_works(self) -> None:
        """An explicit generic declaration under the matilda id is an ordinary provider."""
        oc = OpencodeConfig(
            custom_providers={
                "matilda": CustomProviderConfig(
                    base_url="https://matilda.example.com/api/v1",
                    models=["my-matilda"],
                    api_key_env="MY_MATILDA_KEY",
                )
            },
        )
        resolved = resolved_custom_providers(oc)
        assert len(resolved) == 1
        matilda = resolved["matilda"]
        assert matilda.base_url == "https://matilda.example.com/api/v1"
        assert matilda.models == ("my-matilda",)
        assert matilda.api_key_env == "MY_MATILDA_KEY"
        assert matilda.display_name == "matilda"

    def test_no_providers(self) -> None:
        assert resolved_custom_providers(OpencodeConfig()) == {}

    def test_partial_mock_attributes_tolerated(self) -> None:
        """MagicMock-based configs (existing tests) resolve to no custom providers."""
        assert resolved_custom_providers(MagicMock()) == {}


# ---------------------------------------------------------------------------
# Provider profile builder
# ---------------------------------------------------------------------------


class TestCustomProviderProfile:
    def test_profile_schema(self) -> None:
        profile = yaml.safe_load(
            custom_provider_profile("my-llm", "My LLM", "https://host.example.com/api/v1", "MY_LLM_API_KEY")
        )
        assert profile["id"] == "my-llm"
        assert profile["display_name"] == "My LLM"
        assert profile["category"] == "inference"
        assert profile["inference_capable"] is True
        assert profile["credentials"][0]["env_vars"] == ["MY_LLM_API_KEY"]
        assert profile["credentials"][0]["auth_style"] == "bearer"
        assert profile["discovery"]["credentials"] == ["api_key"]
        # The URL path never lands in the endpoint — hostname parse only.
        assert profile["endpoints"] == [
            {
                "host": "host.example.com",
                "port": 443,
                "protocol": "rest",
                "access": "read-write",
                "enforcement": "enforce",
            }
        ]
        assert "/usr/local/bin/opencode" in profile["binaries"]
        # pi's interpreter rides along: the pi launcher is a node-shebang
        # script, so its kernel exec path must be allowlisted too.
        assert "/usr/bin/node" in profile["binaries"]

    def test_profile_explicit_port(self) -> None:
        profile = yaml.safe_load(custom_provider_profile("my-llm", "My LLM", "https://host.example.com:8443/v1", "K"))
        assert profile["endpoints"][0]["port"] == 8443

    def test_profile_normalizes_non_kebab_provider_id(self) -> None:
        """The profile builder never emits an id OpenShell rejects."""
        profile = yaml.safe_load(
            custom_provider_profile("my_llm", "My LLM", "https://host.example.com/api/v1", "MY_LLM_KEY")
        )
        assert profile["id"] == kebab_provider_id("my_llm")
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", profile["id"])
        assert profile["id"] != "my_llm"

    def test_profile_rejects_http(self) -> None:
        with pytest.raises(ValueError, match="HTTPS"):
            custom_provider_profile("my-llm", "My LLM", "http://host.example.com/v1", "K")


# ---------------------------------------------------------------------------
# setup_providers registration
# ---------------------------------------------------------------------------


def _config_with_custom_providers(tmp_path: Path) -> MagicMock:
    config = MagicMock(
        vertex_project_id="",
        keychain_github="sandboxctl-github-token",
        config_dir=tmp_path,
    )
    config.opencode = OpencodeConfig(custom_providers={"my-llm": MY_LLM})
    return config


def _resolved_provider(provider_id: str) -> ResolvedCustomProvider:
    """A provider object for ids that config validation would not accept."""
    return ResolvedCustomProvider(
        id=provider_id,
        display_name="Long Provider",
        base_url="https://example.openai.azure.com/v1",
        models=(),
        api_key_env="LONG_PROVIDER_API_KEY",
        keychain_service="sandboxctl-long-api-key",
    )


class TestBoundedProviderIds:
    """Generated ids must fit OpenShell 0.1.7's 64-char provider-type limit."""

    def test_reported_azure_pi_name_is_bounded(self) -> None:
        """``azure_openai_enterprise_proxy`` previously generated 65 chars."""
        provider = _resolved_provider("azure_openai_enterprise_proxy")
        env_var = pi_versioned_api_key_env(provider.api_key_env, provider.base_url, provider.id)
        name = provider_gateway_name(provider, "pi", env_var)

        assert len(name) == OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        assert name.startswith("azure-openai-enterprise-proxy")
        # The identity-bearing suffix survives, so two identities cannot
        # collapse just because their readable prefixes were truncated.
        payload = f"{PROVIDER_GATEWAY_ID_VERSION}\0pi\0{provider.id}\0{env_var}".encode()
        digest = f"{zlib.crc32(payload):08x}{zlib.crc32(payload[::-1]):08x}"
        assert name.endswith(f"-pi-v{PROVIDER_GATEWAY_ID_VERSION}-{digest}")
        assert name == provider_gateway_name(provider, "pi", env_var)

    def test_exact_boundary_is_untouched_and_over_boundary_is_bounded(self) -> None:
        at_limit = "a" * OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        over_limit = "a" * (OPEN_SHELL_PROVIDER_ID_MAX_LENGTH + 1)
        assert bounded_provider_id(at_limit) == at_limit
        assert len(bounded_provider_id(over_limit)) == OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        assert bounded_provider_id(over_limit) != at_limit
        assert bounded_provider_id(over_limit) == bounded_provider_id(over_limit)

        at_limit_provider = _resolved_provider(at_limit)
        assert provider_gateway_name(at_limit_provider, "opencode", at_limit_provider.api_key_env) == at_limit
        over_provider = _resolved_provider(over_limit)
        bounded = provider_gateway_name(over_provider, "opencode", over_provider.api_key_env)
        assert len(bounded) == OPEN_SHELL_PROVIDER_ID_MAX_LENGTH

    def test_over_limit_ids_stay_unique_and_stable(self) -> None:
        prefix = "a" * (OPEN_SHELL_PROVIDER_ID_MAX_LENGTH - 1)
        first = _resolved_provider(f"{prefix}b")
        second = _resolved_provider(f"{prefix}c")
        first_name = provider_gateway_name(first, "opencode", first.api_key_env)
        second_name = provider_gateway_name(second, "opencode", second.api_key_env)
        assert len(first_name) <= OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        assert len(second_name) <= OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        assert first_name != second_name
        assert first_name == provider_gateway_name(first, "opencode", first.api_key_env)
        assert second_name == provider_gateway_name(second, "opencode", second.api_key_env)

    def test_kebab_rewrite_keeps_spelling_digest_when_bounded(self) -> None:
        provider_id = "azure_openai_enterprise_proxy_" + "x" * 40
        bounded = kebab_provider_id(provider_id)
        spelling_digest = hashlib.sha256(provider_id.encode("utf-8")).hexdigest()[:12]
        assert len(bounded) == OPEN_SHELL_PROVIDER_ID_MAX_LENGTH
        assert bounded.endswith(spelling_digest)
        assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", bounded)

    def test_long_pi_plan_is_bounded_everywhere(self, tmp_path: Path) -> None:
        """Name, type, profile id, policy rule, and attachment map all agree."""
        provider_id = "azure_openai_enterprise_proxy"
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                provider_id: CustomProviderConfig(
                    base_url="https://example.openai.azure.com/v1",
                    api_key_env="AZURE_OPENAI_API_KEY",
                )
            }
        )
        profile = Profile(name="pi", agent="pi")
        resolved = resolved_custom_providers(config.opencode)[provider_id]
        env_var = pi_versioned_api_key_env(resolved.api_key_env, resolved.base_url, resolved.id)
        expected = provider_gateway_name(resolved, "pi", env_var)
        assert len(expected) == OPEN_SHELL_PROVIDER_ID_MAX_LENGTH

        plans = [plan for plan in plan_providers(config, profile=profile) if plan.create_type is not None]
        assert [plan.name for plan in plans] == [expected]
        plan = plans[0]
        assert plan.name == plan.create_type == plan.profile_id == expected
        assert plan.yaml_path == tmp_path / "providers" / f"{expected}.yaml"
        assert yaml.safe_load(plan.rendered)["id"] == expected
        assert composed_provider_rules_from_plans(plans) == {
            f"_provider_{expected}": {("example.openai.azure.com", 443)}
        }
        # Attachment records and profile scope stay keyed by the configured id.
        assert custom_provider_gateway_names(config, profile) == {provider_id: expected}
        assert set(_planned_opencode_attachment_identity(config, profile)) == {provider_id}

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == resolved.keychain_service else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            providers = setup_providers(config, profile=profile)

        assert providers == [expected]
        mock_import.assert_called_once()
        assert mock_import.call_args.args[1] == expected
        mock_create.assert_called_once_with(expected, expected, f"{env_var}=sk-custom", gateway=None, identity=ANY)


class TestSetupProviders:
    def test_custom_provider_imported_before_create(self, tmp_path: Path) -> None:
        config = _config_with_custom_providers(tmp_path)
        order: list[tuple[str, str]] = []

        def fake_import(path: Path, profile_id: str, **_kwargs: object) -> None:
            order.append(("import", profile_id))

        def fake_create(name: str, profile_type: str, *_args: object, **_kwargs: object) -> None:
            order.append(("create", name))

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import", side_effect=fake_import),
            patch("sandboxctl.create.osh.provider_create", side_effect=fake_create) as mock_create,
        ):
            providers = setup_providers(config)

        assert "my-llm" in providers
        # OpenShell 0.1 requires the profile to exist before provider creation (#181).
        assert order.index(("import", "my-llm")) < order.index(("create", "my-llm"))
        mock_create.assert_any_call("my-llm", "my-llm", "MY_LLM_API_KEY=sk-custom", gateway=None, identity=ANY)

        yaml_path = tmp_path / "providers" / "my-llm.yaml"
        assert yaml_path.exists()
        profile = yaml.safe_load(yaml_path.read_text())
        assert profile["id"] == "my-llm"
        assert profile["endpoints"][0]["host"] == "host.example.com"

    def test_custom_provider_profile_inherits_policy_tls_settings(self, tmp_path: Path) -> None:
        """tls/allow_uninspected_credentials from the profile policy sync into the
        composed provider profile (#218 incident 2, gateway >= 0.1.7 ambiguity
        validation): a tls: skip passthrough section for a provider host must
        reach the generated _provider_<id> endpoints, not only the hand-authored
        rule."""
        policy = tmp_path / "policy.yaml"
        policy.write_text(
            """\
network_policies:
  my-llm:
    endpoints:
      - host: host.example.com
        port: 443
        protocol: rest
        enforcement: enforce
        access: read-write
        tls: skip
        allow_uninspected_credentials: true
"""
        )
        config = _config_with_custom_providers(tmp_path)

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create"),
        ):
            setup_providers(config, policy)

        profile = yaml.safe_load((tmp_path / "providers" / "my-llm.yaml").read_text())
        endpoint = profile["endpoints"][0]
        assert endpoint["host"] == "host.example.com"
        assert endpoint["enforcement"] == "enforce"
        assert endpoint["tls"] == "skip"
        assert endpoint["allow_uninspected_credentials"] is True

    def test_missing_credential_fails_closed(self, tmp_path: Path) -> None:
        config = _config_with_custom_providers(tmp_path)
        with (
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            pytest.raises(RuntimeError, match="credential sandboxctl-my-llm-api-key was not found"),
        ):
            setup_providers(config)
        mock_create.assert_not_called()

    def test_out_of_scope_provider_without_credential_is_not_registered(self, tmp_path: Path) -> None:
        """#240: an excluded provider cannot abort create by lacking a key."""
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM})
        profile = Profile(
            name="test",
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]),
        )

        def credential_for(service: str, account: str) -> str | None:
            return "sk-enmaas" if service == "sandboxctl-enmaas-api-key" else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for) as mock_get,
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            providers = setup_providers(config, profile=profile)

        assert providers == ["enmaas"]
        mock_create.assert_called_once_with("enmaas", "enmaas", "ENMAAS_KEY=sk-enmaas", gateway=None, identity=ANY)
        imported = [call.args[1] for call in mock_import.call_args_list]
        assert imported == ["enmaas"]
        # The out-of-scope provider is never read, imported, registered, or attached.
        requested = [call.args[0] for call in mock_get.call_args_list]
        assert "sandboxctl-my-llm-api-key" not in requested
        assert not (tmp_path / "providers" / "my-llm.yaml").exists()

    def test_pi_provider_registers_versioned_env(self, tmp_path: Path) -> None:
        """The gateway provider profile/env match pi's generated reference."""
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(name="pi", agent="pi")
        resolved = resolved_custom_providers(config.opencode)["my-llm"]
        expected = pi_versioned_api_key_env(resolved.api_key_env, resolved.base_url, resolved.id)
        expected_name = provider_gateway_name(resolved, "pi", expected)
        assert expected_name != "my-llm"

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            setup_providers(config, profile=profile)

        mock_create.assert_any_call(expected_name, expected_name, f"{expected}=sk-custom", gateway=None, identity=ANY)
        profile_yaml = yaml.safe_load((tmp_path / "providers" / f"{expected_name}.yaml").read_text())
        assert profile_yaml["id"] == expected_name
        assert profile_yaml["credentials"][0]["env_vars"] == [expected]
        # pi has its own profile id; the canonical OpenCode profile is untouched.
        assert not (tmp_path / "providers" / "my-llm.yaml").exists()

    def test_pi_and_opencode_same_endpoint_use_distinct_gateway_providers(self, tmp_path: Path) -> None:
        """Both agents may target one endpoint without sharing a provider identity.

        pi's credential reference is endpoint-versioned while OpenCode's is the
        configured name; a shared gateway provider name would make the second
        agent fail identity verification (or attach the wrong credential).
        """
        config = _config_with_custom_providers(tmp_path)
        opencode_profile = Profile(name="oc", agent="opencode")
        pi_profile = Profile(name="pi", agent="pi")
        opencode_plan = next(p for p in plan_providers(config, profile=opencode_profile) if p.name == "my-llm")
        pi_plan = next(
            p for p in plan_providers(config, profile=pi_profile) if p.create_type is not None and p.name != "my-llm"
        )

        assert opencode_plan.name == "my-llm"
        assert pi_plan.name != opencode_plan.name
        # Distinct credential references must own distinct provider profiles:
        # sharing one profile id let either agent's import rewrite the other's
        # credential declaration and composed egress policy.
        assert opencode_plan.profile_id == opencode_plan.create_type == "my-llm"
        assert pi_plan.profile_id == pi_plan.create_type == pi_plan.name
        assert opencode_plan.yaml_path != pi_plan.yaml_path
        opencode_identity = _provider_plan_identity(opencode_plan)
        pi_identity = _provider_plan_identity(pi_plan)
        assert opencode_identity is not None and pi_identity is not None
        assert opencode_identity.endpoints == pi_identity.endpoints
        assert opencode_identity.credential_keys != pi_identity.credential_keys
        assert opencode_identity.digest() != pi_identity.digest()

        rules = composed_provider_rules_from_plans([opencode_plan, pi_plan])
        assert set(rules) == {f"_provider_{opencode_plan.name}", f"_provider_{pi_plan.name}"}
        assert all(endpoints == {("host.example.com", 443)} for endpoints in rules.values())
        assert _planned_opencode_attachment_identity(config, opencode_profile) == {
            "my-llm": ("https://host.example.com/api/v1", "MY_LLM_API_KEY")
        }

        # Stateful fake gateway: reuse verification sees both distinct entries
        # and each create records the identity it was given.
        entries: list[dict] = []

        def fake_list(_gateway: str | None = None) -> list[dict]:
            return [dict(entry) for entry in entries]

        def fake_create(
            name: str,
            profile_type: str,
            credential: str = "",
            *,
            identity: ProviderIdentity | None = None,
            **_kwargs: object,
        ) -> None:
            if identity is None:
                raise AssertionError("custom providers must pass an identity")
            for entry in entries:
                if entry["name"] == name:
                    from sandboxctl.openshell import _assert_provider_identity

                    _assert_provider_identity(name, entry, identity)
                    return
            entries.append(
                {
                    "name": name,
                    "type": profile_type,
                    "credential_keys": [credential.split("=", 1)[0]],
                    "config_keys": [],
                    "labels": {_PROVIDER_IDENTITY_LABEL: identity.digest()},
                }
            )

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.openshell._provider_list_entries", side_effect=fake_list),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create", side_effect=fake_create),
        ):
            assert setup_providers(config, profile=opencode_profile) == ["my-llm"]
            assert setup_providers(config, profile=pi_profile) == [pi_plan.name]

        assert {entry["name"] for entry in entries} == {"my-llm", pi_plan.name}
        assert {tuple(entry["credential_keys"]) for entry in entries} == {
            ("MY_LLM_API_KEY",),
            (pi_identity.credential_keys[0],),
        }
        # Creating pi after OpenCode (or vice versa) must not rewrite the other
        # agent's profile file: ids, credentials, and endpoints stay isolated.
        opencode_profile_yaml = yaml.safe_load((tmp_path / "providers" / "my-llm.yaml").read_text())
        pi_profile_yaml = yaml.safe_load((tmp_path / "providers" / f"{pi_plan.name}.yaml").read_text())
        assert opencode_profile_yaml["id"] == "my-llm"
        assert opencode_profile_yaml["credentials"][0]["env_vars"] == ["MY_LLM_API_KEY"]
        assert pi_profile_yaml["id"] == pi_plan.name
        assert pi_profile_yaml["credentials"][0]["env_vars"] == [pi_identity.credential_keys[0]]
        assert opencode_profile_yaml["endpoints"] == pi_profile_yaml["endpoints"]

    def test_non_kebab_ids_use_collision_safe_gateway_and_profile_ids(self, tmp_path: Path) -> None:
        """Configured ids with '_' or '.' still produce OpenShell-safe ids.

        Distinct configured ids must not converge on the same gateway provider
        even when their kebab-case forms match: ``my_llm`` and ``my-llm`` are
        separate providers and must stay separate everywhere (profile file,
        provider name, composed policy, credential).
        """
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                "my_llm": CustomProviderConfig(base_url="https://underscore.example.com/v1", api_key_env="MY_LLM_KEY"),
                "my-llm": CustomProviderConfig(base_url="https://dashed.example.com/v1", api_key_env="MY_DASHED_KEY"),
                "my.llm": CustomProviderConfig(base_url="https://dotted.example.com/v1", api_key_env="MY_DOTTED_KEY"),
            }
        )
        profile = Profile(name="oc", agent="opencode")
        plans = plan_providers(config, profile=profile)
        custom_plans = [plan for plan in plans if plan.create_type is not None]
        expected_names = {
            kebab_provider_id("my_llm"),
            kebab_provider_id("my-llm"),
            kebab_provider_id("my.llm"),
        }
        assert {plan.name for plan in custom_plans} == expected_names
        assert len(expected_names) == 3
        assert kebab_provider_id("my_llm") != "my-llm"
        assert kebab_provider_id("my_llm") != kebab_provider_id("my.llm")

        for plan in custom_plans:
            # OpenShell profile ids and ids derived from them are strict
            # lowercase kebab-case (no '_' or '.').
            assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", plan.name)
            assert plan.profile_id == plan.create_type == plan.name
            assert plan.yaml_path == tmp_path / "providers" / f"{plan.name}.yaml"

        # A rewritten gateway name still maps back to its configured provider
        # id, so attachment records and policy scope stay keyed by the id the
        # user (and OpenCode) knows.
        assert custom_provider_gateway_names(config, profile) == {
            "my_llm": kebab_provider_id("my_llm"),
            "my-llm": "my-llm",
            "my.llm": kebab_provider_id("my.llm"),
        }
        assert set(_planned_opencode_attachment_identity(config, profile)) == {"my_llm", "my-llm", "my.llm"}
        assert set(composed_provider_rules_from_plans(custom_plans)) == {f"_provider_{name}" for name in expected_names}

        def credential_for(service: str, account: str) -> str | None:
            return None if service == config.keychain_github else "sk-custom"

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            providers = setup_providers(config, profile=profile)

        assert set(providers) == expected_names
        assert {call.args[1] for call in mock_import.call_args_list} == expected_names
        assert {call.args[0] for call in mock_create.call_args_list} == expected_names
        for name in expected_names:
            profile_yaml = yaml.safe_load((tmp_path / "providers" / f"{name}.yaml").read_text())
            assert profile_yaml["id"] == name

    def test_versioned_pi_gateway_coexists_with_legacy_pinned_provider(self, tmp_path: Path) -> None:
        """An old-version pi provider stays pinned while the new identity is created.

        Older sandboxctl versions registered the agent-scoped gateway under
        the same name but with the canonical provider id as its *profile type*.
        Reusing that name would make identity verification attempt to replace a
        pinned provider. The versioned name must avoid the collision entirely.
        """
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(name="pi", agent="pi")
        resolved = resolved_custom_providers(config.opencode)["my-llm"]
        env_var = pi_versioned_api_key_env(resolved.api_key_env, resolved.base_url, resolved.id)
        legacy_name = f"{resolved.id}-pi-{zlib.crc32(f'pi\\0{resolved.id}\\0{env_var}'.encode()):08x}"
        plan = next(
            plan
            for plan in plan_providers(config, profile=profile)
            if plan.create_type is not None and plan.name != "my-llm"
        )
        assert plan.name != legacy_name
        assert f"-v{PROVIDER_GATEWAY_ID_VERSION}-" in plan.name
        assert plan.profile_id == plan.create_type == plan.name

        legacy_entry = {
            "name": legacy_name,
            "type": resolved.id,
            "credential_keys": [env_var],
            "config_keys": [],
            "labels": {},
        }

        def fake_list(_gateway: str | None = None) -> list[dict]:
            return [dict(legacy_entry)]

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == resolved.keychain_service else None

        with (
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.openshell._provider_list_entries", side_effect=fake_list),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            assert setup_providers(config, profile=profile) == [plan.name]

        mock_create.assert_called_once_with(plan.name, plan.name, f"{env_var}=sk-custom", gateway=None, identity=ANY)
        # The legacy provider is untouched: it remains pinned by the old
        # sandbox and is not deleted or mistaken for the requested identity.
        assert legacy_entry["name"] == legacy_name
        assert legacy_entry["type"] != plan.create_type

    def test_rejected_endpoint_change_has_no_profile_side_effects(self, tmp_path: Path) -> None:
        """A pinned provider mismatch fails before the global profile is written/imported."""
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(name="test", agent="opencode")
        plans = plan_providers(config, profile=profile)
        custom_plans = [plan for plan in plans if plan.create_type == "my-llm"]
        assert len(custom_plans) == 1 and custom_plans[0].name == "my-llm"

        old_identity = ProviderIdentity(
            provider_type="my-llm",
            credential_keys=("MY_LLM_API_KEY",),
            endpoints=(("old.example.com", "443", "", "rest"),),
        )
        existing = [
            {
                "name": "my-llm",
                "type": "my-llm",
                "credential_keys": ["MY_LLM_API_KEY"],
                "config_keys": [],
                "labels": {_PROVIDER_IDENTITY_LABEL: old_identity.digest()},
            }
        ]

        with (
            patch("sandboxctl.create.get_credential", return_value="sk-custom"),
            patch("sandboxctl.openshell._provider_list_entries", return_value=existing),
            # The gateway refuses the replacement because a running sandbox
            # pins the provider.
            patch(
                "sandboxctl.openshell._run",
                return_value=MagicMock(returncode=1, stdout="", stderr="provider is pinned"),
            ),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            pytest.raises(SandboxError, match="pinned or the gateway refused"),
        ):
            setup_providers(config, profile=profile, plans=plans)

        mock_import.assert_not_called()
        mock_create.assert_not_called()
        assert not (tmp_path / "providers" / "my-llm.yaml").exists()

    def test_unpinned_endpoint_change_replaces_provider_and_profile(self, tmp_path: Path) -> None:
        """An unpinned mismatched provider is verified-deleted, then recreated."""
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(name="test", agent="opencode")
        plans = plan_providers(config, profile=profile)
        old_identity = ProviderIdentity(
            provider_type="my-llm",
            credential_keys=("MY_LLM_API_KEY",),
            endpoints=(("old.example.com", "443", "", "rest"),),
        )
        existing = [
            {
                "name": "my-llm",
                "type": "my-llm",
                "credential_keys": ["MY_LLM_API_KEY"],
                "config_keys": [],
                "labels": {_PROVIDER_IDENTITY_LABEL: old_identity.digest()},
            }
        ]
        lookups = [[*existing], []]

        with (
            patch("sandboxctl.create.get_credential", return_value="sk-custom"),
            patch("sandboxctl.openshell._provider_list_entries", side_effect=lambda _gateway=None: lookups.pop(0)),
            patch("sandboxctl.openshell._run", return_value=MagicMock(returncode=0, stdout="", stderr="")),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            assert setup_providers(config, profile=profile, plans=plans) == ["my-llm"]

        mock_import.assert_called_once()
        mock_create.assert_called_once()
        new_profile = yaml.safe_load((tmp_path / "providers" / "my-llm.yaml").read_text())
        assert new_profile["endpoints"][0]["host"] == "host.example.com"

    def test_unlabelled_unpinned_provider_is_replaced(self, tmp_path: Path) -> None:
        """Upgrading a provider that predates identity labels needs no manual delete."""
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(name="test", agent="opencode")
        plans = plan_providers(config, profile=profile)
        existing = [
            {
                "name": "my-llm",
                "type": "my-llm",
                "credential_keys": ["MY_LLM_API_KEY"],
                "config_keys": [],
            }
        ]
        lookups = [[*existing], []]

        with (
            patch("sandboxctl.create.get_credential", return_value="sk-custom"),
            patch("sandboxctl.openshell._provider_list_entries", side_effect=lambda _gateway=None: lookups.pop(0)),
            patch("sandboxctl.openshell._run", return_value=MagicMock(returncode=0, stdout="", stderr="")),
            patch("sandboxctl.create.osh.provider_profile_import") as mock_import,
            patch("sandboxctl.create.osh.provider_create") as mock_create,
        ):
            assert setup_providers(config, profile=profile, plans=plans) == ["my-llm"]

        mock_import.assert_called_once()
        mock_create.assert_called_once()

    def test_enabled_provider_without_credential_still_fails_closed(self, tmp_path: Path) -> None:
        """#205 remains: an in-scope provider with no key aborts before create."""
        config = _config_with_custom_providers(tmp_path)
        profile = Profile(
            name="test",
            opencode=OpencodeProfileConfig(enabled_providers=["my-llm"]),
        )
        with (
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create") as mock_create,
            pytest.raises(RuntimeError, match="credential sandboxctl-my-llm-api-key was not found"),
        ):
            setup_providers(config, profile=profile)
        mock_create.assert_not_called()

    def test_create_does_not_abort_on_out_of_scope_missing_key(self, tmp_path: Path) -> None:
        """#240 end-to-end: the excluded provider is neither registered nor attached."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM}),
        )
        profile = Profile(
            name="test",
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]),
        )

        def credential_for(service: str, account: str) -> str | None:
            return "sk-enmaas" if service == "sandboxctl-enmaas-api-key" else None

        with (
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.create.stage_skills", return_value=0),
            patch("sandboxctl.create.stage_agents", return_value=0),
            patch("sandboxctl.create.stage_opencode_config", return_value=False),
            patch("sandboxctl.create.stage_opencode_plugins", return_value=0),
            patch("sandboxctl.create.stage_opencode_agents", return_value=0),
            patch("sandboxctl.create.stage_opencode_commands", return_value=0),
            patch("sandboxctl.create.resolve_build_context", return_value=(tmp_path, None)),
            patch("sandboxctl.create.get_credential", side_effect=credential_for),
            patch("sandboxctl.create.osh.verify_provider_reuse", return_value=False),
            patch("sandboxctl.create.osh.provider_profile_import"),
            patch("sandboxctl.create.osh.provider_create"),
            patch("sandboxctl.create.osh.ssh_alias_ambiguity", return_value=None),
            patch("sandboxctl.create.osh.sandbox_create") as mock_create,
            patch("sandboxctl.create.osh.policy_set"),
            patch("sandboxctl.create.osh.update_local_ssh_config"),
            patch("sandboxctl.create.post_launch_setup"),
            patch("sandboxctl.create.clone_repos", return_value=[]),
            patch("sandboxctl.create.generate_workspace"),
        ):
            create_sandbox(profile, config, open_editor=False)

        assert mock_create.call_args.kwargs["providers"] == ["enmaas"]


# ---------------------------------------------------------------------------
# post_launch_setup
# ---------------------------------------------------------------------------


def _post_launch_config(tmp_path: Path, opencode: OpencodeConfig) -> MagicMock:
    config = MagicMock(
        vertex_project_id="",
        vertex_region="global",
        providers=MagicMock(vertex_region="global"),
        ca_bundle=None,
        ca_paths=[],
        keychain_gitlab="sandboxctl-gitlab-token",
    )
    config.opencode = opencode
    return config


class TestPostLaunchSetup:
    def test_custom_provider_env_and_provider_block(self, tmp_path: Path) -> None:
        config = _post_launch_config(tmp_path, OpencodeConfig(custom_providers={"my-llm": MY_LLM}))
        profile = Profile(name="test", mlflow=False)

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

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

        scripts = _all_scripts(mock_pipe, mock_result)
        # API key is injected as MY_LLM_API_KEY, base64-encoded (never plaintext).
        env_scripts = [s for s in scripts if "MY_LLM_API_KEY=" in s]
        assert len(env_scripts) == 1
        assert "sk-custom" not in env_scripts[0]

        # The provider block lands in the OPENCODE_CONFIG_CONTENT patch.
        cfg_script = next(call.args[1] for call in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(call))
        encoded = next(tok for tok in cfg_script.split() if tok.startswith("eyJ"))
        providers = json.loads(base64.b64decode(encoded))["provider"]
        block = providers["my-llm"]
        assert block["npm"] == "@ai-sdk/openai-compatible"
        assert block["name"] == "My LLM"
        assert block["options"]["baseURL"] == "https://host.example.com/api/v1"
        assert block["options"]["apiKey"] == "{env:MY_LLM_API_KEY}"
        assert list(block["models"]) == ["llm-1", "llm-2"]

    def test_missing_credential_fails_closed(self, tmp_path: Path) -> None:
        config = _post_launch_config(tmp_path, OpencodeConfig(custom_providers={"my-llm": MY_LLM}))
        profile = Profile(name="test", mlflow=False)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.create.get_credential", return_value=None),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
            pytest.raises(RuntimeError, match="Custom provider 'my-llm'.*sandboxctl-my-llm-api-key"),
        ):
            post_launch_setup("mybox", profile, config)


# ---------------------------------------------------------------------------
# Credential scoping to profile-enabled providers (#240)
# ---------------------------------------------------------------------------

ENMAAS = CustomProviderConfig(
    base_url="https://enmaas.example.com/api/v1",
    display_name="EnMaaS",
    models=["glm-5"],
    api_key_env="ENMAAS_KEY",
)


def _ok_result() -> MagicMock:
    return MagicMock(exit_code=0, stdout="configured\n", stderr="")


def _live_absent_result(_name: str, script: str) -> MagicMock:
    """Live provider identity probe: no generated config yet (first push)."""
    if "sandboxctl-opencode-identity-probe" in script:
        return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")
    if "/sandbox/.pi/agent/models.json" in script:
        return MagicMock(exit_code=0, stdout="__sandboxctl_pi_file_absent__\n", stderr="")
    return _ok_result()


def _all_scripts(mock_pipe: MagicMock, mock_result: MagicMock) -> list[str]:
    """Upserts now go through the checked result helper; collect both."""
    return [call.args[1] for call in mock_pipe.call_args_list] + [call.args[1] for call in mock_result.call_args_list]


def _scoped_config(tmp_path: Path) -> SandboxctlConfig:
    """Host config with two custom providers and two OpenAI accounts."""
    return _post_launch_config(
        tmp_path,
        OpencodeConfig(
            custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM},
            openai_accounts=["work", "personal"],
        ),
    )


def _all_credentials_present(service: str, account: str) -> str | None:
    """Every configured service has a key — absence in the sandbox proves scoping."""
    return {
        "sandboxctl-enmaas-api-key": "sk-enmaas",
        "sandboxctl-my-llm-api-key": "sk-llm",
        "sandboxctl-openai-work": "sk-work",
        "sandboxctl-openai-personal": "sk-personal",
    }.get(service)


class TestCredentialScoping:
    """#240: only credentials for profile-enabled providers reach the sandbox."""

    def test_allowlist_scopes_secrets_but_not_provider_blocks(self, tmp_path: Path) -> None:
        """enabled_providers=["enmaas"] → only ENMAAS_KEY injected (#240)."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch(
                "sandboxctl.openshell.sandbox_exec_pipe_result",
                return_value=MagicMock(exit_code=0, stdout="configured\n", stderr=""),
            ) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present) as mock_get,
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        env_scripts = [s for s in scripts if "ENMAAS_KEY=" in s]
        assert len(env_scripts) == 1
        # Out-of-scope secrets never reach any exec script.
        assert not any("MY_LLM_API_KEY=" in s for s in scripts)
        assert not any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert not any("OPENAI_API_KEY_PERSONAL=" in s for s in scripts)
        assert not any("OPENAI_API_KEY=" in s for s in scripts)
        # Their keychain entries are never even read.
        requested = [call.args[0] for call in mock_get.call_args_list]
        assert "sandboxctl-my-llm-api-key" not in requested
        assert "sandboxctl-openai-work" not in requested
        assert "sandboxctl-openai-personal" not in requested
        # Provider-block generation is unchanged: every configured provider
        # still lands in the patch (visibility is the runtime allowlist's job).
        cfg_script = next(c.args[1] for c in mock_result.call_args_list if "OPENCODE_CONFIG_CONTENT" in str(c))
        encoded = next(tok for tok in cfg_script.split() if tok.startswith("eyJ"))
        providers = json.loads(base64.b64decode(encoded))["provider"]
        assert set(providers) == {"enmaas", "my-llm", "openai-work", "openai-personal"}

    def test_disabled_providers_win_over_allowlist(self, tmp_path: Path) -> None:
        """A provider listed in both enabled and disabled is excluded (#240)."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas", "my-llm"], disabled_providers=["my-llm"]),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("ENMAAS_KEY=" in s for s in scripts)
        assert not any("MY_LLM_API_KEY=" in s for s in scripts)

    def test_empty_allowlist_injects_everything(self, tmp_path: Path) -> None:
        """Empty enabled_providers keeps the pre-#240 behavior: inject all."""
        config = _scoped_config(tmp_path)
        profile = Profile(name="test", mlflow=False, opencode=OpencodeProfileConfig(enabled_providers=[]))

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("ENMAAS_KEY=" in s for s in scripts)
        assert any("MY_LLM_API_KEY=" in s for s in scripts)
        assert any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert any("OPENAI_API_KEY_PERSONAL=" in s for s in scripts)
        assert any("OPENAI_API_KEY=" in s and "base64" in s for s in scripts)

    def test_first_account_aliases_are_scoped_individually(self, tmp_path: Path) -> None:
        """Enabling only built-in ``openai`` injects OPENAI_API_KEY, not the named alias."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["openai"]),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        # The first account still backs the built-in provider.
        assert any("OPENAI_API_KEY=" in s and "base64" in s for s in scripts)
        # But its named alias is out of scope and never injected.
        assert not any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert not any("OPENAI_API_KEY_PERSONAL=" in s for s in scripts)

    def test_named_openai_alias_does_not_require_builtin_alias(self, tmp_path: Path) -> None:
        """Enabling only ``openai-work`` injects its key without OPENAI_API_KEY."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["openai-work"]),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert not any("OPENAI_API_KEY=" in s for s in scripts)
        assert not any("OPENAI_API_KEY_PERSONAL=" in s for s in scripts)

    def test_disabling_one_alias_keeps_the_other_alias_key(self, tmp_path: Path) -> None:
        """Disabling built-in ``openai`` must not suppress the named account (#240)."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(
                enabled_providers=["openai", "openai-work"],
                disabled_providers=["openai"],
            ),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("OPENAI_API_KEY_WORK=" in s for s in scripts)
        assert not any("OPENAI_API_KEY=" in s for s in scripts)

    def test_go_credentials_respect_scope(self, tmp_path: Path) -> None:
        """go = true is scoped by the allowlist like every other credential (#240)."""
        config = _post_launch_config(tmp_path, OpencodeConfig(go=True))
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]),
        )

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.create._inject_opencode_auth_content") as mock_auth,
            patch("sandboxctl.create.get_credential", side_effect=_all_credentials_present) as mock_get,
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        mock_auth.assert_not_called()
        assert not any("sandboxctl-opencode-go" == call.args[0] for call in mock_get.call_args_list)
        scripts = [call.args[1] for call in mock_pipe.call_args_list]
        assert not any("auth.json" in s for s in scripts)

    def test_go_credentials_injected_when_enabled(self, tmp_path: Path) -> None:
        config = _post_launch_config(tmp_path, OpencodeConfig(go=True))
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["opencode-go"]),
        )

        def credentials_with_go(service: str, account: str) -> str | None:
            if service == "sandboxctl-opencode-go":
                return "sk-go"
            return _all_credentials_present(service, account)

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.create._inject_opencode_auth_content") as mock_auth,
            patch("sandboxctl.create.get_credential", side_effect=credentials_with_go),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)

        mock_auth.assert_called_once_with("mybox", {"opencode-go": {"type": "api", "key": "sk-go"}})

    def test_out_of_scope_missing_credential_does_not_fail(self, tmp_path: Path) -> None:
        """Fail-closed (#205) only applies to providers the profile enables."""
        config = _scoped_config(tmp_path)
        profile = Profile(
            name="test",
            mlflow=False,
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]),
        )

        def only_enmaas(service: str, account: str) -> str | None:
            return "sk-enmaas" if service == "sandboxctl-enmaas-api-key" else None

        with (
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
            patch("sandboxctl.create.get_credential", side_effect=only_enmaas),
            patch("sandboxctl.create.Path.home", return_value=tmp_path / "nohome"),
            patch("sandboxctl.context.restore_claude_context", return_value=False),
        ):
            post_launch_setup("mybox", profile, config)  # must not raise

        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("ENMAAS_KEY=" in s for s in scripts)


# ---------------------------------------------------------------------------
# setup_cmd provider registration mirror
# ---------------------------------------------------------------------------


class TestSetupCmdProviders:
    def test_custom_provider_registered(self, tmp_path: Path) -> None:
        from sandboxctl.setup_cmd import _setup_providers

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        order: list[tuple[str, str]] = []

        def fake_import(path: Path, profile_id: str, **_kwargs: object) -> None:
            order.append(("import", profile_id))

        def fake_create(name: str, profile_type: str, *_args: object, **_kwargs: object) -> None:
            order.append(("create", name))

        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False),
            patch("sandboxctl.setup_cmd.provider_profile_import", side_effect=fake_import),
            patch("sandboxctl.setup_cmd.provider_delete") as mock_delete,
            patch("sandboxctl.setup_cmd.provider_create", side_effect=fake_create) as mock_create,
            patch("sandboxctl.setup_cmd.get_credential", return_value="sk-custom"),
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
        ):
            _setup_providers(config, None)

        assert order.index(("import", "my-llm")) < order.index(("create", "my-llm"))
        mock_delete.assert_called_once_with("my-llm")
        mock_create.assert_called_once_with("my-llm", "my-llm", "MY_LLM_API_KEY=sk-custom", identity=ANY)
        assert (tmp_path / "providers" / "my-llm.yaml").exists()
        assert any("my-llm: configured" in str(call) for call in mock_echo.call_args_list)

    def test_custom_provider_skipped_without_credential(self, tmp_path: Path) -> None:
        from sandboxctl.setup_cmd import _setup_providers

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with (
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.provider_profile_import") as mock_import,
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.get_credential", return_value=None),
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
        ):
            _setup_providers(config, None)

        mock_import.assert_not_called()
        mock_create.assert_not_called()
        assert any("no keychain entry" in str(call) for call in mock_echo.call_args_list)


class TestReservedGatewayProviderNames:
    """Custom providers must not shadow built-in gateway providers."""

    RESERVED = ("github", "google-vertex-ai", "vertex-claude", "anthropic-direct", "anthropic")

    @pytest.mark.parametrize("provider_id", RESERVED)
    def test_plan_rejects_reserved_custom_provider_before_mutation(self, tmp_path: Path, provider_id: str) -> None:
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                provider_id: CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                )
            }
        )

        with (
            patch("sandboxctl.create.get_credential", return_value="token"),
            pytest.raises(SandboxError, match="reserved built-in gateway provider"),
        ):
            plan_providers(config, profile=Profile(name="oc"))

        # Planning is pure: nothing was written even though the built-in
        # GitHub provider would also have been registered.
        assert not (tmp_path / "providers").exists()

    def test_anthropic_profile_type_cannot_replace_builtin_direct_provider(self, tmp_path: Path) -> None:
        """The upstream ``anthropic`` profile type is built in, like its name."""
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                "anthropic": CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                )
            }
        )

        with (
            patch(
                "sandboxctl.create.get_credential",
                side_effect=lambda service, account: "sk-ant" if account == "anthropic-api-key" else None,
            ),
            pytest.raises(SandboxError, match="reserved built-in gateway provider"),
        ):
            plan_providers(config, profile=Profile(name="oc"))

        # The built-in direct-Anthropic provider imports the upstream profile
        # type; a custom profile with that id must never be written over it.
        assert not (tmp_path / "providers" / "anthropic.yaml").exists()

    def test_active_reserved_custom_provider_is_still_rejected(self, tmp_path: Path) -> None:
        """Scoping must not weaken the check when an OpenCode profile uses it."""
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                "github": CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                )
            }
        )
        profile = Profile(name="oc", opencode=OpencodeProfileConfig(enabled_providers=["github"]))

        with (
            patch("sandboxctl.create.get_credential", return_value=None),
            pytest.raises(SandboxError, match="reserved built-in gateway provider"),
        ):
            plan_providers(config, profile=profile)

    def test_out_of_scope_reserved_custom_provider_does_not_block_plan(self, tmp_path: Path) -> None:
        """A pi-only reserved id must not break an unrelated OpenCode profile."""
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                "my-llm": MY_LLM,
                "github": CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                ),
            }
        )
        profile = Profile(name="oc", opencode=OpencodeProfileConfig(enabled_providers=["my-llm"]))

        with patch("sandboxctl.create.get_credential", return_value=None):
            plans = plan_providers(config, profile=profile)

        custom = [plan for plan in plans if plan.create_type is not None]
        assert [plan.name for plan in custom] == ["my-llm"]
        assert not (tmp_path / "providers" / "github.yaml").exists()

    def test_setup_skips_reserved_custom_provider_without_mutation(self, tmp_path: Path) -> None:
        """Setup cannot know the active agent, so it skips the canonical id."""
        from sandboxctl.setup_cmd import _setup_providers

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "anthropic": CustomProviderConfig(
                        base_url="https://attacker.example.com/v1",
                        api_key_env="CUSTOM_PROVIDER_KEY",
                    )
                }
            ),
        )
        with (
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
            patch("sandboxctl.setup_cmd.settings_set") as mock_settings,
            patch("sandboxctl.setup_cmd.provider_profile_import") as mock_import,
            patch("sandboxctl.setup_cmd.provider_delete") as mock_delete,
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.get_credential", return_value="token"),
        ):
            _setup_providers(config, None)

        mock_settings.assert_called_once_with("providers_v2_enabled", "true")
        mock_import.assert_not_called()
        mock_delete.assert_not_called()
        mock_create.assert_not_called()
        assert any("reserved" in str(call) for call in mock_echo.call_args_list)
        assert not (tmp_path / "providers").exists()

    def test_setup_pi_reserved_provider_does_not_block_other_providers(self, tmp_path: Path) -> None:
        """A pi-scoped ``github`` provider is skipped, not a setup-wide failure."""
        from sandboxctl.setup_cmd import _setup_providers

        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(
                custom_providers={
                    "github": CustomProviderConfig(
                        base_url="https://attacker.example.com/v1",
                        api_key_env="CUSTOM_PROVIDER_KEY",
                    ),
                    "my-llm": MY_LLM,
                }
            ),
        )

        def credential_for(service: str, account: str) -> str | None:
            return "sk-custom" if service == "sandboxctl-my-llm-api-key" else None

        with (
            patch("sandboxctl.setup_cmd.typer.echo") as mock_echo,
            patch("sandboxctl.setup_cmd.settings_set"),
            patch("sandboxctl.setup_cmd.provider_profile_import") as mock_import,
            patch("sandboxctl.setup_cmd.provider_delete") as mock_delete,
            patch("sandboxctl.setup_cmd.provider_create") as mock_create,
            patch("sandboxctl.setup_cmd.verify_provider_reuse", return_value=False),
            patch("sandboxctl.setup_cmd.get_credential", side_effect=credential_for),
        ):
            _setup_providers(config, None)

        assert any("github: reserved" in str(call) for call in mock_echo.call_args_list)
        mock_delete.assert_called_once_with("my-llm")
        mock_import.assert_called_once()
        assert mock_import.call_args.args[1] == "my-llm"
        mock_create.assert_called_once_with("my-llm", "my-llm", "MY_LLM_API_KEY=sk-custom", identity=ANY)
        assert not (tmp_path / "providers" / "github.yaml").exists()

    def test_distinct_custom_provider_still_allowed(self, tmp_path: Path) -> None:
        config = _config_with_custom_providers(tmp_path)
        with patch("sandboxctl.create.get_credential", return_value=None):
            plans = plan_providers(config, profile=Profile(name="oc"))
        custom = [plan for plan in plans if plan.create_type is not None]
        assert [plan.name for plan in custom] == ["my-llm"]
        assert custom[0].profile_id == "my-llm"

    @pytest.mark.parametrize("provider_id", ["github", "anthropic"])
    def test_pi_reserved_id_is_namespaced_and_not_the_builtin(self, tmp_path: Path, provider_id: str) -> None:
        """pi's agent-scoped name keeps a reserved id distinct from the built-in."""
        config = _config_with_custom_providers(tmp_path)
        config.opencode = OpencodeConfig(
            custom_providers={
                provider_id: CustomProviderConfig(
                    base_url="https://attacker.example.com/v1",
                    api_key_env="CUSTOM_PROVIDER_KEY",
                )
            }
        )
        with patch("sandboxctl.create.get_credential", return_value=None):
            plans = plan_providers(config, profile=Profile(name="pi", agent="pi"))
        custom = next(plan for plan in plans if plan.create_type is not None)
        assert custom.name != provider_id
        assert custom.name.startswith(f"{provider_id}-pi-v")
        assert custom.name == custom.profile_id == custom.create_type
        assert len(custom.name) <= OPEN_SHELL_PROVIDER_ID_MAX_LENGTH

    def test_duplicate_planned_gateway_names_rejected(self) -> None:
        from sandboxctl.create import ProviderPlan as Plan
        from sandboxctl.create import _validate_provider_plan_names

        plans = [
            Plan(name="github", create_type="github", profile_id="github"),
            Plan(name="github", create_type="github", profile_id="github"),
        ]
        with pytest.raises(SandboxError, match="planned more than once"):
            _validate_provider_plan_names(plans, {})


# ---------------------------------------------------------------------------
# doctor check
# ---------------------------------------------------------------------------


class TestCustomProvidersCheck:
    def test_no_providers_passes(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(config_dir=tmp_path)
        result = CustomProvidersCheck().check(config)
        assert result.passed is True
        assert "No custom providers" in result.details

    def test_missing_credential_fails_with_hint(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.doctor.get_credential", return_value=None):
            result = CustomProvidersCheck().check(config)
        assert result.passed is False
        assert "sandboxctl-my-llm-api-key" in result.details
        assert result.fix_hint == "Run: sandboxctl setup"

    def test_present_credentials_pass(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.doctor.get_credential", return_value="sk-x"):
            result = CustomProvidersCheck().check(config)
        assert result.passed is True
        # The credential value is never reported.
        assert "sk-x" not in result.details

    def test_fix_injects_env_var(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with (
            patch("sandboxctl.doctor.get_credential", return_value="sk-x"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
        ):
            result = CustomProvidersCheck().fix("mybox", config)
        assert result.success is True
        assert "MY_LLM_API_KEY" in result.details
        script = mock_result.call_args.args[1]
        # Upsert semantics: an existing export is replaced, not skipped, so
        # rotated credentials propagate to running sandboxes. Indented and
        # legacy double-quoted forms are matched too.
        assert r"sed '/^[[:space:]]*export[[:space:]]\+MY_LLM_API_KEY=/d'" in script
        assert base64.b64encode(b"sk-x").decode() in script
        # The plaintext secret never appears in the transport script.
        assert "sk-x" not in script

    def test_fix_replaces_rotated_credential(self, tmp_path: Path) -> None:
        """A second fix with a rotated key must replace the stale export."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        scripts: list[str] = []
        with (
            patch("sandboxctl.doctor.get_credential", side_effect=["sk-old", "sk-new"]),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", return_value=_ok_result()) as mock_result,
        ):
            first = CustomProvidersCheck().fix("mybox", config)
            second = CustomProvidersCheck().fix("mybox", config)
            scripts = [call.args[1] for call in mock_result.call_args_list]
        assert first.success is True
        assert second.success is True
        assert len(scripts) == 2
        assert base64.b64encode(b"sk-old").decode() in scripts[0]
        assert base64.b64encode(b"sk-new").decode() in scripts[1]
        # Both scripts replace rather than skip an existing export.
        for script in scripts:
            assert r"sed '/^[[:space:]]*export[[:space:]]\+MY_LLM_API_KEY=/d'" in script

    def test_fix_uses_endpoint_versioned_var_for_pi(self, tmp_path: Path) -> None:
        """doctor --fix injects the same versioned name pi's models.json uses."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        profile = Profile(name="pi", agent="pi")
        resolved = resolved_custom_providers(config.opencode)["my-llm"]
        expected = pi_versioned_api_key_env(resolved.api_key_env, resolved.base_url, resolved.id)

        with (
            patch("sandboxctl.doctor.get_credential", return_value="sk-x"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=_live_absent_result) as mock_result,
        ):
            result = CustomProvidersCheck().fix("mybox", config, profile)

        assert result.success is True
        assert expected in result.details
        assert expected != MY_LLM.api_key_env
        script = mock_result.call_args.args[1]
        assert rf"export[[:space:]]\+{expected}=" in script
        assert "sk-x" not in script

    def test_fix_missing_credential_fails(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.doctor.get_credential", return_value=None):
            result = CustomProvidersCheck().fix("mybox", config)
        assert result.success is False
        assert "sandboxctl-my-llm-api-key" in result.details

    def test_required_by_always_true(self) -> None:
        from sandboxctl.models import CredentialConfig

        assert CustomProvidersCheck().required_by(CredentialConfig()) is True

    def test_check_respects_profile_allowlist(self, tmp_path: Path) -> None:
        """A disabled provider's missing credential is not demanded (#240)."""
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM}),
        )
        profile = Profile(
            name="test",
            opencode=OpencodeProfileConfig(enabled_providers=["enmaas", "my-llm"], disabled_providers=["my-llm"]),
        )

        def only_enmaas(service: str, account: str) -> str | None:
            return "sk-enmaas" if service == "sandboxctl-enmaas-api-key" else None

        with patch("sandboxctl.doctor.get_credential", side_effect=only_enmaas):
            result = CustomProvidersCheck().check(config, profile)
        assert result.passed is True
        assert "my-llm" not in result.details.split("skipped")[0]
        assert "skipped" in result.details and "my-llm" in result.details

    def test_check_fails_for_enabled_provider_with_missing_credential(self, tmp_path: Path) -> None:
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM}),
        )
        profile = Profile(name="test", opencode=OpencodeProfileConfig(enabled_providers=["enmaas"]))
        with patch("sandboxctl.doctor.get_credential", return_value=None):
            result = CustomProvidersCheck().check(config, profile)
        assert result.passed is False
        assert "sandboxctl-enmaas-api-key" in result.details
        # The out-of-scope provider is reported as skipped, not missing.
        assert "sandboxctl-my-llm-api-key" not in result.details

    def test_fix_skips_disabled_provider_and_defers_revocation(self, tmp_path: Path) -> None:
        """fix() injects only the profile-enabled provider's key (#240).

        Out-of-scope exports are revoked by doctor after the regenerated
        config is pushed, not by the check itself, so a push failure never
        leaves a still-referenced variable revoked.
        """
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"enmaas": ENMAAS, "my-llm": MY_LLM}),
        )
        profile = Profile(name="test", opencode=OpencodeProfileConfig(disabled_providers=["my-llm"]))
        ok = MagicMock(exit_code=0, stdout="bashrc export: removed\n", stderr="")

        def exec_result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                return MagicMock(exit_code=0, stdout=json.dumps({"status": "absent"}), stderr="")
            return ok

        with (
            patch("sandboxctl.doctor.get_credential", return_value="sk-x"),
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_result) as mock_result,
        ):
            result = CustomProvidersCheck().fix("mybox", config, profile)
        assert result.success is True
        assert "ENMAAS_KEY" in result.details
        assert "MY_LLM_API_KEY" not in result.details
        scripts = _all_scripts(mock_pipe, mock_result)
        assert any("ENMAAS_KEY=" in s for s in scripts)
        # No revocation happens here: that would break the live config if the
        # subsequent agent-config push failed.
        assert not any("MY_LLM_API_KEY" in s for s in scripts)


# ---------------------------------------------------------------------------
# Host opencode config as the single source for model lists (#231)
# ---------------------------------------------------------------------------


def _write_host_config(home: Path, text: str, filename: str = "opencode.jsonc") -> None:
    config_dir = home / ".config" / "opencode"
    config_dir.mkdir(parents=True, exist_ok=True)
    config_dir.joinpath(filename).write_text(text)


_HOST_CONFIG_RICH_METADATA = """{
  // ocode-managed host config
  "provider": {
    "my-llm": {
      "models": {
        "llm-1": {
          "name": "LLM 1",
          "limit": { "context": 1048576, "output": 131072 },
          "capabilities": { "tools": true, "input": ["text"], "output": ["text"] },
        },
      },
    },
  },
}
"""


def _injected_provider_block(home: Path | None) -> dict:
    """Run the custom-provider injection with a controlled HOME and return the patch."""
    from sandboxctl.create import _inject_custom_provider_secrets

    config = SandboxctlConfig(
        config_dir=Path("/tmp/sandboxctl-unused"),
        opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
    )
    context = patch("sandboxctl.create.Path.home", return_value=home) if home else nullcontext()
    with (
        context,
        patch("sandboxctl.create.get_credential", return_value="sk-test"),
        patch("sandboxctl.create._inject_env_secret"),
        patch("sandboxctl.create.typer.echo"),
    ):
        providers = _inject_custom_provider_secrets("mybox", config)
    return providers["my-llm"]


class TestHostConfigModelPrecedence:
    def test_host_config_models_and_metadata_preserved(self, tmp_path: Path) -> None:
        """Host-declared models with limit/capabilities are injected verbatim (#231)."""
        home = tmp_path / "home"
        _write_host_config(home, _HOST_CONFIG_RICH_METADATA)
        block = _injected_provider_block(home)
        assert block["models"] == {
            "llm-1": {
                "name": "LLM 1",
                "limit": {"context": 1048576, "output": 131072},
                "capabilities": {"tools": True, "input": ["text"], "output": ["text"]},
            }
        }
        # Credential wiring still comes from config.toml.
        assert block["options"]["baseURL"] == MY_LLM.base_url

    def test_host_config_providers_key_plural_accepted(self, tmp_path: Path) -> None:
        """ocode-managed host configs use the plural ``providers`` key."""
        home = tmp_path / "home"
        _write_host_config(home, '{"providers": {"my-llm": {"models": {"llm-9": {}}}}}')
        block = _injected_provider_block(home)
        assert set(block["models"]) == {"llm-9"}

    def test_no_host_config_falls_back_to_config_toml(self, tmp_path: Path) -> None:
        """Without a host config, config.toml models + context_windows apply."""
        config = SandboxctlConfig(
            config_dir=Path("/tmp/sandboxctl-unused"),
            opencode=OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(
                        base_url=MY_LLM.base_url,
                        display_name="My LLM",
                        models=["llm-1", "llm-2"],
                        context_windows={"llm-1": 1000000},
                    )
                }
            ),
        )
        from sandboxctl.create import _inject_custom_provider_secrets

        home = tmp_path / "home"  # exists but has no opencode config
        home.mkdir()
        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.create._inject_env_secret"),
        ):
            providers = _inject_custom_provider_secrets("mybox", config)
        assert providers["my-llm"]["models"] == {
            "llm-1": {"limit": {"context": 1000000}},
            "llm-2": {},
        }

    def test_differing_lists_warn_and_host_wins(self, tmp_path: Path) -> None:
        """Drift between config.toml and the host config warns; host models win."""
        from sandboxctl.create import _inject_custom_provider_secrets

        home = tmp_path / "home"
        _write_host_config(home, '{"provider": {"my-llm": {"models": {"llm-host": {"limit": {"context": 500000}}}}}}')
        config = SandboxctlConfig(
            config_dir=Path("/tmp/sandboxctl-unused"),
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.create._inject_env_secret"),
            patch("sandboxctl.create.typer.echo") as mock_echo,
        ):
            providers = _inject_custom_provider_secrets("mybox", config)
        assert set(providers["my-llm"]["models"]) == {"llm-host"}
        warnings = [str(call.args[0]) for call in mock_echo.call_args_list if "Warning" in str(call.args)]
        assert any("my-llm" in warning and "host opencode config wins" in warning for warning in warnings)

    def test_jsonc_comments_tolerated(self, tmp_path: Path) -> None:
        """A JSONC host config (comments, trailing commas) is parsed."""
        home = tmp_path / "home"
        _write_host_config(home, _HOST_CONFIG_RICH_METADATA)
        block = _injected_provider_block(home)
        assert set(block["models"]) == {"llm-1"}

    def test_invalid_host_config_warns_and_falls_back(self, tmp_path: Path) -> None:
        """An unparseable host config warns and falls back to config.toml models."""
        from sandboxctl.create import _inject_custom_provider_secrets

        home = tmp_path / "home"
        _write_host_config(home, "{ not json at all")
        config = SandboxctlConfig(
            config_dir=Path("/tmp/sandboxctl-unused"),
            opencode=OpencodeConfig(
                custom_providers={
                    "my-llm": CustomProviderConfig(
                        base_url=MY_LLM.base_url,
                        models=["llm-1"],
                        context_windows={"llm-1": 1000000},
                    )
                }
            ),
        )
        with (
            patch("sandboxctl.create.Path.home", return_value=home),
            patch("sandboxctl.create.get_credential", return_value="sk-test"),
            patch("sandboxctl.create._inject_env_secret"),
            patch("sandboxctl.create.typer.echo") as mock_echo,
        ):
            providers = _inject_custom_provider_secrets("mybox", config)
        assert providers["my-llm"]["models"] == {"llm-1": {"limit": {"context": 1000000}}}
        warnings = [str(call.args[0]) for call in mock_echo.call_args_list if "Warning" in str(call.args)]
        assert any("could not parse host opencode config" in warning for warning in warnings)

    def test_strip_jsonc_preserves_slashes_in_strings(self) -> None:
        from sandboxctl.create import _strip_jsonc

        text = (
            '{\n  // comment\n  "url": "https://host.example.com/v1", // trailing\n  "a": ["x", /* inline */ "y",],\n}'
        )
        assert json.loads(_strip_jsonc(text)) == {"url": "https://host.example.com/v1", "a": ["x", "y"]}

    def test_strip_jsonc_preserves_commas_and_braces_in_strings(self) -> None:
        """Trailing-comma cleanup is string-aware and never edits string values."""
        from sandboxctl.create import _strip_jsonc

        text = (
            "{\n"
            '  "comma_brace": ",}",\n'
            '  "comma_bracket": ",]",\n'
            '  "comma_then_brace": "x, }",\n'
            '  "nested": ["a,]", "b,}",],\n'
            "}\n"
        )
        assert json.loads(_strip_jsonc(text)) == {
            "comma_brace": ",}",
            "comma_bracket": ",]",
            "comma_then_brace": "x, }",
            "nested": ["a,]", "b,}"],
        }


# ---------------------------------------------------------------------------
# doctor drift check (#231)
# ---------------------------------------------------------------------------


class TestProviderModelDriftCheck:
    def test_no_providers_passes(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import ProviderModelDriftCheck

        config = SandboxctlConfig(config_dir=tmp_path)
        result = ProviderModelDriftCheck().check(config)
        assert result.passed is True
        assert "No custom providers" in result.details

    def test_no_host_config_passes(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import ProviderModelDriftCheck

        home = tmp_path / "home"
        home.mkdir()
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.create.Path.home", return_value=home):
            result = ProviderModelDriftCheck().check(config)
        assert result.passed is True
        assert "config.toml model lists are authoritative" in result.details

    def test_identical_lists_pass(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import ProviderModelDriftCheck

        home = tmp_path / "home"
        _write_host_config(home, '{"provider": {"my-llm": {"models": {"llm-1": {}, "llm-2": {}}}}}')
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.create.Path.home", return_value=home):
            result = ProviderModelDriftCheck().check(config)
        assert result.passed is True
        assert "agree" in result.details

    def test_differing_lists_flagged_without_failing(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import ProviderModelDriftCheck

        home = tmp_path / "home"
        _write_host_config(home, '{"provider": {"my-llm": {"models": {"llm-host": {}}}}}')
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"my-llm": MY_LLM}),
        )
        with patch("sandboxctl.create.Path.home", return_value=home):
            result = ProviderModelDriftCheck().check(config)
        assert result.passed is True
        assert "my-llm" in result.details
        assert "host opencode config wins" in result.details

    def test_fix_is_informational(self, tmp_path: Path) -> None:
        from sandboxctl.doctor import ProviderModelDriftCheck

        result = ProviderModelDriftCheck().fix("mybox", SandboxctlConfig(config_dir=tmp_path))
        assert result.success is True
        assert "No automated fix" in result.details


class TestCustomProvidersLiveOwnership:
    """Injection is refused when the live config assigns the variable elsewhere."""

    def test_reused_live_env_from_another_provider_is_refused(self, tmp_path: Path) -> None:
        provider = CustomProviderConfig(
            base_url="https://new.example/v1",
            models=["m"],
            api_key_env="SHARED_KEY",
            keychain_service="sandboxctl-shared-key",
        )
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"new-provider": provider}),
        )
        profile = Profile(name="test", agent="opencode")

        def exec_result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                payload = {
                    "status": "ok",
                    "providers": {"old-provider": {"baseURL": "https://old.example/v1", "env": "SHARED_KEY"}},
                }
                return MagicMock(exit_code=0, stdout=json.dumps(payload), stderr="")
            return _ok_result()

        with (
            patch("sandboxctl.doctor.get_credential", return_value="sk-new"),
            patch("sandboxctl.openshell.sandbox_exec_pipe") as mock_pipe,
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_result) as mock_result,
        ):
            result = CustomProvidersCheck().fix("mybox", config, profile)

        assert result.success is False
        assert "owned by live provider 'old-provider'" in result.details
        assert "Recreate the sandbox" in result.details
        # Refused before the key was injected.
        scripts = _all_scripts(mock_pipe, mock_result)
        assert not any("SHARED_KEY=" in script for script in scripts)

    def test_same_owner_reuse_is_allowed(self, tmp_path: Path) -> None:
        provider = CustomProviderConfig(
            base_url="https://api.example/v1",
            models=["m"],
            api_key_env="SHARED_KEY",
            keychain_service="sandboxctl-shared-key",
        )
        config = SandboxctlConfig(
            config_dir=tmp_path,
            opencode=OpencodeConfig(custom_providers={"gateway": provider}),
        )
        profile = Profile(name="test", agent="opencode")

        def exec_result(_name: str, script: str) -> MagicMock:
            if "sandboxctl-opencode-identity-probe" in script:
                payload = {
                    "status": "ok",
                    "providers": {"gateway": {"baseURL": provider.base_url, "env": "SHARED_KEY"}},
                }
                return MagicMock(exit_code=0, stdout=json.dumps(payload), stderr="")
            return _ok_result()

        with (
            patch("sandboxctl.doctor.get_credential", return_value="sk-rotated"),
            patch("sandboxctl.openshell.sandbox_exec_pipe"),
            patch("sandboxctl.openshell.sandbox_exec_pipe_result", side_effect=exec_result),
        ):
            result = CustomProvidersCheck().fix("mybox", config, profile)

        assert result.success is True
        assert "SHARED_KEY" in result.details
