"""Tests for profile policy fragment rendering."""

import re
from pathlib import Path

import pytest
import yaml

from sandboxctl.policy import (
    PolicyIncludeError,
    find_provider_overlap,
    prepare_policy_for_apply,
    render_policy,
)


def test_render_policy_includes_fragment(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    shared = profiles / "_shared"
    profile = profiles / "dev"
    shared.mkdir(parents=True)
    profile.mkdir()
    (shared / "opencode.yaml").write_text("binaries:\n  - { path: /usr/local/bin/opencode }\n")
    policy = profile / "policy.yaml"
    policy.write_text("network_policies:\n  opencode: !include ../_shared/opencode.yaml\n")

    assert render_policy(policy, profiles) == (
        "network_policies:\n"
        "  opencode:\n"
        "    binaries:\n"
        "    - path: /usr/local/bin/opencode\n"
        "    - path: /usr/lib/node_modules/opencode-ai/**\n"
        "    - path: /usr/lib/node_modules/@opencode/**\n"
    )


def test_render_policy_adds_opencode_kernel_paths(tmp_path: Path) -> None:
    """Both image layouts' compiled-binary globs are added for a launcher rule (#204)."""
    profiles = tmp_path / "profiles"
    profile = profiles / "dev"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text("network_policies:\n  opencode:\n    binaries:\n      - { path: /usr/local/bin/opencode }\n")

    rendered = render_policy(policy, profiles)
    assert rendered.count("/usr/lib/node_modules/opencode-ai/**") == 1
    assert rendered.count("/usr/lib/node_modules/@opencode/**") == 1


def test_render_policy_adds_npm_cli_path(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "dev"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text("network_policies:\n  npm: {binaries: [{path: /usr/local/bin/npm}]}\n")

    rendered = render_policy(policy, profiles)
    assert rendered.count("/usr/lib/node_modules/npm/bin/npm-cli.js") == 1
    assert rendered.count("/usr/local/bin/claude") == 1


def test_render_policy_rejects_include_outside_profiles(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "dev"
    profile.mkdir(parents=True)
    (tmp_path / "secret.yaml").write_text("secret: value\n")
    policy = profile / "policy.yaml"
    policy.write_text("network_policies: !include ../../secret.yaml\n")

    with pytest.raises(PolicyIncludeError, match="outside profiles directory"):
        render_policy(policy, profiles)


def test_render_policy_rejects_recursive_include(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "dev"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text("network_policies: !include policy.yaml\n")

    with pytest.raises(PolicyIncludeError, match="Recursive policy include"):
        render_policy(policy, profiles)


def test_prepare_policy_for_apply_renders_plain_policy(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("network_policies: {}\n")
    rendered = prepare_policy_for_apply(policy, tmp_path, tmp_path / "rendered")
    assert rendered == tmp_path / "rendered" / "policy.yaml"
    assert yaml.safe_load(rendered.read_text()) == {"network_policies": {}}


def test_prepare_policy_for_apply_renders_opencode_policy(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("network_policies:\n  opencode: {binaries: [{path: /usr/bin/opencode}]}\n")
    target_dir = tmp_path / "rendered"
    target_dir.mkdir()
    rendered = prepare_policy_for_apply(policy, tmp_path, target_dir)
    assert rendered == target_dir / "policy.yaml"
    assert "/usr/lib/node_modules/opencode-ai/**" in rendered.read_text()
    assert "/usr/lib/node_modules/@opencode/**" in rendered.read_text()


def test_prepare_policy_for_apply_normalizes_non_opencode_legacy_binary(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("network_policies:\n  pypi: {binaries: [/usr/bin/curl]}\n")
    target_dir = tmp_path / "rendered"
    target_dir.mkdir()

    rendered = prepare_policy_for_apply(policy, tmp_path, target_dir)
    assert yaml.safe_load(rendered.read_text())["network_policies"]["pypi"]["binaries"] == [{"path": "/usr/bin/curl"}]


def test_render_policy_handles_openshell_binary_objects(tmp_path: Path) -> None:
    """Regression: OpenShell policies use mappings, not bare binary-path strings."""
    profiles = tmp_path / "profiles"
    profile = profiles / "fw"
    profile.mkdir(parents=True)
    policy = profile / "policy-fw.yaml"
    policy.write_text(
        "network_policies:\n"
        "  nvidia_inference:\n"
        "    binaries:\n"
        "      - { path: /usr/bin/curl }\n"
        "      - { path: /usr/local/bin/opencode }\n"
    )

    rendered = yaml.safe_load(render_policy(policy, profiles))
    assert rendered["network_policies"]["nvidia_inference"]["binaries"] == [
        {"path": "/usr/bin/curl"},
        {"path": "/usr/local/bin/opencode"},
        {"path": "/usr/lib/node_modules/opencode-ai/**"},
        {"path": "/usr/lib/node_modules/@opencode/**"},
    ]


def test_render_policy_does_not_duplicate_existing_binary_object(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "fw"
    profile.mkdir(parents=True)
    policy = profile / "policy-fw.yaml"
    policy.write_text(
        "network_policies:\n"
        "  opencode:\n"
        "    binaries:\n"
        "      - { path: /usr/local/bin/opencode }\n"
        "      - { path: /usr/lib/node_modules/opencode-ai/** }\n"
        "      - { path: /usr/lib/node_modules/@opencode/** }\n"
    )

    rendered = render_policy(policy, profiles)
    assert rendered.count("/usr/lib/node_modules/opencode-ai/**") == 1
    assert rendered.count("/usr/lib/node_modules/@opencode/**") == 1


def test_render_policy_normalizes_legacy_binary_strings(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "legacy"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text("network_policies:\n  opencode: {binaries: [/usr/bin/opencode]}\n")

    rendered = yaml.safe_load(render_policy(policy, profiles))
    assert rendered["network_policies"]["opencode"]["binaries"] == [
        {"path": "/usr/bin/opencode"},
        {"path": "/usr/lib/node_modules/opencode-ai/**"},
        {"path": "/usr/lib/node_modules/@opencode/**"},
    ]


def test_render_policy_omits_legacy_tls_terminate(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "legacy"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text(
        "network_policies:\n"
        "  github:\n"
        "    endpoints:\n"
        "      - host: github.com\n"
        "        port: 443\n"
        "        tls: terminate\n"
        "      - host: oauth2.googleapis.com\n"
        "        port: 443\n"
        "        tls: skip\n"
    )

    rendered = yaml.safe_load(render_policy(policy, profiles))
    endpoints = rendered["network_policies"]["github"]["endpoints"]
    assert "tls" not in endpoints[0]
    assert endpoints[1]["tls"] == "skip"


def test_render_policy_allows_encoded_slashes_for_npm_scopes(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "dev"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text(
        "network_policies:\n"
        "  npm:\n"
        "    endpoints:\n"
        "      - host: registry.npmjs.org\n"
        "        port: 443\n"
        "        protocol: rest\n"
    )

    endpoint = yaml.safe_load(render_policy(policy, profiles))["network_policies"]["npm"]["endpoints"][0]
    assert endpoint["allow_encoded_slash"] is True


def test_render_policy_allows_credentials_for_legacy_l4_endpoint(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "legacy"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text(
        "network_policies:\n"
        "  pypi:\n"
        "    endpoints:\n"
        "      - host: github.com\n"
        "        port: 443\n"
        "      - host: pypi.org\n"
        "        port: 443\n"
        "        protocol: rest\n"
    )

    rendered = yaml.safe_load(render_policy(policy, profiles))
    endpoints = rendered["network_policies"]["pypi"]["endpoints"]
    assert endpoints[0]["allow_uninspected_credentials"] is True
    assert "allow_uninspected_credentials" not in endpoints[1]


def test_render_policy_allows_credentials_for_direct_legacy_l4_rule(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "legacy"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text("""\
network_policies:
  claude_code:
    host: aiplatform.googleapis.com
    port: 443
    tls: terminate
""")

    rendered = yaml.safe_load(render_policy(policy, profiles))
    rule = rendered["network_policies"]["claude_code"]
    assert "tls" not in rule
    assert rule["allow_uninspected_credentials"] is True


@pytest.mark.parametrize("entry", [None, 42, [], {}, {"path": ""}, {"path": "  "}])
def test_render_policy_rejects_malformed_binary_entries(tmp_path: Path, entry: object) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "invalid"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text(yaml.safe_dump({"network_policies": {"bad": {"binaries": [entry]}}}))

    with pytest.raises(PolicyIncludeError, match="non-empty path"):
        render_policy(policy, profiles)


@pytest.mark.parametrize("binaries", [None, 42, {}])
def test_render_policy_rejects_non_list_binaries(tmp_path: Path, binaries: object) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "invalid"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text(yaml.safe_dump({"network_policies": {"bad": {"binaries": binaries}}}))

    with pytest.raises(PolicyIncludeError, match="binaries must be a list"):
        render_policy(policy, profiles)


def test_prepare_policy_for_apply_rejects_quoted_malformed_binary_key(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profile = profiles / "invalid"
    profile.mkdir(parents=True)
    policy = profile / "policy.yaml"
    policy.write_text('network_policies:\n  bad:\n    "binaries": [null]\n')

    with pytest.raises(PolicyIncludeError, match="non-empty path"):
        prepare_policy_for_apply(policy, profiles, tmp_path / "rendered")


def test_prepare_policy_for_apply_rejects_path_outside_profiles(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    policy = tmp_path / "outside.yaml"
    policy.write_text("network_policies: {}\n")

    with pytest.raises(PolicyIncludeError, match="outside profiles directory"):
        prepare_policy_for_apply(policy, profiles, tmp_path)


class TestFindProviderOverlap:
    """#218: shared host:port overlap check between composed and hand-authored rules."""

    def test_inline_endpoint_overlap_detected(self) -> None:
        policy = {"network_policies": {"matilda": {"host": "matilda.example.com", "port": 443}}}
        rules = {"_provider_matilda": {("matilda.example.com", 443)}}
        message = find_provider_overlap(policy, rules)
        assert message is not None
        assert "_provider_matilda" in message
        assert "'matilda'" in message
        assert re.search(r"matilda\.example\.com:443", message)
        assert "authoritative" in message

    def test_endpoint_list_overlap_detected(self) -> None:
        policy = {
            "network_policies": {
                "enmaas": {"endpoints": [{"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest"}]}
            }
        }
        rules = {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}}
        assert find_provider_overlap(policy, rules) is not None

    def test_different_host_or_port_is_not_an_overlap(self) -> None:
        policy = {
            "network_policies": {
                "a": {"host": "matilda.example.com", "port": 8443},
                "b": {"host": "other.example.com", "port": 443},
            }
        }
        rules = {"_provider_matilda": {("matilda.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is None

    def test_provider_prefixed_rules_are_not_compared_with_themselves(self) -> None:
        policy = {
            "network_policies": {"_provider_matilda": {"endpoints": [{"host": "matilda.example.com", "port": 443}]}}
        }
        rules = {"_provider_matilda": {("matilda.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is None

    def test_two_hand_authored_overlapping_rules_are_ignored(self) -> None:
        """Out of scope (#218): only composed-vs-hand-authored overlap is checked here."""
        policy = {
            "network_policies": {
                "one": {"host": "shared.example.com", "port": 443},
                "two": {"host": "shared.example.com", "port": 443},
            }
        }
        assert find_provider_overlap(policy, {}) is None

    def test_wildcard_provider_host_overlap_detected(self) -> None:
        """M3: a composed glob host covers a literal hand-authored endpoint."""
        policy = {
            "network_policies": {
                "vertex": {"host": "us-central1-aiplatform.googleapis.com", "port": 443},
            }
        }
        rules = {"_provider_vertex-claude": {("*-aiplatform.googleapis.com", 443)}}
        message = find_provider_overlap(policy, rules)
        assert message is not None
        assert "_provider_vertex-claude" in message
        assert re.search(r"us-central1-aiplatform\.googleapis\.com:443", message)

    def test_wildcard_policy_host_overlap_detected(self) -> None:
        """The pattern can also be on the hand-authored side."""
        policy = {"network_policies": {"wild": {"host": "*.example.com", "port": 443}}}
        rules = {"_provider_x": {("api.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is not None

    def test_wildcard_port_overlap_detected(self) -> None:
        policy = {"network_policies": {"wild": {"host": "api.example.com", "port": "*"}}}
        rules = {"_provider_x": {("api.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is not None

    def test_disjoint_wildcard_hosts_are_not_an_overlap(self) -> None:
        policy = {"network_policies": {"other": {"host": "*.example.com", "port": 443}}}
        rules = {"_provider_x": {("*-aiplatform.googleapis.com", 443)}}
        assert find_provider_overlap(policy, rules) is None

    def test_question_mark_patterns_are_conservatively_an_overlap(self) -> None:
        """Two patterns can intersect through `?`; the star-only heuristic cannot prove them disjoint."""
        policy = {"network_policies": {"wild": {"host": "api?.example.com", "port": 443}}}
        rules = {"_provider_x": {("api1*.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is not None

    def test_question_mark_pattern_still_allows_a_disjoint_literal(self) -> None:
        policy = {"network_policies": {"wild": {"host": "api?.example.com", "port": 443}}}
        rules = {"_provider_x": {("other1.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is None

    def test_character_class_patterns_are_conservatively_an_overlap(self) -> None:
        policy = {"network_policies": {"wild": {"host": "api[0-9].example.com", "port": 443}}}
        rules = {"_provider_x": {("api1*.example.com", 443)}}
        assert find_provider_overlap(policy, rules) is not None

    def test_empty_provider_rules_and_malformed_policy(self) -> None:
        assert find_provider_overlap({}, {"_provider_x": set()}) is None
        assert find_provider_overlap("not a mapping", {"_provider_x": {("h", 1)}}) is None
        assert find_provider_overlap({"network_policies": []}, {"_provider_x": {("h", 1)}}) is None


class TestProviderOverlapRedundancy:
    """#357 migration friction: identical hand-authored stanzas warn instead of failing.

    Profiles that predate composed ``_provider_*`` rules carry hand-authored
    provider stanzas. One that is semantically identical to the composed rule
    is redundant (warning, removal recommended); genuinely conflicting
    metadata still fails closed (#218).
    """

    def _policy(self, endpoint: dict) -> dict:
        return {"network_policies": {"enmaas": {"endpoints": [endpoint]}}}

    def _spec(self, endpoint: dict) -> dict:
        from sandboxctl.policy import ProviderRuleSpec, rule_endpoint_specs

        return ProviderRuleSpec(endpoints=rule_endpoint_specs({"endpoints": [endpoint]}))

    def test_identical_stanza_is_redundant_warning(self) -> None:
        """A stanza matching the composed rule exactly is allowed with a warning."""
        from sandboxctl.policy import evaluate_provider_overlap

        endpoint = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        finding = evaluate_provider_overlap(
            self._policy(endpoint),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(endpoint)},
        )
        assert finding.error is None
        assert finding.warning is not None
        assert "'enmaas'" in finding.warning
        assert "redundant" in finding.warning

    def test_stanza_without_declared_access_is_still_redundant(self) -> None:
        """The composed rule's access preset scopes the provider credential grant;
        a hand-authored allow rule that omits it is still semantically identical."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed = {
            "host": "api.enmaas.devshift.net",
            "port": 443,
            "protocol": "rest",
            "access": "read-write",
            "enforcement": "enforce",
        }
        hand = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        finding = evaluate_provider_overlap(
            self._policy(hand),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(composed)},
        )
        assert finding.error is None
        assert finding.warning is not None

    def test_conflicting_enforcement_still_rejected(self) -> None:
        """#218 regression: audit-vs-enforce on the same endpoint fails closed."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        hand = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "audit"}
        finding = evaluate_provider_overlap(
            self._policy(hand),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(composed)},
        )
        assert finding.error is not None
        assert finding.warning is None

    def test_l4_hand_rule_against_rest_composed_rule_still_rejected(self) -> None:
        """#218 incident 2: protocol absent on the hand side conflicts with rest."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        hand = {"host": "api.enmaas.devshift.net", "port": 443, "enforcement": "enforce"}
        finding = evaluate_provider_overlap(
            self._policy(hand),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(composed)},
        )
        assert finding.error is not None

    def test_missing_enforcement_on_hand_side_still_rejected(self) -> None:
        """#218 incident 2: absent-vs-present metadata fails closed."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        hand = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest"}
        finding = evaluate_provider_overlap(
            self._policy(hand),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(composed)},
        )
        assert finding.error is not None

    def test_partial_endpoint_coverage_is_not_redundant(self) -> None:
        """A stanza covering only one of the composed rule's endpoints still conflicts."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed_one = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        composed_two = {"host": "cdn.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        spec = self._spec(composed_one)
        spec.endpoints[("cdn.enmaas.devshift.net", 443)] = {**composed_two}
        finding = evaluate_provider_overlap(
            self._policy(composed_one),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443), ("cdn.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": spec},
        )
        assert finding.error is not None
        assert finding.warning is None

    def test_extra_hand_endpoint_is_not_redundant(self) -> None:
        """A stanza covering more than the composed rule is broader, not identical."""
        from sandboxctl.policy import evaluate_provider_overlap

        composed = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        hand = {**composed}
        policy = {"network_policies": {"enmaas": {"endpoints": [hand, {**composed, "host": "other.example.com"}]}}}
        finding = evaluate_provider_overlap(
            policy,
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": self._spec(composed)},
        )
        assert finding.error is not None

    def test_strict_guard_still_rejects_redundant_stanza(self) -> None:
        """Without specs the strict #218 guard keeps rejecting any overlap."""
        endpoint = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
        rules = {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}}
        message = find_provider_overlap(self._policy(endpoint), rules)
        assert message is not None
        assert "authoritative" in message


class TestProviderOverlapMixedStanzas:
    """#357 review: a redundant stanza must not mask a later conflict.

    A partially-migrated profile can carry both a semantically identical
    stanza (redundant) and a conflicting one; the conflict must still fail
    closed regardless of ordering.
    """

    _COMPOSED = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}
    _CONFLICTING = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "audit"}

    def _finding(self, rules: dict) -> object:
        from sandboxctl.policy import ProviderRuleSpec, evaluate_provider_overlap, rule_endpoint_specs

        spec = ProviderRuleSpec(endpoints=rule_endpoint_specs({"endpoints": [self._COMPOSED]}))
        return evaluate_provider_overlap(
            rules,
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            {"_provider_enmaas": spec},
        )

    def test_redundant_then_conflicting_still_rejected(self) -> None:
        policy = {
            "network_policies": {
                "enmaas": {"endpoints": [self._COMPOSED]},
                "enmaas-old": {"endpoints": [self._CONFLICTING]},
            }
        }
        finding = self._finding(policy)
        assert finding.error is not None
        assert "enmaas-old" in finding.error

    def test_conflicting_then_redundant_still_rejected(self) -> None:
        policy = {
            "network_policies": {
                "a-enmaas-old": {"endpoints": [self._CONFLICTING]},
                "z-enmaas": {"endpoints": [self._COMPOSED]},
            }
        }
        finding = self._finding(policy)
        assert finding.error is not None
        assert "a-enmaas-old" in finding.error

    def test_two_redundant_stanzas_for_the_same_provider_warn(self) -> None:
        policy = {
            "network_policies": {
                "enmaas": {"endpoints": [self._COMPOSED]},
                "enmaas-mirror": {"endpoints": [self._COMPOSED]},
            }
        }
        finding = self._finding(policy)
        assert finding.error is None
        assert finding.warning is not None

    def test_redundant_stanza_for_one_provider_conflict_on_another(self) -> None:
        """Redundancy on one composed rule does not mask a conflict on another."""
        from sandboxctl.policy import ProviderRuleSpec, evaluate_provider_overlap, rule_endpoint_specs

        specs = {
            "_provider_enmaas": ProviderRuleSpec(endpoints=rule_endpoint_specs({"endpoints": [self._COMPOSED]})),
            "_provider_matilda": ProviderRuleSpec(
                endpoints=rule_endpoint_specs({"endpoints": [self._COMPOSED | {"host": "matilda.example.com"}]})
            ),
        }
        policy = {
            "network_policies": {
                "enmaas": {"endpoints": [self._COMPOSED]},
                "matilda": {"endpoints": [self._COMPOSED | {"host": "matilda.example.com", "enforcement": "audit"}]},
            }
        }
        finding = evaluate_provider_overlap(
            policy,
            {
                "_provider_enmaas": {("api.enmaas.devshift.net", 443)},
                "_provider_matilda": {("matilda.example.com", 443)},
            },
            specs,
        )
        assert finding.error is not None
        assert "matilda" in finding.error


class TestProviderOverlapEnmaasFixture:
    """The real-world migration shape (#357 item 1): hand-authored enmaas stanzas.

    The fixture mirrors the settings-mirror profiles' stanza (doc-derived —
    see tests/data/policies/enmaas_hand_authored.yaml).
    """

    _FIXTURE = Path(__file__).parent / "data" / "policies" / "enmaas_hand_authored.yaml"
    _COMPOSED = {"host": "api.enmaas.devshift.net", "port": 443, "protocol": "rest", "enforcement": "enforce"}

    def _policy(self) -> dict:
        return yaml.safe_load(self._FIXTURE.read_text())

    def _specs(self, composed: dict) -> dict:
        from sandboxctl.policy import ProviderRuleSpec, rule_endpoint_specs

        return {"_provider_enmaas": ProviderRuleSpec(endpoints=rule_endpoint_specs({"endpoints": [composed]}))}

    def test_identical_hand_stanza_warns(self) -> None:
        """The aicoe/network stanza against a matching composed rule: warning."""
        from sandboxctl.policy import evaluate_provider_overlap

        finding = evaluate_provider_overlap(
            self._policy(),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            self._specs(self._COMPOSED),
        )
        assert finding.error is None
        assert finding.warning is not None
        assert "'enmaas'" in finding.warning

    def test_conflicting_composed_rule_rejects_the_same_stanza(self) -> None:
        """The same stanza against a drifted composed rule: hard rejection (#218)."""
        from sandboxctl.policy import evaluate_provider_overlap

        drifted = {**self._COMPOSED, "enforcement": "audit"}
        finding = evaluate_provider_overlap(
            self._policy(),
            {"_provider_enmaas": {("api.enmaas.devshift.net", 443)}},
            self._specs(drifted),
        )
        assert finding.error is not None
        assert finding.warning is None
