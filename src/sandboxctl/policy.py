"""Profile policy rendering, drift detection, and sandbox policy lifecycle."""

from __future__ import annotations

import dataclasses
import fnmatch
import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

from sandboxctl import associations
from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig
from sandboxctl.profile import list_profiles, load_profile

_OPENCODE_LAUNCHERS = {"/usr/local/bin/opencode", "/usr/bin/opencode"}
# The opencode launcher spawns a compiled binary inside its npm package
# directory and requires_binary_identity matches the kernel exec path, not the
# launcher. The package layout differs per image generation (opencode-ai on the
# 0.x image, the scoped @opencode/cli on the v2 image — #142, #204), and the
# binary sit inside each package root, so allowlist each known package root as a
# glob instead of pinning a per-layout executable path.
_OPENCODE_COMPILED_BINARIES = (
    "/usr/lib/node_modules/opencode-ai/**",
    "/usr/lib/node_modules/@opencode/**",
)
# Public superset of OpenCode's launcher and compiled-binary paths, for use by
# sandboxctl-managed OpenShell resources (see provider_profiles.py).
OPENCODE_POLICY_BINARIES = sorted(_OPENCODE_LAUNCHERS | set(_OPENCODE_COMPILED_BINARIES))
# Both known pi launcher locations (#247): the image's npm global prefix is
# /usr, so the launcher is /usr/bin/pi there; /usr/local/bin/pi covers
# locally installed hosts. Mirrors _OPENCODE_LAUNCHERS, which also carries
# both prefixes.
_PI_LAUNCHERS = {"/usr/local/bin/pi", "/usr/bin/pi"}
# pi is an npm-installed JS entry executed by node (#247): like opencode,
# require_binary_identity matches the kernel exec path, which lands inside the
# scoped @earendil-works package tree (or the pi agent-dir npm tree the
# sandbox image installs pi's packages into), so allowlist each known package
# root as a glob. The agent-dir glob stops at npm/node_modules — the hoisted
# dependencies pi's packages must execute — rather than the whole npm tree:
# /sandbox/.pi/agent is user-writable by pi's design, so the allowlist is
# kept to the functional minimum (every other allowlisted root is root-owned
# image content; see docs/configuration/profiles.md).
_PI_COMPILED_BINARIES = (
    "/usr/lib/node_modules/@earendil-works/**",
    "/sandbox/.pi/agent/npm/node_modules/**",
    # The pi launcher is a node-shebang script, so connections it opens
    # directly resolve to the interpreter, not the launcher path: fresh
    # sandboxes failed provider egress with "binary '/usr/bin/node' not
    # allowed in policy '_provider_enmaas'". Allowing the interpreter does
    # not widen the boundary: npm/node_modules above is user-writable, so
    # arbitrary node code could already execute under an allowlisted path
    # (residual risk documented in docs/configuration/profiles.md).
    "/usr/bin/node",
)
# Public superset of pi's launcher and package paths, for use by
# sandboxctl-managed OpenShell resources (see provider_profiles.py).
PI_POLICY_BINARIES = sorted(_PI_LAUNCHERS | set(_PI_COMPILED_BINARIES))
_NPM_LAUNCHERS = {"/usr/local/bin/npm", "/usr/bin/npm"}
_NPM_CLI = "/usr/lib/node_modules/npm/bin/npm-cli.js"
_CLAUDE_LAUNCHER = "/usr/local/bin/claude"


class PolicyIncludeError(ValueError):
    """A policy fragment is invalid or outside the configured profiles directory."""


class PolicyReadError(RuntimeError):
    """The sandbox's effective policy could not be read; callers must fail closed."""


EndpointIdentity = tuple[str, int | str]
_HOST_GLOB_CHARS = frozenset("*?[")


def _is_glob(value: str) -> bool:
    return any(char in value for char in _HOST_GLOB_CHARS)


def _patterns_overlap(left: str, right: str) -> bool:
    """Whether two endpoint host/port values can address the same destination.

    OpenShell endpoint hosts may be glob patterns (the managed Vertex profile
    uses ``*-aiplatform.googleapis.com``), so exact string equality is not
    enough: a hand-authored ``aiplatform.googleapis.com`` rule overlaps that
    composed pattern. Matching is case-insensitive (DNS names) and uses the
    same ``fnmatch`` glob semantics as the gateway (``*`` spans separators).

    When both sides are patterns, fall back to a fixed prefix/suffix check so
    ``*-aiplatform.googleapis.com`` does not falsely overlap ``*.example.com``
    while genuinely intersecting patterns are still rejected. That check only
    understands ``*``: a ``?`` or character class can match inside the literal
    prefix/suffix, so any such pair is uncertain and treated as an overlap
    (fail closed).
    """
    left, right = left.lower(), right.lower()
    if left == right:
        return True
    left_glob, right_glob = _is_glob(left), _is_glob(right)
    if not left_glob and not right_glob:
        return False
    if not left_glob:
        return fnmatch.fnmatchcase(left, right)
    if not right_glob:
        return fnmatch.fnmatchcase(right, left)
    # Both are patterns. `?` and `[...]` can match characters inside the
    # literal-looking prefix/suffix, so the star-only reasoning below cannot
    # prove them disjoint. Conservatively treat them as overlapping.
    if any(char in left or char in right for char in "?["):
        return True
    # Their literal prefixes/suffixes must be compatible, otherwise the
    # wildcard languages cannot intersect.
    left_prefix, right_prefix = left.split("*", 1)[0], right.split("*", 1)[0]
    if not (left_prefix.startswith(right_prefix) or right_prefix.startswith(left_prefix)):
        return False
    left_suffix, right_suffix = left.rsplit("*", 1)[-1], right.rsplit("*", 1)[-1]
    return left_suffix.endswith(right_suffix) or right_suffix.endswith(left_suffix)


def _endpoint_identity(endpoint: object) -> EndpointIdentity | None:
    """Return an endpoint's (host, port) identity, preserving int/str port forms."""
    if not isinstance(endpoint, dict):
        return None
    host, port = endpoint.get("host"), endpoint.get("port")
    if not isinstance(host, str) or not host:
        return None
    if isinstance(port, int):
        return (host, port)
    if isinstance(port, str) and port:
        return (host, port)
    return None


def _rule_endpoint_identities(rule: dict) -> set[EndpointIdentity]:
    """Return the (host, port) identities a network policy rule covers.

    A rule may carry its endpoint inline (L4 shorthand) and/or under an
    ``endpoints`` list; both shapes are collected, mirroring the endpoint
    traversal used for enforcement/settings sync in create.py. Hosts and
    ports may be glob patterns; callers matching them must use
    :func:`_patterns_overlap`, not set intersection.
    """
    endpoints = [rule, *(rule.get("endpoints") if isinstance(rule.get("endpoints"), list) else [])]
    identities: set[EndpointIdentity] = set()
    for endpoint in endpoints:
        identity = _endpoint_identity(endpoint)
        if identity is not None:
            identities.add(identity)
    return identities


def _identity_sort_key(identity: EndpointIdentity) -> tuple[str, str]:
    host, port = identity
    return (host.lower(), str(port))


def _identities_overlap(left: EndpointIdentity, right: EndpointIdentity) -> bool:
    (left_host, left_port) = left
    (right_host, right_port) = right
    return _patterns_overlap(left_host, right_host) and _patterns_overlap(str(left_port), str(right_port))


def find_provider_overlap(policy_data: object, provider_rules: dict[str, set[EndpointIdentity]]) -> str | None:
    """Strict #218 overlap guard: an error message, or None when no rule overlaps.

    Redundancy (#357 migration friction) is not considered here — use
    :func:`evaluate_provider_overlap` with provider rule specs when callers
    can distinguish a semantically identical hand-authored stanza from a
    conflicting one.
    """
    return evaluate_provider_overlap(policy_data, provider_rules).error


# Endpoint metadata that must agree exactly between a hand-authored rule and
# the composed provider rule covering the same endpoint. Absent-versus-present
# is a conflict: those differences pass the gateway's ambiguity validation yet
# break clients at runtime (#218, incident 2).
_ENDPOINT_METADATA_STRICT_KEYS = (
    "protocol",
    "enforcement",
    "tls",
    "path",
    "allowed_ips",
    "allow_encoded_slash",
    "websocket_credential_rewrite",
    "persisted_queries",
    "rules",
    "deny_rules",
)
# Keys compared only when both sides declare them. ``access`` on a composed
# provider rule scopes the provider's own credential grant (an L7 preset from
# the provider profile); hand-authored allow rules predate that field and
# rarely declare it, while every other mismatch stays a hard conflict.
_ENDPOINT_METADATA_COMPAT_KEYS = ("access",)
# Rule-level keys compared only when both sides declare them.
_RULE_METADATA_COMPAT_KEYS = ("binaries",)


@dataclass
class ProviderRuleSpec:
    """Full endpoint description of one composed ``_provider_*`` rule.

    ``endpoints`` maps each (host, port) identity to its endpoint metadata
    (protocol, enforcement, tls, path, ...). ``rule_metadata`` carries
    rule-level settings such as ``binaries``. Used to decide whether a
    hand-authored rule overlapping the composed rule is *redundant* (same
    semantics — allowed with a warning, #357) or *conflicting* (rejected,
    #218).
    """

    endpoints: dict[EndpointIdentity, dict] = dataclasses.field(default_factory=dict)
    rule_metadata: dict = dataclasses.field(default_factory=dict)


@dataclass
class ProviderOverlapFinding:
    """Result of the composed-vs-hand-authored overlap evaluation."""

    error: str | None = None
    warning: str | None = None


def endpoint_metadata(endpoint: dict) -> dict:
    """Policy-relevant metadata of one endpoint (everything but host/port)."""
    metadata: dict = {}
    for key in _ENDPOINT_METADATA_STRICT_KEYS:
        if key in endpoint:
            metadata[key] = endpoint[key]
    for key in _ENDPOINT_METADATA_COMPAT_KEYS:
        if key in endpoint:
            metadata[key] = endpoint[key]
    return metadata


def rule_endpoint_specs(rule: dict) -> dict[EndpointIdentity, dict]:
    """Endpoint identities and metadata covered by one network policy rule.

    Mirrors :func:`_rule_endpoint_identities`: a rule may carry its endpoint
    inline (L4 shorthand — the rule dict itself supplies the metadata) and/or
    under an ``endpoints`` list.
    """
    endpoints = [rule, *(rule.get("endpoints") if isinstance(rule.get("endpoints"), list) else [])]
    specs: dict[EndpointIdentity, dict] = {}
    for endpoint in endpoints:
        identity = _endpoint_identity(endpoint)
        if identity is not None and isinstance(endpoint, dict):
            specs[identity] = endpoint_metadata(endpoint)
    return specs


def _metadata_conflicts(hand_metadata: dict, provider_metadata: dict) -> bool:
    for key in _ENDPOINT_METADATA_STRICT_KEYS:
        if (key in hand_metadata) != (key in provider_metadata):
            return True
        if key in hand_metadata and hand_metadata[key] != provider_metadata[key]:
            return True
    for key in _ENDPOINT_METADATA_COMPAT_KEYS:
        if key in hand_metadata and key in provider_metadata and hand_metadata[key] != provider_metadata[key]:
            return True
    return False


def _hand_rule_is_redundant(hand_rule: dict, spec: ProviderRuleSpec) -> bool:
    """Whether a hand-authored rule is semantically identical to a composed rule.

    True only when the two rules cover exactly the same endpoints (matched as
    patterns, both directions) and every compared metadata key agrees. A
    redundant rule is safe to keep but should be removed — the composed
    ``_provider_*`` rule is authoritative (#357 migration friction item 1).
    """
    hand_specs = rule_endpoint_specs(hand_rule)
    if not hand_specs or not spec.endpoints:
        return False
    hand_identities = set(hand_specs)
    provider_identities = set(spec.endpoints)
    for hand in hand_identities:
        if not any(_identities_overlap(hand, provider) for provider in provider_identities):
            return False
    for provider in provider_identities:
        if not any(_identities_overlap(hand, provider) for hand in hand_identities):
            return False
    for hand_identity, hand_metadata in hand_specs.items():
        for provider_identity, provider_metadata in spec.endpoints.items():
            if not _identities_overlap(hand_identity, provider_identity):
                continue
            if _metadata_conflicts(hand_metadata, provider_metadata):
                return False
    hand_rule_metadata = {
        key: hand_rule[key] for key in _RULE_METADATA_COMPAT_KEYS if key in hand_rule and isinstance(hand_rule, dict)
    }
    for key, value in hand_rule_metadata.items():
        if key in spec.rule_metadata and spec.rule_metadata[key] != value:
            return False
    return True


def evaluate_provider_overlap(
    policy_data: object,
    provider_rules: dict[str, set[EndpointIdentity]],
    provider_rule_specs: dict[str, ProviderRuleSpec] | None = None,
) -> ProviderOverlapFinding:
    """Evaluate endpoint overlap between composed ``_provider_*`` and hand rules.

    ``provider_rules`` maps composed rule names (``_provider_<id>``) to the
    (host, port) identities they cover — either composed locally at create
    time or read back from a sandbox's effective policy at sync time. Any
    endpoint shared with a non-``_provider_`` rule in ``policy_data`` is a
    conflict regardless of whether explicit metadata values conflict: L4-vs-
    REST and absent-vs-present metadata differences pass the gateway's
    ambiguity validation yet break clients at runtime (issue #218, incident
    2) — unless ``provider_rule_specs`` proves the hand-authored rule is
    semantically identical to the composed one, in which case it is reported
    as redundant (a warning recommending removal, #357 migration friction).

    Hosts and ports are matched as patterns: the gateway accepts glob hosts
    (e.g. ``*-aiplatform.googleapis.com``), and an exact set intersection
    would silently miss a hand-authored rule covered by such a pattern.

    Every overlapping rule is evaluated — a partially-migrated profile can
    carry one redundant stanza *and* one conflicting stanza, and the conflict
    must still fail closed. Redundancy warnings are accumulated (first one
    wins for reporting); if any conflicting overlap exists, the error is
    returned and the warnings are suppressed (the create/sync is rejected
    either way). Returns a finding carrying at most one of an actionable
    error or a redundancy warning; both are None when no rule overlaps.
    """
    network_policies = policy_data.get("network_policies", {}) if isinstance(policy_data, dict) else {}
    if not isinstance(network_policies, dict):
        return ProviderOverlapFinding()
    warning: str | None = None
    for provider_rule, identities in provider_rules.items():
        if not identities:
            continue
        for name, rule in network_policies.items():
            if name.startswith("_provider_") or not isinstance(rule, dict):
                continue
            for hand_identity in sorted(_rule_endpoint_identities(rule), key=_identity_sort_key):
                if not any(_identities_overlap(provider_identity, hand_identity) for provider_identity in identities):
                    continue
                hand_host, hand_port = hand_identity
                # Prefer the literal endpoint in the message; fall back to the
                # provider pattern when the hand-authored side is the glob.
                pattern = next(
                    provider_identity
                    for provider_identity in sorted(identities, key=_identity_sort_key)
                    if _identities_overlap(provider_identity, hand_identity)
                )
                host, port = (hand_host, hand_port) if not _is_glob(hand_host) else pattern
                detail = (
                    ""
                    if hand_host == host and str(hand_port) == str(port)
                    else f" (provider pattern {pattern[0]}:{pattern[1]})"
                )
                spec = provider_rule_specs.get(provider_rule) if provider_rule_specs is not None else None
                if spec is not None and _hand_rule_is_redundant(rule, spec):
                    # Redundant, not conflicting: remember it and keep
                    # scanning — a later stanza may still conflict (#357
                    # review: fail-open on partially-migrated profiles).
                    if warning is None:
                        warning = (
                            f"network policy rule '{name}' duplicates composed provider rule "
                            f"'{provider_rule}' on {host}:{port}{detail}. The hand-authored rule is "
                            "redundant — composed _provider_* rules are authoritative for provider "
                            f"egress; remove the '{name}' rule from the profile policy (see "
                            "docs/configuration/credentials.md, 'Provider egress and trusted records')"
                        )
                    # This hand rule is decided; evaluate the next rule.
                    break
                return ProviderOverlapFinding(
                    error=(
                        f"network policy rule '{name}' overlaps composed provider rule "
                        f"'{provider_rule}' on {host}:{port}{detail}. Composed _provider_* rules are "
                        "authoritative for provider egress — remove the hand-authored "
                        f"'{name}' rule from the profile policy"
                    )
                )
    return ProviderOverlapFinding(warning=warning)


def effective_provider_rules(sandbox_name: str) -> dict[str, set[EndpointIdentity]]:
    """Return the composed ``_provider_*`` rules of a sandbox's effective policy.

    Fails closed: when the provider-composed policy cannot be retrieved or
    parsed, raises :class:`PolicyReadError` instead of returning an empty set.
    Returning empty would let ``policy sync`` rewrite a policy without
    checking it for provider overlap, defeating the #218 guard.
    """
    try:
        output = osh.policy_get_full(sandbox_name)
    except OSError as exc:
        msg = (
            f"could not read the effective policy for sandbox '{sandbox_name}' "
            f"(policy get --full failed: {exc}); refusing to sync without the "
            "composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg) from exc
    if not isinstance(output, str) or not output.strip():
        msg = (
            f"could not read the effective policy for sandbox '{sandbox_name}' "
            "(policy get --full returned no output); refusing to sync without the "
            "composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg)
    try:
        effective = json.loads(output)["policy"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        msg = (
            f"could not parse the effective policy for sandbox '{sandbox_name}' "
            "(policy get --full returned invalid JSON); refusing to sync without "
            "the composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg) from exc
    network_policies = effective.get("network_policies") if isinstance(effective, dict) else None
    if not isinstance(network_policies, dict):
        msg = (
            f"could not determine the composed provider rules from the effective policy "
            f"for sandbox '{sandbox_name}' (policy get --full had no network_policies "
            "mapping); refusing to sync — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg)
    return {
        name: _rule_endpoint_identities(rule)
        for name, rule in network_policies.items()
        if name.startswith("_provider_") and isinstance(rule, dict)
    }


def effective_provider_rule_specs(sandbox_name: str) -> dict[str, ProviderRuleSpec]:
    """Full specs of a sandbox's composed ``_provider_*`` rules (sync path).

    Like :func:`effective_provider_rules` but carries endpoint metadata, so
    the #357 redundancy check can distinguish a hand-authored rule that is
    semantically identical to the composed rule from a conflicting one.
    Fails closed on read/parse problems exactly like the identity-only
    variant.
    """
    try:
        output = osh.policy_get_full(sandbox_name)
    except OSError as exc:
        msg = (
            f"could not read the effective policy for sandbox '{sandbox_name}' "
            f"(policy get --full failed: {exc}); refusing to sync without the "
            "composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg) from exc
    if not isinstance(output, str) or not output.strip():
        msg = (
            f"could not read the effective policy for sandbox '{sandbox_name}' "
            "(policy get --full returned no output); refusing to sync without "
            "the composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg)
    try:
        effective = json.loads(output)["policy"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        msg = (
            f"could not parse the effective policy for sandbox '{sandbox_name}' "
            "(policy get --full returned invalid JSON); refusing to sync without "
            "the composed provider rules — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg) from exc
    network_policies = effective.get("network_policies") if isinstance(effective, dict) else None
    if not isinstance(network_policies, dict):
        msg = (
            f"could not determine the composed provider rules from the effective policy "
            f"for sandbox '{sandbox_name}' (policy get --full had no network_policies "
            "mapping); refusing to sync — retry, or run 'sandboxctl doctor'"
        )
        raise PolicyReadError(msg)
    specs: dict[str, ProviderRuleSpec] = {}
    for name, rule in network_policies.items():
        if not name.startswith("_provider_") or not isinstance(rule, dict):
            continue
        rule_metadata = {key: rule[key] for key in _RULE_METADATA_COMPAT_KEYS if key in rule}
        specs[name] = ProviderRuleSpec(endpoints=rule_endpoint_specs(rule), rule_metadata=rule_metadata)
    return specs


def _binary_path(entry: object) -> str | None:
    """Return a binary path from OpenShell's canonical object or a legacy string."""
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        path = entry.get("path")
        return path if isinstance(path, str) else None
    return None


def _normalize_endpoint_compatibility(endpoint: object) -> None:
    """Apply OpenShell 0.1 compatibility defaults to one policy endpoint."""
    if not isinstance(endpoint, dict):
        return
    # OpenShell 0.1 makes automatic TLS termination the implicit default and
    # rejects the legacy explicit value. Keep tls:skip and future values intact.
    if endpoint.get("tls") == "terminate":
        endpoint.pop("tls")
    # OpenShell 0.1 rejects a provider attachment when credentials can reach a
    # legacy L4-only endpoint unless that weaker boundary is explicitly
    # acknowledged. Existing sandboxctl profiles expressed L4 endpoints by
    # omitting protocol, so preserve their behavior with the required opt-in.
    if "host" in endpoint and "protocol" not in endpoint and "allow_uninspected_credentials" not in endpoint:
        endpoint["allow_uninspected_credentials"] = True
    # npm encodes the slash in scoped package names (any @scope/name
    # package, for example @mlflow%2Fopencode). OpenShell otherwise rejects these metadata requests
    # at L7, causing OpenCode package resolution to retry during boot.
    if endpoint.get("host") == "registry.npmjs.org":
        endpoint.setdefault("allow_encoded_slash", True)


def prepare_policy_for_apply(path: Path, profiles_dir: Path, target_dir: Path) -> Path:
    """Return a policy path ready for OpenShell, rendering when required."""
    root = profiles_dir.resolve()
    source_path = path.resolve()
    if not source_path.is_relative_to(root):
        raise PolicyIncludeError(f"Policy outside profiles directory: {path}")
    if not source_path.exists():
        return source_path
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "policy.yaml"
    target.write_text(render_policy(source_path, profiles_dir))
    return target


def render_policy(path: Path, profiles_dir: Path) -> str:
    """Render a policy, resolving ``!include`` paths relative to each YAML file.

    Included files must remain under ``profiles_dir`` so a profile cannot cause
    sandboxctl to read arbitrary host files into the policy sent to OpenShell.
    """
    root = profiles_dir.resolve()
    active_includes: set[Path] = set()

    def load(source: Path) -> object:
        resolved = source.resolve()
        if not resolved.is_relative_to(root):
            raise PolicyIncludeError(f"Policy include outside profiles directory: {source}")
        if resolved in active_includes:
            raise PolicyIncludeError(f"Recursive policy include: {source}")
        if len(active_includes) >= 16:
            raise PolicyIncludeError("Policy include depth exceeds 16 files")
        active_includes.add(resolved)

        class Loader(yaml.SafeLoader):
            pass

        def include(loader: Loader, node: yaml.ScalarNode) -> object:
            relative = loader.construct_scalar(node)
            include_path = (resolved.parent / relative).resolve()
            if include_path.suffix not in {".yaml", ".yml"}:
                raise PolicyIncludeError(f"Policy include must be a YAML file: {relative}")
            return load(include_path)

        Loader.add_constructor("!include", include)
        try:
            # Loader subclasses SafeLoader and only adds the scalar !include tag.
            return yaml.load(resolved.read_text(), Loader=Loader)  # noqa: S506
        except yaml.YAMLError as exc:
            raise PolicyIncludeError(f"Invalid policy YAML: {source}") from exc
        finally:
            active_includes.remove(resolved)

    data = load(path)
    if not isinstance(data, dict):
        raise PolicyIncludeError(f"Policy root must be a mapping: {path}")
    network_policies = data.get("network_policies", {})
    if not isinstance(network_policies, dict):
        raise PolicyIncludeError("network_policies must be a mapping")
    for policy in network_policies.values():
        if not isinstance(policy, dict):
            continue
        _normalize_endpoint_compatibility(policy)
        endpoints = policy.get("endpoints")
        if isinstance(endpoints, list):
            for endpoint in endpoints:
                _normalize_endpoint_compatibility(endpoint)
        binaries = policy.get("binaries")
        if binaries is None and "binaries" not in policy:
            continue
        if not isinstance(binaries, list):
            raise PolicyIncludeError("Policy binaries must be a list")
        # OpenShell's schema requires binary objects. Normalize legacy scalar
        # entries before rendering so a policy is never emitted with mixed types.
        normalized: list[object] = []
        for entry in binaries:
            path = _binary_path(entry)
            if not path or not path.strip():
                raise PolicyIncludeError("Policy binary entries must have a non-empty path")
            normalized.append({"path": path} if isinstance(entry, str) else entry)
        binaries = normalized
        policy["binaries"] = binaries
        paths = {path for entry in binaries if (path := _binary_path(entry)) is not None}
        if _OPENCODE_LAUNCHERS.intersection(paths):
            for compiled in _OPENCODE_COMPILED_BINARIES:
                if compiled not in paths:
                    binaries.append({"path": compiled})
        # pi (#247): same launcher-vs-kernel-path mismatch as opencode — a
        # /usr/local/bin/pi allowlist also needs the package-tree globs.
        if _PI_LAUNCHERS.intersection(paths):
            for compiled in _PI_COMPILED_BINARIES:
                if compiled not in paths:
                    binaries.append({"path": compiled})
        # npm's launcher is a script, so OpenShell identifies direct npm
        # connections as npm-cli.js and Claude-managed plugin installs as the
        # Claude launcher. Preserve the user's explicit npm allowlist while
        # permitting only those canonical executables.
        if _NPM_LAUNCHERS.intersection(paths):
            if _NPM_CLI not in paths:
                binaries.append({"path": _NPM_CLI})
            if _CLAUDE_LAUNCHER not in paths:
                binaries.append({"path": _CLAUDE_LAUNCHER})
    return yaml.safe_dump(data, sort_keys=False)


# ---------------------------------------------------------------------------
# Result dataclasses (shared with doctor.py)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class CheckResult:
    """Outcome of a single host-side check.

    ``indeterminate`` (#374): the check could not verify one of its aspects
    (for example the sandbox CA-freshness probe when the sandbox lacks the
    probe tooling or has no supervisor CA to compare against). The result
    still passes — the doctor report is advisory — but renderers show a
    distinct symbol (``?``) so an unverifiable state is never visually
    indistinguishable from a verified one.
    """

    passed: bool
    name: str
    details: str
    fix_hint: str | None = None
    indeterminate: bool = False


@dataclasses.dataclass
class FixResult:
    """Outcome of a fix applied to a running sandbox."""

    success: bool
    name: str
    details: str


@dataclasses.dataclass(frozen=True)
class PolicyDriftState:
    """Snapshot of how a sandbox's active policy compares to its profile."""

    status: str  # "current" | "network-drift" | "filesystem-drift" | "unknown" | "no-profile"
    details: str
    rendered: str | None = None  # rendered desired policy YAML when computable
    hot_reloadable: bool = False


# ---------------------------------------------------------------------------
# Sandbox → profile association store
# ---------------------------------------------------------------------------

# OpenCode providers the gateway registered and attached when the sandbox was
# created, encoded as a JSON string so the shared association store keeps its
# string-only schema. The value maps provider id to ``{"baseURL": ..., "env":
# ...}``. It is written once at create and never updated by a live re-push:
# OpenShell attachments and their egress rules are immutable for a sandbox's
# lifetime.
#
# The record is versioned because older writers could persist a
# profile-overridden endpoint instead of the endpoint the gateway actually
# registered. Only records written by the current schema are trustworthy
# attachment evidence; everything older is treated as unknown and requires
# recreation before a provider identity may change.
_OPENCODE_ATTACHMENTS_FIELD = "opencode_provider_attachments"
_OPENCODE_ATTACHMENTS_VERSION = 2


class ProviderAttachmentStateError(RuntimeError):
    """The persisted OpenCode provider attachment set cannot be read safely."""


def _encode_opencode_attachments(attachments: dict[str, tuple[str | None, str | None]]) -> str:
    payload = {
        "version": _OPENCODE_ATTACHMENTS_VERSION,
        "providers": {
            provider_id: {"baseURL": base_url, "env": env_var}
            for provider_id, (base_url, env_var) in attachments.items()
        },
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def record_policy_association(
    config: SandboxctlConfig,
    sandbox_name: str,
    profile_name: str,
    agent: str | None = None,
    *,
    opencode_provider_attachments: dict[str, tuple[str | None, str | None]] | None = None,
) -> None:
    """Persist which profile and coding agent a sandbox was created from.

    The association store is shared with gateway routing (005), so writing the
    profile must preserve the existing gateway field rather than replacing the
    whole entry. A damaged store raises
    :class:`~sandboxctl.associations.AssociationStoreError` and is left intact.

    ``agent`` is the immutable agent identity captured at creation/repair.
    Doctor uses it instead of re-deriving identity from the (mutable) profile:
    editing a profile from opencode to pi must not make doctor mutate an
    existing sandbox as if it had always been pi.

    ``opencode_provider_attachments`` records the provider identities the
    gateway attached at create (OpenCode custom/OpenAI-compatible providers).
    Live re-pushes must compare against this set, not the currently declared
    provider blocks: enabling a provider that was disabled at create does not
    add its gateway attachment or egress rule. Passing ``None`` (the default
    for sync/repair paths) leaves any existing record untouched.
    """
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    if not isinstance(entry, dict):
        entry = {}
    entry["profile"] = profile_name
    if agent is not None:
        entry["agent"] = agent
    if opencode_provider_attachments is not None:
        entry[_OPENCODE_ATTACHMENTS_FIELD] = _encode_opencode_attachments(opencode_provider_attachments)
    sandboxes[sandbox_name] = entry
    associations.store(config, sandboxes)


def lookup_policy_association(config: SandboxctlConfig, sandbox_name: str) -> str | None:
    """Return the profile recorded for a sandbox, or None.

    Only a missing store means "no association"; an unreadable or corrupt
    store raises instead of reading as empty.
    """
    entry = associations.load(config).get(sandbox_name)
    if not isinstance(entry, dict):
        return None
    profile = entry.get("profile")
    return profile if isinstance(profile, str) and profile else None


def lookup_policy_agent(config: SandboxctlConfig, sandbox_name: str) -> str | None:
    """Return the agent identity recorded for a sandbox, or None.

    A missing ``agent`` field means a pre-identity association (legacy
    sandbox); callers fall back to the profile's agent for those. An
    unreadable/corrupt store raises like :func:`lookup_policy_association`.
    """
    entry = associations.load(config).get(sandbox_name)
    if not isinstance(entry, dict):
        return None
    agent = entry.get("agent")
    return agent if isinstance(agent, str) and agent else None


def lookup_opencode_provider_attachments(
    config: SandboxctlConfig,
    sandbox_name: str,
) -> dict[str, tuple[str | None, str | None]] | None:
    """Return the OpenCode provider identities attached at creation.

    ``None`` means no attachment set was persisted (a sandbox created before
    attachments were recorded, or one whose create never completed the
    association write). Callers must treat that as *unknown*, not as an empty
    set. A record that exists but cannot be decoded, or that was written by an
    older schema, raises :class:`ProviderAttachmentStateError`: a damaged or
    legacy record can never prove a live transition safe. Only a current
    versioned record (written with the verified creation-time identities) is
    trusted.

    An unreadable/corrupt association store raises like
    :func:`lookup_policy_association`.
    """
    entry = associations.load(config).get(sandbox_name)
    if not isinstance(entry, dict):
        return None
    raw = entry.get(_OPENCODE_ATTACHMENTS_FIELD)
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ProviderAttachmentStateError(
            f"sandbox '{sandbox_name}': persisted OpenCode provider attachments are not a string; "
            "the attachment state is unknown — recreate the sandbox"
        )
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ProviderAttachmentStateError(
            f"sandbox '{sandbox_name}': persisted OpenCode provider attachments are not valid "
            f"JSON ({exc}); the attachment state is unknown — recreate the sandbox"
        ) from exc
    if not isinstance(payload, dict):
        raise ProviderAttachmentStateError(
            f"sandbox '{sandbox_name}': persisted OpenCode provider attachments are not an object; "
            "the attachment state is unknown — recreate the sandbox"
        )
    version = payload.get("version")
    if version != _OPENCODE_ATTACHMENTS_VERSION:
        raise ProviderAttachmentStateError(
            f"sandbox '{sandbox_name}': persisted OpenCode provider attachments use an untrusted "
            f"schema (version {version!r}, expected {_OPENCODE_ATTACHMENTS_VERSION}); the attachment "
            "state is unknown — recreate the sandbox"
        )
    providers = payload.get("providers")
    if not isinstance(providers, dict):
        raise ProviderAttachmentStateError(
            f"sandbox '{sandbox_name}': persisted OpenCode provider attachments do not contain a "
            "provider map; the attachment state is unknown — recreate the sandbox"
        )
    attachments: dict[str, tuple[str | None, str | None]] = {}
    for provider_id, value in providers.items():
        if not isinstance(value, dict):
            raise ProviderAttachmentStateError(
                f"sandbox '{sandbox_name}': persisted attachment for provider {provider_id!r} is "
                "not an object; the attachment state is unknown — recreate the sandbox"
            )
        base_url = value.get("baseURL")
        env_var = value.get("env")
        if base_url is not None and not isinstance(base_url, str):
            raise ProviderAttachmentStateError(
                f"sandbox '{sandbox_name}': persisted attachment for provider {provider_id!r} has "
                "an invalid endpoint; the attachment state is unknown — recreate the sandbox"
            )
        if env_var is not None and not isinstance(env_var, str):
            raise ProviderAttachmentStateError(
                f"sandbox '{sandbox_name}': persisted attachment for provider {provider_id!r} has "
                "an invalid credential reference; the attachment state is unknown — recreate the sandbox"
            )
        attachments[str(provider_id)] = (base_url, env_var)
    return attachments


def remove_policy_association(config: SandboxctlConfig, sandbox_name: str) -> None:
    """Drop a sandbox's profile/agent/attachment association, preserving gateway routing.

    A damaged store raises rather than being overwritten.
    """
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    if not isinstance(entry, dict):
        return
    changed = False
    for field in ("profile", "agent", _OPENCODE_ATTACHMENTS_FIELD):
        if field in entry:
            del entry[field]
            changed = True
    if not changed:
        return
    if entry:
        sandboxes[sandbox_name] = entry
    else:
        del sandboxes[sandbox_name]
    associations.store(config, sandboxes)


def resolve_policy_profile(sandbox_name: str, config: SandboxctlConfig) -> str | None:
    """Resolve the profile a sandbox's policy is compared against.

    An unreadable association store raises (via
    :func:`lookup_policy_association`) instead of falling through to the
    name-as-profile convention, which could silently pick the wrong profile.
    """
    association = lookup_policy_association(config, sandbox_name)
    if association:
        return association
    if sandbox_name in list_profiles(config):
        return sandbox_name
    return None


# ---------------------------------------------------------------------------
# Drift detection and reconciliation
# ---------------------------------------------------------------------------

_FILESYSTEM_POLICY_KEYS = ("filesystem", "filesystem_policy", "landlock")


def policy_drift_state(
    sandbox_name: str,
    profile_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
) -> PolicyDriftState:
    """Compare a sandbox's active base policy to the rendered profile policy.

    ``gateway`` (an openshell gateway name) overrides the recorded routing for
    this read only; it is used by ``policy sync --dry-run --gateway`` to
    preview another gateway without persisting an association.
    """
    try:
        profile = load_profile(profile_name, config)
    except Exception as exc:  # noqa: BLE001
        return PolicyDriftState("unknown", f"could not load profile '{profile_name}': {exc}")

    path = config.profiles_dir / profile.name / profile.sandbox.policy
    if not path.exists():
        return PolicyDriftState("unknown", f"profile policy not found: {path}")
    try:
        rendered = render_policy(path, config.profiles_dir)
        desired = yaml.safe_load(rendered) or {}
    except PolicyIncludeError as exc:
        return PolicyDriftState("unknown", str(exc))

    output = osh.policy_get_base(sandbox_name, gateway=gateway)
    try:
        active = json.loads(output)["policy"]
    except (json.JSONDecodeError, KeyError, TypeError):
        return PolicyDriftState("unknown", "could not retrieve the active base policy")

    network_drift = active.get("network_policies", {}) != desired.get("network_policies", {})
    filesystem_drift = any(active.get(key) != desired.get(key) for key in _FILESYSTEM_POLICY_KEYS)
    if not network_drift and not filesystem_drift:
        return PolicyDriftState(
            "current",
            "active network policy matches profile",
            rendered,
        )
    if filesystem_drift:
        return PolicyDriftState(
            "filesystem-drift",
            f"filesystem policy differs from profile; recreation required — run 'sandboxctl restart {sandbox_name}'",
            rendered,
        )
    return PolicyDriftState(
        "network-drift",
        "active network policy differs from profile; run 'sandboxctl policy sync "
        f"{sandbox_name}' or 'sandboxctl restart {sandbox_name}'",
        rendered,
        hot_reloadable=True,
    )


def sandbox_policy_drift_state(sandbox_name: str, config: SandboxctlConfig) -> PolicyDriftState:
    """Resolve the sandbox's profile and compute its drift state."""
    profile_name = resolve_policy_profile(sandbox_name, config)
    if profile_name is None:
        return PolicyDriftState("no-profile", "skipped (no profile with the sandbox name)")
    return policy_drift_state(sandbox_name, profile_name, config)


def summarize_network_drift(active: dict, desired: dict) -> str:
    """Compact added/removed/changed summary of network_policies rule names."""
    active_rules = active.get("network_policies", {}) if isinstance(active, dict) else {}
    desired_rules = desired.get("network_policies", {}) if isinstance(desired, dict) else {}
    added = sorted(set(desired_rules) - set(active_rules))
    removed = sorted(set(active_rules) - set(desired_rules))
    shared = set(active_rules) & set(desired_rules)
    changed = sorted(name for name in shared if active_rules[name] != desired_rules[name])
    parts = []
    if added:
        parts.append(f"added: {', '.join(added)}")
    if removed:
        parts.append(f"removed: {', '.join(removed)}")
    if changed:
        parts.append(f"changed: {', '.join(changed)}")
    return "; ".join(parts) or "rule contents differ"


def check_policy_drift(sandbox_name: str, config: SandboxctlConfig) -> CheckResult:
    """Compare the resolved profile's desired network policy to the active base policy."""
    state = sandbox_policy_drift_state(sandbox_name, config)
    if state.status == "no-profile":
        return CheckResult(True, "Policy drift", state.details)
    return CheckResult(state.status == "current", "Policy drift", state.details)


def fix_policy_drift(sandbox_name: str, config: SandboxctlConfig) -> FixResult:
    """Hot-reload network-only policy drift; filesystem drift requires recreation."""
    state = sandbox_policy_drift_state(sandbox_name, config)
    if state.status in ("no-profile", "current"):
        return FixResult(True, "Policy drift", "no reload needed")
    if state.status != "network-drift" or not state.rendered:
        return FixResult(False, "Policy drift", state.details)

    profile_name = resolve_policy_profile(sandbox_name, config) or sandbox_name
    desired = yaml.safe_load(state.rendered) or {}
    # Fail closed before reloading: a hand-authored rule that overlaps a
    # composed _provider_* rule passes the gateway's ambiguity validation when
    # the metadata differs subtly (L4 vs REST, absent vs present) yet breaks
    # clients at runtime (#218). A rule that is semantically identical to the
    # composed one is redundant, not conflicting: it is reported so the
    # profile can be cleaned up, but does not block the reload (#357).
    try:
        provider_rules = effective_provider_rules(sandbox_name)
        provider_specs = effective_provider_rule_specs(sandbox_name)
    except PolicyReadError as exc:
        return FixResult(False, "Policy drift", f"policy reload refused: {exc}")
    overlap = evaluate_provider_overlap(desired, provider_rules, provider_specs)
    if overlap.error:
        return FixResult(False, "Policy drift", f"policy reload rejected: {overlap.error}")
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "policy.yaml"
            path.write_text(state.rendered)
            osh.policy_set(sandbox_name, path)
    except (OSError, subprocess.CalledProcessError):
        return FixResult(False, "Policy drift", "policy reload failed")

    verified = policy_drift_state(sandbox_name, profile_name, config)
    if verified.status != "current":
        return FixResult(False, "Policy drift", "policy reload verification failed")
    # A redundant hand-authored stanza does not block the reload, but the
    # finding is surfaced so the profile can be cleaned up (#357).
    details = "network policy reloaded"
    if overlap.warning:
        details = f"{details}; warning: {overlap.warning}"
    return FixResult(True, "Policy drift", details)
