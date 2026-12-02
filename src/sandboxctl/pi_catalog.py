"""Pinned model catalogs from the pi release sandboxctl stages config for.

pi resolves a built-in provider's model list from its own bundled catalog.
sandboxctl cannot validate an ``openai`` default against pi's runtime catalog
(pi runs offline in the sandbox), so the 1.7.0 OpenAI model ids are vendored
here from ``@earendil-works/pi-ai@1.7.0`` ``dist/providers/data/openai.json``.
A configured model that is absent from this set would make pi ignore the
requested default and resolve another provider/model at runtime; staging
rejects it explicitly instead.

Keep this file in sync with the pi version pinned by the sandbox image. The
schema fixtures under ``tests/data/`` are the matching 1.7.0 contract.

The catalog is version-keyed: a profile may use a custom image with a pi
release other than the pinned one. For a recognized release the matching
vendored catalog is used; for an unknown release sandboxctl validates model
shape only and warns (see ``create._pi_validate_openai_model_ids``) instead of
falsely rejecting a model that release may support.
"""

from __future__ import annotations

import re

PI_VERSION = "1.7.0"

# Chat, classifier, and image model ids exposed by pi 1.7.0's built-in
# "openai" provider (all entries whose catalog provider is "openai").
PI_1_7_0_OPENAI_MODEL_IDS = frozenset(
    {
        "chat-latest",
        "gpt-4.1",
        "gpt-4.1-mini",
        "gpt-4o",
        "gpt-4o-2024-08-06",
        "gpt-4o-2024-11-20",
        "gpt-4o-mini",
        "gpt-5",
        "gpt-5-mini",
        "gpt-5-nano",
        "gpt-5-pro",
        "gpt-5.1",
        "gpt-5.2",
        "gpt-5.2-pro",
        "gpt-5.3-codex",
        "gpt-5.4",
        "gpt-5.4-mini",
        "gpt-5.4-nano",
        "gpt-5.4-pro",
        "gpt-5.5",
        "gpt-5.5-pro",
        "gpt-5.6-cyber",
        "gpt-5.6-luna",
        "gpt-5.6-sol",
        "gpt-5.6-terra",
        "gpt-6-astra",
        "gpt-6-astra-healthcare",
        "gpt-6-cyber",
        "gpt-6-luna",
        "gpt-6-sol",
        "gpt-6.1-sol",
        "gpt-6.1-sol-healthcare",
        "gpt-6.1-terra",
        "gpt-6.2-astra",
        "gpt-6.2-astra-healthcare",
        "gpt-6.2-sol",
        "gpt-6.2-sol-healthcare",
        "gpt-daybreak-blue-latest",
        "gpt-daybreak-red-latest",
        "o3",
        "o3-pro",
    }
)

# Version-keyed vendored catalogs. Add an entry only together with the matching
# schema fixtures and a ``pi --version`` observation from the supported image.
PI_OPENAI_MODEL_CATALOGS: dict[str, frozenset[str]] = {
    PI_VERSION: PI_1_7_0_OPENAI_MODEL_IDS,
}

_PI_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?$", re.IGNORECASE)


def normalize_pi_version(version: str | None) -> str | None:
    """Return a normalised ``major.minor[.patch]`` version, or None.

    ``pi --version`` may print a bare version, a ``v`` prefix, or a
    prerelease/build suffix. Anything that does not start with a numeric
    version is not a version we can map to a vendored catalog.
    """
    if not isinstance(version, str):
        return None
    match = _PI_VERSION_RE.match(version.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return f"{major}.{minor}.{patch}" if patch is not None else f"{major}.{minor}"


def _catalog_entry_for_version(version: str | None) -> tuple[str, frozenset[str]] | None:
    normalized = normalize_pi_version(version)
    if normalized is None:
        return None
    catalog = PI_OPENAI_MODEL_CATALOGS.get(normalized)
    if catalog is not None:
        return normalized, catalog
    # A release in the same major.minor series reuses that series' catalog;
    # patch releases do not normally change the built-in model list.
    series = ".".join(normalized.split(".")[:2]) + "."
    for known, known_catalog in PI_OPENAI_MODEL_CATALOGS.items():
        if known.startswith(series):
            return known, known_catalog
    return None


def openai_model_catalog_for_version(version: str | None) -> frozenset[str] | None:
    """Vendored OpenAI catalog for a pi release, or None when unknown.

    Exact versions use their own entry. A release in the same ``major.minor``
    series as a vendored catalog reuses that catalog; a different series is
    unknown.
    """
    entry = _catalog_entry_for_version(version)
    return entry[1] if entry is not None else None


def openai_catalog_version_for_version(version: str | None) -> str | None:
    """Vendored catalog release selected for ``version``, or None when unknown."""
    entry = _catalog_entry_for_version(version)
    return entry[0] if entry is not None else None


def supported_pi_versions() -> tuple[str, ...]:
    """Pi releases with a vendored OpenAI catalog, newest first."""
    return tuple(sorted(PI_OPENAI_MODEL_CATALOGS, key=lambda value: tuple(map(int, value.split("."))), reverse=True))
