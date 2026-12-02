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
"""

from __future__ import annotations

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
