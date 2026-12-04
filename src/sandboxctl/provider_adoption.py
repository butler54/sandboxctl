"""Local trusted-identity records for pre-2.x gateway providers (#357).

OpenShell providers created before sandboxctl's versioned identity-label
scheme carry no ``sandboxctl-provider-identity`` label, so label-based reuse
verification fails closed and reconciliation used to demand their deletion —
which the gateway refuses while running sandboxes pin them. Adoption is the
non-destructive migration path: the provider's *live* identity is verified
against the desired plan (type, credential/config references from the
provider read API; endpoints from the gateway's live provider profile), and
the verified identity digest is recorded locally as evidence.

The record supplements — never replaces — live verification: unlike the
gateway label, this file is not written by the gateway, so every verification
re-reads the live gateway state and (re-)writes the record only after that
check passes.

The store is a small JSON file under the sandboxctl config directory, keyed
by the **resolved** gateway name (an unresolved "active gateway" falls back
to a ``__active__`` sentinel that cannot collide with a real gateway name)
and by provider name, so trust never bleeds across gateways. Writes are
atomic (mkstemp + os.replace) and a damaged store is never silently
rewritten: reading it raises so trust decisions stay fail-closed.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sandboxctl.config import SandboxctlConfig
from sandboxctl.openshell import AdoptionRecordError, ProviderAdoption

__all__ = [
    "ADOPTION_STORE_VERSION",
    "AdoptionRecordError",
    "AdoptionContext",
    "adoption_context",
    "attached_sandboxes",
    "record",
    "store_path",
    "trusted_digest",
]

ADOPTION_STORE_VERSION = 1
# Bucket for "the CLI-active gateway, name unknown" — dunder names cannot be
# real openshell gateway names, so this never collides with a resolved name.
_ACTIVE_GATEWAY_KEY = "__active__"


def store_path(config: SandboxctlConfig) -> Path:
    """Path of the local adoption record store."""
    return Path(config.config_dir) / "provider_adoption.json"


def _gateway_key(gateway: str | None) -> str:
    """Bucket key for one gateway, resolving "active" to its real name.

    An explicit (already resolved) gateway name is used verbatim. ``None``
    means the CLI-active gateway: resolving its name keeps records scoped per
    gateway instead of bleeding trust from one gateway's provider to a
    same-named provider on another. When the active name cannot be resolved
    (no gateway configured / unreadable state), a dunder sentinel that cannot
    collide with a real gateway name is used.
    """
    if gateway:
        return gateway
    from sandboxctl import gateways

    try:
        return gateways.active_gateway_name() or _ACTIVE_GATEWAY_KEY
    except Exception:  # noqa: BLE001 — resolution failure must not crash trust decisions
        return _ACTIVE_GATEWAY_KEY


def _load(config: SandboxctlConfig) -> dict:
    """Load and validate the adoption store (an empty store is valid)."""
    path = store_path(config)
    if not path.exists():
        return {"version": ADOPTION_STORE_VERSION, "gateways": {}}
    try:
        payload = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise AdoptionRecordError(
            f"provider adoption record at {path} cannot be read ({exc}); fix or remove the file, then retry"
        ) from exc
    if not isinstance(payload, dict) or payload.get("version") != ADOPTION_STORE_VERSION:
        raise AdoptionRecordError(
            f"provider adoption record at {path} uses an unrecognized schema; fix or remove the file, then retry"
        )
    gateways = payload.get("gateways")
    if not isinstance(gateways, dict) or not all(isinstance(entry, dict) for entry in gateways.values()):
        raise AdoptionRecordError(
            f"provider adoption record at {path} is damaged (gateways map is invalid); "
            "fix or remove the file, then retry"
        )
    return payload


def _store(config: SandboxctlConfig, payload: dict) -> None:
    """Atomically persist the adoption store (mkstemp + os.replace).

    A partially written store must never be observable: readers fail closed
    on damaged JSON, so a torn write would block every provider operation
    until the file is fixed. Writing to a sibling temporary file and renaming
    makes the swap atomic.
    """
    path = store_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    try:
        fd, temp_path = tempfile.mkstemp(dir=path.parent, prefix=".provider_adoption.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(content)
            os.replace(temp_path, path)
        except BaseException:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise AdoptionRecordError(
            f"provider adoption record at {path} could not be written ({exc}); "
            "fix the permissions or remove the file, then retry"
        ) from exc


def trusted_digest(config: SandboxctlConfig, gateway: str | None, name: str) -> str | None:
    """Return the adopted identity digest for a provider, or None."""
    entry = _load(config)["gateways"].get(_gateway_key(gateway))
    if not isinstance(entry, dict):
        return None
    digest = entry.get(name)
    if isinstance(digest, dict):
        value = digest.get("digest")
        return value if isinstance(value, str) and value else None
    # Tolerate the plain ``name -> digest`` shape written by early builds.
    return digest if isinstance(digest, str) and digest else None


def record(
    config: SandboxctlConfig,
    gateway: str | None,
    name: str,
    digest: str,
    *,
    attached_sandboxes: list[str] | None = None,
) -> None:
    """Record a live-verified identity for a provider (non-destructive)."""
    payload = _load(config)
    key = _gateway_key(gateway)
    gateways = payload["gateways"]
    entry = gateways.get(key)
    if not isinstance(entry, dict):
        entry = {}
        gateways[key] = entry
    record_entry: dict = {"digest": digest, "recorded_at": datetime.now(UTC).isoformat()}
    if attached_sandboxes is not None:
        record_entry["attached_sandboxes"] = list(attached_sandboxes)
    entry[name] = record_entry
    _store(config, payload)


def attached_sandboxes(config: SandboxctlConfig, gateway: str | None, name: str) -> list[str]:
    """Return the sandboxes recorded as attached when the provider was adopted."""
    entry = _load(config)["gateways"].get(_gateway_key(gateway))
    if not isinstance(entry, dict):
        return []
    record_entry = entry.get(name)
    if not isinstance(record_entry, dict):
        return []
    sandboxes = record_entry.get("attached_sandboxes")
    return list(sandboxes) if isinstance(sandboxes, list) else []


@dataclass
class AdoptionContext:
    """Bridge between openshell's verification and the local adoption store.

    Implements the :class:`~sandboxctl.openshell.ProviderAdoption` protocol:
    verification reads recorded digests through this object and records newly
    verified ones, scoped to one gateway. The record is evidence only —
    verification always re-reads the live gateway state.
    """

    config: SandboxctlConfig
    gateway: str | None

    def trusted_digest(self, name: str) -> str | None:
        return trusted_digest(self.config, self.gateway, name)

    def record(self, name: str, digest: str) -> None:
        record(self.config, self.gateway, name, digest)


def adoption_context(config: SandboxctlConfig, gateway: str | None) -> ProviderAdoption:
    """Build the adoption seam for verification on one gateway."""
    return AdoptionContext(config=config, gateway=gateway)
