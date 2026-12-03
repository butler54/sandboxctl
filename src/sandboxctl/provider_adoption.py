"""Local trusted-identity records for pre-2.x gateway providers (#357).

OpenShell providers created before sandboxctl's versioned identity-label
scheme carry no ``sandboxctl-provider-identity`` label, so label-based reuse
verification fails closed and reconciliation used to demand their deletion —
which the gateway refuses while running sandboxes pin them. Adoption is the
non-destructive migration path: the provider's *live* identity is verified
against the desired plan (type, credential/config references from the
provider read API; endpoints from the gateway's live provider profile), and
the verified identity digest is recorded locally. From then on the provider
is trusted exactly like a labelled one.

The store is a small JSON file under the sandboxctl config directory, keyed
by gateway and provider name. A damaged store is never silently rewritten:
reading it raises so trust decisions stay fail-closed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sandboxctl.config import SandboxctlConfig
from sandboxctl.openshell import ProviderAdoption

ADOPTION_STORE_VERSION = 1
_DEFAULT_GATEWAY_KEY = "default"


class AdoptionRecordError(RuntimeError):
    """The local provider adoption store cannot be read safely."""


def store_path(config: SandboxctlConfig) -> Path:
    """Path of the local adoption record store."""
    return Path(config.config_dir) / "provider_adoption.json"


def _gateway_key(gateway: str | None) -> str:
    return gateway if gateway else _DEFAULT_GATEWAY_KEY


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
    path = store_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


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
    verified ones, scoped to one gateway.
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
