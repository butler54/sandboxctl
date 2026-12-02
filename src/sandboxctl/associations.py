"""Shared sandbox association store (gateway routing + policy profile).

``sandboxes.json`` records which gateway and profile each sandbox was created
from. The store is shared by :mod:`sandboxctl.gateways` and
:mod:`sandboxctl.policy`, so both must agree on what a damaged store means.

Only a genuinely missing file is treated as an empty store. Anything else —
an unreadable file, invalid JSON, or an unexpected schema — fails closed: the
caller gets an actionable :class:`AssociationStoreError` instead of an empty
mapping. Returning empty would silently route operations to the active
gateway and let a subsequent association write overwrite the damaged file.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from sandboxctl.config import SandboxctlConfig


class AssociationStoreError(RuntimeError):
    """The sandbox association store exists but cannot be safely read."""


def path(config: SandboxctlConfig) -> Path:
    """Location of the shared sandbox association store."""
    return config.config_dir / "sandboxes.json"


def _refuse(store: Path, reason: str) -> AssociationStoreError:
    return AssociationStoreError(
        f"sandbox association store {store} {reason}; refusing to treat it as "
        "empty or overwrite it — repair or remove the file, then retry"
    )


def _validate(store: Path, data: object) -> dict[str, dict[str, str]]:
    if not isinstance(data, dict):
        raise _refuse(store, "does not contain a JSON object")
    if "sandboxes" not in data:
        raise _refuse(store, "does not contain a 'sandboxes' object")
    sandboxes = data["sandboxes"]
    if not isinstance(sandboxes, dict):
        raise _refuse(store, "has a 'sandboxes' value that is not a JSON object")
    for name, entry in sandboxes.items():
        if not isinstance(entry, dict):
            raise _refuse(store, f"has a non-object association for sandbox {name!r}")
        for field, value in entry.items():
            if not isinstance(value, str):
                raise _refuse(store, f"has a non-string {field!r} value for sandbox {name!r}")
    return sandboxes


def load(config: SandboxctlConfig) -> dict[str, dict[str, str]]:
    """Read the association store, treating only a missing file as empty.

    Raises :class:`AssociationStoreError` when the file exists but cannot be
    read, decoded, or validated. The caller must not fall back to permissive
    behavior (for example, the active gateway) and must not write to the store.
    """
    store = path(config)
    try:
        raw = store.read_text()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise _refuse(store, f"could not be read ({exc})") from exc
    try:
        data = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise _refuse(store, f"is not valid JSON ({exc})") from exc
    return _validate(store, data)


def store(config: SandboxctlConfig, sandboxes: dict[str, dict[str, str]]) -> None:
    """Write the association store atomically via a temp file and os.replace."""
    destination = path(config)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=destination.parent, prefix=".sandboxes-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as handle:
            json.dump({"sandboxes": sandboxes}, handle, indent=2)
            handle.write("\n")
        os.replace(tmp_name, destination)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
