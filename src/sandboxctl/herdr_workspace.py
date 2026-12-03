"""Deterministic Herdr workspace identity and lifecycle for sandboxes (#315).

Herdr's workspace *name* is display text with no uniqueness contract, and
sandboxctl is multi-gateway: the same sandbox name can exist on two
gateways. This module makes the ``--herdr`` cockpit's workspace identity
deterministic by binding it to ``(gateway, sandbox name)``:

- **Mapping**: ``{gateway, sandbox} → workspace_id`` is persisted in the
  existing sandbox association store (``sandboxes.json``, the same store
  :func:`sandboxctl.gateways.record_gateway_association` uses), under
  gateway-scoped fields so the same sandbox name on two gateways never
  shares a workspace. Missing herdr fields are simply "no workspace yet"
  (backward compatible with stores written before #315).
- **Server-side stamp**: every created workspace is stamped with
  ``workspace report-metadata <id> --source sandboxctl --token
  sandbox=<gateway>/<name>`` so the workspace is attributable even outside
  sandboxctl. Token values are ≤80 chars and every name part is restricted
  to ``[A-Za-z0-9_-]`` (see :func:`herdr_identity_token`).
- **Lifecycle**: :func:`ensure_herdr_workspace` never duplicates a
  workspace — it reuses a recorded workspace whose panes are all alive and
  rebuilds (close + create + re-stamp) when the workspace or any pane
  process is gone. :func:`release_herdr_workspace` is the best-effort hook
  behind ``delete``/``restart``: close the workspace, clear the mapping,
  and never fail the sandbox operation when herdr is absent.

The gateway scope is the sandbox's *gateway key* — the same identifier the
association store records (``gateways.lookup_gateway_association``). Callers
that do not pass one get the sandbox's recorded association, falling back to
the ``_active`` sentinel scope for sandboxes on the CLI-active gateway.

Known limitation (deliberate): the herdr CLI surface captured in #313/#315
can *write* workspace metadata but not query it back, and herdr offers no
server-side filter on it. When sandboxctl's local store is lost there is
therefore no way to recover the previous workspace id, and
:func:`ensure_herdr_workspace` creates a fresh workspace instead — the old
one may linger until the herdr server restarts (its stamped token still
identifies it for manual cleanup). The stamp is the recovery hook a future
herdr metadata query (#319 live validation) can build on.

This module is the primitive layer for the ``--herdr`` cockpit (#314);
nothing here focuses or layouts panes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sandboxctl import associations
from sandboxctl.config import SandboxctlConfig
from sandboxctl.gateways import lookup_gateway_association
from sandboxctl.herdr import (
    CliHerdrClient,
    HerdrClient,
    HerdrError,
    HerdrUnparsableOutputError,
)

__all__ = [
    "ACTIVE_GATEWAY_SCOPE",
    "HERDR_METADATA_SOURCE",
    "HERDR_TOKEN_MAX_LENGTH",
    "HerdrIdentityError",
    "HerdrWorkspaceMapping",
    "HerdrWorkspaceState",
    "HerdrWorkspaceStatus",
    "PaneLiveness",
    "WorkspaceLiveness",
    "clear_herdr_workspace",
    "default_herdr_client",
    "describe_herdr_workspace",
    "ensure_herdr_workspace",
    "herdr_identity_token",
    "lookup_herdr_workspace",
    "record_herdr_workspace",
    "release_herdr_workspace",
    "resolve_herdr_scope",
    "sanitize_herdr_token_part",
]

#: ``--source`` value sandboxctl stamps on every workspace it creates.
HERDR_METADATA_SOURCE = "sandboxctl"

#: Herdr's documented maximum token value length (issue #315).
HERDR_TOKEN_MAX_LENGTH = 80

#: Scope used for sandboxes on the CLI-active gateway (no recorded gateway
#: association). A sentinel, not a gateway key: it is deterministic so the
#: same sandbox never maps to two scopes across calls.
ACTIVE_GATEWAY_SCOPE = "_active"

#: Herdr error code for a workspace that no longer exists (doc-derived).
WORKSPACE_NOT_FOUND = "workspace_not_found"

#: Association-store field prefixes. The gateway key is the suffix, so the
#: same sandbox name on two gateways keeps distinct fields; the unscoped
#: (active-gateway) form has no suffix, matching how a human would write it.
_WORKSPACE_FIELD = "herdr_workspace"
# Not a secret: the association-store field *name* for the identity token.
_TOKEN_FIELD = "herdr_token"  # noqa: S105

_TOKEN_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")


class HerdrIdentityError(ValueError):
    """A sandbox identity cannot be represented as a herdr metadata token."""


def sanitize_herdr_token_part(value: str) -> str:
    """Replace every character outside ``[A-Za-z0-9_-]`` with ``-``.

    Herdr restricts token name parts to ``[A-Za-z0-9_-]`` (issue #315);
    sandbox names and gateway keys may additionally contain dots, so the
    same sanitization is applied everywhere a part is embedded in a token.
    """
    return _TOKEN_UNSAFE.sub("-", value)


def herdr_identity_token(gateway_key: str | None, sandbox_name: str) -> str:
    """The deterministic metadata token for a sandbox: ``sandbox=<gw>/<name>``.

    ``gateway_key`` is the association-store gateway key; ``None`` (the
    CLI-active gateway) scopes to the ``_active`` sentinel. The whole token
    value is ≤ :data:`HERDR_TOKEN_MAX_LENGTH` characters; longer identities
    raise :class:`HerdrIdentityError` (pick a shorter name) rather than
    being truncated, because truncation would break determinism.
    """
    if not gateway_key:
        gateway_key = ACTIVE_GATEWAY_SCOPE
    scope = sanitize_herdr_token_part(gateway_key)
    name = sanitize_herdr_token_part(sandbox_name)
    if not name:
        raise HerdrIdentityError(f"sandbox name {sandbox_name!r} has no characters usable in a herdr token")
    token = f"sandbox={scope}/{name}"
    if len(token) > HERDR_TOKEN_MAX_LENGTH:
        raise HerdrIdentityError(
            f"herdr metadata token {token!r} exceeds the {HERDR_TOKEN_MAX_LENGTH}-character limit "
            f"({len(token)} characters); use a shorter sandbox or gateway name"
        )
    return token


def resolve_herdr_scope(config: SandboxctlConfig, sandbox_name: str, gateway: str | None = None) -> str:
    """The gateway scope a sandbox's herdr mapping lives under.

    An explicit ``gateway`` (a gateway key) wins; otherwise the sandbox's
    recorded gateway association is used, falling back to
    :data:`ACTIVE_GATEWAY_SCOPE` for sandboxes on the CLI-active gateway.
    A damaged association store raises
    :class:`~sandboxctl.associations.AssociationStoreError` (fail closed,
    like every other association consumer).
    """
    if gateway:
        return gateway
    key = lookup_gateway_association(config, sandbox_name)
    return key if key else ACTIVE_GATEWAY_SCOPE


def _mapping_fields(scope: str) -> tuple[str, str]:
    suffix = f":{scope}" if scope != ACTIVE_GATEWAY_SCOPE else ""
    return f"{_WORKSPACE_FIELD}{suffix}", f"{_TOKEN_FIELD}{suffix}"


@dataclass(frozen=True)
class HerdrWorkspaceMapping:
    """The persisted ``{gateway, sandbox} → workspace`` association."""

    workspace_id: str
    token: str


def record_herdr_workspace(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    gateway: str | None = None,
    workspace_id: str,
    token: str,
) -> None:
    """Persist the workspace mapping (gateway-scoped) in the association store.

    Existing fields (gateway, profile, ...) are preserved; a damaged store
    raises :class:`~sandboxctl.associations.AssociationStoreError` rather
    than being overwritten.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field = _mapping_fields(scope)
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    entry = dict(entry) if isinstance(entry, dict) else {}
    entry[workspace_field] = workspace_id
    entry[token_field] = token
    sandboxes[sandbox_name] = entry
    associations.store(config, sandboxes)


def lookup_herdr_workspace(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    gateway: str | None = None,
) -> HerdrWorkspaceMapping | None:
    """Return the sandbox's recorded herdr workspace mapping, or None.

    ``None`` means "no workspace yet" (a sandbox created before #315, or
    one whose cockpit was never opened). A damaged store raises
    :class:`~sandboxctl.associations.AssociationStoreError`.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field = _mapping_fields(scope)
    entry = associations.load(config).get(sandbox_name)
    if not isinstance(entry, dict):
        return None
    workspace_id = entry.get(workspace_field)
    if not isinstance(workspace_id, str) or not workspace_id:
        return None
    token = entry.get(token_field)
    if not isinstance(token, str) or not token:
        # The token is deterministic; recompute it rather than treating a
        # partially written record as "no workspace".
        token = herdr_identity_token(scope, sandbox_name)
    return HerdrWorkspaceMapping(workspace_id=workspace_id, token=token)


def clear_herdr_workspace(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    gateway: str | None = None,
) -> bool:
    """Drop the sandbox's herdr mapping fields; returns whether anything changed.

    Other associations (gateway, profile, ...) are preserved, and an entry
    left empty is removed entirely — the same discipline as
    :func:`sandboxctl.gateways.remove_gateway_association`.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field = _mapping_fields(scope)
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    if not isinstance(entry, dict):
        return False
    changed = False
    for field in (workspace_field, token_field):
        if field in entry:
            del entry[field]
            changed = True
    if not changed:
        return False
    if entry:
        sandboxes[sandbox_name] = entry
    else:
        del sandboxes[sandbox_name]
    associations.store(config, sandboxes)
    return True


# ---------------------------------------------------------------------------
# Liveness inspection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PaneLiveness:
    """One pane's process state; ``alive=None`` means "could not determine"."""

    pane: str
    alive: bool | None
    detail: str = ""


@dataclass(frozen=True)
class WorkspaceLiveness:
    """The verified state of a recorded workspace."""

    workspace_id: str
    exists: bool
    live: bool
    panes: tuple[PaneLiveness, ...]
    reason: str


def _pane_ids(payload: object) -> list[str] | None:
    """Pane ids from a workspace envelope, or None when the shape is unusable."""
    if not isinstance(payload, dict):
        return None
    panes = payload.get("panes")
    if not isinstance(panes, list) or not panes:
        return None
    ids: list[str] = []
    for pane in panes:
        pane_id = pane.get("id") if isinstance(pane, dict) else None
        if not isinstance(pane_id, str) or not pane_id:
            return None
        ids.append(pane_id)
    return ids


def inspect_herdr_workspace(client: HerdrClient, workspace_id: str) -> WorkspaceLiveness:
    """Verify a workspace exists and its panes' processes are alive.

    Fail-closed by design: only a herdr-reported ``workspace_not_found``
    reads as "gone". Any other failure (server not running, binary missing,
    opaque error, unparsable envelope) *raises* :class:`HerdrError` so
    callers never mistake "herdr is unusable right now" for "the workspace
    is dead" — that confusion is what used to duplicate workspaces.
    """
    try:
        payload = client.workspace_get(workspace_id)
    except HerdrError as exc:
        if exc.code == WORKSPACE_NOT_FOUND:
            return WorkspaceLiveness(
                workspace_id=workspace_id,
                exists=False,
                live=False,
                panes=(),
                reason=f"workspace {workspace_id} is gone ({exc.code})",
            )
        raise
    pane_ids = _pane_ids(payload)
    if pane_ids is None:
        return WorkspaceLiveness(
            workspace_id=workspace_id,
            exists=True,
            live=False,
            panes=(),
            reason=f"workspace {workspace_id} has no usable panes",
        )
    panes: list[PaneLiveness] = []
    for pane_id in pane_ids:
        try:
            info = client.pane_process_info(pane_id)
        except HerdrError as exc:
            panes.append(PaneLiveness(pane=pane_id, alive=None, detail=f"{exc.code}: {exc.message}"))
            continue
        panes.append(
            PaneLiveness(pane=pane_id, alive=info.alive, detail="process running" if info.alive else "process dead")
        )
    dead = [pane for pane in panes if pane.alive is not True]
    reason = "all pane processes are alive" if not dead else _dead_reason(dead)
    return WorkspaceLiveness(
        workspace_id=workspace_id,
        exists=True,
        live=not dead,
        panes=tuple(panes),
        reason=reason,
    )


def _dead_reason(dead: list[PaneLiveness]) -> str:
    first = dead[0]
    if first.alive is None:
        return f"pane {first.pane} process is gone ({first.detail})"
    return f"pane {first.pane} process is dead"


# ---------------------------------------------------------------------------
# ensure / release / describe
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HerdrWorkspaceState:
    """The workspace a sandbox's cockpit may use (#314 focuses/layouts it)."""

    sandbox: str
    gateway: str
    workspace_id: str
    token: str
    panes: tuple[str, ...]
    created: bool
    detail: str


def default_herdr_client() -> HerdrClient:
    """Build the herdr client used by CLI-facing flows.

    A named factory (not an inline ``CliHerdrClient()``) so tests inject the
    fake-herdr script here — herdr is never a test dependency — and so every
    sandboxctl entry point shares one construction seam.
    """
    return CliHerdrClient()


def ensure_herdr_workspace(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    client: HerdrClient | None = None,
) -> HerdrWorkspaceState:
    """Return a live herdr workspace for the sandbox, creating one only when needed.

    The deterministic-identity primitive #314's ``open --herdr`` calls
    (focus/layout stays there). Contract, per issue #315:

    - A recorded workspace that still exists (``workspace get``) whose
      panes' processes are all alive (``pane process-info``) is **reused**
      — repeat opens never duplicate a workspace.
    - A dead or missing workspace is **rebuilt once**: closed when still
      present, re-created, re-stamped with the identity token, and the
      mapping updated.
    - Herdr being absent or unusable *propagates* as :class:`HerdrError`
      (callers gate availability with actionable messaging); only the
      workspace's own death ever triggers a rebuild.

    ``gateway`` is the association-store gateway key; ``None`` resolves the
    sandbox's recorded association (``_active`` when unscoped). Raises
    :class:`HerdrIdentityError` when the identity cannot fit herdr's token
    limits, and
    :class:`~sandboxctl.associations.AssociationStoreError` for a damaged
    association store.
    """
    if client is None:
        client = default_herdr_client()
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    token = herdr_identity_token(scope, sandbox_name)
    mapping = lookup_herdr_workspace(config, sandbox_name, gateway=scope)

    if mapping is not None:
        liveness = inspect_herdr_workspace(client, mapping.workspace_id)
        if liveness.live:
            return HerdrWorkspaceState(
                sandbox=sandbox_name,
                gateway=scope,
                workspace_id=mapping.workspace_id,
                token=mapping.token,
                panes=tuple(pane.pane for pane in liveness.panes),
                created=False,
                detail=f"reusing live workspace {mapping.workspace_id}",
            )
        detail = f"rebuilt: {liveness.reason}"
        if liveness.exists:
            # Dead panes: the workspace shell lingers but its cockpit is
            # gone. Close it (tolerating a concurrent disappearance) before
            # creating the replacement so nothing is orphaned.
            try:
                client.workspace_close(mapping.workspace_id)
            except HerdrError as exc:
                if exc.code != WORKSPACE_NOT_FOUND:
                    raise
            detail = f"rebuilt: closed {mapping.workspace_id} ({liveness.reason})"
    else:
        detail = "created: no workspace recorded"

    payload = client.workspace_create(sandbox_name)
    workspace_id = payload.get("id")
    if not isinstance(workspace_id, str) or not workspace_id:
        raise HerdrUnparsableOutputError(
            f"herdr workspace create payload lacks the required 'id' (str) field: {payload!r}"
        )
    pane_ids = _pane_ids(payload) or []
    client.workspace_report_metadata(workspace_id, source=HERDR_METADATA_SOURCE, token=token)
    record_herdr_workspace(config, sandbox_name, gateway=scope, workspace_id=workspace_id, token=token)
    return HerdrWorkspaceState(
        sandbox=sandbox_name,
        gateway=scope,
        workspace_id=workspace_id,
        token=token,
        panes=tuple(pane_ids),
        created=True,
        detail=detail,
    )


def release_herdr_workspace(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    client: HerdrClient | None = None,
) -> bool:
    """Close the sandbox's herdr workspace and clear its mapping. Never raises.

    The lifecycle hook behind ``delete`` (no orphan) and ``restart``
    (invalidate so the next open rebuilds): best-effort by contract — when
    herdr is absent or not running the close is skipped, the mapping is
    cleared anyway (it can no longer be verified), and the sandbox
    operation must never fail. Returns True only when a workspace was
    actually closed.
    """
    try:
        mapping = lookup_herdr_workspace(config, sandbox_name, gateway=gateway)
    except (associations.AssociationStoreError, HerdrIdentityError):
        return False
    if mapping is None:
        return False
    if client is None:
        client = default_herdr_client()
    closed = False
    try:
        client.workspace_close(mapping.workspace_id)
        closed = True
    except HerdrError:
        # Absent binary/server, or the workspace already went with it. The
        # mapping is cleared regardless: it names something sandboxctl can
        # no longer manage, and a stale id must never block a rebuild.
        closed = False
    try:
        clear_herdr_workspace(config, sandbox_name, gateway=gateway)
    except associations.AssociationStoreError:
        pass
    return closed


@dataclass(frozen=True)
class HerdrWorkspaceStatus:
    """Everything ``sandboxctl herdr status`` reports for a sandbox."""

    sandbox: str
    gateway: str
    token: str
    mapping: HerdrWorkspaceMapping | None
    liveness: WorkspaceLiveness | None
    unavailable: str | None


def describe_herdr_workspace(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    client: HerdrClient | None = None,
) -> HerdrWorkspaceStatus:
    """Gather the sandbox's herdr workspace status for reporting.

    Never rebuilds anything. ``mapping=None`` means no workspace is
    recorded; ``unavailable`` carries herdr's actionable error when the
    workspace could not be verified (binary missing, server not running).
    Raises :class:`~sandboxctl.associations.AssociationStoreError` for a
    damaged association store and :class:`HerdrIdentityError` for an
    unrepresentable identity — both are caller-facing failures.
    """
    if client is None:
        client = default_herdr_client()
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    token = herdr_identity_token(scope, sandbox_name)
    mapping = lookup_herdr_workspace(config, sandbox_name, gateway=scope)
    if mapping is None:
        return HerdrWorkspaceStatus(
            sandbox=sandbox_name, gateway=scope, token=token, mapping=None, liveness=None, unavailable=None
        )
    try:
        status = client.server_status()
        if not status.running:
            return HerdrWorkspaceStatus(
                sandbox=sandbox_name,
                gateway=scope,
                token=token,
                mapping=mapping,
                liveness=None,
                unavailable=(
                    f"herdr server is not running (status: {status.status}) — "
                    "start it with `herdr server start` and retry"
                ),
            )
        liveness = inspect_herdr_workspace(client, mapping.workspace_id)
    except HerdrError as exc:
        return HerdrWorkspaceStatus(
            sandbox=sandbox_name, gateway=scope, token=token, mapping=mapping, liveness=None, unavailable=exc.message
        )
    return HerdrWorkspaceStatus(
        sandbox=sandbox_name, gateway=scope, token=token, mapping=mapping, liveness=liveness, unavailable=None
    )
