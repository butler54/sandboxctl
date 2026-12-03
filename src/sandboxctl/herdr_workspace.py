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
  sandboxctl (best-effort — the identity is also persisted in the
  association store). Token values are ≤80 chars and every name part is
  restricted to ``[A-Za-z0-9_-]`` (see :func:`herdr_identity_token`).
- **Lifecycle**: :func:`ensure_herdr_workspace` never duplicates a
  workspace — it reuses a recorded workspace whose panes are all alive and
  rebuilds (close + create + re-stamp) when the workspace or any pane
  process is gone; a pane state that cannot be *determined* re-raises
  instead of reading as dead. The mapping is recorded before anything else
  can fail after create, so an unrecorded workspace is never left behind.
  :func:`release_herdr_workspace` is the best-effort hook behind
  ``delete``/``restart``: close the workspace, clear the mapping, and
  never fail the sandbox operation when herdr is absent.
- **Build completion**: the mapping carries a ``cockpit_ready`` flag,
  written only after the cockpit's pane commands were confirmed launched
  (#314). A live workspace without it is an interrupted build — rebuilt,
  never focused as ready.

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

A second, smaller caveat: token parts are sanitized to ``[A-Za-z0-9_-]``,
so two sandbox names that differ only in sanitized-away characters
(``my.box`` and ``my-box``) share one identity token. The association-store
mapping stays distinct (it is keyed by the raw sandbox name), but the
server-side stamp cannot tell the two apart.

This module is the primitive layer for the ``--herdr`` cockpit (#314);
nothing here focuses or layouts panes.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from sandboxctl import associations
from sandboxctl.config import SandboxctlConfig
from sandboxctl.gateways import lookup_gateway_association
from sandboxctl.herdr import (
    HERDR_BINARY_MISSING,
    HERDR_TIMEOUT,
    CliHerdrClient,
    HerdrClient,
    HerdrError,
    HerdrUnparsableOutputError,
)

__all__ = [
    "ACTIVE_GATEWAY_SCOPE",
    "HERDR_COCKPIT_SESSION",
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
    "herdr_client_kwargs",
    "herdr_identity_token",
    "lookup_herdr_workspace",
    "record_herdr_workspace",
    "release_herdr_workspace",
    "resolve_herdr_scope",
    "sanitize_herdr_token_part",
    "sandboxes_with_herdr_workspaces",
]

#: ``--source`` value sandboxctl stamps on every workspace it creates.
HERDR_METADATA_SOURCE = "sandboxctl"

#: The named herdr session every sandboxctl↔herdr interaction runs on (#314).
#: A dedicated session keeps cockpits isolated from the user's own herdr
#: sessions, and it is the session whose server ``open --herdr``
#: auto-starts (``herdr --session sandboxctl server start``). Attach to it
#: with ``herdr --session sandboxctl`` to view and drive cockpits.
HERDR_COCKPIT_SESSION = "sandboxctl"

#: Herdr's documented maximum token value length (issue #315).
HERDR_TOKEN_MAX_LENGTH = 80

#: Scope used for sandboxes on the CLI-active gateway (no recorded gateway
#: association). A sentinel, not a gateway key: it is deterministic so the
#: same sandbox never maps to two scopes across calls.
ACTIVE_GATEWAY_SCOPE = "_active"

#: Herdr error code for a workspace that no longer exists (doc-derived).
WORKSPACE_NOT_FOUND = "workspace_not_found"

#: Herdr error code for a pane that no longer exists (doc-derived). The only
#: pane failure that reads as *dead*: every other error leaves the pane's
#: state unknown, and unknown must never destroy a live cockpit (#350).
PANE_NOT_FOUND = "pane_not_found"

#: Error codes that mean "herdr is not usable right now" (absent binary,
#: server down, hung): close attempts failing with these are expected
#: no-ops for the lifecycle hooks, not warnings.
_HERDR_DOWN_CODES = frozenset({HERDR_BINARY_MISSING, "server_not_running", HERDR_TIMEOUT})

#: Association-store field prefixes. The gateway key is the suffix, so the
#: same sandbox name on two gateways keeps distinct fields; the unscoped
#: (active-gateway) form has no suffix, matching how a human would write it.
_WORKSPACE_FIELD = "herdr_workspace"
# Not a secret: the association-store field *name* for the identity token.
_TOKEN_FIELD = "herdr_token"  # noqa: S105
# Written only when the cockpit's pane commands were confirmed launched
# (#314 review): a live workspace without it is rebuilt, never focused as
# ready — a successful `workspace create` + split alone proves nothing.
_COCKPIT_READY_FIELD = "herdr_cockpit_ready"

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


def _mapping_fields(scope: str) -> tuple[str, str, str]:
    suffix = f":{scope}" if scope != ACTIVE_GATEWAY_SCOPE else ""
    return f"{_WORKSPACE_FIELD}{suffix}", f"{_TOKEN_FIELD}{suffix}", f"{_COCKPIT_READY_FIELD}{suffix}"


@dataclass(frozen=True)
class HerdrWorkspaceMapping:
    """The persisted ``{gateway, sandbox} → workspace`` association."""

    workspace_id: str
    token: str
    #: Whether the cockpit's pane commands were confirmed launched (#314).
    #: A live workspace without it is an interrupted build: rebuilt, never
    #: focused as ready.
    cockpit_ready: bool = False


def record_herdr_workspace(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    gateway: str | None = None,
    workspace_id: str,
    token: str,
    cockpit_ready: bool = False,
) -> None:
    """Persist the workspace mapping (gateway-scoped) in the association store.

    Existing fields (gateway, profile, ...) are preserved; a damaged store
    raises :class:`~sandboxctl.associations.AssociationStoreError` rather
    than being overwritten. Writing a scoped mapping also drops any legacy
    unscoped fields for the sandbox, so only one form ever lingers.

    ``cockpit_ready`` is written only when True (and cleared otherwise), so
    a re-record after a rebuild can never leave a stale readiness flag
    next to a fresh workspace id.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field, ready_field = _mapping_fields(scope)
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    entry = dict(entry) if isinstance(entry, dict) else {}
    entry[workspace_field] = workspace_id
    entry[token_field] = token
    # The store only accepts string values, so the flag is the literal
    # "true"; anything else (or absent) reads as not ready.
    if cockpit_ready:
        entry[ready_field] = "true"
    else:
        entry.pop(ready_field, None)
    if scope != ACTIVE_GATEWAY_SCOPE:
        # Migration-on-write: a legacy unscoped mapping must not linger
        # next to the scoped one and be re-adopted later.
        entry.pop(_WORKSPACE_FIELD, None)
        entry.pop(_TOKEN_FIELD, None)
        entry.pop(_COCKPIT_READY_FIELD, None)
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

    A legacy *unscoped* mapping (recorded before the sandbox had a gateway
    association) is adopted and migrated to the resolved scope on read, so
    gaining a gateway association reuses the existing workspace instead of
    duplicating it under a second scope.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field, ready_field = _mapping_fields(scope)
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    if not isinstance(entry, dict):
        return None
    workspace_id = entry.get(workspace_field)
    if isinstance(workspace_id, str) and workspace_id:
        token = entry.get(token_field)
        if not isinstance(token, str) or not token:
            # The token is deterministic; recompute it rather than treating
            # a partially written record as "no workspace".
            token = herdr_identity_token(scope, sandbox_name)
        return HerdrWorkspaceMapping(
            workspace_id=workspace_id,
            token=token,
            cockpit_ready=entry.get(ready_field) == "true",
        )
    if scope == ACTIVE_GATEWAY_SCOPE:
        return None  # unscoped fields are the scoped fields here
    legacy_id = entry.get(_WORKSPACE_FIELD)
    if not isinstance(legacy_id, str) or not legacy_id:
        return None
    # Migrate the legacy unscoped mapping to the resolved scope.
    token = entry.get(_TOKEN_FIELD)
    if not isinstance(token, str) or not token:
        token = herdr_identity_token(scope, sandbox_name)
    cockpit_ready = entry.get(_COCKPIT_READY_FIELD) == "true"
    entry.pop(_WORKSPACE_FIELD, None)
    entry.pop(_TOKEN_FIELD, None)
    entry.pop(_COCKPIT_READY_FIELD, None)
    entry[workspace_field] = legacy_id
    entry[token_field] = token
    if cockpit_ready:
        entry[ready_field] = "true"
    associations.store(config, sandboxes)
    return HerdrWorkspaceMapping(workspace_id=legacy_id, token=token, cockpit_ready=cockpit_ready)


def sandboxes_with_herdr_workspaces(config: SandboxctlConfig) -> list[str]:
    """Every sandbox name with a recorded herdr workspace mapping (#316).

    Scans both the scoped (``herdr_workspace:<gateway>``) and legacy
    unscoped (``herdr_workspace``) store fields, so ``doctor --herdr``
    without a target covers every cockpit sandboxctl ever opened — running
    or not. Sorted for deterministic output; a damaged store raises
    :class:`~sandboxctl.associations.AssociationStoreError` (fail closed,
    like every other association consumer).
    """
    sandboxes = associations.load(config)
    names = [
        name
        for name, entry in sandboxes.items()
        if isinstance(entry, dict) and any(field.startswith(_WORKSPACE_FIELD) for field in entry)
    ]
    return sorted(names)


def clear_herdr_workspace(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    gateway: str | None = None,
) -> bool:
    """Drop the sandbox's herdr mapping fields; returns whether anything changed.

    Both the scoped and the legacy unscoped forms are removed, so a
    close/delete leaves nothing behind regardless of which form recorded
    the workspace. Other associations (gateway, profile, ...) are
    preserved, and an entry left empty is removed entirely — the same
    discipline as :func:`sandboxctl.gateways.remove_gateway_association`.
    """
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    workspace_field, token_field, ready_field = _mapping_fields(scope)
    fields = [workspace_field, token_field, ready_field]
    if scope != ACTIVE_GATEWAY_SCOPE:
        fields.extend((_WORKSPACE_FIELD, _TOKEN_FIELD, _COCKPIT_READY_FIELD))
    sandboxes = associations.load(config)
    entry = sandboxes.get(sandbox_name)
    if not isinstance(entry, dict):
        return False
    changed = False
    for field in fields:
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
    """One pane's process state.

    ``alive=False`` covers both a dead process and a pane herdr reports as
    gone (``pane_not_found``). Any *unknown* state — a server error, a
    timeout, an unparsable payload — never reaches this dataclass:
    :func:`inspect_herdr_workspace` re-raises instead of guessing, because
    "could not check" must never be mistaken for "dead" (#350).
    """

    pane: str
    alive: bool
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
    """Pane ids from a workspace envelope, or None when the shape is unusable.

    An empty pane list is valid (and returned as ``[]``): a workspace with
    no panes is a useless cockpit but not an unreadable one.
    """
    if not isinstance(payload, dict):
        return None
    panes = payload.get("panes")
    if not isinstance(panes, list):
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

    Fail-closed by design, on both verbs (#350 review):

    - ``workspace get``: only a herdr-reported ``workspace_not_found``
      reads as "gone"; any other failure re-raises.
    - ``pane process-info``: only ``pane_not_found`` reads as a dead pane
      (the pane is gone, the cockpit is broken); any other failure —
      server error, timeout, unparsable payload — re-raises as *unknown*.

    Callers must therefore never see "live is False" for a workspace whose
    state they could not actually determine: that confusion is what used
    to close live workspaces and duplicate them.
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
        raise HerdrUnparsableOutputError(
            f"herdr workspace get payload for {workspace_id} lacks a usable 'panes' list: {payload!r}"
        )
    panes: list[PaneLiveness] = []
    for pane_id in pane_ids:
        try:
            info = client.pane_process_info(pane_id)
        except HerdrError as exc:
            if exc.code != PANE_NOT_FOUND:
                raise
            panes.append(PaneLiveness(pane=pane_id, alive=False, detail="pane is gone (pane_not_found)"))
            continue
        panes.append(
            PaneLiveness(pane=pane_id, alive=info.alive, detail="process running" if info.alive else "process is dead")
        )
    dead = [pane for pane in panes if not pane.alive]
    if not panes:
        reason = f"workspace {workspace_id} has no panes"
        live = False
    else:
        reason = "all pane processes are alive" if not dead else _dead_reason(dead)
        live = not dead
    return WorkspaceLiveness(
        workspace_id=workspace_id,
        exists=True,
        live=live,
        panes=tuple(panes),
        reason=reason,
    )


def _dead_reason(dead: list[PaneLiveness]) -> str:
    first = dead[0]
    return f"pane {first.pane} {first.detail}"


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


def herdr_client_kwargs(config: SandboxctlConfig | None = None) -> dict[str, str]:
    """The ``[herdr]`` ``binary``/``min_version`` overrides as CliHerdrClient kwargs (#317).

    One helper so every client-construction seam — the cockpit-session
    client, the in-pane client, and the #316 flows to come — applies the
    same config parity. Without a config (or with an empty ``binary``) the
    client's own defaults apply.
    """
    if config is None:
        return {}
    kwargs: dict[str, str] = {"min_version": config.herdr.min_version}
    if config.herdr.binary:
        kwargs["binary"] = config.herdr.binary
    return kwargs


def default_herdr_client(config: SandboxctlConfig | None = None) -> HerdrClient:
    """Build the herdr client used by CLI-facing flows.

    A named factory (not an inline ``CliHerdrClient()``) so tests inject the
    fake-herdr script here — herdr is never a test dependency — and so every
    sandboxctl entry point shares one construction seam. Since #314 the
    client is bound to the cockpit session
    (:data:`HERDR_COCKPIT_SESSION`): every sandboxctl↔herdr interaction —
    the cockpit, ``herdr status``/``close``, and the delete/restart
    lifecycle hooks — talks to the same server, so a workspace the cockpit
    created is always the one status reports and close releases.

    Since #317 the ``[herdr]`` config section rides along when a config is
    given: ``binary`` replaces PATH discovery and ``min_version`` raises the
    version floor. Without a config the module defaults apply.
    """
    return CliHerdrClient(session=HERDR_COCKPIT_SESSION, **herdr_client_kwargs(config))


def ensure_herdr_workspace(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    client: HerdrClient | None = None,
    no_focus: bool = False,
) -> HerdrWorkspaceState:
    """Return a live herdr workspace for the sandbox, creating one only when needed.

    The deterministic-identity primitive #314's ``open --herdr`` calls
    (focus/layout stays there). Contract, per issue #315 and the #350
    review:

    - A recorded workspace that still exists (``workspace get``) whose
      panes' processes are all alive (``pane process-info``) is **reused**
      — repeat opens never duplicate a workspace. A pane state that cannot
      be determined re-raises instead of reading as dead: an unknown
      workspace is never destroyed.
    - A dead or missing workspace is **rebuilt once**: closed when still
      present, re-created, re-stamped with the identity token, and the
      mapping updated.
    - The mapping is recorded **immediately after create**; if that store
      write fails, the fresh workspace is closed again (rollback) and the
      store failure propagates — an unrecorded workspace must never be
      left behind for the next ensure to duplicate.
    - The metadata stamp is **best-effort**: a stamp failure is reported in
      ``detail`` but keeps the (recorded, usable) workspace, because the
      identity also lives in the association store and failing here would
      trade a working cockpit for a duplicate on the next open.
    - Herdr being absent or unusable *propagates* as :class:`HerdrError`
      (callers gate availability with actionable messaging); only the
      workspace's own death ever triggers a rebuild.

    ``gateway`` is the association-store gateway key; ``None`` resolves the
    sandbox's recorded association (``_active`` when unscoped).
    ``no_focus`` passes through to ``workspace create`` so the cockpit can
    build its panes before the workspace is focused (#314). Raises
    :class:`HerdrIdentityError` when the identity cannot fit herdr's token
    limits, and
    :class:`~sandboxctl.associations.AssociationStoreError` for a damaged
    association store.
    """
    if client is None:
        client = default_herdr_client(config)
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

    payload = client.workspace_create(sandbox_name, no_focus=no_focus)
    workspace_id = payload.get("id")
    if not isinstance(workspace_id, str) or not workspace_id:
        raise HerdrUnparsableOutputError(
            f"herdr workspace create payload lacks the required 'id' (str) field: {payload!r}"
        )
    pane_ids = _pane_ids(payload) or []
    # Record before stamping (#350 review): the mapping must exist the
    # moment the workspace does, or any later failure would orphan an
    # unrecorded workspace and the next ensure would duplicate it.
    try:
        record_herdr_workspace(config, sandbox_name, gateway=scope, workspace_id=workspace_id, token=token)
    except associations.AssociationStoreError:
        # Roll the creation back so nothing unrecorded lingers. Closing is
        # best-effort: a server that just failed the store write's sibling
        # call may be gone too, and the workspace goes with it.
        try:
            client.workspace_close(workspace_id)
        except HerdrError:
            pass
        raise
    stamp_detail = ""
    try:
        client.workspace_report_metadata(workspace_id, source=HERDR_METADATA_SOURCE, token=token)
    except HerdrError as exc:
        # Best-effort: the identity is also persisted in the association
        # store, and failing the cockpit over a metadata hiccup would
        # create a duplicate on the next open.
        stamp_detail = f"; metadata stamp failed ({exc.code}: {exc.message})"
    return HerdrWorkspaceState(
        sandbox=sandbox_name,
        gateway=scope,
        workspace_id=workspace_id,
        token=token,
        panes=tuple(pane_ids),
        created=True,
        detail=detail + stamp_detail,
    )


def release_herdr_workspace(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    gateway: str | None = None,
    client: HerdrClient | None = None,
    warn: Callable[[str], None] | None = None,
) -> bool:
    """Close the sandbox's herdr workspace and clear its mapping.

    The lifecycle hook behind ``delete`` (no orphan) and ``restart``
    (invalidate so the next open rebuilds). Best-effort by contract:

    - Herdr being absent (binary missing, server down, timeout) is a
      silent no-op, and a damaged association store is swallowed — the
      sandbox operation must never fail because of a cockpit.
    - The mapping is cleared regardless: it names something sandboxctl can
      no longer verify, and a stale id must never block a rebuild.
    - When the close fails *while herdr is up* — an error other than the
      absent kinds or ``workspace_not_found`` — ``warn`` (when given)
      receives a human-readable message so the user can clean up manually.

    It does not raise for herdr or association-store failures; callers
    that must never fail still wrap it defensively, because a filesystem
    error while writing the store can propagate. Returns True only when a
    workspace was actually closed.
    """
    try:
        mapping = lookup_herdr_workspace(config, sandbox_name, gateway=gateway)
    except (associations.AssociationStoreError, HerdrIdentityError):
        return False
    if mapping is None:
        return False
    if client is None:
        client = default_herdr_client(config)
    closed = False
    try:
        client.workspace_close(mapping.workspace_id)
        closed = True
    except HerdrError as exc:
        if exc.code not in _HERDR_DOWN_CODES and exc.code != WORKSPACE_NOT_FOUND and warn is not None:
            warn(
                f"herdr workspace {mapping.workspace_id} for sandbox '{sandbox_name}' could not be "
                f"closed ({exc.code}: {exc.message}); the mapping was cleared — close the "
                "workspace manually if it lingers"
            )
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
    token: str | None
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
    recorded — and ``token`` is None with it, computed lazily so a sandbox
    whose name cannot fit herdr's token limits (and has no workspace
    anyway) still gets a readable status instead of an identity error.
    ``unavailable`` carries herdr's actionable error when the workspace
    could not be verified (binary missing, server not running, or a pane
    state that could not be determined). Raises
    :class:`~sandboxctl.associations.AssociationStoreError` for a damaged
    association store — a caller-facing failure.
    """
    if client is None:
        client = default_herdr_client(config)
    scope = resolve_herdr_scope(config, sandbox_name, gateway)
    mapping = lookup_herdr_workspace(config, sandbox_name, gateway=scope)
    if mapping is None:
        return HerdrWorkspaceStatus(
            sandbox=sandbox_name, gateway=scope, token=None, mapping=None, liveness=None, unavailable=None
        )
    try:
        # Gate on availability like the cockpit does (#317): the configured
        # [herdr] binary/min_version apply here too, and a below-floor or
        # absent herdr is reported as "could not verify" with its
        # actionable message instead of a traceback.
        client.ensure_available()
        status = client.server_status()
        if not status.running:
            return HerdrWorkspaceStatus(
                sandbox=sandbox_name,
                gateway=scope,
                token=mapping.token,
                mapping=mapping,
                liveness=None,
                unavailable=(
                    f"herdr server is not running (status: {status.status}) — "
                    f"start it with `herdr --session {HERDR_COCKPIT_SESSION} server start` and retry"
                ),
            )
        liveness = inspect_herdr_workspace(client, mapping.workspace_id)
    except HerdrError as exc:
        return HerdrWorkspaceStatus(
            sandbox=sandbox_name,
            gateway=scope,
            token=mapping.token,
            mapping=mapping,
            liveness=None,
            unavailable=exc.message,
        )
    return HerdrWorkspaceStatus(
        sandbox=sandbox_name, gateway=scope, token=mapping.token, mapping=mapping, liveness=liveness, unavailable=None
    )
