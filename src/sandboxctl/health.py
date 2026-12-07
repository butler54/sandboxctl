"""Container liveness checks and auto-recovery."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum

# Legacy naming (pre-workspace scoping): openshell-sandbox-{name}
_CONTAINER_PREFIX = "openshell-sandbox-"
# A sandbox UUID is fixed-width; do not treat an arbitrary dashed token (or a
# UUID-shaped sandbox NAME embedded in the container name) as the UUID.
_UUID_PATTERN = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
# Workspace-scoped naming (OpenShell 0.0.9x+): openshell-{workspace}--{name}-{uuid}
# Double braces keep the fixed-width UUID quantifiers intact through .format().
_WORKSPACE_SCOPED_RE = (
    r"^openshell-[^-]+--{name}-"
    r"(?P<uuid>[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{4}}-[0-9a-fA-F]{{12}})$"
)
# Supervisor sidecar (OpenShell >= 0.1.7): openshell-supervisor-{sandbox-uuid}
_SUPERVISOR_PREFIX = "openshell-supervisor-"
# OpenShell labels every managed container with its sandbox identity. These are
# the only container-local evidence that can link a UUID-less legacy name to a
# gateway-reported sandbox (#R4).
_LABEL_SANDBOX_ID = "openshell.ai/sandbox-id"
_LABEL_SANDBOX_NAME = "openshell.ai/sandbox-name"
_LABEL_MANAGED = "openshell.managed"
_UUID_RE = re.compile(_UUID_PATTERN)
# The gateway's sandbox ID field (not any UUID-shaped token in `sandbox get`).
_SANDBOX_ID_RE = re.compile(
    rf"^\s*(?:sandbox\s*)?(?:id|uuid|sandbox[_-]?id)\s*(?::|=|\s)\s*({_UUID_PATTERN})\s*$",
    re.IGNORECASE | re.MULTILINE,
)
# Bounded wait for a wedged sandbox to leave the Starting phase (#236).
_WEDGE_PHASE_TIMEOUT = 60.0
_WEDGE_POLL_INTERVAL = 2.0


class ContainerState(Enum):
    RUNNING = "running"
    STOPPED = "stopped"
    PAUSED = "paused"
    MISSING = "missing"
    UNKNOWN = "unknown"


class GatewayState(Enum):
    """State of the OpenShell gateway service."""

    RUNNING = "running"
    STOPPED = "stopped"
    MISSING = "missing"
    UNKNOWN = "unknown"


class ComputeState(Enum):
    """State of the Podman compute backend."""

    RUNNING = "running"
    STOPPED = "stopped"
    MISSING = "missing"
    UNKNOWN = "unknown"


class GatewayApiState(Enum):
    """Reachability of the OpenShell gateway API."""

    RUNNING = "running"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DiskUsage:
    percent: int
    severity: str
    details: str


@dataclass(frozen=True)
class StorageSummary:
    kind: str
    size_bytes: int
    reclaimable_bytes: int


@dataclass(frozen=True)
class SandboxVolumeUsage:
    sandbox_name: str
    volume_names: tuple[str, ...]
    size_bytes: int | None


@dataclass(frozen=True)
class StorageBreakdown:
    summaries: tuple[StorageSummary, ...]
    sandboxes: tuple[SandboxVolumeUsage, ...]
    shared_volumes: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass
class HealthReport:
    """Diagnostic report for a sandbox."""

    sandbox_name: str
    container_state: ContainerState
    compute_state: ComputeState
    gateway_state: GatewayState
    gateway_api_state: GatewayApiState
    ssh_reachable: bool
    recovery_action: str
    details: list[str]
    # A failed Starting-phase wedge recovery must stay unhealthy even when a
    # later SSH liveness probe succeeds: the supervisor is still disconnected.
    wedge_recovery_failed: bool = False
    # Non-None when the managed SSH alias is ambiguous: the alias may resolve
    # to a different sandbox, so open/health must not use it.
    ssh_alias_ambiguity: str | None = None

    @property
    def healthy(self) -> bool:
        return (
            self.compute_state == ComputeState.RUNNING
            and self.gateway_state == GatewayState.RUNNING
            and self.gateway_api_state == GatewayApiState.RUNNING
            and self.container_state == ContainerState.RUNNING
            and self.ssh_reachable
            and not self.wedge_recovery_failed
            and self.ssh_alias_ambiguity is None
        )


def _podman_env() -> dict[str, str] | None:
    """Build environment for podman commands. macOS needs CONTAINERS_MACHINE_PROVIDER."""
    if sys.platform != "darwin":
        return None
    env = os.environ.copy()
    env.setdefault("CONTAINERS_MACHINE_PROVIDER", "applehv")
    return env


def _run(
    cmd: list[str],
    timeout: int = 10,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command with timeout, capturing output."""
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)


def check_disk_usage(warn_percent: int = 80, fail_percent: int = 90) -> DiskUsage | None:
    """Return Podman backing-store pressure without scanning sandbox volumes."""
    command = ["podman", "machine", "ssh", "--", "df", "-Pk", "/"] if sys.platform == "darwin" else ["df", "-Pk", "/"]
    try:
        result = _run(command, env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    lines = result.stdout.splitlines()
    if len(lines) < 2:
        return None
    fields = lines[-1].split()
    if len(fields) < 5 or not fields[4].endswith("%"):
        return None
    try:
        percent = int(fields[4][:-1])
    except ValueError:
        return None
    severity = "fail" if percent >= fail_percent else "warn" if percent >= warn_percent else "ok"
    return DiskUsage(percent, severity, f"Podman storage filesystem: {percent}% used")


def _sandbox_name_from_container(container_name: str) -> str | None:
    if container_name.startswith(_CONTAINER_PREFIX):
        return container_name.removeprefix(_CONTAINER_PREFIX)
    match = re.match(r"^openshell-(.+?)--(.+)-[0-9a-f-]{36}$", container_name)
    return f"{match.group(1)}/{match.group(2)}" if match else None


def _measure_volumes(mountpoints: dict[str, str]) -> dict[str, int | None]:
    command = ["du", "-sk", "--", *mountpoints.values()]
    if sys.platform == "darwin":
        command = ["podman", "machine", "ssh", "--", *command]
    try:
        result = _run(command, env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return dict.fromkeys(mountpoints)
    if result.returncode != 0:
        return dict.fromkeys(mountpoints)
    sizes = dict.fromkeys(mountpoints)
    by_path = {path: name for name, path in mountpoints.items()}
    for line in result.stdout.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and fields[1] in by_path:
            try:
                sizes[by_path[fields[1]]] = int(fields[0]) * 1024
            except ValueError:
                pass
    return sizes


def check_storage_breakdown(sandbox_name: str | None = None) -> StorageBreakdown | None:
    """Inspect Podman totals and sandbox-owned persistent volumes without mutating them."""
    try:
        df = _run(["podman", "system", "df", "--format", "json"], env=_podman_env())
        containers = _run(["podman", "ps", "--all", "--format", "{{.Names}}"], env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None

    errors: list[str] = []
    summaries: list[StorageSummary] = []
    if df.returncode == 0:
        try:
            for entry in json.loads(df.stdout):
                summaries.append(StorageSummary(entry["Type"], int(entry["RawSize"]), int(entry["RawReclaimable"])))
        except (ValueError, KeyError, TypeError):
            errors.append("Podman storage totals: unavailable")
    else:
        errors.append("Podman storage totals: unavailable")
    if containers.returncode != 0:
        return StorageBreakdown(tuple(summaries), (), errors=(*errors, "Sandbox volumes: unavailable"))
    names = [name for name in containers.stdout.splitlines() if _sandbox_name_from_container(name)]
    if sandbox_name:
        exact = [name for name in names if _sandbox_name_from_container(name) == sandbox_name]
        matches = exact or [name for name in names if _sandbox_name_from_container(name).endswith(f"/{sandbox_name}")]
        if len(matches) > 1:
            return StorageBreakdown(
                tuple(summaries),
                (),
                errors=(*errors, f"Sandbox '{sandbox_name}' is ambiguous; use workspace/name"),
            )
        names = matches
    if not names:
        return StorageBreakdown(tuple(summaries), (), errors=tuple(errors))
    try:
        inspected = _run(["podman", "container", "inspect", *names], env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return StorageBreakdown(tuple(summaries), (), errors=(*errors, "Sandbox volumes: unavailable"))
    if inspected.returncode != 0:
        return StorageBreakdown(tuple(summaries), (), errors=(*errors, "Sandbox volumes: unavailable"))
    try:
        mounts_by_sandbox = {
            item["Name"].lstrip("/"): [
                mount["Name"] for mount in item.get("Mounts", []) if mount.get("Type") == "volume"
            ]
            for item in json.loads(inspected.stdout)
            if _sandbox_name_from_container(item["Name"].lstrip("/"))
        }
    except (ValueError, KeyError, TypeError):
        return StorageBreakdown(tuple(summaries), (), errors=(*errors, "Sandbox volumes: unavailable"))
    volumes = sorted({volume for mounted in mounts_by_sandbox.values() for volume in mounted})
    if not volumes:
        return StorageBreakdown(tuple(summaries), (), errors=tuple(errors))
    try:
        volume_inspect = _run(["podman", "volume", "inspect", *volumes], env=_podman_env())
        mountpoints = (
            {item["Name"]: item["Mountpoint"] for item in json.loads(volume_inspect.stdout)}
            if volume_inspect.returncode == 0
            else {}
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        mountpoints = {}
    volume_owners: dict[str, list[str]] = {}
    for container, mounted in mounts_by_sandbox.items():
        for volume in mounted:
            volume_owners.setdefault(volume, []).append(container)
    shared_volumes = tuple(sorted(volume for volume, owners in volume_owners.items() if len(owners) > 1))
    measured = _measure_volumes(mountpoints)
    usage = []
    for container, mounted in mounts_by_sandbox.items():
        owned = [volume for volume in mounted if volume not in shared_volumes]
        sizes = [measured.get(volume) for volume in owned]
        usage.append(
            SandboxVolumeUsage(
                _sandbox_name_from_container(container) or container,
                tuple(mounted),
                None if len(sizes) != len(owned) or None in sizes else sum(sizes),
            )
        )
    return StorageBreakdown(
        tuple(summaries),
        tuple(sorted(usage, key=lambda item: item.size_bytes or -1, reverse=True)),
        shared_volumes,
        tuple(errors),
    )


def check_compute_state() -> ComputeState:
    """Check the Podman machine on macOS or native Podman elsewhere."""
    command = ["podman", "machine", "info"] if sys.platform == "darwin" else ["podman", "info"]
    try:
        result = _run(command, env=_podman_env())
        if result.returncode == 0:
            return ComputeState.RUNNING
        return ComputeState.STOPPED
    except FileNotFoundError:
        return ComputeState.MISSING
    except subprocess.TimeoutExpired:
        return ComputeState.UNKNOWN


# OpenShell >= 0.1.7 no longer ships a Homebrew service in its formula; the
# gateway runs as a user LaunchAgent under the historical brew label
# (sh.brew.openshell, or a versioned variant like sh.brew.openshell@0.1.7).
_GATEWAY_LAUNCHAGENT_PREFIX = "sh.brew.openshell"


def _gateway_launchagent() -> tuple[str, bool] | None:
    """Return ``(label, running)`` for the OpenShell gateway LaunchAgent, if loaded.

    ``launchctl list`` prints ``PID\\tStatus\\tLabel`` per line; a numeric PID
    means the agent currently has a live process.
    """
    try:
        result = _run(["launchctl", "list"])
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) < 3:
            continue
        label = fields[2].strip()
        if label == _GATEWAY_LAUNCHAGENT_PREFIX or label.startswith(f"{_GATEWAY_LAUNCHAGENT_PREFIX}@"):
            return label, fields[0].strip() not in ("", "-")
    return None


def check_gateway_state() -> GatewayState:
    """Check the platform service that hosts the OpenShell gateway."""
    if sys.platform == "darwin":
        try:
            installed = _run(["brew", "list", "openshell"])
            if installed.returncode != 0:
                return GatewayState.MISSING
            result = _run(["brew", "services", "list"])
        except FileNotFoundError:
            return GatewayState.MISSING
        except subprocess.TimeoutExpired:
            return GatewayState.UNKNOWN

        if result.returncode != 0:
            return GatewayState.UNKNOWN
        for line in result.stdout.splitlines():
            fields = line.split()
            if fields and fields[0] == "openshell":
                return GatewayState.RUNNING if "started" in fields else GatewayState.STOPPED
        # OpenShell >= 0.1.7 dropped the Homebrew service from the formula,
        # so `brew services list` no longer shows it even when the gateway is
        # healthy. Fall back to the LaunchAgent the formula's installer (or
        # the operator, following the release formula's service script) runs.
        agent = _gateway_launchagent()
        if agent is not None:
            return GatewayState.RUNNING if agent[1] else GatewayState.STOPPED
        return GatewayState.STOPPED

    try:
        result = _run(
            ["systemctl", "--user", "show", "openshell-gateway", "--property=LoadState", "--property=ActiveState"]
        )
    except FileNotFoundError:
        return GatewayState.UNKNOWN
    except subprocess.TimeoutExpired:
        return GatewayState.UNKNOWN
    if result.returncode != 0:
        return GatewayState.UNKNOWN
    state = result.stdout
    if "LoadState=not-found" in state:
        return GatewayState.MISSING
    if "ActiveState=active" in state:
        return GatewayState.RUNNING
    return GatewayState.STOPPED


def check_gateway_api_state() -> GatewayApiState:
    """Check the gateway through the OpenShell CLI rather than process state."""
    from sandboxctl import openshell as osh

    try:
        status = osh.gateway_status()
    except osh.SandboxError:
        return GatewayApiState.UNREACHABLE
    if status.get("status") == "Connected":
        return GatewayApiState.RUNNING
    if status:
        return GatewayApiState.UNREACHABLE
    return GatewayApiState.UNKNOWN


def resolve_container_name(sandbox_name: str) -> str | None:
    """Resolve the actual podman container name for a sandbox.

    OpenShell has used more than one container naming scheme across versions
    (e.g. legacy `openshell-sandbox-{name}` vs. workspace-scoped
    `openshell-{workspace}--{name}-{uuid}`), so we match against all known
    patterns instead of assuming a fixed prefix.
    """
    try:
        result = _run(["podman", "ps", "-a", "--format", "{{.Names}}"], env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None

    legacy_name = f"{_CONTAINER_PREFIX}{sandbox_name}"
    scoped_re = re.compile(_WORKSPACE_SCOPED_RE.format(name=re.escape(sandbox_name)))
    for line in result.stdout.splitlines():
        name = line.strip()
        if name == legacy_name or scoped_re.match(name):
            return name
    return None


def check_container_state(sandbox_name: str) -> ContainerState:
    """Check the state of a sandbox container."""
    container_name = resolve_container_name(sandbox_name)
    if container_name is None:
        return ContainerState.MISSING
    try:
        result = _run(
            ["podman", "ps", "-a", "--filter", f"name=^{container_name}$", "--format", "{{.Status}}"],
            env=_podman_env(),
        )
        if result.returncode != 0:
            return ContainerState.UNKNOWN

        status = result.stdout.strip().lower()
        if not status:
            return ContainerState.MISSING
        if "up" in status or "running" in status:
            return ContainerState.RUNNING
        if "paused" in status:
            return ContainerState.PAUSED
        return ContainerState.STOPPED
    except FileNotFoundError:
        return ContainerState.MISSING
    except subprocess.TimeoutExpired:
        return ContainerState.UNKNOWN


def resolve_ssh_host(sandbox_name: str, timeout: int = 5, *, strict: bool = False) -> str | None:
    """Resolve the SSH alias that actually connects for this sandbox.

    OpenShell has used both a bare host alias (openshell-{name}) and a
    workspace-scoped one (openshell-{name}.{workspace}) across versions, so we
    probe both and return whichever one is live.

    ``strict`` verifies the host key (``StrictHostKeyChecking=yes`` with
    ``BatchMode=yes`` so it never prompts) instead of the permissive
    ``StrictHostKeyChecking=no`` used by health/open. Diagnostics must use the
    strict form: a permissive probe would record and pre-trust whatever key the
    alias presents before the repair path runs.

    Raises ``SshAliasAmbiguityError`` when the managed alias cannot be
    attributed to this sandbox: an ambiguous old block may point at a
    different sandbox with a colliding name, so it must never be probed or
    used (VS Code, tunnels, extension installs).
    """
    from sandboxctl import openshell as osh

    reason = osh.ssh_alias_ambiguity(sandbox_name)
    if reason is not None:
        raise osh.SshAliasAmbiguityError(sandbox_name, reason)

    host_key_options = (
        ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes"] if strict else ["-o", "StrictHostKeyChecking=no"]
    )
    for ssh_host in (f"openshell-{sandbox_name}.default", f"openshell-{sandbox_name}"):
        try:
            cmd = ["ssh", "-o", "ConnectTimeout=3", *host_key_options, ssh_host, "echo", "ok"]
            result = _run(cmd, timeout=timeout)
            if result.returncode == 0 and "ok" in result.stdout:
                return ssh_host
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return None


def check_ssh_connectivity(sandbox_name: str, timeout: int = 5, *, strict: bool = False) -> bool:
    """Check if SSH into the sandbox works."""
    return resolve_ssh_host(sandbox_name, timeout=timeout, strict=strict) is not None


def recover_compute() -> bool:
    """Attempt to start a stopped Podman machine on macOS."""
    if sys.platform != "darwin":
        return False
    try:
        result = _run(["podman", "machine", "start"], timeout=60, env=_podman_env())
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def recover_gateway() -> bool:
    """Restart the platform-managed OpenShell gateway service."""
    if sys.platform == "darwin":
        try:
            if _run(["brew", "services", "restart", "openshell"], timeout=60).returncode == 0:
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        # OpenShell >= 0.1.7 has no brew service to restart; bounce the
        # LaunchAgent instead.
        agent = _gateway_launchagent()
        if agent is None:
            return False
        try:
            return (
                _run(
                    ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/{agent[0]}"],
                    timeout=60,
                ).returncode
                == 0
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    try:
        return _run(["systemctl", "--user", "restart", "openshell-gateway"], timeout=60).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _openshell_cli(
    args: list[str],
    timeout: int = 180,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str] | None:
    """Run a gateway-mediated `openshell` command; None when the CLI is unavailable."""
    try:
        return _run(["openshell", *args], timeout=timeout, env=env)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def _target_gateway_env(sandbox_name: str) -> dict[str, str] | None:
    """Subprocess env selecting the gateway associated with ``sandbox_name`` (005).

    Delegates to the single gateway seam in ``openshell`` so recovery targets
    the sandbox's gateway rather than whichever gateway happens to be active.
    ``None`` means "inherit the environment untouched".

    Gateway-resolution failures propagate (``SandboxError``): silently falling
    back to the active gateway could recover/stop the wrong sandbox.
    """
    from sandboxctl import openshell as osh

    return osh.gateway_env_for_sandbox(sandbox_name)


# ---------------------------------------------------------------------------
# Starting-phase wedge recovery (#236)
# ---------------------------------------------------------------------------


def _sandbox_output(
    sandbox_name: str,
    args: list[str],
    env: dict[str, str] | None = None,
) -> str | None:
    """Combined output of a read-only openshell command; None on any failure."""
    result = _openshell_cli(args, env=env)
    if result is None or result.returncode != 0:
        return None
    return f"{result.stdout}\n{result.stderr}"


def _sandbox_phase_reason(
    sandbox_name: str,
    env: dict[str, str] | None = None,
) -> tuple[str | None, str | None]:
    """Best-effort (phase, reason) for a sandbox from `openshell sandbox get`.

    The exact output shape varies across OpenShell versions, so the phase is
    detected by word match rather than a fixed table layout.
    """
    try:
        output = _sandbox_output(sandbox_name, ["sandbox", "get", sandbox_name], env=env)
    except Exception:  # noqa: BLE001 — phase probing must never break recovery
        return None, None
    if output is None:
        return None, None
    phase = "Starting" if re.search(r"\bStarting\b", output) else None
    reason = "SupervisorNotConnected" if "SupervisorNotConnected" in output else None
    return phase, reason


def _is_starting_wedge(
    sandbox_name: str,
    start_result: subprocess.CompletedProcess[str] | None = None,
    env: dict[str, str] | None = None,
) -> bool:
    """Detect a sandbox wedged in Starting with stale running containers (#236).

    Two signals, either sufficient: StartSandbox rejected because podman
    reports a still-running generation, or the gateway phase is Starting with
    a SupervisorNotConnected reason (main process died, containers still up —
    stop is rejected for the wrong phase, start for the running generation).
    """
    if start_result is not None and "already running generation" in f"{start_result.stderr}{start_result.stdout}":
        return True
    phase, reason = _sandbox_phase_reason(sandbox_name, env=env)
    return phase == "Starting" and reason == "SupervisorNotConnected"


def is_starting_wedge(sandbox_name: str) -> bool:
    """Public phase probe: True when a running sandbox is wedged in Starting (#236).

    Callers that skip running containers (``recover``, ``diagnose``) must use
    this *before* deciding a RUNNING container is healthy: the stale sandbox
    and supervisor containers stay up while the supervisor is disconnected, so
    a container-state check alone never reaches the recovery path.
    """
    return _is_starting_wedge(sandbox_name, None, env=_target_gateway_env(sandbox_name))


def _container_exists(container_name: str) -> bool:
    try:
        result = _run(
            ["podman", "ps", "-a", "--filter", f"name=^{container_name}$", "--format", "{{.Names}}"],
            env=_podman_env(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and container_name in result.stdout.split()


def _container_candidates(sandbox_name: str) -> list[str]:
    """All local podman containers whose name matches ``sandbox_name``.

    OpenShell has used a legacy name (``openshell-sandbox-{name}``) and a
    workspace-scoped name (``openshell-{workspace}--{name}-{uuid}``). A name
    can occur in more than one workspace, so callers must disambiguate with
    the sandbox UUID instead of taking the first match.
    """
    legacy_name = f"{_CONTAINER_PREFIX}{sandbox_name}"
    scoped_re = re.compile(_WORKSPACE_SCOPED_RE.format(name=re.escape(sandbox_name)))
    try:
        result = _run(["podman", "ps", "-a", "--format", "{{.Names}}"], env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0:
        return []
    return [
        name
        for name in (line.strip() for line in result.stdout.splitlines())
        if name and (name == legacy_name or scoped_re.match(name))
    ]


def _container_uuid(container_name: str, sandbox_name: str) -> str | None:
    """The UUID suffix of a workspace-scoped container, or None for legacy names.

    Only the *suffix* of the known workspace-scoped form is a container UUID.
    A legacy ``openshell-sandbox-{uuid-shaped-name}`` has no UUID suffix, and a
    UUID-shaped sandbox name embedded earlier in the container name must never
    be mistaken for the sandbox's identity.
    """
    if container_name == f"{_CONTAINER_PREFIX}{sandbox_name}":
        return None
    match = re.match(_WORKSPACE_SCOPED_RE.format(name=re.escape(sandbox_name)), container_name)
    if match is None:
        return None
    return match.group("uuid").lower()


def _container_labels(container_name: str) -> dict[str, str] | None:
    """OpenShell labels on a local podman container, or None when unreadable.

    Labels are the container-local half of identity verification: unlike a
    name, they are written by the driver and travel with the container.
    """
    try:
        result = _run(["podman", "container", "inspect", container_name], env=_podman_env())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    try:
        inspected = json.loads(result.stdout)
    except (TypeError, ValueError):
        return None
    if isinstance(inspected, dict):
        inspected = [inspected]
    if not isinstance(inspected, list) or not inspected:
        return None
    item = inspected[0]
    if not isinstance(item, dict):
        return None
    config = item.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    if labels is None:
        return {}
    if not isinstance(labels, dict):
        return None
    return {str(key): str(value) for key, value in labels.items()}


def _legacy_container_uuid(
    container_name: str,
    sandbox_name: str,
    gateway_uuids: list[str],
) -> str | None:
    """The gateway UUID a UUID-less legacy container declares in its labels.

    A legacy name (``openshell-sandbox-{name}``) carries no UUID, so a single
    gateway ID plus a name match does not prove the container belongs to that
    gateway. Require the driver-written ``openshell.ai/sandbox-id`` and
    ``openshell.ai/sandbox-name`` labels to agree with the target gateway and
    sandbox. Missing or conflicting labels are not evidence: return None so the
    caller refuses instead of stopping/starting a possibly foreign container.
    """
    labels = _container_labels(container_name)
    if not labels:
        return None
    if _LABEL_MANAGED in labels and labels[_LABEL_MANAGED].strip().lower() != "true":
        return None
    sandbox_uuid = labels.get(_LABEL_SANDBOX_ID, "").strip().lower()
    if sandbox_uuid not in gateway_uuids:
        return None
    if labels.get(_LABEL_SANDBOX_NAME) != sandbox_name:
        return None
    return sandbox_uuid


def _gateway_uuids(sandbox_name: str, env: dict[str, str] | None = None) -> list[str]:
    """Sandbox ID(s) reported by the associated gateway for ``sandbox_name``.

    Read the explicit ID field rather than every UUID-shaped token: a sandbox
    whose NAME is UUID-shaped appears in the ``Name:`` field, and treating it
    as the ID would select containers from the wrong workspace.
    """
    output = _sandbox_output(sandbox_name, ["sandbox", "get", sandbox_name], env=env)
    if output is None:
        return []
    uuids: list[str] = []

    def _add(value: str) -> None:
        uuid = value.lower()
        if uuid not in uuids:
            uuids.append(uuid)

    for match in _SANDBOX_ID_RE.finditer(output):
        _add(match.group(1))

    if not uuids:
        # Some gateway versions emit structured output. Accept only explicit
        # ID-shaped keys here as well, never arbitrary UUID-valued fields.
        try:
            parsed = json.loads(output)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            for key in ("id", "uuid", "sandbox_id", "sandboxId"):
                value = parsed.get(key)
                if isinstance(value, str) and _UUID_RE.fullmatch(value):
                    _add(value)
    return uuids


def _verified_sandbox_identity(
    sandbox_name: str,
    env: dict[str, str] | None = None,
) -> tuple[str | None, list[str]]:
    """Return ``(sandbox_uuid, containers)`` only when identity is verified.

    A local name match alone is never enough: the target gateway must report
    the sandbox ID, and exactly one local container must carry that UUID
    suffix. A legacy (UUID-less) name has no suffix to match, so it is accepted
    only when the container itself carries OpenShell labels naming both the
    gateway-reported sandbox ID and this sandbox name. Everything else returns
    ``(None, [])`` so callers refuse rather than start/stop a possibly
    unrelated container (#R3/#R4).
    """
    candidates = _container_candidates(sandbox_name)
    if not candidates:
        return None, []

    by_uuid: dict[str, list[str]] = {}
    unscoped: list[str] = []
    for candidate in candidates:
        candidate_uuid = _container_uuid(candidate, sandbox_name)
        if candidate_uuid is None:
            unscoped.append(candidate)
        else:
            by_uuid.setdefault(candidate_uuid, []).append(candidate)

    gateway_uuids = _gateway_uuids(sandbox_name, env=env)
    if not gateway_uuids:
        # Unknown/foreign/unreachable gateway: no verified identity.
        return None, []

    matched = [candidate_uuid for candidate_uuid in gateway_uuids if candidate_uuid in by_uuid]
    if len(matched) == 1 and len(by_uuid[matched[0]]) == 1:
        return matched[0], list(by_uuid[matched[0]])
    if not matched and len(unscoped) == 1 and not by_uuid and len(gateway_uuids) == 1:
        # A legacy name has no UUID suffix. The name match is not identity:
        # require the container's own OpenShell labels to link it to both this
        # sandbox and the gateway-reported ID before recovery may touch it.
        label_uuid = _legacy_container_uuid(unscoped[0], sandbox_name, gateway_uuids)
        if label_uuid is not None:
            return label_uuid, list(unscoped)
    # Anything else is ambiguous, unlabelled, or a UUID mismatch: refuse.
    return None, []


def resolve_wedge_containers(
    sandbox_name: str,
    env: dict[str, str] | None = None,
) -> list[str]:
    """Resolve the stale podman containers holding a wedged sandbox (#236).

    Safety (#236 review): a duplicate sandbox name across workspaces must not
    let recovery stop an unrelated container or supervisor. The gateway
    association selects the gateway, ``sandbox get`` yields the exact sandbox
    ID, and only containers carrying that exact UUID *suffix* are targeted.
    When the target cannot be uniquely identified, return an empty list so the
    caller reports the candidates and refuses to guess.

    Identity is mandatory (#R3): a *sole* local name match is not proof of
    ownership. If the gateway cannot report the sandbox ID (unreachable,
    unknown/foreign gateway, or sandbox absent), the local container may
    belong to another gateway and is never selected. This deliberately gives
    up the "one candidate must be it" shortcut: recovery refuses and prints
    manual guidance instead of stopping a possibly unrelated container.

    The sandbox container (legacy or workspace-scoped naming) plus the
    supervisor sidecar (``openshell-supervisor-<uuid>``). Volumes are never
    touched.
    """
    uuid, sandbox_containers = _verified_sandbox_identity(sandbox_name, env=env)
    if not sandbox_containers:
        return []

    containers = list(dict.fromkeys(sandbox_containers))
    if uuid:
        supervisor = f"{_SUPERVISOR_PREFIX}{uuid}"
        if _container_exists(supervisor):
            containers.append(supervisor)
    return containers


def _podman_stop_containers(containers: list[str]) -> bool:
    """Stop stale containers (--ignore: already-stopped is fine); True when at least one was targeted."""
    stopped_any = False
    for container in containers:
        try:
            result = _run(["podman", "stop", "--ignore", "-t", "10", container], timeout=60, env=_podman_env())
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False
        if result.returncode != 0:
            return False
        stopped_any = True
    return stopped_any


def _wait_phase_leaves_starting(
    sandbox_name: str,
    timeout: float = _WEDGE_PHASE_TIMEOUT,
    env: dict[str, str] | None = None,
) -> bool:
    """Bounded wait for the phase to leave Starting (expected: Error).

    An unreadable phase never blocks — the stop/start retry that follows is
    the actual recovery step.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        phase, _reason = _sandbox_phase_reason(sandbox_name, env=env)
        if phase is None or phase != "Starting":
            return True
        time.sleep(_WEDGE_POLL_INTERVAL)
    return False


def _report_unresolvable_wedge(
    sandbox_name: str,
    containers: list[str] | None = None,
    candidates: list[str] | None = None,
) -> None:
    """Print an actionable manual-recovery path instead of hanging or faking success."""
    lines = [
        f"ERROR: sandbox '{sandbox_name}' is wedged in the Starting phase (supervisor not connected) "
        "but its stale podman containers could not be resolved or stopped automatically.",
    ]
    if candidates:
        if len(candidates) > 1:
            lines.append("Multiple podman containers match this sandbox name — refusing to guess:")
        else:
            lines.append(
                "One podman container matches this sandbox name, but its ownership could not be "
                "verified against the sandbox's gateway identity — refusing to act on a name match alone:"
            )
        lines.extend(f"  {candidate}" for candidate in candidates)
        lines.append(
            "Match the sandbox UUID from `openshell sandbox get` (on the sandbox's associated gateway) "
            "to the container's UUID suffix, then stop the matching container explicitly."
        )
        lines.append(
            "For a legacy UUID-less container name, require matching labels instead: "
            "`openshell.ai/sandbox-id` must equal that UUID and "
            "`openshell.ai/sandbox-name` must equal this sandbox name."
        )
    lines.extend(
        [
            "Manual recovery (volumes are preserved — never delete them):",
            f"  openshell sandbox get {sandbox_name}    # note the sandbox UUID",
            "  podman ps -a | grep -E 'openshell-supervisor-|openshell-.*--'",
        ]
    )
    if containers:
        lines.append(f"  podman stop {' '.join(containers)}")
    lines.append(f"  openshell sandbox stop {sandbox_name} && openshell sandbox start {sandbox_name}")
    print("\n".join(lines), file=sys.stderr)


def _report_unverified_container_action(
    sandbox_name: str,
    action: str,
    candidates: list[str] | None = None,
) -> None:
    """Refuse a container action whose ownership the gateway did not verify (#R3)."""
    lines = [
        f"ERROR: refusing to {action} a podman container for sandbox '{sandbox_name}': "
        "the sandbox's gateway did not verify the container's identity.",
        "A local name match alone may belong to the same-named sandbox on another gateway.",
    ]
    if candidates:
        lines.append("Local candidate(s) — do not act until the UUID is confirmed:")
        lines.extend(f"  {candidate}" for candidate in candidates)
    lines.extend(
        [
            "Manual recovery (volumes are preserved — never delete them):",
            f"  openshell sandbox get {sandbox_name}    # on its associated gateway; note the sandbox UUID",
            "  podman ps -a --format '{{.Names}}' | grep openshell-",
            "Match the sandbox UUID to the container's UUID suffix, or verify its labels, then act explicitly:",
            "  podman container inspect <candidate>    # require matching labels:",
            "    openshell.ai/sandbox-id   == the gateway sandbox UUID",
            "    openshell.ai/sandbox-name == this sandbox name",
            "  podman start <verified-container>",
            f"  openshell sandbox start {sandbox_name}",
        ]
    )
    print("\n".join(lines), file=sys.stderr)


def _recover_starting_wedge(
    sandbox_name: str,
    env: dict[str, str] | None = None,
) -> bool:
    """Unwedge a Starting-phase sandbox whose containers are still up (#236).

    podman-stop the stale sandbox + supervisor containers (selected by the
    gateway's exact sandbox UUID), wait (bounded) for the phase to leave
    Starting, then stop → start through the gateway.
    """
    if env is None:
        env = _target_gateway_env(sandbox_name)
    containers = resolve_wedge_containers(sandbox_name, env=env)
    if not containers:
        _report_unresolvable_wedge(sandbox_name, candidates=_container_candidates(sandbox_name))
        return False
    if not _podman_stop_containers(containers):
        _report_unresolvable_wedge(sandbox_name, containers)
        return False
    _wait_phase_leaves_starting(sandbox_name, env=env)
    stopped = _openshell_cli(["sandbox", "stop", sandbox_name], env=env)
    if stopped is None or stopped.returncode != 0:
        # Stop may be rejected if the phase already moved past Starting on
        # its own; the start retry below decides success.
        pass
    retry = _openshell_cli(["sandbox", "start", sandbox_name], env=env)
    return retry is not None and retry.returncode == 0


def recover_starting_wedge(sandbox_name: str) -> bool:
    """Public entry point for Starting-phase wedge recovery (#236)."""
    return _recover_starting_wedge(sandbox_name, env=_target_gateway_env(sandbox_name))


def recover_container(sandbox_name: str, env: dict[str, str] | None = None) -> bool:
    """Attempt to start a stopped sandbox (safe — no data loss).

    Gateway-mediated first: on OpenShell >= 0.1.7 the boundary bootstrap
    (``/.openshell/channel/sandbox/bootstrap.json``) is written by the gateway
    during StartSandbox and is not persisted in the channel volume, so a raw
    ``podman start`` of the sandbox container makes it exit(1) on the missing
    file (and the supervisor container, created with restart=no, is never
    started at all). When the sandbox sits in the Error phase the gateway
    rejects StartSandbox ("stop the sandbox before retrying start"), so stop
    first and retry. Sandboxes wedged in the Starting phase with stale
    running containers (#236) are unwedged by stopping those containers
    before the stop → start retry. Raw ``podman start`` remains as a fallback
    for older gateways, but only when the gateway verifies the exact container
    identity (UUID suffix). If the gateway is unreachable or reports no ID,
    recovery refuses: a sole local name match may belong to another gateway
    (#R3), so the caller gets manual guidance instead of a guessed start.
    """
    if env is None:
        env = _target_gateway_env(sandbox_name)

    # Preferred: gateway-mediated start (re-provisions supervisor + bootstrap).
    result = _openshell_cli(["sandbox", "start", sandbox_name], env=env)
    if result is not None and result.returncode == 0:
        return True

    # Sandboxes wedged in the Error phase must be stopped before starting.
    if (
        result is not None
        and result.returncode != 0
        and "stop the sandbox before retrying start" in f"{result.stderr}{result.stdout}"
    ):
        stopped = _openshell_cli(["sandbox", "stop", sandbox_name], env=env)
        if stopped is not None and stopped.returncode == 0:
            retry = _openshell_cli(["sandbox", "start", sandbox_name], env=env)
            if retry is not None and retry.returncode == 0:
                return True

    # Sandboxes wedged in Starting with stale running containers (#236):
    # stop is rejected (wrong phase), start is rejected (already running
    # generation). Stop the stale containers, wait (bounded) for the phase
    # to move, then stop → start through the gateway.
    if result is not None and result.returncode != 0 and _is_starting_wedge(sandbox_name, result, env=env):
        # Wedge recovery owns the decision: it stops only UUID-verified
        # containers and refuses (with manual guidance) when the gateway
        # cannot verify the target.
        return _recover_starting_wedge(sandbox_name, env=env)

    # Fallback: raw container start (older gateways) — only with verified identity.
    _uuid, containers = _verified_sandbox_identity(sandbox_name, env=env)
    if not containers:
        _report_unverified_container_action(
            sandbox_name,
            "start",
            candidates=_container_candidates(sandbox_name),
        )
        return False
    if len(containers) != 1:
        # Defensive: the identity resolver only returns one sandbox container,
        # but never guess between candidates if that ever changes.
        _report_unverified_container_action(sandbox_name, "start", candidates=containers)
        return False
    try:
        started = _run(["podman", "start", containers[0]], timeout=30, env=_podman_env())
        return started.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def diagnose(sandbox_name: str, auto_recover: bool = True, *, strict_ssh: bool = False) -> HealthReport:
    """Run full health check with optional auto-recovery.

    Auto-recovery only performs safe operations (starting stopped containers).
    Never recreates or flushes a container — that requires explicit user action.

    ``strict_ssh`` makes the SSH probe verify the host key (``StrictHostKeyChecking=yes``)
    instead of the permissive form used by ``open``/health. Diagnostics that run
    before a repair must set it: a permissive probe would record and pre-trust
    whatever key the alias presents before the repair path does.
    """
    details: list[str] = []
    recovery_action = "none"

    compute_state = check_compute_state()
    details.append(f"Compute: {compute_state.value}")

    if compute_state == ComputeState.STOPPED and auto_recover:
        details.append("Attempting compute recovery...")
        if recover_compute():
            compute_state = check_compute_state()
            details.append("Compute recovery completed")
            recovery_action = "compute_restarted"
        else:
            details.append("Compute recovery failed")
            return HealthReport(
                sandbox_name=sandbox_name,
                container_state=ContainerState.UNKNOWN,
                compute_state=compute_state,
                gateway_state=GatewayState.UNKNOWN,
                gateway_api_state=GatewayApiState.UNKNOWN,
                ssh_reachable=False,
                recovery_action="compute_recovery_failed",
                details=details,
            )

    if compute_state != ComputeState.RUNNING:
        return HealthReport(
            sandbox_name=sandbox_name,
            container_state=ContainerState.UNKNOWN,
            compute_state=compute_state,
            gateway_state=GatewayState.UNKNOWN,
            gateway_api_state=GatewayApiState.UNKNOWN,
            ssh_reachable=False,
            recovery_action="compute_not_running",
            details=details,
        )

    gw_state = check_gateway_state()
    details.append(f"Gateway service: {gw_state.value}")
    if gw_state == GatewayState.STOPPED and auto_recover:
        details.append("Attempting gateway service recovery...")
        if recover_gateway():
            gw_state = check_gateway_state()
            details.append("Gateway service recovery completed")
            recovery_action = "gateway_restarted"
        else:
            details.append("Gateway service recovery failed")
            return HealthReport(
                sandbox_name=sandbox_name,
                container_state=ContainerState.UNKNOWN,
                compute_state=compute_state,
                gateway_state=gw_state,
                gateway_api_state=GatewayApiState.UNKNOWN,
                ssh_reachable=False,
                recovery_action="gateway_recovery_failed",
                details=details,
            )
    if gw_state != GatewayState.RUNNING:
        return HealthReport(
            sandbox_name,
            ContainerState.UNKNOWN,
            compute_state,
            gw_state,
            GatewayApiState.UNKNOWN,
            False,
            "gateway_not_running",
            details,
        )

    api_state = check_gateway_api_state()
    details.append(f"Gateway API: {api_state.value}")
    if api_state != GatewayApiState.RUNNING:
        return HealthReport(
            sandbox_name,
            ContainerState.UNKNOWN,
            compute_state,
            gw_state,
            api_state,
            False,
            "gateway_api_unreachable",
            details,
        )

    container_state = check_container_state(sandbox_name)
    details.append(f"Container: {container_state.value}")
    gateway_env = _target_gateway_env(sandbox_name)
    wedge_recovery_failed = False

    # Starting-phase wedge (#236 review): the stale sandbox/supervisor
    # containers are still UP while the supervisor is disconnected, so a
    # STOPPED-only recovery check never reaches the wedge path. Detect the
    # gateway phase before treating a running container as healthy.
    if (
        auto_recover
        and container_state == ContainerState.RUNNING
        and _is_starting_wedge(sandbox_name, None, env=gateway_env)
    ):
        details.append("Detected Starting-phase wedge (supervisor not connected); recovering...")
        if _recover_starting_wedge(sandbox_name, env=gateway_env):
            container_state = check_container_state(sandbox_name)
            details.append("Starting-phase wedge recovered")
            recovery_action = "starting_wedge_recovered"
        else:
            # The container and SSH may still answer while the supervisor is
            # disconnected. Keep this unhealthy and tell the user what to do.
            wedge_recovery_failed = True
            recovery_action = "starting_wedge_recovery_failed"
            details.append(
                "Starting-phase wedge recovery failed; the supervisor is still disconnected. "
                f"Run 'sandboxctl doctor {sandbox_name}' and follow the manual recovery steps "
                "(volumes are preserved)."
            )

    if container_state == ContainerState.STOPPED and auto_recover:
        details.append("Attempting container recovery (safe — no data loss)...")
        if recover_container(sandbox_name, env=gateway_env):
            container_state = ContainerState.RUNNING
            details.append("Container recovered successfully")
            recovery_action = "container_restarted"
        else:
            details.append("Container recovery failed")
            recovery_action = "container_recovery_failed"

    if container_state == ContainerState.MISSING:
        recovery_action = "container_missing_needs_recreate"
        # Neutral wording (#236): whether the sandbox is unknown or a known
        # one that was deleted is classified by the callers (open/doctor),
        # which have the config and association stores.
        details.append("Container not found (no matching podman container)")

    ssh_ok = False
    ssh_alias_ambiguity: str | None = None
    if container_state == ContainerState.RUNNING:
        from sandboxctl import openshell as osh

        try:
            ssh_ok = check_ssh_connectivity(sandbox_name, strict=strict_ssh)
        except osh.SshAliasAmbiguityError as exc:
            # Fatal: an ambiguous alias may resolve to a different sandbox.
            # Do not probe or reuse it; surface the actionable guidance.
            ssh_alias_ambiguity = str(exc)
            details.append(f"SSH: {exc}")
        else:
            details.append(f"SSH: {'reachable' if ssh_ok else 'unreachable'}")
            if not ssh_ok:
                details.append("Container is running but SSH failed — may still be starting up")

    return HealthReport(
        sandbox_name=sandbox_name,
        container_state=container_state,
        compute_state=compute_state,
        gateway_state=gw_state,
        gateway_api_state=api_state,
        ssh_reachable=ssh_ok,
        recovery_action=recovery_action,
        details=details,
        wedge_recovery_failed=wedge_recovery_failed,
        ssh_alias_ambiguity=ssh_alias_ambiguity,
    )
