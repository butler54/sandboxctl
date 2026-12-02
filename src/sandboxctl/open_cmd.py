"""Open an existing sandbox: OpenCode, Claude Code, VS Code, or shell."""

from __future__ import annotations

import shlex
import subprocess
from typing import TYPE_CHECKING

import typer

from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig, find_vscode_bin
from sandboxctl.extensions import classify_remote_extensions, install_extensions
from sandboxctl.health import diagnose, resolve_ssh_host

if TYPE_CHECKING:
    from sandboxctl.models import Profile


def _resolve_sandbox_profile(name: str, config: SandboxctlConfig) -> Profile | None:
    """Resolve the profile a sandbox was created from (#247).

    Sandboxes created with ``--name``/``-n`` record their profile in the
    association store, so the recorded association is consulted first and
    the sandbox-name-as-profile-name convention second
    (``policy.resolve_policy_profile``). Returns None when no profile
    resolves or the resolved profile cannot be loaded (no association,
    deleted or renamed profiles, invalid values, unreadable TOML) — callers
    fall back to their historical defaults instead of tracebacking.
    """
    try:
        from sandboxctl.policy import resolve_policy_profile

        profile_name = resolve_policy_profile(name, config)
    except Exception:  # noqa: BLE001 — profile resolution must never break `open`
        return None
    if profile_name is None:
        return None
    try:
        from sandboxctl.profile import load_profile

        return load_profile(profile_name, config)
    except Exception:  # noqa: BLE001 — FileNotFoundError, ValidationError (invalid
        # agent value), TOMLDecodeError, ... — any profile-load failure degrades
        # to the historical defaults.
        return None


def _get_default_repo(name: str, config: SandboxctlConfig) -> str:
    """Return profile.sandbox.default_repo, or empty string if no profile.

    Resolves through the same association-first name resolution as
    _resolve_default_mode, so the launch mode and the default repo always
    come from the SAME profile (#247).
    """
    profile = _resolve_sandbox_profile(name, config)
    return profile.sandbox.default_repo if profile is not None else ""


def _warn_policy_drift(name: str, config: SandboxctlConfig) -> None:
    """Echo a best-effort warning when the sandbox's profile policy has drifted."""
    try:
        from sandboxctl.policy import policy_drift_state, resolve_policy_profile

        profile_name = resolve_policy_profile(name, config)
        if profile_name is None:
            return
        state = policy_drift_state(name, profile_name, config)
        if state.status == "network-drift":
            typer.echo(
                "WARNING: profile policy differs from this sandbox (rule changes pending); "
                f"run 'sandboxctl policy sync {name}'"
            )
        elif state.status == "filesystem-drift":
            typer.echo(
                "WARNING: profile filesystem policy differs from this sandbox; "
                f"recreate with 'sandboxctl restart {name}'"
            )
    except Exception:  # noqa: BLE001, S110
        pass


def _resolve_default_mode(name: str, config: SandboxctlConfig) -> str:
    """Resolve the default open mode from the sandbox's profile agent (#247).

    The profile is resolved through the recorded sandbox → profile
    association first (``--name`` sandboxes), the
    sandbox-name-as-profile-name convention second. The profile's
    ``agent`` key selects the coding agent a sandbox was built for;
    ``open`` with no explicit mode flag launches that agent. A profile
    that cannot be resolved or loaded (custom ``--name`` sandboxes without
    an association, deleted or renamed profiles, invalid agent values —
    pydantic ``ValidationError`` at load time) falls back to opencode, the
    historical default; the Profile model validates ``agent`` against
    SUPPORTED_AGENTS, so a successfully loaded profile's agent is always
    supported.
    """
    profile = _resolve_sandbox_profile(name, config)
    return profile.agent if profile is not None else "opencode"


def _resolve_ssh_host_with_resync(name: str) -> str:
    """Resolve the SSH alias for a sandbox, re-syncing local config once if needed.

    ``resolve_ssh_host`` probes both alias shapes OpenShell has used
    (``openshell-<name>`` and ``openshell-<name>.<workspace>``). When neither
    resolves — a missing or stale entry in ``~/.config/openshell/ssh_config`` —
    one idempotent re-sync (``openshell.update_local_ssh_config``) is attempted
    and the probe retried before falling back to the historical
    ``openshell-<name>`` alias. If the alias is still unresolved, an actionable
    warning is printed so the user knows why VS Code / the port-forward may
    fail to connect instead of failing silently.
    """
    ssh_host = resolve_ssh_host(name)
    if ssh_host is not None:
        return ssh_host

    # One idempotent re-sync: the alias may be missing from (or stale in)
    # ~/.config/openshell/ssh_config.
    try:
        osh.update_local_ssh_config(name)
    except Exception as exc:  # noqa: BLE001 — resync is best-effort
        typer.echo(f"WARNING: SSH config re-sync for sandbox '{name}' failed: {exc}")
    else:
        ssh_host = resolve_ssh_host(name)
        if ssh_host is not None:
            return ssh_host

    typer.echo(
        f"WARNING: no SSH alias for sandbox '{name}' resolved after re-sync; "
        f"falling back to 'openshell-{name}'.\n"
        f"  Fix: run 'openshell sandbox ssh-config {name}' and make sure your "
        "~/.ssh/config includes '~/.config/openshell/ssh_config' "
        "(Include directive).\n"
        f"  Diagnose with: sandboxctl doctor {name}"
    )
    return f"openshell-{name}"


def open_sandbox(
    name: str,
    config: SandboxctlConfig,
    mode: str | None = None,
    new_session: bool = False,
) -> None:
    # VSCODE-04 Layer 2: Container-death recovery
    report = diagnose(name, auto_recover=True)
    if not report.healthy:
        for detail in report.details:
            typer.echo(f"  {detail}")
        typer.echo(f"Sandbox '{name}' is not healthy: {report.recovery_action}")
        raise typer.Exit(1)

    # Policy lifecycle (#207): surface profile policy drift made after create.
    _warn_policy_drift(name, config)

    # VSCODE-04 Layer 1: SSH keepalive for network-blip resilience
    osh.ensure_ssh_keepalive()

    # Agent-aware default (#247): with no explicit mode flag, launch the
    # profile's coding agent — pi profiles open pi, not opencode. Explicit
    # flags (--pi-only, --claude-only, --shell, ...) resolve before this and
    # never consult the profile. Mode "both" (--code) also consults the
    # profile: it launches VS Code plus the profile's agent (pi profiles
    # have no staged OpenCode config), falling back to the historical
    # OpenCode default for any other or unresolved profile.
    agent = "opencode"
    if mode is None or mode == "both":
        agent = _resolve_default_mode(name, config)
    if mode is None:
        mode = agent

    if mode == "shell":
        osh.sandbox_connect(name)
        return

    # ── VS Code launch (shared by "code", "code-only", "both") ───────────────
    if mode in ("both", "code"):
        vscode_bin = find_vscode_bin()
        if not vscode_bin:
            typer.echo("WARNING: 'code' CLI not found. Skipping VS Code.")
        else:
            ssh_host = _resolve_ssh_host_with_resync(name)

            # Install extensions before GUI launch (EXT-02, D-09, D-11)
            try:
                from sandboxctl.profile import load_profile

                profile = load_profile(name, config)
                remote = classify_remote_extensions(profile.extensions)
                if remote:
                    ext_report = install_extensions(ssh_host, remote, vscode_bin)
                    installed_count = len(ext_report.installed)
                    skipped_count = len(ext_report.skipped_invalid)
                    failed_count = len(ext_report.failed)
                    summary = f"Extensions: {installed_count} installed, {skipped_count} skipped, {failed_count} failed"
                    typer.echo(summary)
            except FileNotFoundError:
                pass

            workspace = f"/sandbox/workspace/{name}.code-workspace"
            has_ws = osh.sandbox_exec_pipe(
                name,
                f'test -f {workspace} && echo "yes" || echo "no"',
            )
            if "yes" in has_ws:
                typer.echo(f"Opening VS Code workspace: {name}")
                subprocess.run(
                    [str(vscode_bin), "--remote", f"ssh-remote+{ssh_host}", workspace],
                    check=False,
                )
            else:
                typer.echo(f"Opening VS Code: {name} (no workspace file)")
                osh.sandbox_connect(name, editor="vscode")

    # ── OpenCode (interactive) ────────────────────────────────────────────────
    # "both" (--code): after VS Code, launch the profile's coding agent —
    # pi for pi profiles (they have no staged OpenCode config), OpenCode
    # for every other (or unresolved) profile.
    if mode == "both":
        mode = "pi" if agent == "pi" else "opencode"

    if mode == "opencode":
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        if new_session:
            typer.echo(f"Launching OpenCode (new session) in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode")
        else:
            # 003-opencode-open-continue: resume the most recent session by
            # default (FR-001); fall back to a fresh session when there is
            # nothing to resume (FR-003), mirroring the claude-mode pattern.
            typer.echo(f"Resuming OpenCode session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode -c")
            if result != 0:
                typer.echo("Starting new OpenCode session...")
                result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && opencode")

        if result != 0:
            typer.echo("\nCould not start OpenCode. Connecting via shell.")
            typer.echo(f"  Run inside sandbox: cd {quoted_dir} && opencode")
            osh.sandbox_connect(name)
        return

    # ── pi coding agent (interactive) ────────────────────────────────────────
    if mode == "pi":
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        # Inline PI_OFFLINE/PI_TELEMETRY (#247): the exec machinery runs
        # `bash -lc`, which may not source .bashrc — the inline assignment
        # makes the offline/telemetry-off guarantees hold for every launch,
        # while the .bashrc export keeps covering interactive shells.
        launch = f"cd {quoted_dir} && PI_OFFLINE=1 PI_TELEMETRY=0 pi"
        if new_session:
            typer.echo(f"Launching pi (new session) in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, launch)
        else:
            # Mirror the opencode branch: pi --continue resumes the most
            # recent session for the current directory; fall back to a fresh
            # session when there is nothing to resume.
            typer.echo(f"Attempting to resume pi session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"{launch} --continue")
            if result != 0:
                typer.echo("Starting new pi session...")
                result = osh.sandbox_exec_interactive(name, launch)

        if result != 0:
            typer.echo("\nCould not start pi. Connecting via shell.")
            typer.echo(f"  Run inside sandbox: cd {quoted_dir} && pi")
            osh.sandbox_connect(name)
        return

    # ── OpenCode server mode ──────────────────────────────────────────────────
    if mode == "opencode-server":
        port = 4096
        ssh_host = _resolve_ssh_host_with_resync(name)

        osh.sandbox_exec_pipe(
            name,
            f"nohup opencode serve --port {port} --hostname 0.0.0.0 > /sandbox/.opencode-server.log 2>&1 & echo $!",
        )

        subprocess.Popen(  # noqa: S603
            ["ssh", "-fNL", f"{port}:localhost:{port}", ssh_host],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        typer.echo(f"OpenCode server started (port {port})")
        typer.echo("  Log: /sandbox/.opencode-server.log")
        typer.echo(f"  Connect with: opencode attach http://localhost:{port}")
        return

    # ── Claude Code (legacy / explicit --claude-only) ─────────────────────────
    if mode == "claude":
        typer.echo("WARNING: Claude Code support is legacy and deprecated; pi and OpenCode are the supported agents.")
        default_repo = _get_default_repo(name, config)
        base_dir = f"/sandbox/workspace/{default_repo}" if default_repo else "/sandbox"
        quoted_dir = shlex.quote(base_dir)

        if new_session:
            # 003-opencode-open-continue (FR-005): --new skips the resume attempt.
            typer.echo(f"Starting new Claude Code session in: {base_dir}")
            result = osh.sandbox_exec_interactive(name, f"cd {quoted_dir} && claude")
        else:
            typer.echo(f"Resuming Claude Code session in: {base_dir}")
            resume_cmd = f"cd {quoted_dir} && claude --continue"
            result = osh.sandbox_exec_interactive(name, resume_cmd)

            if result == 0:
                return

            typer.echo("Starting new Claude Code session...")
            fresh_cmd = f"cd {quoted_dir} && claude"
            result = osh.sandbox_exec_interactive(name, fresh_cmd)

        if result != 0:
            typer.echo("\nExisting session may be running. Reconnecting via shell.")
            typer.echo(f"  Resume with: cd {quoted_dir} && claude --continue")
            osh.sandbox_connect(name)
