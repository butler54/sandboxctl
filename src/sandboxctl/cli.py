"""CLI entry point."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess

import typer
import yaml
from rich.table import Table

from sandboxctl.config import CONFIG_TEMPLATE, SandboxctlConfig, ensure_config_dir, load_config
from sandboxctl.mlflow_cmd import mlflow_app

_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


def _validate_name(value: str) -> str:
    if not _NAME_RE.match(value):
        msg = (
            f"Invalid name '{value}': must start with alphanumeric, "
            "contain only alphanumeric, dots, hyphens, underscores"
        )
        raise typer.BadParameter(msg)
    return value


app = typer.Typer(
    name="sandboxctl",
    help="OpenShell sandbox management CLI.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

config_app = typer.Typer(help="Manage sandboxctl configuration.")
app.add_typer(config_app, name="config")

extensions_app = typer.Typer(help="Manage sandbox VS Code extensions.")
app.add_typer(extensions_app, name="extensions")

policy_app = typer.Typer(help="Show and reconcile sandbox policies.")
app.add_typer(policy_app, name="policy")

herdr_app = typer.Typer(help="Inspect and manage a sandbox's Herdr workspace.")
app.add_typer(herdr_app, name="herdr")

app.add_typer(mlflow_app, name="mlflow")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    show_version: bool = typer.Option(False, "--version", "-V", help="Show version and exit."),
) -> None:
    """OpenShell sandbox management CLI."""
    if show_version:
        from sandboxctl import __version__

        typer.echo(f"sandboxctl {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit()


@config_app.command("init")
def config_init() -> None:
    """Create default configuration file."""
    cfg = load_config()
    ensure_config_dir(cfg)
    config_file = cfg.config_dir / "config.toml"
    if config_file.exists():
        typer.echo(f"Config already exists: {config_file}")
        raise typer.Exit(1)
    config_file.write_text(CONFIG_TEMPLATE)
    typer.echo(f"Created {config_file}")


@config_app.command("show")
def config_show() -> None:
    """Show current configuration."""
    cfg = load_config()
    typer.echo(f"Config dir:    {cfg.config_dir}")
    typer.echo(f"Profiles dir:  {cfg.profiles_dir}")
    typer.echo(f"SSH key:       {cfg.ssh_key}")
    typer.echo(f"Git user:      {cfg.git_user_name or '(not set)'}")
    typer.echo(f"Git email:     {cfg.git_user_email or '(not set)'}")
    typer.echo(f"Model:         {cfg.default_model}")
    typer.echo(f"Theme:         {cfg.default_theme}")
    typer.echo(f"Vertex project:{cfg.vertex_project_id or '(not set)'}")


@config_app.command("path")
def config_path() -> None:
    """Print config file path."""
    cfg = load_config()
    typer.echo(cfg.config_dir / "config.toml")


def _network_drift_summary(name: str, rendered: str | None, gateway: str | None = None) -> str:
    """Best-effort added/removed/changed rule summary for a drifted network policy."""
    if not rendered:
        return ""
    from sandboxctl import openshell as osh
    from sandboxctl.policy import summarize_network_drift

    try:
        active = json.loads(osh.policy_get_base(name, gateway=gateway))["policy"]
        desired = yaml.safe_load(rendered) or {}
    except Exception:  # noqa: BLE001
        return ""
    return summarize_network_drift(active, desired)


@policy_app.command("show")
def policy_show(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Profile to compare against (overrides the recorded association).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
) -> None:
    """Show how a sandbox's active policy compares to its profile."""
    from sandboxctl.policy import policy_drift_state, resolve_policy_profile

    cfg = load_config()
    profile_name = profile or resolve_policy_profile(name, cfg)
    if profile_name is None:
        typer.echo(f"{name}: no associated profile to compare against.")
        return

    state = policy_drift_state(name, profile_name, cfg)
    typer.echo(f"Sandbox:  {name}")
    typer.echo(f"Profile:  {profile_name}")
    typer.echo(f"Status:   {state.status}")
    typer.echo(f"Details:  {state.details}")
    if state.status == "network-drift":
        summary = _network_drift_summary(name, state.rendered)
        if summary:
            typer.echo(f"Rules:    {summary}")


@policy_app.command("sync")
def policy_sync(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Profile to reconcile from (recorded for future opens/syncs).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
    gateway: str | None = typer.Option(
        None,
        "--gateway",
        help=(
            "Gateway key to record for this sandbox (repairs routing after a failed "
            "association write; restores the gateway half of a create's associations)."
        ),
    ),
    repair_agent: bool = typer.Option(
        False,
        "--repair-agent",
        help=(
            "Explicitly replace the recorded agent identity with the profile's current agent. "
            "Only use this after verifying (or recreating) the sandbox's real agent; an ordinary "
            "policy sync preserves the recorded identity."
        ),
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the pending changes without mutating."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
) -> None:
    """Reload a sandbox's drifted network policy from its profile."""
    from sandboxctl.policy import (
        fix_policy_drift,
        lookup_policy_agent,
        policy_drift_state,
        record_policy_association,
        resolve_policy_profile,
    )

    cfg = load_config()
    query_gateway: str | None = None
    if gateway:
        from sandboxctl import gateways as gateway_routing
        from sandboxctl.openshell import SandboxError

        try:
            query_gateway = gateway_routing.resolve_openshell_name(cfg, gateway)
        except SandboxError as exc:
            typer.echo(f"{name}: {exc}")
            raise typer.Exit(1) from None
        if dry_run:
            # A dry run is read-only: preview the query on the requested
            # gateway without recording it. Persisting an override here would
            # silently reroute later operations (e.g. delete) to it.
            typer.echo(f"{name}: gateway association would be recorded ({gateway})")
        else:
            from sandboxctl.gateways import record_gateway_association

            record_gateway_association(cfg, name, gateway)
            typer.echo(f"{name}: gateway association recorded ({gateway})")
    if profile and not dry_run:
        # Recording a profile is not an agent repair. The identity captured at
        # create time is authoritative: an edited profile must not silently
        # relabel an existing OpenCode sandbox as pi (doctor would then
        # re-stage the wrong agent's credentials). Only --repair-agent may
        # change an existing identity; a legacy association with no identity
        # is backfilled from the profile.
        from sandboxctl.profile import load_profile

        try:
            profile_agent = load_profile(profile, cfg).agent
        except Exception:  # noqa: BLE001 — drift reporting surfaces the bad profile
            profile_agent = None
        try:
            recorded_agent = lookup_policy_agent(cfg, name)
        except Exception:  # noqa: BLE001 — record_policy_association fails closed too
            recorded_agent = None
        if repair_agent:
            identity = profile_agent
        elif recorded_agent is not None:
            identity = recorded_agent
            if profile_agent is not None and profile_agent != recorded_agent:
                typer.echo(
                    f"{name}: recorded agent identity {recorded_agent!r} preserved; the profile now "
                    f"says {profile_agent!r}. Use --repair-agent only after verifying the sandbox's "
                    "real agent."
                )
        else:
            # A legacy association (created before identities were persisted)
            # has no authoritative identity. An ordinary sync must not infer
            # one from the mutable profile: doctor would then treat the
            # profile's claim as persisted evidence even when the sandbox's
            # markers contradict it. Leave it unset; only --repair-agent or an
            # independent verification may set it.
            identity = None
        record_policy_association(cfg, name, profile, identity)
        if identity is None and recorded_agent is None:
            typer.echo(
                f"{name}: agent identity remains unset (legacy association); use --repair-agent "
                "only after verifying the sandbox's real agent."
            )
    elif profile:
        # The whole dry run must leave the association store byte-identical,
        # not just the gateway half.
        typer.echo(f"{name}: profile association would be recorded ({profile})")
        if repair_agent:
            typer.echo(f"{name}: recorded agent identity would be repaired from the profile")
    profile_name = profile or resolve_policy_profile(name, cfg)
    if profile_name is None:
        typer.echo(f"{name}: no associated profile. Pass --profile to reconcile.")
        raise typer.Exit(1)

    state = policy_drift_state(name, profile_name, cfg, gateway=query_gateway)
    if state.status == "current":
        typer.echo(f"{name}: policy is current, nothing to do.")
        return
    if state.status == "filesystem-drift":
        typer.echo(f"{name}: filesystem policy differs from profile — hot reload not possible.")
        typer.echo(f"Recreate the sandbox instead: sandboxctl restart {name}")
        raise typer.Exit(1)
    if state.status != "network-drift":
        typer.echo(f"{name}: cannot reconcile policy ({state.details})")
        raise typer.Exit(1)

    if dry_run:
        typer.echo(f"{name}: network policy drift (dry run, no changes applied):")
        summary = _network_drift_summary(name, state.rendered, query_gateway)
        if summary:
            typer.echo(f"Rules:    {summary}")
        # Preserve the overrides in the preview: without them the rerun would
        # fall back to the recorded/active gateway and profile, which may point
        # at a same-named sandbox elsewhere.
        rerun_args = ["sandboxctl", "policy", "sync", name]
        if profile:
            rerun_args += ["--profile", profile]
        if repair_agent:
            rerun_args += ["--repair-agent"]
        if gateway:
            rerun_args += ["--gateway", gateway]
        rerun = shlex.join(rerun_args)
        typer.echo(f"Run without --dry-run to apply: {rerun}")
        return

    if not yes:
        typer.confirm(f"Reload network policy for '{name}' from profile '{profile_name}'?", abort=True)
    result = fix_policy_drift(name, cfg)
    symbol = "✓" if result.success else "✗"
    typer.echo(f"{symbol} {result.details}")
    if not result.success:
        raise typer.Exit(1)


def _sandbox_policy_label(sandbox_name: str, cfg: SandboxctlConfig) -> str:
    """Best-effort short policy drift label for the list table."""
    from sandboxctl.policy import resolve_policy_profile, sandbox_policy_drift_state

    try:
        if resolve_policy_profile(sandbox_name, cfg) is None:
            return ""
        return sandbox_policy_drift_state(sandbox_name, cfg).status
    except Exception:  # noqa: BLE001
        return "unknown"


@app.command("list")
def list_cmd() -> None:
    """List profiles and running sandboxes."""
    from sandboxctl import openshell as osh
    from sandboxctl.profile import list_profiles

    cfg = load_config()
    profiles = list_profiles(cfg)
    if profiles:
        typer.echo("Profiles:")
        for p in profiles:
            typer.echo(f"  {p}")
    else:
        typer.echo("No profiles found.")

    typer.echo()
    from sandboxctl import gateways

    rows: list[list[str]] = []
    gateway_errors: list[str] = []
    for gateway_name in gateways.gateway_targets(cfg):
        label = gateway_name if gateway_name is not None else "active"
        try:
            sandboxes = osh.sandbox_list(gateway_name)
        except osh.SandboxError as exc:
            # FR-007/FR-008: unreachable gateways are reported, never omitted.
            gateway_errors.append(f"{label}: {exc}")
            continue
        for sb in sandboxes:
            rows.append(
                [
                    sb["name"],
                    sb["created"],
                    sb["phase"],
                    _sandbox_policy_label(sb["name"], cfg),
                    label,
                ]
            )
    if rows:
        table = Table(title="Running Sandboxes")
        table.add_column("Name")
        table.add_column("Created")
        table.add_column("Phase")
        table.add_column("Policy")
        table.add_column("Gateway")
        for row in rows:
            table.add_row(*row)
        from rich.console import Console

        Console().print(table)
    elif gateway_errors:
        typer.echo("No running sandboxes (some gateways unreachable).")
    else:
        typer.echo("No running sandboxes.")
    for err in gateway_errors:
        typer.echo(f"Gateway unreachable — {err}")
    if gateway_errors and not rows:
        raise typer.Exit(1) from None


@app.command()
def status() -> None:
    """Show gateway and sandbox status."""
    from sandboxctl import gateways
    from sandboxctl import openshell as osh

    cfg = load_config()
    any_reachable = False
    for gateway_name in gateways.gateway_targets(cfg):
        label = gateway_name if gateway_name is not None else "active"
        try:
            gw = osh.gateway_status(gateway_name)
        except osh.SandboxError as exc:
            typer.echo(f"Gateway unreachable — {label}: {exc}")
            continue
        any_reachable = True
        table = Table(title=f"Gateway: {label}")
        table.add_column("Property")
        table.add_column("Value")
        for k, v in gw.items():
            table.add_row(k, v)
        from rich.console import Console

        Console().print(table)
    if not any_reachable:
        raise typer.Exit(1) from None


@app.command()
def create(
    profile: str = typer.Option(..., "--profile", "-p", help="Profile name.", callback=_validate_name),
    name: str | None = typer.Option(
        None,
        "--name",
        "-n",
        help="Sandbox name (defaults to profile name).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
    ephemeral: bool = typer.Option(False, "--ephemeral", help="Delete sandbox on exit."),
    no_editor: bool = typer.Option(False, "--no-editor", help="Don't open editor after creation."),
) -> None:
    """Create a sandbox from a profile."""
    from sandboxctl.create import create_sandbox
    from sandboxctl.profile import list_profiles, load_profile

    cfg = load_config()
    try:
        prof = load_profile(profile, cfg)
    except FileNotFoundError:
        typer.echo(f"Profile not found: {profile}")
        typer.echo(f"Available: {', '.join(list_profiles(cfg)) or 'none'}")
        raise typer.Exit(1) from None

    create_sandbox(prof, cfg, sandbox_name=name, ephemeral=ephemeral, open_editor=not no_editor)


@app.command("open")
def open_cmd(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    shell: bool = typer.Option(False, "--shell", help="Open interactive shell."),
    code_only: bool = typer.Option(False, "--code-only", help="Open VS Code only."),
    claude_only: bool = typer.Option(
        False,
        "--claude-only",
        help="Open Claude Code (legacy, deprecated — prefer pi/OpenCode).",
    ),
    pi_only: bool = typer.Option(False, "--pi-only", help="Open the pi coding agent."),
    code: bool = typer.Option(
        False, "--code", help="Open VS Code and the sandbox's recorded coding agent (OpenCode by default)."
    ),
    opencode_server: bool = typer.Option(False, "--opencode-server", help="OpenCode server + SSH port-forward."),
    new_session: bool = typer.Option(
        False,
        "--new",
        help="Start a fresh agent session instead of resuming the most recent one.",
    ),
    herdr: bool = typer.Option(
        False,
        "--herdr",
        # `\[herdr]` escapes Rich markup: the app renders help with
        # rich_markup_mode="rich", where a bare "[herdr]" would be parsed
        # as a tag and vanish from the output (#317 review).
        help="Open in a Herdr workspace (live-validated against herdr 0.9.5): the coding agent "
        "alone in a pane by default; add --herdr-cockpit for the 2-pane cockpit with a sandbox "
        "shell. Beats \\[herdr] enabled and env switches. Inside a herdr pane (HERDR_ENV=1 or TERM_PROGRAM=herdr) an "
        "agent-mode open auto-activates: the agent runs in the current pane and sandboxctl "
        "re-execs itself once with HERDR_AGENT set for detection — keep a plain open with "
        "--no-herdr, SANDBOXCTL_NO_HERDR, an explicit SANDBOXCTL_HERDR_ENABLED=0, or "
        "\\[herdr] auto_in_pane = false.",
    ),
    herdr_cockpit: bool = typer.Option(
        False,
        "--herdr-cockpit",
        help="Open in the 2-pane Herdr cockpit (coding agent left, sandbox shell right) instead of "
        "the single-pane workspace \\[herdr] layout selects. Implies --herdr. The layout applies to a "
        "fresh build — a ready workspace of the other layout is focused as-is; run "
        "`sandboxctl herdr close NAME` first to switch.",
    ),
    no_herdr: bool = typer.Option(
        False,
        "--no-herdr",
        help="Never open a Herdr workspace — always wins over --herdr, --herdr-cockpit, \\[herdr] "
        "enabled, SANDBOXCTL_HERDR_ENABLED, and the HERDR_ENV=1 / TERM_PROGRAM=herdr in-pane auto-detection "
        "(SANDBOXCTL_NO_HERDR and an explicit SANDBOXCTL_HERDR_ENABLED=0 do the same).",
    ),
) -> None:
    """Open a sandbox (default: the recorded coding agent, resuming the most recent session)."""
    from sandboxctl.open_cmd import open_sandbox

    cfg = load_config()

    if shell:
        mode = "shell"
    elif code_only:
        mode = "code"
    elif claude_only:
        mode = "claude"
    elif pi_only:
        mode = "pi"
    elif code:
        mode = "both"
    elif opencode_server:
        mode = "opencode-server"
    else:
        # Agent-aware default (#247): no explicit flag — open_sandbox
        # resolves the recorded agent (pi sandboxes open pi, others
        # opencode).
        mode = None

    # Tri-state plumbing (#317): both flags reach open_sandbox, which
    # resolves them against [herdr] enabled and the SANDBOXCTL_* env
    # switches (config < env < CLI, --no-herdr always wins). The layout
    # flag (#378) rides along: --herdr-cockpit implies --herdr and selects
    # the 2-pane cockpit over the single-pane default.
    open_sandbox(
        name, cfg, mode=mode, new_session=new_session, herdr=herdr, no_herdr=no_herdr, herdr_cockpit=herdr_cockpit
    )


@app.command("delete")
def delete_cmd(name: str = typer.Argument(help="Sandbox name.", callback=_validate_name)) -> None:
    """Delete a sandbox."""
    from sandboxctl import openshell as osh
    from sandboxctl.context import backup_claude_context
    from sandboxctl.policy import remove_policy_association

    typer.confirm(f"Delete sandbox '{name}'?", abort=True)
    cfg = load_config()
    try:
        backup_path = backup_claude_context(name, cfg)
        if backup_path:
            typer.echo(f"  Claude context backed up to {backup_path}")
    except Exception:  # noqa: BLE001
        typer.echo("  Claude context backup skipped (sandbox may not be running)")
    try:
        osh.sandbox_delete(name)
        osh.sandbox_wait_deleted(name)
    except osh.SandboxError as exc:
        typer.echo(f"✗ Could not confirm deletion of sandbox '{name}': {exc}")
        typer.echo("The sandbox may still exist; profile and gateway associations were left intact.")
        raise typer.Exit(1) from None
    # 315: close the sandbox's herdr workspace before the gateway
    # association goes (it scopes the mapping). Best-effort by contract: an
    # absent herdr never fails the deletion, and the mapping is cleared so
    # no workspace is left orphaned in the store.
    from sandboxctl.herdr_workspace import release_herdr_workspace

    try:
        if release_herdr_workspace(name, cfg, warn=lambda message: typer.echo(f"  warning: {message}")):
            typer.echo(f"  Herdr workspace closed for '{name}'")
    except Exception:  # noqa: BLE001, S110 — the deletion itself must stand
        pass
    try:
        remove_policy_association(cfg, name)
    except Exception:  # noqa: BLE001, S110
        pass
    from sandboxctl.gateways import remove_gateway_association

    try:
        remove_gateway_association(cfg, name)
    except Exception:  # noqa: BLE001, S110
        pass
    typer.echo(f"Deleted sandbox: {name}")


@app.command()
def backup(
    name: str | None = typer.Argument(
        None,
        help="Sandbox name.",
        callback=lambda v: _validate_name(v) if v else v,
    ),
    all_sandboxes: bool = typer.Option(False, "--all", help="Back up all running sandboxes."),
) -> None:
    """Back up Claude context (memory, settings) from a running sandbox."""
    from sandboxctl import openshell as osh
    from sandboxctl.context import backup_claude_context

    cfg = load_config()

    if all_sandboxes and name:
        typer.echo("Cannot use --all with a sandbox name.")
        raise typer.Exit(1)

    if all_sandboxes:
        try:
            sandboxes = osh.sandbox_list()
        except osh.SandboxError as exc:
            typer.echo(f"Could not list sandboxes: {exc}")
            raise typer.Exit(1) from None
        if not sandboxes:
            typer.echo("No running sandboxes.")
            return
        success = 0
        for sb in sandboxes:
            sname = sb["name"]
            try:
                path = backup_claude_context(sname, cfg)
                if path:
                    size_kb = sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) // 1024
                    typer.echo(f"  {sname}: backed up ({size_kb} KB)")
                    success += 1
                else:
                    typer.echo(f"  {sname}: no context found")
            except Exception as exc:  # noqa: BLE001
                typer.echo(f"  {sname}: failed ({exc})")
        typer.echo(f"\n{success}/{len(sandboxes)} sandboxes backed up.")
        return

    if not name:
        typer.echo("Provide a sandbox name or use --all.")
        raise typer.Exit(1)

    path = backup_claude_context(name, cfg)
    if path:
        typer.echo(f"Backed up Claude context: {path}")
    else:
        typer.echo("No Claude context found in sandbox.")


@app.command()
def restore(name: str = typer.Argument(help="Sandbox name.", callback=_validate_name)) -> None:
    """Restore Claude context (memory, settings) into a running sandbox."""
    from sandboxctl.context import restore_claude_context

    cfg = load_config()
    if restore_claude_context(name, cfg):
        typer.echo("Claude context restored.")
    else:
        typer.echo("No backup found for this sandbox.")


@app.command()
def validate(name: str = typer.Argument(help="Sandbox name.", callback=_validate_name)) -> None:
    """Run validation tests inside a sandbox."""
    from sandboxctl import openshell as osh
    from sandboxctl.health import diagnose

    report = diagnose(name, auto_recover=True)
    if not report.healthy:
        typer.echo(f"Sandbox '{name}' is not healthy. Run 'sandboxctl doctor {name}' for details.")
        raise typer.Exit(1)

    typer.echo(f"Running validation on sandbox: {name}\n")
    # 004 FR-002: validate.sh's exit code was discarded — a failing
    # validation printed output but exited 0.
    outcome = osh.sandbox_exec_pipe_result(name, "source /sandbox/.bashrc\nvalidate.sh")
    typer.echo(outcome.stdout)
    if outcome.exit_code != 0:
        typer.echo(f"Validation failed (exit {outcome.exit_code})")
        raise typer.Exit(1)


@app.command("init")
def init_cmd(name: str = typer.Argument(help="Profile name.", callback=_validate_name)) -> None:
    """Create a new profile skeleton."""
    from sandboxctl.profile import init_profile

    cfg = load_config()
    try:
        path = init_profile(name, cfg)
        typer.echo(f"Created profile: {path}")
    except FileExistsError as e:
        typer.echo(str(e))
        raise typer.Exit(1) from e


@app.command()
def recover(
    name: str | None = typer.Argument(
        None,
        help="Sandbox name (omit to recover all).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
) -> None:
    """Recover stopped sandboxes after host reboot or podman restart."""
    from sandboxctl import openshell as osh
    from sandboxctl.health import (
        ContainerState,
        check_container_state,
        is_starting_wedge,
        recover_container,
        recover_starting_wedge,
    )

    if name:
        targets = [name]
    else:
        try:
            sandboxes = osh.sandbox_list()
            targets = [sb["name"] for sb in sandboxes]
        except osh.SandboxError as exc:
            targets = []
            typer.echo(f"Could not list sandboxes: {exc}")
            raise typer.Exit(1) from None

    if not targets:
        typer.echo("No sandboxes found.")
        return

    recovered = 0
    skipped = 0
    failed = 0
    for sname in targets:
        state = check_container_state(sname)
        if state == ContainerState.RUNNING:
            if is_starting_wedge(sname):
                # #236 review: running containers with a disconnected
                # supervisor never recover via the STOPPED path. Route the
                # Starting wedge into wedge recovery before skipping.
                typer.echo(f"  {sname}: wedged in Starting — recovering")
                if recover_starting_wedge(sname):
                    typer.echo(f"  {sname}: recovered")
                    recovered += 1
                else:
                    typer.echo(f"  {sname}: recovery failed")
                    failed += 1
            else:
                typer.echo(f"  {sname}: already running")
                skipped += 1
        elif state == ContainerState.STOPPED:
            if recover_container(sname):
                typer.echo(f"  {sname}: recovered")
                recovered += 1
            else:
                typer.echo(f"  {sname}: recovery failed")
                failed += 1
        elif state == ContainerState.MISSING:
            typer.echo(f"  {sname}: container missing (needs recreate)")
            skipped += 1
        else:
            typer.echo(f"  {sname}: {state.value}")
            skipped += 1

    typer.echo(f"\n{recovered} recovered, {skipped} skipped, {failed} failed.")


@app.command()
def stop(
    name: str | None = typer.Argument(
        None,
        help="Sandbox name (omit to stop all).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
) -> None:
    """Stop sandboxes gracefully (workspace preserved; use before reboot).

    Stopping through the gateway (rather than killing the podman machine)
    keeps the sandbox's provisioning state, so `sandboxctl recover` or
    `sandboxctl open` can bring it back after a host reboot or
    `podman machine stop`.
    """
    from sandboxctl import openshell as osh

    if name:
        targets = [name]
    else:
        try:
            sandboxes = osh.sandbox_list()
            targets = [sb["name"] for sb in sandboxes]
        except osh.SandboxError as exc:
            targets = []
            typer.echo(f"Could not list sandboxes: {exc}")
            raise typer.Exit(1) from None

    if not targets:
        typer.echo("No sandboxes found.")
        return

    stopped = 0
    failed = 0
    for sname in targets:
        if osh.sandbox_stop(sname):
            typer.echo(f"  {sname}: stopped")
            stopped += 1
        else:
            typer.echo(f"  {sname}: stop failed")
            failed += 1

    typer.echo(f"\n{stopped} stopped, {failed} failed.")
    if failed == 0 and stopped > 0:
        typer.echo("Safe to reboot or run `podman machine stop`.")


@app.command()
def upgrade() -> None:
    """Upgrade OpenShell to latest version."""
    typer.echo("Upgrading OpenShell...")

    # Detect Homebrew installation
    if shutil.which("brew"):
        result = subprocess.run(
            ["brew", "list", "openshell"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            typer.echo("Detected Homebrew installation. Upgrading via brew...")
            upgrade_result = subprocess.run(["brew", "upgrade", "openshell"], check=False)
            if upgrade_result.returncode == 0:
                typer.echo("✓ OpenShell CLI upgraded via Homebrew.")
                typer.echo("\nNote: If sandboxes fail to connect after upgrade, restart the gateway:")
                typer.echo("  macOS: brew services restart openshell")
                typer.echo("  Linux: systemctl --user restart openshell-gateway")
            else:
                typer.echo("✗ Homebrew upgrade failed. Check brew output above.")
            return

    # Detect pip installation
    for pip_cmd in ["pip3", "pip"]:
        if shutil.which(pip_cmd):
            result = subprocess.run(
                [pip_cmd, "show", "openshell"],
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                typer.echo(f"Detected pip installation. Upgrading via {pip_cmd}...")
                upgrade_result = subprocess.run([pip_cmd, "install", "--upgrade", "openshell"], check=False)
                if upgrade_result.returncode == 0:
                    typer.echo("✓ OpenShell CLI upgraded via pip.")
                    typer.echo("\nNote: If sandboxes fail to connect after upgrade, restart the gateway:")
                    typer.echo("  macOS: brew services restart openshell")
                    typer.echo("  Linux: systemctl --user restart openshell-gateway")
                else:
                    typer.echo("✗ pip upgrade failed. Check pip output above.")
                return

    # Manual fallback
    typer.echo("No supported installation method detected for OpenShell.")
    typer.echo("To upgrade manually, try one of:")
    if shutil.which("brew"):
        typer.echo("  brew install openshell")
    typer.echo("  pip install openshell")
    typer.echo("  curl -fsSL https://install.openshell.ai | bash")


@app.command()
def setup(
    adopt_providers: bool = typer.Option(
        False,
        "--adopt-providers",
        help=(
            "Verify configured gateway providers against the live gateway and record trusted "
            "identities for pre-2.x providers (non-destructive: nothing is deleted)."
        ),
    ),
    gateway: str | None = typer.Option(
        None,
        "--gateway",
        help="Gateway key to adopt providers on (default: the active gateway).",
    ),
    github_token: bool = typer.Option(
        False,
        "--github-token",
        help=(
            "Replace the stored GitHub PAT: prompt (hidden input), validate against the GitHub "
            "API, and store it under the configured keychain service. Targeted recovery "
            "advertised by 'sandboxctl doctor'; first-run steps are skipped. May be combined "
            "with --gitlab-token, but not --adopt-providers."
        ),
    ),
    gitlab_token: bool = typer.Option(
        False,
        "--gitlab-token",
        help=(
            "Replace the stored GitLab PAT: prompt (hidden input), validate against configured "
            "GitLab servers, and store it under the configured keychain service. Targeted "
            "recovery advertised by 'sandboxctl doctor'; first-run steps are skipped. May be "
            "combined with --github-token, but not --adopt-providers."
        ),
    ),
) -> None:
    """First-time setup: prerequisites, SSH key, credentials, providers."""
    from sandboxctl.provider_adoption import AdoptionRecordError
    from sandboxctl.setup_cmd import (
        run_github_token_recovery,
        run_gitlab_token_recovery,
        run_provider_adoption,
        run_setup,
    )

    if adopt_providers and (github_token or gitlab_token):
        typer.echo("✗ --adopt-providers cannot be combined with --github-token or --gitlab-token.")
        raise typer.Exit(2)

    cfg = load_config()
    if adopt_providers:
        try:
            failures = run_provider_adoption(cfg, gateway)
        except AdoptionRecordError as exc:
            # Damaged local trust state fails closed at the command boundary
            # with a clean message instead of a traceback.
            typer.echo(f"✗ {exc}")
            raise typer.Exit(1) from None
        if failures:
            raise typer.Exit(1)
        return
    if github_token or gitlab_token:
        # Targeted credential recovery — the path doctor's fix hints advertise.
        # Only prompt, validate, and store; none of the first-run steps run.
        # Each recovery raises typer.Exit(1) itself when nothing is stored.
        if github_token:
            run_github_token_recovery(cfg)
        if gitlab_token:
            run_gitlab_token_recovery(cfg)
        return
    run_setup(cfg)


@app.command("mcp-auth")
def mcp_auth_cmd(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    server: str = typer.Argument(help="Remote MCP server name (as declared in the profile's opencode config)."),
    timeout: int = typer.Option(180, "--timeout", help="Seconds to wait for OAuth completion."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Print the URL instead of opening a browser."),
) -> None:
    """Complete remote MCP server OAuth inside a sandbox (#242).

    Runs 'opencode mcp auth' detached in the sandbox, forwards the host to
    the ephemeral OAuth callback port with 'openshell forward service', and
    waits until the server reports connected.
    """
    from sandboxctl.mcp_auth import McpAuthError, run_mcp_auth

    cfg = load_config()
    try:
        ok = run_mcp_auth(name, server, cfg, timeout=timeout, open_browser=not no_browser)
    except McpAuthError as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None
    if not ok:
        raise typer.Exit(1)


@app.command()
def restart(
    name: str = typer.Argument(help="Sandbox name (must match a profile).", callback=_validate_name),
    no_editor: bool = typer.Option(False, "--no-editor", help="Don't open editor after recreation."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt."),
) -> None:
    """Delete and recreate a sandbox from its profile."""
    from sandboxctl import gateways as gateway_routing
    from sandboxctl import openshell as osh
    from sandboxctl.create import create_sandbox, preflight_providers, preflight_ssh_alias
    from sandboxctl.profile import list_profiles, load_profile

    cfg = load_config()
    try:
        prof = load_profile(name, cfg)
    except FileNotFoundError:
        typer.echo(f"Profile not found: {name}")
        typer.echo(f"Available: {', '.join(list_profiles(cfg)) or 'none'}")
        raise typer.Exit(1) from None

    # Check the legacy SSH alias before destroying anything. create_sandbox
    # runs the same preflight, but by then it would be too late: a failed
    # restart would have deleted the only sandbox and left no replacement.
    try:
        preflight_ssh_alias(name, prof.name, retry_command=f"sandboxctl restart {name}")
    except osh.SandboxError as exc:
        typer.echo(f"✗ {exc}")
        typer.echo("The sandbox was not deleted; it still exists.")
        raise typer.Exit(1) from None

    # Provider preflight (#357 review): a provider failure during the
    # re-create (a pinned provider that cannot be adopted, a missing required
    # credential) would destroy the sandbox and leave no replacement. The
    # check runs before the confirmation and before --yes proceeds, and is
    # read-only — nothing is deleted or replaced here either.
    try:
        preflight_providers(
            prof,
            cfg,
            gateway=gateway_routing.resolve_openshell_name(cfg, prof.gateway) if prof.gateway else None,
            retry_command=f"sandboxctl restart {name}",
        )
    except osh.SandboxError as exc:
        typer.echo(f"✗ {exc}")
        typer.echo("The sandbox was not deleted; it still exists.")
        raise typer.Exit(1) from None

    if not yes:
        typer.confirm(
            f"This will destroy sandbox '{name}' and all uncommitted work. Continue?",
            abort=True,
        )

    typer.echo(f"Restarting sandbox: {name}")
    try:
        osh.sandbox_delete(name)
        # 004: SDK deletion can be asynchronous (ACCEPTED outcome) — wait for the
        # name to be free before re-creating so restart never races deletion.
        osh.sandbox_wait_deleted(name)
    except osh.SandboxError as exc:
        typer.echo(f"✗ Could not delete sandbox '{name}': {exc}")
        typer.echo("The sandbox may still exist; it was not re-created.")
        raise typer.Exit(1) from None
    # 005: drop the gateway association before re-creating — the new sandbox's
    # gateway comes from the (possibly changed) profile, and a stale
    # association would route operations to the wrong gateway (FR-008).
    # 315: release the herdr workspace first — its panes died with
    # the old container, and clearing the mapping makes the next
    # `open --herdr` rebuild a live workspace instead of focusing dead panes.
    from sandboxctl.gateways import remove_gateway_association
    from sandboxctl.herdr_workspace import release_herdr_workspace

    try:
        if release_herdr_workspace(name, cfg, warn=lambda message: typer.echo(f"  warning: {message}")):
            typer.echo(f"  Herdr workspace closed for '{name}' (will be rebuilt on next open)")
    except Exception:  # noqa: BLE001, S110 — the restart itself must stand
        pass
    try:
        remove_gateway_association(cfg, name)
    except Exception:  # noqa: BLE001, S110
        pass
    create_sandbox(prof, cfg, sandbox_name=name, open_editor=not no_editor)


def _require_configured_gateway_key(config: SandboxctlConfig, gateway: str | None) -> None:
    """Fail loudly on an unconfigured ``--gateway`` key (mirrors policy sync).

    A typo'd key must never read as "no workspace recorded" — that silent
    success is exactly how the wrong scope gets inspected or cleared.
    """
    if not gateway:
        return
    from sandboxctl.gateways import resolve_openshell_name
    from sandboxctl.openshell import SandboxError

    try:
        resolve_openshell_name(config, gateway)
    except SandboxError as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None


@herdr_app.command("status")
def herdr_status_cmd(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    gateway: str | None = typer.Option(
        None,
        "--gateway",
        help="Gateway key the workspace is scoped to (default: the sandbox's recorded gateway).",
    ),
) -> None:
    """Show the sandbox's Herdr workspace: id, existence, pane liveness, metadata."""
    from sandboxctl.associations import AssociationStoreError
    from sandboxctl.herdr_workspace import HerdrIdentityError, describe_herdr_workspace

    cfg = load_config()
    _require_configured_gateway_key(cfg, gateway)
    try:
        status = describe_herdr_workspace(name, cfg, gateway=gateway)
    except (AssociationStoreError, HerdrIdentityError) as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None

    scope = status.gateway
    typer.echo(f"Herdr workspace for sandbox '{name}' (gateway: {scope})")
    if status.token is not None:
        typer.echo(f"  Identity token: {status.token}")
    if status.mapping is None:
        typer.echo("  Workspace:      none recorded")
        typer.echo("  (a workspace is created when the sandbox opens with its herdr integration)")
        raise typer.Exit(1)
    typer.echo(f"  Workspace ID:   {status.mapping.workspace_id}")
    if status.unavailable is not None or status.liveness is None:
        typer.echo(f"  ✗ Could not verify the workspace: {status.unavailable}")
        raise typer.Exit(1)
    liveness = status.liveness
    typer.echo(f"  Exists:         {'yes' if liveness.exists else 'no'}")
    alive_count = sum(1 for pane in liveness.panes if pane.alive)
    typer.echo(f"  Panes:          {alive_count}/{len(liveness.panes)} alive")
    for pane in liveness.panes:
        state = "alive" if pane.alive else "dead"
        typer.echo(f"    {pane.pane}: {state}" + (f" ({pane.detail})" if not pane.alive else ""))
    typer.echo(f"  Metadata:       source=sandboxctl token={status.mapping.token}")
    if not liveness.live:
        typer.echo(f"  ✗ {liveness.reason}")
        raise typer.Exit(1)


@herdr_app.command("close")
def herdr_close_cmd(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
    gateway: str | None = typer.Option(
        None,
        "--gateway",
        help="Gateway key the workspace is scoped to (default: the sandbox's recorded gateway).",
    ),
) -> None:
    """Close the sandbox's Herdr workspace and forget the mapping."""
    from sandboxctl.associations import AssociationStoreError
    from sandboxctl.herdr import HerdrError
    from sandboxctl.herdr_workspace import (
        WORKSPACE_NOT_FOUND,
        HerdrIdentityError,
        clear_herdr_workspace,
        default_herdr_client,
        lookup_herdr_workspace,
    )

    cfg = load_config()
    _require_configured_gateway_key(cfg, gateway)
    try:
        mapping = lookup_herdr_workspace(cfg, name, gateway=gateway)
    except (AssociationStoreError, HerdrIdentityError) as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None
    if mapping is None:
        typer.echo(f"No herdr workspace recorded for sandbox '{name}'.")
        return

    # Gate on herdr availability with actionable messaging: closing needs a
    # live server, and a failed close must keep the mapping (retry-able)
    # rather than silently orphan the workspace. The availability gate is
    # the cockpit's: the configured [herdr] binary/min_version apply here
    # too, so an absent or below-floor herdr fails with its actionable
    # install/upgrade message (#317).
    client = default_herdr_client(cfg)
    try:
        client.ensure_available()
        server = client.server_status()
    except HerdrError as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None
    if not server.running:
        typer.echo(
            f"✗ herdr server is not running (status: {server.status}) — "
            "start it with `herdr --session sandboxctl server` (foreground, second terminal)"
        )
        raise typer.Exit(1)
    try:
        client.workspace_close(mapping.workspace_id)
    except HerdrError as exc:
        if exc.code == WORKSPACE_NOT_FOUND:
            typer.echo(f"Herdr workspace {mapping.workspace_id} for '{name}' was already gone.")
        else:
            typer.echo(f"✗ Could not close workspace {mapping.workspace_id}: {exc.message}")
            raise typer.Exit(1) from None
    else:
        typer.echo(f"Closed herdr workspace {mapping.workspace_id} for '{name}'.")
    try:
        clear_herdr_workspace(cfg, name, gateway=gateway)
    except AssociationStoreError as exc:
        typer.echo(f"✗ {exc}")
        raise typer.Exit(1) from None


def _kubernetes_gateway_hint() -> str:
    """Best-effort cluster-access check for an unreachable k8s gateway (005).

    Diagnostics only (research R-6 layer 3): reports whether the user's
    Kubernetes access is usable so the failure can be attributed to the
    gateway's registration/credentials rather than missing cluster access.
    User-supplied credentials remain the fallback (spec FR-006).
    """
    import shutil

    kubectl = shutil.which("kubectl")
    if not kubectl:
        return " (kubernetes gateway: kubectl not found; user-supplied gateway credentials required)"
    try:
        result = subprocess.run(
            [kubectl, "config", "current-context"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return " (kubernetes gateway: cluster access check failed)"
    if result.returncode == 0 and result.stdout.strip():
        context = result.stdout.strip()
        return (
            f" (kubernetes gateway: cluster access OK (context '{context}'); "
            "check the gateway's openshell registration/token)"
        )
    return " (kubernetes gateway: no active cluster context; user-supplied gateway credentials required)"


@app.command()
def doctor(
    name: str | None = typer.Argument(
        None,
        help="Sandbox name (omit to check host only).",
        callback=lambda v: _validate_name(v) if v else v,
    ),
    fix: bool = typer.Option(False, "--fix", help="Repair credentials and inbound SSH for running sandbox(es)."),
    no_recover: bool = typer.Option(False, "--no-recover", help="Skip auto-recovery, diagnose only."),
    all_sandboxes: bool = typer.Option(False, "--all", help="Check/fix all running sandboxes."),
    storage: bool = typer.Option(False, "--storage", help="Show read-only Podman and sandbox volume usage."),
    herdr: bool = typer.Option(
        False,
        "--herdr",
        help="Add Herdr cockpit diagnostics: per-pane agent detection summary and agent-manifest parity.",
    ),
) -> None:
    """Diagnose sandbox health, credentials, and profile readiness."""
    from sandboxctl import openshell as osh
    from sandboxctl.doctor import (
        CABundleCheck,
        RemoteMcpStatus,
        check_herdr,
        check_host_credentials,
        check_policy_drift,
        check_profile_readiness,
        check_remote_mcp_auth,
        fix_policy_drift,
        fix_sandbox_credentials,
        herdr_agent_summary,
        herdr_manifests_parity,
        render_herdr_doctor_lines,
    )
    from sandboxctl.health import check_disk_usage, check_storage_breakdown
    from sandboxctl.health import diagnose as health_diagnose

    cfg = load_config()

    if all_sandboxes and name:
        typer.echo("Cannot use --all with a sandbox name.")
        raise typer.Exit(1)

    # Section 1: Host Credentials
    typer.echo("\n--- Host Credentials ---")
    host_results = check_host_credentials(cfg)
    for r in host_results:
        symbol = "✓" if r.passed else "✗"
        typer.echo(f"  {symbol} {r.name}: {r.details}")
        if not r.passed and r.fix_hint:
            typer.echo(f"    Fix: {r.fix_hint}")

    # Section 2: Infrastructure
    typer.echo("\n--- Infrastructure ---")
    disk_usage = check_disk_usage()
    if disk_usage is None:
        typer.echo("  ? Podman storage filesystem: unavailable")
    else:
        symbol = "✓" if disk_usage.severity == "ok" else "!" if disk_usage.severity == "warn" else "✗"
        typer.echo(f"  {symbol} {disk_usage.details}")

    # Section 2a: Herdr (#316) — host-level, advisory. Local binary and
    # session socket only (no network calls), and the section never changes
    # the doctor exit status: herdr is optional.
    typer.echo("\n--- Herdr ---")
    render_herdr_doctor_lines(check_herdr(cfg), typer.echo)

    # Section 2b: Gateways (005 multi-gateway) — per-gateway health for all
    # configured gateways; unreachable ones are reported, never omitted
    # (FR-007/FR-008). Kubernetes-hinted gateways get a cluster-access check.
    typer.echo("\n--- Gateways ---")
    from sandboxctl import gateways

    for gateway_name in gateways.gateway_targets(cfg):
        label = gateway_name if gateway_name is not None else "active"
        k8s = any(
            gateways.gateway_is_kubernetes(cfg, key) and gateways.resolve_openshell_name(cfg, key) == gateway_name
            for key in cfg.gateways
        )
        try:
            osh.gateway_status(gateway_name)
            typer.echo(f"  ✓ {label}: reachable" + (" (kubernetes)" if k8s else ""))
        except osh.SandboxError as exc:
            hint = _kubernetes_gateway_hint() if k8s else ""
            typer.echo(f"  ✗ {label}: {exc}{hint}")

    if storage:
        typer.echo("\n--- Storage Breakdown ---")
        breakdown = check_storage_breakdown(name)
        if breakdown is None:
            typer.echo("  Podman storage inventory: unavailable")
        else:
            for summary in breakdown.summaries:
                typer.echo(
                    f"  Podman {summary.kind}: {summary.size_bytes} bytes ({summary.reclaimable_bytes} reclaimable)"
                )
            for volume in breakdown.sandboxes:
                size = f"{volume.size_bytes} bytes" if volume.size_bytes is not None else "unavailable"
                typer.echo(f"  {volume.sandbox_name}: {size} ({', '.join(volume.volume_names)})")
            for volume in breakdown.shared_volumes:
                typer.echo(f"  Shared volume: {volume} (not charged to an individual sandbox)")
            for error in breakdown.errors:
                typer.echo(f"  {error}")
    # The active-gateway display table is the primary inventory. When it is
    # unreadable, --fix falls back to the SSH repair inventory (a superset
    # attempt across gateways) and must report the run as incomplete.
    inventory_incomplete = False
    if name:
        sandbox_names = [name]
    elif all_sandboxes:
        try:
            sandboxes = osh.sandbox_list()
            sandbox_names = [sb["name"] for sb in sandboxes]
        except osh.SandboxError as exc:
            sandbox_names = []
            inventory_incomplete = True
            typer.echo(f"  Could not list sandboxes: {exc}")
            # An unreadable display table must not abort --fix: the inbound
            # SSH sweep has its own (stricter) inventory.
            if not fix:
                raise typer.Exit(1) from None
    else:
        sandbox_names = []

    if not sandbox_names:
        if all_sandboxes:
            typer.echo("  No running sandboxes found.")
    else:
        for sname in sandbox_names:
            report = health_diagnose(sname, auto_recover=not no_recover, strict_ssh=True)
            symbol = "✓" if report.healthy else "✗"
            typer.echo(f"  {symbol} {sname}:")
            for detail in report.details:
                typer.echo(f"      {detail}")
            if not report.healthy:
                typer.echo(f"      Recovery: {report.recovery_action}")
                if report.recovery_action == "container_missing_needs_recreate":
                    # Unknown vs deleted sandbox (#236): same classification
                    # as `open` — a name that never existed is a typo.
                    from sandboxctl.open_cmd import missing_sandbox_guidance

                    for line in missing_sandbox_guidance(sname, cfg):
                        typer.echo(f"      {line}")

    # Section 2c: Inbound SSH (alias resolution from this host)
    if sandbox_names:
        from sandboxctl.doctor import check_inbound_ssh

        typer.echo("\n--- Inbound SSH ---")
        for sname in sandbox_names:
            ssh_result = check_inbound_ssh(sname)
            symbol = "✓" if ssh_result.passed else "✗"
            typer.echo(f"  {symbol} {sname}: {ssh_result.details}")
            if not ssh_result.passed and ssh_result.fix_hint:
                typer.echo(f"    Fix: {ssh_result.fix_hint}")

    # Section 2d: CA bundle staleness (#374) — the sandbox trust bundle is
    # composed once at creation; a supervisor CA rotation afterwards leaves
    # the sandbox trusting the old generation, breaking gateway-inspected
    # TLS egress while the host-side CA check stays green.
    if sandbox_names:
        typer.echo("\n--- CA Bundle ---")
        ca_check = CABundleCheck()
        for sname in sandbox_names:
            ca_result = ca_check.check_sandbox_freshness(cfg, sname)
            if ca_result.indeterminate:
                symbol = "?"
            elif ca_result.passed:
                symbol = "✓"
            else:
                symbol = "✗"
            typer.echo(f"  {symbol} {sname}: {ca_result.details}")
            if not ca_result.passed and ca_result.fix_hint:
                typer.echo(f"    Fix: {ca_result.fix_hint}")

    # Section 2e: Remote MCP auth status (#239/#242) — advisory only; a
    # declared-but-not-connected server never fails the doctor run (the
    # OAuth handshake needs an interactive browser).
    mcp_statuses: dict[str, RemoteMcpStatus] = {}
    if sandbox_names:
        typer.echo("\n--- Remote MCP ---")
        for sname in sandbox_names:
            mcp_status = check_remote_mcp_auth(sname, cfg)
            mcp_statuses[sname] = mcp_status
            if mcp_status.error is not None:
                typer.echo(f"  ? {sname}: {mcp_status.error}")
            elif not mcp_status.declared:
                typer.echo(f"  ✓ {sname}: no remote MCP servers declared")
            elif not mcp_status.not_connected:
                typer.echo(f"  ✓ {sname}: {len(mcp_status.declared)} remote MCP server(s) connected")
            else:
                typer.echo(f"  ! {sname}: remote MCP server(s) not connected: {', '.join(mcp_status.not_connected)}")
                for server in mcp_status.not_connected:
                    typer.echo(f"    Fix: sandboxctl mcp-auth {sname} {server}")
            if mcp_status.error is None and mcp_status.unknown_sources:
                typer.echo(
                    f"    ? {sname}: {', '.join(mcp_status.unknown_sources)} unknown "
                    "(could not read); declared servers may be incomplete"
                )
            if mcp_status.error is None and mcp_status.fallback_sources:
                typer.echo(
                    f"    ? {sname}: using {', '.join(mcp_status.fallback_sources)} as a fallback "
                    "(sandbox config unreadable)"
                )

    # Section 3: Running policy state
    if sandbox_names:
        typer.echo("\n--- Policy State ---")
        for sname in sandbox_names:
            result = check_policy_drift(sname, cfg)
            symbol = "✓" if result.passed else "✗"
            typer.echo(f"  {symbol} {sname}: {result.details}")

    # Section 4: Egress diagnostics (#206)
    if sandbox_names:
        from sandboxctl.egress import egress_report

        typer.echo("\n--- Egress Diagnostics ---")
        for sname in sandbox_names:
            findings = egress_report(sname)
            observed = [f.message for f in findings if f.kind == "observed-deny"]
            for finding in findings:
                if finding.kind == "observed-deny":
                    continue
                symbol = "!" if finding.severity == "warning" else "i"
                typer.echo(f"  {symbol} {sname}: {finding.message}")
            if observed:
                typer.echo("  observed (upstream log tail):")
                for line in observed:
                    typer.echo(f"      {line}")

    # Section 4b: Herdr agent summary (#316) — opt-in via --herdr. Advisory
    # like the host-level section: unavailability is reported, never fatal.
    if herdr:
        typer.echo("\n--- Herdr Agents ---")
        # Manifest parity is host-level: it renders even on a fresh machine
        # with no recorded workspaces, so a missing detection manifest is
        # visible before the first cockpit is ever opened (#316 review).
        render_herdr_doctor_lines(herdr_manifests_parity(cfg), typer.echo)
        from sandboxctl.associations import AssociationStoreError
        from sandboxctl.herdr_workspace import sandboxes_with_herdr_workspaces

        if name:
            agent_targets = [name]
        else:
            try:
                agent_targets = sandboxes_with_herdr_workspaces(cfg)
            except AssociationStoreError as exc:
                typer.echo(f"  ✗ {exc}")
                agent_targets = []
        if not agent_targets:
            typer.echo("  i No sandboxes with recorded herdr workspaces (open one with --herdr).")
        else:
            for sname in agent_targets:
                render_herdr_doctor_lines(herdr_agent_summary(cfg, sname), typer.echo)

    # Section 5: --fix mode
    if fix:
        if name:
            from sandboxctl.doctor import fix_inbound_ssh, live_sandbox_names

            # Attribution needs the strict union across every configured
            # gateway and workspace; without it, legacy dotted aliases stay
            # fail-closed.
            live_names = live_sandbox_names(cfg)
            typer.echo("\n--- Fix: Inbound SSH ---")
            if live_names is None:
                typer.echo(
                    "  ! Could not read every configured gateway's sandbox list; legacy dotted "
                    "aliases will not be auto-attributed."
                )
            ssh_fix = fix_inbound_ssh(name, live_names=live_names)
            symbol = "✓" if ssh_fix.success else "✗"
            typer.echo(f"  {symbol} {name}: {ssh_fix.details}")
            typer.echo(
                "  i Stale SSH blocks are not pruned automatically (gateway scope cannot be proven); "
                "remove them manually if needed."
            )
        elif all_sandboxes:
            typer.echo("\n--- Fix: Inbound SSH ---")
            typer.echo(
                "  i Fleet SSH repair is not performed automatically; run "
                "'sandboxctl doctor <name> --fix' per sandbox (tracked in #368)."
            )

        # Remote MCP auth has no automated fix (the OAuth handshake needs a
        # browser); --fix surfaces the exact command instead.
        needing_auth = {sname: st for sname, st in mcp_statuses.items() if st.not_connected}
        if needing_auth:
            typer.echo("\n--- Fix: Remote MCP ---")
            for sname, mcp_status in needing_auth.items():
                for server in mcp_status.not_connected:
                    typer.echo(f"  ! {sname}: no automated fix — run: sandboxctl mcp-auth {sname} {server}")

        typer.echo("\n--- Fix: Credential Injection ---")
        targets = sandbox_names if sandbox_names else []
        if inventory_incomplete:
            typer.echo("  ! Credential/policy fixes skipped: sandbox inventory incomplete.")
        elif not targets:
            typer.echo("  No sandbox targets for --fix.")
        else:
            for sname in targets:
                typer.echo(f"\n  [{sname}]")
                fix_results = fix_sandbox_credentials(sname, cfg)
                for fr in fix_results:
                    symbol = "✓" if fr.success else "✗"
                    typer.echo(f"    {symbol} {fr.name}: {fr.details}")
                typer.echo("    Policy reload:")
                policy_result = fix_policy_drift(sname, cfg)
                symbol = "✓" if policy_result.success else "✗"
                typer.echo(f"    {symbol} {policy_result.name}: {policy_result.details}")

    # Section 6: Profile Readiness
    typer.echo("\n--- Profile Readiness ---")
    readiness = check_profile_readiness(cfg)
    if not readiness:
        typer.echo("  No profiles found.")
    for profile_name, missing in readiness.items():
        if not missing:
            typer.echo(f"  ✓ {profile_name}: ready")
        else:
            typer.echo(f"  ✗ {profile_name}: missing {', '.join(missing)}")

    # Summary
    host_ok = all(r.passed for r in host_results)
    if host_ok:
        typer.echo("\nHost credentials: all checks passed.")
    else:
        failed = [r.name for r in host_results if not r.passed]
        typer.echo(f"\nHost credentials: {len(failed)} check(s) failed.")

    # A failed display-table listing leaves --fix working from the SSH sweep
    # inventory; some sandboxes may be missing, credential/policy writes were
    # skipped, and the run must not report success.
    if inventory_incomplete:
        typer.echo(
            "\nWARNING: could not list sandboxes; --fix results are incomplete "
            "(credential and policy fixes were skipped)."
        )
        raise typer.Exit(1)


@extensions_app.command("install")
def extensions_install(
    name: str = typer.Argument(help="Sandbox name.", callback=_validate_name),
) -> None:
    """Install VS Code extensions into a sandbox from its profile."""
    from sandboxctl import openshell as osh
    from sandboxctl.config import find_vscode_bin
    from sandboxctl.extensions import classify_remote_extensions, install_extensions
    from sandboxctl.health import resolve_ssh_host
    from sandboxctl.profile import load_profile

    cfg = load_config()

    # Load profile (fail if missing)
    try:
        profile = load_profile(name, cfg)
    except FileNotFoundError:
        typer.echo(f"Profile not found: {name}")
        raise typer.Exit(1) from None

    # Find VS Code CLI (fail if missing)
    vscode_bin = find_vscode_bin()
    if vscode_bin is None:
        typer.echo("VS Code CLI not found. Install VS Code or ensure 'code' is in PATH.")
        raise typer.Exit(1)

    # Classify remote extensions
    remote = classify_remote_extensions(profile.extensions)

    if not remote:
        typer.echo("No remote extensions to install.")
        return

    # Resolve the live SSH alias (bare openshell-<name> vs workspace-scoped
    # openshell-<name>.<workspace> across OpenShell versions)
    try:
        ssh_host = resolve_ssh_host(name)
    except osh.SshAliasAmbiguityError as exc:
        typer.echo(f"ERROR: {exc}")
        raise typer.Exit(1) from None
    if ssh_host is None:
        typer.echo(f"Sandbox '{name}' is not reachable over SSH.")
        raise typer.Exit(1)

    # Install extensions
    typer.echo(f"Installing {len(remote)} extension(s) into sandbox '{name}'...")
    report = install_extensions(ssh_host, remote, vscode_bin)

    # Print summary
    installed_count = len(report.installed)
    skipped_count = len(report.skipped_invalid)
    failed_count = len(report.failed)
    typer.echo(f"\nExtensions: {installed_count} installed, {skipped_count} skipped (invalid), {failed_count} failed")

    if report.failed:
        typer.echo("\nFailed extensions:")
        for ext_id, error in report.failed:
            typer.echo(f"  {ext_id}: {error}")
