"""First-run onboarding: prerequisites, credentials, and provider setup."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import typer

from sandboxctl.config import SandboxctlConfig, ensure_config_dir, find_vscode_bin, resolved_custom_providers
from sandboxctl.credentials import get_credential, store_credential
from sandboxctl.openshell import (
    gateway_status,
    provider_create,
    provider_delete,
    provider_identity_from_adc_profile,
    provider_identity_from_profile,
    provider_profile_import,
    settings_set,
    verify_provider_reuse,
)
from sandboxctl.profile import list_profiles, load_profile
from sandboxctl.provider_profiles import (
    GITHUB_PROFILE,
    GOOGLE_VERTEX_AI_PROFILE,
    custom_provider_profile,
    kebab_provider_id,
    reserved_provider_name_collisions,
)


def _check_prerequisites() -> None:
    typer.echo("\n--- Prerequisites ---")

    openshell_ok = False
    openshell_bin = shutil.which("openshell")
    if openshell_bin:
        result = subprocess.run(
            ["openshell", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        version = result.stdout.strip() or result.stderr.strip() or "installed"
        typer.echo(f"  openshell: {version}")
        openshell_ok = True
    else:
        typer.echo("  openshell: NOT FOUND")
        typer.echo("  Install: curl -fsSL https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | bash")

    podman_ok = False
    podman_bin = shutil.which("podman")
    if podman_bin:
        result = subprocess.run(
            ["podman", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        typer.echo(f"  podman: {result.stdout.strip()}")
        podman_ok = True
    else:
        typer.echo("  podman: NOT FOUND")
        typer.echo("  Install podman before continuing.")

    try:
        gw = gateway_status()
        status = gw.get("status", "Unknown")
        typer.echo(f"  gateway: {status}")
        if status != "Connected":
            typer.echo("  WARNING: Gateway is not connected. Some features may not work.")
    except Exception:
        typer.echo("  gateway: could not reach (openshell may not be running)")

    if not openshell_ok or not podman_ok:
        typer.echo("\nMissing required tools. Install them and re-run setup.")
        raise typer.Exit(1)


def _install_profiles(config: SandboxctlConfig) -> None:
    typer.echo("\n--- Bundled Profiles ---")

    try:
        from sandboxctl.bundled_profiles import PROFILES
    except ImportError:
        typer.echo("  No bundled profiles available.")
        return

    for name, content in PROFILES.items():
        dest = config.profiles_dir / f"{name}.toml"
        if dest.exists():
            typer.echo(f"  Exists: {name}")
        else:
            dest.write_text(content)
            typer.echo(f"  Installed: {name}")


def _install_shell_completion() -> None:
    typer.echo("\n--- Shell Completion ---")

    shell = os.environ.get("SHELL", "")
    if not shell:
        typer.echo("  Skipped: could not detect shell")
        return

    shell_name = Path(shell).name
    try:
        result = subprocess.run(
            ["sandboxctl", "--install-completion", shell_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if result.returncode == 0:
            typer.echo(f"  Installed: {shell_name} completion")
        else:
            typer.echo(f"  Skipped: {shell_name} ({result.stderr.strip() or 'already installed or unsupported'})")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        typer.echo("  Skipped: sandboxctl not found on PATH (install completion manually with --install-completion)")


def _install_bundled_skills() -> None:
    typer.echo("\n--- Bundled Skills ---")

    skills_dir = Path.home() / ".claude" / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)

    bundled_root = Path(__file__).parent / "bundled_skills"
    if not bundled_root.is_dir():
        typer.echo("  No bundled skills available.")
        return

    for skill_src in sorted(bundled_root.iterdir()):
        if not skill_src.is_dir() or not (skill_src / "SKILL.md").exists():
            continue
        dest = skills_dir / skill_src.name
        if dest.exists():
            typer.echo(f"  Exists: {skill_src.name}")
        else:
            shutil.copytree(skill_src, dest)
            typer.echo(f"  Installed: {skill_src.name}")


def _setup_cli_tools() -> None:
    typer.echo("\n--- CLI Tools ---")

    vscode_bin = find_vscode_bin()
    if vscode_bin:
        typer.echo(f"  VS Code: {vscode_bin}")
    else:
        typer.echo("  VS Code: not found (optional)")

    bin_dir = Path.home() / "bin"
    if bin_dir.is_dir():
        stale_scripts = ["sandbox-create", "sandbox-open"]
        for script in stale_scripts:
            link = bin_dir / script
            if link.is_symlink() and not link.resolve().exists():
                link.unlink()
                typer.echo(f"  Removed stale symlink: ~/bin/{script}")


def _setup_ssh_key(config: SandboxctlConfig) -> None:
    typer.echo("\n--- SSH Key ---")

    if config.ssh_key.exists():
        typer.echo(f"  Key exists: {config.ssh_key}")
        return

    config.ssh_key.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-f", str(config.ssh_key), "-N", "", "-C", "openshell-sandbox"],
        check=True,
        capture_output=True,
    )
    typer.echo(f"  Generated: {config.ssh_key}")

    pub_key = config.ssh_key.with_suffix(".pub")
    if pub_key.exists():
        typer.echo(f"  Public key:\n    {pub_key.read_text().strip()}")
    typer.echo("  Add as signing key: https://github.com/settings/ssh/new")


def _validate_github_token(token: str) -> str | None:
    """Validate a GitHub PAT and return the login, or None if invalid."""
    from sandboxctl.http_utils import validate_github_token

    return validate_github_token(token)


def _setup_github_pat(config: SandboxctlConfig) -> str | None:
    typer.echo("\n--- GitHub PAT ---")

    account = os.environ.get("USER", "sandboxctl")
    token = get_credential(config.keychain_github, account)

    if token:
        login = _validate_github_token(token)
        if login:
            typer.echo(f"  Authenticated as: {login}")
            return token
        typer.echo("  Stored token is invalid or expired.")

    token = typer.prompt("  Paste GitHub PAT", hide_input=True, default="")
    if not token:
        typer.echo("  Skipped.")
        return None

    login = _validate_github_token(token)
    if login:
        store_credential(config.keychain_github, account, token)
        typer.echo(f"  Authenticated as: {login}")
        return token

    typer.echo("  Token validation failed. Not stored.")
    return None


def _setup_gitlab_pats(config: SandboxctlConfig) -> dict[str, str | None]:
    typer.echo("\n--- GitLab PATs ---")

    gitlab_urls: set[str] = set()
    profiles = list_profiles(config)
    for profile_name in profiles:
        try:
            prof = load_profile(profile_name, config)
            for server in prof.repos:
                if "gitlab" in server.lower():
                    gitlab_urls.add(server)
        except Exception:  # noqa: BLE001, S112
            continue

    if not gitlab_urls:
        typer.echo("  No GitLab servers found in profiles.")
        account = os.environ.get("USER", "sandboxctl")
        token = get_credential(config.keychain_gitlab, account)
        if token:
            typer.echo(f"  Existing token found for {config.keychain_gitlab}")
            return {"gitlab": token}
        token = typer.prompt("  Paste GitLab PAT (or Enter to skip)", hide_input=True, default="")
        if token:
            store_credential(config.keychain_gitlab, account, token)
            typer.echo("  Token stored.")
            return {"gitlab": token}
        typer.echo("  Skipped.")
        return {}

    tokens: dict[str, str | None] = {}
    account = os.environ.get("USER", "sandboxctl")

    for server in sorted(gitlab_urls):
        service = f"sandboxctl-gitlab-{server}"
        typer.echo(f"\n  [{server}]")

        token = get_credential(service, account)
        if token:
            from sandboxctl.http_utils import validate_gitlab_token

            if validate_gitlab_token(server, token):
                typer.echo("  Authenticated (stored token valid)")
                tokens[server] = token
                continue
            else:
                typer.echo("  Stored token is invalid or expired.")

        token = typer.prompt(f"  Paste PAT for {server} (or Enter to skip)", hide_input=True, default="")
        if not token:
            typer.echo("  Skipped.")
            tokens[server] = None
            continue

        from sandboxctl.http_utils import validate_gitlab_token

        if validate_gitlab_token(server, token):
            store_credential(service, account, token)
            typer.echo("  Token validated and stored.")
            tokens[server] = token
        else:
            typer.echo("  Token validation failed. Not stored.")
            tokens[server] = None

    return tokens


def _write_vertex_provider_yaml(config_dir: Path) -> Path:
    """Write the OpenShell 0.1 Google Vertex provider profile."""
    providers_dir = config_dir / "providers"
    providers_dir.mkdir(parents=True, exist_ok=True)

    yaml_path = providers_dir / "google-vertex-ai.yaml"
    yaml_path.write_text(GOOGLE_VERTEX_AI_PROFILE)
    return yaml_path


def _write_github_provider_yaml(config_dir: Path) -> Path:
    """Write the OpenShell 0.1 GitHub provider profile."""
    providers_dir = config_dir / "providers"
    providers_dir.mkdir(parents=True, exist_ok=True)

    yaml_path = providers_dir / "github.yaml"
    yaml_path.write_text(GITHUB_PROFILE)
    return yaml_path


def _write_custom_provider_yaml(config_dir: Path, provider_id: str, content: str) -> Path:
    """Write a sandboxctl-managed OpenShell custom provider profile."""
    providers_dir = config_dir / "providers"
    providers_dir.mkdir(parents=True, exist_ok=True)

    yaml_path = providers_dir / f"{provider_id}.yaml"
    yaml_path.write_text(content)
    return yaml_path


def _reserved_setup_provider_ids(config: SandboxctlConfig) -> set[str]:
    """Configured provider ids whose canonical setup registration is reserved.

    Setup has no profile/agent context, so it registers each custom provider
    under the canonical (OpenCode) gateway id. A reserved canonical id would
    overwrite a built-in provider/profile before any profile can be evaluated.
    Skip it here instead of aborting the whole first-run setup: pi's
    agent-scoped name never collides, and create rejects the provider if an
    OpenCode profile actually enables it.
    """
    custom_providers = resolved_custom_providers(config.opencode)
    gateway_names = {provider_id: kebab_provider_id(provider_id) for provider_id in custom_providers}
    return {provider_id for provider_id, _gateway_name in reserved_provider_name_collisions(gateway_names)}


def _setup_providers(config: SandboxctlConfig, github_token: str | None) -> None:
    typer.echo("\n--- Providers ---")

    reserved_custom_ids = _reserved_setup_provider_ids(config)

    settings_set("providers_v2_enabled", "true")
    typer.echo("  providers_v2_enabled: true")

    if config.providers.vertex_project_id:
        # "google-vertex-ai" is the real provider profile id — "vertex-claude" (the provider
        # *name*) is not a valid --type and made this call fail silently every time. Project
        # ID is exported directly into each sandbox's .bashrc (see create.py post_launch_setup)
        # rather than smuggled in here as a provider credential.
        # Use the same ADC credential derivation as create: the registered
        # reference is the profile's gcloud_adc_token variable
        # (GOOGLE_VERTEX_AI_TOKEN), not the service-account token key. A
        # pinned provider created here must be verifiable by create.
        vertex_identity = provider_identity_from_adc_profile("google-vertex-ai", GOOGLE_VERTEX_AI_PROFILE)
        verify_provider_reuse("vertex-claude", vertex_identity)
        yaml_path = _write_vertex_provider_yaml(config.config_dir)
        provider_profile_import(yaml_path, "google-vertex-ai")
        provider_create("vertex-claude", "google-vertex-ai", from_gcloud_adc=True, identity=vertex_identity)
        typer.echo(f"  vertex-claude: configured (project: {config.providers.vertex_project_id})")
        typer.echo("  google-vertex-ai: provider profile installed")

    if github_token:
        github_identity = provider_identity_from_profile("github", ("GITHUB_TOKEN",), GITHUB_PROFILE)
        verify_provider_reuse("github", github_identity)
        yaml_path = _write_github_provider_yaml(config.config_dir)
        provider_profile_import(yaml_path, "github")
        provider_delete("github")
        provider_create("github", "github", f"GITHUB_TOKEN={github_token}", identity=github_identity)
        typer.echo("  github: configured")

    # Custom OpenAI-compatible providers (#178, #205): register each resolved
    # provider like the managed github profile above.
    custom_providers = resolved_custom_providers(config.opencode)
    if custom_providers:
        account = os.environ.get("USER", "sandboxctl")
        for provider_id, provider in custom_providers.items():
            if provider_id in reserved_custom_ids:
                typer.echo(
                    f"  {provider_id}: reserved for a built-in gateway provider/profile; not "
                    "registered by setup. pi's agent-scoped id is unaffected; an OpenCode profile "
                    "that enables this id will be rejected."
                )
                continue
            credential = get_credential(provider.keychain_service, account)
            if not credential:
                typer.echo(f"  {provider_id}: no keychain entry ({provider.keychain_service}), skipped")
                continue
            # Setup registers the canonical (OpenCode) identity. Use the same
            # kebab-case rewrite as create so an id such as ``my_llm`` does not
            # produce an OpenShell-rejected profile id.
            gateway_id = kebab_provider_id(provider_id)
            content = custom_provider_profile(
                gateway_id, provider.display_name, provider.base_url, provider.api_key_env
            )
            custom_identity = provider_identity_from_profile(gateway_id, (provider.api_key_env,), content)
            verify_provider_reuse(gateway_id, custom_identity)
            yaml_path = _write_custom_provider_yaml(config.config_dir, gateway_id, content)
            provider_profile_import(yaml_path, gateway_id)
            provider_delete(gateway_id)
            provider_create(
                gateway_id,
                gateway_id,
                f"{provider.api_key_env}={credential}",
                identity=custom_identity,
            )
            typer.echo(f"  {provider_id}: configured (provider: {gateway_id})")


def _setup_mlflow(config: SandboxctlConfig) -> None:
    """Optional/prompted MLflow tracking server setup (MLFLOW-04)."""
    from sandboxctl import mlflow_cmd

    typer.echo("\n--- MLflow Tracking ---")

    # External mode is unmanaged — nothing to set up
    if not config.mlflow.managed:
        typer.echo("  External mode (unmanaged) — skip setup")
        return

    # Prompt user whether to set up MLflow
    setup_mlflow = typer.confirm("  Setup MLflow tracking server?", default=False)
    if not setup_mlflow:
        typer.echo("  Skipped")
        return

    # Check if already running
    if mlflow_cmd.is_mlflow_running():
        typer.echo(f"  MLflow already running: {config.mlflow.tracking_uri}")
        return

    # Start container
    try:
        mlflow_cmd.start_mlflow_container(config.mlflow.data_dir, config.mlflow.port)
        typer.echo(f"  MLflow started: {config.mlflow.tracking_uri}")
    except RuntimeError as e:
        typer.echo(f"  Failed to start MLflow: {e}", err=True)
        typer.echo("  You can start it later with: sandboxctl mlflow start")


def run_setup(config: SandboxctlConfig) -> None:
    """Orchestrate first-run onboarding."""
    typer.echo("=" * 40)
    typer.echo("sandboxctl setup")
    typer.echo("=" * 40)

    ensure_config_dir(config)

    _check_prerequisites()
    _install_profiles(config)
    _install_bundled_skills()
    _install_shell_completion()
    _setup_cli_tools()
    _setup_ssh_key(config)
    github_token = _setup_github_pat(config)
    _setup_gitlab_pats(config)
    _setup_providers(config, github_token)
    _setup_mlflow(config)

    typer.echo("\n" + "=" * 40)
    typer.echo("Setup complete.")
    typer.echo("=" * 40)
    typer.echo("\nNext steps:")
    typer.echo("  sandboxctl list          # view profiles")
    typer.echo("  sandboxctl create -p X   # create a sandbox")
