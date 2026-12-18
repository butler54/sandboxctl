"""First-run onboarding: prerequisites, credentials, and provider setup."""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import date, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from sandboxctl import openshell as osh
from sandboxctl.config import (
    SandboxctlConfig,
    ensure_config_dir,
    find_vscode_bin,
    gitlab_project_key,
    gitlab_server_host,
    gitlab_server_key_collision,
    resolved_custom_providers,
)
from sandboxctl.credentials import (
    CredentialExpiryState,
    credential_expiry_state,
    credentials_meta_corrupt,
    get_credential,
    load_credentials_meta,
    record_credential_expiry,
    store_credential,
)
from sandboxctl.openshell import (
    PROVIDER_IDENTITY_LABEL,
    SandboxError,
    gateway_status,
    provider_create,
    provider_identity_from_adc_profile,
    provider_identity_from_profile,
    provider_profile_import,
    provider_refresh_adc,
    provider_update_credential,
    settings_set,
    verify_provider_identity,
    verify_provider_reuse,
)
from sandboxctl.profile import list_profiles, load_profile
from sandboxctl.provider_adoption import AdoptionRecordError, adoption_context
from sandboxctl.provider_adoption import record as record_adoption
from sandboxctl.provider_profiles import (
    GITHUB_PROFILE,
    GOOGLE_VERTEX_AI_PROFILE,
    custom_provider_profile,
    kebab_provider_id,
    reserved_provider_name_collisions,
)
from sandboxctl.scoped_tokens import (
    GITLAB_PROJECT_TOKEN_ACCESS_LEVEL,
    GITLAB_PROJECT_TOKEN_LIFETIME_DAYS,
    GITLAB_PROJECT_TOKEN_SCOPES,
    GITLAB_ROTATE_WITHIN_DAYS,
    GITLAB_TOKEN_NAME_PREFIX,
    GitLabMintError,
    GitLabTokenManager,
)

if TYPE_CHECKING:
    from sandboxctl.create import ProviderPlan
    from sandboxctl.models import Profile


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
    """Provision scoped GitLab credentials per server (#392).

    Per GitLab server discovered in profiles, guide the operator through the
    three credential roles — read PAT (staged into sandboxes), host-only
    bootstrap PAT (mints/rotates project tokens), and per-project access
    tokens — validating each fail-closed before it is stored. With no
    bootstrap PAT, the manual per-project fallback stores tokens under the
    same keychain slot minted tokens use, so the rest of the pipeline is
    identical.
    """
    typer.echo("\n--- GitLab Credentials ---")

    server_projects = _gitlab_server_projects(config)
    if not server_projects:
        typer.echo("  No GitLab servers found in profiles.")
        return {}

    # ``gitlab.com`` and ``gitlab-com`` collapse onto one keychain service and
    # one staged env var — refuse to provision so one instance's read PAT can
    # never be staged for the other (fail closed instead of crossing
    # credentials between instances).
    collision = gitlab_server_key_collision(server_projects)
    if collision is not None:
        first, second, shared, kind = collision
        typer.echo(
            f"  GitLab servers {first!r} and {second!r} both map to the same {kind} {shared!r} "
            "— refusing to provision GitLab credentials to avoid crossing "
            "credentials between instances. Use distinct, non-colliding hostnames.",
            err=True,
        )
        return {}

    account = os.environ.get("USER", "sandboxctl")
    tokens: dict[str, str | None] = {}

    for server in sorted(server_projects):
        typer.echo(f"\n  [{server}]")

        read_token = _setup_gitlab_read_pat(config, server, account)
        tokens[server] = read_token

        bootstrap_token = _setup_gitlab_bootstrap_pat(config, server, account)

        _ensure_gitlab_project_tokens(
            config,
            server,
            server_projects[server],
            account=account,
            read_token=read_token,
            bootstrap_token=bootstrap_token,
        )

    return tokens


def _gitlab_server_projects(config: SandboxctlConfig) -> dict[str, list[str]]:
    """Map each GitLab server named in profiles to its ``[repos]`` projects.

    Mirrors doctor's ``GitLabPATCheck`` discovery contract: a server is any
    ``credentials.gitlab_servers`` entry plus any ``[repos]`` key containing
    "gitlab", and its projects are looked up directly under the server's
    own ``[repos]`` key — a server like ``git.corp`` declared via
    ``credentials.gitlab_servers`` must discover its projects even though
    its name does not contain "gitlab".
    """
    servers: dict[str, set[str]] = {}
    for profile_name in list_profiles(config):
        try:
            prof = load_profile(profile_name, config)
        except Exception:  # noqa: BLE001, S112
            continue
        declared = set(prof.credentials.gitlab_servers)
        for repos_key in prof.repos:
            if "gitlab" in repos_key.lower():
                declared.add(repos_key)
        for server in declared:
            servers.setdefault(server, set()).update(prof.repos.get(server, []))
    return {server: sorted(projects) for server, projects in servers.items()}


def _gitlab_pat_recipe(server: str, scopes: list[str], *, purpose: str) -> None:
    """Print the exact creation recipe for a GitLab personal access token."""
    # Normalize to a bare host: URL-form server references would otherwise
    # produce malformed recipe URLs (https://https://gitlab.example.com/...).
    host = gitlab_server_host(server)
    typer.echo(f"  Recipe: create a personal access token at https://{host}/-/user_settings/personal_access_tokens")
    typer.echo(f"    (older GitLab: https://{host}/-/profile/personal_access_tokens)")
    typer.echo(f"    with scopes: {', '.join(scopes)}")
    typer.echo(f"    Purpose: {purpose}")


def _prompt_expiry(config: SandboxctlConfig, service: str) -> None:
    """Prompt for the token's expiry date (as shown in GitLab) and record it.

    GitLab PATs get their expiry chosen at creation time, so the operator
    enters the actual date — not a lifetime counted from today, which would
    drift past the token's real expiry. Unparseable input re-prompts; a
    past date is recorded with a warning (doctor will report it as expired
    and setup will rotate the token), since the operator may be transcribing
    an existing token whose expiry has genuinely passed.
    """
    default = (date.today() + timedelta(days=GITLAB_PROJECT_TOKEN_LIFETIME_DAYS)).isoformat()
    while True:
        raw = typer.prompt(
            f"  Expiry date of the token as shown in GitLab (YYYY-MM-DD, Enter = {default})",
            default=default,
        )
        try:
            expires_at = date.fromisoformat(raw)
            break
        except ValueError:
            typer.echo(f"  '{raw}' is not a valid date — please use the YYYY-MM-DD format.")
    if expires_at < date.today():
        typer.echo(
            f"  Warning: {expires_at.isoformat()} is in the past — recorded anyway; "
            "doctor will report the credential as expired and setup will rotate it."
        )
    if record_credential_expiry(config.config_dir, service, expires_at):
        typer.echo(f"  Expiry recorded: {expires_at.isoformat()}")
    else:
        typer.echo("  Warning: could not record the expiry metadata — rotation warnings may be inaccurate.")


def _setup_gitlab_read_pat(config: SandboxctlConfig, server: str, account: str) -> str | None:
    """Guide provisioning of a server's read PAT; validate fail-closed."""
    from sandboxctl.http_utils import validate_gitlab_read_pat

    service = config.keychain_gitlab_read(server)
    token = get_credential(service, account)
    if token:
        status = validate_gitlab_read_pat(server, token)
        if status.ok:
            note = f"  Read PAT: stored token valid (authenticated as {status.login})"
            if status.message:
                note += f" — {status.message}"
            typer.echo(note)
            return token
        typer.echo(f"  Read PAT: stored token is invalid ({status.message})")

    _gitlab_pat_recipe(
        server,
        ["read_api", "read_repository"],
        purpose="read access and your identity everywhere; staged into sandboxes as GITLAB_TOKEN",
    )
    typer.echo(
        "  Note: where the instance exposes token introspection, validation rejects "
        "tokens carrying any scope beyond the read set (read_api, read_repository, "
        "read_user, read_registry, read_runner) — including write scopes (api, "
        "write_api, write_repository, write_registry) and admin-capable scopes "
        "(sudo, admin_mode); create the PAT with only the read_api/read_repository "
        "scopes, never an account-wide or admin-capable token."
    )
    token = typer.prompt("  Paste read PAT (or Enter to skip)", hide_input=True, default="")
    if not token:
        typer.echo("  Read PAT: skipped.")
        return None
    status = validate_gitlab_read_pat(server, token)
    if not status.ok:
        typer.echo(f"  Read PAT validation failed — not stored: {status.message}")
        return None
    store_credential(service, account, token)
    stored_note = f"  Read PAT: validated and stored (authenticated as {status.login})"
    if status.message:
        stored_note += f" — {status.message}"
    typer.echo(stored_note)
    _prompt_expiry(config, service)
    return token


def _setup_gitlab_bootstrap_pat(config: SandboxctlConfig, server: str, account: str) -> str | None:
    """Guide provisioning of a server's host-only bootstrap PAT.

    The bootstrap PAT (api scope) stays on the host and is never staged into
    any sandbox; it mints and rotates per-project access tokens. Skipping is
    allowed — the per-project manual fallback keeps the pipeline identical.
    """
    from sandboxctl.http_utils import validate_gitlab_bootstrap_pat

    service = config.keychain_gitlab_bootstrap(server)
    token = get_credential(service, account)
    if token:
        status = validate_gitlab_bootstrap_pat(server, token)
        if status.ok:
            typer.echo(f"  Bootstrap PAT: stored token valid (authenticated as {status.login})")
            return token
        typer.echo(f"  Bootstrap PAT: stored token is invalid ({status.message})")

    _gitlab_pat_recipe(
        server,
        ["api"],
        purpose="mints and rotates per-project access tokens — stays on the host, NEVER enters a sandbox",
    )
    typer.echo("  WARNING: the bootstrap PAT never enters a sandbox; it lives in the host keychain only.")
    token = typer.prompt(
        "  Paste bootstrap PAT (or Enter to skip → manual mode for project tokens)",
        hide_input=True,
        default="",
    )
    if not token:
        typer.echo("  Bootstrap PAT: skipped — project tokens will be created manually (fallback instructions below).")
        return None
    status = validate_gitlab_bootstrap_pat(server, token)
    if not status.ok:
        typer.echo(f"  Bootstrap PAT validation failed — not stored: {status.message}")
        typer.echo("  Continuing in manual mode for project tokens.")
        return None
    store_credential(service, account, token)
    typer.echo("  Bootstrap PAT: validated and stored (host-only).")
    _prompt_expiry(config, service)
    return token


def _ensure_gitlab_project_tokens(
    config: SandboxctlConfig,
    server: str,
    projects: list[str],
    *,
    account: str,
    read_token: str | None,
    bootstrap_token: str | None,
) -> None:
    """Mint/rotate (or manually collect) a project token for each project."""
    manager = GitLabTokenManager(server=server, token=read_token or "", bootstrap_token=bootstrap_token or "")
    meta = load_credentials_meta(config.config_dir)
    # A corrupt metadata file must not silently read as "no expiry recorded"
    # (which never rotates): fail closed — treat recorded expiries as INVALID
    # so stored tokens are rotated and their expiry re-recorded (repairing
    # the file), and tell the operator why.
    meta_corrupt = credentials_meta_corrupt(config.config_dir)
    if meta_corrupt:
        typer.echo(
            "  Warning: credentials-meta.json is present but unreadable — recorded "
            "project-token expiries cannot be trusted; stored tokens will be rotated "
            "to re-record them."
        )

    for project in projects:
        service = config.keychain_gitlab_project(server, project)
        stored = get_credential(service, account)
        needs_rotation = stored is None
        if stored:
            status = manager.validate_project_token(project, stored)
            if meta_corrupt:
                state, days_left = CredentialExpiryState.INVALID, 0
            else:
                state, days_left = credential_expiry_state(meta.get(service), warn_days=GITLAB_ROTATE_WITHIN_DAYS)
            if not status.ok:
                typer.echo(f"  {project}: stored project token is invalid — rotating.")
                needs_rotation = True
            elif state == CredentialExpiryState.EXPIRED:
                typer.echo(f"  {project}: stored project token expired — rotating.")
                needs_rotation = True
            elif state == CredentialExpiryState.EXPIRING:
                typer.echo(f"  {project}: project token expires in {days_left} day(s) — rotating.")
                needs_rotation = True
            elif state == CredentialExpiryState.INVALID:
                typer.echo(f"  {project}: recorded expiry is unreadable — rotating to re-record it.")
                needs_rotation = True
            else:
                note = f"  {project}: project token valid."
                if status.message:
                    # Degraded bot-identity verification — surface it.
                    note += f" — {status.message}"
                typer.echo(note)
        if not needs_rotation:
            continue

        if bootstrap_token:
            # Deviation from the issue's ``sandboxctl-{profile}-{project}``
            # naming: tokens are minted per server/project across all
            # profiles, so the profile segment is omitted; the sandboxctl-
            # prefix still scopes cleanup to tokens this tooling owns.
            name = f"{GITLAB_TOKEN_NAME_PREFIX}{gitlab_project_key(project)}"
            try:
                minted = manager.mint_project_token(project, name=name)
            except GitLabMintError as exc:
                typer.echo(f"  {project}: {exc}")
                _gitlab_manual_project_recipe(server, project)
                _store_manual_project_token(config, server, project, account=account, manager=manager)
                continue
            # Store the new token (and its expiry) BEFORE revoking stale
            # ones: a store failure must never leave the project without a
            # working push credential.
            store_credential(service, account, minted["token"])
            minted_expiry = minted.get("expires_at")
            if minted_expiry:
                if record_credential_expiry(config.config_dir, service, minted_expiry):
                    typer.echo(
                        f"  {project}: minted project token (Developer role, api scope, expires {minted_expiry})"
                    )
                else:
                    typer.echo(
                        f"  {project}: minted project token (Developer role, api scope, expires {minted_expiry}); "
                        "warning: could not record the expiry metadata"
                    )
            else:
                typer.echo(f"  {project}: minted project token (Developer role, api scope)")
            manager.cleanup_owned_tokens(project, keep_token_id=minted["id"])
        else:
            _gitlab_manual_project_recipe(server, project)
            _store_manual_project_token(config, server, project, account=account, manager=manager)


def _gitlab_manual_project_recipe(server: str, project: str) -> None:
    """Print the manual fallback recipe for one project access token."""
    host = gitlab_server_host(server)
    typer.echo(
        f"  Manual fallback for {project}: create a project access token at "
        f"https://{host}/{project}/-/settings/access_tokens"
    )
    typer.echo(
        f"    with role: Developer (access level {GITLAB_PROJECT_TOKEN_ACCESS_LEVEL}), "
        f"scopes: {', '.join(GITLAB_PROJECT_TOKEN_SCOPES)}, and an expiry you choose (90 days recommended)."
    )


def _store_manual_project_token(
    config: SandboxctlConfig,
    server: str,
    project: str,
    *,
    account: str,
    manager: GitLabTokenManager,
) -> None:
    """Prompt for and store a manually created project token (same slot as minted)."""
    token = typer.prompt(f"  Paste project access token for {project} (or Enter to skip)", hide_input=True, default="")
    if not token:
        typer.echo(f"  {project}: project token skipped — 'sandboxctl doctor' will flag it until stored.")
        return
    status = manager.validate_project_token(project, token)
    if not status.ok:
        typer.echo(f"  {project}: token validation failed — not stored: {status.message}")
        return
    service = config.keychain_gitlab_project(server, project)
    store_credential(service, account, token)
    _prompt_expiry(config, service)
    stored_msg = f"  {project}: project token validated and stored."
    if status.message:
        stored_msg += f" — {status.message}"
    typer.echo(stored_msg)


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
    # #357: setup adopts pre-label providers whose live identity matches
    # instead of demanding their deletion, and never deletes a provider a
    # running sandbox pins. A verified (labelled or adopted) provider is
    # reused in place — the current credential is pushed under the unchanged
    # reference and provider_create is skipped — mirroring the create path.
    adoption = adoption_context(config, None)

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
        reused = verify_provider_reuse("vertex-claude", vertex_identity, adoption=adoption)
        yaml_path = _write_vertex_provider_yaml(config.config_dir)
        provider_profile_import(yaml_path, "google-vertex-ai")
        if reused:
            # Verified reuse: rotate the ADC refresh material in place instead
            # of delete/recreate (the gateway would refuse the delete anyway
            # while a sandbox pins the provider).
            if len(vertex_identity.credential_keys) != 1:
                raise SandboxError(
                    "provider 'vertex-claude' is pinned and its ADC credential reference could "
                    "not be determined, so the current gcloud refresh material cannot be rotated"
                )
            provider_refresh_adc("vertex-claude", vertex_identity.credential_keys[0])
        else:
            provider_create(
                "vertex-claude",
                "google-vertex-ai",
                from_gcloud_adc=True,
                identity=vertex_identity,
                adoption=adoption,
            )
        typer.echo(f"  vertex-claude: configured (project: {config.providers.vertex_project_id})")
        typer.echo("  google-vertex-ai: provider profile installed")

    if github_token:
        github_identity = provider_identity_from_profile("github", ("GITHUB_TOKEN",), GITHUB_PROFILE)
        reused = verify_provider_reuse("github", github_identity, adoption=adoption)
        yaml_path = _write_github_provider_yaml(config.config_dir)
        provider_profile_import(yaml_path, "github")
        if reused:
            # Verified reuse: push the current token under the unchanged
            # reference; never delete/recreate the provider.
            provider_update_credential("github", f"GITHUB_TOKEN={github_token}")
        else:
            provider_create(
                "github", "github", f"GITHUB_TOKEN={github_token}", identity=github_identity, adoption=adoption
            )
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
            reused = verify_provider_reuse(gateway_id, custom_identity, adoption=adoption)
            yaml_path = _write_custom_provider_yaml(config.config_dir, gateway_id, content)
            provider_profile_import(yaml_path, gateway_id)
            if reused:
                provider_update_credential(gateway_id, f"{provider.api_key_env}={credential}")
            else:
                provider_create(
                    gateway_id,
                    gateway_id,
                    f"{provider.api_key_env}={credential}",
                    identity=custom_identity,
                    adoption=adoption,
                )
            typer.echo(f"  {provider_id}: configured (provider: {gateway_id})")


def _adoption_candidate_plans(config: SandboxctlConfig) -> list[ProviderPlan]:
    """Provider plans (and profile errors) whose identities adoption verifies.

    The canonical plan (no profile/agent context) plus every profile's plan —
    agent-scoped names (pi's versioned ids) name distinct gateway providers,
    so each spelling must be adopted on its own. Duplicated names (the same
    provider planned by several profiles) are collapsed to the first plan.

    Returns ``(plans, errors)``: a profile that cannot be loaded or planned is
    reported instead of silently shrinking the adoption scope — an operator
    must not see "Adoption complete" while a broken profile's providers were
    never checked.
    """
    from sandboxctl.create import plan_providers

    candidates: list[ProviderPlan] = []
    errors: list[str] = []
    seen: set[str] = set()
    profile_names = ["(canonical)", *list_profiles(config)]
    for index, profile_name in enumerate(profile_names):
        profile: Profile | None = None
        if index > 0:
            try:
                profile = load_profile(profile_name, config)
            except Exception as exc:  # noqa: BLE001 — reported, not raised
                errors.append(f"profile '{profile_name}' could not be loaded ({exc})")
                continue
        try:
            plans = plan_providers(config, profile=profile)
        except Exception as exc:  # noqa: BLE001 — reported, not raised
            errors.append(f"provider plan for '{profile_name}' could not be built ({exc})")
            continue
        for plan in plans:
            if plan.skip_message or plan.name in seen:
                continue
            seen.add(plan.name)
            candidates.append(plan)
    return candidates, errors


def run_provider_adoption(config: SandboxctlConfig, gateway_key: str | None = None) -> int:
    """Adopt existing gateway providers non-destructively (#357).

    Verifies every configured provider identity against the live gateway and
    records a trusted identity for providers that predate the versioned
    label scheme, so their reconciliation reuses them instead of demanding a
    deletion the gateway refuses while sandboxes pin the provider. Nothing is
    ever deleted: providers that cannot be verified are reported with the
    mismatch reasons for the operator to fix.

    Returns the failure count: providers that still mismatch plus profiles
    whose plan could not be built (a broken profile must not read as a
    complete adoption).
    """
    from sandboxctl.create import _provider_plan_identity

    gateway: str | None = None
    if gateway_key:
        from sandboxctl.gateways import resolve_openshell_name

        gateway = resolve_openshell_name(config, gateway_key)

    typer.echo("=" * 40)
    typer.echo("sandboxctl setup --adopt-providers")
    typer.echo("=" * 40)
    typer.echo(
        "Verifying configured providers against the live gateway and recording\n"
        "trusted identities for pre-2.x providers. Nothing is deleted or replaced."
    )

    plans, plan_errors = _adoption_candidate_plans(config)
    if not plans and not plan_errors:
        typer.echo("\nNo provider identities are configured; nothing to adopt.")
        return 0

    # Broken profiles shrink the adoption scope: report them as failures so
    # the summary never claims a complete adoption that did not happen.
    failures = len(plan_errors)
    for error in plan_errors:
        typer.echo(f"  {error}")

    adoption = adoption_context(config, gateway)
    for plan in plans:
        identity = _provider_plan_identity(plan)
        if identity is None:
            typer.echo(f"  {plan.name}: no verifiable identity is planned for this provider, skipped")
            continue
        try:
            existing = osh.provider_read(plan.name, gateway=gateway)
        except osh.SandboxError as exc:
            typer.echo(f"  {plan.name}: could not be read from the gateway ({exc}); NOT modified")
            failures += 1
            continue
        if existing is None:
            typer.echo(f"  {plan.name}: not present on the gateway (it will be created on the next create)")
            continue
        labels = existing.get("labels")
        recorded = labels.get(PROVIDER_IDENTITY_LABEL) if isinstance(labels, dict) else None
        if isinstance(recorded, str) and recorded == identity.digest():
            typer.echo(f"  {plan.name}: already trusted (identity label matches)")
            continue
        try:
            # Live verification (type/credential/config references plus the
            # gateway's live provider profile endpoints) records the trusted
            # identity on success; it never deletes or replaces anything.
            verified, problems = verify_provider_identity(plan.name, identity, gateway=gateway, adoption=adoption)
        except AdoptionRecordError:
            # Damaged local trust state is not a provider mismatch: surface
            # it at the command boundary with its fix guidance.
            raise
        except osh.SandboxError as exc:
            typer.echo(f"  {plan.name}: could not be verified against the live gateway ({exc}); NOT modified")
            failures += 1
            continue
        if not verified:
            typer.echo(f"  {plan.name}: MISMATCH — left untouched, nothing was deleted:")
            for problem in problems:
                typer.echo(f"    - {problem}")
            typer.echo(
                "    Correct the provider configuration (or remove the sandboxes pinning it), "
                "then re-run 'sandboxctl setup --adopt-providers'."
            )
            failures += 1
            continue
        try:
            attached = osh.provider_attached_sandboxes(plan.name, gateway=gateway)
        except osh.SandboxError:
            attached = []
        try:
            # Re-record with the pinning sandboxes as evidence (the record
            # written during verification carries the digest already).
            record_adoption(config, gateway, plan.name, identity.digest(), attached_sandboxes=attached)
        except AdoptionRecordError as exc:
            typer.echo(f"  {plan.name}: verified, but the adoption record could not be written ({exc})")
            failures += 1
            continue
        if attached:
            typer.echo(
                f"  {plan.name}: adopted — live identity verified and recorded as trusted "
                f"(pinned by: {', '.join(attached)})"
            )
        else:
            typer.echo(f"  {plan.name}: adopted — live identity verified and recorded as trusted")

    typer.echo("\n" + "=" * 40)
    if failures:
        typer.echo(f"{failures} provider(s)/profile(s) could not be adopted; nothing was deleted or replaced.")
        typer.echo("Fix the reported problems, then re-run 'sandboxctl setup --adopt-providers'.")
    else:
        typer.echo("Adoption complete; nothing was deleted or replaced.")
    typer.echo("=" * 40)
    return failures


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
