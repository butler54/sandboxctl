"""First-run onboarding: prerequisites, credentials, and provider setup."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig, ensure_config_dir, find_vscode_bin, resolved_custom_providers
from sandboxctl.credentials import (
    credential_account,
    get_credential,
    load_credential_expiry,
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
    GitHubTokenManager,
    TokenUnreachableError,
    TokenValidationError,
    collect_github_repos,
    validate_legacy_token,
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


# Where GitHub fine-grained PATs are created (#391).
GITHUB_PAT_SETTINGS_URL = "https://github.com/settings/personal-access-tokens/new"


def _print_read_pat_recipe() -> None:
    """Print the exact creation recipe for the Read PAT (#391)."""
    typer.echo(
        "\n  Create the Read PAT (the ambient GitHub credential) at:\n"
        f"    {GITHUB_PAT_SETTINGS_URL}\n"
        "  - Repository access: All repositories\n"
        "  - Permissions:\n"
        "      Contents: Read\n"
        "      Issues: Read and write\n"
        "      Pull requests: Read and write\n"
        "      Metadata: Read\n"
        "  - Recommended expiry: 90 days\n"
        "  Fine-grained PATs structurally cannot create repositories or touch\n"
        "  account settings."
    )


def _print_write_pat_recipe(repos: list[str]) -> None:
    """Print the exact creation recipe for the Write PAT (#391)."""
    typer.echo(
        "\n  Create the Write PAT (push + `gh pr merge` on explicit repos) at:\n"
        f"    {GITHUB_PAT_SETTINGS_URL}\n"
        "  - Repository access: Only select repositories, covering every merge-mode profile's [repos]:"
    )
    if repos:
        for repo in repos:
            typer.echo(f"      {repo}")
    else:
        typer.echo("      (no merge-mode profile lists GitHub repos yet — select the repos you will use)")
    typer.echo(
        "  - Permissions:\n"
        "      Contents: Read and write\n"
        "      Issues: Read and write\n"
        "      Pull requests: Read and write\n"
        "      Workflows: Read and write\n"
        "      Metadata: Read\n"
        "  - Recommended expiry: 90 days"
    )


def _prompt_github_pat(role: str, validate: Callable[[str], str]) -> tuple[str, str] | None:
    """Prompt for the ``role`` PAT until it validates fail-closed or is skipped.

    Returns ``(token, login)`` when a pasted token validated, or ``None`` when
    the user skipped. An invalid token is never stored; the prompt repeats so
    a typo does not force a full setup re-run.
    """
    while True:
        token = typer.prompt(f"  Paste the {role} PAT (or Enter to skip)", hide_input=True, default="")
        if not token:
            return None
        try:
            login = validate(token)
        except TokenUnreachableError as exc:
            # A transport failure is a reachability problem, not evidence the
            # pasted token is bad — do not loop the prompt or call it invalid;
            # re-running setup once connectivity is back validates properly
            # (#397 review).
            typer.echo(
                f"  ✗ could not reach api.github.com ({exc}) — the token was NOT stored; "
                "check connectivity and re-run sandboxctl setup"
            )
            return None
        except TokenValidationError as exc:
            typer.echo(f"  ✗ Validation failed: {exc}")
            typer.echo("    The token was NOT stored. Try again, or press Enter to skip.")
            continue
        return token, login


def _prompt_credential_expiry(config: SandboxctlConfig, service: str) -> None:
    """Record the user-declared PAT expiry in the host-side metadata file (#391)."""
    raw = typer.prompt("  Expiry date of this PAT as configured on GitHub (YYYY-MM-DD, Enter to skip)", default="")
    if not raw:
        typer.echo("  Expiry not recorded — doctor cannot warn before the PAT expires.")
        return
    try:
        record_credential_expiry(config.config_dir, service, raw)
    except ValueError as exc:
        typer.echo(f"  ✗ {exc}")
    except OSError as exc:
        # Expiry metadata is advisory bookkeeping, never a hard dependency:
        # a failed write (read-only config dir, disk full) must not abort
        # setup mid-flow after the token itself is already stored (#397
        # review) — warn and continue.
        typer.echo(
            f"  ✗ could not record the expiry metadata ({exc}) — setup continues; "
            "doctor cannot warn before the PAT expires."
        )
    else:
        typer.echo(f"  Expiry recorded: {raw.strip()}")


def _setup_github_pats(config: SandboxctlConfig) -> str | None:
    """Guided provisioning of the GitHub fine-grained PAT pair (#391).

    Prints the exact creation recipe for each token, validates fail-closed
    (classic PATs rejected with an actionable message; invalid tokens are
    never stored), records the user-declared expiry, and returns the token to
    push into the provider credential: the Read PAT, falling back to a
    still-valid legacy classic PAT so existing setups keep working until
    they migrate. Skipping is allowed — doctor guides later. While any
    profile fails to load, Write PAT provisioning is deferred: the coverage
    baseline is incomplete and the coverage check fails closed.
    """
    typer.echo("\n--- GitHub PATs ---")

    account = credential_account()
    manager = GitHubTokenManager()
    # The Write PAT coverage baseline is the union of the merge-mode
    # profiles' [repos] — the mode contract makes only those repos required
    # coverage, matching doctor's per-mode validation. collect_github_repos
    # always reports profiles that fail to load in its result object
    # (#397 review): a profile that fails to load could be merge-mode, so
    # while any profile is unloadable the baseline is incomplete and the
    # Write PAT coverage check fails closed — provisioning is deferred
    # until the profiles are fixed.
    baseline = collect_github_repos(config, merge_only=True)
    merge_repos = baseline.repos
    unloadable = baseline.unloadable

    # Read PAT (ambient credential).
    read_token = get_credential(config.keychain_github_read, account)
    if read_token:
        try:
            login = manager.validate_read_token(read_token)
        except TokenUnreachableError as exc:
            # A transport failure is a reachability problem, not evidence the
            # stored PAT is dead — do not discard it or walk the user through
            # re-provisioning a possibly-fine PAT; the provider credential is
            # not pushed unvalidated, mirroring the legacy-path handling below
            # (#397 review).
            typer.echo(
                f"  ✗ could not reach api.github.com to validate the stored Read PAT ({exc}) — "
                "the provider credential was not pushed; check connectivity and re-run sandboxctl setup"
            )
            return None
        except TokenValidationError as exc:
            typer.echo(f"  Stored Read PAT is invalid or expired: {exc}")
            read_token = None
        else:
            typer.echo(f"  Read PAT: authenticated as {login}")
            # doctor's "expiry is unknown" warning prescribes re-running
            # setup, so setup must actually offer to record the expiry for
            # an already-stored PAT when the metadata is missing (#397
            # review) — otherwise the warning is unclearable without
            # deleting and re-provisioning the token.
            if load_credential_expiry(config.config_dir, config.keychain_github_read) is None:
                _prompt_credential_expiry(config, config.keychain_github_read)

    if not read_token:
        _print_read_pat_recipe()
        entered = _prompt_github_pat("Read", manager.validate_read_token)
        if entered is None:
            typer.echo("  Read PAT skipped — doctor will guide you later.")
        else:
            read_token, login = entered
            store_credential(config.keychain_github_read, account, read_token)
            typer.echo(f"  Read PAT validated and stored (authenticated as {login}).")
            _prompt_credential_expiry(config, config.keychain_github_read)

    # Write PAT (push + `gh pr merge` on explicit repos only). While any
    # profile fails to load, the required-coverage baseline is incomplete,
    # so the coverage check fails closed: provisioning is deferred until
    # the broken profiles are fixed (doctor re-validates on the next run).
    if unloadable:
        typer.echo(
            "  ✗ Write PAT provisioning skipped — profiles failed to load, so the required "
            "coverage baseline is incomplete; fix them and re-run setup: " + ", ".join(sorted(set(unloadable)))
        )
    else:
        write_token = get_credential(config.keychain_github_write, account)
        if write_token:
            try:
                login = manager.validate_write_token(write_token, merge_repos)
            except TokenUnreachableError as exc:
                # Same reachability treatment as the Read PAT path: keep the
                # stored token (it may be fine behind a flaky network) and do
                # not walk the user through re-provisioning it (#397 review).
                typer.echo(
                    f"  ✗ could not reach api.github.com to validate the stored Write PAT ({exc}) — "
                    "the stored token was kept; check connectivity and re-run sandboxctl setup"
                )
            except TokenValidationError as exc:
                typer.echo(f"  Stored Write PAT is invalid or has insufficient coverage: {exc}")
                write_token = None
            else:
                typer.echo(
                    f"  Write PAT: authenticated as {login} (covers {len(merge_repos)} merge-mode profile repo(s))"
                )
                # Same remediation as the Read PAT: record the expiry for a
                # stored, valid Write PAT when the metadata is missing
                # (#397 review).
                if load_credential_expiry(config.config_dir, config.keychain_github_write) is None:
                    _prompt_credential_expiry(config, config.keychain_github_write)

        if not write_token:
            _print_write_pat_recipe(merge_repos)
            entered = _prompt_github_pat("Write", lambda token: manager.validate_write_token(token, merge_repos))
            if entered is None:
                typer.echo("  Write PAT skipped — doctor will guide you later.")
            else:
                write_token, login = entered
                store_credential(config.keychain_github_write, account, write_token)
                typer.echo(f"  Write PAT validated and stored (authenticated as {login}).")
                _prompt_credential_expiry(config, config.keychain_github_write)

    # Provider credential (#391): push the Read PAT. The legacy account-wide
    # classic PAT remains the fallback so existing setups keep working; the
    # create-time wiring change is tracked separately.
    if read_token:
        return read_token
    legacy = get_credential(config.keychain_github, account)
    if legacy:
        # Shared fail-closed validation helper (#397 review): one exception
        # family for doctor and setup alike; a transport failure is a
        # reachability problem, not a false "invalid or expired".
        try:
            validate_legacy_token(legacy)
        except TokenUnreachableError as exc:
            typer.echo(
                f"  ✗ could not validate the legacy GitHub token (network: {exc}) — the "
                "provider credential was not pushed; check connectivity and re-run sandboxctl setup"
            )
            return None
        except TokenValidationError:
            typer.echo(
                "  The stored legacy GitHub token is invalid or expired — the provider "
                "credential was not pushed; provision the Read PAT "
                "(see docs/configuration/credentials.md)."
            )
            return None
        typer.echo(
            "  Note: using the legacy account-wide GitHub token "
            f"({config.keychain_github}) — it is deprecated; provision the Read PAT "
            "(see docs/configuration/credentials.md)."
        )
        return legacy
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
        account = credential_account()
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
    account = credential_account()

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
        account = credential_account()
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
    github_token = _setup_github_pats(config)
    _setup_gitlab_pats(config)
    _setup_providers(config, github_token)
    _setup_mlflow(config)

    typer.echo("\n" + "=" * 40)
    typer.echo("Setup complete.")
    typer.echo("=" * 40)
    typer.echo("\nNext steps:")
    typer.echo("  sandboxctl list          # view profiles")
    typer.echo("  sandboxctl create -p X   # create a sandbox")
