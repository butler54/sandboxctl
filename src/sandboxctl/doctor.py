"""Full-stack health validation: credentials, TLS, and sandbox readiness."""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sandboxctl.herdr import AgentListEntry, HerdrClient

from sandboxctl import openshell as osh
from sandboxctl.config import SandboxctlConfig, resolved_custom_providers
from sandboxctl.credentials import (
    EXPIRY_WARNING_DAYS,
    ExportRemovalStatus,
    credential_account,
    credential_expiry_status,
    get_credential,
    remove_bashrc_exports,
    upsert_bashrc_export,
)
from sandboxctl.health import diagnose
from sandboxctl.models import SSH_DEPRECATION_MESSAGE, CredentialConfig, Profile
from sandboxctl.policy import (
    CheckResult,
    FixResult,
    check_policy_drift,  # noqa: F401
    fix_policy_drift,  # noqa: F401
    lookup_policy_agent,
)
from sandboxctl.profile import list_profiles, load_profile
from sandboxctl.scoped_tokens import (
    GitHubTokenManager,
    TokenUnreachableError,
    TokenValidationError,
    collect_github_repos,
    validate_legacy_token,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Result dataclasses (CheckResult and FixResult live in sandboxctl.policy and
# are re-exported here for backward compatibility.)
# ---------------------------------------------------------------------------


@dataclass
class DoctorReport:
    """Aggregated report from a full doctor run."""

    sandbox_name: str | None
    host_checks: list[CheckResult] = field(default_factory=list)
    sandbox_fixes: list[FixResult] = field(default_factory=list)
    profile_readiness: dict[str, list[str]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Abstract base class
# ---------------------------------------------------------------------------


class CredentialCheck(ABC):
    """Single credential check with host validation and sandbox injection."""

    #: Whether this check injects provider-scoped secrets. When True, a
    #: sandbox fix must not run without a resolved profile: ``profile=None``
    #: means "every configured provider" in the provider-scope helpers, which
    #: would widen credentials exactly when the sandbox's real scope is
    #: unknown (#240 follow-up).
    requires_resolved_profile: bool = False

    @property
    @abstractmethod
    def check_name(self) -> str:
        """Human-readable name for this check."""

    @abstractmethod
    def check(
        self,
        config: SandboxctlConfig,
        profile: Profile | None = None,
    ) -> CheckResult:
        """Validate the credential on the host side.

        ``profile`` (#240): when provided, checks may scope themselves to the
        providers the profile actually enables (see
        ``sandboxctl.create._provider_credential_scope``); ``None`` means
        "every configured credential" (host-level doctor runs).
        """

    @abstractmethod
    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        """Inject / repair the credential inside a running sandbox.

        ``profile`` (#240): when provided, fixes may skip credentials for
        providers the profile does not enable instead of injecting them.
        """

    def required_by(self, cred_config: CredentialConfig) -> bool:
        """Return True if this check is required by the given config."""
        return True


# ---------------------------------------------------------------------------
# 1. GitHub PAT
# ---------------------------------------------------------------------------


class GitHubPATCheck(CredentialCheck):
    """Validate and inject the GitHub fine-grained PAT pair (#391).

    Fail-closed per the profile's ``[credentials] github`` mode: ``"read"``
    requires a valid fine-grained Read PAT; ``"merge"`` additionally requires
    a Write PAT whose coverage includes the profile's ``[repos]`` (a stored
    Write PAT is validated only when a merge-mode profile is in scope). The
    user-declared expiry recorded at provision time warns below
    :data:`EXPIRY_WARNING_DAYS` days and errors once expired. When a
    merge-mode profile is in scope, a Write PAT that also grants push
    outside every profile's repos is reported as a warning (excess
    coverage) — the audit only runs then, because a stored Write PAT no
    profile requires is not validated. On host-level runs, while any profile
    fails to load, the Write PAT coverage check fails closed — even when no
    loadable profile is merge-mode: an unloadable profile could be
    merge-mode, so the gate must not pass against a reduced baseline.
    Per-profile runs scope the check to that profile instead: sibling
    profiles' load failures surface via profile readiness and as a
    baseline-exclusion warning (when the excess-coverage audit runs), not
    via the fail-closed gate (#397 review).
    A legacy account-wide classic PAT stored
    without a Read PAT produces a deprecation notice pointing at the docs.
    """

    @property
    def check_name(self) -> str:
        return "GitHub PAT"

    def _resolve_github_mode(self, profile: Profile | None) -> str:
        """The profile's GitHub credential mode; "read" for host-level runs."""
        if profile is None:
            return "read"
        return profile.credentials.github

    @staticmethod
    def _profile_github_repos(profile: Profile) -> list[str]:
        repos: set[str] = set()
        for server in ("github", "github.com"):
            repos.update(profile.repos.get(server, []))
        return sorted(repos)

    def _merge_profiles(
        self, config: SandboxctlConfig, profile: Profile | None, unloadable: list[str] | None = None
    ) -> list[Profile]:
        """The profiles whose ``merge`` mode requires the Write PAT.

        Profiles that fail to load are excluded from the baseline; their
        names are appended to ``unloadable`` (when given) so the caller can
        surface the exclusion — and fail the Write PAT coverage gate closed
        while any name is collected (#397 review) — doctor reports broken
        profiles via profile readiness separately, and the exclusion must
        not be silent.
        """
        if profile is not None:
            # Per-profile runs scope to the given profile; the fail-closed
            # unloadable gate below is a host-level-run behavior (see the
            # class docstring).
            return [profile] if profile.credentials.github == "merge" else []
        merge: list[Profile] = []
        for profile_name in list_profiles(config):
            try:
                candidate = load_profile(profile_name, config)
            except Exception:  # noqa: BLE001, S112 — doctor reports broken
                # profiles via profile readiness; they are excluded from the
                # coverage baseline here, and named via ``unloadable`` so the
                # exclusion is visible rather than silently shrinking it
                if unloadable is not None:
                    unloadable.append(profile_name)
                continue
            if candidate.credentials.github == "merge":
                merge.append(candidate)
        return merge

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        mode = self._resolve_github_mode(profile)
        if profile is not None and mode == "off":
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="GitHub credentials disabled for this profile",
            )

        account = credential_account()
        manager = GitHubTokenManager()
        read_token = get_credential(config.keychain_github_read, account)
        legacy_token = get_credential(config.keychain_github, account)
        # Legacy deprecation notice (#391): an account-wide classic PAT
        # without a Read PAT is exactly the blast-radius problem the PAT pair
        # replaces, so it is surfaced wherever a Read PAT is missing.
        deprecation = (
            f"; note: a legacy account-wide token is stored under {config.keychain_github} "
            "(deprecated) — provision the Read PAT per docs/configuration/credentials.md"
            if legacy_token and not read_token
            else ""
        )

        if not read_token:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"No GitHub Read PAT found in credential store{deprecation}",
                fix_hint="Run: sandboxctl setup",
            )
        try:
            login = manager.validate_read_token(read_token)
        except TokenUnreachableError as exc:
            # A transport failure is a reachability problem, not evidence
            # the stored PAT is dead — do not direct the user to
            # re-provision a fine token (#397 review).
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Could not reach api.github.com to validate the Read PAT ({exc})",
                fix_hint="Check network connectivity and re-run: sandboxctl doctor",
            )
        except TokenValidationError as exc:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Read PAT validation failed: {exc}{deprecation}",
                fix_hint="Run: sandboxctl setup (the stored PAT is expired, revoked, or a classic PAT)",
            )

        warnings: list[str] = []
        read_expiry = credential_expiry_status(config.config_dir, config.keychain_github_read)
        if read_expiry == "expired":
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Read PAT has expired (per the recorded expiry metadata){deprecation}",
                fix_hint="Run: sandboxctl setup to provision a new Read PAT",
            )
        if read_expiry == "warn":
            warnings.append(f"Read PAT expires within {EXPIRY_WARNING_DAYS} days")
        elif read_expiry == "unknown":
            # Missing/damaged expiry metadata must be visible, not silent:
            # without it doctor cannot pre-warn before the PAT lapses.
            warnings.append(
                "Read PAT expiry is unknown (no recorded expiry metadata) — re-run sandboxctl setup to record it"
            )

        details = f"Authenticated as {login} (Read PAT)"

        # Write PAT: required by every "merge" profile, validated against
        # the union of their repos (fail-closed, org-inaccessible repos
        # reported distinctly). A stored Write PAT that no profile in scope
        # requires is not validated: per the mode contract only "merge"
        # profiles need it, so an unused (possibly stale) credential must
        # not fail a read-mode profile's readiness.
        unloadable_profiles: list[str] = []
        merge_profiles = self._merge_profiles(config, profile, unloadable_profiles)
        required_repos: set[str] = set()
        for merge_profile in merge_profiles:
            required_repos.update(self._profile_github_repos(merge_profile))

        # Fail-closed gate (#397 review): hoisted ahead of the write_token /
        # merge_profiles branching so it also fires when NO loadable profile
        # is merge-mode — the broken profile could be the only merge-mode
        # one, so the merge requirement cannot be determined and a stored
        # Write PAT must not pass unvalidated against a baseline that
        # silently excludes it. Mirrors setup's unconditional deferral
        # while any profile is unloadable. Warnings accumulated so far
        # (e.g. the Read PAT expiry window) are carried into the result
        # instead of being dropped.
        if unloadable_profiles:
            gate_details = (
                "Write PAT coverage could not be verified — profiles failed to load "
                "and may list required repos: " + ", ".join(sorted(set(unloadable_profiles)))
            )
            if warnings:
                gate_details += " — warning: " + "; ".join(warnings)
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=gate_details,
                fix_hint="Fix the broken profiles (see profile readiness), then re-run: sandboxctl doctor",
            )

        # The excess-coverage baseline collects its own unloadable names so
        # per-profile runs (where _merge_profiles returns early) surface
        # baseline exclusions too, instead of silently shrinking them.
        # collect_github_repos always returns them in its result object
        # (#397 review); the audit itself only runs when a merge-mode
        # profile is in scope and a Write PAT is stored.
        baseline_unloadable: list[str] = []
        write_token = get_credential(config.keychain_github_write, account)
        if write_token and merge_profiles:
            try:
                manager.validate_write_token(write_token, sorted(required_repos))
            except TokenUnreachableError as exc:
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details=f"Could not reach api.github.com to validate the Write PAT ({exc})",
                    fix_hint="Check network connectivity and re-run: sandboxctl doctor",
                )
            except TokenValidationError as exc:
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details=f"Write PAT validation failed: {exc}",
                    fix_hint="Run: sandboxctl setup to provision a Write PAT covering the profile repos",
                )
            write_expiry = credential_expiry_status(config.config_dir, config.keychain_github_write)
            if write_expiry == "expired":
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details="Write PAT has expired (per the recorded expiry metadata)",
                    fix_hint="Run: sandboxctl setup to provision a new Write PAT",
                )
            if write_expiry == "warn":
                warnings.append(f"Write PAT expires within {EXPIRY_WARNING_DAYS} days")
            elif write_expiry == "unknown":
                warnings.append(
                    "Write PAT expiry is unknown (no recorded expiry metadata) — re-run sandboxctl setup to record it"
                )
            # Excess coverage (#391): the Write PAT's pushable repos beyond
            # every profile's [repos] widen the write boundary the pair
            # exists to enforce — warn, do not fail.
            try:
                pushable = set(manager.list_pushable_repos(write_token))
            except TokenValidationError as exc:
                pushable = None
                # The write-boundary audit must not disappear silently on a
                # transient API failure (rate limiting, pagination error).
                warnings.append(f"could not audit Write PAT excess coverage: {exc}")
            if pushable is not None:
                baseline = collect_github_repos(config)
                # GitHub's canonical full_name casing can differ from the
                # profile's hand-written [repos] entries (required-coverage
                # validation is case-insensitive), so compare casefolded
                # keys — a casing-only difference must not produce a
                # spurious excess-coverage warning (#397 review).
                canonical = {name.lower(): name for name in pushable}
                profile_repos = {repo.lower() for repo in baseline.repos}
                excess = sorted(canonical[lowered] for lowered in canonical.keys() - profile_repos)
                if excess:
                    warnings.append("Write PAT also grants push outside every profile's [repos]: " + ", ".join(excess))
                baseline_unloadable = baseline.unloadable
            details += f"; Write PAT covers {len(required_repos)} required repo(s)"
        elif merge_profiles:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details='Profile requires github = "merge" but no Write PAT is stored',
                fix_hint="Run: sandboxctl setup to provision the Write PAT",
            )

        excluded_profiles = sorted(set(unloadable_profiles) | set(baseline_unloadable))
        if excluded_profiles:
            warnings.append(
                "profiles excluded from the Write PAT coverage baseline (failed to load; "
                "see profile readiness): " + ", ".join(excluded_profiles)
            )
        if warnings:
            details += " — warning: " + "; ".join(warnings)
        return CheckResult(passed=True, name=self.check_name, details=details)

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        account = credential_account()
        # Prefer the Read PAT; the legacy account-wide token remains the
        # fallback so sandboxes of not-yet-migrated setups keep working (#391).
        # Both paths validate before injecting: `doctor --fix` must not paper
        # over a credential that check() just failed with a fresh
        # `gh auth login`, and the legacy fallback carries a deprecation note
        # so the fix output matches the check's guidance.
        read_token = get_credential(config.keychain_github_read, account)
        legacy_token = get_credential(config.keychain_github, account)
        details_suffix = ""
        if read_token:
            try:
                GitHubTokenManager().validate_read_token(read_token)
            except TokenUnreachableError as exc:
                # Same reachability framing as the legacy fallback branch
                # below: a transport failure is not a dead token (#397
                # review).
                return FixResult(
                    success=False,
                    name=self.check_name,
                    details=(
                        "Could not reach api.github.com to validate the Read PAT "
                        f"({exc}) — check network connectivity and re-run: "
                        "sandboxctl doctor --fix"
                    ),
                )
            except TokenValidationError as exc:
                return FixResult(
                    success=False,
                    name=self.check_name,
                    details=f"Read PAT validation failed — not injected: {exc}",
                )
            token = read_token
        elif legacy_token:
            # Shared fail-closed validation helper (#397 review): transport
            # failures raise TokenUnreachableError (reported as a
            # reachability problem, not a false "invalid or expired") and a
            # rejected token raises TokenValidationError — the same single
            # exception family the Read PAT path uses.
            try:
                validate_legacy_token(legacy_token)
            except TokenUnreachableError as exc:
                return FixResult(
                    success=False,
                    name=self.check_name,
                    details=(
                        "Could not reach api.github.com to validate the stored legacy GitHub "
                        f"token ({exc}) — check network connectivity and re-run: "
                        "sandboxctl doctor --fix"
                    ),
                )
            except TokenValidationError:
                return FixResult(
                    success=False,
                    name=self.check_name,
                    details=(
                        "The stored legacy GitHub token is invalid or expired — provision the "
                        "Read PAT per docs/configuration/credentials.md"
                    ),
                )
            token = legacy_token
            details_suffix = (
                "; note: injected the legacy account-wide token "
                f"({config.keychain_github}, deprecated) — provision the Read PAT per "
                "docs/configuration/credentials.md"
            )
        else:
            token = None
        if not token:
            return FixResult(
                success=False,
                name=self.check_name,
                details="No GitHub token available to inject",
            )
        encoded = base64.b64encode(token.encode()).decode()
        script = f"echo {encoded} | base64 -d | gh auth login --with-token && gh auth setup-git"
        osh.sandbox_exec_pipe(sandbox_name, script)
        return FixResult(
            success=True,
            name=self.check_name,
            details="GitHub token injected and git credential helper configured" + details_suffix,
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return cred_config.github != "off"


# ---------------------------------------------------------------------------
# 2. GitLab PAT
# ---------------------------------------------------------------------------


class GitLabPATCheck(CredentialCheck):
    """Validate and inject GitLab personal access token."""

    @property
    def check_name(self) -> str:
        return "GitLab PAT"

    def _discover_servers(self, config: SandboxctlConfig) -> list[str]:
        """Discover GitLab servers from profiles and config."""
        servers: set[str] = set()
        for profile_name in list_profiles(config):
            try:
                profile = load_profile(profile_name, config)
            except Exception:  # noqa: BLE001, S112
                continue
            # Check repos dict keys for GitLab servers
            for server_key in profile.repos:
                if "gitlab" in server_key.lower():
                    servers.add(server_key)
            # Check explicit gitlab_servers in credentials config
            for srv in profile.credentials.gitlab_servers:
                servers.add(srv)
        return sorted(servers)

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        account = credential_account()
        token = get_credential(config.keychain_gitlab, account)
        if not token:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details="No GitLab token found in credential store",
                fix_hint="Run: sandboxctl setup --gitlab-token",
            )
        servers = self._discover_servers(config)
        if not servers:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="Token present but no GitLab servers configured in profiles",
            )
        from sandboxctl.http_utils import validate_gitlab_token

        errors: list[str] = []
        for server in servers:
            if not validate_gitlab_token(server, token):
                errors.append(f"{server}: token invalid or expired")
        if errors:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details="; ".join(errors),
                fix_hint="Token may be expired or lack API scope",
            )
        return CheckResult(
            passed=True,
            name=self.check_name,
            details=f"Validated against {len(servers)} server(s)",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        account = credential_account()
        token = get_credential(config.keychain_gitlab, account)
        if not token:
            return FixResult(
                success=False,
                name=self.check_name,
                details="No GitLab token available to inject",
            )
        servers = self._discover_servers(config)
        # Upsert GITLAB_TOKEN (replaces a stale export after rotation) and
        # configure the git credential helper per server.
        upsert_bashrc_export(sandbox_name, "GITLAB_TOKEN", token)
        for server in servers:
            osh.sandbox_exec_pipe(
                sandbox_name,
                f"git config --global credential.https://{server}.helper "
                f'\'!f() {{ echo "username=oauth2"; echo "password=$GITLAB_TOKEN"; }}; f\'',
            )
        return FixResult(
            success=True,
            name=self.check_name,
            details=f"GitLab token injected, credential helpers for {len(servers)} server(s)",
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return cred_config.gitlab


# ---------------------------------------------------------------------------
# 3. Google Cloud ADC
# ---------------------------------------------------------------------------


class GCloudADCCheck(CredentialCheck):
    """Validate and inject gcloud application-default credentials."""

    _ADC_PATH = Path.home() / ".config" / "gcloud" / "application_default_credentials.json"

    @property
    def check_name(self) -> str:
        return "gcloud ADC"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        if not self._ADC_PATH.exists():
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"ADC file not found: {self._ADC_PATH}",
                fix_hint="Run: gcloud auth application-default login",
            )
        try:
            result = subprocess.run(
                ["gcloud", "auth", "application-default", "print-access-token"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if result.returncode == 0 and result.stdout.strip():
                return CheckResult(
                    passed=True,
                    name=self.check_name,
                    details="ADC file present and access token valid",
                )
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"ADC token validation failed: {result.stderr.strip()[:120]}",
                fix_hint="Run: gcloud auth application-default login",
            )
        except FileNotFoundError:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details="gcloud CLI not found on host",
                fix_hint="Install the Google Cloud SDK",
            )
        except subprocess.TimeoutExpired:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details="gcloud token validation timed out",
                fix_hint="Check network connectivity to Google Cloud",
            )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        if not self._ADC_PATH.exists():
            return FixResult(
                success=False,
                name=self.check_name,
                details="ADC file not found on host — cannot inject",
            )
        # Ensure remote directory exists
        osh.sandbox_exec_pipe(sandbox_name, "mkdir -p /sandbox/.config/gcloud")
        osh.sandbox_upload(
            sandbox_name,
            self._ADC_PATH,
            "/sandbox/.config/gcloud/application_default_credentials.json",
        )
        return FixResult(
            success=True,
            name=self.check_name,
            details="ADC file uploaded to sandbox",
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return cred_config.gcloud_adc


# ---------------------------------------------------------------------------
# 4. Google Workspace CLI credentials
# ---------------------------------------------------------------------------


class GWSCredentialCheck(CredentialCheck):
    """Validate and inject Google Workspace CLI credentials."""

    _GWS_DIR = Path.home() / ".config" / "gws"

    @property
    def check_name(self) -> str:
        return "GWS credentials"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        client_secret = self._GWS_DIR / "client_secret.json"
        creds_json = self._GWS_DIR / "credentials.json"
        creds_enc = self._GWS_DIR / "credentials.enc"
        if not client_secret.exists():
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"client_secret.json not found: {client_secret}",
                fix_hint="Set up GWS CLI: https://github.com/nickmaheshwari/gws",
            )
        if creds_json.exists():
            try:
                creds_data = json.loads(creds_json.read_text())
                if "refresh_token" not in str(creds_data):
                    return CheckResult(
                        passed=False,
                        name=self.check_name,
                        details="credentials.json missing refresh_token",
                        fix_hint="Re-authenticate: gws auth login",
                    )
            except (json.JSONDecodeError, OSError) as exc:
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details=f"Failed to parse credentials.json: {exc}",
                    fix_hint="Re-authenticate: gws auth login",
                )
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="client_secret.json and credentials.json present with refresh_token",
            )
        if creds_enc.exists():
            try:
                result = subprocess.run(
                    ["gws", "auth", "export", "--unmasked"],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                if "refresh_token" in result.stdout:
                    return CheckResult(
                        passed=True,
                        name=self.check_name,
                        details="credentials.enc present, export valid",
                    )
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details="credentials.enc present but export missing refresh_token",
                    fix_hint="Re-authenticate: gws auth login",
                )
            except FileNotFoundError:
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details="credentials.enc present but gws CLI not found",
                    fix_hint="Install GWS CLI to validate encrypted credentials",
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                return CheckResult(
                    passed=False,
                    name=self.check_name,
                    details="credentials.enc present but export failed",
                    fix_hint="Re-authenticate: gws auth login",
                )
        return CheckResult(
            passed=False,
            name=self.check_name,
            details="No credentials found (neither credentials.json nor credentials.enc)",
            fix_hint="Run: gws auth login",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        client_secret = self._GWS_DIR / "client_secret.json"
        if not client_secret.exists():
            return FixResult(
                success=False,
                name=self.check_name,
                details="client_secret.json not found on host — cannot inject",
            )

        osh.sandbox_exec_pipe(sandbox_name, "mkdir -p /sandbox/.config/gws")
        osh.sandbox_upload(
            sandbox_name,
            client_secret,
            "/sandbox/.config/gws/client_secret.json",
        )

        # Try to export fresh credentials via gws CLI
        if shutil.which("gws"):
            try:
                result = subprocess.run(
                    ["gws", "auth", "export", "--unmasked"],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                stdout = result.stdout
                # Filter out non-JSON log lines
                if "Using keyring" in stdout:
                    stdout = "\n".join(line for line in stdout.split("\n") if not line.startswith("Using keyring"))
                fd, tmp_name = tempfile.mkstemp(suffix=".json")
                tmp_path = Path(tmp_name)
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w") as tmp:
                    tmp.write(stdout.strip() + "\n")
                try:
                    osh.sandbox_upload(
                        sandbox_name,
                        tmp_path,
                        "/sandbox/.config/gws/credentials.json",
                    )
                finally:
                    tmp_path.unlink(missing_ok=True)

                # Set keyring backend for file-based usage in sandbox
                osh.sandbox_exec_pipe(
                    sandbox_name,
                    "grep -q GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND /sandbox/.bashrc 2>/dev/null || "
                    'echo "export GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND=file" >> /sandbox/.bashrc',
                )
                self._bootstrap_token_cache(sandbox_name)
                return FixResult(
                    success=True,
                    name=self.check_name,
                    details="GWS client_secret + fresh credentials exported and uploaded + token cache bootstrapped",
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                pass

        # Fallback: upload existing credentials.json if available
        creds_file = self._GWS_DIR / "credentials.json"
        if creds_file.exists():
            osh.sandbox_upload(
                sandbox_name,
                creds_file,
                "/sandbox/.config/gws/credentials.json",
            )
            osh.sandbox_exec_pipe(
                sandbox_name,
                "grep -q GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND /sandbox/.bashrc 2>/dev/null || "
                'echo "export GOOGLE_WORKSPACE_CLI_KEYRING_BACKEND=file" >> /sandbox/.bashrc',
            )
            self._bootstrap_token_cache(sandbox_name)
            return FixResult(
                success=True,
                name=self.check_name,
                details="GWS client_secret + existing credentials.json uploaded + token cache bootstrapped",
            )

        return FixResult(
            success=False,
            name=self.check_name,
            details="client_secret uploaded but no credentials available (gws CLI not found)",
        )

    @staticmethod
    def _bootstrap_token_cache(sandbox_name: str) -> None:
        """Bootstrap token_cache.json inside the sandbox via headless OAuth2 token exchange.

        gws auth login requires a browser redirect, which sandboxes can't provide.
        This exchanges the refresh_token from credentials.json for an access_token
        and writes token_cache.json so gws auth status reports token_cache_exists: true.
        """
        script = (
            'python3 -c "'
            "import json, urllib.request, urllib.parse, sys\\n"
            "creds_path = '/sandbox/.config/gws/credentials.json'\\n"
            "cache_path = '/sandbox/.config/gws/token_cache.json'\\n"
            "try:\\n"
            "    creds = json.load(open(creds_path))\\n"
            "    rt = creds.get('refresh_token', '')\\n"
            "    cid = creds.get('client_id', '')\\n"
            "    cs = creds.get('client_secret', '')\\n"
            "    if not all([rt, cid, cs]):\\n"
            "        print('skip: missing fields')\\n"
            "        sys.exit(0)\\n"
            "    data = urllib.parse.urlencode({\\n"
            "        'client_id': cid, 'client_secret': cs,\\n"
            "        'refresh_token': rt, 'grant_type': 'refresh_token',\\n"
            "    }).encode()\\n"
            "    req = urllib.request.Request('https://oauth2.googleapis.com/token', data)\\n"
            "    resp = json.load(urllib.request.urlopen(req, timeout=15))\\n"
            "    cache = {\\n"
            "        'access_token': resp['access_token'],\\n"
            "        'token_type': resp.get('token_type', 'Bearer'),\\n"
            "        'expires_in': resp.get('expires_in', 3600),\\n"
            "        'scope': resp.get('scope', ''),\\n"
            "        'refresh_token': rt,\\n"
            "    }\\n"
            "    with open(cache_path, 'w') as f:\\n"
            "        json.dump(cache, f)\\n"
            "    print('token_cache.json created')\\n"
            "except Exception as e:\\n"
            "    print(f'token_cache bootstrap skipped: {e}')\\n"
            '"'
        )
        try:
            osh.sandbox_exec_pipe(sandbox_name, script)
        except Exception:  # noqa: BLE001, S110
            pass

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return cred_config.gws


# ---------------------------------------------------------------------------
# 5. SSH key
# ---------------------------------------------------------------------------


class SSHKeyCheck(CredentialCheck):
    """Validate and inject SSH key pair."""

    @property
    def check_name(self) -> str:
        return "SSH key"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        key_path = config.ssh_key
        pub_path = key_path.with_suffix(".pub")
        if not key_path.exists():
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Private key not found: {key_path}",
                fix_hint=f"Generate: ssh-keygen -t ed25519 -f {key_path}",
            )
        if not pub_path.exists():
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Public key not found: {pub_path}",
                fix_hint=f"Generate public key: ssh-keygen -y -f {key_path} > {pub_path}",
            )
        return CheckResult(
            passed=True,
            name=self.check_name,
            details=f"Key pair present: {key_path}",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        key_path = config.ssh_key
        pub_path = key_path.with_suffix(".pub")
        if not key_path.exists():
            return FixResult(
                success=False,
                name=self.check_name,
                details="Private key not found on host — cannot inject",
            )
        osh.sandbox_exec_pipe(sandbox_name, "mkdir -p /sandbox/.ssh && chmod 700 /sandbox/.ssh")
        osh.sandbox_upload(sandbox_name, key_path, "/sandbox/.ssh/id_ed25519")
        osh.sandbox_exec_pipe(sandbox_name, "chmod 600 /sandbox/.ssh/id_ed25519")
        if pub_path.exists():
            osh.sandbox_upload(sandbox_name, pub_path, "/sandbox/.ssh/id_ed25519.pub")
        return FixResult(
            success=True,
            name=self.check_name,
            details="SSH key pair uploaded to sandbox",
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return cred_config.ssh_key


# ---------------------------------------------------------------------------
# 6. CA bundle
# ---------------------------------------------------------------------------


class CABundleCheck(CredentialCheck):
    """Validate CA certificate files and inject a merged bundle."""

    @property
    def check_name(self) -> str:
        return "CA bundle"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        """Validate CA certificate files on the host side."""
        missing: list[str] = []
        if config.ca_bundle and not config.ca_bundle.exists():
            missing.append(str(config.ca_bundle))
        for ca_path in config.ca_paths:
            if not ca_path.exists():
                missing.append(str(ca_path))
        if missing:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Missing CA files: {', '.join(missing)}",
                fix_hint="Check paths in config.toml [paths] ca_bundle and [tls] ca_paths",
            )
        sources = []
        if config.ca_bundle:
            sources.append(str(config.ca_bundle))
        sources.extend(str(p) for p in config.ca_paths)
        host_result = CheckResult(
            passed=True,
            name=self.check_name,
            details=(
                f"{len(sources)} CA source(s) present"
                if sources
                else "No custom CA files configured (will use OpenShell default CAs)"
            ),
        )
        return host_result

    def check_sandbox_freshness(
        self,
        config: SandboxctlConfig,
        sandbox_name: str,
        profile: Profile | None = None,
    ) -> CheckResult:
        """Host-side validation plus the sandbox trust-freshness probe (#374).

        CABundleCheck-specific entry point: the base-class ``check``
        interface stays uniform (host-only) for every credential check.
        Host-side validation runs first and a host failure is returned
        unchanged; otherwise the sandbox's live trust bundle is probed so
        staleness is visible in the read-only report.
        """
        host_result = self.check(config, profile)
        if not host_result.passed:
            return host_result
        return _sandbox_ca_bundle_status(sandbox_name, host_result)

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        return build_and_inject_ca_bundle(sandbox_name, config)

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return True


# ---------------------------------------------------------------------------
# Shared CA bundle builder
# ---------------------------------------------------------------------------

#: Freshness probe script executed inside the sandbox (see
#: ``_sandbox_ca_bundle_status`` for the exit-code contract).
_CA_BUNDLE_PROBE_SCRIPT = (
    "[ -r /sandbox/.ca-bundle.pem ] || exit 4; "
    "command -v openssl >/dev/null 2>&1 || exit 5; "
    # The supervisor-CA absence is recorded, not short-circuited: the
    # public-root check below still runs so a missing supervisor CA
    # cannot mask repairable root loss (#375 review). This verify uses
    # only -CAfile, so it deliberately runs ahead of the -no_check_time
    # capability gate below: a build whose verify command lacks the flag
    # still confirms supervisor-CA drift (exit 1) instead of degrading to
    # the all-indeterminate exit 5 (#375 review).
    "sup_missing=0; "
    "[ -r /run/openshell-supervisor-ca/material/ca.crt ] || sup_missing=1; "
    'if [ "$sup_missing" -eq 0 ]; then '
    "openssl verify -CAfile /sandbox/.ca-bundle.pem "
    "/run/openshell-supervisor-ca/material/ca.crt >/dev/null 2>&1 || exit 1; "
    "fi; "
    # A build whose verify command rejects -no_check_time would fail every
    # per-cert check below with 'unknown option' and fake confirmed drift
    # (exit 6); degrade to the indeterminate exit 5 instead (#375 review).
    # The gate sits after the supervisor-CA branch — exit 1 short-circuits
    # first — so a flag-less build still reports confirmed supervisor-CA
    # drift rather than an all-indeterminate probe.
    "openssl verify -help 2>&1 | grep -q no_check_time || exit 5; "
    "ls /etc/ssl/certs/*.pem >/dev/null 2>&1 || exit 7; "
    "roots_missing=0; "
    "for f in /etc/ssl/certs/*.pem; do "
    'openssl x509 -in "$f" -noout >/dev/null 2>&1 || continue; '
    'openssl verify -no_check_time -CAfile /sandbox/.ca-bundle.pem "$f" '
    ">/dev/null 2>&1 || roots_missing=1; "
    "done; "
    '[ "${roots_missing:-0}" -eq 0 ] || exit 6; '
    # Reached only with the public roots verified present; a missing
    # supervisor CA makes supervisor-CA freshness unverifiable (exit 3).
    '[ "$sup_missing" -eq 0 ] || exit 3'
)


def _sandbox_ca_bundle_status(sandbox_name: str, host_result: CheckResult) -> CheckResult:
    """Probe a sandbox's CA bundle for supervisor-CA drift (#374).

    ``/sandbox/.ca-bundle.pem`` is composed once at sandbox creation. When the
    OpenShell supervisor CA rotates afterwards (host reboot / upgrade), the
    sandbox keeps trusting the old generation and every gateway-inspected TLS
    connection fails verification while the host-side check stays green. The
    probe asks the sandbox to verify its current supervisor CA
    (``/run/openshell-supervisor-ca/material/ca.crt``) against the bundle; a
    verification failure means the bundle is stale. The bundle must also
    still carry the sandbox's public roots: after a CA rotation the
    supervisor can replace ``/etc/ssl/certs/ca-certificates.crt`` inside
    existing sandboxes with an internal-only bundle, so a re-sync that
    trusts only that file produces a bundle that verifies the supervisor
    CA yet breaks every public passthrough endpoint (the #374 maintainer
    follow-up). The probe therefore also verifies the bundle against the
    sandbox's per-cert public-root store (``/etc/ssl/certs/*.pem``): every
    readable certificate in the store must itself verify against the
    bundle. This is an identity check, not a count comparison — a bundle
    padded with unrelated certificates cannot mask a missing public root,
    and a healthy bundle is never flagged merely because the store holds
    extra entries (the creation-time bundle, ``create.post_launch_setup``,
    composes the bundle from these same public-root stores, so a store
    entry absent from ``/etc/ssl/certs/ca-certificates.crt`` — for example
    Debian's ``ssl-cert-snakeoil.pem`` — is carried from creation and does
    not render a freshly created sandbox stale). Entries that are not
    parseable certificates are skipped; ``-no_check_time`` keeps
    expired-but-present roots from producing false drift.

    Probe exit codes:
      0 — the supervisor CA is trusted and the public roots are present
      1 — the supervisor CA does not verify (stale bundle)
      3 — no supervisor CA file inside the sandbox, with the public roots
          verified present (indeterminate for supervisor-CA freshness —
          nothing to re-sync against; the host result is returned with a
          note; the roots check still runs so a missing supervisor CA
          cannot mask root loss)
      4 — the bundle is missing inside the sandbox (drift; ``--fix`` rebuilds)
      5 — openssl unavailable inside the sandbox, or — once the
          supervisor-CA check ran (exit 1 short-circuits first) — its
          verify command lacks ``-no_check_time`` (indeterminate: the
          public-roots check cannot run; reported as indeterminate, never
          as a pass)
      6 — the bundle is missing one or more of the sandbox's public roots
          (drift; reported and repairable even when the supervisor CA is
          absent — the probe only short-circuits *after* the roots check)
      7 — the per-cert public-root store is empty or unreadable inside the
          sandbox (indeterminate: public-root presence cannot be verified;
          reported as indeterminate, never as a pass)
    """
    script = _CA_BUNDLE_PROBE_SCRIPT
    try:
        outcome = osh.sandbox_exec_pipe_result(sandbox_name, script)
    except Exception as exc:  # noqa: BLE001 — the probe is advisory: an
        # unreachable sandbox (or a gateway-resolution failure) must not abort
        # the read-only doctor report
        logger.warning("CA bundle freshness probe failed for %r: %s", sandbox_name, exc)
        return replace(
            host_result,
            indeterminate=True,
            details=f"{host_result.details}; sandbox CA freshness could not be probed ({exc})",
        )
    if outcome.exit_code == 0:
        return replace(
            host_result,
            details=f"{host_result.details}; sandbox supervisor CA is trusted by the bundle",
        )
    if outcome.exit_code == 3:
        return replace(
            host_result,
            indeterminate=True,
            details=(
                f"{host_result.details}; no OpenShell supervisor CA is present inside the "
                "sandbox (supervisor-CA drift cannot occur); the bundle's public roots "
                "were verified present"
            ),
        )
    if outcome.exit_code == 5:
        return replace(
            host_result,
            indeterminate=True,
            details=(
                f"{host_result.details}; the sandbox's public-root presence could not "
                "be verified (openssl unavailable inside the sandbox, or its verify "
                "command does not support -no_check_time — only the public-roots check "
                "needs the flag, so a stale supervisor CA is still reported as drift)"
            ),
        )
    if outcome.exit_code == 7:
        return replace(
            host_result,
            indeterminate=True,
            details=(
                f"{host_result.details}; the sandbox's per-cert public-root store "
                "(/etc/ssl/certs/*.pem) is empty or unreadable, so public-root presence "
                "could not be verified"
            ),
        )
    if outcome.exit_code == 4:
        return CheckResult(
            passed=False,
            name=host_result.name,
            details="Sandbox trust bundle /sandbox/.ca-bundle.pem is missing",
            fix_hint=f"Run: sandboxctl doctor {sandbox_name} --fix",
        )
    if outcome.exit_code == 6:
        return CheckResult(
            passed=False,
            name=host_result.name,
            details=(
                "Sandbox trust bundle is missing the sandbox's public CA roots "
                "(a certificate from the per-cert store /etc/ssl/certs/*.pem does not "
                "verify against /sandbox/.ca-bundle.pem — likely rebuilt from a replaced "
                "/etc/ssl/certs/ca-certificates.crt); public passthrough egress may fail"
            ),
            fix_hint=f"Run: sandboxctl doctor {sandbox_name} --fix",
        )
    if outcome.exit_code == 1:
        return CheckResult(
            passed=False,
            name=host_result.name,
            details=(
                "Sandbox trust bundle is stale: the current OpenShell supervisor CA is not "
                "trusted by /sandbox/.ca-bundle.pem (likely rotated after sandbox creation)"
            ),
            fix_hint=f"Run: sandboxctl doctor {sandbox_name} --fix",
        )
    return replace(
        host_result,
        indeterminate=True,
        details=(
            f"{host_result.details}; CA freshness probe exited with unexpected code "
            f"{outcome.exit_code} — bundle drift was not established"
        ),
    )


def build_and_inject_ca_bundle(
    sandbox_name: str,
    config: SandboxctlConfig,
    *,
    include_host_cas: bool = True,
) -> FixResult:
    """Build a merged CA bundle and inject it into a running sandbox.

    Concatenates:
    1. System public roots — ``/etc/ssl/certs/ca-certificates.crt`` plus the
       per-cert stores (``/etc/ssl/certs/*.pem`` and
       ``/usr/share/ca-certificates/mozilla/*.crt``), which the OpenShell
       supervisor does not replace (#374 maintainer follow-up)
    2. OpenShell platform CAs (``/run/openshell-supervisor-ca`` and
       ``/etc/openshell-tls`` inside the sandbox)
    3. config.ca_bundle (if configured)
    4. config.ca_paths (additional CA files)

    Then uploads to /sandbox/.ca-bundle.pem and (unless deferred) sets the
    TLS environment variables in /sandbox/.bashrc.

    ``include_host_cas`` (#374 review): when False, the host-configured
    ``ca_bundle``/``ca_paths`` contents and the ``/sandbox/.bashrc``
    env-var block are omitted — used for the pre-gate re-sync in
    ``_pre_gate_ca_resync``, so a sandbox whose provider identity or
    attachment state is unknown/untrusted receives only platform/supervisor
    trust material. The host CA inventory and the shell-profile mutation
    follow once the fail-closed gates pass.

    Failure reporting: the injected script propagates in-sandbox failures
    (unwritable bundle, empty rebuild, failed host-CA append, unwritable
    ``.bashrc``) through its exit code and this function returns a failed
    FixResult instead of reporting success for a truncated bundle (#374
    review). Individual missing *sources* are still tolerated (`|| true`)
    per the original design — only a rebuilt bundle that ends up unusable
    is a failure.
    """
    # Public roots must come from the per-cert stores, not only from
    # /etc/ssl/certs/ca-certificates.crt: after a CA rotation the OpenShell
    # supervisor replaces that file inside existing sandboxes with an
    # internal-only bundle, so trusting it alone drops the ~120 Mozilla
    # public roots and breaks every public passthrough endpoint (#374
    # maintainer follow-up). The per-cert store and the mozilla directory
    # survive the replacement; ca-certificates.crt is still merged first
    # for the internal roots it carries.
    script_parts = [
        ": > /sandbox/.ca-bundle.pem || exit 3; "
        "cat /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/*.pem "
        "/usr/share/ca-certificates/mozilla/*.crt "
        ">> /sandbox/.ca-bundle.pem 2>/dev/null || true; "
        "cat /run/openshell-supervisor-ca/material/ca.crt "
        "/run/openshell-supervisor-ca/material/ca-bundle.crt "
        "/etc/openshell-tls/ca-bundle.pem /etc/openshell-tls/openshell-ca.pem "
        ">> /sandbox/.ca-bundle.pem 2>/dev/null || true; "
        "grep -q -- '-----BEGIN CERTIFICATE-----' /sandbox/.ca-bundle.pem || exit 4",
    ]

    # Append host-side CA files plus the idempotent TLS env-var block —
    # deferred until the provider gates pass (see include_host_cas).
    ca_sources: list[Path] = []
    if include_host_cas:
        if config.ca_bundle and config.ca_bundle.exists():
            ca_sources.append(config.ca_bundle)
        for ca_path in config.ca_paths:
            if ca_path.exists():
                ca_sources.append(ca_path)

        if ca_sources:
            # Concatenate all host CA data into a heredoc for injection
            ca_data_parts: list[str] = []
            for src in ca_sources:
                try:
                    ca_data_parts.append(src.read_text())
                except OSError:
                    continue
            if ca_data_parts:
                combined_ca = "\n".join(ca_data_parts)
                encoded = base64.b64encode(combined_ca.encode()).decode()
                script_parts.append(f"echo {encoded} | base64 -d >> /sandbox/.ca-bundle.pem || exit 5")

        # Set TLS environment variables idempotently
        env_block = (
            "export GIT_SSL_CAINFO=/sandbox/.ca-bundle.pem\n"
            "export SSL_CERT_FILE=/sandbox/.ca-bundle.pem\n"
            "export CURL_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
            "export REQUESTS_CA_BUNDLE=/sandbox/.ca-bundle.pem\n"
            "export GH_SSL_CAINFO=/sandbox/.ca-bundle.pem"
        )
        script_parts.append(
            f'grep -q GIT_SSL_CAINFO /sandbox/.bashrc 2>/dev/null || echo "{env_block}" >> /sandbox/.bashrc || exit 6'
        )

    script = " && ".join(script_parts)
    outcome = osh.sandbox_exec_pipe_result(sandbox_name, script)
    if outcome.exit_code != 0:
        failure_notes = {
            3: "could not truncate /sandbox/.ca-bundle.pem (read-only mount or unwritable sandbox?)",
            4: "the rebuilt bundle is empty — no certificate source inside the sandbox was readable",
            5: "the host-configured CA material could not be appended",
            6: "the TLS env-var block could not be written to /sandbox/.bashrc",
        }
        note = failure_notes.get(outcome.exit_code, f"the injection script exited with code {outcome.exit_code}")
        return FixResult(
            success=False,
            name="CA bundle",
            details=f"Bundle re-sync failed inside the sandbox: {note}",
        )

    if not include_host_cas:
        return FixResult(
            success=True,
            name="CA bundle",
            details=(
                "Bundle re-synced with system public roots + OpenShell CAs "
                "(host CA sources and env vars deferred until the provider gates pass)"
            ),
        )
    source_count = len(ca_sources)
    return FixResult(
        success=True,
        name="CA bundle",
        details=f"Bundle built with OpenShell CAs + {source_count} host CA source(s), env vars set",
    )


#: Probe exit codes that *confirm* bundle drift (see
#: ``_sandbox_ca_bundle_status`` for the full exit-code contract). Only
#: these authorize the destructive platform-only rebuild in
#: ``_pre_gate_ca_resync`` (#375 review): every other outcome — the
#: indeterminate codes 3/5/7, unexpected codes, and probe failures — is
#: unverifiable state, and unverifiable state must not strip the host CA
#: contents the bundle may carry.
_CA_DRIFT_EXIT_CODES = frozenset({1, 4, 6})

#: Why an indeterminate freshness probe could not verify the bundle, keyed
#: by probe exit code. Unexpected codes get a generic note at the call site.
_CA_PROBE_INDETERMINATE_NOTES = {
    3: (
        "no OpenShell supervisor CA is present inside the sandbox (supervisor-CA "
        "drift cannot occur; the bundle's public roots were verified present)"
    ),
    5: (
        "openssl unavailable inside the sandbox, or its verify command does not "
        "support -no_check_time (only the public-roots check needs the flag; a stale "
        "supervisor CA is still reported as drift)"
    ),
    7: "the sandbox's per-cert public-root store (/etc/ssl/certs/*.pem) is empty or unreadable",
}

_PEM_CERTIFICATE_BLOCK_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def _normalized_cert_payloads(text: str) -> set[str]:
    """Whitespace-normalized PEM certificate blocks contained in ``text``.

    Stripping all whitespace makes the containment comparison robust to
    differing base64 line-wrapping between a host CA file and the bundle.
    """
    return {re.sub(r"\s+", "", block) for block in _PEM_CERTIFICATE_BLOCK_RE.findall(text)}


def _sandbox_bundle_carries_host_cas(sandbox_name: str, config: SandboxctlConfig) -> bool | None:
    """Whether the sandbox's live bundle carries any host-configured CA material.

    The host ``ca_bundle``/``ca_paths`` contents are appended to the bundle
    verbatim at sandbox creation, so presence is an intersection comparison:
    True when the bundle carries *any* of the host certificates (the host CA
    set may have grown after sandbox creation — previously-present material
    being stripped must still be reported), False when the bundle verifiably
    carries none of it (or no host CA sources are configured), and None when
    presence could not be established (unreadable/unparseable host material,
    or the bundle could not be fetched from the sandbox). Used by
    ``_pre_gate_ca_resync`` so the removal note is emitted only when the
    pre-rebuild bundle carried host CA material — a bundle that never
    carried any of it (none of the sources were configured at sandbox
    creation) must not be reported as losing it (#375 review).
    """
    ca_sources: list[Path] = []
    if config.ca_bundle and config.ca_bundle.exists():
        ca_sources.append(config.ca_bundle)
    for ca_path in config.ca_paths:
        if ca_path.exists():
            ca_sources.append(ca_path)
    if not ca_sources:
        return False
    host_payloads: set[str] = set()
    for src in ca_sources:
        try:
            host_payloads |= _normalized_cert_payloads(src.read_text())
        except OSError:
            return None
    if not host_payloads:
        # No parseable PEM certificate blocks in the host material: the
        # intersection comparison cannot establish presence either way.
        return None
    try:
        bundle_text = osh.sandbox_exec_pipe(sandbox_name, "cat /sandbox/.ca-bundle.pem 2>/dev/null")
    except Exception:  # noqa: BLE001 — an unfetchable bundle is unknown, not
        # verifiably free of the host material
        logger.warning("Could not read the CA bundle of %r for the host-CA carriage check", sandbox_name)
        return None
    return bool(host_payloads & _normalized_cert_payloads(bundle_text))


def _ca_resync_skipped_result(reason: str) -> FixResult:
    """FixResult for a pre-gate CA re-sync skipped on unverifiable state (#375 review)."""
    return FixResult(
        success=True,
        name="CA bundle",
        details=(
            f"Sandbox CA freshness could not be verified ({reason}); "
            "/sandbox/.ca-bundle.pem was left untouched — the pre-gate re-sync "
            "rebuilds only on confirmed drift (probe exit 1/4/6), so an "
            "unverifiable bundle cannot lose the host CA contents it carries"
        ),
    )


def _pre_gate_ca_resync(sandbox_name: str, config: SandboxctlConfig) -> FixResult:
    """Platform-only CA re-sync ahead of the fail-closed provider gates (#374).

    The platform-only rebuild truncates ``/sandbox/.ca-bundle.pem`` and
    rebuilds it without the host-configured ``ca_bundle``/``ca_paths``
    material, so it must not run on a bundle whose health cannot be
    established: a sandbox the gates refuse (pre-provider-attachment-record
    sandboxes always refuse) would otherwise permanently lose the host CA
    contents it has carried since creation, while ``/sandbox/.bashrc`` still
    points the TLS env vars at the bundle. Withholding *new* host material
    from a sandbox whose trust state is unverified remains the rule;
    stripping already-installed material is the regression the freshness
    probe here prevents — the rebuild runs only when the probe *confirms*
    drift (exit 1/4/6). Exit 6 (missing public roots) is confirmed drift
    even when the supervisor CA is absent: the probe runs the public-root
    check independently of the supervisor-CA presence (#375 review), and
    the platform-only rebuild does not require the supervisor CA (its
    sources are tolerated with ``|| true``), so a missing supervisor CA
    no longer masks a repairable root loss. A healthy bundle (exit 0) is
    left untouched, and so is every indeterminate state (exit 3/5/7,
    unexpected codes, a probe failure): the read-only report renders
    those as ``?`` (never a pass), and ``--fix`` must not act on them as
    confirmed drift either (#375 review). When drift is confirmed and
    host CA sources are configured, the removal note is emitted only when
    the pre-rebuild bundle carried any of the host CA material (an
    intersection check — the host CA set may have grown after sandbox
    creation), so the result never claims a removal that never happened.
    """
    try:
        outcome = osh.sandbox_exec_pipe_result(sandbox_name, _CA_BUNDLE_PROBE_SCRIPT)
    except Exception as exc:  # noqa: BLE001 — an unreachable probe must not
        # trigger the destructive rebuild: unverifiable state must not strip
        # the host CA contents the bundle may carry
        logger.warning("CA freshness probe failed for %r: %s", sandbox_name, exc)
        return _ca_resync_skipped_result(f"the freshness probe could not run ({exc})")
    if outcome.exit_code == 0:
        return FixResult(
            success=True,
            name="CA bundle",
            details=(
                "Sandbox CA bundle already verifies the live supervisor CA and carries "
                "the sandbox's public roots; left untouched (host CA sources preserved)"
            ),
        )
    if outcome.exit_code not in _CA_DRIFT_EXIT_CODES:
        note = _CA_PROBE_INDETERMINATE_NOTES.get(
            outcome.exit_code,
            f"the freshness probe exited with unexpected code {outcome.exit_code}",
        )
        return _ca_resync_skipped_result(note)
    # Drift confirmed (exit 1/4/6): the removal note below must reflect what
    # the pre-rebuild bundle actually carried, so the host-CA carriage check
    # runs before the rebuild truncates the bundle.
    carries_host_cas = _sandbox_bundle_carries_host_cas(sandbox_name, config)
    result = build_and_inject_ca_bundle(sandbox_name, config, include_host_cas=False)
    if not result.success:
        return result
    if carries_host_cas is True:
        result = FixResult(
            success=True,
            name="CA bundle",
            details=(
                f"{result.details}; note: the platform-only rebuild removed the host CA "
                "contents previously present in the bundle — they are restored only if "
                "the fail-closed provider gates pass, and sandboxes created before "
                "provider attachment recording always fail them (re-associate a profile "
                "via `sandboxctl policy sync` or recreate the sandbox to recover the "
                "host CAs)"
            ),
        )
    elif carries_host_cas is None:
        result = FixResult(
            success=True,
            name="CA bundle",
            details=(
                f"{result.details}; note: whether the bundle carried the host-configured "
                "CA contents before the rebuild could not be verified — if it did, they "
                "were removed and are restored only if the fail-closed provider gates "
                "pass, and sandboxes created before provider attachment recording always "
                "fail them (re-associate a profile via `sandboxctl policy sync` or "
                "recreate the sandbox to recover the host CAs)"
            ),
        )
    return result


# ---------------------------------------------------------------------------
# Registry and orchestration
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 7. MCP OAuth credentials
# ---------------------------------------------------------------------------


class MCPOAuthCheck(CredentialCheck):
    """Validate and inject MCP OAuth credentials from host keychain."""

    @property
    def check_name(self) -> str:
        return "MCP OAuth"

    def _get_configured_servers(self, config: SandboxctlConfig) -> list[str]:
        """Discover MCP servers from profiles."""
        servers: set[str] = set()
        for profile_name in list_profiles(config):
            try:
                profile = load_profile(profile_name, config)
            except Exception:  # noqa: BLE001, S112
                continue
            servers.update(profile.credentials.mcp.servers)
        return sorted(servers)

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        from sandboxctl.mcp_credentials import extract_mcp_credentials

        configured = self._get_configured_servers(config)
        if not configured:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="No MCP servers configured in profiles",
            )

        available = extract_mcp_credentials(configured)
        missing = [s for s in configured if s not in available]
        if missing:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Missing credentials for: {', '.join(missing)}",
                fix_hint="Run: claude mcp login <server-name>",
            )
        return CheckResult(
            passed=True,
            name=self.check_name,
            details=f"{len(available)} server(s) have credentials",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        from sandboxctl.mcp_credentials import stage_mcp_credentials

        configured = self._get_configured_servers(config)
        staged = stage_mcp_credentials(sandbox_name, configured or None)
        if staged:
            return FixResult(
                success=True,
                name=self.check_name,
                details=f"Staged credentials for: {', '.join(staged)}",
            )
        return FixResult(
            success=False,
            name=self.check_name,
            details="No MCP OAuth credentials available in host keychain",
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        return bool(cred_config.mcp.servers)


# ---------------------------------------------------------------------------
# 8. Custom OpenAI-compatible providers
# ---------------------------------------------------------------------------


def _scoped_provider_credentials(
    config: SandboxctlConfig,
    profile: Profile | None,
) -> tuple[dict[str, str], list[str]]:
    """Read the credentials for every in-scope custom provider, without mutating.

    Returns ``(keys, missing)`` where ``keys`` maps provider id to its secret
    and ``missing`` lists human-readable provider/service pairs. Callers use
    this as a preflight so a provider switch cannot reuse the previous
    provider's export when the new credential is absent.
    """
    from sandboxctl.create import _in_scope, _provider_credential_scope

    providers = resolved_custom_providers(config.opencode)
    allowlist, disabled = _provider_credential_scope(config, profile)
    account = credential_account()
    keys: dict[str, str] = {}
    missing: list[str] = []
    for provider_id, provider in providers.items():
        if not _in_scope({provider_id}, allowlist, disabled):
            continue
        key = get_credential(provider.keychain_service, account)
        if key:
            keys[provider_id] = key
        else:
            missing.append(f"{provider_id} ({provider.keychain_service})")
    return keys, missing


class CustomProvidersCheck(CredentialCheck):
    """Validate and inject API keys for custom OpenAI-compatible providers (#178, #205).

    Scoped to the profile's provider allowlist (#240): when ``profile`` is
    given and its effective ``enabled_providers`` (or the host's) is
    non-empty, only the enabled providers' credentials are validated and
    injected; ``disabled_providers`` wins over the allowlist. Providers left
    out of the scope are reported as skipped, not missing. Without a profile
    (host-level doctor) or with an empty allowlist, every configured provider
    is checked — the pre-#240 behavior.
    """

    requires_resolved_profile = True

    @property
    def check_name(self) -> str:
        return "Custom providers"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        providers = resolved_custom_providers(config.opencode)
        if not providers:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="No custom providers configured",
            )
        from sandboxctl.create import _in_scope, _provider_credential_scope

        allowlist, disabled = _provider_credential_scope(config, profile)
        account = credential_account()
        scoped = {provider_id for provider_id in providers if _in_scope({provider_id}, allowlist, disabled)}
        skipped = sorted(set(providers) - scoped)
        # Credential values are used for presence checks only — never reported.
        missing = [
            f"{provider.id} ({provider.keychain_service})"
            for provider_id, provider in providers.items()
            if provider_id in scoped and not get_credential(provider.keychain_service, account)
        ]
        if missing:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=f"Missing credential store entries: {', '.join(missing)}",
                fix_hint="Run: sandboxctl setup",
            )
        details = f"{len(scoped)} custom provider credential(s) present"
        if skipped:
            details += f"; skipped (not enabled for this profile): {', '.join(skipped)}"
        return CheckResult(
            passed=True,
            name=self.check_name,
            details=details,
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        providers = resolved_custom_providers(config.opencode)
        if not providers:
            return FixResult(
                success=True,
                name=self.check_name,
                details="No custom providers configured",
            )
        from sandboxctl.create import (
            _assert_live_provider_env_ownership,
            _in_scope,
            _provider_api_key_env,
            _provider_credential_scope,
        )

        allowlist, disabled = _provider_credential_scope(config, profile)
        scoped = {provider_id for provider_id in providers if _in_scope({provider_id}, allowlist, disabled)}
        skipped = sorted(set(providers) - scoped)
        agent = profile.agent if profile is not None else None

        # Direct callers (and the doctor orchestration preflight) must not
        # inject a new key into a variable the live config still assigns to a
        # different provider/endpoint. The orchestration path checks this
        # before any check runs; keep the same guard at the injection point.
        if profile is not None:
            try:
                _assert_live_provider_env_ownership(sandbox_name, config, profile, agent)
            except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
                return FixResult(
                    success=False,
                    name=self.check_name,
                    details=f"{exc} No credentials were changed.",
                )

        # Read every required credential BEFORE mutating the sandbox. A
        # provider switch that reused an env var (A -> B, both using KEY)
        # would leave A's key exported under KEY. The configuration layer now
        # rejects reuse across all configured providers, but keep this
        # preflight: a missing key must abort before any export or config
        # change, never fall back to the previous provider's secret.
        scoped_keys, missing = _scoped_provider_credentials(config, profile)
        if missing:
            return FixResult(
                success=False,
                name=self.check_name,
                details=(
                    f"Missing credential store entries: {', '.join(missing)}. "
                    "No credentials were changed and no agent config will be pushed; "
                    "run: sandboxctl setup"
                ),
            )

        # Inject first, revoke nothing here. Out-of-scope exports are removed
        # by _reconcile_provider_env_exports only after the regenerated agent
        # config has been pushed: revoking a still-referenced variable before
        # the push would break the old config if the push failed. Each upsert
        # is atomic, and env names are unique per configured provider, so a
        # partially failed batch cannot hand one provider another provider's
        # key. The caller aborts the config push when this fix fails.
        injected: list[str] = []
        for provider_id, provider in providers.items():
            if provider_id not in scoped:
                continue
            # Upsert (replace-on-change) so rotated credentials propagate to
            # running sandboxes instead of being skipped by a stale export.
            # pi uses the endpoint-versioned name, matching its models.json.
            env_var = _provider_api_key_env(provider, agent)
            upsert_bashrc_export(sandbox_name, env_var, scoped_keys[provider_id])
            injected.append(env_var)
        details = f"Injected env var(s): {', '.join(injected)}"
        if skipped:
            details += f"; skipped (not enabled for this profile): {', '.join(skipped)}"
        return FixResult(
            success=True,
            name=self.check_name,
            details=details,
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        # Custom providers come from opencode config, not profile credentials.
        return True


class ProviderModelDriftCheck(CredentialCheck):
    """Warn when custom provider model lists drift between config.toml and the host opencode config (#231).

    The host opencode config (``~/.config/opencode``) is the single source of
    truth for a declared provider's model list and per-model metadata; the
    config.toml ``models`` allowlist is only a fallback. Drift between the two
    is surfaced here so it can be reconciled — the check never fails, because
    create-time behavior is well-defined (the host config wins, with a
    create-time warning of its own).
    """

    @property
    def check_name(self) -> str:
        return "Provider model drift"

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        from sandboxctl.create import host_provider_model_entries, load_host_opencode_config

        providers = resolved_custom_providers(config.opencode)
        if not providers:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="No custom providers configured",
            )
        host_models = host_provider_model_entries(load_host_opencode_config())
        if not host_models:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="No host opencode config model lists — config.toml model lists are authoritative",
            )
        drifted = [
            provider_id
            for provider_id, provider in providers.items()
            if provider_id in host_models and provider.models and set(provider.models) != set(host_models[provider_id])
        ]
        if drifted:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details=(
                    "Model lists differ from the host opencode config for: "
                    f"{', '.join(drifted)} — the host opencode config wins at create time"
                ),
                fix_hint="Align [opencode.custom_providers] models with the host opencode config",
            )
        return CheckResult(
            passed=True,
            name=self.check_name,
            details="Custom provider model lists agree with the host opencode config",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        # Informational only: drift is resolved by editing the host config or
        # config.toml, never by an automated sandbox mutation.
        return FixResult(
            success=True,
            name=self.check_name,
            details="No automated fix — align the model lists in config.toml or the host opencode config",
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        # Mirrors CustomProvidersCheck: custom providers come from opencode
        # config, not profile credentials.
        return True


class MlflowCheck(CredentialCheck):
    """Validate the MLflow tracking server when any profile opts in (#194).

    opencode-only: a profile setting ``mlflow = true`` with
    ``agent = "pi"`` is flagged, since pi has no MLflow integration.
    """

    @property
    def check_name(self) -> str:
        return "MLflow tracking"

    def _enabled_profiles(self, config: SandboxctlConfig) -> list[Profile]:
        profiles: list[Profile] = []
        for profile_name in list_profiles(config):
            try:
                profile = load_profile(profile_name, config)
            except Exception:  # noqa: BLE001, S112
                continue
            if profile.mlflow:
                profiles.append(profile)
        return profiles

    def check(self, config: SandboxctlConfig, profile: Profile | None = None) -> CheckResult:
        enabled = self._enabled_profiles(config)
        if not enabled:
            return CheckResult(
                passed=True,
                name=self.check_name,
                details="Not enabled (no profile sets mlflow = true)",
            )
        pi_profiles = [p.name for p in enabled if p.agent == "pi"]
        if pi_profiles:
            return CheckResult(
                passed=False,
                name=self.check_name,
                details=(
                    "MLflow tracking requires opencode; profile(s) "
                    f"{', '.join(sorted(pi_profiles))} set mlflow = true with agent = 'pi' "
                    "(the setting is ignored for pi)"
                ),
                fix_hint='Remove mlflow = true from the pi profile(s) or switch them to agent = "opencode"',
            )
        from sandboxctl import mlflow_cmd

        if config.mlflow.managed:
            if mlflow_cmd.is_mlflow_running():
                return CheckResult(
                    passed=True,
                    name=self.check_name,
                    details="Managed MLflow tracking server is running",
                )
            return CheckResult(
                passed=False,
                name=self.check_name,
                details="Managed MLflow tracking server is down",
                fix_hint="Run: sandboxctl mlflow start",
            )
        if mlflow_cmd.check_mlflow_health(config.mlflow.tracking_uri):
            return CheckResult(
                passed=True,
                name=self.check_name,
                details=f"External MLflow server reachable at {config.mlflow.tracking_uri}",
            )
        return CheckResult(
            passed=False,
            name=self.check_name,
            details=f"External MLflow server ({config.mlflow.tracking_uri}) is not reachable",
            fix_hint="Start the external MLflow server or fix its [mlflow] tracking_uri",
        )

    def fix(self, sandbox_name: str, config: SandboxctlConfig, profile: Profile | None = None) -> FixResult:
        # The tracking server is host-side; doctor cannot inject it. The
        # env var itself is (re)written by create/doctor's opencode config
        # refresh path.
        return FixResult(
            success=False,
            name=self.check_name,
            details=(
                "MLflow runs on the host — start it with `sandboxctl mlflow start` (managed) or fix the external server"
            ),
        )

    def required_by(self, cred_config: CredentialConfig) -> bool:
        # Not a per-profile credential: its check is profile-independent
        # (driven by [mlflow] config), so it never gates profile readiness.
        return False


ALL_CHECKS: list[CredentialCheck] = [
    GitHubPATCheck(),
    GitLabPATCheck(),
    GCloudADCCheck(),
    GWSCredentialCheck(),
    SSHKeyCheck(),
    CABundleCheck(),
    MCPOAuthCheck(),
    CustomProvidersCheck(),
    ProviderModelDriftCheck(),
    MlflowCheck(),
]


# ---------------------------------------------------------------------------
# Remote MCP auth status (#239/#242 lifecycle)
# ---------------------------------------------------------------------------


@dataclass
class RemoteMcpStatus:
    """Outcome of the remote-MCP auth check for one sandbox.

    The check is advisory: ``not_connected`` servers are surfaced with the
    exact ``sandboxctl mcp-auth`` remediation, but the doctor run never
    fails because of them (auth needs an interactive browser handshake).
    ``error`` is set when the sandbox/config could not be probed at all or
    when ``opencode mcp list`` failed, so unknown status is never reported as
    "not connected".
    """

    declared: list[str] = field(default_factory=list)
    not_connected: list[str] = field(default_factory=list)
    error: str | None = None
    # Sources that could not be read. Non-empty with no ``error`` means the
    # declaration set is partial-unknown: some servers are reported, but the
    # failed source may add more (M4).
    unknown_sources: list[str] = field(default_factory=list)
    # Non-authoritative sources used because the sandbox config was unreadable
    # (for example "profile", "host"). Always surfaced to the user (M5).
    fallback_sources: list[str] = field(default_factory=list)


def remote_mcp_servers_from_fragment(fragment: dict | None) -> list[str]:
    """Names of remote MCP servers declared in an ``[opencode.config]`` fragment.

    Handles the flat V1 ``mcp`` shape (``mcp.<server> = {type = "remote",
    ...}``) defensively: a missing/non-dict ``mcp`` section, non-dict
    entries, or entries without ``type = "remote"`` (e.g. local/stdio
    servers) are ignored rather than raising.
    """
    if not isinstance(fragment, dict):
        return []
    mcp = fragment.get("mcp")
    if not isinstance(mcp, dict):
        return []
    servers: list[str] = []
    for name, spec in mcp.items():
        if isinstance(spec, dict) and spec.get("type") == "remote":
            servers.append(str(name))
    return servers


def _declared_from_profile(sandbox_name: str, config: SandboxctlConfig) -> list[str]:
    """Remote MCP servers declared by the sandbox's associated profile, if any."""
    try:
        from sandboxctl.policy import resolve_policy_profile

        profile_name = resolve_policy_profile(sandbox_name, config)
        if profile_name is None:
            return []
        profile = load_profile(profile_name, config)
    except Exception:  # noqa: BLE001 — no profile / load failure reads as none
        return []
    return remote_mcp_servers_from_fragment(profile.opencode.config)


def _declared_from_host() -> list[str]:
    """Remote MCP servers declared in the HOST opencode config (fallback only).

    The sandbox's staged/effective config is authoritative; the host config is
    consulted only when that probe is unreadable, and callers mark the
    fallback (M5).
    """
    try:
        from sandboxctl.mcp_auth import host_mcp_servers

        return host_mcp_servers(remote_only=True)
    except Exception:  # noqa: BLE001 — unreadable host config = no knowledge
        return []


def _declared_in_sandbox(sandbox_name: str) -> list[str] | None:
    """Remote MCP servers declared by the sandbox's effective config (M5).

    Returns None when the probe could not be run or neither source could be
    parsed — distinct from ``[]`` ("read successfully, nothing declared") so a
    failed probe is never reported as "no servers declared".
    """
    from sandboxctl.mcp_auth import probe_sandbox_mcp_state

    state = probe_sandbox_mcp_state(sandbox_name)
    if state is None:
        return None
    return state.names(remote_only=True)


def check_remote_mcp_auth(sandbox_name: str, config: SandboxctlConfig) -> RemoteMcpStatus:
    """Compare declared remote MCP servers with their live connection status.

    The sandbox's actual staged/effective configuration (live
    ``OPENCODE_CONFIG_CONTENT`` plus the staged config file) is authoritative.
    The associated profile and the current host config are used only as
    explicitly-marked fallbacks when the sandbox state is unreadable; a
    readable sandbox config that omits a server is not overridden (M5).
    Connection status comes from ``opencode mcp list`` inside the sandbox,
    reusing mcp-auth's parser. Never raises and never prints tokens.
    """
    from sandboxctl.mcp_auth import probe_sandbox_mcp_state

    status = RemoteMcpStatus()
    state = probe_sandbox_mcp_state(sandbox_name)
    profile_declared = _declared_from_profile(sandbox_name, config)
    host_declared = _declared_from_host()

    if state is None:
        # The sandbox config is entirely unreadable. Fall back to what the
        # profile/host declare, but mark every source so the user knows the
        # answer is not authoritative.
        declared = sorted(set(profile_declared) | set(host_declared))
        status.unknown_sources = ["sandbox config"]
        if profile_declared:
            status.fallback_sources.append("profile")
        if host_declared:
            status.fallback_sources.append("host")
        if not declared:
            status.error = (
                "could not read the sandbox's opencode MCP configuration "
                "(OPENCODE_CONFIG_CONTENT and staged config probe failed); "
                "declared servers unknown"
            )
            return status
    else:
        declared = state.names(remote_only=True)
        if not state.complete:
            # Partial read: keep what the readable source declared and add the
            # fallback sources, but report the unknown source instead of
            # silently dropping it (M4).
            declared = sorted(set(declared) | set(profile_declared) | set(host_declared))
            status.unknown_sources = list(state.unknown_sources)
            if profile_declared:
                status.fallback_sources.append("profile")
            if host_declared:
                status.fallback_sources.append("host")

    if not declared:
        if status.unknown_sources:
            # Partial read with no known declarations: report unknown, never
            # a false "no servers declared" (M4).
            status.error = (
                "could not read the sandbox's opencode MCP configuration "
                f"({', '.join(status.unknown_sources)} probe failed); declared servers unknown"
            )
        return status
    status.declared = declared

    list_script = "source /sandbox/.bashrc 2>/dev/null\nopencode mcp list 2>&1"
    try:
        outcome = osh.sandbox_exec_pipe_result(sandbox_name, list_script)
    except Exception as exc:  # noqa: BLE001 — unreachable sandbox / missing CLI
        status.error = f"could not run 'opencode mcp list' in the sandbox: {exc}"
        return status
    if outcome.exit_code != 0:
        # A failed listing says nothing about connection state. Never turn its
        # (possibly error-text) output into a false "not connected" verdict.
        status.error = (
            f"'opencode mcp list' failed in the sandbox (exit {outcome.exit_code}); "
            "remote MCP connection status unknown"
        )
        return status

    list_output = outcome.stdout + "\n" + outcome.stderr
    from sandboxctl.mcp_auth import mcp_server_connected

    status.not_connected = [server for server in declared if not mcp_server_connected(list_output, server)]
    return status


# ---------------------------------------------------------------------------
# Inbound SSH (alias resolution + keepalive)
# ---------------------------------------------------------------------------


def check_inbound_ssh(sandbox_name: str) -> CheckResult:
    """Check that the sandbox's inbound SSH alias resolves from this host.

    Probes both alias shapes OpenShell has used (``openshell-<name>`` and the
    workspace-scoped ``openshell-<name>.<workspace>``) via
    ``health.resolve_ssh_host`` and reports which alias is live. The probe is
    strict: a permissive ``StrictHostKeyChecking=no`` diagnostic would record
    and pre-trust the key before the repair path does.
    """
    from sandboxctl.health import resolve_ssh_host

    try:
        alias = resolve_ssh_host(sandbox_name, strict=True)
    except osh.SshAliasAmbiguityError as exc:
        return CheckResult(
            passed=False,
            name="Inbound SSH",
            details=str(exc),
            fix_hint=(
                f"Run: sandboxctl doctor {sandbox_name} --fix (regenerates the block and adds the "
                "ownership marker when no colliding sandbox exists); if a sandbox with the colliding "
                "name exists, add the marker manually"
            ),
        )
    if alias is not None:
        return CheckResult(
            passed=True,
            name="Inbound SSH",
            details=f"SSH alias resolved: {alias}",
        )
    return CheckResult(
        passed=False,
        name="Inbound SSH",
        details=(
            f"No SSH alias for sandbox '{sandbox_name}' resolved "
            "(neither openshell-<name> nor openshell-<name>.<workspace> is reachable)"
        ),
        fix_hint=(
            f"Run: sandboxctl doctor {sandbox_name} --fix (regenerates ~/.config/openshell/ssh_config "
            "and trusts the host key on first connect)"
        ),
    )


def live_sandbox_names(config: SandboxctlConfig) -> frozenset[str] | None:
    """All sandbox names across configured gateways, or None if ambiguous.

    Migration must fail closed: an unreachable gateway could hide a sandbox
    whose name collides with a dotted alias, so an incomplete union never
    authorizes attribution. A name reported more than once (the same name in
    two workspaces/gateways) makes the alias scope ambiguous too, so that also
    yields None.

    The shared ``~/.config/openshell/ssh_config`` spans workspaces, so every
    listing must cover all workspaces on the endpoint. The gateway-endpoint
    override (see :data:`sandboxctl.openshell.GATEWAY_ENDPOINT_ENV`) reroutes
    every call to one endpoint, which makes the union impossible to prove:
    return None instead of querying the same endpoint repeatedly. An older CLI
    that rejects ``--all-workspaces`` raises ``SandboxError``, which also
    yields None (no attribution).
    """
    from sandboxctl import gateways

    if osh.GATEWAY_ENDPOINT_ENV in os.environ:
        return None

    counts: dict[str, int] = {}
    try:
        for target in gateways.gateway_targets(config):
            for name in osh.sandbox_names(target, all_workspaces=True):
                counts[name] = counts.get(name, 0) + 1
    except (osh.SandboxError, OSError, subprocess.SubprocessError):
        return None
    if any(count > 1 for count in counts.values()):
        return None
    return frozenset(counts)


def fix_inbound_ssh(
    sandbox_name: str,
    *,
    live_names: frozenset[str] | None = None,
) -> FixResult:
    """Regenerate the SSH block, trust the host key, and verify the alias."""
    try:
        # Fetch the snippet first: it resolves the sandbox's gateway and lets
        # us reject an unusable block before it replaces a working one.
        snippet = osh.sandbox_ssh_config(sandbox_name)
        snippet_aliases = osh.ssh_snippet_aliases(snippet, sandbox_name)
        if not snippet_aliases:
            return FixResult(
                success=False,
                name="Inbound SSH",
                details=(
                    "SSH config unchanged; gateway snippet does not contain a recognizable managed "
                    "Host block; upgrade openshell or fix the block manually"
                ),
            )
        if not osh.ssh_snippet_pins_host_key(snippet, sandbox_name):
            return FixResult(
                success=False,
                name="Inbound SSH",
                details=(
                    "SSH config unchanged; gateway snippet does not pin the host key; "
                    "upgrade openshell or fix the block manually"
                ),
            )
        changed, aliases = osh.apply_local_ssh_config(sandbox_name, snippet, live_names=live_names)
        osh.ensure_ssh_keepalive()
    except osh.SshAliasAmbiguityError as exc:
        return FixResult(
            success=False,
            name="Inbound SSH",
            details=str(exc),
        )
    except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
        return FixResult(
            success=False,
            name="Inbound SSH",
            details=f"SSH config re-sync failed: {exc}",
        )

    state = "updated" if changed else "already current"
    if not aliases:
        return FixResult(
            success=False,
            name="Inbound SSH",
            details=f"SSH config {state}; re-sync produced no usable alias (see the warning)",
        )
    verified_alias, detail = osh.tofu_ssh_host_keys(aliases, config_block=snippet)
    if verified_alias is None:
        return FixResult(success=False, name="Inbound SSH", details=f"SSH config {state}; {detail}")

    # The snippet probe runs with -F, so it proves the regenerated block works
    # in isolation. Comparing the effective settings of the ambient config
    # against the snippet proves the alias resolves to the same host through
    # ~/.ssh/config (Include/order), and the strict probe proves the host key
    # verifies on that path.
    compared = (
        "hostname",
        "port",
        "user",
        "proxycommand",
        "userknownhostsfile",
        "stricthostkeychecking",
        "hostkeyalias",
        "globalknownhostsfile",
        "verifyhostkeydns",
        "controlmaster",
        "controlpath",
    )
    snippet_settings = osh.ssh_effective_settings(verified_alias, config_block=snippet)
    effective_settings = osh.ssh_effective_settings(verified_alias)
    if (
        snippet_settings is None
        or effective_settings is None
        or any(snippet_settings.get(key) != effective_settings.get(key) for key in compared)
    ):
        return FixResult(
            success=False,
            name="Inbound SSH",
            details=(
                f"SSH config {state}; {detail}; effective SSH config shadows the managed block; "
                "check ~/.ssh/config Include/order"
            ),
        )

    strict_ok, strict_detail = osh.strict_probe_ssh_alias(verified_alias)
    if not strict_ok:
        return FixResult(
            success=False,
            name="Inbound SSH",
            details=(
                f"SSH config {state}; {detail}; {strict_detail}; check that ~/.ssh/config Includes "
                "~/.config/openshell/ssh_config and that no earlier Host block shadows the alias"
            ),
        )
    return FixResult(
        success=True,
        name="Inbound SSH",
        details=f"SSH config {state}; {detail}; {strict_detail} (alias {verified_alias})",
    )


# ---------------------------------------------------------------------------
# Herdr cockpit diagnostics (#316)
# ---------------------------------------------------------------------------

#: Symbols for the advisory herdr lines. herdr is optional, so the section
#: reports states instead of pass/fail: ``ok`` (healthy), ``info``
#: (informational — e.g. herdr not installed), ``warn`` (actionable, but
#: never a doctor failure).
_HERDR_SYMBOLS = {"ok": "✓", "info": "i", "warn": "!"}


@dataclass(frozen=True)
class HerdrDoctorLine:
    """One advisory line of the doctor herdr section (#316).

    herdr is optional: every line is advisory and the section never
    changes the doctor exit status. ``severity`` (``ok``/``info``/``warn``)
    picks the rendered symbol; ``fix_hint`` renders as an indented
    ``Fix:`` line, like :attr:`CheckResult.fix_hint`.
    """

    severity: str
    message: str
    fix_hint: str | None = None


@dataclass(frozen=True)
class HerdrChannel:
    """The install channel a resolved herdr binary path came from (#316).

    ``managed`` marks package-manager channels (Homebrew/mise/nix): their
    binaries must be updated through the package manager, never
    ``herdr update`` — the update discipline doctor reports.
    """

    name: str
    managed: bool
    update_command: str | None = None


def detect_herdr_channel(binary_path: str | Path) -> HerdrChannel:
    """Classify a resolved herdr binary path by its install channel (#316).

    Symlinks are resolved first (``realpath``): a Homebrew install appears
    on PATH as ``/opt/homebrew/bin/herdr``, and only the resolved Cellar
    path identifies the channel. Doc-derived channels:

    - Homebrew Cellar (``.../Cellar/herdr/...``, covering
      ``/opt/homebrew``, ``/usr/local``, and linuxbrew prefixes)
    - mise (``.../.mise/...`` or ``.../mise/installs|shims/...``)
    - nix store (``/nix/store/...``)
    - anything else reads as a direct install (install script, manual
      binary) — the one channel where herdr's own updater applies.
    """
    real = os.path.realpath(str(binary_path))
    if "/Cellar/" in real:
        return HerdrChannel("homebrew", True, "brew upgrade herdr")
    if "/.mise/" in real or "/mise/installs/" in real or "/mise/shims/" in real:
        return HerdrChannel("mise", True, "mise upgrade herdr")
    if real.startswith("/nix/store/"):
        return HerdrChannel("nix", True, "nix profile upgrade --all")
    return HerdrChannel("direct", False, None)


def render_herdr_doctor_lines(lines: list[HerdrDoctorLine], echo: Callable[..., object]) -> None:
    """Render advisory herdr lines with the doctor section symbols."""
    for line in lines:
        symbol = _HERDR_SYMBOLS.get(line.severity, "!")
        echo(f"  {symbol} {line.message}")
        if line.fix_hint:
            echo(f"    Fix: {line.fix_hint}")


def _resolve_herdr_channel(client: object, binary_path: str | Path | None) -> HerdrChannel | None:
    """The client binary's install channel, when the path can be resolved.

    Prefers an explicit ``binary_path`` (tests); otherwise asks a
    ``CliHerdrClient`` for its resolved binary (``resolve_binary``), which
    honors the configured ``[herdr] binary`` the same way the version gate
    does. ``None`` means the channel is unknown — never guessed.
    """
    path: str | Path | None = binary_path
    if path is None:
        resolver = getattr(client, "resolve_binary", None)
        if callable(resolver):
            path = resolver()
    if not path:
        return None
    return detect_herdr_channel(path)


def _herdr_channel_note(channel: HerdrChannel | None) -> str:
    """The channel suffix for the healthy-binary line."""
    return f" (channel: {channel.name})" if channel is not None else ""


def _herdr_upgrade_hint(channel: HerdrChannel | None, install_url: str) -> str:
    """Channel-tailored upgrade guidance (#316 review).

    Package-manager installs must update through their package manager —
    never ``herdr update``; a direct install may use herdr's own updater;
    an unknown channel gets the neutral install page.
    """
    if channel is None:
        return f"Upgrade herdr — see {install_url}"
    if not channel.managed:
        return f"Upgrade with `herdr update` or reinstall — see {install_url}"
    return (
        f"Upgrade with `{channel.update_command}` — {channel.name} installs update via "
        f"{channel.name} only, never `herdr update` (see {install_url})"
    )


def check_herdr(
    config: SandboxctlConfig,
    *,
    client: HerdrClient | None = None,
    binary_path: str | Path | None = None,
) -> list[HerdrDoctorLine]:
    """Host-level herdr check for the default doctor run (#316).

    Advisory by contract — herdr is optional, so the lines never change
    the doctor exit status and an absent binary is *informational*, not a
    failure. The check talks only to the local binary and its local
    session socket (``--version`` and ``status server --json``): no
    network calls. Server readiness is parsed as data (the payload's
    ``running``/``version``/``server_binary_stale``), never exit codes
    (#313), and "binary/version unavailable" is reported separately from
    "server not running". The version floor is the configured
    ``[herdr] min_version`` (via :func:`default_herdr_client` /
    :func:`herdr_client_kwargs`) — never a hardcoded constant.
    """
    try:
        return _check_herdr_lines(config, client=client, binary_path=binary_path)
    except Exception as exc:  # noqa: BLE001 — advisory: doctor must never crash
        logger.warning("herdr doctor check failed: %s", exc)
        return [HerdrDoctorLine("warn", f"herdr check could not run: {exc}")]


def _check_herdr_lines(
    config: SandboxctlConfig,
    *,
    client: HerdrClient | None,
    binary_path: str | Path | None,
) -> list[HerdrDoctorLine]:
    from sandboxctl import herdr_workspace
    from sandboxctl.herdr import (
        HERDR_INSTALL_URL,
        HerdrBinaryMissingError,
        HerdrError,
        HerdrSyntaxError,
        HerdrVersionError,
    )
    from sandboxctl.redaction import redact_text

    if client is None:
        client = herdr_workspace.default_herdr_client(config)
    lines: list[HerdrDoctorLine] = []

    # Resolve the install channel BEFORE the version gate (#316 review):
    # the channel only needs the binary path, and the below-floor guidance
    # must be tailored to it (brew/mise/nix update via their package
    # manager; a direct install may use `herdr update`).
    channel = _resolve_herdr_channel(client, binary_path)

    # 1. Binary presence + version floor. An absent binary is the one
    #    informational outcome: herdr is optional and the cockpit simply
    #    cannot be used until it is installed.
    version: str | None = None
    try:
        version = client.ensure_available()
    except HerdrBinaryMissingError as exc:
        return [
            HerdrDoctorLine(
                "info",
                "herdr is not installed (optional — the --herdr cockpit needs it)",
                fix_hint=exc.message,
            )
        ]
    except HerdrVersionError as exc:
        # Below the configured floor: the structured fields build the
        # message, and the upgrade hint follows the install channel.
        detail = (
            f"herdr {exc.installed} is older than the required floor {exc.floor}"
            if exc.installed and exc.floor
            else exc.message
        )
        lines.append(HerdrDoctorLine("warn", detail, fix_hint=_herdr_upgrade_hint(channel, HERDR_INSTALL_URL)))
    except HerdrSyntaxError as exc:
        lines.append(
            HerdrDoctorLine(
                "warn",
                f"herdr rejected `--version` (exit 2): {exc.message}",
                fix_hint=_herdr_upgrade_hint(channel, HERDR_INSTALL_URL),
            )
        )
    except HerdrError as exc:
        # Version output unreadable (e.g. unparsable `--version` output):
        # a binary/version problem, reported before — and separately from —
        # any server state.
        lines.append(
            HerdrDoctorLine(
                "warn",
                f"herdr version could not be read ({exc.code}: {exc.message})",
                fix_hint=_herdr_upgrade_hint(channel, HERDR_INSTALL_URL),
            )
        )
    else:
        lines.append(HerdrDoctorLine("ok", f"herdr {version} installed{_herdr_channel_note(channel)}"))
        if channel is not None and channel.managed:
            lines.append(
                HerdrDoctorLine(
                    "info",
                    f"herdr is a {channel.name} install — update it with "
                    f"`{channel.update_command}` (package-manager installs never use `herdr update`)",
                )
            )

    # 2. Server state — data, never exit codes. Still attempted when the
    #    version check failed: a below-floor binary may answer `status
    #    server`, and whatever happens is reported as its own line.
    stale = False
    try:
        status = client.server_status()
    except HerdrError as exc:
        # Redacted defense in depth: herdr messages may quote CLI output.
        lines.append(
            HerdrDoctorLine(
                "warn",
                f"herdr server state could not be read ({exc.code}: {redact_text(exc.message)})",
                fix_hint=f"Upgrade herdr and retry — see {HERDR_INSTALL_URL}",
            )
        )
    else:
        if status.running:
            version_note = f", server {status.version}" if status.version else ""
            lines.append(
                HerdrDoctorLine(
                    "ok",
                    f"herdr server running on session '{herdr_workspace.HERDR_COCKPIT_SESSION}'{version_note}",
                )
            )
            if status.binary_stale:
                stale = True
                lines.append(
                    HerdrDoctorLine(
                        "warn",
                        "herdr server binary is stale (server_binary_stale: the running "
                        "server predates the CLI binary)",
                        fix_hint=(
                            "Update herdr, then restart the server so it runs the current "
                            f"binary — see {HERDR_INSTALL_URL}"
                        ),
                    )
                )
        else:
            lines.append(
                HerdrDoctorLine(
                    "warn",
                    f"herdr server is not running (status: {status.status})",
                    fix_hint=(
                        "Start it: "
                        f"herdr --session {herdr_workspace.HERDR_COCKPIT_SESSION} server "
                        f"(see {HERDR_INSTALL_URL})"
                    ),
                )
            )

    # 3. Update discipline (#316): a package-manager install, or a stale
    #    server binary, must be updated through the channel — never
    #    `herdr update`.
    if stale:
        channel = _resolve_herdr_channel(client, binary_path)
        if channel is not None and channel.managed:
            lines[-1] = replace(
                lines[-1],
                fix_hint=(
                    f"Update with `{channel.update_command}` (never `herdr update`), then restart "
                    "the server so it runs the current binary"
                ),
            )
    return lines


def herdr_manifests_parity(
    config: SandboxctlConfig,
    *,
    client: HerdrClient | None = None,
    expected: Sequence[str] | None = None,
) -> list[HerdrDoctorLine]:
    """Report which agent kinds the herdr server can detect (#316).

    The server's detection manifests are compared against the agent kinds
    sandboxctl cockpits launch (:data:`SUPPORTED_AGENTS` — ``pi`` and
    ``opencode``): a missing manifest means detection for that kind's
    panes cannot work, which is exactly the failure that bites silently
    at cockpit time. Advisory, like every herdr line.
    """
    from sandboxctl import herdr_workspace
    from sandboxctl.herdr import HERDR_INSTALL_URL, HerdrError
    from sandboxctl.models import SUPPORTED_AGENTS

    if client is None:
        client = herdr_workspace.default_herdr_client(config)
    if expected is None:
        expected = SUPPORTED_AGENTS
    try:
        manifests = client.agent_manifests()
    except HerdrError as exc:
        return [
            HerdrDoctorLine(
                "warn",
                f"herdr agent manifests could not be read ({exc.code}: {exc.message})",
                fix_hint=f"Upgrade herdr so the server carries every manifest — see {HERDR_INSTALL_URL}",
            )
        ]
    kinds = sorted({manifest.kind for manifest in manifests})
    missing = [kind for kind in expected if kind not in kinds]
    if missing:
        return [
            HerdrDoctorLine(
                "warn",
                f"herdr agent manifests missing: {', '.join(missing)} — agent detection for those panes cannot work",
                fix_hint=f"Update herdr (see {HERDR_INSTALL_URL}) so the server carries every manifest",
            ),
            HerdrDoctorLine("info", f"available agent kinds: {', '.join(kinds) if kinds else 'none'}"),
        ]
    extra = len(kinds) - len(set(expected))
    extra_note = f" (+{extra} more kind{'s' if extra != 1 else ''})" if extra > 0 else ""
    return [HerdrDoctorLine("ok", f"herdr agent manifests present: {', '.join(sorted(expected))}{extra_note}")]


def _herdr_agent_details(
    sandbox_name: str,
    pane_id: str,
    entry: AgentListEntry,
    client: HerdrClient,
) -> list[HerdrDoctorLine]:
    """The per-pane agent summary: `agent get` facts + `agent explain` trail.

    The verbs are pane-keyed per the #314 docs (``agent get|explain
    <pane>``), so the listing's key — :attr:`AgentListEntry.key`, the pane
    when the payload carries one — is what gets inspected. Only non-secret
    detection facts are ever rendered (kind, state, manifest
    source/version, conclusion, steps), and every herdr-sourced free text
    passes through :func:`sandboxctl.redaction.redact_text`: the explain
    trail may echo pane process argv/env.
    """
    from sandboxctl.herdr import AGENT_NOT_FOUND, HERDR_UNEXPECTED_FAILURE, HerdrError
    from sandboxctl.redaction import redact_text

    key = entry.key
    try:
        detection = client.agent_get(key)
    except HerdrError as exc:
        if exc.code == AGENT_NOT_FOUND:
            return [
                HerdrDoctorLine("info", f"{sandbox_name} pane {pane_id}: the detected agent is gone (agent_not_found)")
            ]
        return [
            HerdrDoctorLine(
                "warn",
                f"{sandbox_name} pane {pane_id}: the agent detection could not be read "
                f"({exc.code}: {redact_text(exc.message)})",
            )
        ]
    explanation = None
    explain_error = None
    try:
        explanation = client.agent_explain(key)
    except HerdrError as exc:
        explain_error = exc
    kind = detection.kind or "unknown kind"
    state = detection.state or "unknown state"
    # Live `agent get` (AgentInfo) carries no manifest; the explain object
    # does, so use it as the fallback instead of reporting "unknown".
    manifest_source = detection.manifest_source or (explanation.manifest_source if explanation is not None else None)
    manifest_version = detection.manifest_version or (explanation.manifest_version if explanation is not None else None)
    manifest = " ".join(part for part in (manifest_source, manifest_version) if part) or "manifest unknown"
    lines = [
        HerdrDoctorLine(
            "ok",
            redact_text(f"{sandbox_name} pane {pane_id}: agent {kind} (state: {state}, manifest: {manifest})"),
        )
    ]
    if explanation is None:
        code = explain_error.code if explain_error is not None else HERDR_UNEXPECTED_FAILURE
        message = explain_error.message if explain_error is not None else "no explanation"
        lines.append(
            HerdrDoctorLine(
                "warn",
                f"{sandbox_name} pane {pane_id}: agent explanation unavailable ({code}: {redact_text(message)})",
            )
        )
        return lines
    summary = explanation.conclusion or "no conclusion reported"
    trail = " → ".join(explanation.steps)
    detail = f"{summary} ({trail})" if trail else summary
    # The conclusion/steps may echo pane process argv/env — always redacted.
    lines.append(HerdrDoctorLine("info", redact_text(f"{sandbox_name} pane {pane_id}: detection: {detail}")))
    return lines


def herdr_agent_summary(
    config: SandboxctlConfig,
    sandbox_name: str,
    *,
    client: HerdrClient | None = None,
) -> list[HerdrDoctorLine]:
    """Per-cockpit-pane agent detection summary for one sandbox (#316).

    The ``doctor --herdr`` flow: map the sandbox's recorded workspace,
    verify it (liveness as data), then report each pane's detected agent —
    manifest source/version and final state from ``agent get``, plus the
    detection trail from ``agent explain``. Every unavailability is an
    actionable advisory line: no workspace recorded, herdr absent, server
    down, dead panes, or an unreadable agent state. Never raises for
    herdr or association-store failures, and never renders secrets.
    """
    from sandboxctl import herdr_workspace
    from sandboxctl.associations import AssociationStoreError
    from sandboxctl.herdr import HerdrError
    from sandboxctl.herdr_workspace import inspect_herdr_workspace, lookup_herdr_workspace

    if client is None:
        client = herdr_workspace.default_herdr_client(config)
    try:
        mapping = lookup_herdr_workspace(config, sandbox_name)
    except AssociationStoreError as exc:
        return [HerdrDoctorLine("warn", f"{sandbox_name}: the association store is damaged: {exc}")]
    if mapping is None:
        return [
            HerdrDoctorLine(
                "info",
                f"{sandbox_name}: no herdr workspace recorded (open the sandbox with --herdr to create one)",
            )
        ]
    try:
        client.ensure_available()
        status = client.server_status()
    except HerdrError as exc:
        from sandboxctl.redaction import redact_text

        return [HerdrDoctorLine("warn", f"{sandbox_name}: herdr is unavailable: {redact_text(exc.message)}")]
    if not status.running:
        return [
            HerdrDoctorLine(
                "warn",
                f"{sandbox_name}: herdr server is not running (status: {status.status})",
                fix_hint=(
                    f"Start it (second terminal): herdr --session {herdr_workspace.HERDR_COCKPIT_SESSION} server"
                ),
            )
        ]
    try:
        liveness = inspect_herdr_workspace(client, mapping.workspace_id)
    except HerdrError as exc:
        from sandboxctl.redaction import redact_text

        return [
            HerdrDoctorLine(
                "warn",
                f"{sandbox_name}: workspace {mapping.workspace_id} could not be verified "
                f"({exc.code}: {redact_text(exc.message)})",
            )
        ]
    if not liveness.exists:
        return [
            HerdrDoctorLine(
                "info",
                f"{sandbox_name}: workspace {mapping.workspace_id} is gone — it is rebuilt on the next `open --herdr`",
            )
        ]
    alive = sum(1 for pane in liveness.panes if pane.alive)
    lines = [
        HerdrDoctorLine(
            "ok", f"{sandbox_name}: workspace {mapping.workspace_id} ({alive}/{len(liveness.panes)} panes alive)"
        )
    ]
    # The pane mapping is the point of the listing: when it cannot be read
    # the per-pane agent state is unknown, so no pane is reported as "no
    # agent detected" (#316 review) — the warning line above explains why.
    try:
        agents = client.agent_list()
    except HerdrError as exc:
        lines.append(
            HerdrDoctorLine(
                "warn",
                f"{sandbox_name}: agent detection list unavailable ({exc.code}) — per-pane agent state unknown",
            )
        )
        return lines
    by_pane = {entry.pane: entry for entry in agents if entry.pane}
    for pane in liveness.panes:
        if not pane.alive:
            # A dead pane's listed agent is stale knowledge, never a live
            # "confirmed" detection — report the death and skip the agent
            # details (#316 review).
            lines.append(HerdrDoctorLine("warn", f"{sandbox_name}: pane {pane.pane} is dead ({pane.detail})"))
            continue
        entry = by_pane.get(pane.pane)
        if entry is None:
            lines.append(HerdrDoctorLine("info", f"{sandbox_name} pane {pane.pane}: no agent detected"))
            continue
        lines.extend(_herdr_agent_details(sandbox_name, pane.pane, entry, client))
    return lines


def check_host_credentials(config: SandboxctlConfig) -> list[CheckResult]:
    """Run all credential checks on the host.

    Returns a list of CheckResult for each check, regardless of pass/fail.
    """
    results: list[CheckResult] = []
    for chk in ALL_CHECKS:
        results.append(chk.check(config))
    return results


def _pi_readiness_markers(config: SandboxctlConfig, profile: Profile | None) -> list[str]:
    """Pi host-config readiness markers for a profile with agent = "pi".

    Mirrors stage_pi_config's generation path through the shared helper
    (sandboxctl.create._plan_pi_staging) so `doctor` reports exactly what
    create would do: only the profile's effective enabled custom providers
    are generated (plus a scoped OpenAI alias), host providers are never
    copied, and a host defaultProvider that is not generated is explicitly
    replaced. Returns marker names only; the helper reports the failure class,
    never provider credential values.
    """
    from sandboxctl.create import _plan_pi_staging, _require_pi_openai_account_credential

    pi_src = Path.home() / ".pi" / "agent"
    try:
        _plan_pi_staging(pi_src, config, profile)
        # Readiness must not report ready when create's pre-provisioning
        # check would fail on the scoped OpenAI account credential.
        _require_pi_openai_account_credential(config, profile)
    except FileNotFoundError:
        return ["pi-models-json"]
    except OSError:
        # Unreadable (e.g. permissions) reads the same as broken: the file
        # cannot be staged.
        return ["pi-models-json"]
    except ValueError as exc:
        markers = getattr(exc, "markers", None)
        if markers:
            return list(markers)
        return [getattr(exc, "readiness_marker", "pi-settings")]
    return []


def check_profile_readiness(config: SandboxctlConfig) -> dict[str, list[str]]:
    """Check which credentials each profile requires and flag missing ones.

    Profiles with ``agent = "pi"`` are additionally probed with the same
    generation plan create uses (enabled custom providers, optional host
    metadata and settings); see ``_pi_readiness_markers``. A pi
    profile setting ``[opencode.config]`` (ignored by pi) logs a warning
    but does not fail readiness.

    Returns a dict mapping profile name to a list of failing check names.
    """
    readiness: dict[str, list[str]] = {}
    for profile_name in list_profiles(config):
        try:
            profile = load_profile(profile_name, config)
        except Exception:  # noqa: BLE001
            readiness[profile_name] = ["profile-load-error"]
            continue
        cred_config = profile.credentials
        missing: list[str] = []
        for chk in ALL_CHECKS:
            try:
                required = chk.required_by(cred_config)
            except Exception as exc:  # noqa: BLE001
                logger.warning("profile %r check %r failed: %s", profile_name, chk.check_name, exc)
                missing.append(f"{chk.check_name} (check error)")
                continue
            if required:
                # Pass the profile so provider-scoped checks (#240) only
                # demand the credentials this profile actually enables.
                try:
                    result = chk.check(config, profile)
                except Exception as exc:  # noqa: BLE001 — one bad profile check
                    # must not abort readiness for every profile; report the
                    # failing check for this profile instead.
                    logger.warning(
                        "profile %r check %r failed: %s",
                        profile_name,
                        chk.check_name,
                        exc,
                    )
                    missing.append(f"{chk.check_name} (check error)")
                    continue
                if not result.passed:
                    missing.append(chk.check_name)
        if profile.agent == "pi":
            try:
                missing.extend(_pi_readiness_markers(config, profile))
            except Exception as exc:  # noqa: BLE001 — never abort all profiles
                logger.warning("profile %r pi readiness check failed: %s", profile_name, exc)
                missing.append("pi config (check error)")
            if profile.opencode.config:
                # Non-fatal: pi reads its own staged ~/.pi/agent config, so
                # the profile's [opencode.config] fragment is silently
                # ignored — warn so the user notices instead of wondering
                # why the settings never apply.
                logger.warning(
                    "profile %r sets [opencode.config], which is ignored for "
                    "pi profiles — pi reads its staged ~/.pi/agent "
                    "configuration instead; move the settings into the host "
                    "~/.pi/agent files",
                    profile_name,
                )
        if profile.ssh:
            # Non-fatal deprecation (#198): [ssh] blocks are parsed but
            # ignored at create time. Surface the shared message so doctor
            # output matches the create-time warning.
            logger.warning(
                "profile %r sets [ssh], which is deprecated and ignored — %s",
                profile_name,
                SSH_DEPRECATION_MESSAGE,
            )
        readiness[profile_name] = missing
    return readiness


def _provider_secret_env_scope(
    config: SandboxctlConfig,
    profile: Profile | None,
    *,
    include_custom: bool = True,
) -> tuple[list[str], list[str]]:
    """Return ``(managed, in_scope)`` env var names for provider secrets.

    ``managed`` is every variable sandboxctl injects for a configured custom
    provider or OpenAI account. ``in_scope`` is the subset the profile's
    effective allowlist/denylist keeps. Only these names are ever considered
    for reconciliation, so unrelated ``.bashrc`` exports are never touched.

    ``include_custom=False`` skips custom providers because the caller runs
    the custom-provider check itself (avoiding a duplicate removal command).

    ``_in_scope`` mirrors create-time injection exactly. Aliases are
    evaluated independently: the first OpenAI account backs both the
    generated ``openai-<name>`` provider (via ``OPENAI_API_KEY_<NAME>``) and
    the built-in ``openai`` provider (via ``OPENAI_API_KEY``), so disabling
    or excluding one must not keep the other's variable alive.
    """
    from sandboxctl.create import (
        _in_scope,
        _provider_api_key_env,
        _provider_credential_scope,
    )

    allowlist, disabled = _provider_credential_scope(config, profile)
    agent = profile.agent if profile is not None else None
    # env var -> provider ids it serves. A shared env name is retained when
    # any of its owners remains in scope.
    managed: dict[str, set[str]] = {}
    if include_custom:
        for provider_id, provider in resolved_custom_providers(config.opencode).items():
            versioned = _provider_api_key_env(provider, agent)
            managed.setdefault(versioned, set()).add(provider_id)
            if agent == "pi" and provider.api_key_env != versioned:
                # Legacy pi sandboxes may still carry the unversioned export.
                # It is never referenced by the regenerated config; keeping it
                # in the managed set means it is revoked together with the
                # versioned name if the provider leaves this profile's scope.
                managed.setdefault(provider.api_key_env, set()).add(provider_id)

    accounts = getattr(config.opencode, "openai_accounts", [])
    if isinstance(accounts, list):
        for index, account in enumerate(accounts):
            if not isinstance(account, str):
                continue
            suffix = re.sub(r"[^A-Z0-9]", "_", account.upper())
            generated_id = re.sub(r"[^a-z0-9-]", "-", f"openai-{account.lower()}")
            managed.setdefault(f"OPENAI_API_KEY_{suffix}", set()).add(generated_id)
            if index == 0:
                managed.setdefault("OPENAI_API_KEY", set()).add("openai")

    in_scope = {
        variable
        for variable, provider_ids in managed.items()
        if any(_in_scope({provider_id}, allowlist, disabled) for provider_id in provider_ids)
    }
    return sorted(managed), sorted(in_scope)


def _reconcile_provider_env_exports(
    sandbox_name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
    *,
    include_custom: bool = True,
) -> FixResult | None:
    """Remove managed provider exports the resolved profile no longer enables.

    Narrowing a profile (adding ``enabled_providers`` or ``disabled_providers``)
    previously left the old secret exported in a running sandbox: the fixes
    skipped re-injecting it but never revoked it. This reconciles only the
    variables sandboxctl manages for configured providers/OpenAI accounts,
    retaining in-scope exports and leaving every unrelated line untouched.

    A ``None`` profile means the effective scope is unknown. In that case no
    export is removed (and no fix should have injected one); the caller
    reports the unresolved-profile skip instead.
    """
    if profile is None:
        return None

    managed, in_scope = _provider_secret_env_scope(config, profile, include_custom=include_custom)
    revoked = sorted(set(managed) - set(in_scope))
    if not revoked:
        return None

    removals = remove_bashrc_exports(sandbox_name, revoked)
    removed = [removal.variable for removal in removals if removal.status is ExportRemovalStatus.REMOVED]
    absent = [removal.variable for removal in removals if removal.status is ExportRemovalStatus.ABSENT]
    problems = [
        removal.detail
        for removal in removals
        if removal.status not in {ExportRemovalStatus.REMOVED, ExportRemovalStatus.ABSENT}
    ]
    parts: list[str] = []
    if removed:
        parts.append(f"Removed verified out-of-scope managed export(s): {', '.join(removed)}")
    if absent:
        parts.append(f"No managed out-of-scope export remained for: {', '.join(absent)}")
    if problems:
        parts.append(f"Out-of-scope export(s) not removed: {'; '.join(problems)}")
    return FixResult(
        # Never report success for an out-of-scope secret that is still
        # present but could not be verified as sandboxctl-owned.
        success=not problems,
        name="Provider credentials",
        details=". ".join(parts),
    )


def _reconcile_opencode_go_credential(
    sandbox_name: str,
    config: SandboxctlConfig,
    profile: Profile | None,
) -> FixResult | None:
    """Remove a managed OpenCode Go entry when Go is revoked/out of scope.

    ``go = false`` or an allowlist that excludes ``opencode-go`` previously
    stopped re-injection but left the old key in the sandbox's real
    ``auth.json`` — opencode kept using it. Only the ``opencode-go`` entry is
    removed; every other provider entry in the file is preserved. Requires a
    resolved profile because an unknown scope cannot justify a deletion.
    """
    if profile is None:
        return None
    from sandboxctl.create import (
        _AUTH_ABSENT,
        _AUTH_NOT_MANAGED,
        _AUTH_REMOVED,
        _OPENCODE_GO_PROVIDER_ID,
        _in_scope,
        _provider_credential_scope,
        _remove_opencode_auth_entry,
    )

    allowlist, disabled = _provider_credential_scope(config, profile)
    go_enabled = bool(getattr(config.opencode, "go", False))
    if go_enabled and _in_scope({_OPENCODE_GO_PROVIDER_ID}, allowlist, disabled):
        return None

    removal = _remove_opencode_auth_entry(sandbox_name, _OPENCODE_GO_PROVIDER_ID)
    if removal.status == _AUTH_ABSENT:
        return None
    if removal.status == _AUTH_REMOVED:
        return FixResult(success=True, name="OpenCode Go", details=removal.detail)
    if removal.status == _AUTH_NOT_MANAGED:
        # The entry belongs to the user (for example `opencode auth login`).
        # Preserve it, but never claim it was removed.
        return FixResult(success=True, name="OpenCode Go", details=removal.detail)
    # Legacy registry or a later user edit: ownership cannot be proved. Fail
    # visibly rather than deleting a credential sandboxctl may not own.
    return FixResult(success=False, name="OpenCode Go", details=removal.detail)


def _probe_sandbox_agent(sandbox_name: str) -> str:
    """Return ``pi``/``opencode``/``ambiguous``/``unknown`` from sandbox markers.

    A missing ``models.json`` is NOT proof of OpenCode (a pi sandbox may be
    partially staged or the file may have been removed). Therefore both the
    pi markers (models.json/settings.json) and explicit OpenCode markers
    (runtime/config directories or managed exports) are probed, and the last
    non-empty stdout line is matched exactly so MOTD/``pip`` noise cannot
    masquerade as an agent.
    """
    script = (
        'pi=""; '
        "if test -f /sandbox/.pi/agent/models.json; then pi=models; "
        "elif test -f /sandbox/.pi/agent/settings.json; then pi=settings; fi; "
        'oc=""; '
        "if test -e /sandbox/.config/opencode || test -e /sandbox/.local/share/opencode; then oc=dir; "
        "elif grep -q '^[[:space:]]*export[[:space:]]*OPENCODE_' /sandbox/.bashrc 2>/dev/null; "
        "then oc=bashrc; fi; "
        'if test -n "$pi" && test -n "$oc"; then echo ambiguous; '
        'elif test -n "$pi"; then echo pi; '
        'elif test -n "$oc"; then echo opencode; '
        "else echo unknown; fi"
    )
    try:
        probe = osh.sandbox_exec_pipe(sandbox_name, script)
    except Exception:  # noqa: BLE001 — exec failure reads as "unknown"
        return "unknown"
    probe_lines = [line.strip() for line in probe.splitlines() if line.strip()]
    result = probe_lines[-1] if probe_lines else ""
    return result if result in {"pi", "opencode", "ambiguous"} else "unknown"


def _resolve_sandbox_agent(
    profile: Profile | None,
    probe_result: str,
    recorded_agent: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolve the immutable agent identity, failing closed on ambiguity.

    ``recorded_agent`` is the identity persisted in the association at
    create/repair time; it is authoritative over the current profile, whose
    ``agent`` key is user-editable. Editing a profile from opencode to pi must
    not let doctor re-stage/mutate the wrong agent's credentials: a recorded
    identity that contradicts the loaded profile fails closed. Legacy
    associations without a recorded identity fall back to the profile value.

    A pi identity therefore stays pi even when ``models.json`` is missing (the
    probe may only have OpenCode markers or nothing at all) — doctor
    validates/re-stages the pi plan instead of silently treating the sandbox
    as OpenCode and overwriting credentials. An OpenCode identity contradicted
    by explicit pi files is ambiguous: no credential may be changed until the
    association is repaired. With no identity, only an explicit filesystem
    marker identifies the agent; an inconclusive probe fails closed.
    """
    if recorded_agent is not None and recorded_agent not in {"pi", "opencode"}:
        return None, f"the recorded agent identity {recorded_agent!r} is invalid"
    if recorded_agent is not None and profile is not None and profile.agent != recorded_agent:
        return None, (
            f"the recorded agent identity {recorded_agent!r} contradicts the current profile "
            f"agent {profile.agent!r}; the profile was edited after creation. No credentials "
            "were changed. Restore the profile's agent or explicitly repair the recorded "
            "identity with `sandboxctl policy sync <name> --profile <profile> --repair-agent` "
            "only after verifying or recreating the sandbox"
        )

    identity = recorded_agent if recorded_agent is not None else (profile.agent if profile is not None else None)
    if identity is None:
        if probe_result in {"pi", "opencode"}:
            return probe_result, None
        if probe_result == "ambiguous":
            return None, "the sandbox contains both pi and OpenCode markers"
        return None, "no resolved profile/association and no unambiguous agent marker in the sandbox"
    if identity == "pi":
        if probe_result == "ambiguous":
            return None, "the persisted pi identity and sandbox filesystem disagree (both pi and OpenCode markers)"
        if probe_result == "opencode":
            if recorded_agent is None:
                # A legacy association carries no identity of its own, so the
                # profile is the only claim. Explicit OpenCode markers
                # contradict that claim; trusting the edited profile would
                # let doctor re-stage pi (and overwrite OpenCode credentials).
                return None, (
                    "the profile claims agent 'pi' but the sandbox has explicit OpenCode markers; "
                    "this association predates recorded agent identity, so the profile edit cannot "
                    "be trusted. No credentials were changed. Recreate the sandbox or run "
                    "`sandboxctl policy sync <name> --profile <profile> --repair-agent` only after "
                    "verifying the sandbox's real agent"
                )
            logger.warning(
                "sandbox %s has persisted pi identity but no pi marker; treating it as pi "
                "(a missing models.json is not proof of OpenCode)",
                profile.name if profile is not None else "<unknown>",
            )
        return "pi", None
    if identity == "opencode":
        if probe_result in {"pi", "ambiguous"}:
            return None, (f"the persisted OpenCode identity contradicts the sandbox filesystem ({probe_result} marker)")
        return "opencode", None
    # A profile with an unsupported agent value never reaches here (pydantic
    # rejects it at load); treat it as unresolved rather than guessing.
    return None, f"the recorded agent identity {identity!r} is invalid"


def fix_sandbox_credentials(
    sandbox_name: str,
    config: SandboxctlConfig,
    checks: list[CredentialCheck] | None = None,
) -> list[FixResult]:
    """Inject credentials into a running sandbox.

    Runs a health pre-flight check first. If the sandbox is not healthy
    (and cannot be auto-recovered), returns early with a pre-flight failure.

    Args:
        sandbox_name: Name of the target sandbox.
        config: Loaded sandboxctl configuration.
        checks: Subset of checks to run; defaults to ALL_CHECKS.

    Returns:
        List of FixResult for each attempted injection.
    """
    # Pre-flight: ensure the sandbox is alive. Host-key checks are strict so a
    # permissive SSH route cannot authorize credential injection when the
    # inbound repair failed.
    health = diagnose(sandbox_name, auto_recover=True, strict_ssh=True)
    if not health.healthy:
        return [
            FixResult(
                success=False,
                name="pre-flight",
                details=f"Sandbox not healthy: {health.recovery_action}. Details: {'; '.join(health.details)}",
            )
        ]

    # The CA bundle is ambient platform trust material — the sandbox's
    # system public roots plus its live OpenShell supervisor CA and
    # /etc/openshell-tls CAs — not a provider secret, so it is re-synced
    # before the fail-closed provider gates below (the same category as
    # the inbound-SSH repair in cli.py's --fix flow). Sandboxes created
    # before the provider-attachment-record feature always fail those
    # gates, and a supervisor CA rotation after sandbox creation leaves
    # the bundle trusting the old generation, breaking every
    # gateway-inspected TLS connection (#374). A healthy bundle is left
    # untouched (see ``_pre_gate_ca_resync``): a sandbox whose provider
    # identity/attachment state is unknown or untrusted must neither
    # receive the host's CA inventory nor lose the host CA material it
    # already carries; when drift forces a platform-only rebuild, the
    # host-configured ca_bundle/ca_paths contents and the
    # /sandbox/.bashrc env-var block stay deferred until the gates pass
    # (the full injection runs below once they do). The result is reported
    # first in every return path below so the re-sync is visible even when
    # a gate then refuses the credential fixes.
    try:
        ca_result = _pre_gate_ca_resync(sandbox_name, config)
    except Exception as exc:  # noqa: BLE001 — a failed re-sync must not abort
        # the remaining credential fixes
        ca_result = FixResult(success=False, name="CA bundle", details=f"Injection failed: {exc}")

    target_checks = checks if checks is not None else ALL_CHECKS

    # Resolve the profile the same way `open` does (#247): sandboxes
    # created with --name/-n may be associated to a profile whose name
    # differs from the sandbox name, so the association store is
    # consulted first and the name-as-profile convention second
    # (`policy.resolve_policy_profile`). The resolved profile is passed to
    # the fixes below so provider-scoped checks (#240) only inject the
    # credentials this profile actually enables, and reused for the
    # config re-push. A failed resolution must not fall through to a
    # blind re-inject of the OPENCODE_CONFIG_CONTENT (the injection is an
    # upsert and would silently drop the profile's [opencode.config]
    # fragment); the live value is left untouched and the failure is
    # surfaced instead.
    profile: Profile | None = None
    profile_error: str | None = None
    try:
        from sandboxctl.policy import resolve_policy_profile
        from sandboxctl.profile import load_profile

        try:
            profile_name = resolve_policy_profile(sandbox_name, config)
        except Exception as exc:  # noqa: BLE001
            profile_name = None
            profile_error = f"profile could not be resolved: {exc}"
        if profile_name is not None:
            try:
                profile = load_profile(profile_name, config)
            except Exception as exc:  # noqa: BLE001 — FileNotFoundError,
                # ValidationError, TOMLDecodeError, ... — any load failure.
                profile_error = f"profile {profile_name!r} could not be loaded: {exc}"
                profile = None
    except Exception as exc:  # noqa: BLE001 — import failure only
        profile_error = f"profile resolution unavailable: {exc}"
    if profile_error is not None:
        logger.warning(
            "Could not resolve profile for %r during credential fixes: %s",
            sandbox_name,
            profile_error,
        )

    # The recorded agent identity is authoritative over the mutable profile.
    # Association-store errors are already surfaced above when the profile was
    # resolved; for a legacy/corrupt store fall back to the profile value so
    # ambient credential fixes keep working, but never treat a failed read as
    # a new identity.
    try:
        recorded_agent = lookup_policy_agent(config, sandbox_name)
    except Exception as exc:  # noqa: BLE001 — profile resolution reports store damage
        recorded_agent = None
        logger.warning("Could not read the recorded agent identity for %r: %s", sandbox_name, exc)

    try:
        from sandboxctl.create import (
            PiConfigCommitError,
            _assert_live_provider_env_ownership,
            _assert_opencode_live_transition_safe,
            _assert_opencode_merged_provider_ownership,
            _assert_opencode_openai_provider_id_collisions,
            _assert_pi_auth_store_safe,
            _assert_pi_live_transition_safe,
            _detect_pi_version,
            _effective_custom_providers,
            _inject_pi_openai_account_secrets,
            _pi_generated_provider_ids,
            _plan_pi_staging,
            _refresh_opencode_configuration,
            _require_pi_openai_account_credential,
            _validate_provider_env_collisions,
            push_pi_configuration,
        )
    except Exception as exc:  # noqa: BLE001 — import failure must not mutate credentials
        return [
            ca_result,
            FixResult(
                success=False,
                name="agent config",
                details=f"agent config validation unavailable: {exc}",
            ),
        ]

    # A provider/account credential may not alias a sandboxctl-managed env var
    # (for example GITLAB_TOKEN). This is checked for every agent before any
    # credential fix: otherwise doctor could overwrite a provider key with the
    # GitLab PAT even when the agent identity is OpenCode.
    try:
        _validate_provider_env_collisions(config, _effective_custom_providers(config, profile))
    except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
        return [
            ca_result,
            FixResult(
                success=False,
                name="provider credential isolation",
                details=(
                    f"provider credential isolation is invalid: {exc}. No credentials were "
                    "changed; give the provider a dedicated api_key_env and retry."
                ),
            ),
        ]

    # Resolve the persisted agent identity (association/profile), using the
    # sandbox filesystem only as supporting evidence. A missing pi models.json
    # is not proof of OpenCode; an unresolved/contradictory identity must not
    # let a credential fix overwrite a secret owned by the other agent.
    probe_result = _probe_sandbox_agent(sandbox_name)
    agent, identity_error = _resolve_sandbox_agent(profile, probe_result, recorded_agent)
    if agent is None:
        return [
            ca_result,
            FixResult(
                success=False,
                name="agent identity",
                details=(
                    f"agent identity is ambiguous: {identity_error}. No credentials were "
                    "changed. Associate the sandbox with the correct profile "
                    "(`sandboxctl policy sync <name> --profile <profile>`) or recreate it, "
                    "then retry `doctor --fix`."
                ),
            ),
        ]

    # Validate the complete pi staging plan (credential isolation, provider
    # set, models, defaults, and the scoped OpenAI account key) BEFORE any
    # credential check mutates the sandbox. Two providers sharing an
    # api_key_env used to overwrite each other here, then the later staging
    # push failed — leaving the wrong key exported. An invalid plan must never
    # change a credential. The running sandbox's actual pi release selects the
    # catalog; an undetectable release validates model shape only.
    pi_version: str | None = None
    if agent == "pi" and profile is not None:
        pi_version = _detect_pi_version(sandbox_name)
        try:
            plan = _plan_pi_staging(
                Path.home() / ".pi" / "agent",
                config,
                profile,
                # An explicit empty string means "unknown" rather than
                # "derive from profile": doctor must not validate a custom
                # image's release against the pinned catalog.
                pi_version=pi_version if pi_version is not None else "",
            )
            # The gateway attached this sandbox's providers and egress rules
            # at creation time. An endpoint or provider-identity change cannot
            # be applied live: pushing the new config would report success
            # while the gateway still uses the old credential name/endpoint.
            # Refuse before any credential is injected or config published.
            _assert_pi_live_transition_safe(sandbox_name, plan.models)
            _require_pi_openai_account_credential(config, profile)
            # pi's own credential store owns a provider id before the
            # generated ${ENV} reference. Refuse before any credential check
            # mutates the sandbox or a new endpoint receives a stored key.
            _assert_pi_auth_store_safe(sandbox_name, _pi_generated_provider_ids(config, profile))
        except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
            return [
                ca_result,
                FixResult(
                    success=False,
                    name="pi config",
                    details=(
                        f"pi agent config plan is invalid: {exc}. "
                        "No credentials were changed; fix the pi/provider config and retry."
                    ),
                ),
            ]

    # The gateway attached the sandbox's providers and egress rules at
    # creation time. Verify the live identity AND credential-variable
    # ownership before any provider key is injected or config published:
    #   * an endpoint/provider-identity change cannot be applied live (pi is
    #     checked above; OpenCode's live config is checked here);
    #   * reusing a live variable for a different provider could hand the new
    #     key to the old endpoint if the config push then fails.
    if profile is not None:
        try:
            _assert_live_provider_env_ownership(sandbox_name, config, profile, agent)
            if agent == "opencode":
                # The profile [opencode.config] fragment is deep-merged after
                # the generated provider blocks. Reject an identity override
                # before any credential check injects a key or a config push
                # publishes a provider the gateway did not register/attach.
                # An OpenAI account alias and a custom provider with the same
                # id would also silently swap endpoints, so reject that before
                # any credential is injected. Scope the check to this profile
                # so a provider disabled here does not block the re-push.
                _assert_opencode_openai_provider_id_collisions(sandbox_name, config, profile)
                _assert_opencode_merged_provider_ownership(sandbox_name, config, profile)
                _assert_opencode_live_transition_safe(sandbox_name, config, profile)
        except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
            return [
                ca_result,
                FixResult(
                    success=False,
                    name="provider identity",
                    details=(
                        f"{exc} No credentials were changed and no agent config was published; "
                        "recreate the sandbox (or correct the provider configuration), then "
                        "re-run `sandboxctl doctor --fix`."
                    ),
                ),
            ]

    # Validate every in-scope custom-provider credential before any check
    # mutates the sandbox. This covers the provider-switch case where the old
    # and new provider share an api_key_env: if the new key is missing, the
    # live export still holds the old provider's secret and the new config
    # must not be pushed. A resolved profile is required because an unknown
    # scope cannot be validated safely.
    if profile is not None:
        _keys, missing_provider_credentials = _scoped_provider_credentials(config, profile)
        if missing_provider_credentials:
            return [
                ca_result,
                FixResult(
                    success=False,
                    name="Custom providers",
                    details=(
                        "Missing credential store entries: "
                        f"{', '.join(missing_provider_credentials)}. "
                        "No credentials were changed and no agent config was pushed; "
                        "run: sandboxctl setup"
                    ),
                ),
            ]

    # All fail-closed gates passed: the sandbox's provider identity and
    # attachment state are trusted, so the deferred portions of the CA
    # re-sync (#374) now run — the host-configured ca_bundle/ca_paths
    # contents and the /sandbox/.bashrc TLS env-var block. This rebuilds
    # the bundle a second time; the result replaces the pre-gate one so
    # the reported CA-bundle outcome reflects the final sandbox state.
    try:
        ca_result = build_and_inject_ca_bundle(sandbox_name, config)
    except Exception as exc:  # noqa: BLE001 — a failed re-sync must not abort
        # the remaining credential fixes
        ca_result = FixResult(success=False, name="CA bundle", details=f"Injection failed: {exc}")

    results: list[FixResult] = [ca_result]
    failed_checks: list[CredentialCheck] = []
    for chk in target_checks:
        if isinstance(chk, CABundleCheck):
            # Already re-synced above (platform components before the
            # fail-closed provider gates, host CA sources right after
            # them — #374); skip the duplicate injection.
            continue
        # A provider-scoped fix with no resolved profile would read the scope
        # as "everything configured" (profile=None) and inject a broader
        # credential set than the sandbox is entitled to. Refuse instead and
        # surface the missing association; ambient credentials (GitHub,
        # GitLab, SSH, ...) still fix normally.
        if profile is None and chk.requires_resolved_profile is True:
            results.append(
                FixResult(
                    success=False,
                    name=chk.check_name,
                    details=(
                        "Skipped provider credential injection: "
                        f"{profile_error or 'no profile is associated with this sandbox'}. "
                        "Refusing to inject an unrestricted provider secret set; run "
                        f"`sandboxctl policy sync {sandbox_name} --profile <profile>` "
                        "(or recreate the sandbox) to associate a profile."
                    ),
                )
            )
            failed_checks.append(chk)
            continue
        try:
            result = chk.fix(sandbox_name, config, profile)
        except Exception as exc:  # noqa: BLE001
            result = FixResult(
                success=False,
                name=chk.check_name,
                details=f"Injection failed: {exc}",
            )
        results.append(result)
        if not result.success:
            failed_checks.append(chk)

    # Provider credentials and agent config must move together. If any
    # provider injection failed (including a partial multi-provider batch),
    # stop before revoking old exports or pushing a config that could
    # reference a key that was not installed. Each upsert is atomic and env
    # names are unique across configured providers, so the already-set keys
    # remain owned by their own provider; the old config is untouched and
    # still matches the old credentials.
    provider_injection_failed = profile is not None and any(
        isinstance(chk, CustomProvidersCheck) for chk in failed_checks
    )
    if provider_injection_failed:
        results.append(
            FixResult(
                success=False,
                name="Provider credentials",
                details=(
                    "Provider credential injection failed; no agent config was pushed and "
                    "out-of-scope exports were not revoked. The live config therefore still "
                    "matches its previous credentials (no credential/config mismatch), but "
                    "the requested provider change was not applied. Fix the injection error "
                    "and re-run `sandboxctl doctor --fix`."
                ),
            )
        )
        return results

    # Reconcile managed provider exports only after all credential injections
    # succeeded and the agent config is pushed (second pass below), so a push
    # failure never leaves a still-referenced variable revoked.

    # Re-push the sandbox's agent configuration (#247): the regenerated
    # OPENCODE_CONFIG_CONTENT patch for opencode sandboxes, the staged pi
    # config files for pi sandboxes. Credential fixes above refresh secrets;
    # this refreshes the config itself so model-list additions and provider
    # changes reach running sandboxes without recreation (both upsert).
    try:
        if agent == "pi":
            if profile is None:
                # Generating models.json requires the profile's effective
                # provider scope. An unresolved profile means that scope is
                # unknown, so config for a different profile must not be
                # pushed. Leave the live files untouched and fail visibly.
                results.append(
                    FixResult(
                        success=False,
                        name="pi config",
                        details=(
                            "pi agent config left untouched: "
                            f"{profile_error or 'no profile is associated with this sandbox'}"
                            ". Refusing to re-stage host pi config without a resolved "
                            "credential scope; run "
                            f"`sandboxctl policy sync {sandbox_name} --profile <profile>` "
                            "(or recreate the sandbox) to associate a profile."
                        ),
                    )
                )
            else:
                # Re-stage the generated config and re-inject the scoped
                # OpenAI account alias. Both are upserts, so a rotated account
                # key reaches a running pi sandbox without recreation. The
                # alias is part of the generated models.json, so a missing key
                # fails the fix instead of leaving an unauthenticated entry.
                try:
                    # Always pass the detected version, or an explicit empty
                    # string for "unknown". Omitting the argument would let
                    # staging re-derive the pinned default from the profile and
                    # undo the shape-only validation above.
                    push_pi_configuration(
                        sandbox_name,
                        config,
                        profile,
                        pi_version if pi_version is not None else "",
                    )
                except PiConfigCommitError as exc:
                    if exc.outcome == "rolled-back":
                        outcome_text = (
                            "The commit script verified rollback: models.json/settings.json are "
                            "their previous contents and still use the previous credential references."
                        )
                    elif exc.outcome == "committed":
                        outcome_text = (
                            "models.json/settings.json were already committed, so the live pair now "
                            "uses the new config; the failure happened afterwards."
                        )
                    else:
                        outcome_text = (
                            "Rollback was not verified. Inspect /sandbox/.pi/agent before relying on "
                            "the previous credential references."
                        )
                    results.append(
                        FixResult(
                            success=False,
                            name="pi config",
                            details=(
                                f"pi agent config re-stage failed: {exc}. Provider credentials were "
                                f"already refreshed. {outcome_text} Re-run `sandboxctl doctor --fix` "
                                "after fixing the error, or recreate the sandbox."
                            ),
                        )
                    )
                except Exception as exc:  # noqa: BLE001 — surfaced as a failed fix
                    results.append(
                        FixResult(
                            success=False,
                            name="pi config",
                            details=(
                                f"pi agent config re-stage failed before commit: {exc}. Provider "
                                "credentials were already refreshed, but no config was committed, so "
                                "the live pair was not replaced and still uses its previous "
                                "credential references. Re-run `sandboxctl doctor --fix` after fixing "
                                "the error, or recreate the sandbox."
                            ),
                        )
                    )
                else:
                    # The config files are live from here on. A failure in the
                    # post-commit OpenAI account alias injection must be
                    # reported as committed, never as "before commit".
                    try:
                        _inject_pi_openai_account_secrets(sandbox_name, config, profile)
                    except Exception as exc:  # noqa: BLE001 — files already committed
                        results.append(
                            FixResult(
                                success=False,
                                name="pi config",
                                details=(
                                    f"pi config was committed, but the post-commit OpenAI account "
                                    f"injection failed: {exc}. The live models.json/settings.json "
                                    "already use the new config; re-run `sandboxctl doctor --fix` "
                                    "after fixing the credential error."
                                ),
                            )
                        )
                    else:
                        results.append(
                            FixResult(
                                success=True,
                                name="pi config",
                                details="pi agent config re-staged",
                            )
                        )
        else:
            if profile is None:
                # Keep the existing OPENCODE_CONFIG_CONTENT untouched rather
                # than replace it with a fragment-free patch (see above).
                results.append(
                    FixResult(
                        success=False,
                        name="opencode config",
                        details=(
                            "OPENCODE_CONFIG_CONTENT left untouched: "
                            f"{profile_error or 'no profile is associated with this sandbox'}"
                            f". Run `sandboxctl policy sync {sandbox_name} --profile <profile>`"
                            " (or recreate the sandbox) to associate a profile."
                        ),
                    )
                )
            else:
                try:
                    go_result = _reconcile_opencode_go_credential(sandbox_name, config, profile)
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        FixResult(
                            success=False,
                            name="OpenCode Go",
                            details=f"Credential revocation failed: {exc}",
                        )
                    )
                else:
                    if go_result is not None:
                        results.append(go_result)
                _refresh_opencode_configuration(
                    sandbox_name,
                    config,
                    profile,
                    check_live_transition=True,
                )
                results.append(
                    FixResult(
                        success=True,
                        name="opencode config",
                        details="OPENCODE_CONFIG_CONTENT re-injected",
                    )
                )
    except Exception as exc:  # noqa: BLE001
        results.append(
            FixResult(
                success=False,
                name=f"{agent or 'opencode'} config",
                details=(
                    f"Re-injection failed: {exc}. Provider credentials were already refreshed, but "
                    "the live config was not replaced, so it still uses its previous credential "
                    "references. Re-run `sandboxctl doctor --fix` after fixing the upload error, or "
                    "recreate the sandbox."
                ),
            )
        )

    # Revoke out-of-scope managed exports only after the regenerated config is
    # live. A credential is never removed while the old config could still
    # reference it, and the new config can only reference keys injected above.
    config_push_failed = any(
        not result.success and result.name in {"pi config", "opencode config", f"{agent or 'opencode'} config"}
        for result in results
    )
    if profile is not None:
        if not config_push_failed:
            try:
                provider_reconcile = _reconcile_provider_env_exports(sandbox_name, config, profile)
                if provider_reconcile is not None:
                    results.append(provider_reconcile)
            except Exception as exc:  # noqa: BLE001
                results.append(
                    FixResult(
                        success=False,
                        name="Provider credentials",
                        details=(
                            f"Scope reconciliation failed after the config push: {exc}. The new "
                            "config only references injected in-scope keys, but an out-of-scope "
                            "managed export may remain until this is re-run."
                        ),
                    )
                )
    return results
