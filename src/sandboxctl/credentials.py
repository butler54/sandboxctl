"""Cross-platform credential storage abstraction."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sandboxctl.openshell import ExecOutcome


try:
    import fcntl
except ImportError:  # pragma: no cover — POSIX only, guarded so the
    # package stays importable on non-POSIX hosts; locking degrades to
    # best-effort (the write itself stays atomic via os.replace).
    fcntl = None  # type: ignore[assignment]


class CredentialBackend(ABC):
    """Abstract credential storage backend."""

    @abstractmethod
    def get(self, service: str, account: str) -> str | None:
        """Retrieve a credential. Returns None if not found."""

    @abstractmethod
    def store(self, service: str, account: str, secret: str) -> None:
        """Store a credential."""

    @abstractmethod
    def delete(self, service: str, account: str) -> bool:
        """Delete a credential. Returns True if deleted, False if not found."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable backend name."""


class MacOSKeychainBackend(CredentialBackend):
    """macOS Keychain via the security CLI."""

    @property
    def name(self) -> str:
        return "macOS Keychain"

    def get(self, service: str, account: str) -> str | None:
        try:
            result = subprocess.run(
                ["security", "find-generic-password", "-s", service, "-a", account, "-w"],
                capture_output=True,
                text=True,
                check=True,
            )
            return result.stdout.strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return None

    def store(self, service: str, account: str, secret: str) -> None:
        self.delete(service, account)
        subprocess.run(
            ["security", "add-generic-password", "-s", service, "-a", account, "-w", secret],
            check=True,
            capture_output=True,
        )

    def delete(self, service: str, account: str) -> bool:
        try:
            subprocess.run(
                ["security", "delete-generic-password", "-s", service, "-a", account],
                check=True,
                capture_output=True,
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False


class LinuxSecretToolBackend(CredentialBackend):
    """Linux secret-tool (libsecret) backend."""

    @property
    def name(self) -> str:
        return "secret-tool (libsecret)"

    def get(self, service: str, account: str) -> str | None:
        try:
            result = subprocess.run(
                ["secret-tool", "lookup", "service", service, "account", account],
                capture_output=True,
                text=True,
                check=True,
            )
            val = result.stdout.strip()
            return val if val else None
        except (subprocess.CalledProcessError, FileNotFoundError):
            return None

    def store(self, service: str, account: str, secret: str) -> None:
        subprocess.run(
            [
                "secret-tool",
                "store",
                "--label",
                f"{service}/{account}",
                "service",
                service,
                "account",
                account,
            ],
            input=secret,
            text=True,
            check=True,
            capture_output=True,
        )

    def delete(self, service: str, account: str) -> bool:
        try:
            subprocess.run(
                ["secret-tool", "clear", "service", service, "account", account],
                check=True,
                capture_output=True,
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False


class EnvVarBackend(CredentialBackend):
    """Environment variable fallback backend."""

    @property
    def name(self) -> str:
        return "environment variables"

    def _env_key(self, service: str, _account: str) -> str:
        return service.upper().replace("-", "_")

    def get(self, service: str, account: str) -> str | None:
        return os.environ.get(self._env_key(service, account))

    def store(self, service: str, account: str, secret: str) -> None:
        msg = f"Cannot persist credentials via env vars. Set {self._env_key(service, account)} in your shell profile."
        raise RuntimeError(msg)

    def delete(self, service: str, account: str) -> bool:
        key = self._env_key(service, account)
        if key in os.environ:
            del os.environ[key]
            return True
        return False


def _detect_backend() -> CredentialBackend:
    """Auto-detect the best available credential backend."""
    if sys.platform == "darwin" and shutil.which("security"):
        return MacOSKeychainBackend()
    if sys.platform == "linux" and shutil.which("secret-tool"):
        return LinuxSecretToolBackend()
    return EnvVarBackend()


_backend: CredentialBackend | None = None


def get_backend() -> CredentialBackend:
    """Get the credential backend (cached)."""
    global _backend  # noqa: PLW0603
    if _backend is None:
        _backend = _detect_backend()
    return _backend


def get_credential(service: str, account: str) -> str | None:
    """Retrieve a credential using the detected backend."""
    return get_backend().get(service, account)


def store_credential(service: str, account: str, secret: str) -> None:
    """Store a credential using the detected backend."""
    get_backend().store(service, account, secret)


def delete_credential(service: str, account: str) -> bool:
    """Delete a credential using the detected backend."""
    return get_backend().delete(service, account)


# ---------------------------------------------------------------------------
# Credential expiry metadata (host-side, shared format with the GitHub
# scoped-credential work: #391/#392 of the #389 umbrella)
# ---------------------------------------------------------------------------

#: Host-side JSON file under ``config_dir`` recording each credential
#: service's user-declared (or mint-declared) expiry as ``{service: expires_at}``
#: with ISO ``YYYY-MM-DD`` dates. Keychain backends expose no expiry field, so
#: this file is the single source for doctor's rotation warnings.
CREDENTIALS_META_FILENAME = "credentials-meta.json"

#: A credential whose recorded expiry is within this many days is reported as
#: expiring; at/past the expiry it is reported as expired.
EXPIRY_WARNING_DAYS = 14


def credentials_meta_path(config_dir: Path) -> Path:
    """Path of the credential expiry metadata file for a config directory."""
    return Path(config_dir) / CREDENTIALS_META_FILENAME


def load_credentials_meta(config_dir: Path) -> dict[str, str]:
    """Read ``{service: expires_at}`` from the expiry metadata file.

    Missing, unreadable, or malformed files yield an empty mapping — callers
    treat a missing entry as "expiry unknown", never as valid. Use
    :func:`credentials_meta_corrupt` to distinguish a *present but corrupt*
    file from a missing one: swallowing corruption here would silently
    disable expiry-driven rotation (every entry reads as MISSING).
    """
    path = credentials_meta_path(config_dir)
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(service): str(expires_at) for service, expires_at in data.items() if expires_at}


def credentials_meta_corrupt(config_dir: Path) -> bool:
    """Report whether the expiry metadata file exists but cannot be parsed.

    ``True`` means the file is present yet unreadable or malformed (not a
    JSON object) — a corruption :func:`load_credentials_meta` hides by
    yielding an empty mapping. Callers use this to fail closed: doctor
    warns and treats recorded expiries as INVALID, and setup rotates the
    affected tokens so the metadata is re-recorded, instead of silently
    losing expiry-driven rotation for every stored credential.
    """
    path = credentials_meta_path(config_dir)
    if not path.exists():
        return False
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return True
    return not isinstance(data, dict)


def record_credential_expiry(config_dir: Path, service: str, expires_at: date | str) -> bool:
    """Record a credential service's expiry in the metadata file.

    The write is atomic (temp file + ``os.replace``) under a lock file so
    concurrent writers (setup, ``doctor --fix``) cannot lose each other's
    entries via last-writer-wins. Returns ``True`` on success; on failure the
    caller is expected to warn and continue (rotation warnings may be
    inaccurate, but the onboarding flow must not abort).
    """
    path = credentials_meta_path(config_dir)
    value = expires_at.isoformat() if isinstance(expires_at, date) else str(expires_at)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_name(path.name + ".lock")
        with open(lock_path, "w") as lock:
            if fcntl is not None:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                except OSError:
                    pass  # best-effort on filesystems without flock support
            meta = load_credentials_meta(config_dir)
            meta[service] = value
            tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}")
            tmp_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
            os.replace(tmp_path, path)
    except OSError:
        return False
    return True


class CredentialExpiryState(StrEnum):
    """Classification of a recorded credential expiry (see :func:`credential_expiry_state`)."""

    MISSING = "missing"
    INVALID = "invalid"
    EXPIRED = "expired"
    EXPIRING = "expiring"
    VALID = "valid"


def credential_expiry_state(
    expires_at: str | None,
    *,
    warn_days: int = EXPIRY_WARNING_DAYS,
    today: date | None = None,
) -> tuple[CredentialExpiryState, int]:
    """Classify a recorded expiry date.

    Returns ``(state, days_left)`` where state is one of:

    - ``missing`` — no expiry recorded (treated as unknown, not valid)
    - ``invalid`` — recorded value is not an ISO date
    - ``expired`` — at or past the expiry date (error)
    - ``expiring`` — within ``warn_days`` of expiry (warning)
    - ``valid`` — more than ``warn_days`` remaining
    """
    if not expires_at:
        return CredentialExpiryState.MISSING, 0
    try:
        expiry = date.fromisoformat(expires_at)
    except ValueError:
        return CredentialExpiryState.INVALID, 0
    reference = today or date.today()
    days_left = (expiry - reference).days
    if days_left < 0:
        return CredentialExpiryState.EXPIRED, days_left
    if days_left <= warn_days:
        return CredentialExpiryState.EXPIRING, days_left
    return CredentialExpiryState.VALID, days_left


_ENV_VAR_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

#: Registry of environment variables sandboxctl itself injected into a
#: sandbox's ``.bashrc``. It is the sole source of ownership: reconciliation
#: must never remove a variable just because its name matches a configured
#: provider, since the line could be user-authored. Each line is
#: ``<VARIABLE> <sha256(exact managed line)>``; the hash proves the line is
#: still exactly what sandboxctl wrote and is never a secret.
_MANAGED_EXPORTS_PATH = "/sandbox/.sandboxctl-managed-exports"


class BashrcExportError(RuntimeError):
    """A managed ``.bashrc`` export operation failed inside the sandbox."""


class ExportRemovalStatus(StrEnum):
    """Outcome of trying to revoke one managed ``.bashrc`` export."""

    REMOVED = "removed"
    ABSENT = "absent"
    NOT_MANAGED = "not-managed"
    OWNERSHIP_UNKNOWN = "ownership-unknown"
    EDITED = "edited"


@dataclass(frozen=True)
class ExportRemovalResult:
    """Verified outcome for one variable, including why nothing was removed."""

    variable: str
    status: ExportRemovalStatus
    detail: str

    @property
    def removed(self) -> bool:
        return self.status is ExportRemovalStatus.REMOVED


def _managed_export_line(variable: str, value: str) -> str:
    """Return the exact line :func:`upsert_bashrc_export` writes."""
    encoded = base64.b64encode(value.encode()).decode()
    return f'export {variable}="$(printf %s {encoded} | base64 -d)"'


def _checked_sandbox_exec(sandbox_name: str, script: str, *, action: str) -> ExecOutcome:
    """Run a sandbox script and raise when it exits non-zero.

    ``sandbox_exec_pipe`` returns stdout only and silently discards the exit
    status, which made a failed revocation look successful. Revocation paths
    must use this result-checking helper and surface the failure to the
    caller instead of swallowing it.

    Returns:
        The executed command's outcome so callers can inspect its status
        token (for example ``ownership-unknown``).
    """
    # Deferred import to avoid a circular import: openshell (indirectly)
    # imports this module, and tests patch ``sandboxctl.openshell``.
    from sandboxctl import openshell as osh

    outcome = osh.sandbox_exec_pipe_result(sandbox_name, script)
    if outcome.exit_code != 0:
        details = (outcome.stderr or outcome.stdout or "").strip()
        message = f"{action} failed (rc={outcome.exit_code})"
        if details:
            message = f"{message}: {details[:200]}"
        raise BashrcExportError(message)
    return outcome


def upsert_bashrc_export(sandbox_name: str, variable: str, value: str) -> None:
    """Idempotently create or replace an export line in a sandbox's .bashrc.

    Unlike an append-only "skip if present" guard, any existing
    ``export VARIABLE=`` line (including indented or legacy double-quoted
    forms) is removed first so that rotating a credential in the host store
    propagates to running sandboxes (e.g. via ``sandboxctl doctor --fix``).

    The secret value itself is never written to the profile. Only its
    base64 transport encoding appears, and the export line decodes it at
    source time (``export VAR="$(printf %s '<base64>' | base64 -d)"``).
    The base64 alphabet is shell-safe, so a value containing quotes,
    ``$``, or backticks cannot terminate the quoting and inject commands
    when the profile is sourced.

    The registry records the hash of the exact line written, not merely the
    variable name. Removal can therefore delete precisely sandboxctl's line
    while leaving a later user edit of the same variable untouched. Profile
    and registry updates are staged in private (0600) temporary files and
    committed with rollback; the profile keeps its original mode, so a
    permissive process umask cannot expose other credentials. A symlinked
    profile (including a dangling link) is refused: ``stat`` would report the
    link's own mode (typically 0777) and the replacement would publish it.
    Failure raises :class:`BashrcExportError` instead of silently leaving an
    unrecorded secret.
    """
    if not _ENV_VAR_PATTERN.fullmatch(variable):
        msg = f"Invalid environment variable name: {variable!r}"
        raise ValueError(msg)

    line = _managed_export_line(variable, value)
    script = (
        # Fingerprint the exact line inside the sandbox: the hash is an
        # ownership identity, never a secret, and Python never handles the
        # credential value as hash input.
        "command -v sha256sum >/dev/null 2>&1 "
        '|| { echo "sha256sum unavailable; cannot record managed export ownership" >&2; exit 1; }; '
        "bashrc=/sandbox/.bashrc; "
        f"registry={_MANAGED_EXPORTS_PATH}; "
        # Every temporary artifact is private. The profile may still contain
        # other live credentials, so a rename must never publish it with the
        # caller's umask (for example 022).
        "umask 077; "
        'btmp="${bashrc}.tmp.$$"; '
        'rtmp="${registry}.tmp.$$"; '
        'bbak="${bashrc}.bak.$$"; '
        'rbak="${registry}.bak.$$"; '
        'cleanup() { rm -f "$btmp" "$rtmp" "$bbak" "$rbak"; }; '
        "trap cleanup EXIT HUP INT TERM; "
        'fail() { echo "$1" >&2; exit 1; }; '
        # Manage only a real profile. GNU stat reports a symlink's own mode
        # (0777 on Linux), which must never be applied to the replacement;
        # -L also catches a dangling link that -e would miss.
        'if [ -L "$bashrc" ]; then '
        'fail ".bashrc is a symlink; refusing to manage it (replace it with a regular file)"; fi; '
        # Both files are staged first. If the registry cannot be committed
        # after the profile rename, restore both snapshots so a freshly
        # injected secret can never remain untracked.
        "rollback() { "
        'if [ -e "$bbak" ]; then '
        'mv "$bbak" "$bashrc" || { echo "rollback failed: could not restore .bashrc" >&2; exit 1; }; '
        'chmod "$bmode" "$bashrc" || true; '
        'else rm -f "$bashrc" || { echo "rollback failed: could not remove .bashrc" >&2; exit 1; }; fi; '
        'if [ -e "$rbak" ]; then '
        'mv "$rbak" "$registry" '
        '|| { echo "rollback failed: could not restore managed-exports registry" >&2; exit 1; }; '
        'chmod 600 "$registry" || true; '
        'else rm -f "$registry" || true; fi; '
        'echo "$1" >&2; exit 1; }; '
        # Stage the profile privately, preserving its original mode for the
        # final rename (0600 for a brand-new profile).
        'if [ -e "$bashrc" ]; then '
        '[ -f "$bashrc" ] || fail ".bashrc is not a regular file"; '
        '[ -r "$bashrc" ] || fail ".bashrc is not readable"; '
        'bmode=$(stat -c "%a" "$bashrc") || fail "failed to read .bashrc mode"; '
        '(umask 077; cat "$bashrc" > "$bbak") || fail "failed to back up .bashrc"; '
        'chmod 600 "$bbak" || fail "failed to secure .bashrc backup"; '
        f'sed \'/^[[:space:]]*export[[:space:]]\\+{variable}=/d\' "$bashrc" > "$btmp" '
        '|| fail "failed to replace export line"; '
        "else "
        "bmode=600; "
        '(umask 077; : > "$btmp") || fail "failed to create .bashrc temporary file"; '
        "fi; "
        'chmod 600 "$btmp" || fail "failed to secure .bashrc temporary file"; '
        f"printf '%s\\n' '{line}' >> \"$btmp\" "
        '|| fail "failed to write export line"; '
        f"grep -qxF -- '{line}' \"$btmp\" "
        '|| fail "failed to verify export line"; '
        # Stage the ownership registry separately, before either file moves.
        '(umask 077; : > "$rtmp") || fail "failed to create managed-exports registry temporary file"; '
        'chmod 600 "$rtmp" || fail "failed to secure managed-exports registry"; '
        'if [ -f "$registry" ]; then '
        '[ -r "$registry" ] || fail "managed-exports registry is not readable"; '
        '(umask 077; cat "$registry" > "$rbak") || fail "failed to back up managed-exports registry"; '
        'chmod 600 "$rbak" || fail "failed to secure managed-exports registry backup"; '
        f'grep -vE \'^{variable}([[:space:]]|$)\' "$registry" > "$rtmp" '
        '|| { status=$?; if [ "$status" -gt 1 ]; then fail "failed to read managed-exports registry"; fi; }; '
        'elif [ -e "$registry" ]; then '
        'fail "managed-exports registry is not a regular file"; '
        "fi; "
        f"fingerprint=$(printf '%s' '{line}' | sha256sum | awk '{{print $1}}') "
        '|| fail "failed to fingerprint export line"; '
        '[ -n "$fingerprint" ] || fail "failed to fingerprint export line"; '
        f"printf '%s %s\\n' '{variable}' \"$fingerprint\" >> \"$rtmp\" "
        '|| fail "failed to write managed-exports registry"; '
        f'grep -qxF -- \'{variable} \'"$fingerprint" "$rtmp" '
        '|| fail "failed to verify managed-exports registry"; '
        # Commit. The profile keeps its original mode, applied to the
        # already-private temp file so the rename is the only publication.
        'chmod "$bmode" "$btmp" || fail "failed to preserve .bashrc mode"; '
        'mv "$btmp" "$bashrc" || fail "failed to replace .bashrc"; '
        'mv "$rtmp" "$registry" || rollback "failed to replace managed-exports registry"; '
        'chmod 600 "$registry" || rollback "failed to secure managed-exports registry"; '
        f"grep -qxF -- '{line}' \"$bashrc\" "
        '|| rollback "failed to verify export line"; '
        f'grep -qxF -- \'{variable} \'"$fingerprint" "$registry" '
        '|| rollback "failed to verify managed-exports registry"; '
        'rm -f "$bbak" "$rbak"; '
        'echo "bashrc export: configured"'
    )
    _checked_sandbox_exec(sandbox_name, script, action=f"updating managed export {variable}")


def remove_bashrc_export(sandbox_name: str, variable: str) -> ExportRemovalResult:
    """Remove exactly the sandboxctl-managed line(s) for ``variable``.

    Ownership is recorded per line as a SHA-256 fingerprint of the exact line
    :func:`upsert_bashrc_export` wrote. Removal therefore:

    * deletes only lines whose full content still matches a recorded
      fingerprint — a line the user later edited (even if it keeps the same
      variable name) is preserved and reported as ``edited``;
    * distinguishes a missing registry (legacy sandbox: ownership unknown),
      an unreadable registry (visible failure), a registry with no entry for
      this variable (user-owned), and a bare legacy entry without a
      fingerprint (ownership unknown);
    * verifies the removal before returning ``removed``, and raises
      :class:`BashrcExportError` if the profile or registry cannot be read,
      written, or verified;
    * rewrites the profile through a private staging file carrying the
      original mode, so revocation under a permissive umask cannot widen
      access to credentials that remain;
    * refuses a symlinked profile (including a dangling link), because the
      link's own mode would otherwise be applied to the replacement.

    Idempotent: an absent managed line returns ``absent`` and still cleans a
    stale registry entry.
    """
    if not _ENV_VAR_PATTERN.fullmatch(variable):
        msg = f"Invalid environment variable name: {variable!r}"
        raise ValueError(msg)

    # `sha256sum` verifies per-line ownership. Without it we cannot safely
    # identify the managed line, so fail visibly instead of guessing.
    script = (
        "command -v sha256sum >/dev/null 2>&1 "
        '|| { echo "sha256sum unavailable; cannot verify managed export ownership" >&2; exit 1; }; '
        "bashrc=/sandbox/.bashrc; "
        f"registry={_MANAGED_EXPORTS_PATH}; "
        'btmp="${bashrc}.tmp.$$"; '
        'rtmp="${registry}.tmp.$$"; '
        'cleanup() { rm -f "$btmp" "$rtmp"; }; '
        "trap cleanup EXIT HUP INT TERM; "
        # Never stat a symlink: its own mode (0777 on Linux) would be applied
        # to the replacement, and -L also catches a dangling link.
        'if [ -L "$bashrc" ]; then '
        'echo ".bashrc is a symlink; refusing to manage it (replace it with a regular file)" >&2; '
        "exit 1; fi; "
        'if [ -e "$bashrc" ] && [ ! -r "$bashrc" ]; then '
        'echo ".bashrc is not readable" >&2; exit 1; fi; '
        'has_line() { [ -f "$bashrc" ] && grep -qE ' + f"'{_export_pattern(variable)}'" + ' "$bashrc"; }; '
        # Missing registry: distinguish a legacy managed-looking secret from
        # a line that simply is not there. Never delete without ownership.
        'if [ ! -e "$registry" ]; then '
        'if has_line; then echo "bashrc export: ownership-unknown"; '
        'echo "ownership unknown; not removed (no ownership registry)" >&2; '
        'else echo "bashrc export: absent"; fi; exit 0; fi; '
        'if [ ! -r "$registry" ]; then '
        'echo "managed-exports registry is not readable" >&2; exit 1; fi; '
        # A bare legacy entry has no fingerprint: ownership cannot be proven.
        f"entry_count=$(awk -v v='{variable}' '$1 == v {{count++}} END {{print count+0}}' \"$registry\") "
        '|| { echo "failed to read managed-exports registry" >&2; exit 1; }; '
        f"hash_count=$(awk -v v='{variable}' '$1 == v && NF >= 2 {{count++}} END {{print count+0}}' \"$registry\") "
        '|| { echo "failed to read managed-exports registry" >&2; exit 1; }; '
        'if [ "$entry_count" -eq 0 ]; then '
        'if has_line; then echo "bashrc export: not-managed"; '
        'else echo "bashrc export: absent"; fi; exit 0; fi; '
        'if [ "$entry_count" -ne "$hash_count" ]; then '
        'echo "bashrc export: ownership-unknown"; '
        'echo "ownership unknown; not removed (legacy registry has no line fingerprint)" >&2; '
        "exit 0; fi; "
        f"hashes=$(awk -v v='{variable}' '$1 == v && NF >= 2 {{print $2}}' \"$registry\") "
        '|| { echo "failed to read managed-exports registry" >&2; exit 1; }; '
        "removed_count=0; "
        # Rewrite .bashrc, dropping only exact line-hash matches. The
        # replacement is staged in a private file carrying the original
        # mode, so a rename under umask 022 cannot expose remaining secrets.
        'if [ -f "$bashrc" ]; then '
        'bmode=$(stat -c "%a" "$bashrc") '
        '|| { echo "failed to read .bashrc mode" >&2; exit 1; }; '
        '(umask 077; : > "$btmp") '
        '|| { echo "failed to create .bashrc temporary file" >&2; exit 1; }; '
        'chmod 600 "$btmp" '
        '|| { rm -f "$btmp"; echo "failed to secure .bashrc temporary file" >&2; exit 1; }; '
        'while IFS= read -r line || [ -n "$line" ]; do '
        "digest=$(printf '%s' \"$line\" | sha256sum | awk '{print $1}') "
        '|| { rm -f "$btmp"; echo "failed to fingerprint .bashrc line" >&2; exit 1; }; '
        'if printf \'%s\\n\' "$hashes" | grep -qxF -- "$digest"; then '
        "removed_count=$((removed_count + 1)); "
        'else printf \'%s\\n\' "$line" >> "$btmp" '
        '|| { rm -f "$btmp"; echo "failed to rewrite .bashrc" >&2; exit 1; }; fi; '
        'done < "$bashrc"; '
        'chmod "$bmode" "$btmp" || { rm -f "$btmp"; '
        'echo "failed to preserve .bashrc mode" >&2; exit 1; }; '
        'mv "$btmp" "$bashrc" || { rm -f "$btmp"; '
        'echo "failed to replace .bashrc" >&2; exit 1; }; fi; '
        # Verify no recorded managed line remains before claiming success.
        'if [ -f "$bashrc" ]; then '
        'while IFS= read -r line || [ -n "$line" ]; do '
        "digest=$(printf '%s' \"$line\" | sha256sum | awk '{print $1}') "
        '|| { echo "failed to verify .bashrc" >&2; exit 1; }; '
        'if printf \'%s\\n\' "$hashes" | grep -qxF -- "$digest"; then '
        'echo "failed to verify removal of managed export" >&2; exit 1; fi; '
        'done < "$bashrc"; fi; '
        # Drop this variable's registry entries atomically.
        f"awk -v v='{variable}' '$1 != v' \"$registry\" > \"$rtmp\" "
        '|| { rm -f "$rtmp"; echo "failed to update managed-exports registry" >&2; exit 1; }; '
        'mv "$rtmp" "$registry" || { rm -f "$rtmp"; '
        'echo "failed to replace managed-exports registry" >&2; exit 1; }; '
        f"if grep -qE '^{variable}([[:space:]]|$)' \"$registry\"; then "
        'echo "failed to verify managed-exports registry update" >&2; exit 1; fi; '
        'if [ "$removed_count" -gt 0 ]; then echo "bashrc export: removed"; '
        'elif has_line; then echo "bashrc export: edited"; '
        'else echo "bashrc export: absent"; fi'
    )
    outcome = _checked_sandbox_exec(sandbox_name, script, action=f"removing managed export {variable}")
    status = _parse_removal_status(outcome.stdout)
    detail = _removal_detail(variable, status)
    if status is ExportRemovalStatus.OWNERSHIP_UNKNOWN and "legacy registry" in (outcome.stderr or ""):
        detail = (
            f"ownership of {variable} is unknown (legacy registry has no line fingerprint); "
            "not removed (remove it manually, or re-run setup to record ownership)"
        )
    return ExportRemovalResult(variable=variable, status=status, detail=detail)


def _export_pattern(variable: str) -> str:
    """Shell ERE matching any export line for ``variable`` (incl. indented)."""
    return f"^[[:space:]]*export[[:space:]]+{variable}="


def _parse_removal_status(stdout: str) -> ExportRemovalStatus:
    """Parse the final ``bashrc export: <status>`` token from the sandbox."""
    matches = re.findall(r"^bashrc export: ([a-z-]+)\s*$", stdout or "", re.MULTILINE)
    if not matches:
        msg = f"managed export removal returned no verifiable status: {(stdout or '').strip()[:200]!r}"
        raise BashrcExportError(msg)
    try:
        return ExportRemovalStatus(matches[-1])
    except ValueError as exc:
        msg = f"managed export removal returned unknown status: {matches[-1]!r}"
        raise BashrcExportError(msg) from exc


def _removal_detail(variable: str, status: ExportRemovalStatus) -> str:
    if status is ExportRemovalStatus.REMOVED:
        return f"removed verified managed export {variable}"
    if status is ExportRemovalStatus.ABSENT:
        return f"no managed export {variable} present"
    if status is ExportRemovalStatus.NOT_MANAGED:
        return (
            f"{variable} is not recorded as sandboxctl-managed (ownership unknown); left in place "
            "(remove it manually if it is no longer wanted)"
        )
    if status is ExportRemovalStatus.EDITED:
        return (
            f"{variable} was modified after sandboxctl created it; ownership is not verified, "
            "so it was left in place (remove it manually if it is no longer wanted)"
        )
    return (
        f"ownership of {variable} is unknown (no verified line fingerprint); not removed "
        "(remove it manually, or re-run setup/doctor to record ownership)"
    )


def remove_bashrc_exports(sandbox_name: str, variables: Iterable[str]) -> list[ExportRemovalResult]:
    """Remove several sandboxctl-managed exports from a sandbox's ``.bashrc``.

    Names are validated and de-duplicated first, so a bad name fails before
    any sandbox command runs. Removal is idempotent and secret-safe; see
    :func:`remove_bashrc_export`.

    Returns:
        One :class:`ExportRemovalResult` per sorted, de-duplicated variable,
        including explicit ``ownership-unknown``/``edited`` outcomes instead
        of silently claiming a removal.
    """
    names = sorted(set(variables))
    for variable in names:
        if not _ENV_VAR_PATTERN.fullmatch(variable):
            msg = f"Invalid environment variable name: {variable!r}"
            raise ValueError(msg)
    return [remove_bashrc_export(sandbox_name, variable) for variable in names]
