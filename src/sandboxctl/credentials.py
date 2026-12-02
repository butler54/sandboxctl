"""Cross-platform credential storage abstraction."""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from collections.abc import Iterable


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


_ENV_VAR_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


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
    """
    if not _ENV_VAR_PATTERN.fullmatch(variable):
        msg = f"Invalid environment variable name: {variable!r}"
        raise ValueError(msg)
    # Deferred import to avoid a circular import: openshell (indirectly)
    # imports this module, and tests patch ``sandboxctl.openshell``.
    from sandboxctl import openshell as osh

    encoded = base64.b64encode(value.encode()).decode()
    script = (
        f"sed -i '/^[[:space:]]*export[[:space:]]\\+{variable}=/d' "
        f"/sandbox/.bashrc 2>/dev/null; "
        f"printf 'export {variable}=\"$(printf %%s {encoded} | base64 -d)\"\\n' "
        f">> /sandbox/.bashrc"
    )
    osh.sandbox_exec_pipe(sandbox_name, script)


def remove_bashrc_export(sandbox_name: str, variable: str) -> bool:
    """Remove a sandboxctl-managed ``export VARIABLE=`` line from ``.bashrc``.

    Only valid environment variable names are accepted, so the generated
    ``sed`` expression cannot be broadened into an arbitrary pattern. Like
    :func:`upsert_bashrc_export`, this matches indented and legacy forms and
    is idempotent: deleting an absent line succeeds without changing the
    file. Callers must pass only variables sandboxctl itself injected; the
    command never reads or writes the secret value.

    Returns:
        ``True`` once the removal command has been dispatched.
    """
    if not _ENV_VAR_PATTERN.fullmatch(variable):
        msg = f"Invalid environment variable name: {variable!r}"
        raise ValueError(msg)
    # Deferred import to avoid a circular import: openshell (indirectly)
    # imports this module, and tests patch ``sandboxctl.openshell``.
    from sandboxctl import openshell as osh

    script = f"sed -i '/^[[:space:]]*export[[:space:]]\\+{variable}=/d' /sandbox/.bashrc 2>/dev/null || true"
    osh.sandbox_exec_pipe(sandbox_name, script)
    return True


def remove_bashrc_exports(sandbox_name: str, variables: Iterable[str]) -> list[str]:
    """Remove several sandboxctl-managed exports from a sandbox's ``.bashrc``.

    Names are validated and de-duplicated first, so a bad name fails before
    any sandbox command runs. Removal is idempotent and secret-safe; see
    :func:`remove_bashrc_export`.

    Returns:
        The sorted variable names whose removal was dispatched.
    """
    names = sorted(set(variables))
    for variable in names:
        if not _ENV_VAR_PATTERN.fullmatch(variable):
            msg = f"Invalid environment variable name: {variable!r}"
            raise ValueError(msg)
    for variable in names:
        remove_bashrc_export(sandbox_name, variable)
    return names
