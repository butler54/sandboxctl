"""Credential redaction for log lines shown to users.

The auth log and the OpenCode server log are both untrusted text: either can
contain OAuth JSON bodies, ``Authorization`` headers, environment
assignments, CLI flags, or free-form key/value pairs. Redaction is deliberately
conservative: when a key looks credential-bearing, the *entire* value (including
quoted spaces and escapes) is removed rather than a token prefix.

The placeholder is configurable so existing user-facing formats can stay
stable (``mcp-auth`` uses ``<redacted>``, the OpenCode server log uses
``[REDACTED]``).
"""

from __future__ import annotations

import re

DEFAULT_REDACTED = "<redacted>"

# Whole-key credential markers. Keys are normalised (lowercase, punctuation
# removed) and checked as explicit names first, then by marker. Descriptive
# metadata such as ``token_type`` and ``status_code`` must survive: tests and
# users rely on it to understand the log, and it is not a credential.
_NON_SECRET_KEYS = {
    "tokentype",
    "statuscode",
    "codechallenge",
    "keytype",
    "keyid",
    "secrettype",
    "credentialtype",
    "privatekeytype",
    "expiresin",
    "expiresat",
    "scope",
}
_NON_SECRET_SUFFIXES = (
    "type",
    "id",
    "url",
    "uri",
    "endpoint",
    "name",
    "count",
    "length",
    "expiresin",
    "expiresat",
)
_SECRET_KEY_EXACT = {
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "secret",
    "clientsecret",
    "password",
    "passwd",
    "pwd",
    "credential",
    "credentials",
    "apikey",
    "privatekey",
    "accesskey",
    "secretkey",
    "authorization",
    "auth",
    "code",
    "authcode",
    "authorizationcode",
}
_SECRET_KEY_MARKERS = (
    "token",
    "secret",
    "password",
    "passwd",
    "credential",
    "private",
    "key",
    "authorization",
)


def _normalise_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.strip().strip("\"'").lower())


def is_sensitive_key(key: str) -> bool:
    """True when ``key`` names a credential that must never be printed."""
    normal = _normalise_key(key)
    if not normal:
        return False
    if normal in _NON_SECRET_KEYS:
        return False
    if normal in _SECRET_KEY_EXACT:
        return True
    if any(normal.endswith(suffix) for suffix in _NON_SECRET_SUFFIXES):
        return False
    return any(marker in normal for marker in _SECRET_KEY_MARKERS)


# Key/value pairs in JSON, YAML, shell, and log output. The value alternatives
# are ordered: fully quoted values (including escapes and spaces) first, then
# an unquoted scalar that stops at structural delimiters. Matching the whole
# quoted value is what prevents the remainder of a password with spaces from
# leaking.
_KV_RE = re.compile(
    r"(?P<prefix>(?P<keyquote>[\"']?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)"
    r"(?P=keyquote)\s*[:=]\s*)"
    r"(?P<value>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|"
    r"[^\s,}\]&;\"']+(?:[ \t]+[^\s,}\]&;\"']+)*)"
)

# A sensitive key followed by an opening quote but no closing quote before the
# end of the line. Redact the rest of the line rather than leaking a partial
# untrusted value.
_UNTERMINATED_KV_RE = re.compile(
    r"(?P<prefix>(?P<keyquote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)(?P=keyquote)\s*[:=]\s*)"
    r"(?P<quote>[\"'])(?P<value>(?:(?!(?P=quote))[^\n])*)$"
)

# Authorization headers, with or without an explicit scheme. The scheme stays
# visible (``Bearer [REDACTED]``); the value is consumed so a later key/value
# pass cannot leave its first token behind. Placeholders are skipped by that
# pass, so the scheme's first token cannot be mistaken for a new value.
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?)"
    r"(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s,}\]&;\"']+)"
)

# Standalone credentials not attached to a key (e.g. ``Bearer abc.def``).
_STANDALONE_AUTH_RE = re.compile(r"(?i)\b((?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{8,}")

# URL query parameters. Sensitive keys and long opaque values are redacted;
# the URL structure (including non-sensitive short state values) is preserved.
_QUERY_PARAM_RE = re.compile(r"([?&]([A-Za-z0-9_.\-]+)=)([^&\s'\"#]*)")

# OpenCode 2.x prints an auto-generated credential as
# ``server password <value>``; ``--password <value>`` appears in CLI echoes.
# Quoted values are consumed in full so spaces cannot leak the remainder.
_VALUE_SHAPE_PATTERN = r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|\S+"
_SPACED_LABEL_RE = re.compile(rf"(?i)\b((?:server\s+)?password\s+)(?P<value>{_VALUE_SHAPE_PATTERN})")
_CLI_SECRET_RE = re.compile(rf"(?i)(--(?:password|passwd|token|secret)(?:=|\s+))(?P<value>{_VALUE_SHAPE_PATTERN})")


def _redacted_value(quote: str, placeholder: str) -> str:
    return f"{quote}{placeholder}{quote}" if quote else placeholder


def redact_text(text: str, *, placeholder: str = DEFAULT_REDACTED) -> str:
    """Return ``text`` with credential values replaced by ``placeholder``.

    Handles JSON-aware key/value pairs (any credential-looking key, full
    quoted value including spaces and escapes), Authorization Bearer/Basic
    headers, standalone credentials, URL parameters, environment assignments,
    ``server password`` output, and CLI secret flags.
    """
    if not text:
        return text

    def redact_kv(match: re.Match[str]) -> str:
        # A previous pass may already have inserted the placeholder. The
        # unquoted value pattern excludes closing brackets, so compare the
        # value against the placeholder with its final character removed too.
        value = match.group("value")
        if placeholder in match.group(0) or (len(placeholder) > 1 and value.startswith(placeholder[:-1])):
            return match.group(0)
        key = match.group("key")
        if not is_sensitive_key(key):
            # A non-sensitive prefix may still contain a credential
            # assignment in its value (for example ``error: token=...``).
            # Recurse into the value rather than swallowing the match whole.
            redacted_value = redact_text(value, placeholder=placeholder)
            if redacted_value == value:
                return match.group(0)
            return f"{match.group('prefix')}{redacted_value}"
        # Unquoted Authorization headers were fully handled by the pass above;
        # leave them alone so the KV pass cannot truncate the placeholder at a
        # closing bracket. Quoted JSON headers still need this pass.
        if _normalise_key(key) == "authorization" and not value.startswith(('"', "'")):
            return match.group(0)
        quote = value[0] if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0] else ""
        return f"{match.group('prefix')}{_redacted_value(quote, placeholder)}"

    def redact_unterminated(match: re.Match[str]) -> str:
        if not is_sensitive_key(match.group("key")):
            return match.group(0)
        quote = match.group("quote")
        return f"{match.group('prefix')}{_redacted_value(quote, placeholder)}"

    def redact_param(match: re.Match[str]) -> str:
        key, value = match.group(2), match.group(3)
        # Preserve short, clearly non-sensitive values (e.g. state=xyz);
        # redact credential-looking keys and long opaque values.
        if is_sensitive_key(key) or len(value) >= 16:
            return f"{match.group(1)}{placeholder}"
        return match.group(0)

    redacted = _AUTH_HEADER_RE.sub(rf"\g<1>{placeholder}", text)
    redacted = _KV_RE.sub(redact_kv, redacted)
    redacted = _UNTERMINATED_KV_RE.sub(redact_unterminated, redacted)
    redacted = _STANDALONE_AUTH_RE.sub(rf"\g<1>{placeholder}", redacted)
    redacted = _QUERY_PARAM_RE.sub(redact_param, redacted)
    redacted = _SPACED_LABEL_RE.sub(rf"\g<1>{placeholder}", redacted)
    return _CLI_SECRET_RE.sub(rf"\g<1>{placeholder}", redacted)
