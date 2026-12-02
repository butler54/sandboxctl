"""Credential redaction for log lines shown to users.

The auth log and the OpenCode server log are both untrusted text: either can
contain OAuth JSON bodies, ``Authorization`` headers, environment
assignments, CLI flags, or free-form key/value pairs. Redaction is deliberately
conservative: when a key looks credential-bearing, the *entire* value (including
quoted spaces and escapes) is removed rather than a token prefix.

Structured JSON objects and arrays are redacted recursively, keyed on
credential-bearing names. OAuth handshake values (``code_verifier``,
``device_code``, ``authorization_code``) are treated as secrets even though they
are not conventional "tokens".

The placeholder is configurable so existing user-facing formats can stay
stable (``mcp-auth`` uses ``<redacted>``, the OpenCode server log uses
``[REDACTED]``).
"""

from __future__ import annotations

import json
import re
from typing import Any

DEFAULT_REDACTED = "<redacted>"

# Existing placeholders are protected with this sentinel while the regex passes
# run, so a secret that merely *contains* the placeholder is still redacted and
# previously-redacted text is not processed a second time. It is restored to the
# caller's placeholder before returning.
_PLACEHOLDER_SENTINEL = "\x00sandboxctl:redacted\x00"

# Whole-key credential markers. Keys are normalised (lowercase, punctuation
# removed) and checked as explicit names first, then by marker. Descriptive
# metadata such as ``token_type`` and ``status_code`` must survive: tests and
# users rely on it to understand the log, and it is not a credential.
_NON_SECRET_KEYS = {
    "tokentype",
    "statuscode",
    "codechallenge",
    "codechallengemethod",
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
    "codeverifier",
    "devicecode",
    "verifier",
    "session",
    "sessionid",
    "cookie",
    "cookies",
    "setcookie",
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
    "verifier",
    "session",
    "cookie",
    "code",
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


def redact_structure(value: Any, *, placeholder: str = DEFAULT_REDACTED) -> Any:
    """Return ``value`` with credential values removed recursively.

    Dicts and lists are walked at any depth. A sensitive key's value is replaced
    wholesale (including nested objects), and mixed-case or punctuation-heavy
    key spellings are recognised via :func:`is_sensitive_key`.
    """
    if isinstance(value, dict):
        return {
            key: (placeholder if is_sensitive_key(str(key)) else redact_structure(item, placeholder=placeholder))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_structure(item, placeholder=placeholder) for item in value]
    if isinstance(value, str):
        # JSON is sometimes nested as an escaped string (for example a logged
        # ``message`` field). Parse and redact it too when it is structured.
        stripped = value.strip()
        if len(stripped) > 1 and stripped[0] in "{[" and stripped[-1] in "}]":
            try:
                parsed = json.loads(stripped)
            except (TypeError, ValueError):
                return value
            if isinstance(parsed, (dict, list)):
                redacted = redact_structure(parsed, placeholder=placeholder)
                if redacted != parsed:
                    return _dump_json(redacted, stripped)
    return value


def _json_object_end(text: str, start: int) -> int | None:
    """Return the index just past the balanced JSON object/array at ``start``."""
    stack: list[str] = []
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            stack.append(char)
        elif char in "}]":
            if not stack:
                return None
            opener = stack.pop()
            if (char == "}" and opener != "{") or (char == "]" and opener != "["):
                return None
            if not stack:
                return index + 1
    return None


def _looks_like_json_start(text: str, index: int) -> bool:
    """Cheap filter so bracket-decorated log lines are not parsed as JSON."""
    if text[index] == "{":
        return True
    following = text[index + 1 : index + 2]
    return following in {'"', "{", "[", "]", "}", "-"} or following.isdigit() or following in "tfn"


def _dump_json(value: Any, original: str) -> str:
    """Serialise redacted JSON, matching compact separators when appropriate."""
    compact = '": ' not in original and '", ' not in original
    if compact:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return json.dumps(value, ensure_ascii=False)


def _redact_json_spans(text: str, *, placeholder: str) -> str:
    """Recursively redact JSON objects/arrays embedded in free-form log text."""
    if "{" not in text and "[" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    index = 0
    while index < len(text):
        if text[index] not in "{[" or not _looks_like_json_start(text, index):
            index += 1
            continue
        end = _json_object_end(text, index)
        if end is None:
            index += 1
            continue
        candidate = text[index:end]
        try:
            parsed = json.loads(candidate)
        except (TypeError, ValueError):
            index += 1
            continue
        if not isinstance(parsed, (dict, list)):
            index += 1
            continue
        parts.append(text[cursor:index])
        parts.append(_dump_json(redact_structure(parsed, placeholder=placeholder), candidate))
        cursor = end
        index = end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


# A credential-bearing key whose value is an object/array-shaped blob (valid
# JSON, a Python-style dict, or any balanced brace/bracket group). The ordinary
# key/value regex stops at the first ``}``/``]``/comma, which would leave the
# body of a nested value visible.
_BRACKET_VALUE_RE = re.compile(
    r"(?P<prefix>(?P<keyquote>[\"']?)(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)(?P=keyquote)\s*[:=]\s*)"
    r"(?P<open>[\[{])"
)


def _redact_bracket_values(text: str, *, placeholder: str) -> str:
    """Redact balanced object/array values of sensitive keys in free-form text."""
    if "{" not in text and "[" not in text:
        return text
    parts: list[str] = []
    cursor = 0
    search = 0
    while True:
        match = _BRACKET_VALUE_RE.search(text, search)
        if match is None:
            break
        if not is_sensitive_key(match.group("key")):
            # Descend into the value so a nested sensitive key is still found.
            search = match.end()
            continue
        start = match.start("open")
        end = _json_object_end(text, start)
        parts.append(text[cursor : match.start("prefix")])
        parts.append(f"{match.group('prefix')}{placeholder}")
        if end is None:
            # Unterminated value: consume the rest rather than leak a partial.
            cursor = len(text)
            break
        cursor = end
        search = end
    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)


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
# pass cannot leave its first token behind.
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


def _quoted_placeholder(value: str, placeholder: str) -> str:
    quote = value[0] if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0] else ""
    return f"{quote}{placeholder}{quote}" if quote else placeholder


def redact_text(text: str, *, placeholder: str = DEFAULT_REDACTED) -> str:
    """Return ``text`` with credential values replaced by ``placeholder``.

    Handles JSON-aware key/value pairs (any credential-looking key, full
    quoted value including spaces and escapes), recursively redacts structured
    JSON objects/arrays embedded in the text, Authorization Bearer/Basic
    headers, standalone credentials, URL parameters, environment assignments,
    ``server password`` output, and CLI secret flags.
    """
    if not text:
        return text

    text = _redact_json_spans(text, placeholder=placeholder)
    text = _redact_bracket_values(text, placeholder=placeholder)
    # Protect placeholders already present (or inserted by the structured pass)
    # so a value that *contains* the placeholder is not mistaken for an
    # already-redacted value.
    protected = text.replace(placeholder, _PLACEHOLDER_SENTINEL) if placeholder else text

    def redact_kv(match: re.Match[str]) -> str:
        value = match.group("value")
        key = match.group("key")
        if not is_sensitive_key(key):
            # A non-sensitive prefix may still contain a credential
            # assignment in its value (for example ``error: token=...``).
            # Recurse into the value rather than swallowing the match whole.
            redacted_value = redact_text(value, placeholder=placeholder)
            if redacted_value == value:
                return match.group(0)
            return f"{match.group('prefix')}{redacted_value}"
        # Unquoted Authorization headers were fully handled by the pass below;
        # leave them alone so the KV pass cannot truncate the scheme.
        if _normalise_key(key) == "authorization" and not value.startswith(('"', "'")):
            return match.group(0)
        return f"{match.group('prefix')}{_quoted_placeholder(value, _PLACEHOLDER_SENTINEL)}"

    def redact_unterminated(match: re.Match[str]) -> str:
        if not is_sensitive_key(match.group("key")):
            return match.group(0)
        quote = match.group("quote")
        return f"{match.group('prefix')}{quote}{_PLACEHOLDER_SENTINEL}{quote}"

    def redact_param(match: re.Match[str]) -> str:
        key, value = match.group(2), match.group(3)
        # Preserve short, clearly non-sensitive values (e.g. state=xyz);
        # redact credential-looking keys and long opaque values.
        if is_sensitive_key(key) or len(value) >= 16:
            return f"{match.group(1)}{_PLACEHOLDER_SENTINEL}"
        return match.group(0)

    redacted = _KV_RE.sub(redact_kv, protected)
    redacted = _UNTERMINATED_KV_RE.sub(redact_unterminated, redacted)
    redacted = _AUTH_HEADER_RE.sub(rf"\g<1>{_PLACEHOLDER_SENTINEL}", redacted)
    redacted = _STANDALONE_AUTH_RE.sub(rf"\g<1>{_PLACEHOLDER_SENTINEL}", redacted)
    redacted = _QUERY_PARAM_RE.sub(redact_param, redacted)
    redacted = _SPACED_LABEL_RE.sub(rf"\g<1>{_PLACEHOLDER_SENTINEL}", redacted)
    redacted = _CLI_SECRET_RE.sub(rf"\g<1>{_PLACEHOLDER_SENTINEL}", redacted)
    return redacted.replace(_PLACEHOLDER_SENTINEL, placeholder)
