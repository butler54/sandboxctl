"""Adversarial tests for the shared credential redactor."""

from __future__ import annotations

import json

from sandboxctl.redaction import DEFAULT_REDACTED, is_sensitive_key, redact_text


def _assert_no_leak(redacted: str, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in redacted


class TestSensitiveKeys:
    def test_oauth_code_bearing_keys_are_sensitive(self) -> None:
        for key in (
            "code_verifier",
            "device_code",
            "authorization_code",
            "code",
            "auth_code",
            "Code_Verifier",
            "DEVICE-CODE",
        ):
            assert is_sensitive_key(key), key

    def test_session_cookie_and_verifier_keys_are_sensitive(self) -> None:
        for key in ("session", "session_id", "cookie", "Set-Cookie", "verifier"):
            assert is_sensitive_key(key), key

    def test_descriptive_metadata_stays_visible(self) -> None:
        for key in (
            "token_type",
            "status_code",
            "code_challenge",
            "code_challenge_method",
            "client_id",
            "key_id",
            "private_key_type",
            "expires_in",
            "scope",
        ):
            assert not is_sensitive_key(key), key


class TestRecursiveStructuredRedaction:
    def test_nested_objects_and_arrays_are_redacted(self) -> None:
        raw = json.dumps(
            {
                "payload": {
                    "oauth": {"code_verifier": "VERIFIER-SECRET", "device_code": "DEVICE-SECRET"},
                    "items": [
                        {"authorization_code": "AUTH-CODE"},
                        {"nested": [{"client_secret": "NESTED-SECRET"}]},
                    ],
                },
                "session": "SESSION-SECRET",
                "cookie": "COOKIE-SECRET",
            }
        )
        redacted = redact_text(raw)
        _assert_no_leak(
            redacted,
            "VERIFIER-SECRET",
            "DEVICE-SECRET",
            "AUTH-CODE",
            "NESTED-SECRET",
            "SESSION-SECRET",
            "COOKIE-SECRET",
        )
        parsed = json.loads(redacted)
        assert parsed["payload"]["oauth"]["code_verifier"] == DEFAULT_REDACTED
        assert parsed["payload"]["oauth"]["device_code"] == DEFAULT_REDACTED
        assert parsed["payload"]["items"][0]["authorization_code"] == DEFAULT_REDACTED
        assert parsed["payload"]["items"][1]["nested"][0]["client_secret"] == DEFAULT_REDACTED

    def test_mixed_case_keys_inside_structured_objects(self) -> None:
        raw = '{"OAuth": {"CoDe_VeRiFiEr": "MIXED-VERIFIER"}, "SESSION_ID": "MIXED-SESSION", "Cookie": "MIXED-COOKIE"}'
        redacted = redact_text(raw)
        _assert_no_leak(redacted, "MIXED-VERIFIER", "MIXED-SESSION", "MIXED-COOKIE")
        assert redacted.count(DEFAULT_REDACTED) == 3

    def test_values_with_spaces_and_escapes_are_removed_whole(self) -> None:
        raw = json.dumps(
            {
                "oauth": {
                    "code_verifier": "verifier with spaces",
                    "device_code": 'device "quoted" and \\ escaped',
                },
                "private_key": "-----BEGIN PRIVATE KEY-----\\nbody\\n-----END PRIVATE KEY-----",
            }
        )
        redacted = redact_text(raw)
        _assert_no_leak(
            redacted,
            "verifier with spaces",
            "quoted",
            "escaped",
            "PRIVATE KEY-----",
            "body",
        )

    def test_embedded_json_keeps_surrounding_text(self) -> None:
        raw = '2026-12-02 INFO request body={"payload":{"code_verifier":"EMBEDDED-VERIFIER"}} status=ok'
        redacted = redact_text(raw)
        _assert_no_leak(redacted, "EMBEDDED-VERIFIER")
        assert redacted.startswith("2026-12-02 INFO request body=")
        assert redacted.endswith(" status=ok")

    def test_sensitive_key_with_brace_or_bracket_value_is_removed_whole(self) -> None:
        for raw, leaked in (
            ("password={plain-brace-secret}", "plain-brace-secret"),
            ("secret=[one,two,three]", "one"),
            ("credentials: {token: NESTEDPY, other: VISIBLE}", "NESTEDPY"),
            ("credentials: {'token': 'NESTEDQUOTED'}", "NESTEDQUOTED"),
        ):
            redacted = redact_text(raw)
            _assert_no_leak(redacted, leaked)
            assert DEFAULT_REDACTED in redacted

    def test_json_encoded_as_an_escaped_string_is_redacted(self) -> None:
        raw = '{"message":"{\\"password\\":\\"ESCAPED-NESTED-SECRET\\"}"}'
        redacted = redact_text(raw)
        _assert_no_leak(redacted, "ESCAPED-NESTED-SECRET")
        message = json.loads(redacted)["message"]
        assert "password" in message
        assert DEFAULT_REDACTED in message


class TestPlaceholderHandling:
    def test_secret_containing_placeholder_is_still_redacted(self) -> None:
        for placeholder in (DEFAULT_REDACTED, "[REDACTED]"):
            raw = f'{{"client_secret": "prefix{placeholder}suffix"}} password="alpha{placeholder}omega"'
            redacted = redact_text(raw, placeholder=placeholder)
            _assert_no_leak(redacted, "prefix", "suffix", "alpha", "omega")
            assert redacted.count(placeholder) == 2
            assert "client_secret" in redacted

    def test_already_redacted_value_is_idempotent(self) -> None:
        for placeholder in (DEFAULT_REDACTED, "[REDACTED]"):
            raw = f'{{"token": "{placeholder}"}}'
            assert redact_text(raw, placeholder=placeholder) == raw
            # A scheme plus placeholder is not *exactly* the placeholder, so
            # the whole authorization value is replaced rather than skipped.
            assert redact_text(f'{{"authorization": "Bearer {placeholder}"}}', placeholder=placeholder) == (
                f'{{"authorization": "{placeholder}"}}'
            )

    def test_placeholder_is_not_skipped_by_containment(self) -> None:
        # Only an exact placeholder may be left alone; a value that merely
        # contains it is a secret and must be replaced.
        raw = '{"device_code": "not-really-<redacted>-but-secret"}'
        redacted = redact_text(raw)
        assert "not-really" not in redacted
        assert redacted == '{"device_code": "<redacted>"}'


class TestNonSecretsSurvive:
    def test_metadata_and_short_state_are_preserved(self) -> None:
        raw = (
            '{"access_token":"SECRET","token_type":"Bearer","status_code":200,'
            '"code_challenge":"challenge-value","client_id":"client-123"} '
            "https://127.0.0.1/callback?code=SECRETCODE&state=ok"
        )
        redacted = redact_text(raw)
        _assert_no_leak(redacted, "SECRET", "SECRETCODE")
        assert '"token_type":"Bearer"' in redacted
        assert '"status_code":200' in redacted
        assert '"code_challenge":"challenge-value"' in redacted
        assert '"client_id":"client-123"' in redacted
        assert "state=ok" in redacted

    def test_authorization_scheme_survives(self) -> None:
        redacted = redact_text("Authorization: Bearer abc.def.ghi", placeholder="[REDACTED]")
        assert redacted == "Authorization: Bearer [REDACTED]"


class TestSharedHelper:
    def test_open_cmd_server_log_uses_recursive_redactor(self) -> None:
        from sandboxctl.open_cmd import _redact_server_log

        raw = '{"oauth":{"code_verifier":"OPEN-CMD-VERIFIER"},"device_code":"OPEN-CMD-DEVICE"}'
        redacted = _redact_server_log(raw)
        _assert_no_leak(redacted, "OPEN-CMD-VERIFIER", "OPEN-CMD-DEVICE")
        assert "[REDACTED]" in redacted
