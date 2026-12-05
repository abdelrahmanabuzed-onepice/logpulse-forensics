"""Tests for secret, credential, URL userinfo, and public IPv4 redaction."""

from __future__ import annotations

from logpulse.redactor import Redactor, is_private_ipv4


def test_private_ipv4_classification() -> None:
    assert is_private_ipv4("10.0.0.1") is True
    assert is_private_ipv4("172.16.5.4") is True
    assert is_private_ipv4("172.31.255.254") is True
    assert is_private_ipv4("192.168.1.100") is True
    assert is_private_ipv4("127.0.0.1") is True
    assert is_private_ipv4("169.254.10.1") is True

    assert is_private_ipv4("8.8.8.8") is False
    assert is_private_ipv4("45.33.32.156") is False
    assert is_private_ipv4("93.184.216.34") is False
    assert is_private_ipv4("198.51.100.42") is False
    assert is_private_ipv4("203.0.113.77") is False
    assert is_private_ipv4("999.999.1.1") is False


def test_redacts_secrets_tokens_userinfo_and_public_ips() -> None:
    redactor = Redactor()
    raw = (
        "db=postgresql://svc_user:TopSecretPass99!@10.0.1.25:5432/prod "
        "Authorization: Bearer abcdef1234567890xyz "
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
        "api_key=sk-proj-testkey1234567890abcdef "
        'password="MyPassword123" '
        "src=45.33.32.156 dst=192.168.1.50 peer=8.8.8.8:53"
    )
    scrubbed = redactor.redact(raw)

    assert "TopSecretPass99!" not in scrubbed
    assert "svc_user" not in scrubbed
    assert "postgresql://[REDACTED-CREDENTIAL]@10.0.1.25:5432/prod" in scrubbed
    assert "abcdef1234567890xyz" not in scrubbed
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in scrubbed
    assert "sk-proj-testkey1234567890abcdef" not in scrubbed
    assert "MyPassword123" not in scrubbed
    assert "45.33.32.156" not in scrubbed
    assert "8.8.8.8" not in scrubbed

    assert "[REDACTED-IP]" in scrubbed
    assert "[REDACTED-IP]:53" in scrubbed
    # Private IPs remain intact
    assert "10.0.1.25" in scrubbed
    assert "192.168.1.50" in scrubbed

    assert redactor.stats["userinfo_redactions"] >= 1
    assert redactor.stats["token_redactions"] >= 2
    assert redactor.stats["secret_redactions"] >= 2
    assert redactor.stats["ip_redactions"] == 2


def test_redaction_preserves_syslog_auth_phrase_and_is_idempotent() -> None:
    redactor = Redactor()
    line = "Failed password for invalid user admin from 198.51.100.42 port 51001 ssh2"
    once = redactor.redact(line)
    twice = redactor.redact(once)

    assert "Failed password for invalid user admin" in once
    assert "198.51.100.42" not in once
    assert "[REDACTED-IP]" in once
    assert once == twice


def test_redact_obj_recursive() -> None:
    redactor = Redactor()
    payload = {
        "client": "93.184.216.34",
        "internal": "10.0.0.5",
        "nested": [{"url": "https://alice:hunter2@api.example.com/v1"}],
    }
    cleaned = redactor.redact_obj(payload)
    assert cleaned["client"] == "[REDACTED-IP]"
    assert cleaned["internal"] == "10.0.0.5"
    assert "hunter2" not in cleaned["nested"][0]["url"]
    assert "[REDACTED-CREDENTIAL]" in cleaned["nested"][0]["url"]


def test_redacts_json_authorization_basic_and_bearer() -> None:
    redactor = Redactor()
    raw = '{"Authorization": "Basic dXNlcjpwYXNzMTIz", "note": "Bearer mySecretToken12345"}'
    scrubbed = redactor.redact(raw)
    assert "dXNlcjpwYXNzMTIz" not in scrubbed
    assert "mySecretToken12345" not in scrubbed
    assert "[REDACTED-TOKEN]" in scrubbed


def test_redacts_escaped_quotes_hyphenated_headers_and_preserves_query_email() -> None:
    redactor = Redactor()
    raw = (
        '{"password": "abc\\"Secret123", "ok": 1} '
        "X-API-Key: myHeaderKey987654 "
        "Authorization: ApiKey rawApiKey555 "
        "GET https://example.com?email=alice@example.com HTTP/1.1"
    )
    scrubbed = redactor.redact(raw)
    assert "Secret123" not in scrubbed
    assert "abc" not in scrubbed
    assert "myHeaderKey987654" not in scrubbed
    assert "rawApiKey555" not in scrubbed
    assert "[REDACTED-SECRET]" in scrubbed
    assert "[REDACTED-TOKEN]" in scrubbed
    assert "https://example.com?email=alice@example.com" in scrubbed
