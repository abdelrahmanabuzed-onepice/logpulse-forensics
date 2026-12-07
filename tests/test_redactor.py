"""Tests for secret, credential, URL userinfo, and public IPv4/IPv6 redaction."""

from __future__ import annotations

from logpulse.redactor import Redactor, is_private_ipv4, is_private_ipv6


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


def test_private_ipv6_classification() -> None:
    assert is_private_ipv6("::1") is True
    assert is_private_ipv6("[::1]") is True
    assert is_private_ipv6("::") is True
    assert is_private_ipv6("fe80::1") is True
    assert is_private_ipv6("fe80::1%eth0") is True
    assert is_private_ipv6("fc00::1") is True
    assert is_private_ipv6("fd12:3456:789a::1") is True
    assert is_private_ipv6("::ffff:127.0.0.1") is True
    assert is_private_ipv6("::ffff:10.0.0.5") is True
    assert is_private_ipv6("::ffff:192.168.1.10") is True

    assert is_private_ipv6("2001:4860:4860::8888") is False
    assert is_private_ipv6("2001:db8::1") is False
    assert is_private_ipv6("2606:4700:4700::1111") is False
    assert is_private_ipv6("::ffff:8.8.8.8") is False
    assert is_private_ipv6("::ffff:203.0.113.77") is False
    assert is_private_ipv6("namespace::Class") is False
    assert is_private_ipv6("ollama::llama") is False


def test_redacts_public_ipv6_mapped_bracketed_and_host_prefixed() -> None:
    redactor = Redactor()
    raw = (
        "dns=2001:4860:4860::8888 "
        "full=2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
        "mapped=::ffff:8.8.8.8 "
        "mapped_port=::ffff:203.0.113.77:443 "
        "bracket=[2001:4860:4860::8888]:443 "
        "url=https://svc:TopSecret99@[2001:4860:4860::8888]:8443/v1 "
        "prefixed=host:2001:4860:4860::8888 "
        "node=web01:2606:4700:4700::1111 "
        "local_v6=::1 link=fe80::1%eth0 ula=fc00::1 ula2=fd12:3456:789a::1 "
        "mapped_priv=::ffff:192.168.1.50 bracket_priv=[::1]:8080 host_priv=host:fe80::1"
    )
    once = redactor.redact(raw)
    twice = redactor.redact(once)

    assert once == twice
    for secret_or_ip in (
        "2001:4860:4860::8888",
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "::ffff:8.8.8.8",
        "8.8.8.8",
        "203.0.113.77",
        "2606:4700:4700::1111",
        "TopSecret99",
    ):
        assert secret_or_ip not in once

    assert "dns=[REDACTED-IP]" in once
    assert "full=[REDACTED-IP]" in once
    assert "mapped=[REDACTED-IP]" in once
    assert "mapped_port=[REDACTED-IP]:443" in once
    assert "bracket=[REDACTED-IP]:443" in once
    assert "url=https://[REDACTED-CREDENTIAL]@[REDACTED-IP]:8443/v1" in once
    assert "prefixed=host:[REDACTED-IP]" in once
    assert "node=web01:[REDACTED-IP]" in once

    # Private / loopback / link-local IPv6 addresses must remain intact
    assert "local_v6=::1" in once
    assert "link=fe80::1%eth0" in once
    assert "ula=fc00::1" in once
    assert "ula2=fd12:3456:789a::1" in once
    assert "mapped_priv=::ffff:192.168.1.50" in once
    assert "bracket_priv=[::1]:8080" in once
    assert "host_priv=host:fe80::1" in once
    assert redactor.stats["ip_redactions"] == 8


def test_preserves_non_ip_double_colon_namespaces_timestamps_and_invalid_ipv6() -> None:
    redactor = Redactor()
    raw = (
        "cpp=namespace::Class model=ollama::llama tricky=ollama::dead "
        "mod=foo::1 time=12:34:56 mac=00:11:22:33:44:55 "
        "bad9=2001:db8:1:2:3:4:5:6:7 bad_dbl=2001:db8::1::2 "
        "unspec=:: "
        "arn=arn:aws:iam::123456789012:role/MyRole "
        "uuid=urn:uuid:123e4567-e89b-12d3-a456-426614174000"
    )
    scrubbed = redactor.redact(raw)
    assert scrubbed == raw
    assert redactor.stats["ip_redactions"] == 0


def test_redacts_hyphen_and_arrow_delimited_ipv6_while_preserving_hyphenated_private_hosts() -> None:
    redactor = Redactor()
    raw = (
        "arrow=2001:4860:4860::8888->fe80::1 "
        "host_arrow=host:2001:4860:4860::8888->fe80::1 "
        "range=2001:4860:4860::8888-2001:4860:4860::8844 "
        "priv_pub=fe80::1-2001:4860:4860::8888 "
        "iface=eth0-::ffff:8.8.8.8 "
        "hyphen_host_pub=web-01:2001:4860:4860::8888 "
        "hyphen_host_priv=web-01:fe80::1 "
        "upper=::FFFF:8.8.8.8 upper_priv=FE80::1"
    )
    once = redactor.redact(raw)
    twice = redactor.redact(once)

    assert once == twice
    assert "2001:4860:4860::8888" not in once
    assert "2001:4860:4860::8844" not in once
    assert "::FFFF:8.8.8.8" not in once
    assert "8.8.8.8" not in once

    assert "arrow=[REDACTED-IP]->fe80::1" in once
    assert "host_arrow=host:[REDACTED-IP]->fe80::1" in once
    assert "range=[REDACTED-IP]-[REDACTED-IP]" in once
    assert "priv_pub=fe80::1-[REDACTED-IP]" in once
    assert "iface=eth0-[REDACTED-IP]" in once
    assert "hyphen_host_pub=web-01:[REDACTED-IP]" in once
    assert "hyphen_host_priv=web-01:fe80::1" in once
    assert "upper=[REDACTED-IP]" in once
    assert "upper_priv=FE80::1" in once
    assert redactor.stats["ip_redactions"] == 8


def test_redacts_groq_anthropic_sendgrid_and_aq_tokens() -> None:
    redactor = Redactor()
    sample = (
        "groq=gsk_AbCdEfGhIjKlMnOpQrStUv "
        "claude=sk-ant-api03-1234567890abcdef "
        "sg=SG.abcdef123456.xyz987654321 "
        "pplx=pplx-1234567890abcdef1234 "
        "aq=AQ.1234567890abcdef1234"
    )
    scrubbed = redactor.redact(sample)
    for tok in (
        "gsk_AbCdEfGhIjKlMnOpQrStUv",
        "sk-ant-api03-1234567890abcdef",
        "SG.abcdef123456.xyz987654321",
        "pplx-1234567890abcdef1234",
        "AQ.1234567890abcdef1234",
    ):
        assert tok not in scrubbed
    assert scrubbed.count("[REDACTED-API-KEY]") == 5
    assert redactor.stats["secret_redactions"] >= 5


def test_redacts_windows_user_profile_paths_idempotently() -> None:
    redactor = Redactor()
    sample = r"Event path C:\Users\abdelrahman\Desktop\secret.log and staging C:\Users\Public\stage.ps1"
    once = redactor.redact(sample)
    assert r"C:\Users\[REDACTED-USER]\Desktop\secret.log" in once
    assert r"C:\Users\Public\stage.ps1" in once
    assert "abdelrahman" not in once
    before_stats = dict(redactor.stats)
    twice = redactor.redact(once)
    assert twice == once
    assert redactor.stats == before_stats


def test_redacts_forward_slash_win_paths_and_token_auth_idempotently() -> None:
    redactor = Redactor()
    sample = "path=C:/Users/abdelrahman/logs/a.txt pub=C:/Users/Public/ok.txt Authorization: Token myTok123456 Token loneTok9876"
    once = redactor.redact(sample)
    assert "C:/Users/[REDACTED-USER]/logs/a.txt" in once
    assert "C:/Users/Public/ok.txt" in once
    assert "abdelrahman" not in once
    assert "myTok123456" not in once
    assert "loneTok9876" not in once
    before_stats = dict(redactor.stats)
    twice = redactor.redact(once)
    assert twice == once
    assert redactor.stats == before_stats


def test_redacts_proxy_auth_raw_auth_prose_safe_basic_and_github_variants() -> None:
    redactor = Redactor()
    sample = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "Authorization: rawtok444 "
        "x-goog-api-key: goog_9988 "
        "ghs_serviceToken1234 github_pat_1234567890abcd "
        "Basic docs explain Token bucket limits "
        r"C:\Users\All Users\Shared\cfg.ini"
    )
    once = redactor.redact(sample)
    assert "Proxy-Authorization: Basic [REDACTED-TOKEN]" in once
    assert "dXNlcjpwYXNz" not in once
    assert "Authorization: [REDACTED-TOKEN]" in once
    assert "rawtok444" not in once
    assert "goog_9988" not in once
    assert "ghs_serviceToken1234" not in once
    assert "github_pat_1234567890abcd" not in once
    assert "Basic docs explain Token bucket limits" in once
    assert r"C:\Users\All Users\Shared\cfg.ini" in once
    before_stats = dict(redactor.stats)
    twice = redactor.redact(once)
    assert twice == once
    assert redactor.stats == before_stats


def test_redacts_linux_home_paths_and_12char_provider_keys_idempotently() -> None:
    redactor = Redactor()
    sample = (
        "home=/home/abdelrahman/.ssh/id_ed25519 "
        "k1=sk-live-AbCdEf123456 k2=gsk_AbCdEf123456 k3=pplx-AbCdEf123456 k4=AIzaAbCdEf1234567890"
    )
    once = redactor.redact(sample)
    assert "/home/[REDACTED-USER]/.ssh/id_ed25519" in once
    for leaked in ("abdelrahman", "sk-live-AbCdEf123456", "gsk_AbCdEf123456", "pplx-AbCdEf123456", "AIzaAbCdEf1234567890"):
        assert leaked not in once
    before_stats = dict(redactor.stats)
    twice = redactor.redact(once)
    assert twice == once
    assert redactor.stats == before_stats


def test_redacts_cli_flag_secrets_12char_aq_sg_hf_and_semicolon_path_boundaries() -> None:
    redactor = Redactor()
    sample = (
        "--api-key cliSecret99 --password qSec88 "
        "aq=AQ.Abcdef123456 sg=SG.Abcdef123456 hf=hf_ab-cd_123456 "
        r"win=C:\Users\Abdelrahman;cmd=ok nix=/home/abdelrahman;id "
        "Token bucket ok"
    )
    once = redactor.redact(sample)
    assert once.startswith("--api-key [REDACTED-SECRET] --password [REDACTED-SECRET]")
    for leaked in ("cliSecret99", "qSec88", "AQ.Abcdef123456", "SG.Abcdef123456", "hf_ab-cd_123456", "Abdelrahman", "abdelrahman"):
        assert leaked not in once
    assert r"C:\Users\[REDACTED-USER];cmd=ok" in once
    assert "/home/[REDACTED-USER];id" in once
    assert "Token bucket ok" in once
    before_stats = dict(redactor.stats)
    assert redactor.redact(once) == once
    assert redactor.stats == before_stats




