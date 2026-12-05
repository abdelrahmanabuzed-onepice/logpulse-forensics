"""Secret, credential, URL userinfo, and public IPv4 redaction engine."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict

# Explicit non-public / private / local IPv4 ranges preserved during redaction.
# Any valid IPv4 address outside these ranges is treated as non-private/public
# and replaced with [REDACTED-IP].
_PRIVATE_IPV4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("0.0.0.0/8"),
)

_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@?#]+)@"
)

_AUTH_HEADER_RE = re.compile(
    r"(\bAuthorization[\"']?\s*[:=]\s*[\"']?(?:Bearer|Basic|Token|ApiKey|Api-Key|Digest|AWS4-HMAC-SHA256)\s+)([^\s\"';,}]+)",
    re.IGNORECASE,
)

_BEARER_TOKEN_RE = re.compile(
    r"(\b(?:Bearer|Basic)\s+)([A-Za-z0-9\-._~+/]{6,}=*)",
    re.IGNORECASE,
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"
)

_API_KEY_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-proj-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{16,}"
    r"|ghp_[A-Za-z0-9]{16,}"
    r"|gho_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{25,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r")\b"
)

_KV_SECRET_RE = re.compile(
    r"(\b(?:password|passwd|pwd|pass|secret|client[_-]secret|api[_-]key|apikey|"
    r"x[_-]api[_-]key|x[_-]auth[_-]token|access[_-]token|refresh[_-]token|"
    r"auth[_-]token|token|private[_-]key|secret[_-]key|"
    r"db[_-]pass|db[_-]password|authorization)\b[\"']?\s*[:=]\s*)"
    r"(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|([^\s,&;}\"']+))",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(
    r"(?<![\d.])("
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"
    r")(?![\d.])"
)


def is_private_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, link-local, or unspecified IPv4."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_IPV4_NETWORKS)


class Redactor:
    """Idempotent scrubber for credentials, tokens, API keys, and public IPv4s."""

    def __init__(self) -> None:
        self.stats: Dict[str, int] = {
            "userinfo_redactions": 0,
            "token_redactions": 0,
            "secret_redactions": 0,
            "ip_redactions": 0,
        }

    def redact(self, text: str) -> str:
        """Scrub all sensitive tokens, secrets, URL userinfo, and public IPv4s."""
        if not text:
            return text

        out = text

        def _sub_userinfo(match: re.Match[str]) -> str:
            userinfo = match.group(2)
            if userinfo == "[REDACTED-CREDENTIAL]":
                return match.group(0)
            self.stats["userinfo_redactions"] += 1
            return f"{match.group(1)}[REDACTED-CREDENTIAL]@"

        out = _URL_USERINFO_RE.sub(_sub_userinfo, out)

        def _sub_auth_header(match: re.Match[str]) -> str:
            val = match.group(2)
            if val.startswith("[REDACTED-"):
                return match.group(0)
            self.stats["token_redactions"] += 1
            return f"{match.group(1)}[REDACTED-TOKEN]"

        out = _AUTH_HEADER_RE.sub(_sub_auth_header, out)

        def _sub_bearer(match: re.Match[str]) -> str:
            val = match.group(2)
            if val.startswith("[REDACTED-"):
                return match.group(0)
            self.stats["token_redactions"] += 1
            return f"{match.group(1)}[REDACTED-TOKEN]"

        out = _BEARER_TOKEN_RE.sub(_sub_bearer, out)

        def _sub_jwt(match: re.Match[str]) -> str:
            self.stats["token_redactions"] += 1
            return "[REDACTED-JWT]"

        out = _JWT_RE.sub(_sub_jwt, out)

        def _sub_api_key(match: re.Match[str]) -> str:
            self.stats["secret_redactions"] += 1
            return "[REDACTED-API-KEY]"

        out = _API_KEY_PREFIX_RE.sub(_sub_api_key, out)

        def _sub_kv(match: re.Match[str]) -> str:
            prefix = match.group(1)
            dq_val, sq_val, bare_val = match.group(2), match.group(3), match.group(4)
            raw_val = dq_val if dq_val is not None else (sq_val if sq_val is not None else (bare_val or ""))
            if "[REDACTED-" in raw_val:
                return match.group(0)
            self.stats["secret_redactions"] += 1
            if dq_val is not None:
                return f'{prefix}"[REDACTED-SECRET]"'
            if sq_val is not None:
                return f"{prefix}'[REDACTED-SECRET]'"
            return f"{prefix}[REDACTED-SECRET]"

        out = _KV_SECRET_RE.sub(_sub_kv, out)

        def _sub_ip(match: re.Match[str]) -> str:
            candidate = match.group(1)
            if is_private_ipv4(candidate):
                return candidate
            self.stats["ip_redactions"] += 1
            return "[REDACTED-IP]"

        out = _IPV4_RE.sub(_sub_ip, out)
        return out

    def redact_obj(self, obj: Any) -> Any:
        """Recursively redact all strings within dicts, lists, and tuples."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, list):
            return [self.redact_obj(item) for item in obj]
        if isinstance(obj, tuple):
            return [self.redact_obj(item) for item in obj]
        if isinstance(obj, dict):
            return {
                self.redact(k) if isinstance(k, str) else k: self.redact_obj(v)
                for k, v in obj.items()
            }
        return obj
