"""Secret, credential, URL userinfo, and public IPv4/IPv6 redaction engine."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Dict, Optional, Tuple, Union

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

# Explicit non-public / private / local IPv6 ranges preserved during redaction.
# IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are evaluated against _PRIVATE_IPV4_NETWORKS.
_PRIVATE_IPV6_NETWORKS = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)

_HEX_HEXTET_RE = re.compile(r"^[0-9a-fA-F]{1,4}$")

_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@?#]+)@"
)
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED-CREDENTIAL\]|\[REDACTED\b)[^/'\"@\s]+@)",
    re.IGNORECASE,
)

_AUTH_HEADER_RE = re.compile(
    r"(\b(?:Proxy-)?Authorization[\"']?\s*[:=]\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key|Digest|AWS4-HMAC-SHA256)\s+)?)"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key|Digest|AWS4-HMAC-SHA256)\s+\[REDACTED\b|\[REDACTED\b)"
    r"([^\s\"';,}\])]+)",
    re.IGNORECASE,
)

_BEARER_TOKEN_RE = re.compile(
    r"("
    r"(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9\-._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9\-._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b)([A-Za-z0-9\-._~+/]{4,}=*)",
    re.IGNORECASE,
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"
)

_API_KEY_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{16,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|npm_[A-Za-z0-9_-]{16,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]{1,})?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
    r")\b"
)

_KV_SECRET_KEYS = (
    r"password|passwd|pwd|pass|secret|client[_-]secret|api[_-]key|apikey|"
    r"x[_-]goog[_-]api[_-]key|x[_-]api[_-]key|x[_-]auth[_-]token|x[_-]csrf[_-]token|"
    r"x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|access[_-]token|refresh[_-]token|"
    r"auth[_-]token|session[_-]token|id[_-]token|csrf[_-]token|token|private[_-]key|secret[_-]key|"
    r"proxy[_-]pass(?:word)?|smtp[_-]pass(?:word)?|db[_-]pass|db[_-]password|auth"
)
_KV_SECRET_RE = re.compile(
    r"((?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")\s+"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r"|authorization)\b[\"']?\s*[:=]\s*"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS + r")\b[\"']?\s*[:=]\s*"
    r"(?=(?:[\"']?(?-i:[^\s,&;}\"'\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))))"
    r"(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|([^\s,&;}\"'\])]+))",
    re.IGNORECASE,
)

_IPV4_RE = re.compile(
    r"(?<!\d)(?<!\d\.)("
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"
    r")(?!\d|\.\d)"
)

_BRACKETED_IPV6_RE = re.compile(
    r"\[([0-9a-fA-F:.]*:[0-9a-fA-F:.]*)(?:%[A-Za-z0-9_.\-]+)?\]"
)

_UNBRACKETED_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9_.:\-])([A-Za-z0-9_.\-]*:[A-Za-z0-9_.:\-%]*)(?![A-Za-z0-9_.:\-%])"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/;>\"'\}\]\),\s]|$))([^\\/:*?\"<>|\r\n';\}\]\),\s]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:[/;>\"'\}\]\),\s]|$))([^/\s\\:*?\"<>|\r\n';\}\]\),]+)"
)


def is_private_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, link-local, or unspecified IPv4."""
    if not isinstance(ip_str, str) or not ip_str.strip():
        return False
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_IPV4_NETWORKS)


def is_private_ipv6(ip_str: str) -> bool:
    """Return True if ip_str is loopback, unspecified, ULA (fc00::/7), link-local (fe80::/10),
    or an IPv4-mapped IPv6 whose embedded IPv4 is private.
    """
    if not isinstance(ip_str, str) or not ip_str:
        return False
    candidate = ip_str.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        addr = ipaddress.IPv6Address(candidate)
    except ValueError:
        return False
    if addr.ipv4_mapped is not None:
        return is_private_ipv4(str(addr.ipv4_mapped))
    return any(addr in net for net in _PRIVATE_IPV6_NETWORKS)


_ZONE_SUFFIX_RE = re.compile(r"^([^%]+)%([A-Za-z0-9_.\-]+)$")


def _try_parse_ipv6_base(candidate: str) -> Optional[str]:
    if "%" in candidate:
        zm = _ZONE_SUFFIX_RE.fullmatch(candidate)
        if not zm:
            return None
        base = zm.group(1)
    else:
        base = candidate
    try:
        ipaddress.IPv6Address(base)
        return base
    except ValueError:
        return None


def _split_ipv6_token(token: str) -> Optional[Tuple[str, str, str]]:
    """Extract (prefix, ipv6_addr, suffix) from an unbracketed token if it contains a valid IPv6.

    Handles host-prefixed forms like ``host:2001:4860:4860::8888`` and scoped ``%zone`` tokens while leaving
    C++/namespace tokens like ``namespace::Class`` or ``ollama::llama`` untouched.
    """
    if token.count(":") < 2:
        return None

    suffix = ""
    core = token
    while core and (core.endswith(".") or (core.endswith(":") and not core.endswith("::"))):
        suffix = core[-1] + suffix
        core = core[:-1]

    if core.count(":") < 2:
        return None

    base = _try_parse_ipv6_base(core)
    if base is not None:
        return "", base, suffix

    prefix = ""
    current = core
    while ":" in current:
        head, rest = current.split(":", 1)
        if not head or rest.startswith(":") or _HEX_HEXTET_RE.fullmatch(head):
            break
        prefix = f"{prefix}{head}:"
        current = rest
        base = _try_parse_ipv6_base(current)
        if base is not None:
            return prefix, base, suffix

    if ":" in current:
        body, tail = current.rsplit(":", 1)
        if body and not body.endswith(":"):
            has_trailing_non_hex = bool(tail) and not _HEX_HEXTET_RE.fullmatch(tail) and not _IPV4_RE.fullmatch(tail)
            has_port_after_embedded_v4 = bool(tail) and tail.isdigit() and "." in body
            if has_trailing_non_hex or has_port_after_embedded_v4:
                base = _try_parse_ipv6_base(body)
                if base is not None:
                    return prefix, base, f":{tail}{suffix}"

    return None


class Redactor:
    """Idempotent scrubber for credentials, tokens, API keys, and public IPv4/IPv6 addresses."""

    def __init__(self) -> None:
        self.stats: Dict[str, int] = {
            "userinfo_redactions": 0,
            "token_redactions": 0,
            "secret_redactions": 0,
            "ip_redactions": 0,
        }

    def redact(self, text: object) -> str:
        """Scrub all sensitive tokens, secrets, URL/http.client userinfo, and public IPv4/IPv6 addresses."""
        if text is None:
            return ""
        if not isinstance(text, str):
            text = str(text)
        if not text:
            return text

        out = text

        def _sub_nonnumeric_port_userinfo(match: re.Match[str]) -> str:
            self.stats["userinfo_redactions"] += 1
            return f"{match.group(1)}[REDACTED-CREDENTIAL]@"

        out = _NONNUMERIC_PORT_USERINFO_RE.sub(_sub_nonnumeric_port_userinfo, out)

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
            if (
                bare_val is not None
                and bare_val.lower() in {"bearer", "basic", "token", "apikey", "api-key", "digest", "aws4-hmac-sha256"}
                and out[match.end():].lstrip().startswith("[REDACTED-")
            ):
                return match.group(0)
            self.stats["secret_redactions"] += 1
            if dq_val is not None:
                return f'{prefix}"[REDACTED-SECRET]"'
            if sq_val is not None:
                return f"{prefix}'[REDACTED-SECRET]'"
            return f"{prefix}[REDACTED-SECRET]"

        out = _KV_SECRET_RE.sub(_sub_kv, out)

        def _sub_win_user(match: re.Match[str]) -> str:
            self.stats["secret_redactions"] += 1
            return f"{match.group(1)}[REDACTED-USER]"

        out = _WIN_USER_PATH_RE.sub(_sub_win_user, out)
        out = _LINUX_HOME_PATH_RE.sub(_sub_win_user, out)

        def _sub_bracketed_ipv6(match: re.Match[str]) -> str:
            candidate = match.group(1)
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                return match.group(0)
            if is_private_ipv6(candidate):
                return match.group(0)
            self.stats["ip_redactions"] += 1
            return "[REDACTED-IP]"

        out = _BRACKETED_IPV6_RE.sub(_sub_bracketed_ipv6, out)

        def _redact_ipv6_segment(segment: str) -> Tuple[bool, str]:
            parsed = _split_ipv6_token(segment)
            if parsed is None:
                return False, segment
            prefix, ipv6_addr, suffix = parsed
            if is_private_ipv6(ipv6_addr):
                return True, segment
            self.stats["ip_redactions"] += 1
            return True, f"{prefix}[REDACTED-IP]{suffix}"

        def _sub_unbracketed_ipv6(match: re.Match[str]) -> str:
            token = match.group(1)
            matched, redacted = _redact_ipv6_segment(token)
            if matched:
                return redacted
            if "-" in token:
                return "-".join(_redact_ipv6_segment(part)[1] for part in token.split("-"))
            return token

        out = _UNBRACKETED_IPV6_RE.sub(_sub_unbracketed_ipv6, out)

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


_DANGEROUS_REPARSE_TAGS = {0xA000000C, 0xA0000003}


def has_control_chars(value: str) -> bool:
    """Return True if string contains ASCII control characters (0x00-0x1f or 0x7f)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Return validated filesystem path string or None on invalid/blank/control input."""
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return None
    return raw


def is_symlink_or_reparse(path: object) -> bool:
    """Return True (fail-closed on blank/invalid/control/OSError paths) if path is a symlink or NTFS junction/mount."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        if os.path.islink(raw):
            return True
        st = os.lstat(raw)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag == 0 or tag in _DANGEROUS_REPARSE_TAGS
    return False


def has_symlink_or_reparse_ancestor(path: object) -> bool:
    """Return True (fail-closed on blank/invalid/control paths) if any existing ancestor is a symlink or NTFS junction."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        parents = Path(os.path.abspath(raw)).parents
    except (OSError, ValueError):
        return True
    for anc in parents:
        if anc != anc.parent and is_symlink_or_reparse(anc):
            return True
    return False


def read_safe_text_file(
    path: Union[str, Path],
    *,
    max_bytes: int = 2 * 1024 * 1024,
    encoding: str = "utf-8",
) -> str:
    """Safely read a regular UTF-8 text file after symlink/ancestor guards, dev/ino TOCTOU parity, and strict byte bounds."""
    if isinstance(max_bytes, bool) or int(max_bytes) <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    limit = int(max_bytes)
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError("Invalid input path (empty, non-path, or contains control characters)")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Unsafe symlink/reparse file path refused: {raw}")
    try:
        st = os.lstat(raw)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError(f"Input file not found: {raw}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot inspect input file: {exc}") from exc
    if not stat.S_ISREG(getattr(st, "st_mode", 0)):
        raise ValueError(f"Refusing non-regular file: {raw}")
    if getattr(st, "st_size", 0) > limit:
        raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {raw}")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Unsafe symlink/reparse file path refused: {raw}")
    with open(raw, "rb") as fh:
        fst = os.fstat(fh.fileno())
        if not stat.S_ISREG(getattr(fst, "st_mode", 0)):
            raise ValueError(f"Refusing non-regular file descriptor: {raw}")
        fd_size = getattr(fst, "st_size", None)
        if fd_size is not None and fd_size > limit:
            raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {raw}")
        l_dev = getattr(st, "st_dev", None)
        l_ino = getattr(st, "st_ino", None)
        f_dev = getattr(fst, "st_dev", None)
        f_ino = getattr(fst, "st_ino", None)
        if (
            l_dev is not None
            and l_ino is not None
            and f_dev is not None
            and f_ino is not None
            and (l_dev or l_ino or f_dev or f_ino)
            and (f_dev, f_ino) != (l_dev, l_ino)
        ):
            raise ValueError(f"File changed during read (TOCTOU mismatch): {raw}")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"File exceeds maximum safe byte limit ({limit} bytes): {raw}")
    return data.decode(encoding)


def atomic_write_text(path: Union[str, Path], content: str, encoding: str = "utf-8") -> Path:
    """Write text atomically to path, rejecting control chars and symlink/reparse targets or ancestors."""
    raw = str(path)
    if not raw.strip() or has_control_chars(raw):
        raise ValueError("Invalid output path (empty or contains control characters)")
    target = Path(path)
    if has_symlink_or_reparse_ancestor(target):
        raise ValueError(f"Unsafe symlink/reparse ancestor directory refused: {target.parent}")
    if os.path.lexists(target.parent) and is_symlink_or_reparse(target.parent):
        raise ValueError(f"Unsafe symlink/reparse parent directory refused: {target.parent}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if has_symlink_or_reparse_ancestor(target) or is_symlink_or_reparse(target.parent):
        raise ValueError(f"Unsafe symlink/reparse parent directory refused: {target.parent}")
    if os.path.lexists(target) and is_symlink_or_reparse(target):
        raise ValueError(f"Unsafe symlink/reparse target refused: {target}")

    fd, tmp_name = tempfile.mkstemp(prefix=".lp_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if has_symlink_or_reparse_ancestor(target) or (os.path.lexists(target) and is_symlink_or_reparse(target)):
            raise ValueError(f"Unsafe symlink/reparse target refused: {target}")
        os.replace(tmp_path, target)
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    return target
