import ipaddress
from typing import List, Tuple

Finding = Tuple[str, str, str]


def _has_valid_hostport(hostport: str) -> bool:
    if not hostport:
        return False
    if hostport.startswith("["):
        end = hostport.find("]")
        if end <= 1:
            return False
        host, tail = hostport[1:end], hostport[end + 1 :]
        if "%" in host:
            return False
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
        if not tail:
            return True
        if not tail.startswith(":"):
            return False
        port = tail[1:]
        stripped = port.lstrip("0") or "0"
        return bool(port) and port.isascii() and port.isdigit() and len(stripped) <= 5 and int(stripped) <= 65535
    if "[" in hostport or "]" in hostport or hostport.count(":") > 1:
        return False
    if ":" in hostport:
        host, port = hostport.split(":", 1)
        stripped = port.lstrip("0") or "0"
        if not port or not port.isascii() or not port.isdigit() or len(stripped) > 5 or int(stripped) > 65535:
            return False
    else:
        host = hostport
    return bool(host) and all(33 <= ord(ch) < 127 for ch in host)


def url_findings(url: str) -> List[Finding]:
    """Rules for a Client Identifier URL. Dot segments are matched as written; percent-encoded forms are not decoded."""
    rest = url
    fragment = "#" in rest
    if fragment:
        rest = rest[: rest.index("#")]
    query = "?" in rest
    if query:
        rest = rest[: rest.index("?")]
    if "://" not in rest:
        return [("url-invalid", "error", "the client identifier URL needs a scheme, ://, and a host")]
    scheme, after = rest.split("://", 1)
    if not scheme:
        return [("url-invalid", "error", "the client identifier URL needs a scheme, ://, and a host")]
    slash = after.find("/")
    authority = after if slash < 0 else after[:slash]
    path = "" if slash < 0 else after[slash:]
    hostport = authority.rsplit("@", 1)[-1]
    if not _has_valid_hostport(hostport):
        return [("url-invalid", "error", "the client identifier URL needs a host")]
    out: List[Finding] = []
    if scheme.lower() != "https":
        out.append(("url-scheme", "error", "the client identifier URL scheme must be https"))
    if "@" in authority:
        out.append(("url-userinfo", "error", "the client identifier URL must not have a userinfo part"))
    if fragment:
        out.append(("url-fragment", "error", "the client identifier URL must not have a fragment"))
    if path in ("", "/"):
        out.append(("url-path", "error", "the client identifier URL path must not be empty or just /"))
    if any(segment in (".", "..") for segment in path.split("/")):
        out.append(("url-dot-segment", "error", "the client identifier URL path must not have . or .. segments"))
    if query:
        out.append(("url-query", "warn", "a query string in the client identifier URL is allowed but discouraged"))
    return out
