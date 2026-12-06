from typing import List, Tuple

Finding = Tuple[str, str, str]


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
    slash = after.find("/")
    authority = after if slash < 0 else after[:slash]
    path = "" if slash < 0 else after[slash:]
    if authority == "" or authority.endswith("@"):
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
