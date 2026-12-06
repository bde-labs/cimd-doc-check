from typing import Any, Dict, List, Tuple

from .urls import Finding, url_findings

SYMMETRIC = ("client_secret_post", "client_secret_basic", "client_secret_jwt")
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi")


def strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def methods(doc: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Declared authentication methods as (field, method) pairs; wrong-typed fields are skipped."""
    out: List[Tuple[str, str]] = []
    one = doc.get("token_endpoint_auth_method")
    if isinstance(one, str):
        out.append(("token_endpoint_auth_method", one))
    many = doc.get("token_endpoint_auth_methods_supported")
    if strings(many):
        out.extend(("token_endpoint_auth_methods_supported", m) for m in many)
    return out


def type_findings(doc: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    wants = (("token_endpoint_auth_method", isinstance(doc.get("token_endpoint_auth_method", ""), str), "a string"),
             ("token_endpoint_auth_methods_supported", strings(doc.get("token_endpoint_auth_methods_supported", [])), "a list of strings"),
             ("jwks", isinstance(doc.get("jwks", {}), dict), "an object"),
             ("jwks_uri", isinstance(doc.get("jwks_uri", ""), str), "a string"))
    for name, ok, what in wants:
        if not ok:
            out.append(("field-type", "error", "%s must be %s" % (name, what)))
    return out


def key_findings(doc: Dict[str, Any]) -> List[Finding]:
    jwks = doc.get("jwks")
    if not isinstance(jwks, dict):
        return []
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        return [("jwks-invalid", "error", "jwks must be an object with a keys list of objects")]
    out: List[Finding] = []
    for i, key in enumerate(keys, 1):
        found = [m for m in PRIVATE_MEMBERS if m in key]
        if key.get("kty") == "oct" and "k" in key:
            found.append("k")
        if found:
            out.append(("jwks-private-key", "error", "jwks key %d has the private member %s" % (i, ", ".join(found))))
    return out


def evaluate(doc: Dict[str, Any], url: str, fetched_from: str) -> List[Finding]:
    out = url_findings(url)
    client_id = doc.get("client_id")
    if not isinstance(client_id, str) or client_id == "":
        out.append(("client-id-missing", "error", "client_id is missing or is not a non-empty string"))
    elif client_id != url:
        out.append(("client-id-mismatch", "error", "client_id is not exactly equal to --url"))
    if url != fetched_from:
        out.append(("fetched-from-mismatch", "error", "--url is not exactly equal to --fetched-from"))
    out.extend(type_findings(doc))
    for name in ("client_secret", "client_secret_expires_at"):
        if name in doc:
            out.append((name.replace("_", "-"), "error", "%s must not be in the document" % name))
    for field, method in methods(doc):
        if method in SYMMETRIC:
            out.append(("symmetric-auth-method", "error", "%s lists %s, which needs a shared secret" % (field, method)))
    out.extend(key_findings(doc))
    if "jwks" in doc and "jwks_uri" in doc:
        out.append(("jwks-and-jwks-uri", "error", "jwks and jwks_uri must not both be present"))
    if ("private_key_jwt" in [m for _, m in methods(doc)]) and "jwks" not in doc and "jwks_uri" not in doc:
        out.append(("private-key-jwt-no-keys", "error", "private_key_jwt is declared with neither jwks nor jwks_uri"))
    if "token_endpoint_auth_method" in doc:
        out.append(("auth-method-present", "warn", "token_endpoint_auth_method is NOT RECOMMENDED in the draft"))
    one, many = doc.get("token_endpoint_auth_method"), doc.get("token_endpoint_auth_methods_supported")
    if isinstance(one, str) and strings(many) and one not in many:
        out.append(("auth-method-not-listed", "error", "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported"))
    return out
