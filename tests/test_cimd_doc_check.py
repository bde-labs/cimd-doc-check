import contextlib
import io
import json
import os
import unittest
from typing import Any, Dict, List, Optional, Tuple

from cimd_doc_check.checks import evaluate
from cimd_doc_check.cli import main
from cimd_doc_check.model import InputError, load_document
from cimd_doc_check.urls import url_findings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "https://app.example.com/oauth/client.json"
KEY = {"kty": "EC", "crv": "P-256", "x": "x-sample", "y": "y-sample"}


def lint(changes: Dict[str, Any], url: str = URL, fetched: Optional[str] = None, drop: Tuple[str, ...] = ()) -> List[str]:
    doc: Dict[str, Any] = {"client_id": url, "client_name": "Example Client"}
    doc.update(changes)
    for name in drop:
        del doc[name]
    found = evaluate(load_document(json.dumps(doc).encode("utf-8")), url, url if fetched is None else fetched)
    return [code for code, _, _ in found]


def severities(url: str) -> List[Tuple[str, str]]:
    return [(code, severity) for code, severity, _ in url_findings(url)]


def run(args: List[str]) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name + ".json")


class CimdTests(unittest.TestCase):
    def test_clean_document_exits_zero(self) -> None:
        self.assertEqual(lint({}), [])
        code, out, err = run(["--url", URL, "--fetched-from", URL, sample("clean")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "findings: 0 errors, 0 warnings" + chr(10))

    def test_client_identifier_url_rules(self) -> None:
        good = ["https://example.com/client", "https://example.com:8443/a/b.json", "https://example.com/a/b/", "https://127.0.0.1:3000/client", "https://[::1]:8443/client"]
        for url in good:
            with self.subTest(url=url):
                self.assertEqual(severities(url), [])
        cases = [("http://example.com/client", "url-scheme"), ("ftp://example.com/client", "url-scheme"),
                 ("https://user@127.0.0.1/client", "url-userinfo"), ("https://user:pw@127.0.0.1/client", "url-userinfo"),
                 ("https://example.com/client#frag", "url-fragment"), ("https://example.com", "url-path"), ("https://example.com/", "url-path"),
                 ("https://example.com:443", "url-path"), ("https://example.com/a/./b", "url-dot-segment"), ("https://example.com/a/../b", "url-dot-segment"),
                 ("https://example.com/..", "url-dot-segment"), ("example.com/client", "url-invalid"), ("https:///client", "url-invalid"),
                 ("https://user@/client", "url-invalid"), ("https://:443/client", "url-invalid"), ("https://user@:443/client", "url-invalid"),
                 ("https://example.com:/client", "url-invalid"), ("https://example.com:abc/client", "url-invalid"),
                 ("https://example.com:70000/client", "url-invalid"), ("https://[]/client", "url-invalid"), ("://example.com/client", "url-invalid")]
        for url, code in cases:
            with self.subTest(url=url):
                self.assertIn((code, "error"), severities(url))
        self.assertEqual(severities("https://example.com/client?x=1"), [("url-query", "warn")])
        self.assertEqual(severities("https://example.com/a.b/..c/.d"), [])
        self.assertEqual(sorted(code for code, _ in severities("http://u@127.0.0.1/?q#f")), ["url-fragment", "url-path", "url-query", "url-scheme", "url-userinfo"])

    def test_identity_match(self) -> None:
        self.assertEqual(lint({}), [])
        self.assertEqual(lint({}, url="https://example.com/client", fetched="https://example.com:443/client"), ["fetched-from-mismatch"])
        self.assertEqual(lint({"client_id": "https://example.com:443/client"}, url="https://example.com/client"), ["client-id-mismatch"])
        self.assertEqual(lint({"client_id": URL + "/"}), ["client-id-mismatch"])
        self.assertEqual(lint({"client_id": URL.upper()}), ["client-id-mismatch"])
        self.assertEqual(lint({}, drop=("client_id",)), ["client-id-missing"])
        self.assertEqual(lint({"client_id": ""}), ["client-id-missing"])
        self.assertEqual(lint({"client_id": 5}), ["client-id-missing"])
        self.assertEqual(lint({"client_id": None}), ["client-id-missing"])

    def test_secret_and_symmetric_methods(self) -> None:
        self.assertEqual(lint({"client_secret": "redacted"}), ["client-secret"])
        self.assertEqual(lint({"client_secret_expires_at": 0}), ["client-secret-expires-at"])
        self.assertEqual(lint({"client_secret": "redacted", "client_secret_expires_at": 0}), ["client-secret", "client-secret-expires-at"])
        for method in ("client_secret_post", "client_secret_basic", "client_secret_jwt"):
            with self.subTest(method=method):
                self.assertEqual(lint({"token_endpoint_auth_methods_supported": [method, "none"]}), ["symmetric-auth-method"])
                self.assertEqual(lint({"token_endpoint_auth_method": method, "token_endpoint_auth_methods_supported": [method]}),
                                 ["symmetric-auth-method", "symmetric-auth-method", "auth-method-present"])
        self.assertEqual(lint({"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"], "jwks": {"keys": [KEY]}}), [])

    def test_jwks_private_members(self) -> None:
        self.assertEqual(lint({"jwks": {"keys": [KEY]}}), [])
        self.assertEqual(lint({"jwks": {"keys": []}}), [])
        for member in ("d", "p", "q", "dp", "dq", "qi"):
            with self.subTest(member=member):
                self.assertEqual(lint({"jwks": {"keys": [dict(KEY, **{member: "redacted"})]}}), ["jwks-private-key"])
        self.assertEqual(lint({"jwks": {"keys": [{"kty": "oct", "k": "redacted"}]}}), ["jwks-private-key"])
        self.assertEqual(lint({"jwks": {"keys": [{"kty": "EC", "k": "redacted"}]}}), [])
        self.assertEqual(lint({"jwks": {"keys": [KEY, dict(KEY, d="redacted"), dict(KEY, d="redacted")]}}), ["jwks-private-key", "jwks-private-key"])
        self.assertEqual(lint({"jwks": {"keys": [KEY]}, "jwks_uri": "https://app.example.com/jwks.json"}), ["jwks-and-jwks-uri"])
        self.assertEqual(lint({"jwks": {"keys": "x"}}), ["jwks-invalid"])
        self.assertEqual(lint({"jwks": {"keys": [1]}}), ["jwks-invalid"])
        self.assertEqual(lint({"jwks": {}}), ["jwks-invalid"])

    def test_authentication_properties(self) -> None:
        self.assertEqual(lint({"token_endpoint_auth_method": "private_key_jwt"}), ["private-key-jwt-no-keys", "auth-method-present"])
        self.assertEqual(lint({"token_endpoint_auth_methods_supported": ["private_key_jwt"]}), ["private-key-jwt-no-keys"])
        self.assertEqual(lint({"token_endpoint_auth_methods_supported": ["private_key_jwt"], "jwks_uri": "https://app.example.com/jwks.json"}), [])
        self.assertEqual(lint({"token_endpoint_auth_method": "none"}), ["auth-method-present"])
        self.assertEqual(lint({"token_endpoint_auth_method": "none", "token_endpoint_auth_methods_supported": ["none"]}), ["auth-method-present"])
        self.assertEqual(lint({"token_endpoint_auth_method": "none", "token_endpoint_auth_methods_supported": ["private_key_jwt"], "jwks_uri": "https://app.example.com/jwks.json"}),
                         ["auth-method-present", "auth-method-not-listed"])
        self.assertEqual(lint({"token_endpoint_auth_method": ["none"], "token_endpoint_auth_methods_supported": "none", "jwks": [], "jwks_uri": None}),
                         ["field-type", "field-type", "field-type", "field-type", "jwks-and-jwks-uri", "auth-method-present"])

    def test_no_false_alarms(self) -> None:
        self.assertEqual(lint({"client_uri": "https://www.other-site.example.org/about"}), [])
        self.assertEqual(lint({"redirect_uris": ["https://other.example.net/cb"]}), [])
        loopback = ["http://127.0.0.1:1/cb", "http://127.0.0.1:53682/cb", "http://[::1]:8080/cb", "http://localhost:9/cb"]
        self.assertEqual(lint({"redirect_uris": loopback}), [])
        self.assertEqual(lint({"client_uri": 5, "redirect_uris": "x", "logo_uri": None, "unknown_member": {"a": 1}}), [])

    def test_cli_exit_codes_and_input_errors(self) -> None:
        usage = "error: expected [--strict] --url CLIENT_ID_URL --fetched-from FETCHED_URL DOCUMENT_JSON" + chr(10)
        f = sample("clean")
        bad_calls = [[], [f], ["--url", URL, f], ["--fetched-from", URL, f], ["--url", URL, "--fetched-from", URL], ["--url", URL, "--fetched-from", URL, f, f],
                     ["--url", URL, "--url", URL, "--fetched-from", URL, f], ["--bogus", "--url", URL, "--fetched-from", URL, f], ["--url", URL, "--fetched-from"],
                     ["--url", URL, "--fetched-from", URL, ""], ["--strict", "--strict", "--url", URL, "--fetched-from", URL, f]]
        for args in bad_calls:
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])
        for bad in ("", "x y", "h" * 2049, chr(228)):
            with self.subTest(bad=len(bad)):
                code, out, err = run(["--url", bad, "--fetched-from", URL, f])
                self.assertEqual((code, out), (2, ""))
        missing = sample("missing")
        self.assertEqual(run(["--url", URL, "--fetched-from", URL, missing]), [2, "", "error: %s: cannot read file" % missing + chr(10)])
        for data, start in ((b"", "the file is not valid JSON"), (b"[1]", "the document must be"), (b"NaN", "the JSON constant"), (b"{" * 100000, "the file is not valid JSON"),
                            (b'{"n": 1e9999999999999999999}', "the file is not valid JSON"),
                            (b'{"a": 1, "a": 2}', "a key is repeated"), (b" " * 1000001, "the file is larger"), (bytes([255]), "the file is not UTF-8")):
            with self.subTest(start=start):
                with self.assertRaises(InputError) as ctx:
                    load_document(data)
                self.assertTrue(str(ctx.exception).startswith(start))
        args = ["--url", URL, "--fetched-from", URL]
        warn = run(args + [sample("warn")])
        self.assertEqual(warn[0], 0)
        self.assertEqual(run(["--strict"] + args + [sample("warn")])[0], 1)
        self.assertEqual(run(args + ["--strict", sample("clean")])[0], 0)
        self.assertEqual(run(args + [sample("secret")])[0], 1)
        self.assertEqual(run(args + [sample("bad_input")])[0], 2)
        for name in os.listdir(os.path.join(ROOT, "samples")):
            result = run(args + [os.path.join(ROOT, "samples", name)])
            self.assertTrue(all(32 <= ord(ch) < 127 or ch == chr(10) for ch in str(result[1]) + str(result[2])))


if __name__ == "__main__":
    unittest.main()
