# cimd-doc-check

Offline linter for saved OAuth Client ID Metadata Documents (`draft-ietf-oauth-client-id-metadata-document-03`) checking URL rules, identity matches, auth methods, and JWKS safety.

[![Checks](https://github.com/bde-labs/cimd-doc-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cimd-doc-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.9+, standard library only; never fetches URLs, no network, no file writes; use made-up documents and keys only):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/cimd-doc-check cimd-doc-check \
  --url https://app.example.com/oauth/client.json \
  --fetched-from https://app.example.com/oauth/client.json \
  path/to/client.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/cimd-doc-check
cimd-doc-check [--strict] --url CLIENT_ID_URL --fetched-from FETCHED_URL DOCUMENT_JSON

# Or clone and run on bundled synthetic samples
git clone https://github.com/bde-labs/cimd-doc-check.git && cd cimd-doc-check
python3 -B -m cimd_doc_check \
  --url https://app.example.com/oauth/client.json \
  --fetched-from https://app.example.com/oauth/client.json \
  samples/secret.json
bash check
```

Example output on `samples/clean.json` and `samples/secret.json`:

```text
findings: 0 errors, 0 warnings
```

```text
samples/secret.json client-secret error: client_secret must not be in the document
samples/secret.json client-secret-expires-at error: client_secret_expires_at must not be in the document
findings: 2 errors, 0 warnings
```

## Scope

This is an engineering lint on made-up documents, not a conformance suite and not security advice. It checks the concrete rules of IETF `draft-ietf-oauth-client-id-metadata-document-03` (posted 2 November 2026) as read on Nov 27, 2026, and nothing else. Drafts change, so this is not a conformance suite. It never fetches a URL (fetching is the SSRF risk the draft warns about): it reads one local file and two strings.

## CLI usage and exit codes

```sh
cimd-doc-check [--strict] --url CLIENT_ID_URL --fetched-from FETCHED_URL DOCUMENT_JSON
python3 -B -m cimd_doc_check [--strict] --url CLIENT_ID_URL --fetched-from FETCHED_URL DOCUMENT_JSON
```

`--url` is the client identifier URL, `--fetched-from` is the URL the document was fetched from, and the file is UTF-8 JSON of at most 1,000,000 bytes whose top level is an object. Each URL is 1 to 2048 printable ASCII characters without spaces. The options may come in any order, each at most once. A missing or repeated option, an extra file or any other argument starting with `--` exits `2` with a usage line; an unreadable or invalid file, a repeated JSON key or `NaN` exits `2` with `error: <file>: <reason>`.

Output is one line per finding, `<file> <code> <severity>: <text>`, then `findings: E errors, W warnings`. Messages never repeat the input text.

Exit codes: `0` when there is no error (warnings alone pass), `1` on any error or, with `--strict`, any warning, `2` for bad input or usage.

## Checks

- **Client Identifier URL** (`--url`): `url-scheme` (not `https`), `url-userinfo`, `url-fragment`, `url-path` (empty or exactly `/`), `url-dot-segment` (a `.` or `..` segment as written), all errors; `url-query` is a warning. A port is allowed. A string without a scheme, `://` and a host is `url-invalid` and ends the URL checks.
- **Identity**: `client-id-missing` (absent, empty or not a string), `client-id-mismatch` (`client_id` is not exactly `--url`) and `fetched-from-mismatch` (`--url` is not exactly `--fetched-from`). The comparison is by exact string, so a `:443` or a trailing `/` is a mismatch.
- **Credentials and keys**: `client-secret` and `client-secret-expires-at` when those members are present; `symmetric-auth-method` when `token_endpoint_auth_method` or `token_endpoint_auth_methods_supported` has `client_secret_post`, `client_secret_basic` or `client_secret_jwt`; `jwks-private-key` for a `jwks` key with `d`, `p`, `q`, `dp`, `dq` or `qi`, or `k` on an `oct` key; `jwks-and-jwks-uri` when both are present; `jwks-invalid` when `jwks` has no list of key objects; `field-type` when one of the four auth and key members has the wrong JSON type.
- **Authentication**: `private-key-jwt-no-keys` (`private_key_jwt` declared in either member with neither `jwks` nor `jwks_uri`), `auth-method-present` (warning: the singular member is NOT RECOMMENDED) and `auth-method-not-listed` (the singular value is not in the list when both are present).
- **No false alarms**: `client_uri`, `redirect_uris` and every other member are not checked, so a `client_uri` on another origin and a loopback redirect with any port pass.

## Open facts and the choices made here

No MCP SDK was checked for draft 03 validation. Server-side rules (SSRF address checks, caching, rate limits, error handling) need running code and are out of scope. Percent-encoded dot segments are not decoded, so only `.` and `..` as written are `url-dot-segment`. The scheme is compared without regard to case. The draft expires 6 May 2027 and may change. Also out of scope: fetching or caching documents, authorization-server behaviour, `software_statement`, logo and display rules, Dynamic Client Registration and saved OAuth discovery documents.

## Contributing

Bug reports and feature requests are welcome in [Issues](https://github.com/bde-labs/cimd-doc-check/issues). Questions and usage ideas belong in [Discussions](https://github.com/bde-labs/cimd-doc-check/discussions).
