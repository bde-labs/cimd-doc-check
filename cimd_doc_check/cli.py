import sys
from typing import Dict, List, Optional

from .checks import evaluate
from .model import MAX_BYTES, InputError, check_url_argument, load_document

USAGE = "error: expected [--strict] --url CLIENT_ID_URL --fetched-from FETCHED_URL DOCUMENT_JSON"


def read(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data: bytes = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read file")
    return data


def parse_args(argv: List[str]) -> Optional[Dict[str, str]]:
    found: Dict[str, str] = {}
    names: List[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--strict" and "strict" not in found:
            found["strict"] = "yes"
        elif a in ("--url", "--fetched-from") and a[2:] not in found and i + 1 < len(argv):
            found[a[2:]] = argv[i + 1]
            i += 1
        elif a == "" or a.startswith("--"):
            return None
        else:
            names.append(a)
        i += 1
    if len(names) != 1 or "url" not in found or "fetched-from" not in found:
        return None
    found["file"] = names[0]
    return found


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if args is None:
        sys.stderr.write(USAGE + chr(10))
        return 2
    path = args["file"]
    try:
        url = check_url_argument(args["url"], "--url")
        fetched = check_url_argument(args["fetched-from"], "--fetched-from")
        found = evaluate(load_document(read(path)), url, fetched)
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (path, exc) + chr(10))
        return 2
    lines = ["%s %s %s: %s" % (path, code, severity, text) for code, severity, text in found]
    errors = sum(1 for _, severity, _ in found if severity == "error")
    warns = len(found) - errors
    lines.append("findings: %d errors, %d warnings" % (errors, warns))
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if errors > 0 or (warns > 0 and "strict" in args) else 0


def main_cli() -> int:
    return main(sys.argv[1:])
