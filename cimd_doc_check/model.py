import json
from decimal import Decimal, DecimalException
from typing import Any, Dict, List, Tuple

MAX_BYTES = 1000000
MAX_URL = 2048


class InputError(Exception):
    pass


def no_constant(name: str) -> Any:
    raise InputError("the JSON constant %s is not allowed" % name)


def no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise InputError("a key is repeated in one object")
        out[key] = value
    return out


def load_document(data: bytes) -> Dict[str, Any]:
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8")
    try:
        doc = json.loads(text, parse_float=Decimal, parse_int=Decimal, parse_constant=no_constant, object_pairs_hook=no_duplicates)
    except InputError:
        raise
    except (ValueError, RecursionError, DecimalException):
        raise InputError("the file is not valid JSON")
    if not isinstance(doc, dict):
        raise InputError("the document must be a JSON object")
    return doc


def check_url_argument(value: str, name: str) -> str:
    if not 1 <= len(value) <= MAX_URL or not all(33 <= ord(c) < 127 for c in value):
        raise InputError("%s must be 1 to 2048 printable ASCII characters without spaces" % name)
    return value
