"""Request record, route table and the shared request pipeline pieces."""
import hashlib
import json
import re
from urllib.parse import unquote

from .errors import ApiError, validation_failed

ROUTES = []


class Response:
    __slots__ = ("status", "text", "content_type", "raw")

    def __init__(self, status: int, text: str = "", content_type="application/json", raw=None):
        self.status = status
        self.text = text
        self.content_type = content_type
        self.raw = raw              # bytes, for static files


def reply(status: int, payload) -> Response:
    return Response(status, json.dumps(payload, separators=(",", ":")))


def route(method: str, pattern: str, roles):
    """Register a handler. `roles` is None for an open endpoint, else the callers that may call it."""
    compiled = re.compile(pattern)

    def register(handler):
        ROUTES.append((method, compiled, roles, handler))
        return handler
    return register


def match(method: str, path: str):
    """((roles, handler), groups); (None, True) if only other methods exist; (None, False) if none."""
    other_method = False
    for verb, pattern, roles, handler in ROUTES:
        m = pattern.fullmatch(path)
        if m is None:
            continue
        if verb != method:
            other_method = True
            continue
        return (roles, handler), [unquote(g) for g in m.groups()]
    return None, other_method


class Request:
    def __init__(self, method, path, query, headers, body, caller=None, groups=()):
        self.method = method
        self.path = path
        self.query = query            # list of (name, value)
        self.headers = headers
        self.body = body              # bytes
        self.caller = caller
        self.groups = groups

    def json_body(self):
        """The parsed JSON body (any value); 422 when it is not JSON."""
        try:
            text = self.body.decode("utf-8")
            return json.loads(text, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            raise validation_failed("the body is not valid JSON") from None


def _reject_constant(name):
    raise ValueError(name)


def fingerprint(method: str, path: str, body) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(f"{method}\0{path}\0{canonical}".encode("utf-8")).hexdigest()


def query_params(query, allowed):
    """Known query parameters as a dict; a repeated one is a validation failure."""
    found = {}
    for name, value in query:
        if name in allowed:
            if name in found:
                raise validation_failed(f"{name} is given twice")
            found[name] = value
    return found
