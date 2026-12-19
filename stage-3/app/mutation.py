"""Shared pipeline for requests that change state (spec sections 3, 4 and 12).

Order after the caller, path ids and body were checked: repeated key, stale_time, state.
"""
import base64
import json
import zlib

from .errors import ApiError, validation_failed
from .router import Response, fingerprint
from .validation import idempotency_key


COMPRESS_OVER = 300


def pack_body(text: str) -> str:
    """A response body as the idempotency store keeps it: long ones compressed ("z:" and base64,
    which no JSON body starts with), so that journal and export stay small."""
    if len(text) <= COMPRESS_OVER:
        return text
    return "z:" + base64.b64encode(zlib.compress(text.encode("utf-8"), 1)).decode("ascii")


def unpack_body(stored: str) -> str:
    if stored.startswith("z:"):
        return zlib.decompress(base64.b64decode(stored[2:])).decode("utf-8")
    return stored


def require_key(req) -> str:
    """The Idempotency-Key header, or 422. Called in the body-checking step."""
    return idempotency_key(req.headers.get("Idempotency-Key"))


def run(req, app, key, body, decide) -> Response:
    """Answer a change request.

    `decide(state, body)` checks the state the request needs and returns
    (event, status, payload); it raises ApiError for a refusal. The answer, refusals included,
    is stored under the caller's key so a repeat returns it unchanged.
    """
    state = app.state
    scope = req.caller.scope
    fp = fingerprint(req.method, req.path, body)
    prior = state.idem.get((scope, key))
    if prior is not None:
        if prior[0] != fp:
            raise ApiError(409, "idempotency_key_reuse",
                           "the key was used for a different request")
        return Response(prior[1], unpack_body(prior[2]))
    try:
        if body["day"] < state.day:
            raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
        event, status, payload = decide(state, body)
    except ApiError as err:
        event, status, payload = None, err.status, err.body()
    text = json.dumps(payload, separators=(",", ":"))
    app.commit(event, [scope, key, fp, status, pack_body(text)])
    return Response(status, text)


def require_object_with_day(body):
    from .validation import day_value, object_value
    object_value(body)
    if "day" not in body:
        raise validation_failed("body is missing day")
    day_value(body["day"])
