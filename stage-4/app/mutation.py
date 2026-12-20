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
FINGERPRINT_KEPT = 32       # hex digits of a request's digest the store keeps (128 bits)


def pack_body(text: str) -> str:
    """A response body as the idempotency store keeps it: long ones compressed ("z:" and base64,
    which no JSON body starts with), so that journal and export stay small."""
    if len(text) <= COMPRESS_OVER:
        return text
    return "z:" + base64.b64encode(zlib.compress(text.encode("utf-8"), 1)).decode("ascii")


def scan_reference(dep, index: int) -> str:
    """What the store keeps of a scan's answer: not the list, which the scan log has, but where
    to find it ("r|" and fields: deployment, scan number, criticality, windows)."""
    return "r|%s|%d|%d|%s" % (dep.deployment_id, index, dep.criticality,
                              ",".join(str(w) for w in dep.windows))


def unpack_body(stored: str, state=None) -> str:
    if stored.startswith("z:"):
        return zlib.decompress(base64.b64decode(stored[2:])).decode("utf-8")
    if stored.startswith("r|"):
        _, dep_id, index, criticality, windows = stored.split("|")
        index, criticality = int(index), int(criticality)
        windows = [int(w) for w in windows.split(",")]
        dep = state.deployments[dep_id]
        record = {"deployment_id": dep_id, "team_id": dep.team_id, "criticality": criticality,
                  "windows": windows,
                  "packages": dep.package_records(dep.packages_at_index(index)),
                  "last_scan_day": dep.scan_days[index]}
        return json.dumps({"deployment": record}, separators=(",", ":"))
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
        if not fp.startswith(prior[0]):
            raise ApiError(409, "idempotency_key_reuse",
                           "the key was used for a different request")
        return Response(prior[1], unpack_body(prior[2], state))
    try:
        if body["day"] < state.day:
            raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
        made = decide(state, body)
        event, status, payload = made[:3]
        kept = made[3] if len(made) > 3 else None
    except ApiError as err:
        event, status, payload, kept = None, err.status, err.body(), None
    text = json.dumps(payload, separators=(",", ":"))
    app.commit(event, [scope, key, fp[:FINGERPRINT_KEPT], status, kept if kept is not None else pack_body(text)])
    return Response(status, text)


def require_object_with_day(body):
    from .validation import day_value, object_value
    object_value(body)
    if "day" not in body:
        raise validation_failed("body is missing day")
    day_value(body["day"])
