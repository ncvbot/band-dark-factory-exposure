"""Releases and advisories (spec sections 6 and 7); the feed's endpoints."""
from .errors import ApiError, not_found
from .mutation import require_key, run
from .router import reply, route
from .validation import (check_fields, day_value, identifier, int_in, package_name, ranges_value,
                         version_value)
from .versions import format_version


@route("POST", r"/releases", ("feed",))
def post_release(req, app):
    body = req.json_body()
    check_fields(body, required=("package", "version", "day"))
    package = package_name(body["package"])
    version = version_value(body["version"])
    day_value(body["day"])
    key = require_key(req)

    def decide(state, body):
        if state.is_released(package, version):
            raise ApiError(409, "already_released", "that package version is already released")
        text = format_version(version)
        payload = {"release": {"package": package, "version": text, "day": body["day"]}}
        return {"op": "release", "package": package, "version": text, "day": body["day"]}, 201, payload
    return run(req, app, key, body, decide)


@route("POST", r"/advisories", ("feed",))
def post_advisory(req, app):
    body = req.json_body()
    check_fields(body, required=("advisory_id", "package", "ranges", "severity", "likelihood",
                                 "day"))
    advisory_id = identifier(body["advisory_id"], "advisory_id")
    package = package_name(body["package"])
    ranges = [r.to_json() for r in ranges_value(body["ranges"])]
    severity = int_in(body["severity"], 0, 100, "severity")
    likelihood = int_in(body["likelihood"], 0, 1000, "likelihood")
    day_value(body["day"])
    key = require_key(req)

    def decide(state, body):
        if advisory_id in state.advisories:
            raise ApiError(409, "already_exists", "that advisory already exists")
        advisory = {"advisory_id": advisory_id, "package": package, "ranges": ranges,
                    "severity": severity, "likelihood": likelihood,
                    "published_day": body["day"], "exploited_day": None}
        event = {"op": "advisory", "advisory_id": advisory_id, "package": package,
                 "ranges": ranges, "severity": severity, "likelihood": likelihood,
                 "day": body["day"]}
        return event, 201, {"advisory": advisory}
    return run(req, app, key, body, decide)


@route("POST", r"/advisories/([^/]*)/exploited", ("feed",))
def post_exploited(req, app):
    advisory = app.state.advisories.get(req.groups[0])
    if advisory is None:
        raise not_found("no such advisory")
    body = req.json_body()
    check_fields(body, required=("day",))
    day_value(body["day"])
    key = require_key(req)

    def decide(state, body):
        if advisory.exploited_day is not None:
            raise ApiError(409, "already_exploited", "that advisory is already flagged")
        event = {"op": "exploited", "advisory_id": advisory.advisory_id, "day": body["day"]}
        return event, 200, {"advisory": advisory.to_json(exploited_day=body["day"])}
    return run(req, app, key, body, decide)


@route("GET", r"/advisories/([^/]*)", ("ops",))
def get_advisory(req, app):
    advisory = app.state.advisories.get(req.groups[0])
    if advisory is None:
        raise not_found("no such advisory")
    return reply(200, {"advisory": advisory.to_json()})
