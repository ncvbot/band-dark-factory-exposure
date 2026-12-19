"""Releases, yanks and advisories (spec sections 6 and 7 and stage 2); the feed's endpoints."""
from .errors import ApiError, not_found
from .mutation import require_key, run
from .router import reply, route
from .validation import (check_fields, day_value, identifier, int_in, optional_ecosystem,
                         package_name, ranges_value, requires_value, version_value)


@route("POST", r"/releases", ("feed",))
def post_release(req, app):
    body = req.json_body()
    check_fields(body, required=("package", "version", "day"), optional=("ecosystem", "requires"))
    ecosystem = optional_ecosystem(body)
    package = package_name(body["package"])
    key = version_value(ecosystem, body["version"])
    day_value(body["day"])
    requires = requires_value(ecosystem, package, body["requires"]) if "requires" in body else []
    idem = require_key(req)
    pk = (ecosystem, package)

    def decide(state, body):
        if state.release_of(pk, key) is not None:
            raise ApiError(409, "already_released", "that package version is already released")
        record = {"ecosystem": ecosystem, "package": package, "version": body["version"],
                  "day": body["day"], "requires": requires}
        return dict(record, op="release"), 201, {"release": record}
    return run(req, app, idem, body, decide)


@route("POST", r"/yanks", ("feed",))
def post_yank(req, app):
    body = req.json_body()
    check_fields(body, required=("package", "version", "day"), optional=("ecosystem",))
    ecosystem = optional_ecosystem(body)
    package = package_name(body["package"])
    key = version_value(ecosystem, body["version"])
    day_value(body["day"])
    idem = require_key(req)
    pk = (ecosystem, package)

    def decide(state, body):
        release = state.release_of(pk, key)
        if release is None:
            raise ApiError(409, "unknown_release", "that package version is not released")
        if release.yanked_day is not None:
            raise ApiError(409, "already_yanked", "that release is already yanked")
        event = {"op": "yank", "ecosystem": ecosystem, "package": package,
                 "version": release.text, "day": body["day"]}
        payload = {"yank": {"ecosystem": ecosystem, "package": package,
                            "version": release.text, "day": body["day"]}}
        return event, 200, payload
    return run(req, app, idem, body, decide)


@route("POST", r"/advisories", ("feed",))
def post_advisory(req, app):
    body = req.json_body()
    check_fields(body, required=("advisory_id", "package", "ranges", "severity", "likelihood",
                                 "day"), optional=("ecosystem",))
    advisory_id = identifier(body["advisory_id"], "advisory_id")
    ecosystem = optional_ecosystem(body)
    package = package_name(body["package"])
    ranges = [r.to_json() for r in ranges_value(ecosystem, body["ranges"])]
    severity = int_in(body["severity"], 0, 100, "severity")
    likelihood = int_in(body["likelihood"], 0, 1000, "likelihood")
    day_value(body["day"])
    idem = require_key(req)

    def decide(state, body):
        if advisory_id in state.advisories:
            raise ApiError(409, "already_exists", "that advisory already exists")
        advisory = {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
                    "ranges": ranges, "severity": severity, "likelihood": likelihood,
                    "published_day": body["day"], "exploited_day": None}
        event = {"op": "advisory", "advisory_id": advisory_id, "ecosystem": ecosystem,
                 "package": package, "ranges": ranges, "severity": severity,
                 "likelihood": likelihood, "day": body["day"]}
        return event, 201, {"advisory": advisory}
    return run(req, app, idem, body, decide)


@route("POST", r"/advisories/([^/]*)/exploited", ("feed",))
def post_exploited(req, app):
    advisory = app.state.advisories.get(req.groups[0])
    if advisory is None:
        raise not_found("no such advisory")
    body = req.json_body()
    check_fields(body, required=("day",))
    day_value(body["day"])
    idem = require_key(req)

    def decide(state, body):
        if advisory.exploited_day is not None:
            raise ApiError(409, "already_exploited", "that advisory is already flagged")
        event = {"op": "exploited", "advisory_id": advisory.advisory_id, "day": body["day"]}
        return event, 200, {"advisory": advisory.to_json(exploited_day=body["day"])}
    return run(req, app, idem, body, decide)


@route("GET", r"/advisories/([^/]*)", ("ops",))
def get_advisory(req, app):
    advisory = app.state.advisories.get(req.groups[0])
    if advisory is None:
        raise not_found("no such advisory")
    return reply(200, {"advisory": advisory.to_json()})
