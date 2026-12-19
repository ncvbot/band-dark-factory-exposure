"""Deployments, scans, changes, exposures, summary and tokens (spec sections 5, 8, 9, 11)."""
import re

from .errors import ApiError, not_found, validation_failed
from .mutation import require_key, run
from .router import query_params, reply, route
from .validation import (check_fields, criticality_value, day_value, ecosystem_value,
                         int_in, is_identifier, object_value, optional_ecosystem, package_name,
                         version_value, windows_value)
from .versions import ECOSYSTEMS


def _deployment_for(req, app):
    """The deployment in the path; a team sees only its own."""
    dep = app.state.deployments.get(req.groups[0])
    if dep is None or (req.caller.role == "team" and dep.team_id != req.caller.team_id):
        raise not_found("no such deployment")
    return dep


@route("GET", r"/deployments/([^/]*)", ("team", "ops"))
def get_deployment(req, app):
    return reply(200, {"deployment": _deployment_for(req, app).to_json()})


@route("POST", r"/deployments/([^/]*)/scans", ("scanner",))
def post_scan(req, app):
    dep = _deployment_for(req, app)
    body = req.json_body()
    check_fields(body, required=("day", "packages"))
    day_value(body["day"])
    if not isinstance(body["packages"], list):
        raise validation_failed("packages must be a list")
    running = {}
    for item in body["packages"]:
        check_fields(item, required=("package", "version"), optional=("ecosystem",),
                     name="package entry")
        ecosystem = optional_ecosystem(item)
        name = package_name(item["package"])
        key = version_value(ecosystem, item["version"])
        if (ecosystem, name) in running:
            raise validation_failed("a package is listed twice")
        running[(ecosystem, name)] = (key, item["version"])
    idem = require_key(req)

    def decide(state, body):
        for pk, (key, text) in running.items():
            if state.release_of(pk, key) is None:
                raise ApiError(409, "unknown_release",
                               f"{pk[0]} {pk[1]} {text} is not released")
        record = dep.to_json()
        record["packages"] = dep.package_records(running)
        record["last_scan_day"] = body["day"]
        event = {"op": "scan", "deployment_id": dep.deployment_id, "day": body["day"],
                 "packages": [[eco, name, running[(eco, name)][1]] for eco, name in sorted(running)]}
        return event, 200, {"deployment": record}
    return run(req, app, idem, body, decide)


@route("POST", r"/deployments/([^/]*)/changes", ("ops",))
def post_change(req, app):
    dep = _deployment_for(req, app)
    body = req.json_body()
    check_fields(body, required=("day",), optional=("criticality", "windows"))
    day_value(body["day"])
    if "criticality" not in body and "windows" not in body:
        raise validation_failed("a change needs criticality or windows")
    if "criticality" in body:
        criticality_value(body["criticality"])
    if "windows" in body:
        windows_value(body["windows"])
    key = require_key(req)

    def decide(state, body):
        event = {"op": "change", "deployment_id": dep.deployment_id, "day": body["day"]}
        record = dep.to_json()
        for field in ("criticality", "windows"):
            if field in body:
                event[field] = record[field] = body[field]
        return event, 200, {"deployment": record}
    return run(req, app, key, body, decide)


@route("GET", r"/exposures", ("team", "ops"))
def get_exposures(req, app):
    params = query_params(req.query, ("deployment_id", "limit", "after", "ecosystem"))
    ecosystem = ecosystem_value(params["ecosystem"]) if "ecosystem" in params else None
    limit = 100
    if "limit" in params:
        text = params["limit"]
        if re.fullmatch(r"[0-9]{1,9}", text) is None or not 1 <= int(text) <= 500:
            raise validation_failed("limit must be 1 to 500")
        limit = int(text)
    after = None
    if "after" in params:
        parts = params["after"].split("/")
        if len(parts) != 2 or not all(is_identifier(p) for p in parts):
            raise validation_failed("after must be <deployment_id>/<advisory_id>")
        after = (parts[0], parts[1])
    state = app.state
    team_id = req.caller.team_id if req.caller.role == "team" else None
    deployment_id = params.get("deployment_id")
    if deployment_id is not None:
        dep = state.deployments.get(deployment_id)
        if dep is None or (team_id is not None and dep.team_id != team_id):
            raise not_found("no such deployment")
    rows = state.index.page(state.deployment_ids, team_id, state.deployments, deployment_id,
                            after, limit, ecosystem)
    return reply(200, {"exposures": [ex.to_json(state.day) for ex in rows[:limit]],
                       "has_more": len(rows) > limit})


@route("GET", r"/summary", ("ops",))
def get_summary(req, app):
    return reply(200, app.state.index.summary(app.state.day))


@route("POST", r"/tokens", ("ops",))
def post_token(req, app):
    body = req.json_body()
    object_value(body)
    check_fields(body, required=("token", "day"), optional=("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise validation_failed("name exactly one of role and team_id")
    if not isinstance(body["token"], str) or not body["token"]:
        raise validation_failed("token must be a non-empty string")
    day_value(body["day"])
    if "role" in body and body["role"] not in ("feed", "scanner"):
        raise validation_failed("role must be feed or scanner")
    if "team_id" in body and not isinstance(body["team_id"], str):
        raise validation_failed("team_id must be a string")
    key = require_key(req)

    def decide(state, body):
        if "team_id" in body and body["team_id"] not in state.team_tokens:
            raise not_found("no such team")
        if body["token"] in state.held_tokens:
            raise ApiError(409, "token_taken", "that token is or was held by a caller")
        event = {"op": "token", "token": body["token"], "day": body["day"]}
        if "role" in body:
            event["role"] = body["role"]
            who = {"role": body["role"]}
        else:
            event["team_id"] = body["team_id"]
            who = {"team_id": body["team_id"]}
        return event, 200, {"token": {**who, "day": body["day"]}}
    return run(req, app, key, body, decide)


@route("POST", r"/freezes", ("team", "ops"))
def post_freeze(req, app):
    body = req.json_body()
    check_fields(body, required=("deployment_id", "from", "until", "day"))
    if not isinstance(body["deployment_id"], str):
        raise validation_failed("deployment_id must be a string")
    day_value(body["day"])
    first = int_in(body["from"], body["day"], None, "from")
    int_in(body["until"], first, None, "until")
    idem = require_key(req)

    def decide(state, body):
        dep = state.deployments.get(body["deployment_id"])
        if dep is None or (req.caller.role == "team" and dep.team_id != req.caller.team_id):
            raise not_found("no such deployment")
        freeze = {"deployment_id": dep.deployment_id, "from": body["from"],
                  "until": body["until"], "day": body["day"]}
        return dict(freeze, op="freeze"), 201, {"freeze": freeze}
    return run(req, app, idem, body, decide)
