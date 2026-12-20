"""Deployments, scans, changes, exposures, summary and tokens (spec sections 5, 8, 9, 11)."""
import re
from bisect import bisect_right

from . import moments
from .errors import ApiError, not_found, validation_failed
from .models import event_key
from .mutation import LATE_SCAN_DAYS, require_key, run, scan_reference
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


def as_of_value(state, text):
    """The `as_of` day of a read: an integer from the oldest readable day to the highest accepted
    day; None when the read is not of the past."""
    if text is None:
        return None
    if re.fullmatch(r"[0-9]{1,18}", text) is None or not state.floor <= int(text) <= state.day:
        raise validation_failed("as_of must be a day from %d to %d" % (state.floor, state.day))
    return int(text)


@route("GET", r"/deployments/([^/]*)", ("team", "ops"))
def get_deployment(req, app):
    dep = _deployment_for(req, app)
    as_of = as_of_value(app.state, query_params(req.query, ("as_of",)).get("as_of"))
    if as_of is None or as_of == app.state.day:
        return reply(200, {"deployment": dep.to_json()})
    return reply(200, {"deployment": dep.as_of_json(as_of)})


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
        day = body["day"]
        seq = state.seq + 1                  # the acceptance number this scan will get
        pos = bisect_right(dep.scan_keys, event_key(day, seq))
        before = dep.packages_at_index(pos - 1) if pos else {}
        event = {"op": "scan", "deployment_id": dep.deployment_id, "day": day,
                 "set": [[eco, name, running[(eco, name)][1]] for eco, name in sorted(running)
                         if (eco, name) not in before or before[(eco, name)][1] != running[(eco, name)][1]],
                 "del": [[eco, name] for eco, name in sorted(before) if (eco, name) not in running]}
        # The answer shows the deployment as it is after this scan: a scan that is not the last in
        # the order of its deployment's scans changes what it runs only until the next one.
        last = pos == len(dep.scans)
        record = dep.to_json()
        if last:
            record["packages"] = dep.package_records(running)
        record["last_scan_day"] = day if dep.last_scan_day is None else max(day, dep.last_scan_day)
        kept = scan_reference(dep, day, seq) if last and day >= state.day else None
        return event, 200, {"deployment": record}, kept
    return run(req, app, idem, body, decide, late_window=LATE_SCAN_DAYS)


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


def read_view(state, params):
    """(as_of, cut) of a read: the day asked for and, with `known`, the acceptance number the log
    is cut at (None for the log as it stands). Both None for a read of the present."""
    as_of = as_of_value(state, params.get("as_of"))
    known = params.get("known")
    if known is not None:
        if (as_of is None or re.fullmatch(r"[0-9]{1,18}", known) is None
                or not max(as_of, state.base_day) <= int(known) <= state.day):
            raise validation_failed("known must be a day from as_of to %d, with as_of" % state.day)
        cut = state.cut_for(int(known))
    else:
        cut = None
    if as_of is not None and as_of == state.day and cut is None:
        as_of = None
    return as_of, cut


@route("GET", r"/exposures", ("team", "ops"))
def get_exposures(req, app):
    params = query_params(req.query, ("deployment_id", "limit", "after", "ecosystem", "as_of",
                                      "known"))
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
    as_of, cut = read_view(state, params)
    ecosystem = ecosystem_value(params["ecosystem"]) if "ecosystem" in params else None
    team_id = req.caller.team_id if req.caller.role == "team" else None
    deployment_id = params.get("deployment_id")
    if deployment_id is not None:
        dep = state.deployments.get(deployment_id)
        if dep is None or (team_id is not None and dep.team_id != team_id):
            raise not_found("no such deployment")
    if as_of is None:
        rows = state.index.page(state.deployment_ids, team_id, state.deployments, deployment_id,
                                after, limit, ecosystem)
        shown = [ex.to_json(state.day, state.accepted_until(
            ex.deployment.deployment_id, ex.advisory.advisory_id, state.day) if ex.accepted else None)
            for ex in rows[:limit]]
    else:
        rows = moments.page(state, as_of, cut, team_id, deployment_id, after, limit, ecosystem)
        shown = rows[:limit]
    return reply(200, {"exposures": shown, "has_more": len(rows) > limit})


@route("GET", r"/summary", ("ops",))
def get_summary(req, app):
    state = app.state
    as_of, cut = read_view(state, query_params(req.query, ("as_of", "known")))
    if as_of is None:
        return reply(200, state.index.summary(state.day))
    return reply(200, moments.summary(state, as_of, cut))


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
    if "team_id" in body and not is_identifier(body["team_id"]):
        raise validation_failed("team_id is not a valid id")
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
    if not is_identifier(body["deployment_id"]):
        raise validation_failed("deployment_id is not a valid id")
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


@route("POST", r"/acceptances", ("team", "ops"))
def post_acceptance(req, app):
    body = req.json_body()
    check_fields(body, required=("deployment_id", "advisory_id", "until", "day"))
    for name in ("deployment_id", "advisory_id"):
        if not is_identifier(body[name]):
            raise validation_failed(f"{name} is not a valid id")
    day_value(body["day"])
    int_in(body["until"], body["day"], None, "until")
    idem = require_key(req)

    def decide(state, body):
        dep = state.deployments.get(body["deployment_id"])
        if dep is None or (req.caller.role == "team" and dep.team_id != req.caller.team_id):
            raise not_found("no such deployment")
        if body["advisory_id"] not in state.index.of_deployment(dep.deployment_id):
            raise ApiError(409, "not_exposed", "the deployment has no open exposure to that advisory")
        acceptance = {"deployment_id": dep.deployment_id, "advisory_id": body["advisory_id"],
                      "from": body["day"], "until": body["until"]}
        event = {"op": "acceptance", "deployment_id": dep.deployment_id,
                 "advisory_id": body["advisory_id"], "day": body["day"], "until": body["until"]}
        return event, 201, {"acceptance": acceptance}
    return run(req, app, idem, body, decide)
