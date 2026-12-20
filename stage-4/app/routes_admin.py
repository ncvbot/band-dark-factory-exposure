"""Health and the /_test/ endpoints: reset, export, import (spec sections 4 and 13)."""
import gc
import hashlib
import json

from . import snapshot
from .errors import validation_failed
from .router import Response, reply, route
from .validation import (check_fields, criticality_value, identifier, windows_value)


def validate_fixture(body) -> dict:
    check_fields(body, required=("teams", "deployments", "feed_token", "scanner_token",
                                 "ops_token"))
    tokens = []
    for name in ("feed_token", "scanner_token", "ops_token"):
        if not isinstance(body[name], str) or not body[name]:
            raise validation_failed(f"{name} must be a non-empty string")
        tokens.append(body[name])
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise validation_failed("teams and deployments must be lists")
    teams = []
    for item in body["teams"]:
        check_fields(item, required=("team_id", "token"), name="team")
        identifier(item["team_id"], "team_id")
        if not isinstance(item["token"], str) or not item["token"]:
            raise validation_failed("a team token must be a non-empty string")
        teams.append({"team_id": item["team_id"], "token": item["token"]})
        tokens.append(item["token"])
    team_ids = {t["team_id"] for t in teams}
    if len(team_ids) != len(teams) or len(set(tokens)) != len(tokens):
        raise validation_failed("team ids and tokens must be unique")
    deployments = []
    for item in body["deployments"]:
        check_fields(item, required=("deployment_id", "team_id", "criticality", "windows"),
                     name="deployment")
        identifier(item["deployment_id"], "deployment_id")
        if item["team_id"] not in team_ids:
            raise validation_failed("a deployment names a team that is not listed")
        deployments.append({"deployment_id": item["deployment_id"], "team_id": item["team_id"],
                            "criticality": criticality_value(item["criticality"]),
                            "windows": windows_value(item["windows"])})
    if len({d["deployment_id"] for d in deployments}) != len(deployments):
        raise validation_failed("deployment ids must be unique")
    return {"teams": teams, "deployments": deployments, "feed_token": body["feed_token"],
            "scanner_token": body["scanner_token"], "ops_token": body["ops_token"]}


def log_records(doc) -> list:
    """The records of this service's own export, once the document is known to be unchanged."""
    if (set(doc) != {"format", "version", "digest", "records"} or doc["version"] != 5
            or not isinstance(doc["records"], list) or not isinstance(doc["digest"], str)):
        raise ValueError("not an export of this service")
    body = json.dumps(doc["records"], separators=(",", ":")).encode("utf-8")
    if hashlib.sha256(body).hexdigest() != doc["digest"]:
        raise ValueError("the document was changed")
    return doc["records"]


@route("GET", r"/health", None)
def health(req, app):
    return reply(200, {"status": "ok"})


@route("POST", r"/_test/reset", None)
def reset(req, app):
    fixture = validate_fixture(req.json_body())
    app.replace_all({"op": "reset", "fixture": fixture})
    return Response(204)


@route("GET", r"/_test/export", None)
def export(req, app):
    was_enabled = gc.isenabled()
    gc.disable()                    # the document is built from long-lived records: nothing to collect
    try:
        return Response(200, raw=app.export_bytes())
    finally:
        if was_enabled:
            gc.enable()


@route("POST", r"/_test/import", None)
def import_state(req, app):
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        doc = req.json_body()
        try:
            if isinstance(doc, dict) and doc.get("format") == "exposure-log":
                app.replace_with_log(log_records(doc))
            else:
                app.replace_all({"op": "import", "doc": doc})
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError, IndexError):
            raise validation_failed("not a state document of this service") from None
        gc.freeze()                 # the imported state is not scanned by the next collections
    finally:
        if was_enabled:
            gc.enable()
    return Response(204)
