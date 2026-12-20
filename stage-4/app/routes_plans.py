"""Patch plans (spec section 10)."""
import copy
from types import SimpleNamespace

from .errors import ApiError
from .mutation import require_key, run
from .planner import plan_upgrades
from .router import route
from .validation import check_fields, day_value, int_in


def planning_state(state, day):
    """What the planner sees on `day`: the open exposures that are not accepted that day (an
    accepted exposure is not an open one for rules 3 and 4 and the starting policy)."""
    hidden = {}
    for (dep_id, adv_id), accepted in state.acceptances.items():
        if (any(first <= day <= until for first, until, _ in accepted)
                and adv_id in state.index.by_deployment.get(dep_id, ())):
            hidden.setdefault(dep_id, set()).add(adv_id)
    if not hidden:
        return state
    view = copy.copy(state)
    by_deployment = dict(state.index.by_deployment)
    for dep_id, advisories in hidden.items():
        kept = {a: ex for a, ex in by_deployment[dep_id].items() if a not in advisories}
        if kept:
            by_deployment[dep_id] = kept
        else:
            del by_deployment[dep_id]
    view.index = SimpleNamespace(by_deployment=by_deployment)
    return view


@route("POST", r"/plans", ("ops",))
def post_plan(req, app):
    body = req.json_body()
    check_fields(body, required=("day", "slots"))
    day_value(body["day"])
    int_in(body["slots"], 0, 1000, "slots")
    key = require_key(req)

    def decide(state, body):
        day = body["day"]
        if day in state.plans:
            raise ApiError(409, "already_planned", "that day already has a plan")
        upgrades = [list(u) for u in plan_upgrades(planning_state(state, day), day, body["slots"])]
        event = {"op": "plan", "day": day, "slots": body["slots"], "upgrades": upgrades}
        plan = {"day": day, "slots": body["slots"],
                "upgrades": [{"deployment_id": d, "ecosystem": e, "package": p, "version": v}
                             for d, e, p, v in upgrades]}
        return event, 201, {"plan": plan}
    return run(req, app, key, body, decide)
