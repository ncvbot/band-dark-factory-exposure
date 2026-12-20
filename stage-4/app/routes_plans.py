"""Patch plans (spec section 10)."""
from .errors import ApiError
from .mutation import require_key, run
from .planner import plan_upgrades
from .router import route
from .validation import check_fields, day_value, int_in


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
        upgrades = [list(u) for u in plan_upgrades(state, day, body["slots"])]
        event = {"op": "plan", "day": day, "slots": body["slots"], "upgrades": upgrades}
        plan = {"day": day, "slots": body["slots"],
                "upgrades": [{"deployment_id": d, "ecosystem": e, "package": p, "version": v}
                             for d, e, p, v in upgrades]}
        return event, 201, {"plan": plan}
    return run(req, app, key, body, decide)
