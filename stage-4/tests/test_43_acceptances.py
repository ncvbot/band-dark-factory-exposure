"""Stage 4: accepted risk (POST /acceptances), accepted_until, overdue/weight 0, as_of/known interplay, plans, failed upgrades."""
import pytest
from conftest import *
from helpers4 import *


def test_acceptance_response_and_roles():
    d3_exposed(sev=50, day=2)
    r = accept("d3", "A1", 40, 12)
    assert r.status == 201 and r.json == {"acceptance": {"deployment_id": "d3", "advisory_id": "A1", "from": 12, "until": 40}}
    for tok in (FEED, SCAN):
        assert_err(accept("d3", "A1", 40, 12, tok=tok), 403, "forbidden")
    assert_err(accept("d3", "A1", 40, 12, tok="nope"), 401, "unauthenticated")
    assert accept("d3", "A1", 40, 12, tok=T2).status == 201                         # d3 is team t2's
    assert_err(accept("d3", "A1", 40, 12, tok=T1), 404, "not_found")                 # another team's deployment
    assert_err(accept("d3", "A1", 40, 12, tok=T3), 404, "not_found")
    assert summary()["day"] == 12


@pytest.mark.parametrize("body", [
    {"advisory_id": "A1", "until": 20, "day": 5}, {"deployment_id": "d3", "until": 20, "day": 5}, {"deployment_id": "d3", "advisory_id": "A1", "day": 5},
    {"deployment_id": "d3", "advisory_id": "A1", "until": 20}, {"deployment_id": "d3", "advisory_id": "A1", "until": 4, "day": 5},
    {"deployment_id": "d3", "advisory_id": "A1", "until": "20", "day": 5}, {"deployment_id": "d3", "advisory_id": "A1", "until": 20.5, "day": 5},
    {"deployment_id": "d3", "advisory_id": "A1", "until": True, "day": 5}, {"deployment_id": "d3", "advisory_id": "A1", "until": None, "day": 5},
    {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": -1}, {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5, "from": 5},
    {"deployment_id": "d 3", "advisory_id": "A1", "until": 20, "day": 5}, {"deployment_id": "d3", "advisory_id": "A/1", "until": 20, "day": 5},
    {"deployment_id": "", "advisory_id": "A1", "until": 20, "day": 5}, {"deployment_id": 3, "advisory_id": "A1", "until": 20, "day": 5},
    {"deployment_id": "d3", "advisory_id": "x" * 65, "until": 20, "day": 5}, [], "x", None,
])
def test_acceptance_validation(body):
    d3_exposed(sev=50, day=2)
    assert_err(post("/acceptances", OPS, body), 422, "validation_failed")
    assert summary()["day"] == 2 and one(at(), "d3", "A1")["accepted_until"] is None


def test_acceptance_key_and_order_of_checks():
    d3_exposed(sev=50, day=4)
    b = {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}
    assert_err(post("/acceptances", OPS, b, key=None), 422, "validation_failed")
    assert_err(post("/acceptances", OPS, b, key="k" * 201), 422, "validation_failed")
    must(rel("libz", "1.3.0", 8), 201)
    # stale_time comes before the state (unknown deployment / not exposed)
    assert_err(post("/acceptances", OPS, dict(b, deployment_id="nope"), key="st-1"), 409, "stale_time")
    assert_err(post("/acceptances", OPS, dict(b, advisory_id="NOPE"), key="st-2"), 409, "stale_time")
    # body before everything state-dependent
    assert_err(post("/acceptances", OPS, dict(b, deployment_id="nope", until=1, day=9)), 422, "validation_failed")
    assert_err(accept("nope", "A1", 20, 9), 404, "not_found")
    assert_err(accept("d1", "A1", 20, 9), 409, "not_exposed")                       # d1 runs nothing
    assert_err(accept("d3", "NOPE", 20, 9), 409, "not_exposed")                     # unknown advisory
    assert_err(accept("nope", "NOPE", 20, 9), 404, "not_found")                     # deployment first
    assert_err(accept("d2", "A1", 20, 9, tok=T2), 404, "not_found")                 # another team's deployment: 404 before not_exposed
    assert summary()["day"] == 8 and one(at(), "d3", "A1")["accepted_until"] is None


def test_acceptance_replay_and_reuse():
    d3_exposed(sev=50, day=2)
    r1 = accept("d3", "A1", 30, 5, key="ac-1")
    must(rel("libz", "1.3.0", 9), 201)
    r2 = accept("d3", "A1", 30, 5, key="ac-1")                                       # repeat before stale_time
    assert r2.status == 201 and r2.json == r1.json
    assert_err(accept("d3", "A1", 31, 5, key="ac-1"), 409, "idempotency_key_reuse")
    n1 = accept("d1", "A1", 30, 9, key="ac-2")
    assert_err(n1, 409, "not_exposed")
    assert accept("d1", "A1", 30, 9, key="ac-2").json == n1.json


def test_not_exposed_after_close_and_for_a_withdrawn_advisory():
    d3_exposed(sev=50, day=2)
    must(scan("d3", [("libz", "1.2.0")], 4), 200)                                    # no longer exposed
    assert_err(accept("d3", "A1", 20, 5), 409, "not_exposed")
    must(scan("d3", [("libz", "1.0.0")], 6), 200)
    assert accept("d3", "A1", 20, 6).status == 201
    must(withdraw("A1", 7), 200)
    assert_err(accept("d3", "A1", 20, 8), 409, "not_exposed")


def test_accepted_exposure_fields_live_and_in_summary():
    d3_exposed(sev=95, day=2)                                                        # fix_by 9, weight 5*95 (x5 overdue)
    must(rel("libz", "1.3.0", 12), 201)
    e = one(at(), "d3", "A1")
    assert e["overdue"] is True and e["accepted_until"] is None
    assert summary()["overdue"] == 1 and summary()["risk"] == 5 * 95 * 5
    must(accept("d3", "A1", 40, 12), 201)
    e = one(at(), "d3", "A1")
    assert e["accepted_until"] == 40 and e["overdue"] is False and e["opened_day"] == 2 and e["fix_by"] == 9
    s = summary()
    assert s["open_exposures"] == 1 and s["overdue"] == 0 and s["risk"] == 0 and s["exploited_open"] == 0
    assert one(at(tok=T2), "d3", "A1")["accepted_until"] == 40                         # the team view too
    assert one(at(as_of=11), "d3", "A1")["accepted_until"] is None and one(at(as_of=11), "d3", "A1")["overdue"] is True
    assert one(at(as_of=12), "d3", "A1")["accepted_until"] == 40 and one(at(as_of=12), "d3", "A1")["overdue"] is False
    assert summ(as_of=11)["risk"] == 5 * 95 * 5 and summ(as_of=12)["risk"] == 0


def test_accepted_exploited_exposure_keeps_exploited_but_weighs_nothing():
    d3_exposed(sev=60, day=2)
    must(flag("A1", 5), 200)
    assert summary()["risk"] == 5 * 60 * 10 and summary()["exploited_open"] == 1
    must(accept("d3", "A1", 30, 6), 201)
    e = one(at(), "d3", "A1")
    assert e["exploited"] is True and e["overdue"] is False and e["accepted_until"] == 30
    s = summary()
    assert s["open_exposures"] == 1 and s["exploited_open"] == 1 and s["risk"] == 0


def test_acceptance_window_from_until():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 20, 10), 201)                                              # from 10 (the request's day)
    must(rel("libz", "1.3.0", 25), 201)
    assert one(at(as_of=9), "d3", "A1")["accepted_until"] is None
    assert one(at(as_of=10), "d3", "A1")["accepted_until"] == 20
    assert one(at(as_of=20), "d3", "A1")["accepted_until"] == 20
    assert one(at(as_of=21), "d3", "A1")["accepted_until"] is None                      # until passed
    assert one(at(), "d3", "A1")["accepted_until"] is None                              # live day 25
    assert summ(as_of=20)["risk"] == 0 and summ(as_of=21)["risk"] == 250


def test_until_equal_day_and_highest_until_wins():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 10, 10), 201)                                              # one day
    must(accept("d3", "A1", 30, 11), 201)
    must(accept("d3", "A1", 15, 12), 201)                                              # shorter: does not shorten
    must(rel("libz", "1.3.0", 14), 201)
    assert one(at(as_of=10), "d3", "A1")["accepted_until"] == 10
    assert one(at(as_of=11), "d3", "A1")["accepted_until"] == 30
    assert one(at(as_of=12), "d3", "A1")["accepted_until"] == 30
    assert one(at(), "d3", "A1")["accepted_until"] == 30


def test_acceptance_belongs_to_the_pair_not_to_one_exposure():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 50, 5), 201)
    must(scan("d3", [("libz", "1.2.0")], 6), 200)
    assert at() == []
    must(scan("d3", [("libz", "1.0.0")], 8), 200)                                       # exposed again: a new exposure
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 8 and e["accepted_until"] == 50 and e["overdue"] is False
    assert one(at(as_of=7), "d3", "A1") is None


def test_acceptance_does_not_change_other_exposures():
    d3_exposed(sev=50, day=2)
    must(scan("d2", [("libz", "1.0.0")], 3), 200)
    must(accept("d3", "A1", 20, 4), 201)
    lst = at()
    assert [(e["deployment_id"], e["accepted_until"]) for e in lst] == [("d2", None), ("d3", 20)]
    assert summary()["risk"] == 2 * 50


def test_acceptance_in_known_prefix():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 30, 6), 201)
    must(rel("libz", "1.3.0", 8), 201)
    assert one(at(as_of=7, known=7), "d3", "A1")["accepted_until"] == 30
    assert one(at(as_of=7, known=8), "d3", "A1")["accepted_until"] == 30
    assert one(at(as_of=5, known=8), "d3", "A1")["accepted_until"] is None


# ------------------------------------------------------------------------------------------------ plans
def test_plan_leaves_accepted_exposures_off_the_list():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 30, 5), 201)
    r = must(plan(5, 10), 201)
    assert r["plan"]["upgrades"] == []                                                  # rule 4 does not count it: fewer slots is fine


def test_plan_takes_accepted_exposure_once_the_acceptance_ended():
    d3_exposed(sev=50, day=2)
    must(accept("d3", "A1", 6, 5), 201)
    r = must(plan(7, 10), 201)                                                           # until 6 < plan day 7: not accepted that day
    assert r["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]


def test_plan_other_exposures_still_obey_rule_4():
    d3_exposed(sev=50, day=2)
    must(scan("d2", [("libz", "1.0.0")], 3), 200)                                       # d2 window days 1, 4 (mod 7)
    must(accept("d3", "A1", 30, 4), 201)
    r = must(plan(4, 10), 201)
    assert r["plan"]["upgrades"] == [{"deployment_id": "d2", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]


def test_plan_ranks_without_accepted_exposures():
    for v in ("1.0.0", "1.2.0", "2.0.0"):
        must(rel("libz", v, 0), 201)
        must(rel("libx", v, 0), 201)
    must(scan("d3", [("libz", "1.0.0"), ("libx", "1.0.0")], 1), 200)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=90, day=2), 201)
    must(adv("A2", "libx", [("1.0.0", "1.2.0")], sev=20, day=2), 201)
    must(accept("d3", "A1", 30, 3), 201)
    r = must(plan(3, 1), 201)                                                            # one slot: A1 (heavier) is accepted, so libx moves
    assert r["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "libx", "version": "1.2.0"}]


def test_failed_upgrades_leave_the_exposure_for_the_next_plan():
    d3_exposed(sev=50, day=2)
    r1 = must(plan(3, 5), 201)
    assert len(r1["plan"]["upgrades"]) == 1                                              # d3 has every window
    # the team fails to carry it out; the scanner reports no change
    assert one(at(), "d3", "A1")["opened_day"] == 2 and summary()["open_exposures"] == 1
    r2 = must(plan(4, 5), 201)
    assert r2["plan"]["upgrades"] == r1["plan"]["upgrades"]
    must(scan("d3", [("libz", "1.0.0")], 5), 200)                                        # an unchanged report changes nothing
    assert one(at(), "d3", "A1")["opened_day"] == 2
    assert must(plan(5, 5), 201)["plan"]["upgrades"] == r1["plan"]["upgrades"]
