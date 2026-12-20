"""Stage 4: amendments and withdrawals (validation, check order, effects on exposures, fix_by with the severity of the day read)."""
import pytest
from conftest import *
from helpers4 import *

RS = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def test_amendment_response_and_record():
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=50, lik=120, day=3), 201)
    a = adv_get("A1")
    assert a["amended_day"] is None and a["withdrawn_day"] is None
    r = amend("A1", 5, severity=85)
    assert r.status == 200
    exp = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": RS, "severity": 85, "likelihood": 120,
           "published_day": 3, "exploited_day": None, "amended_day": 5, "withdrawn_day": None}
    assert r.json == {"advisory": exp}
    assert adv_get("A1") == exp
    r = amend("A1", 7, ranges=[("1.0.0", "1.3.0")])
    assert r.json["advisory"]["ranges"] == [{"introduced": "1.0.0", "fixed": "1.3.0"}] and r.json["advisory"]["severity"] == 85
    assert r.json["advisory"]["amended_day"] == 7
    r = amend("A1", 7, ranges=[("1.0.0", "1.3.0")], severity=10)           # same day twice, both accepted
    assert r.status == 200 and r.json["advisory"]["severity"] == 10 and r.json["advisory"]["amended_day"] == 7
    assert summary()["day"] == 7


@pytest.mark.parametrize("body", [
    {"day": 5}, {"day": 5, "likelihood": 3}, {"day": 5, "severity": 101}, {"day": 5, "severity": -1}, {"day": 5, "severity": "5"},
    {"day": 5, "severity": True}, {"day": 5, "severity": None}, {"day": 5, "severity": 5.5}, {"day": 5, "ranges": []},
    {"day": 5, "ranges": None}, {"day": 5, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
    {"day": 5, "ranges": [{"introduced": "1.3.0", "fixed": "1.2.0"}]}, {"day": 5, "ranges": [{"introduced": "x", "fixed": None}]},
    {"day": 5, "ranges": [{"introduced": None}]}, {"day": 5, "ranges": [{"introduced": None, "fixed": None, "x": 1}]},
    {"day": 5, "ranges": [{"introduced": None, "fixed": None}] * 11}, {"day": -1, "severity": 5}, {"day": "5", "severity": 5},
    {"severity": 5}, {"day": 5, "severity": 5, "advisory_id": "A1"}, {"day": 5, "severity": 5, "exploited_day": 3}, [], "x", None,
])
def test_amendment_validation(body):
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], day=3), 201)
    assert_err(post("/advisories/A1/amendments", FEED, body), 422, "validation_failed")
    assert adv_get("A1")["amended_day"] is None and summary()["day"] == 3


def test_amendment_ranges_in_the_advisory_ecosystem():
    must(adv("W1", "libz", [("1.0.0", "1.2.0")], day=1, eco="wren"), 201)
    assert_err(post("/advisories/W1/amendments", FEED, {"day": 2, "ranges": [{"introduced": "1.0", "fixed": None}]}), 422, "validation_failed")
    assert post("/advisories/W1/amendments", FEED, {"day": 2, "ranges": [{"introduced": "1.0.0-rc.1", "fixed": None}]}).status == 200
    must(adv("H1", "libz", [("1.0", "2.0")], day=2, eco="heron"), 201)
    assert post("/advisories/H1/amendments", FEED, {"day": 3, "ranges": [{"introduced": "1!0.1", "fixed": None}]}).status == 200
    assert_err(post("/advisories/H1/amendments", FEED, {"day": 3, "ranges": [{"introduced": "1.0.0.0.0.0", "fixed": None}]}), 422, "validation_failed")


@pytest.mark.parametrize("verb,body", [("amendments", {"day": 3, "severity": 5}), ("withdrawal", {"day": 3})])
def test_roles_and_path(verb, body):
    must(adv("A1", "libz", [(None, None)], day=1), 201)
    for tok in (OPS, SCAN, T1):
        assert_err(post("/advisories/A1/%s" % verb, tok, body), 403, "forbidden")
    assert_err(post("/advisories/A1/%s" % verb, "nope", body), 401, "unauthenticated")
    assert_err(post("/advisories/A1/%s" % verb, None, body), 401, "unauthenticated")
    assert_err(post("/advisories/NOPE/%s" % verb, FEED, body), 404, "not_found")
    assert_err(post("/advisories/NOPE/%s" % verb, FEED, {}), 404, "not_found")        # path before body
    assert_err(post("/advisories/A1/%s" % verb, FEED, {}), 422, "validation_failed")   # body before key / state
    assert_err(post("/advisories/A1/%s" % verb, FEED, body, key=None), 422, "validation_failed")
    assert_err(post("/advisories/A1/%s" % verb, FEED, body, key=""), 422, "validation_failed")
    assert_err(post("/advisories/A1/%s" % verb, FEED, body, key="x" * 201), 422, "validation_failed")
    assert post("/advisories/A1/%s" % verb, FEED, body, key="x" * 200).status == 200


def test_check_order_stale_then_withdrawn():
    must(adv("A1", "libz", [(None, None)], day=5), 201)
    must(withdraw("A1", 8), 200)
    assert_err(amend("A1", 7, severity=9), 409, "stale_time")          # stale_time before the state
    assert_err(withdraw("A1", 7), 409, "stale_time")
    assert_err(flag("A1", 7), 409, "stale_time")
    assert_err(amend("A1", 8, severity=9), 409, "withdrawn")
    assert_err(withdraw("A1", 9), 409, "withdrawn")
    assert_err(flag("A1", 9), 409, "withdrawn")
    assert summary()["day"] == 8                                       # refusals do not move the day
    a = adv_get("A1")
    assert a["withdrawn_day"] == 8 and a["severity"] == 50 and a["amended_day"] is None and a["exploited_day"] is None


def test_withdrawal_response():
    must(adv("A1", "libz", [(None, None)], sev=70, day=2), 201)
    r = withdraw("A1", 4)
    assert r.status == 200
    a = r.json["advisory"]
    assert a["withdrawn_day"] == 4 and a["amended_day"] is None and a["published_day"] == 2 and a["severity"] == 70
    assert set(a) == {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day", "amended_day", "withdrawn_day"}
    assert get("/advisories/A1", OPS).json == {"advisory": a}


def test_idempotent_replays():
    must(adv("A1", "libz", [(None, None)], day=1), 201)
    r1 = amend("A1", 3, severity=60, key="am-1")
    must(amend("A1", 4, severity=70), 200)
    r2 = amend("A1", 3, severity=60, key="am-1")                         # replay after a later amendment: the first answer again
    assert r2.status == 200 and r2.json == r1.json
    assert_err(amend("A1", 3, severity=61, key="am-1"), 409, "idempotency_key_reuse")
    assert_err(post("/advisories/A1/withdrawal", FEED, {"day": 3}, key="am-1"), 409, "idempotency_key_reuse")
    w1 = withdraw("A1", 6, key="wd-1")
    must(w1, 200)
    assert withdraw("A1", 6, key="wd-1").json == w1.json
    f1 = amend("A1", 7, severity=1, key="am-2")
    assert_err(f1, 409, "withdrawn")
    assert amend("A1", 7, severity=1, key="am-2").json == f1.json        # a refusal is repeated too
    assert adv_get("A1")["severity"] == 70


def test_fix_by_uses_the_severity_of_the_day_read():
    d3_exposed(sev=50, day=2)                                              # d3 exposed from day 2, fix_by 2 + 90
    assert one(at(), "d3", "A1")["fix_by"] == 92
    must(amend("A1", 10, severity=95), 200)                                # 7 days
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 2 and e["fix_by"] == 9 and e["overdue"] is True
    assert summary()["overdue"] == 1 and summary()["risk"] == 5 * 95 * 5
    e5 = one(at(as_of=5), "d3", "A1")                                      # as it was on day 5: severity 50
    assert e5["fix_by"] == 92 and e5["overdue"] is False
    assert summ(as_of=5)["risk"] == 5 * 50
    e9 = one(at(as_of=9), "d3", "A1")
    assert e9["fix_by"] == 92 and e9["overdue"] is False                   # amendment is of day 10
    e10 = one(at(as_of=10), "d3", "A1")
    assert e10["fix_by"] == 9 and e10["overdue"] is True
    must(amend("A1", 12, severity=10), 200)                                # 180 days: no longer overdue
    e = one(at(), "d3", "A1")
    assert e["fix_by"] == 182 and e["overdue"] is False and summary()["risk"] == 5 * 10
    assert one(at(as_of=10), "d3", "A1")["fix_by"] == 9                    # the past keeps its own severity


@pytest.mark.parametrize("sev,delta", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)])
def test_fix_by_boundaries_after_amendment(sev, delta):
    d3_exposed(sev=50, day=2)
    must(amend("A1", 3, severity=sev), 200)
    assert one(at(), "d3", "A1")["fix_by"] == 2 + delta


def test_overdue_boundary_day_equal_to_fix_by():
    d3_exposed(sev=95, day=2)                                              # fix_by 9
    must(rel("libz", "9.9.9", 9), 201)
    assert one(at(), "d3", "A1")["overdue"] is False
    must(rel("libz", "9.9.10", 10), 201)
    assert one(at(), "d3", "A1")["overdue"] is True


def test_range_amendment_closes_and_reopens_as_a_new_exposure():
    d3_exposed(sev=50, day=2)
    assert one(at(), "d3", "A1")["opened_day"] == 2
    must(amend("A1", 6, ranges=[("1.1.0", "1.2.0")]), 200)                # d3 runs 1.0.0: outside now
    assert at() == [] and summary()["open_exposures"] == 0
    assert one(at(as_of=5), "d3", "A1")["opened_day"] == 2                 # the past still shows it
    assert at(as_of=6) == []
    must(amend("A1", 9, ranges=[("1.0.0", "1.2.0")]), 200)                # inside again: a NEW exposure
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 9 and e["fix_by"] == 99
    assert one(at(as_of=7), "d3", "A1") is None
    assert one(at(as_of=8), "d3", "A1") is None


def test_range_amendment_keeps_an_exposure_that_stays_inside():
    d3_exposed(sev=50, day=2)
    must(amend("A1", 6, ranges=[("0.5.0", "1.1.0")]), 200)
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 2 and e["fix_by"] == 92


def test_range_amendment_opens_exposures_of_other_deployments():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(scan("d3", [("libz", "1.1.0")], 1), 200)
    must(scan("d2", [("libz", "1.2.0")], 1), 200)
    must(adv("A1", "libz", [("1.0.0", "1.1.0")], sev=80, day=2), 201)
    assert at() == []
    must(amend("A1", 5, ranges=[("1.0.0", "1.3.0")]), 200)
    lst = at()
    assert sorted((e["deployment_id"], e["opened_day"]) for e in lst) == [("d2", 5), ("d3", 5)]
    assert all(e["fix_by"] == 35 for e in lst)


def test_withdrawal_closes_everything_and_blocks_new_exposures():
    d3_exposed(sev=50, day=2)
    must(scan("d2", [("libz", "1.1.0")], 3), 200)
    assert len(at()) == 2
    must(withdraw("A1", 6), 200)
    assert at() == [] and summary()["open_exposures"] == 0 and summary()["risk"] == 0
    assert one(at(as_of=5), "d3", "A1") is not None and len(at(as_of=5)) == 2
    assert at(as_of=6) == []
    must(scan("d2", [("libz", "1.0.0")], 7), 200)                        # runs inside the old ranges again: nothing
    assert at() == []
    must(rel("libz", "0.9.0", 8), 201)
    must(scan("d1", [("libz", "0.9.0")], 9), 200)
    assert at() == []


def test_amendment_before_a_scan_applies_to_the_scan():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.1.0")], sev=95, day=2), 201)
    must(amend("A1", 4, ranges=[("1.1.0", "1.2.0")], severity=45), 200)
    must(scan("d3", [("libz", "1.1.0")], 5), 200)
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 5 and e["fix_by"] == 95
    must(scan("d2", [("libz", "1.0.0")], 5), 200)                        # inside the OLD range only
    assert one(at(), "d2", "A1") is None


def test_amendment_effect_on_plans():
    d3_exposed(sev=50, day=2)
    must(amend("A1", 4, ranges=[("1.0.0", "1.1.0")]), 200)                # now only 1.0.0 is exposed: oldest closing version 1.1.0
    r = must(plan(5, 5), 201)
    assert r["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    must(withdraw("A1", 6), 200)
    assert must(plan(6, 5), 201)["plan"]["upgrades"] == []
