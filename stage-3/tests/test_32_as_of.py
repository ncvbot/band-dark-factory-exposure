"""Stage 3: reading the past with as_of (GET /exposures, GET /summary, GET /deployments/{id})."""
import json
import pytest
from conftest import *
from helpers_model import Twin
from test_31_dependency_plans import req


def history(t, days=14):
    """a small fleet with a history: scans open and close exposures, versions change, an advisory is exploited,
    criticality and windows change, a plan is carried out, several requests share a day."""
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        t.release("libz", v, day=0)
    t.release("api", "1.0.0", [req("libz", None, "1.2.0")], day=0)
    t.release("api", "1.1.0", [req("libz", "1.0.0", None)], day=0)
    t.release("tool", "1.0.0", day=0)
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 1)                 # day 1: d1 runs libz 1.0.0
    t.advisory("A1", "libz", None, "1.2.0", 2, sev=95)                     # day 2: exposure d1/A1 opens (fix_by 9)
    t.scan("d3", [("libz", "1.1.0")], 2)                                   # day 2: d3 (second request on day 2)
    t.advisory("A2", "tool", None, None, 3, sev=50)
    t.scan("d2", [("tool", "1.0.0"), ("libz", "1.0.0")], 4)                # day 4: two more exposures
    t.post("/advisories/A1/exploited", "feed", {"day": 6})
    t.post("/deployments/d1/changes", "ops", {"day": 7, "criticality": 5, "windows": [2, 5]})
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.1.0")], 8)                 # api changes: via of A1 on d1 changes? (api still the client)
    t.scan("d3", [("libz", "1.2.0")], 9)                                   # d3 leaves the range: its exposure closes on day 9
    t.scan("d1", [("libz", "1.2.0"), ("api", "1.1.0")], 11)                # d1's exposure closes on day 11 (after fix_by 9: was overdue)
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 11)                # reopened the same day: a NEW exposure (opened day 11)
    t.release("libz", "1.3.0", day=13)
    t.post("/deployments/d2/changes", "ops", {"day": 14, "criticality": 1})


def test_every_past_day_matches_the_model():
    t = Twin()
    history(t)
    top = summary()["day"]
    assert top == 14
    for d in range(0, top + 1):
        t.get("/summary", "ops", {"as_of": d})
        t.get("/exposures", "ops", {"as_of": d, "limit": 500})
        for dep in ("d1", "d2", "d3", "d10"):
            t.get("/deployments/" + dep, "ops", {"as_of": d})


def test_explicit_values_along_the_timeline():
    t = Twin()
    history(t)
    ex = lambda d: {(e["deployment_id"], e["advisory_id"]): e for e in exp_list(as_of=d, limit=500)}
    s = lambda d: get("/summary", OPS, query={"as_of": d}).json
    # before anything is exposed
    assert ex(1) == {} and s(1) == {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    # day 2: advisory A1 published (sev 95) while d1 (crit 3) runs libz 1.0.0 and d3 (crit 5) libz 1.1.0
    assert set(ex(2)) == {("d1", "A1"), ("d3", "A1")}
    e = ex(2)[("d1", "A1")]
    assert (e["opened_day"], e["fix_by"], e["version"], e["via"], e["exploited"], e["overdue"]) == (2, 9, "1.0.0", ["api"], False, False)
    assert s(2)["risk"] == 3 * 95 + 5 * 95
    # day 4: d2 joins (A1 on libz 1.0.0 and A2 on tool)
    assert set(ex(4)) == {("d1", "A1"), ("d3", "A1"), ("d2", "A1"), ("d2", "A2")}
    # day 5: not exploited yet; day 6: exploited flag, weights x10 on exploited advisory only
    assert not any(e["exploited"] for e in ex(5).values()) and s(5)["exploited_open"] == 0
    assert all(e["exploited"] for k, e in ex(6).items() if k[1] == "A1") and s(6)["exploited_open"] == 3
    assert s(6)["risk"] == (3 * 95 + 5 * 95 + 2 * 95) * 10 + 2 * 50
    # criticality of d1 changed on day 7: weights on day 7 use criticality 5 for d1, but day 6 used 3
    assert s(7)["risk"] == (5 * 95 + 5 * 95 + 2 * 95) * 10 + 2 * 50
    # fix_by 9 for A1 exposures opened on day 2; day 9: not overdue; day 10: overdue x5; d3's closed on day 9
    assert ex(9)[("d1", "A1")]["overdue"] is False and ("d3", "A1") not in ex(9)
    assert ex(10)[("d1", "A1")]["overdue"] is True
    # d1/A1 (opened day 2, fix_by 9) is overdue on day 10; d2/A1 (opened day 4, fix_by 11) is not yet; d3's closed on day 9
    assert s(10)["overdue"] == 1 and s(10)["risk"] == (5 * 95 * 5) * 10 + (2 * 95) * 10 + 2 * 50
    assert s(12)["overdue"] == 1                                    # d2/A1 (fix_by 11); d1 reopened on day 11 (fix_by 18)
    # day 11: d1 closed and reopened the same day: ONE exposure, opened on day 11, fix_by 18
    e11 = ex(11)[("d1", "A1")]
    assert (e11["opened_day"], e11["fix_by"], e11["overdue"], e11["version"], e11["via"]) == (11, 18, False, "1.0.0", ["api"])
    # past views do not change when the present moves on
    snap = (ex(4), s(4))
    must(rel("libq", "1.0.0", day=30, eco="wren"), 201)
    assert (ex(4), s(4)) == snap
    assert s(30)["day"] == 30


def test_as_of_validation():
    t = Twin()
    history(t, 14)
    top = summary()["day"]
    for bad in ["-1", "abc", "1.5", "", "1e1", " 3", "0x3", "+3", str(top + 1), str(top + 1000), "99999999999999999999"]:
        assert_err(get("/exposures", OPS, query={"as_of": bad}), 422, "validation_failed")
        assert_err(get("/summary", OPS, query={"as_of": bad}), 422, "validation_failed")
        assert_err(get("/deployments/d1", OPS, query={"as_of": bad}), 422, "validation_failed")
    assert get("/exposures", OPS, query={"as_of": str(top)}).status == 200
    assert get("/exposures", OPS, query={"as_of": "0"}).status == 200
    # equal to the highest accepted day: the live view
    assert exposures(OPS, as_of=top, limit=500) == exposures(OPS, limit=500)
    sm = get("/summary", OPS, query={"as_of": top}).json
    assert sm == summary()
    assert get("/deployments/d1", OPS, query={"as_of": top}).json == get("/deployments/d1", OPS).json
    # a refused request does not raise the highest day
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": top + 5, "ecosystem": "wren"}), 409, "already_released")
    assert_err(get("/summary", OPS, query={"as_of": top + 1}), 422, "validation_failed")
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": top - 1, "ecosystem": "wren"}), 409, "stale_time")
    assert_err(get("/summary", OPS, query={"as_of": top + 1}), 422, "validation_failed")
    # raising it makes the day valid
    must(rel("libn", "1.0.0", day=top + 3, eco="wren"), 201)
    assert get("/summary", OPS, query={"as_of": top + 3}).status == 200
    assert get("/summary", OPS, query={"as_of": top + 1}).json["day"] == top + 1
    assert get("/summary", OPS, query={"as_of": top + 1}).json["open_exposures"] == get("/summary", OPS, query={"as_of": top}).json["open_exposures"]


def test_query_check_order_limit_after_then_as_of():
    must(rel("libz", "1.0.0"), 201)
    for q in ({"limit": "0", "as_of": "999"}, {"limit": "501", "as_of": "abc"}, {"limit": "x", "as_of": "0"},
              {"after": "bad", "as_of": "0"}, {"after": "bad", "as_of": "999"}, {"after": "a/b/c", "as_of": "-1"}):
        assert_err(get("/exposures", OPS, query=q), 422, "validation_failed")
    assert_err(get("/exposures", OPS, query={"limit": "5", "after": "d1/A1", "as_of": "999"}), 422, "validation_failed")
    assert get("/exposures", OPS, query={"limit": "5", "after": "d1/A1", "as_of": "0"}).status == 200


def test_ids_and_roles_with_as_of():
    must(rel("libz", "1.0.0"), 201)
    assert_err(get("/deployments/nope", OPS, query={"as_of": "0"}), 404, "not_found")
    assert_err(get("/deployments/nope", OPS, query={"as_of": "abc"}), 404, "not_found")      # path ids are checked before the query
    assert_err(get("/deployments/d3", T1, query={"as_of": "0"}), 404, "not_found")
    assert get("/deployments/d1", T1, query={"as_of": "0"}).status == 200
    assert_err(get("/summary", T1, query={"as_of": "0"}), 403, "forbidden")
    assert_err(get("/summary", FEED, query={"as_of": "0"}), 403, "forbidden")
    assert_err(get("/summary", None, query={"as_of": "0"}), 401, "unauthenticated")
    assert get("/exposures", T1, query={"as_of": "0"}).status == 200


def test_other_parameters_apply_to_the_past():
    t = Twin()
    history(t)
    for d in (2, 4, 6, 10, 11):
        full = exposures(OPS, as_of=d, limit=500)["exposures"]
        for lim in (1, 2):
            seen, after = [], None
            while True:
                q = {"as_of": d, "limit": lim}
                if after:
                    q["after"] = after
                r = exposures(OPS, **q)
                seen += r["exposures"]
                if not r["has_more"]:
                    break
                after = "%s/%s" % (r["exposures"][-1]["deployment_id"], r["exposures"][-1]["advisory_id"])
            assert seen == full, (d, lim)
        for dep in ("d1", "d2", "d3"):
            assert exposures(OPS, as_of=d, deployment_id=dep)["exposures"] == [e for e in full if e["deployment_id"] == dep]
        assert exposures(OPS, as_of=d, ecosystem="plain") == {"exposures": [], "has_more": False}
        assert exposures(OPS, as_of=d, ecosystem="wren", limit=500)["exposures"] == full
        mine = exposures(T1, as_of=d, limit=500)["exposures"]
        assert mine == [e for e in full if e["deployment_id"] in ("d1", "d2")]
        assert_err(get("/exposures", T1, query={"as_of": d, "deployment_id": "d3"}), 404, "not_found")


def test_deployment_as_of_explicit():
    t = Twin()
    history(t)
    dep = lambda d, who=OPS: get("/deployments/d1", who, query={"as_of": d}).json["deployment"]
    assert dep(0) == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None}
    assert dep(1)["last_scan_day"] == 1 and [(p["package"], p["version"]) for p in dep(1)["packages"]] == [("api", "1.0.0"), ("libz", "1.0.0")]
    assert dep(6)["criticality"] == 3 and dep(6)["windows"] == [0, 3]
    d7 = dep(7)
    assert d7["criticality"] == 5 and sorted(d7["windows"]) == [2, 5] and d7["last_scan_day"] == 1
    d8 = dep(8)
    assert d8["last_scan_day"] == 8 and [(p["package"], p["version"]) for p in d8["packages"]] == [("api", "1.1.0"), ("libz", "1.0.0")]
    d11 = dep(11)                                                   # two scans on day 11: the last one wins
    assert d11["last_scan_day"] == 11 and [(p["package"], p["version"]) for p in d11["packages"]] == [("api", "1.0.0"), ("libz", "1.0.0")]
    assert dep(14) == get("/deployments/d1", OPS).json["deployment"]
    assert dep(5, T1) == dep(5)
    d2 = lambda d: get("/deployments/d2", OPS, query={"as_of": d}).json["deployment"]
    assert d2(3)["last_scan_day"] is None and d2(3)["packages"] == [] and d2(3)["criticality"] == 2
    assert d2(14)["criticality"] == 1 and d2(13)["criticality"] == 2


def test_same_day_requests_all_count():
    t = Twin()
    for v in ("1.0.0", "1.1.0"):
        t.release("libz", v)
    t.advisory("A1", "libz", None, "1.1.0", 0)
    t.scan("d1", [("libz", "1.0.0")], 5)
    t.scan("d1", [("libz", "1.1.0")], 5)                               # closes it on the same day
    t.scan("d2", [("libz", "1.0.0")], 5)
    t.post("/deployments/d3/changes", "ops", {"day": 5, "criticality": 1})
    t.post("/deployments/d3/changes", "ops", {"day": 5, "criticality": 4})
    assert [e["deployment_id"] for e in exp_list(as_of=5)] == ["d2"]
    assert get("/deployments/d3", OPS, query={"as_of": 5}).json["deployment"]["criticality"] == 4
    assert get("/deployments/d3", OPS, query={"as_of": 4}).json["deployment"]["criticality"] == 5
    assert exp_list(as_of=4) == []
    t.get("/exposures", "ops", {"as_of": 5})


def test_gap_days_show_the_previous_end_state():
    t = Twin()
    t.release("libz", "1.0.0"); t.advisory("A1", "libz", None, None, 0)
    t.scan("d1", [("libz", "1.0.0")], 3)
    t.scan("d1", [], 20)
    for d in (3, 4, 10, 19):
        assert len(exp_list(as_of=d)) == 1
    for d in (0, 1, 2, 20):
        assert exp_list(as_of=d) == []
    assert summary()["day"] == 20


def test_as_of_does_not_change_anything():
    t = Twin()
    history(t)
    before = (summary(), exp_list(limit=500), dep_get("d1"))
    for d in range(15):
        get("/summary", OPS, query={"as_of": d}); get("/exposures", OPS, query={"as_of": d}); get("/deployments/d1", OPS, query={"as_of": d})
    assert (summary(), exp_list(limit=500), dep_get("d1")) == before


def test_history_survives_export_import():
    t = Twin()
    history(t)
    snaps = {d: (get("/summary", OPS, query={"as_of": d}).json, exposures(OPS, as_of=d, limit=500)) for d in range(15)}
    ex = call("GET", "/_test/export")
    assert ex.status == 200
    reset()
    assert call("POST", "/_test/import", raw=ex.raw).status == 204
    for d in range(15):
        assert (get("/summary", OPS, query={"as_of": d}).json, exposures(OPS, as_of=d, limit=500)) == snaps[d], d
    assert_err(get("/summary", OPS, query={"as_of": 15}), 422, "validation_failed")


@pytest.mark.persistence
def test_history_survives_kill9(svc):
    steps = [("POST", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}),
             ("POST", "/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 60, "likelihood": 1, "day": 1}),
             ("POST", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}),
             ("POST", "/deployments/d1/changes", OPS, {"day": 4, "criticality": 5}),
             ("POST", "/deployments/d1/scans", SCAN, {"day": 6, "packages": []})]
    for i, (m, p, tok, b) in enumerate(steps):
        assert svc.p(p, tok, b, key="h%d" % i).status in (200, 201)
    want = {d: (svc.g("/summary", OPS, query={"as_of": d}).json, svc.g("/exposures", OPS, query={"as_of": d}).json,
                svc.g("/deployments/d1", OPS, query={"as_of": d}).json) for d in range(7)}
    assert want[3][0]["open_exposures"] == 1 and want[6][0]["open_exposures"] == 0
    svc.restart_hard()
    for d in range(7):
        got = (svc.g("/summary", OPS, query={"as_of": d}).json, svc.g("/exposures", OPS, query={"as_of": d}).json,
               svc.g("/deployments/d1", OPS, query={"as_of": d}).json)
        assert got == want[d], d
    assert svc.g("/summary", OPS, query={"as_of": 7}).status == 422
