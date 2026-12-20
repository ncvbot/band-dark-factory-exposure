"""Releases, advisories, scans and the exposure lifecycle (sections 6-9)."""
import pytest
from conftest import *


def test_release_response_and_conflict():
    r = rel("libz", "1.2.0", day=3)
    assert r.status == 201 and r.json == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 3, "requires": []}}
    assert_err(rel("libz", "1.2.0", day=3), 409, "already_released")
    assert_err(rel("libz", "1.2.0", day=9), 409, "already_released")
    assert summary()["day"] == 3                 # refusal did not raise the day
    assert rel("libz", "1.3.0", day=3).status == 201
    assert rel("libx", "1.2.0", day=3).status == 201


def test_advisory_response_and_conflicts():
    rs = [{"introduced": "1.0.0", "fixed": "1.2.0"}, {"introduced": None, "fixed": "0.5.0"}]
    b = {"advisory_id": "A1", "package": "libz", "ranges": rs, "severity": 75, "likelihood": 120, "day": 3}
    r = post("/advisories", FEED, b)
    assert r.status == 201
    exp = {"advisory_id": "A1", "ecosystem": "plain", "package": "libz", "ranges": rs, "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None, "amended_day": None, "withdrawn_day": None}
    assert r.json == {"advisory": exp}
    assert get("/advisories/A1", OPS).json == {"advisory": exp}
    # package without any release is fine, duplicate id is refused (even different content, later day)
    b2 = dict(b, package="other", day=4)
    assert_err(post("/advisories", FEED, b2), 409, "already_exists")
    assert get("/advisories/A1", OPS).json == {"advisory": exp}
    assert summary()["day"] == 3


def test_exploited_flow():
    must(adv("A1", "libz", [(None, None)], day=2), 201)
    r = exploit("A1", 5)
    assert r.status == 200 and r.json["advisory"]["exploited_day"] == 5 and r.json["advisory"]["advisory_id"] == "A1"
    assert r.json["advisory"]["published_day"] == 2
    assert_err(exploit("A1", 6), 409, "already_exploited")
    assert get("/advisories/A1", OPS).json["advisory"]["exploited_day"] == 5
    assert summary()["day"] == 5
    assert_err(exploit("NOPE", 7), 404, "not_found")
    assert_err(exploit("A1", 1), 409, "stale_time")     # stale before already_exploited


def test_exploited_stale_is_checked_before_state():
    must(adv("A1", "libz", [(None, None)], day=8), 201)
    assert_err(exploit("A1", 7), 409, "stale_time")
    assert get("/advisories/A1", OPS).json["advisory"]["exploited_day"] is None
    assert exploit("A1", 8).status == 200


def test_exposure_opens_at_publication_for_current_runners():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0"])
    must(scan("d1", {"libz": "1.0.0"}, 4), 200)       # exposed once advisory exists
    must(scan("d2", {"libz": "1.2.0"}, 4), 200)       # outside range
    must(scan("d3", {"libz": "1.1.0"}, 4), 200)
    assert exp_list() == []
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=6), 201)
    got = exp_list()
    assert got == [
        {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0", "via": ["libz"], "opened_day": 6, "fix_by": 36, "exploited": False, "overdue": False, "accepted_until": None},
        {"deployment_id": "d3", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.1.0", "via": ["libz"], "opened_day": 6, "fix_by": 36, "exploited": False, "overdue": False, "accepted_until": None}]


def test_exposure_opens_at_scan_day():
    rels("libz", ["1.0.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=95, day=1), 201)
    assert exp_list() == []
    must(scan("d1", {"libz": "1.0.0"}, 10), 200)
    e = exp_list()
    assert len(e) == 1 and e[0]["opened_day"] == 10 and e[0]["fix_by"] == 17


@pytest.mark.parametrize("sev,delta", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (1, 180), (0, 180)])
def test_fix_by_deltas(sev, delta):
    must(rel("libz", "1.0.0"), 201)
    must(scan("d1", {"libz": "1.0.0"}, 3), 200)
    must(adv("A1", "libz", [(None, None)], sev=sev, day=5), 201)
    e = exp_list()
    assert len(e) == 1 and e[0]["opened_day"] == 5 and e[0]["fix_by"] == 5 + delta


def test_range_membership_boundaries():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "0.9.9", "1.9.0", "1.10.0", "2.0.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0"), ("1.9.0", "1.10.0")], day=0), 201)
    cases = {"0.9.9": False, "1.0.0": True, "1.1.0": True, "1.2.0": False, "1.9.0": True, "1.10.0": False, "2.0.0": False}
    for ver, expected in cases.items():
        must(scan("d1", {"libz": ver}, 0), 200)
        assert bool(exp_list(deployment_id="d1")) == expected, ver


def test_range_null_ends():
    rels("libz", ["0.0.0", "1.0.0", "9.0.0"])
    must(adv("Aint", "libz", [(None, "1.0.0")]), 201)
    must(adv("Afix", "libz", [("1.0.0", None)]), 201)
    for ver, ids in {"0.0.0": ["Aint"], "1.0.0": ["Afix"], "9.0.0": ["Afix"]}.items():
        must(scan("d1", {"libz": ver}, 0), 200)
        assert [e["advisory_id"] for e in exp_list(deployment_id="d1")] == ids, ver


def test_numeric_version_comparison_in_ranges():
    rels("libz", ["1.9.0", "1.10.0", "1.2.0", "999999999.999999999.999999999"])
    must(adv("A1", "libz", [("1.9.0", "1.10.0")]), 201)         # lexicographic compare would call this empty/wrong
    must(scan("d1", {"libz": "1.9.0"}, 0), 200)
    assert len(exp_list()) == 1
    must(scan("d1", {"libz": "1.10.0"}, 0), 200)
    assert exp_list() == []
    must(scan("d1", {"libz": "1.2.0"}, 0), 200)                  # 1.2.0 < 1.9.0 numerically
    assert exp_list() == []
    must(adv("A2", "libz", [("1.10.0", "999999999.999999999.999999999")]), 201)
    assert [e["advisory_id"] for e in exp_list()] == []
    must(scan("d1", {"libz": "1.10.0"}, 0), 200)
    assert [e["advisory_id"] for e in exp_list()] == ["A2"]


def test_multiple_ranges_any_matches_single_exposure():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [("1.0.0", "2.0.0"), (None, "3.0.0"), ("0.1.0", None)]), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    assert len(exp_list()) == 1


def test_scan_replaces_everything_and_closes():
    rels("libz", ["1.0.0", "1.2.0"])
    rels("libx", ["1.0.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")]), 201)
    must(adv("A2", "libx", [(None, None)]), 201)
    must(scan("d1", {"libz": "1.0.0", "libx": "1.0.0"}, 1), 200)
    assert [e["advisory_id"] for e in exp_list()] == ["A1", "A2"]
    must(scan("d1", {"libx": "1.0.0"}, 2), 200)
    assert [e["advisory_id"] for e in exp_list()] == ["A2"]
    must(scan("d1", [], 3), 200)
    assert exp_list() == []
    assert dep_get("d1")["packages"] == [] and dep_get("d1")["last_scan_day"] == 3
    assert summary() == {"day": 3, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_exposure_continuity_keeps_opened_day_and_fix_by():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 4), 200)
    e0 = exp_list()[0]
    assert (e0["opened_day"], e0["fix_by"], e0["version"]) == (4, 34, "1.0.0")
    must(scan("d1", {"libz": "1.1.0"}, 20), 200)       # still exposed: same exposure, new version shown
    e1 = exp_list()[0]
    assert (e1["opened_day"], e1["fix_by"], e1["version"]) == (4, 34, "1.1.0")
    must(scan("d1", {"libz": "1.1.0"}, 21), 200)       # identical rescan
    e2 = exp_list()[0]
    assert (e2["opened_day"], e2["fix_by"]) == (4, 34)


def test_reopened_exposure_is_new():
    rels("libz", ["1.0.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 4), 200)
    assert exp_list()[0]["fix_by"] == 34
    must(scan("d1", {"libz": "1.2.0"}, 10), 200)
    assert exp_list() == []
    must(scan("d1", {"libz": "1.0.0"}, 50), 200)        # downgrade: a new exposure
    e = exp_list()[0]
    assert (e["opened_day"], e["fix_by"], e["overdue"]) == (50, 80, False)


def test_overdue_boundary_and_fix_by_stays():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=95, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 3), 200)          # fix_by 10
    assert exp_list()[0]["overdue"] is False
    must(rel("libx", "1.0.0", day=10), 201)
    assert exp_list()[0]["overdue"] is False             # day 10 == fix_by -> not overdue
    assert summary()["overdue"] == 0
    must(rel("libx", "1.0.1", day=11), 201)
    e = exp_list()[0]
    assert e["overdue"] is True and e["fix_by"] == 10
    s = summary()
    assert s["overdue"] == 1 and s["day"] == 11
    must(change("d1", 12, criticality=1, windows=[2]), 200)
    assert exp_list()[0]["fix_by"] == 10 and exp_list()[0]["opened_day"] == 3


def test_exploited_flag_on_exposure_and_summary():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=50, day=0), 201)
    must(adv("A2", "libz", [(None, None)], sev=10, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 1), 200)
    assert [e["exploited"] for e in exp_list()] == [False, False]
    must(exploit("A1", 2), 200)
    assert [(e["advisory_id"], e["exploited"]) for e in exp_list()] == [("A1", True), ("A2", False)]
    s = summary()
    assert s["exploited_open"] == 1 and s["open_exposures"] == 2
    # exposures opened later for an already exploited advisory are exploited right away
    must(scan("d2", {"libz": "1.0.0"}, 3), 200)
    got = {(e["deployment_id"], e["advisory_id"]): e["exploited"] for e in exp_list()}
    assert got[("d2", "A1")] is True and got[("d2", "A2")] is False
    assert summary()["exploited_open"] == 2


def test_unknown_release_is_atomic():
    rels("libz", ["1.0.0"])
    must(scan("d1", {"libz": "1.0.0"}, 1), 200)
    assert_err(scan("d1", [("libz", "1.0.0"), ("libx", "1.0.0")], 5), 409, "unknown_release")
    assert_err(scan("d1", [("libz", "1.0.1")], 5), 409, "unknown_release")
    d = dep_get("d1")
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}] and d["last_scan_day"] == 1
    assert summary()["day"] == 1


def test_scan_response_and_packages_order():
    rels("libz", ["1.0.0"]); rels("liba", ["2.0.0"]); rels("lib-b", ["3.0.0"]); rels("lib9", ["4.0.0"])
    r = scan("d1", [("libz", "1.0.0"), ("liba", "2.0.0"), ("lib-b", "3.0.0"), ("lib9", "4.0.0")], 4)
    assert r.status == 200
    expected = {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                "packages": [{"ecosystem": "plain", "package": "lib-b", "version": "3.0.0"}, {"ecosystem": "plain", "package": "lib9", "version": "4.0.0"},
                             {"ecosystem": "plain", "package": "liba", "version": "2.0.0"}, {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
                "last_scan_day": 4}
    assert r.json == {"deployment": expected}
    assert get("/deployments/d1", T1).json == {"deployment": expected}
    assert dep_get("d2")["last_scan_day"] is None and dep_get("d2")["packages"] == []


def test_scan_of_unknown_team_deployment_visible_to_owner_only():
    rels("libz", ["1.0.0"])
    must(scan("d3", {"libz": "1.0.0"}, 1), 200)
    assert_err(get("/deployments/d3", T1), 404, "not_found")
    assert get("/deployments/d3", T2).json["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_change_effects():
    r = change("d1", 5, criticality=4)
    assert r.status == 200 and r.json["deployment"] == {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 3], "packages": [], "last_scan_day": None}
    assert dep_get("d1", T1)["criticality"] == 4
    assert_err(change("d1", 4, criticality=2), 409, "stale_time")
    assert dep_get("d1")["criticality"] == 4
    assert_err(change("nope", 6, criticality=2), 404, "not_found")
    assert summary()["day"] == 5


def test_change_affects_risk_not_fix_by():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=50, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    assert summary()["risk"] == 3 * 50
    must(change("d1", 1, criticality=5), 200)
    assert summary()["risk"] == 5 * 50
    assert exp_list()[0]["fix_by"] == 90


# ---------------------------------------------------------------- GET /exposures
def _many_exposures(ids=("d1", "d10", "d2", "d3"), advs=("A1", "A10", "A2", "B", "_x", "a")):
    rels("libz", ["1.0.0"])
    for a in advs:
        must(adv(a, "libz", [(None, None)], sev=10), 201)
    for d in ids:
        must(scan(d, {"libz": "1.0.0"}, 1), 200)


def test_exposure_order_is_string_order():
    _many_exposures()
    got = [(e["deployment_id"], e["advisory_id"]) for e in exp_list(limit=500)]
    advs = sorted(["A1", "A10", "A2", "B", "_x", "a"])
    assert advs == ["A1", "A10", "A2", "B", "_x", "a"]
    deps = sorted(["d1", "d10", "d2", "d3"])
    assert got == [(d, a) for d in deps for a in advs]


def test_pagination_limit_has_more_and_after():
    _many_exposures()
    full = [(e["deployment_id"], e["advisory_id"]) for e in exp_list(limit=500)]
    assert len(full) == 24
    for lim in (1, 2, 5, 7, 24, 23, 25, 500):
        seen, after, pages = [], None, 0
        while True:
            q = {"limit": lim}
            if after:
                q["after"] = after
            r = exposures(**q)
            pages += 1
            seen += [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]
            assert len(r["exposures"]) <= lim
            if not r["has_more"]:
                break
            assert len(r["exposures"]) == lim
            last = r["exposures"][-1]
            after = last["deployment_id"] + "/" + last["advisory_id"]
            assert pages < 100
        assert seen == full, lim
    r = exposures(limit=24)
    assert len(r["exposures"]) == 24 and r["has_more"] is False
    r = exposures(limit=23)
    assert len(r["exposures"]) == 23 and r["has_more"] is True


def test_default_limit_is_100():
    rels("libz", ["1.0.0"])
    for i in range(120):
        must(adv("A%03d" % i, "libz", [(None, None)], sev=1), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    r = exposures()
    assert len(r["exposures"]) == 100 and r["has_more"] is True
    r2 = exposures(after="d1/" + r["exposures"][-1]["advisory_id"])
    assert len(r2["exposures"]) == 20 and r2["has_more"] is False
    assert r2["exposures"][0]["advisory_id"] == "A100"


def test_after_need_not_exist_and_is_exclusive():
    _many_exposures(ids=("d1", "d2"))
    r = exposures(after="d1/A1")
    assert (r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"]) == ("d1", "A10")
    r = exposures(after="d1/A1x")      # between A1 and A10? "A1x" > "A10" (x > 0) and < "A2"
    assert (r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"]) == ("d1", "A2")
    r = exposures(after="d1/zzz")
    assert (r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"]) == ("d2", "A1")
    r = exposures(after="d2/a")
    assert r == {"exposures": [], "has_more": False}
    r = exposures(after="a/a")          # before everything ("a" > "d"? no: 'a' < 'd')
    assert len(r["exposures"]) == 12
    r = exposures(after="zzz/a")
    assert r["exposures"] == []


def test_deployment_filter():
    _many_exposures(ids=("d1", "d2"))
    r = exposures(deployment_id="d2")
    assert {e["deployment_id"] for e in r["exposures"]} == {"d2"} and len(r["exposures"]) == 6
    r = exposures(deployment_id="d3")        # exists, no exposures
    assert r == {"exposures": [], "has_more": False}
    r = exposures(deployment_id="d1", limit=2, after="d1/A10")
    assert [e["advisory_id"] for e in r["exposures"]] == ["A2", "B"] and r["has_more"] is True
    assert_err(get("/exposures", OPS, query={"deployment_id": "nope"}), 404, "not_found")


@pytest.mark.parametrize("q", [{"limit": "0"}, {"limit": "501"}, {"limit": "-1"}, {"limit": "abc"}, {"limit": ""}, {"limit": "1.5"},
                               {"limit": "1e2"}, {"limit": "99999999999"}, {"after": "x"}, {"after": "a/b/c"}, {"after": "/b"},
                               {"after": "a/"}, {"after": "a b/c"}, {"after": ""}, {"after": "/"}, {"after": "a//b"},
                               {"after": "é/b"}, {"after": "a/" + "b" * 65}])
def test_bad_query_422(q):
    _many_exposures(ids=("d1",))
    for tok in (OPS, T1):
        assert_err(get("/exposures", tok, query=q), 422, "validation_failed")


def test_team_isolation_in_exposures():
    _many_exposures(ids=("d1", "d10", "d2", "d3"), advs=("A1", "A2"))
    t1 = {e["deployment_id"] for e in exp_list(T1, limit=500)}
    t2 = {e["deployment_id"] for e in exp_list(T2, limit=500)}
    t3 = exp_list(T3, limit=500)
    assert t1 == {"d1", "d2"} and t2 == {"d10", "d3"} and t3 == []
    assert len(exp_list(OPS, limit=500)) == 8
    # pagination for a team skips others' rows (has_more counts only own)
    r = exposures(T1, limit=3)
    assert len(r["exposures"]) == 3 and r["has_more"] is True
    r = exposures(T1, limit=4)
    assert len(r["exposures"]) == 4 and r["has_more"] is False
    r = exposures(T1, after="d1/A2")
    assert [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]] == [("d2", "A1"), ("d2", "A2")]
    assert_err(get("/exposures", T1, query={"deployment_id": "d3"}), 404, "not_found")
    assert_err(get("/exposures", T1, query={"deployment_id": "nope"}), 404, "not_found")
    assert exposures(T1, deployment_id="d1")["exposures"][0]["deployment_id"] == "d1"
    assert exposures(OPS, deployment_id="d3")["exposures"][0]["deployment_id"] == "d3"


def test_exposure_object_fields():
    _many_exposures(ids=("d1",), advs=("A1",))
    e = exp_list()[0]
    assert set(e) == {"deployment_id", "advisory_id", "ecosystem", "package", "via", "version", "opened_day", "fix_by", "exploited", "overdue", "accepted_until"}
    assert isinstance(e["exploited"], bool) and isinstance(e["overdue"], bool)


def test_after_with_deployment_filter_other_deployment():
    _many_exposures(ids=("d1", "d2"))
    r = exposures(deployment_id="d1", after="d2/A1")      # everything of d1 sorts before the cursor
    assert r == {"exposures": [], "has_more": False}
    r = exposures(deployment_id="d2", after="d1/zzz")
    assert len(r["exposures"]) == 6 and r["has_more"] is False


def test_exposures_unaffected_by_other_packages_and_advisory_without_release():
    must(adv("A1", "ghost", [(None, None)], day=0), 201)            # package has no release at all
    rels("libz", ["1.0.0"])
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    assert exp_list() == []
    must(rel("ghost", "1.0.0", day=1), 201)
    assert exp_list() == []                                          # releasing alone opens nothing
    must(scan("d1", {"libz": "1.0.0", "ghost": "1.0.0"}, 2), 200)
    e = exp_list()
    assert len(e) == 1 and (e[0]["advisory_id"], e[0]["package"], e[0]["opened_day"]) == ("A1", "ghost", 2)
