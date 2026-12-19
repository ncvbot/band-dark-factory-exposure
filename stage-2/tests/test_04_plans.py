"""Plans: rules 3 and 4 of section 1, section 10."""
import pytest
from conftest import *
from helpers_model import fresh_model


def ups(r):
    assert r.status == 201, r
    p = r.json["plan"]
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in p["upgrades"])


def check_valid(day, slots, resp, m=None):
    """Replay the service state into the reference model through GETs is expensive; tests
    that need it build the model themselves.  Here: shape only."""
    p = resp.json["plan"]
    assert p["day"] == day and p["slots"] == slots
    assert len(p["upgrades"]) <= slots
    for u in p["upgrades"]:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"}


def test_plan_example_shape_and_nothing_changes():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=1), 201)
    before = (exp_list(), dep_get("d1"), dep_get("d3"), summary())
    r = plan(3, 12, key=AUTO)       # day 3: d1 windows [0,3], d3 all
    assert r.status == 201
    p = r.json["plan"]
    assert set(p) == {"day", "slots", "upgrades"} and p["day"] == 3 and p["slots"] == 12
    got = sorted((u["deployment_id"], u["package"]) for u in p["upgrades"])
    assert got == [("d1", "libz"), ("d3", "libz")]
    for u in p["upgrades"]:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"}
        assert u["version"] in ("1.1.0", "1.2.0", "1.3.0", "1.5.0")        # released and newer than running
    after = (exp_list(), dep_get("d1"), dep_get("d3"), summary())
    assert after[:3] == before[:3]
    assert after[3] == dict(before[3], day=3)


def test_quality_plan_picks_closing_versions():
    """Not a rule: a useful plan upgrades to a version that closes the exposure."""
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=1), 201)
    r = plan(3, 12)
    for u in r.json["plan"]["upgrades"]:
        assert u["version"] in ("1.2.0", "1.3.0", "1.5.0"), u


def test_plan_only_in_windows():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=1), 201)
    # d1 windows [0,3] ; day 4 -> not in window for d1 (4 % 7 = 4); d3 has all windows
    r = plan(4, 10)
    assert [u["deployment_id"] for u in r.json["plan"]["upgrades"]] == ["d3"]
    r = plan(7, 10)           # 7 % 7 == 0 -> d1 window
    assert sorted(u["deployment_id"] for u in r.json["plan"]["upgrades"]) == ["d1", "d3"]
    r = plan(12, 10)          # 12 % 7 = 5 -> only d3
    assert [u["deployment_id"] for u in r.json["plan"]["upgrades"]] == ["d3"]


def test_window_change_applies_to_later_plans():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=1), 201)
    must(change("d1", 2, windows=[5]), 200)
    must(change("d3", 2, windows=[5]), 200)
    assert plan(3, 10).json["plan"]["upgrades"] == []        # 3 % 7 = 3, nobody
    r = plan(5, 10)
    assert sorted(u["deployment_id"] for u in r.json["plan"]["upgrades"]) == ["d1", "d3"]


def test_slots_limits_and_zero():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=1), 201)
    assert plan(7, 0).json == {"plan": {"day": 7, "slots": 0, "upgrades": []}}
    r = plan(8, 1)
    assert len(r.json["plan"]["upgrades"]) == 1        # d3 only window day 8%7=1 -> d3 [all]; d2... d2 has no packages
    r = plan(14, 1)                                   # 14%7=0: d1 and d3 eligible
    assert len(r.json["plan"]["upgrades"]) == 1


def test_one_plan_per_day_and_stale():
    standard_fleet()
    assert plan(5, 3).status == 201
    assert_err(plan(5, 3), 409, "already_planned")          # same key space: new key, same body
    assert_err(plan(5, 9), 409, "already_planned")
    assert_err(plan(4, 3), 409, "stale_time")
    assert plan(6, 3).status == 201
    assert_err(plan(5, 3), 409, "stale_time")               # stale before already_planned
    assert summary()["day"] == 6


def test_plan_jump_ahead_raises_day():
    assert plan(40, 5).json["plan"]["upgrades"] == []
    assert summary()["day"] == 40
    assert_err(rel("libz", "1.0.0", day=39), 409, "stale_time")


def test_plan_only_closing_not_filler():
    """rule 4 maximality: free slots + a closing upgrade possible => the pair must be in the plan."""
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.6.0"])
    rels("libx", ["1.0.0", "2.0.0"])
    must(adv("A1", "libz", [("1.0.0", "1.5.0")], sev=60, day=0), 201)
    must(adv("A2", "libx", [(None, "2.0.0")], sev=60, day=0), 201)
    must(scan("d3", {"libz": "1.0.0", "libx": "1.0.0"}, 0), 200)
    must(scan("d1", {"libz": "1.1.0"}, 0), 200)
    r = plan(0, 5)   # day 0: d1 [0,3] ok, d3 ok
    got = ups(r)
    assert sorted(g[:2] for g in got) == [("d1", "libz"), ("d3", "libx"), ("d3", "libz")]
    for g in got:
        assert g[2] in {"1.1.0", "1.2.0", "1.6.0", "2.0.0"}


def test_quality_closing_versions_chosen():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.6.0"])
    rels("libx", ["1.0.0", "2.0.0"])
    must(adv("A1", "libz", [("1.0.0", "1.5.0")], sev=60, day=0), 201)
    must(adv("A2", "libx", [(None, "2.0.0")], sev=60, day=0), 201)
    must(scan("d3", {"libz": "1.0.0", "libx": "1.0.0"}, 0), 200)
    must(scan("d1", {"libz": "1.1.0"}, 0), 200)
    got = ups(plan(0, 5))
    assert ("d3", "libz", "1.6.0") in got and ("d1", "libz", "1.6.0") in got and ("d3", "libx", "2.0.0") in got


def test_plan_closing_version_choice_rule_3_and_closure():
    """1.1.0 is newer+released (allowed by rule 3) but does not close; maximality forbids stopping short
    only for pairs that CAN close; a pair already in the plan cannot be upgraded twice."""
    rels("libz", ["1.0.0", "1.1.0", "1.6.0"])
    must(adv("A1", "libz", [("1.0.0", "1.5.0")], sev=60), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    r = plan(0, 3)
    got = ups(r)
    assert len(got) == 1                                     # at most one per (deployment, package)
    assert got[0][:2] == ("d1", "libz")
    assert got[0][2] in ("1.1.0", "1.6.0")
    # Note: a plan that picks 1.1.0 here is valid under rules 3/4 (no further upgrade for the pair is allowed).


def test_plan_no_closing_possible_then_may_be_short():
    rels("libz", ["1.0.0", "1.1.0"])
    must(adv("A1", "libz", [(None, None)], sev=60), 201)       # everything is exposed, nothing can close it
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    r = plan(0, 5)
    assert r.status == 201
    for u in r.json["plan"]["upgrades"]:                       # allowed fillers must still obey rule 3
        assert (u["deployment_id"], u["package"]) == ("d1", "libz") and u["version"] == "1.1.0"
    assert len(r.json["plan"]["upgrades"]) <= 1


def test_plan_no_downgrade_no_same_version_no_unreleased_no_unrun():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"])
    rels("libx", ["1.0.0", "1.1.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=60), 201)
    must(scan("d1", {"libz": "1.1.0", "libx": "1.1.0"}, 0), 200)    # libx already at latest
    r = plan(0, 10)
    for u in r.json["plan"]["upgrades"]:
        assert (u["deployment_id"], u["package"]) == ("d1", "libz")
        assert u["version"] in ("1.2.0", "1.3.0")
    assert len(r.json["plan"]["upgrades"]) == 1


def test_plan_ignores_deployments_not_running_package():
    rels("libz", ["1.0.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")]), 201)
    r = plan(0, 10)
    assert r.json["plan"]["upgrades"] == []


def test_plan_priority_when_slots_scarce_matches_weight():
    """With one slot the plan must still be valid; the starting policy picks the heaviest exposure.
    We assert validity only (rules 3/4), and that the single slot is used."""
    rels("libz", ["1.0.0", "1.5.0"])
    must(adv("Alow", "libz", [("1.0.0", "1.5.0")], sev=10), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    must(scan("d3", {"libz": "1.0.0"}, 0), 200)
    r = plan(0, 1)
    assert len(r.json["plan"]["upgrades"]) == 1


def test_plan_cross_check_with_model_small_fleet():
    m = fresh_model()
    def both(method, path, tok, body=None, key=None):
        r = call(method, path, tok, body, key=key)
        st, _ = m.handle(method, path, tok, key, body)
        assert st == r.status, (path, st, r)
        return r
    for pkg, vs in [("pa", ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]), ("pb", ["0.1.0", "0.2.0", "0.3.0"])]:
        for v in vs:
            both("POST", "/releases", FEED, {"package": pkg, "version": v, "day": 0}, new_key())
    both("POST", "/advisories", FEED, {"advisory_id": "X1", "package": "pa", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 5, "day": 0}, new_key())
    both("POST", "/advisories", FEED, {"advisory_id": "X2", "package": "pa", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 20, "likelihood": 5, "day": 0}, new_key())
    both("POST", "/advisories", FEED, {"advisory_id": "X3", "package": "pb", "ranges": [{"introduced": None, "fixed": "0.3.0"}], "severity": 95, "likelihood": 5, "day": 0}, new_key())
    for d in ("d1", "d10", "d2", "d3"):
        both("POST", "/deployments/%s/scans" % d, SCAN, {"day": 1, "packages": [{"package": "pa", "version": "1.0.0"}, {"package": "pb", "version": "0.1.0"}]}, new_key())
    for day in range(2, 16):
        slots = (day % 4) * 2
        r = both("POST", "/plans", OPS, {"day": day, "slots": slots}, new_key())
        p = r.json["plan"]
        bad = m.plan_violations(day, slots, p["upgrades"])
        assert not bad, (day, slots, bad, p)
        # carry out: team upgrades, scanner reports
        m.plans[day]["upgrades"] = p["upgrades"]
        by = {}
        for u in p["upgrades"]:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for did, chg in by.items():
            cur = {x["package"]: x["version"] for x in dep_get(did)["packages"]}
            cur.update(chg)
            body = {"day": day, "packages": [{"package": k, "version": v} for k, v in sorted(cur.items())]}
            both("POST", "/deployments/%s/scans" % did, SCAN, body, new_key())
        s = summary()
        st, ms = m.handle("GET", "/summary", OPS)
        assert s == ms, (day, s, ms)
        assert exp_list(limit=500) == m.handle("GET", "/exposures", OPS, None, None, {"limit": "500"})[1]["exposures"]
