"""Stage 2: slots (rules 3 and 4), yanks, freezes."""
import pytest
from conftest import *
from helpers_model import fresh_model


def big_world(n=8, windows=(0, 1, 2, 3, 4, 5, 6)):
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": 1 + i % 5, "windows": list(windows)}
            for i in range(1, n + 1)]
    return world(deployments=deps)


def slot_cost(upgrades):
    plain = sum(1 for u in upgrades if u["ecosystem"] == "plain")
    shared = {(u["ecosystem"], u["package"], u["version"]) for u in upgrades if u["ecosystem"] != "plain"}
    return plain + len(shared)


def keyset(plan_resp):
    assert plan_resp.status == 201, plan_resp
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in plan_resp.json["plan"]["upgrades"])


def heron_fleet():
    """d1,d2,d3 run heron libz 1.0 (A1 [1.0,1.5) closes with >= 1.9); d4 runs heron libz 1.9 (A2 [1.5,2.1) closes with >= 2.1)"""
    reset(big_world())
    rels("libz", ["1.0", "1.9", "2.0", "2.1", "2.2"], eco="heron")
    for d in ("d1", "d2", "d3"):
        must(scan(d, [("heron", "libz", "1.0")], 0), 200)
    must(scan("d4", [("heron", "libz", "1.9")], 0), 200)
    must(adv("A1", "libz", [("1.0", "1.5")], sev=80, eco="heron"), 201)
    must(adv("A2", "libz", [("1.5", "2.1")], sev=50, eco="heron"), 201)


def test_shared_slot_one_package_one_version_many_deployments():
    heron_fleet()
    r = plan(1, 1)
    assert slot_cost(r.json["plan"]["upgrades"]) == 1                      # rules 3/4: one slot taken (fewer only if nothing closes)
    assert {u["deployment_id"] for u in r.json["plan"]["upgrades"]} <= {"d1", "d2", "d3", "d4"}
    assert len({(u["package"], u["version"]) for u in r.json["plan"]["upgrades"]}) == 1


CLOSES = {"d1": {"1.9", "2.0", "2.1", "2.2"}, "d2": {"1.9", "2.0", "2.1", "2.2"}, "d3": {"1.9", "2.0", "2.1", "2.2"}, "d4": {"2.1", "2.2"}}


def closed_deployments(ups):
    return {u["deployment_id"] for u in ups if u["ecosystem"] == "heron" and u["version"] in CLOSES[u["deployment_id"]]}


def test_quality_shared_slot_covers_all_deployments_of_the_version():
    """with ONE slot, a good plan moves every deployment that the one chosen version can close"""
    heron_fleet()
    r = plan(1, 1)
    ups = r.json["plan"]["upgrades"]
    assert slot_cost(ups) == 1
    assert {"d1", "d2", "d3"} <= closed_deployments(ups)      # 1.9 closes d1-d3; 2.1 closes d1-d4: both cover these three


def test_shared_slot_second_version_takes_second_slot():
    """d4 needs >= 2.1, d1-d3 need >= 1.9: with 2 slots the plan either uses one version (2.1+) that closes all
    four deployments, or two versions; rule 4 forbids stopping at one slot while an exposure stays closable."""
    heron_fleet()
    r = plan(1, 2)
    ups = r.json["plan"]["upgrades"]
    cost = slot_cost(ups)
    assert cost in (1, 2)
    if cost == 1:
        assert closed_deployments(ups) == {"d1", "d2", "d3", "d4"}
    else:
        assert closed_deployments(ups) == {"d1", "d2", "d3", "d4"} or len({u["version"] for u in ups}) == 2
    assert {u["deployment_id"] for u in ups} == {"d1", "d2", "d3", "d4"}


def test_other_ecosystem_same_name_takes_another_slot():
    heron_fleet()
    rels("libz", ["1.0", "2.0"], eco="crane")
    must(scan("d1", [("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 1), 200)
    must(adv("A3", "libz", [(None, "2.0")], sev=30, eco="crane", day=1), 201)
    r = plan(2, 3)
    ups = r.json["plan"]["upgrades"]
    assert ("d1", "crane", "libz", "2.0") in keyset(r)         # the only closing crane version: slot cost 3 or fewer, never shared with heron
    assert slot_cost(ups) <= 3
    heron = [u for u in ups if u["ecosystem"] == "heron"]
    assert {u["deployment_id"] for u in heron} == {"d1", "d2", "d3", "d4"}
    assert slot_cost(ups) == slot_cost(heron) + 1


def test_plain_upgrades_each_take_a_slot():
    reset(big_world())
    rels("libz", ["1.0.0", "1.1.0", "1.2.0"])
    for d in ("d1", "d2", "d3", "d4"):
        must(scan(d, [("libz", "1.0.0")], 0), 200)
    must(adv("A1", "libz", [(None, "1.1.0")], sev=60), 201)
    for slots, want in ((0, 0), (1, 1), (2, 2), (3, 3), (4, 4), (10, 4)):
        reset(big_world())
        rels("libz", ["1.0.0", "1.1.0", "1.2.0"])
        for d in ("d1", "d2", "d3", "d4"):
            must(scan(d, [("libz", "1.0.0")], 0), 200)
        must(adv("A1", "libz", [(None, "1.1.0")], sev=60), 201)
        r = plan(1, slots)
        assert r.status == 201 and len(r.json["plan"]["upgrades"]) == want, (slots, r.json)
        assert slot_cost(r.json["plan"]["upgrades"]) == want


def test_slots_zero_plans_nothing_even_when_shared():
    heron_fleet()
    assert plan(1, 0).json["plan"]["upgrades"] == []


def test_rule4_in_slots_not_in_upgrades():
    """3 distinct (package,version) groups available, 2 slots: the plan must fill both slots"""
    heron_fleet()
    rels("libz", ["1.0", "2.0"], eco="crane")
    must(scan("d5", [("crane", "libz", "1.0")], 0), 200)
    must(adv("A3", "libz", [(None, "2.0")], sev=30, eco="crane"), 201)
    r = plan(1, 2)
    assert slot_cost(r.json["plan"]["upgrades"]) == 2
    r = plan(2, 1)
    assert slot_cost(r.json["plan"]["upgrades"]) == 1


def test_slots_exactly_cover_when_possible_cross_check_model():
    """replay the same operations into the reference model and validate every plan (rules 3/4 in slots)"""
    reset(big_world())
    m = fresh_model(big_world())
    def both(method, path, tok, body=None, key=None):
        r = call(method, path, tok, body, key=key)
        st, _ = m.handle(method, path, tok, key, body)
        assert st == r.status, (path, body, st, r)
        return r
    for v in ("1.0", "2.0"):
        both("POST", "/releases", FEED, {"ecosystem": "crane", "package": "libz", "version": v, "day": 0}, new_key())
    for v in ("1.0", "1.9", "2.0", "2.1", "2.2"):
        both("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": v, "day": 0}, new_key())
    for d, v in (("d1", "1.0"), ("d2", "1.0"), ("d3", "1.0")):
        both("POST", "/deployments/%s/scans" % d, SCAN, {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": v}]}, new_key())
    both("POST", "/deployments/d4/scans", SCAN, {"day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.9"}]}, new_key())
    both("POST", "/deployments/d5/scans", SCAN, {"day": 0, "packages": [{"ecosystem": "crane", "package": "libz", "version": "1.0"}]}, new_key())
    for aid, eco, rs, sev in (("A1", "heron", [{"introduced": "1.0", "fixed": "2.0"}], 80), ("A2", "heron", [{"introduced": "1.5", "fixed": "2.1"}], 50),
                              ("A3", "crane", [{"introduced": None, "fixed": "2.0"}], 30)):
        both("POST", "/advisories", FEED, {"advisory_id": aid, "ecosystem": eco, "package": "libz", "ranges": rs, "severity": sev, "likelihood": 1, "day": 0}, new_key())
    for day, slots in ((1, 1), (2, 2), (3, 3), (4, 0), (5, 1000)):
        r = both("POST", "/plans", OPS, {"day": day, "slots": slots}, new_key())
        bad = m.plan_violations(day, slots, r.json["plan"]["upgrades"])
        assert not bad, (day, slots, bad, r.json)


# ----------------------------------------------------------------- yanks
def yank_fleet():
    reset(big_world())
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"])
    must(scan("d1", [("libz", "1.0.0")], 0), 200)
    must(adv("A1", "libz", [(None, "1.2.0")], sev=60), 201)


def test_yank_response_and_errors():
    rel("libz", "2.0", eco="heron")
    r = yank("libz", "2.0.0", 9, eco="heron")
    assert r.status == 200 and r.json == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}
    assert summary()["day"] == 9
    assert_err(yank("libz", "2.0", 9, eco="heron"), 409, "already_yanked")
    assert_err(yank("libz", "2.0.0", 10, eco="heron"), 409, "already_yanked")
    assert_err(yank("libz", "2.1", 10, eco="heron"), 409, "unknown_release")
    assert_err(yank("libz", "2.0", 10), 422, "validation_failed")           # not a plain version
    must(rel("libz", "2.0.0", day=10), 201)
    assert_err(yank("libz", "2.0.0", 10, eco="wren"), 409, "unknown_release")   # other ecosystem
    r = yank("libz", "2.0.0", 10)
    assert r.status == 200 and r.json["yank"] == {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 10}
    assert_err(yank("libz", "1.0", 8, eco="heron"), 409, "stale_time")
    assert_err(post("/yanks", FEED, {"package": "libz", "version": "2.0.0", "day": 10, "x": 1}), 422, "validation_failed")
    assert_err(post("/yanks", FEED, {"package": "libz", "day": 10}), 422, "validation_failed")
    assert_err(post("/yanks", FEED, {"package": "libz", "version": "2.0.0"}), 422, "validation_failed")
    assert_err(post("/yanks", FEED, {"package": "libz", "version": "2.0.0", "day": 10}, key=None), 422, "validation_failed")


def test_yank_roles_and_order():
    rel("libz", "1.0.0")
    for tok in (OPS, SCAN, T1):
        assert_err(yank("libz", "1.0.0", 0, tok=tok), 403, "forbidden")
    assert_err(call("POST", "/yanks", None, {"package": "libz", "version": "1.0.0", "day": 0}, key=AUTO), 401, "unauthenticated")
    assert_err(yank("libz", "9.9.9", 5), 409, "unknown_release")
    assert summary()["day"] == 0                                           # refusal did not raise the day
    assert_err(post("/yanks", FEED, {"package": "libz", "version": "x", "day": 0}), 422, "validation_failed")
    must(rel("libz", "1.0.1", day=7), 201)
    assert_err(yank("libz", "9.9.9", 3), 409, "stale_time")                # stale before unknown_release
    assert_err(post("/yanks", FEED, {"package": "libz", "version": "bad", "day": 3}), 422, "validation_failed")


def test_yank_idempotency():
    rel("libz", "1.0.0")
    b = {"package": "libz", "version": "1.0.0", "day": 2}
    r1 = post("/yanks", FEED, b, key="Y1")
    r2 = post("/yanks", FEED, b, key="Y1")
    assert r1.status == 200 and (r2.status, r2.json) == (200, r1.json)
    must(rel("libz", "1.0.1", day=40), 201)
    r3 = post("/yanks", FEED, b, key="Y1")                                  # replay beats stale
    assert (r3.status, r3.json) == (200, r1.json)
    assert_err(post("/yanks", FEED, dict(b, day=3), key="Y1"), 409, "idempotency_key_reuse")
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 2}, key="Y1"), 409, "idempotency_key_reuse")
    e1 = post("/yanks", FEED, dict(b, day=40), key="Y2")
    assert_err(e1, 409, "already_yanked")
    e2 = post("/yanks", FEED, dict(b, day=40), key="Y2")
    assert (e2.status, e2.json) == (e1.status, e1.json)


def test_yanked_release_is_not_an_upgrade_target_and_can_still_be_scanned():
    yank_fleet()
    must(yank("libz", "1.2.0", 1), 200)
    r = plan(2, 5)
    assert keyset(r) == [("d1", "plain", "libz", "1.3.0")]                 # oldest NOT yanked closing version
    # a scan may still report the yanked release; it is still "released"
    must(scan("d2", [("libz", "1.2.0")], 3), 200)
    assert_err(rel("libz", "1.2.0", day=3), 409, "already_released")
    assert exp_list(deployment_id="d2") == []


def test_all_closing_versions_yanked_plan_may_be_short():
    yank_fleet()
    for v in ("1.2.0", "1.3.0"):
        must(yank("libz", v, 1), 200)
    r = plan(2, 5)
    got = keyset(r)
    assert all(u[3] in ("1.1.0",) for u in got)                            # only non-closing 1.1.0 remains allowed
    assert len(got) <= 1
    assert len(exp_list()) == 1


def test_yank_does_not_change_state_and_earlier_plan_stands():
    yank_fleet()
    r1 = plan(1, 5)
    assert keyset(r1) == [("d1", "plain", "libz", "1.2.0")]
    s0, e0 = summary(), exp_list()
    must(yank("libz", "1.2.0", 2), 200)
    s1 = summary()
    assert (s1["open_exposures"], s1["risk"]) == (s0["open_exposures"], s0["risk"]) and exp_list() == e0
    assert plan(1, 5, key="p-again").status == 409
    r2 = plan(3, 5)
    assert keyset(r2) == [("d1", "plain", "libz", "1.3.0")]


def test_yank_wren_prerelease_text_and_equivalent_spelling_for_plan():
    reset(big_world())
    for v in ("1.0.0", "1.1.0+b1", "1.1.0-rc.1", "1.2.0"):
        rel("libz", v, eco="wren")
    must(scan("d1", [("wren", "libz", "1.0.0")], 0), 200)
    must(adv("A1", "libz", [(None, "1.1.0")], eco="wren"), 201)
    r = yank("libz", "1.1.0+other", 1, eco="wren")                         # equivalent spelling of the release 1.1.0+b1
    assert r.status == 200 and r.json["yank"]["version"] == "1.1.0+b1"
    got = keyset(plan(2, 3))
    assert got == [("d1", "wren", "libz", "1.2.0")]                         # 1.1.0-rc.1 is inside the range; 1.1.0+b1 yanked


# ----------------------------------------------------------------- freezes
def test_freeze_response_roles_validation():
    r = freeze("d1", 12, 15, 10)
    assert r.status == 201 and r.json == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    assert summary()["day"] == 10
    assert freeze("d1", 10, 10, 10, tok=T1).status == 201                   # team, own deployment
    for tok in (FEED, SCAN):
        assert_err(freeze("d1", 12, 15, 10, tok=tok), 403, "forbidden")
    assert_err(freeze("d1", 12, 15, 10, tok=None), 401, "unauthenticated")
    assert_err(freeze("d3", 12, 15, 10, tok=T1), 404, "not_found")          # another team's
    assert freeze("d3", 12, 15, 10, tok=T2).status == 201
    assert_err(freeze("nope", 12, 15, 10), 404, "not_found")
    assert_err(freeze("nope", 12, 15, 10, tok=T1), 404, "not_found")
    for body in ({"deployment_id": "d1", "from": 9, "until": 15, "day": 10},           # from < day
                 {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},          # until < from
                 {"deployment_id": "d1", "from": -1, "until": 15, "day": 10},
                 {"deployment_id": "d1", "from": "12", "until": 15, "day": 10},
                 {"deployment_id": "d1", "from": 12.0, "until": 15, "day": 10},
                 {"deployment_id": "d1", "from": True, "until": 15, "day": 10},
                 {"deployment_id": "d1", "from": 12, "until": None, "day": 10},
                 {"deployment_id": "d1", "from": 12, "until": 15},
                 {"deployment_id": "d1", "from": 12, "day": 10},
                 {"from": 12, "until": 15, "day": 10},
                 {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "x": 1},
                 {"deployment_id": 5, "from": 12, "until": 15, "day": 10}):
        assert_err(post("/freezes", OPS, body), 422, "validation_failed")
    assert_err(post("/freezes", OPS, {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}, key=None), 422, "validation_failed")
    assert_err(post("/freezes", T1, {"deployment_id": "d3", "from": 1, "until": 2}), 422, "validation_failed")   # 422 beats 404
    assert_err(freeze("d1", 12, 15, 5), 409, "stale_time")
    assert_err(freeze("nope", 12, 15, 5), 409, "stale_time")                # stale before 404
    assert freeze("d1", 10, 10, 10).status == 201                            # from == until == day
    assert freeze("d1", 10, 12, 10).status == 201


def test_freeze_blocks_plans_on_each_day_of_each_freeze():
    reset(big_world(n=4))
    rels("libz", ["1.0.0", "1.1.0"])
    for d in ("d1", "d2", "d3", "d4"):
        must(scan(d, [("libz", "1.0.0")], 0), 200)
    must(adv("A1", "libz", [(None, "1.1.0")], sev=60), 201)
    must(freeze("d1", 3, 4, 1), 201)                    # d1 frozen days 3-4
    must(freeze("d1", 8, 8, 1), 201)                    # and day 8
    must(freeze("d2", 3, 10, 1, tok=T2), 201)           # d2 belongs to team t2 in big_world
    def planned(day):
        return sorted(u["deployment_id"] for u in plan(day, 10).json["plan"]["upgrades"])
    # day 2 not frozen: all deployments eligible (all windows)
    assert planned(2) == ["d1", "d2", "d3", "d4"]
    assert planned(3) == ["d3", "d4"]
    assert planned(4) == ["d3", "d4"]
    assert planned(5) == ["d1", "d3", "d4"]


def test_freeze_beats_windows_and_frozen_day_outside_has_no_effect():
    reset(big_world(n=2, windows=(0, 3)))
    rels("libz", ["1.0.0", "1.1.0"])
    for d in ("d1", "d2"):
        must(scan(d, [("libz", "1.0.0")], 0), 200)
    must(adv("A1", "libz", [(None, "1.1.0")], sev=60), 201)
    must(freeze("d1", 7, 7, 0), 201)
    assert sorted(u["deployment_id"] for u in plan(3, 5).json["plan"]["upgrades"]) == ["d1", "d2"]   # day 3 in window, not frozen
    assert [u["deployment_id"] for u in plan(7, 5).json["plan"]["upgrades"]] == ["d2"]               # day 7: window 0, frozen d1
    # frozen deployment still exposed, still listed, weights unchanged
    assert len(exp_list()) == 2


def test_freeze_replay_and_reuse_and_team_scope():
    b = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    r1 = post("/freezes", T1, b, key="F1")
    r2 = post("/freezes", T1, b, key="F1")
    assert r1.status == 201 and (r2.status, r2.json) == (201, r1.json)
    assert_err(post("/freezes", T1, dict(b, until=16), key="F1"), 409, "idempotency_key_reuse")
    # key scope: another caller (ops, team t2) may use the same key text
    assert post("/freezes", OPS, b, key="F1").status == 201
    assert post("/freezes", T2, {"deployment_id": "d3", "from": 12, "until": 15, "day": 10}, key="F1").status == 201
    # refusal replay
    e1 = post("/freezes", T1, {"deployment_id": "d3", "from": 12, "until": 15, "day": 10}, key="F2")
    assert_err(e1, 404, "not_found")
    e2 = post("/freezes", T1, {"deployment_id": "d3", "from": 12, "until": 15, "day": 10}, key="F2")
    assert (e2.status, e2.json) == (e1.status, e1.json)
    must(rel("libz", "1.0.0", day=50), 201)
    r3 = post("/freezes", T1, b, key="F1")                                    # replay beats stale
    assert (r3.status, r3.json) == (201, r1.json)


def test_freeze_after_team_token_rotation_keeps_keys():
    b = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    r1 = post("/freezes", T1, b, key="FT1")
    must(rotate_team("t1", "t1-new", 11), 200)
    r2 = post("/freezes", "t1-new", b, key="FT1")
    assert (r2.status, r2.json) == (201, r1.json)
    assert_err(post("/freezes", T1, b, key="FT2"), 401, "unauthenticated")
