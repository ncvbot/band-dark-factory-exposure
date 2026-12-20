"""Retries and idempotency keys (section 12)."""
import json
import pytest
from conftest import *

ENDPOINTS = [
    ("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}),
    ("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 5, "likelihood": 5, "day": 0}),
    ("/advisories/A1/exploited", FEED, {"day": 0}),
    ("/deployments/d1/scans", SCAN, {"day": 0, "packages": []}),
    ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2}),
    ("/tokens", OPS, {"team_id": "t1", "token": "idem-new", "day": 0}),
    ("/plans", OPS, {"day": 0, "slots": 1}),
]


def prep_advisory():
    must(adv("A1", "libz", [(None, None)], day=0), 201)


@pytest.mark.parametrize("path,tok,body", ENDPOINTS)
def test_key_required(path, tok, body):
    prep_advisory()
    assert_err(post(path, tok, body, key=None), 422, "validation_failed")
    assert_err(post(path, tok, body, key=""), 422, "validation_failed")
    assert_err(post(path, tok, body, key="k" * 201), 422, "validation_failed")
    assert summary()["day"] == 0


def test_key_length_bounds():
    r = post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key="k")
    assert r.status == 201
    r = post("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 0}, key="k" * 200)
    assert r.status == 201
    r = post("/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0}, key="k" * 201)
    assert_err(r, 422, "validation_failed")


def test_key_checked_after_auth_and_path():
    assert_err(call("POST", "/releases", None, {"package": "libz", "version": "1.0.0", "day": 0}), 401, "unauthenticated")
    assert_err(call("POST", "/releases", SCAN, {"package": "libz", "version": "1.0.0", "day": 0}), 403, "forbidden")
    assert_err(call("POST", "/deployments/nope/scans", SCAN, {"day": 0, "packages": []}), 404, "not_found")


def test_replay_release():
    b = {"package": "libz", "version": "1.0.0", "day": 2}
    r1 = post("/releases", FEED, b, key="K1")
    r2 = post("/releases", FEED, b, key="K1")
    r3 = post("/releases", FEED, json.loads(json.dumps(dict(reversed(list(b.items()))))), key="K1")   # key order differs
    assert r1.status == 201 and (r2.status, r2.json) == (201, r1.json) and (r3.status, r3.json) == (201, r1.json)


def test_replay_advisory_and_exploited():
    b = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 5, "likelihood": 5, "day": 1}
    r1 = post("/advisories", FEED, b, key="KA")
    r2 = post("/advisories", FEED, b, key="KA")
    assert r1.status == 201 and (r2.status, r2.json) == (201, r1.json)
    e1 = post("/advisories/A1/exploited", FEED, {"day": 2}, key="KE")
    must(rel("libz", "1.0.0", day=5), 201)
    e2 = post("/advisories/A1/exploited", FEED, {"day": 2}, key="KE")     # replay beats stale (highest is 5)
    assert e1.status == 200 and (e2.status, e2.json) == (200, e1.json)
    assert get("/advisories/A1", OPS).json["advisory"]["exploited_day"] == 2


def test_replay_beats_stale_time():
    r1 = post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5}, key="K-old")
    must(rel("libx", "1.0.0", day=50), 201)
    r2 = post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5}, key="K-old")
    assert (r2.status, r2.json) == (201, r1.json)
    # a fresh key with the same stale body is refused
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5}, key="K-new"), 409, "stale_time")


def test_replayed_refusals():
    must(rel("libz", "1.0.0", day=3), 201)
    b = {"package": "libz", "version": "1.0.0", "day": 3}
    r1 = post("/releases", FEED, b, key="KR")
    assert_err(r1, 409, "already_released")
    r2 = post("/releases", FEED, b, key="KR")
    assert (r2.status, r2.json) == (r1.status, r1.json)
    # stale refusal replays as stale even after the day moved further
    s1 = post("/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 1}, key="KS")
    assert_err(s1, 409, "stale_time")
    must(rel("libx", "1.0.0", day=30), 201)
    s2 = post("/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 1}, key="KS")
    assert (s2.status, s2.json) == (s1.status, s1.json)
    # the refused release was never created
    assert_err(scan("d1", [("libz", "2.0.0")], 30), 409, "unknown_release")


def test_replayed_unknown_release_even_after_release_published():
    u1 = scan("d1", [("libz", "1.0.0")], 0, key="KU")
    assert_err(u1, 409, "unknown_release")
    must(rel("libz", "1.0.0"), 201)
    u2 = scan("d1", [("libz", "1.0.0")], 0, key="KU")
    assert (u2.status, u2.json) == (u1.status, u1.json)
    assert dep_get("d1")["packages"] == []
    # a new key now works
    assert scan("d1", [("libz", "1.0.0")], 0).status == 200


def test_replay_scan_returns_first_body_not_current():
    rels("libz", ["1.0.0"])
    s1 = scan("d1", [("libz", "1.0.0")], 1, key="KS1")
    must(scan("d1", [], 2), 200)
    s2 = scan("d1", [("libz", "1.0.0")], 1, key="KS1")
    assert (s2.status, s2.json) == (s1.status, s1.json)
    assert s2.json["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    d = dep_get("d1")
    assert d["packages"] == [] and d["last_scan_day"] == 2           # replay changed nothing


def test_replay_change_and_plan():
    c1 = change("d1", 1, criticality=4, key="KC")
    must(change("d1", 2, criticality=1), 200)
    c2 = change("d1", 1, criticality=4, key="KC")
    assert (c2.status, c2.json) == (c1.status, c1.json)
    assert dep_get("d1")["criticality"] == 1
    p1 = plan(3, 4, key="KP")
    assert p1.status == 201
    p2 = plan(3, 4, key="KP")
    assert (p2.status, p2.json) == (p1.status, p1.json)
    assert_err(plan(3, 4, key="KP-other"), 409, "already_planned")
    p3 = plan(3, 4, key="KP")                       # still the first response
    assert (p3.status, p3.json) == (p1.status, p1.json)


def test_replay_does_not_duplicate_effects():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], day=0), 201)
    for _ in range(5):
        assert scan("d1", [("libz", "1.0.0")], 3, key="KD").status == 200
    assert len(exp_list()) == 1
    for _ in range(3):
        assert post("/releases", FEED, {"package": "liby", "version": "1.0.0", "day": 3}, key="KDR").status == 201
    assert_err(rel("liby", "1.0.0", day=3), 409, "already_released")


def test_key_reuse_different_body():
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key="KB").status == 201
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 0}, key="KB"), 409, "idempotency_key_reuse")
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}, key="KB"), 409, "idempotency_key_reuse")
    # the second version was not created
    assert_err(scan("d1", [("libz", "1.1.0")], 0), 409, "unknown_release")


def test_key_reuse_different_path_same_body():
    assert scan("d1", [], 0, key="KP1").status == 200
    assert_err(scan("d2", [], 0, key="KP1"), 409, "idempotency_key_reuse")
    assert dep_get("d2")["last_scan_day"] is None
    assert change("d1", 0, criticality=2, key="KP2").status == 200
    assert_err(change("d2", 0, criticality=2, key="KP2"), 409, "idempotency_key_reuse")
    assert dep_get("d2")["criticality"] == 2


def test_key_reuse_after_refusal():
    must(rel("libz", "1.0.0"), 201)
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key="KRF"), 409, "already_released")
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.1", "day": 0}, key="KRF"), 409, "idempotency_key_reuse")


def test_key_reuse_checked_before_stale():
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 10}, key="KK").status == 201
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.1", "day": 1}, key="KK"), 409, "idempotency_key_reuse")


def test_invalid_body_with_used_key_is_422():
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key="KV").status == 201
    assert_err(post("/releases", FEED, {"package": "libz", "version": "x", "day": 0}, key="KV"), 422, "validation_failed")


def test_keys_scoped_per_caller_not_global():
    k = "shared-key"
    assert post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key=k).status == 201
    r = post("/plans", OPS, {"day": 0, "slots": 1}, key=k)      # different caller: fresh scope
    assert r.status == 201, r
    assert scan("d1", [], 0, key=k).status == 200               # scanner too
    # but each caller still sees its own key as used
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.1", "day": 0}, key=k), 409, "idempotency_key_reuse")
    assert_err(post("/plans", OPS, {"day": 1, "slots": 1}, key=k), 409, "idempotency_key_reuse")


def test_all_ops_endpoints_share_one_key_space():
    k = "ops-key"
    assert post("/plans", OPS, {"day": 0, "slots": 1}, key=k).status == 201
    assert_err(change("d1", 0, criticality=2, key=k), 409, "idempotency_key_reuse")
    assert_err(rotate_team("t1", "q1", 0, key=k), 409, "idempotency_key_reuse")


def test_replay_then_new_key_identical_body_is_executed_normally():
    b = {"package": "libz", "version": "1.0.0", "day": 0}
    assert post("/releases", FEED, b, key="X1").status == 201
    assert_err(post("/releases", FEED, b, key="X2"), 409, "already_released")


def test_concurrent_replays_one_effect():
    import concurrent.futures as cf
    b = {"package": "libz", "version": "1.0.0", "day": 0}
    with cf.ThreadPoolExecutor(32) as ex:
        res = list(ex.map(lambda _: post("/releases", FEED, b, key="CONC"), range(32)))
    assert all(r.status == 201 for r in res)
    assert len({json.dumps(r.json, sort_keys=True) for r in res}) == 1
    assert_err(post("/releases", FEED, b, key="OTHER"), 409, "already_released")
    # same for plans: one plan, all replays equal
    with cf.ThreadPoolExecutor(32) as ex:
        res = list(ex.map(lambda _: plan(3, 2, key="CONCP"), range(32)))
    assert all(r.status == 201 for r in res)
    assert len({json.dumps(r.json, sort_keys=True) for r in res}) == 1


def test_header_names_are_case_insensitive():
    b = {"package": "libz", "version": "1.0.0", "day": 0}
    r1 = call("POST", "/releases", None, b, key=None, headers={"authorization": "Bearer " + FEED, "idempotency-key": "lc-1"})
    assert r1.status == 201, r1
    r2 = call("POST", "/releases", None, b, key=None, headers={"AUTHORIZATION": "Bearer " + FEED, "IDEMPOTENCY-KEY": "lc-1"})
    assert (r2.status, r2.json) == (201, r1.json)


def test_key_with_unusual_but_valid_characters():
    for i, k in enumerate(["a b", "k/1", "ключ", "k:1;2,3", "!@#$%^&*()", "~" * 10]):
        try:
            k.encode("latin-1")
        except UnicodeEncodeError:
            continue          # HTTP header values are latin-1 on the wire
        r = post("/releases", FEED, {"package": "libz", "version": "1.%d.0" % i, "day": 0}, key=k)
        assert r.status == 201, (k, r)
        r2 = post("/releases", FEED, {"package": "libz", "version": "1.%d.0" % i, "day": 0}, key=k)
        assert (r2.status, r2.json) == (201, r.json), k
