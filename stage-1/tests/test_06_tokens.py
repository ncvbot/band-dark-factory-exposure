"""Token rotation (section 5)."""
import pytest
from conftest import *


def test_team_rotation_basic():
    r = rotate_team("t1", "new-t1", 12)
    assert r.status == 200 and r.json == {"token": {"team_id": "t1", "day": 12}}
    assert "new-t1" not in r.raw.decode()
    assert_err(get("/deployments/d1", T1), 401, "unauthenticated")
    assert get("/deployments/d1", "new-t1").json["deployment"]["team_id"] == "t1"
    assert_err(get("/deployments/d3", "new-t1"), 404, "not_found")
    assert get("/deployments/d3", T2).status == 200            # other teams unaffected
    assert summary()["day"] == 12


def test_rotation_chain():
    must(rotate_team("t1", "a1", 1), 200)
    must(rotate_team("t1", "a2", 2), 200)
    assert_err(get("/exposures", "a1"), 401, "unauthenticated")
    assert get("/exposures", "a2").status == 200


def test_token_taken_variants():
    # current tokens of every role and team, and the ops token
    for tok in (T1, T2, FEED, SCAN, OPS):
        assert_err(rotate_team("t1", tok, 0), 409, "token_taken")
    # held in the past, by the same caller or another
    must(rotate_team("t1", "gone", 1), 200)
    must(rotate_team("t1", "now", 2), 200)
    assert_err(rotate_team("t1", "gone", 3), 409, "token_taken")     # own old token
    assert_err(rotate_team("t2", "gone", 3), 409, "token_taken")     # another caller
    assert_err(rotate_team("t1", T1, 3), 409, "token_taken")         # initial token, replaced
    assert_err(rotate_team("t1", "now", 3), 409, "token_taken")      # own current token
    assert get("/exposures", "now").status == 200
    assert summary()["day"] == 2                                     # refusals did not raise the day


def test_token_taken_does_not_change_caller():
    assert_err(rotate_team("t1", T2, 4), 409, "token_taken")
    assert get("/exposures", T1).status == 200 and get("/exposures", T2).status == 200
    assert summary()["day"] == 0


def test_unknown_team_404_and_stale():
    assert_err(rotate_team("nope", "x1", 0), 404, "not_found")
    assert_err(get("/summary", "x1"), 401, "unauthenticated")
    must(rotate_team("t1", "y1", 5), 200)
    assert_err(rotate_team("t1", "y2", 4), 409, "stale_time")
    assert get("/exposures", "y1").status == 200
    assert_err(get("/exposures", "y2"), 401, "unauthenticated")


def test_feed_rotation():
    must(rel("libz", "1.0.0"), 201)
    r = rotate_service("feed", "feed-new", 1)
    assert r.status == 200, r
    assert "feed-new" not in r.raw.decode()
    assert_err(rel("libz", "1.1.0", tok=FEED), 401, "unauthenticated")
    assert rel("libz", "1.1.0", day=1, tok="feed-new").status == 201
    assert_err(post("/releases", "feed-new", {"package": "libz", "version": "1.2.0", "day": 1}, key=None), 422, "validation_failed")
    assert get("/summary", "feed-new").status == 403


def test_scanner_rotation():
    must(rel("libz", "1.0.0"), 201)
    r = rotate_service("scanner", "scan-new", 1)
    assert r.status == 200, r
    assert_err(scan("d1", [("libz", "1.0.0")], 1, tok=SCAN), 401, "unauthenticated")
    assert scan("d1", [("libz", "1.0.0")], 1, tok="scan-new").status == 200
    assert rotate_service("scanner", SCAN, 2).status == 409
    assert_err(rotate_service("scanner", SCAN, 2), 409, "token_taken")


def test_feed_and_scanner_share_token_history():
    must(rotate_service("feed", "shared-x", 1), 200)
    assert_err(rotate_service("scanner", "shared-x", 1), 409, "token_taken")
    assert_err(rotate_team("t2", "shared-x", 1), 409, "token_taken")


def test_concurrent_same_token_two_teams():
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(8) as ex:
        futs = [ex.submit(rotate_team, t, "same-new", 1) for t in ("t1", "t2", "t3", "t1", "t2", "t3")]
        res = [f.result() for f in futs]
    assert sorted(r.status for r in res) == [200] + [409] * 5
    owners = [t for t, tok in (("t1", T1), ("t2", T2), ("t3", T3)) if call("GET", "/exposures", tok).status == 200]
    assert len(owners) == 2       # exactly one team lost its old token
    assert call("GET", "/exposures", "same-new").status == 200


def test_rotation_idempotent_replay_returns_first_response():
    key = "rot-1"
    r1 = rotate_team("t1", "rr-1", 3, key=key)
    assert r1.status == 200
    r2 = rotate_team("t1", "rr-1", 3, key=key)
    assert (r2.status, r2.json) == (r1.status, r1.json)       # not token_taken
    assert get("/exposures", "rr-1").status == 200
    assert_err(rotate_team("t1", "rr-2", 3, key=key), 409, "idempotency_key_reuse")
    assert get("/exposures", "rr-1").status == 200            # nothing changed


def test_idempotency_keys_survive_token_rotation():
    k = "feed-key-A"
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    r1 = post("/releases", FEED, body, key=k)
    assert r1.status == 201
    must(rotate_service("feed", "feed-2", 1), 200)
    r2 = post("/releases", "feed-2", body, key=k)
    assert (r2.status, r2.json) == (201, r1.json)
    assert_err(post("/releases", "feed-2", {"package": "libz", "version": "1.1.0", "day": 1}, key=k), 409, "idempotency_key_reuse")
    # refusal also replays after rotation
    k2 = "feed-key-B"
    body1 = dict(body, day=1)
    e1 = post("/releases", "feed-2", body1, key=k2)
    assert_err(e1, 409, "already_released")
    must(rotate_service("feed", "feed-3", 2), 200)
    e2 = post("/releases", "feed-3", body1, key=k2)
    assert (e2.status, e2.json) == (e1.status, e1.json)


def test_rotation_does_not_touch_data():
    rels("libz", ["1.0.0"])
    must(scan("d1", {"libz": "1.0.0"}, 1), 200)
    must(adv("A1", "libz", [(None, None)], day=1), 201)
    before = exp_list()
    must(rotate_team("t1", "z-1", 2), 200)
    assert exp_list() == before
    assert exp_list("z-1") == [e for e in before if e["deployment_id"] in ("d1", "d2")]
