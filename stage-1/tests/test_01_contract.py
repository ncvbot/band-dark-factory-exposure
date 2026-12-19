"""Auth, roles, error shape, check order, reset validation (sections 4, 5)."""
import pytest
from conftest import *

VALID_BODIES = {
    ("POST", "/releases"): (FEED, {"package": "libz", "version": "1.0.0", "day": 0}),
    ("POST", "/advisories"): (FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                     "severity": 5, "likelihood": 5, "day": 0}),
    ("POST", "/deployments/d1/scans"): (SCAN, {"day": 0, "packages": []}),
    ("POST", "/deployments/d1/changes"): (OPS, {"day": 0, "criticality": 2}),
    ("POST", "/tokens"): (OPS, {"team_id": "t1", "token": "zzz-new", "day": 0}),
    ("POST", "/plans"): (OPS, {"day": 0, "slots": 1}),
}
ALL_TOKENS = {"feed": FEED, "scanner": SCAN, "ops": OPS, "t1": T1}


def test_health_open():
    r = call("GET", "/health")
    assert r.status == 200


@pytest.mark.parametrize("hdr", [None, "Bearer", "Bearer ", "Bearer nope", "Basic " + OPS, OPS, "bearer"])
def test_401_bad_auth(hdr):
    h = {"Authorization": hdr} if hdr is not None else None
    for method, path in [("GET", "/summary"), ("GET", "/exposures"), ("GET", "/deployments/d1"), ("GET", "/advisories/A1")]:
        r = call(method, path, headers=h)
        assert_err(r, 401, "unauthenticated")
    r = call("POST", "/releases", body=VALID_BODIES[("POST", "/releases")][1], key=AUTO, headers=h)
    assert_err(r, 401, "unauthenticated")


def test_401_beats_everything():
    # no token, invalid body, no key, unknown path id
    assert_err(call("POST", "/deployments/nope/scans", raw="{not json"), 401, "unauthenticated")
    assert_err(call("POST", "/plans", body={"day": "x"}), 401, "unauthenticated")


MATRIX = [
    # (method, path, body-fn, allowed roles)
    ("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, {"feed"}),
    ("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 5, "likelihood": 5, "day": 0}, {"feed"}),
    ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, {"scanner"}),
    ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, {"ops"}),
    ("POST", "/tokens", {"team_id": "t1", "token": "zzz-new", "day": 0}, {"ops"}),
    ("POST", "/plans", {"day": 0, "slots": 1}, {"ops"}),
    ("GET", "/summary", None, {"ops"}),
    ("GET", "/exposures", None, {"ops", "t1"}),
    ("GET", "/deployments/d1", None, {"ops", "t1"}),
]


@pytest.mark.parametrize("method,path,body,allowed", MATRIX)
def test_403_matrix(method, path, body, allowed):
    for name, tok in ALL_TOKENS.items():
        if name in allowed:
            continue
        r = call(method, path, tok, body, key=AUTO if method == "POST" else None)
        assert_err(r, 403, "forbidden")
    # nothing changed by the refusals
    assert summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_403_exploited_and_advisory_get():
    must(rel("libz", "1.0.0"), 201)
    must(adv("A1", "libz", [(None, None)]), 201)
    for name, tok in ALL_TOKENS.items():
        if name != "feed":
            assert_err(post("/advisories/A1/exploited", tok, {"day": 0}), 403, "forbidden")
        if name != "ops":
            assert_err(get("/advisories/A1", tok), 403, "forbidden")
    assert get("/advisories/A1", OPS).json["advisory"]["exploited_day"] is None


def test_403_before_path_404_and_body_422():
    assert_err(post("/advisories/NOPE/exploited", SCAN, {"day": 0}), 403, "forbidden")
    assert_err(post("/advisories/NOPE/exploited", T1, {"bogus": 1}), 403, "forbidden")
    assert_err(post("/deployments/NOPE/scans", FEED, {"bogus": 1}), 403, "forbidden")
    assert_err(post("/deployments/NOPE/changes", SCAN, {}), 403, "forbidden")
    assert_err(get("/advisories/NOPE", T1), 403, "forbidden")
    assert_err(get("/summary", T1), 403, "forbidden")


def test_404_before_body_422():
    assert_err(post("/advisories/NOPE/exploited", FEED, {"bogus": 1}), 404, "not_found")
    assert_err(post("/deployments/NOPE/scans", SCAN, {"bogus": 1}), 404, "not_found")
    assert_err(post("/deployments/NOPE/scans", SCAN, {"day": 0, "packages": []}, key=None), 404, "not_found")
    assert_err(post("/deployments/NOPE/changes", OPS, {"bogus": 1}), 404, "not_found")
    assert_err(get("/advisories/NOPE", OPS), 404, "not_found")
    assert_err(get("/deployments/NOPE", OPS), 404, "not_found")
    assert_err(get("/deployments/NOPE", T1), 404, "not_found")


def test_team_foreign_deployment_is_404_not_403():
    assert_err(get("/deployments/d3", T1), 404, "not_found")   # d3 belongs to t2
    assert get("/deployments/d3", T2).status == 200
    assert get("/deployments/d1", T1).status == 200
    assert get("/deployments/d3", OPS).status == 200


def test_422_before_stale_and_state():
    must(rel("libz", "1.0.0", day=10), 201)
    # stale day AND invalid body => validation_failed
    assert_err(post("/releases", FEED, {"package": "libz", "version": "bad", "day": 3}), 422, "validation_failed")
    # stale day AND duplicate => stale_time
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}), 409, "stale_time")
    # same day, duplicate => already_released
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 10}), 409, "already_released")


def test_error_body_shape_exact():
    r = post("/releases", FEED, {"package": "BAD", "version": "1.0.0", "day": 0})
    assert_err(r, 422, "validation_failed")
    assert set(r.json["error"]) == {"code", "message"}
    r = get("/summary", None)
    assert_err(r, 401, "unauthenticated")


@pytest.mark.parametrize("raw", ["", "{", "null", "[]", "1", '"x"', "{\"day\": 0,}", "\xff\xfe"])
def test_malformed_bodies_422(raw):
    r = call("POST", "/releases", FEED, raw=raw, key=AUTO)
    assert_err(r, 422, "validation_failed")
    r = call("POST", "/plans", OPS, raw=raw, key=AUTO)
    assert_err(r, 422, "validation_failed")
    r = call("POST", "/deployments/d1/scans", SCAN, raw=raw, key=AUTO)
    assert_err(r, 422, "validation_failed")


def test_unknown_field_rejected_everywhere():
    must(rel("libz", "1.0.0"), 201)
    must(adv("A1", "libz", [(None, None)]), 201)
    bodies = [
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 0, "x": 1}),
        ("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0, "x": 1}),
        ("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None, "x": 1}], "severity": 1, "likelihood": 1, "day": 0}),
        ("/advisories/A1/exploited", FEED, {"day": 0, "x": 1}),
        ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [], "x": 1}),
        ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}),
        ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "x": 1}),
        ("/tokens", OPS, {"team_id": "t1", "token": "zz", "day": 0, "x": 1}),
        ("/plans", OPS, {"day": 0, "slots": 1, "x": 1}),
    ]
    for path, tok, b in bodies:
        assert_err(post(path, tok, b), 422, "validation_failed")
    assert summary()["day"] == 0


@pytest.mark.parametrize("bad_day", [-1, "1", 1.5, True, None, [], {}])
def test_day_type_validation(bad_day):
    must(rel("libz", "1.0.0"), 201)
    must(adv("A1", "libz", [(None, None)]), 201)
    for path, tok, b in [
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": bad_day}),
        ("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": bad_day}),
        ("/advisories/A1/exploited", FEED, {"day": bad_day}),
        ("/deployments/d1/scans", SCAN, {"day": bad_day, "packages": []}),
        ("/deployments/d1/changes", OPS, {"day": bad_day, "criticality": 2}),
        ("/tokens", OPS, {"team_id": "t1", "token": "zz", "day": bad_day}),
        ("/plans", OPS, {"day": bad_day, "slots": 1}),
    ]:
        assert_err(post(path, tok, b), 422, "validation_failed")


def test_missing_day_and_fields():
    for path, tok, b in [
        ("/releases", FEED, {"package": "libz", "version": "1.1.0"}),
        ("/releases", FEED, {"package": "libz", "day": 0}),
        ("/releases", FEED, {"version": "1.1.0", "day": 0}),
        ("/deployments/d1/scans", SCAN, {"day": 0}),
        ("/deployments/d1/scans", SCAN, {"packages": []}),
        ("/plans", OPS, {"day": 0}),
        ("/plans", OPS, {"slots": 1}),
        ("/deployments/d1/changes", OPS, {"day": 0}),
        ("/deployments/d1/changes", OPS, {"criticality": 1}),
    ]:
        assert_err(post(path, tok, b), 422, "validation_failed")


def test_unknown_route_not_5xx():
    for method, path in [("GET", "/nope"), ("POST", "/nope"), ("DELETE", "/summary"), ("PUT", "/plans")]:
        r = call(method, path, OPS, key=AUTO if method != "GET" else None)
        assert 400 <= r.status < 500, r


# --------------------------------------------------------------- reset
def test_reset_replaces_everything():
    must(rel("libz", "1.0.0", day=5), 201)
    must(scan("d1", {"libz": "1.0.0"}, 6), 200)
    w = world(teams=[{"team_id": "x", "token": "xt"}],
              deployments=[{"deployment_id": "dx", "team_id": "x", "criticality": 4, "windows": [6]}])
    w["feed_token"], w["scanner_token"], w["ops_token"] = "F2", "S2", "O2"
    assert call("POST", "/_test/reset", body=w).status == 204
    assert_err(get("/summary", OPS), 401, "unauthenticated")
    assert_err(get("/deployments/d1", "O2"), 404, "not_found")
    assert get("/summary", "O2").json == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    d = get("/deployments/dx", "xt").json["deployment"]
    assert d == {"deployment_id": "dx", "team_id": "x", "criticality": 4, "windows": [6], "packages": [], "last_scan_day": None}
    # no releases survive: scanning an old release is unknown_release
    assert_err(post("/deployments/dx/scans", "S2", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}), 409, "unknown_release")
    # release of the same package/version works again (day reset too)
    assert post("/releases", "F2", {"package": "libz", "version": "1.0.0", "day": 0}, key=AUTO).status == 201


def _bad_resets():
    base = world()
    def m(f):
        w = world(); f(w); return w
    yield m(lambda w: w.pop("teams"))
    yield m(lambda w: w.pop("deployments"))
    yield m(lambda w: w.pop("feed_token"))
    yield m(lambda w: w.pop("scanner_token"))
    yield m(lambda w: w.pop("ops_token"))
    yield m(lambda w: w.update(extra=1))
    yield m(lambda w: w.update(feed_token=""))
    yield m(lambda w: w.update(ops_token=5))
    yield m(lambda w: w["teams"].append({"team_id": "t1", "token": "other"}))        # dup team id
    yield m(lambda w: w["teams"].append({"team_id": "t9", "token": T1}))            # dup team token
    yield m(lambda w: w["teams"].append({"team_id": "t9", "token": ""}))
    yield m(lambda w: w["teams"].append({"team_id": "", "token": "q"}))
    yield m(lambda w: w["teams"].append({"team_id": "t9", "token": "q", "x": 1}))
    yield m(lambda w: w["deployments"].append(dict(w["deployments"][0])))            # dup deployment id
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "nope", "criticality": 1, "windows": [0]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 0, "windows": [0]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 6, "windows": [0]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": True, "windows": [0]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": "3", "windows": [0]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": []}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": [7]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": [-1]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": [1, 1]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": ["1"]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": [True]}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": 3}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3}))
    yield m(lambda w: w["deployments"].append({"deployment_id": "dz", "team_id": "t1", "criticality": 3, "windows": [1], "x": 1}))
    yield m(lambda w: w.update(feed_token=T1))                                       # token shared across roles
    yield m(lambda w: w.update(scanner_token=OPS))


_BADS = list(_bad_resets())


@pytest.mark.parametrize("i", range(len(_BADS)))
def test_reset_invalid_changes_nothing(i):
    must(rel("libz", "1.0.0", day=2), 201)
    r = call("POST", "/_test/reset", body=_BADS[i])
    assert_err(r, 422, "validation_failed")
    # old state fully intact
    assert get("/summary", OPS).json["day"] == 2
    assert_err(post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 2}), 409, "already_released")


@pytest.mark.parametrize("raw", ["", "{", "[]", "null", "3"])
def test_reset_garbage(raw):
    assert_err(call("POST", "/_test/reset", raw=raw), 422, "validation_failed")
    assert get("/summary", OPS).status == 200


def test_reset_boundary_valid_values():
    w = world(deployments=[
        {"deployment_id": "A.b:c_d-E", "team_id": "t1", "criticality": 1, "windows": [6]},
        {"deployment_id": "x" * 64, "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    reset(w)
    assert get("/deployments/" + "x" * 64, OPS).status == 200
    assert get("/deployments/A.b:c_d-E", OPS).status == 200
    reset(world(teams=[{"team_id": "t1", "token": T1}], deployments=[]))
    assert exp_list() == []


def test_reset_resets_idempotency_and_tokens():
    key = "reset-key-1"
    b = {"package": "libz", "version": "1.0.0", "day": 0}
    assert post("/releases", FEED, b, key=key).status == 201
    must(rotate_team("t1", "tok-rot-1", 1), 200)
    reset()
    assert_err(post("/tokens", OPS, {"team_id": "t1", "token": T1, "day": 0}), 409, "token_taken")  # initial token is held
    assert post("/releases", FEED, b, key=key).status == 201     # executes again (not a replay of the old response)
    assert_err(post("/releases", FEED, b, key=new_key()), 409, "already_released")  # and the release exists now
    must(rotate_team("t1", "tok-rot-1", 1), 200)                # rotated-away history was cleared by the reset
