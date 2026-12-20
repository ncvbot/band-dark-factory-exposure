"""Stage 2: POST /_test/import also accepts an export of the FINAL stage-1 service.

Fixtures (fixtures/s1_export_{A,B}.json + s1_meta_*.json) were produced by fixtures/make_stage1_exports.py
with a copy of stage 1 at its final revision; B was produced after a kill -9 restart of that service."""
import copy
import json
import os
import pytest
from conftest import *

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
S1_FEED_OLD, S1_FEED_NEW = "s1-feed", "s1-feed-rot"
S1_OPS, S1_SCAN, S1_T2, S1_T1_NEW = "s1-ops", "s1-scan", "s1-t2", "s1-t1-rot"
TAGS = ["A", "B"]


def load(tag):
    raw = open(os.path.join(FIX, "s1_export_%s.json" % tag), "rb").read()
    meta = json.load(open(os.path.join(FIX, "s1_meta_%s.json" % tag)))
    return raw, meta


def imp(raw, expect=204, host=None, port=None):
    r = call("POST", "/_test/import", raw=raw, host=host, port=port)
    assert r.status == expect, r
    return r


def cur(tok):
    return S1_FEED_NEW if tok == S1_FEED_OLD else tok


def s2_state(state):
    """a stage-1 state snapshot as the stage-2 service must show it (ecosystem plain added)"""
    s = copy.deepcopy(state)
    for e in s["exposures"]["exposures"]:
        e["ecosystem"] = "plain"
        e["via"] = [e["package"]]                 # stage 3: nothing requires anything, every package is top-level
        e["accepted_until"] = None                # stage 4
    for d in s["deployments"].values():
        for p in d["deployment"]["packages"]:
            p["ecosystem"] = "plain"
    for a in s["advisories"].values():
        if "advisory" in a:
            a["advisory"]["ecosystem"] = "plain"
            a["advisory"].update(amended_day=None, withdrawn_day=None)       # stage 4
    return s


def read_state(tok=S1_OPS):
    s = {"summary": get("/summary", tok).json, "exposures": get("/exposures", tok, query={"limit": 500}).json,
         "deployments": {d: get("/deployments/" + d, tok).json for d in ("d1", "d2", "d3")}, "advisories": {}}
    for a in ("A1", "A2", "A3"):
        r = get("/advisories/" + a, tok)
        s["advisories"][a] = r.json if r.status == 200 else r.json
    return s


def norm(state):
    # advisories that do not exist read as a 404 error body in both
    return json.loads(json.dumps(state, sort_keys=True))


@pytest.mark.parametrize("tag", TAGS)
def test_import_stage1_export_restores_state(tag):
    raw, meta = load(tag)
    imp(raw)
    assert norm(read_state()) == norm(s2_state(meta["state"]))
    # every caller of the exporting service still acts: tokens as of the export
    assert get("/exposures", S1_T2).status == 200
    assert get("/exposures", S1_T1_NEW).status == 200
    assert_err(get("/exposures", "s1-t1"), 401, "unauthenticated")
    assert_err(post("/releases", S1_FEED_OLD, {"package": "libq", "version": "1.0.0", "day": 20}), 401, "unauthenticated")


@pytest.mark.parametrize("tag", TAGS)
def test_completed_responses_repeated_exactly(tag):
    raw, meta = load(tag)
    imp(raw)
    for d in meta["done"]:
        r = call("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert r.status == d["status"], (d["path"], d["body"], r, d["response"])
        assert r.json == d["response"], (d["path"], d["body"], r.json, d["response"])      # stage-1 shape, no ecosystem
    assert get("/summary", S1_OPS).json["day"] == meta["state"]["summary"]["day"]          # replays changed nothing
    assert norm(read_state()) == norm(s2_state(meta["state"]))


@pytest.mark.parametrize("tag", TAGS)
def test_key_reuse_and_stale_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    first = [d for d in meta["done"] if d["path"] == "/releases" and d["status"] == 201][0]
    b = dict(first["body"]); b["version"] = "7.7.7"
    assert_err(call("POST", "/releases", cur(first["token"]), b, key=first["key"]), 409, "idempotency_key_reuse")
    day = meta["state"]["summary"]["day"]
    assert_err(call("POST", "/releases", S1_FEED_NEW, {"package": "libq", "version": "1.0.0", "day": day - 1}, key=AUTO), 409, "stale_time")
    assert call("POST", "/releases", S1_FEED_NEW, {"package": "libq", "version": "1.0.0", "day": day}, key=AUTO).status == 201


@pytest.mark.parametrize("tag", TAGS)
def test_records_and_conflicts_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    day = meta["state"]["summary"]["day"]
    # imported releases are still released, as plain
    assert_err(call("POST", "/releases", S1_FEED_NEW, {"package": "libz", "version": "1.0.0", "day": day}, key=AUTO), 409, "already_released")
    r = call("POST", "/releases", S1_FEED_NEW, {"package": "libz", "version": "9.0.0", "day": day}, key=AUTO)
    assert r.status == 201 and r.json["release"]["ecosystem"] == "plain"
    assert_err(call("POST", "/advisories", S1_FEED_NEW, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                                       "severity": 1, "likelihood": 1, "day": day}, key=AUTO), 409, "already_exists")
    assert_err(call("POST", "/advisories/A2/exploited", S1_FEED_NEW, {"day": day}, key=AUTO), 409, "already_exploited")
    # a plan already asked for stays planned
    planned = sorted(int(d["body"]["day"]) for d in meta["done"] if d["path"] == "/plans")
    assert_err(call("POST", "/plans", S1_OPS, {"day": planned[-1], "slots": 1}, key=AUTO), 409, "already_planned" if planned[-1] == day else "stale_time")
    # the same package name in another ecosystem is a different package
    r = call("POST", "/releases", S1_FEED_NEW, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": day}, key=AUTO)
    assert r.status == 201
    assert_err(call("POST", "/deployments/d1/scans", S1_SCAN, {"day": day, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, key=AUTO), 409, "unknown_release")


@pytest.mark.parametrize("tag", TAGS)
def test_quarter_continues_with_valid_plans_and_new_features(tag):
    raw, meta = load(tag)
    imp(raw)
    st = meta["state"]
    day = st["summary"]["day"] + 1
    windows = {d: v["deployment"]["windows"] for d, v in st["deployments"].items()}
    running = {d: {p["package"]: p["version"] for p in v["deployment"]["packages"]} for d, v in st["deployments"].items()}
    released = {}
    for d in meta["done"]:
        if d["path"] == "/releases" and d["status"] == 201:
            released.setdefault(d["body"]["package"], set()).add(d["body"]["version"])
    def vt(v):
        return tuple(int(x) for x in v.split("."))
    for dd in range(day, day + 8):
        r = call("POST", "/plans", S1_OPS, {"day": dd, "slots": 4}, key=AUTO)
        assert r.status == 201, r
        for u in r.json["plan"]["upgrades"]:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"} and u["ecosystem"] == "plain"
            assert dd % 7 in windows[u["deployment_id"]]
            assert u["version"] in released[u["package"]] and vt(u["version"]) > vt(running[u["deployment_id"]][u["package"]])
        assert len(r.json["plan"]["upgrades"]) <= 4
    # new stage-2 features on top of the imported fleet
    day += 8
    assert call("POST", "/yanks", S1_FEED_NEW, {"package": "libz", "version": "1.3.0", "day": day}, key=AUTO).status == 200
    assert call("POST", "/freezes", S1_OPS, {"deployment_id": "d1", "from": day + 1, "until": day + 3, "day": day}, key=AUTO).status == 201
    assert call("POST", "/freezes", S1_T2, {"deployment_id": "d3", "from": day, "until": day, "day": day}, key=AUTO).status == 201
    assert_err(call("POST", "/freezes", S1_T2, {"deployment_id": "d1", "from": day, "until": day, "day": day}, key=AUTO), 404, "not_found")
    # exposures still evolve: a scan to a fixed version closes, opened_day semantics unchanged
    ex = get("/exposures", S1_OPS, query={"limit": 500}).json["exposures"]
    assert all(e["ecosystem"] == "plain" for e in ex)
    assert get("/exposures", S1_OPS, query={"ecosystem": "wren"}).json == {"exposures": [], "has_more": False}
    assert len(get("/exposures", S1_OPS, query={"ecosystem": "plain", "limit": 500}).json["exposures"]) == len(ex)


@pytest.mark.parametrize("tag", TAGS)
def test_import_replaces_existing_state(tag):
    raw, meta = load(tag)
    must(rel("libother", "1.0.0", day=50), 201)
    must(rotate_team("t1", "pre-import", 51), 200)
    imp(raw)
    assert_err(get("/exposures", "pre-import"), 401, "unauthenticated")
    assert get("/summary", S1_OPS).json["day"] == meta["state"]["summary"]["day"]


@pytest.mark.parametrize("tag", TAGS)
def test_export_of_imported_state_round_trips(tag):
    raw, meta = load(tag)
    imp(raw)
    ex = call("GET", "/_test/export")
    assert ex.status == 200
    before = norm(read_state())
    reset()
    imp(ex.raw)
    assert norm(read_state()) == before
    # the old stage-1 replay still answers exactly after a stage-2 export/import
    d = [x for x in meta["done"] if x["status"] == 201][0]
    r = call("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
    assert (r.status, r.json) == (d["status"], d["response"])


# ----------------------------------------------------------------- tampering
def leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, path + (i,))
    else:
        yield path


def setp(o, path, val):
    for p in path[:-1]:
        o = o[p]
    o[path[-1]] = val


@pytest.mark.parametrize("tag", TAGS)
def test_tampered_stage1_documents_rejected_and_change_nothing(tag):
    raw, meta = load(tag)
    imp(raw)
    snap = norm(read_state())
    doc = json.loads(raw)
    bads = ["", "{", "[]", "{}", "null", "3", json.dumps(meta["world"]), raw[: len(raw) // 2].decode("utf-8", "replace"), raw[:-3].decode()]
    for b in bads:
        r = call("POST", "/_test/import", raw=b)
        assert_err(r, 422, "validation_failed")
    for k in list(doc):
        d = copy.deepcopy(doc); del d[k]
        r = call("POST", "/_test/import", raw=json.dumps(d))
        assert r.status == 422, ("document without %r accepted" % k, r)
        for bad in (None, {"x": [1]}, [[]]):
            d = copy.deepcopy(doc); d[k] = bad
            if d[k] == doc[k]:
                continue
            r = call("POST", "/_test/import", raw=json.dumps(d))
            assert r.status == 422, ("top-level %r replaced accepted" % k, r)
    d = copy.deepcopy(doc); d["__foreign__"] = 1
    assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422
    assert norm(read_state()) == snap


@pytest.mark.strict
@pytest.mark.parametrize("tag", TAGS)
def test_tampered_stage1_leaves_and_lists_rejected(tag):
    raw, meta = load(tag)
    imp(raw)
    snap = norm(read_state())
    doc = json.loads(raw)
    ls = list(leaves(doc))
    step = max(1, len(ls) // 60)
    for p in ls[::step]:
        d = copy.deepcopy(doc); setp(d, p, {"__tampered__": [1]})
        assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422, ("leaf %r" % (p,))
    assert norm(read_state()) == snap


# ----------------------------------------------------------------- restart (kill -9)
@pytest.mark.persistence
@pytest.mark.parametrize("tag", TAGS)
def test_imported_stage1_state_survives_kill9(svc, tag):
    raw, meta = load(tag)
    r = svc.c("POST", "/_test/import", raw=raw)
    assert r.status == 204, r
    svc.restart_hard()
    for tok_state in (read_state_on(svc),):
        assert norm(tok_state) == norm(s2_state(meta["state"]))
    for d in meta["done"][:12]:
        r = svc.c("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert (r.status, r.json) == (d["status"], d["response"])
    # a new response after the import is durable too
    day = meta["state"]["summary"]["day"]
    r = svc.p("/releases", S1_FEED_NEW, {"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": day}, key="after-import")
    assert r.status == 201
    svc.restart_hard()
    r2 = svc.p("/releases", S1_FEED_NEW, {"ecosystem": "crane", "package": "libz", "version": "1.0-1", "day": day}, key="after-import")
    assert (r2.status, r2.json) == (201, r.json)
    assert svc.p("/releases", S1_FEED_NEW, {"ecosystem": "crane", "package": "libz", "version": "1.0-01", "day": day}, key="x2").json["error"]["code"] == "already_released"


def read_state_on(svc):
    s = {"summary": svc.g("/summary", S1_OPS).json, "exposures": svc.g("/exposures", S1_OPS, query={"limit": 500}).json,
         "deployments": {d: svc.g("/deployments/" + d, S1_OPS).json for d in ("d1", "d2", "d3")}, "advisories": {}}
    for a in ("A1", "A2", "A3"):
        s["advisories"][a] = svc.g("/advisories/" + a, S1_OPS).json
    return s
