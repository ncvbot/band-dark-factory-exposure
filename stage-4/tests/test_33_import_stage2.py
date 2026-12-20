"""Stage 3: POST /_test/import also accepts an export of the FINAL stage-2 service.

Fixtures fixtures/s2_export_{A,B}.json + s2_meta_*.json come from fixtures/make_stage2_exports.py run against a copy
of stage 2 at its final revision (1b8cd1b3); B was produced after a kill -9 restart of that service."""
import copy
import json
import os
import pytest
from conftest import *
from test_31_dependency_plans import req

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
S2_FEED, S2_SCAN, S2_SCAN_NEW, S2_OPS, S2_T1_NEW, S2_T2 = "s2-feed", "s2-scan", "s2-scan-rot", "s2-ops", "s2-t1-rot", "s2-t2"
TAGS = ["A", "B"]


def load(tag):
    raw = open(os.path.join(FIX, "s2_export_%s.json" % tag), "rb").read()
    meta = json.load(open(os.path.join(FIX, "s2_meta_%s.json" % tag)))
    return raw, meta


def imp(raw, expect=204, **kw):
    r = call("POST", "/_test/import", raw=raw, **kw)
    assert r.status == expect, r
    return r


def cur(tok):
    return {S2_SCAN: S2_SCAN_NEW, "s2-t1": S2_T1_NEW}.get(tok, tok)


def s3_state(state):
    """a stage-2 state snapshot as the stage-3 service must show it: every exposure gets `via` (nothing requires anything,
    so every package is top-level: via = [package])"""
    s = copy.deepcopy(state)
    for e in s["exposures"]["exposures"]:
        e["via"] = [e["package"]]
        e["accepted_until"] = None                                                         # stage 4
    for a in s["advisories"].values():
        if "advisory" in a:
            a["advisory"].update(amended_day=None, withdrawn_day=None)
    return s


def read_state(get_=None):
    g = get_ or (lambda p, tok, **kw: get(p, tok, **kw))
    s = {"summary": g("/summary", S2_OPS).json, "exposures": g("/exposures", S2_OPS, query={"limit": 500}).json,
         "deployments": {d: g("/deployments/" + d, S2_OPS).json for d in ("d1", "d2", "d3")}, "advisories": {}}
    for a in ("A1", "A2", "A3", "A4"):
        s["advisories"][a] = g("/advisories/" + a, S2_OPS).json
    return s


def norm(x):
    return json.loads(json.dumps(x, sort_keys=True))


@pytest.mark.parametrize("tag", TAGS)
def test_import_stage2_export_restores_state(tag):
    raw, meta = load(tag)
    imp(raw)
    assert norm(read_state()) == norm(s3_state(meta["state"]))
    assert get("/exposures", S2_T1_NEW).status == 200
    assert_err(get("/exposures", "s2-t1"), 401, "unauthenticated")
    assert_err(scan("d1", [], 99, tok=S2_SCAN), 401, "unauthenticated")                      # the scanner token was rotated


@pytest.mark.parametrize("tag", TAGS)
def test_completed_responses_repeated_exactly(tag):
    raw, meta = load(tag)
    imp(raw)
    for d in meta["done"]:
        r = call("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert r.status == d["status"], (d["path"], d["body"], r, d["response"])
        assert r.json == d["response"], (d["path"], d["body"], r.json, d["response"])      # stage-2 shape: no `requires`
    assert norm(read_state()) == norm(s3_state(meta["state"]))


@pytest.mark.parametrize("tag", TAGS)
def test_key_reuse_stale_and_conflicts_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    first = [d for d in meta["done"] if d["path"] == "/releases" and d["status"] == 201][0]
    b = dict(first["body"]); b["version"] = "7.7.7"
    assert_err(call("POST", "/releases", S2_FEED, b, key=first["key"]), 409, "idempotency_key_reuse")
    day = meta["state"]["summary"]["day"]
    assert_err(call("POST", "/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": day - 1}, key=AUTO), 409, "stale_time")
    assert_err(call("POST", "/releases", S2_FEED, {"ecosystem": "heron", "package": "libh", "version": "1.0.0", "day": day}, key=AUTO), 409, "already_released")
    assert_err(call("POST", "/releases", S2_FEED, {"ecosystem": "crane", "package": "libc", "version": "1.0-01", "day": day}, key=AUTO), 409, "already_released")
    r = call("POST", "/releases", S2_FEED, {"ecosystem": "wren", "package": "libq", "version": "1.0.0", "day": day,
                                           "requires": [req("libw", "1.0.0", None)]}, key=AUTO)
    assert r.status == 201 and r.json["release"]["requires"] == [req("libw", "1.0.0", None)]
    assert_err(call("POST", "/yanks", S2_FEED, {"ecosystem": "heron", "package": "libh", "version": "2.0", "day": day}, key=AUTO), 409, "already_yanked")


@pytest.mark.parametrize("tag", TAGS)
def test_imported_releases_require_nothing_and_exposures_show_via(tag):
    raw, meta = load(tag)
    imp(raw)
    ex = get("/exposures", S2_OPS, query={"limit": 500}).json["exposures"]
    assert ex and all(e["via"] == [e["package"]] for e in ex)
    day = meta["state"]["summary"]["day"]
    # a new client that requires an imported library: via follows from now on
    must_ = lambda r, s: (r.status == s) or pytest.fail(str(r))
    must_(call("POST", "/releases", S2_FEED, {"ecosystem": "heron", "package": "app", "version": "1.0", "day": day,
                                              "requires": [{"package": "libh", "range": {"introduced": None, "fixed": None}}]}, key=AUTO), 201)
    deps = {p["package"]: p["version"] for p in get("/deployments/d1", S2_OPS).json["deployment"]["packages"] if p["ecosystem"] == "heron"}
    pk = [{"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"]} for p in get("/deployments/d1", S2_OPS).json["deployment"]["packages"]]
    pk.append({"ecosystem": "heron", "package": "app", "version": "1.0"})
    must_(call("POST", "/deployments/d1/scans", S2_SCAN_NEW, {"day": day, "packages": pk}, key=AUTO), 200)
    mine = [e for e in get("/exposures", S2_OPS, query={"deployment_id": "d1", "limit": 500}).json["exposures"] if e["package"] == "libh"]
    assert all(e["via"] == ["app"] for e in mine), mine


@pytest.mark.parametrize("tag", TAGS)
def test_as_of_lower_bound_after_stage2_import(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    assert H > 0
    for bad in (0, 1, H - 1):
        assert_err(get("/summary", S2_OPS, query={"as_of": bad}), 422, "validation_failed")
        assert_err(get("/exposures", S2_OPS, query={"as_of": bad}), 422, "validation_failed")
        assert_err(get("/deployments/d1", S2_OPS, query={"as_of": bad}), 422, "validation_failed")
    s = get("/summary", S2_OPS, query={"as_of": H})
    assert s.status == 200 and s.json == meta["state"]["summary"]
    assert exposures(S2_OPS, as_of=H, limit=500)["exposures"] == s3_state(meta["state"])["exposures"]["exposures"]
    assert_err(get("/summary", S2_OPS, query={"as_of": H + 1}), 422, "validation_failed")       # above the highest accepted day
    # new history after the import is readable, the pre-import days still are not
    r = call("POST", "/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": H + 3}, key=AUTO)
    assert r.status == 201
    assert get("/summary", S2_OPS, query={"as_of": H + 1}).json["day"] == H + 1
    assert get("/summary", S2_OPS, query={"as_of": H + 3}).status == 200
    assert_err(get("/summary", S2_OPS, query={"as_of": H - 1}), 422, "validation_failed")
    call("POST", "/deployments/d3/changes", S2_OPS, {"day": H + 4, "criticality": 1}, key=AUTO)
    assert get("/deployments/d3", S2_OPS, query={"as_of": H + 3}).json["deployment"]["criticality"] != 1
    assert get("/deployments/d3", S2_OPS, query={"as_of": H + 4}).json["deployment"]["criticality"] == 1


@pytest.mark.parametrize("tag", TAGS)
def test_quarter_continues_dependency_aware(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    for dd in range(H, H + 8):
        r = call("POST", "/plans", S2_OPS, {"day": dd, "slots": 4}, key=AUTO)
        if r.status == 409:
            continue                                            # a day the exporting service already planned
        assert r.status == 201, r
        for u in r.json["plan"]["upgrades"]:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"}


@pytest.mark.parametrize("tag", TAGS)
def test_export_of_imported_state_round_trips_with_history(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    call("POST", "/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": H + 2}, key="rt-1")
    call("POST", "/deployments/d1/scans", S2_SCAN_NEW, {"day": H + 3, "packages": []}, key="rt-2")
    before = norm(read_state())
    past = {d: (get("/summary", S2_OPS, query={"as_of": d}).json, exposures(S2_OPS, as_of=d, limit=500)) for d in range(H, H + 4)}
    ex = call("GET", "/_test/export")
    assert ex.status == 200
    reset()
    imp(ex.raw)
    assert norm(read_state()) == before
    for d in range(H, H + 4):
        assert (get("/summary", S2_OPS, query={"as_of": d}).json, exposures(S2_OPS, as_of=d, limit=500)) == past[d]
    assert_err(get("/summary", S2_OPS, query={"as_of": H - 1}), 422, "validation_failed")
    r = call("POST", "/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": H + 2}, key="rt-1")      # replay of a post-import response
    assert r.status == 201


@pytest.mark.parametrize("tag", TAGS)
def test_tampered_stage2_documents_rejected(tag):
    raw, meta = load(tag)
    imp(raw)
    snap = norm(read_state())
    doc = json.loads(raw)
    for b in ["", "{", "[]", "{}", "null", "3", json.dumps(meta["world"]), raw[: len(raw) // 2].decode("utf-8", "replace"), raw[:-3].decode()]:
        assert_err(call("POST", "/_test/import", raw=b), 422, "validation_failed")
    for k in list(doc):
        d = copy.deepcopy(doc); del d[k]
        assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422, ("without", k)
        for bad in (None, {"x": [1]}, [[]]):
            d = copy.deepcopy(doc); d[k] = bad
            if d[k] == doc[k]:
                continue
            assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422, ("replaced", k)
    d = copy.deepcopy(doc); d["__foreign__"] = 1
    assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422
    assert norm(read_state()) == snap


def _leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _leaves(v, path + (i,))
    else:
        yield path


@pytest.mark.strict
@pytest.mark.parametrize("tag", TAGS)
def test_tampered_leaves_rejected(tag):
    raw, meta = load(tag)
    imp(raw)
    snap = norm(read_state())
    doc = json.loads(raw)
    ls = list(_leaves(doc))
    for p in ls[:: max(1, len(ls) // 60)]:
        d = copy.deepcopy(doc)
        o = d
        for k in p[:-1]:
            o = o[k]
        o[p[-1]] = {"__tampered__": [1]}
        assert call("POST", "/_test/import", raw=json.dumps(d)).status == 422, p
    assert norm(read_state()) == snap


def test_stage1_import_still_works_in_stage3():
    raw = open(os.path.join(FIX, "s1_export_B.json"), "rb").read()
    meta = json.load(open(os.path.join(FIX, "s1_meta_B.json")))
    assert call("POST", "/_test/import", raw=raw).status == 204
    d = meta["done"][0]
    tok = "s1-feed-rot" if d["token"] == "s1-feed" else d["token"]
    r = call("POST", d["path"], tok, d["body"], key=d["key"])
    assert (r.status, r.json) == (d["status"], d["response"])
    H = meta["state"]["summary"]["day"]
    assert_err(get("/summary", "s1-ops", query={"as_of": H - 1}), 422, "validation_failed")
    assert get("/summary", "s1-ops", query={"as_of": H}).status == 200


@pytest.mark.persistence
@pytest.mark.parametrize("tag", TAGS)
def test_imported_stage2_state_survives_kill9(svc, tag):
    raw, meta = load(tag)
    assert svc.c("POST", "/_test/import", raw=raw).status == 204
    H = meta["state"]["summary"]["day"]
    svc.restart_hard()
    g = lambda p, tok, **kw: svc.g(p, tok, **kw)
    assert norm(read_state(g)) == norm(s3_state(meta["state"]))
    for d in meta["done"][:15]:
        r = svc.c("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert (r.status, r.json) == (d["status"], d["response"])
    assert svc.g("/summary", S2_OPS, query={"as_of": H - 1}).status == 422
    assert svc.g("/summary", S2_OPS, query={"as_of": H}).status == 200
    r = svc.p("/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": H + 1}, key="after")
    assert r.status == 201
    svc.restart_hard()
    assert svc.p("/releases", S2_FEED, {"package": "libq", "version": "1.0.0", "day": H + 1}, key="after").json == r.json
    assert svc.g("/summary", S2_OPS, query={"as_of": H}).status == 200
    assert svc.g("/summary", S2_OPS, query={"as_of": H - 1}).status == 422
