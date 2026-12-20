"""Stage 4: POST /_test/import also accepts an export of the FINAL stage-3 service (214e33612cef).

Fixtures fixtures/s3_export_{A,B}.json + s3_meta_*.json come from fixtures/make_stage3_exports.py run against a copy of the stage-3 service
at its final revision; B was produced after a kill -9 restart of that service.  After such an import: advisories read amended_day/withdrawn_day
null, every exposure has accepted_until null, no acceptances, scans dated before the highest recorded day are 409 stale_time (no 14-day
window below it), as_of and known must be at least that day, completed responses are repeated exactly as the stage-3 service wrote them."""
import copy
import json
import os
import pytest
from conftest import *
from helpers4 import *

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
S3_FEED, S3_SCAN, S3_SCAN_NEW, S3_OPS, S3_T1_NEW, S3_T2 = "s3-feed", "s3-scan", "s3-scan-rot", "s3-ops", "s3-t1-rot", "s3-t2"
TAGS = ["A", "B"]


def load(tag):
    raw = open(os.path.join(FIX, "s3_export_%s.json" % tag), "rb").read()
    meta = json.load(open(os.path.join(FIX, "s3_meta_%s.json" % tag)))
    return raw, meta


def imp(raw, expect=204, **kw):
    r = call("POST", "/_test/import", raw=raw, **kw)
    assert r.status == expect, r
    return r


def cur(tok):
    return {S3_SCAN: S3_SCAN_NEW, "s3-t1": S3_T1_NEW}.get(tok, tok)


def s4(x):
    """a stage-3 reading as the stage-4 service must show it"""
    x = copy.deepcopy(x)
    if isinstance(x, dict):
        if "exposures" in x and isinstance(x["exposures"], list):
            for e in x["exposures"]:
                e["accepted_until"] = None
        if "exposures" in x and isinstance(x["exposures"], dict):
            for e in x["exposures"]["exposures"]:
                e["accepted_until"] = None
        for a in (x.get("advisories") or {}).values():
            if "advisory" in a:
                a["advisory"].update(amended_day=None, withdrawn_day=None)
    return x


def read_state(get_=None):
    g = get_ or (lambda p, tok, **kw: get(p, tok, **kw))
    s = {"summary": g("/summary", S3_OPS).json, "exposures": g("/exposures", S3_OPS, query={"limit": 500}).json,
         "deployments": {d: g("/deployments/" + d, S3_OPS).json for d in ("d1", "d2", "d3")}, "advisories": {}}
    for a in ("A1", "A2", "A3", "A4"):
        s["advisories"][a] = g("/advisories/" + a, S3_OPS).json
    return s


def norm(x):
    return json.loads(json.dumps(x, sort_keys=True))


def base_state(meta):
    st = {k: meta["state"][k] for k in ("summary", "exposures", "deployments", "advisories")}
    return norm(s4(st))


@pytest.mark.parametrize("tag", TAGS)
def test_import_stage3_export_restores_state(tag):
    raw, meta = load(tag)
    imp(raw)
    assert norm(read_state()) == base_state(meta)
    assert get("/exposures", S3_T1_NEW).status == 200
    assert_err(get("/exposures", "s3-t1"), 401, "unauthenticated")
    assert_err(scan("d1", [], 99, tok=S3_SCAN), 401, "unauthenticated")
    for a in ("A1", "A2", "A3"):
        adv_ = get("/advisories/" + a, S3_OPS).json["advisory"]
        assert adv_["amended_day"] is None and adv_["withdrawn_day"] is None
    assert all(e["accepted_until"] is None for e in get("/exposures", S3_OPS, query={"limit": 500}).json["exposures"])


@pytest.mark.parametrize("tag", TAGS)
def test_completed_responses_repeated_exactly(tag):
    raw, meta = load(tag)
    imp(raw)
    for d in meta["done"]:
        r = call("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert r.status == d["status"], (d["path"], d["body"], r, d["response"])
        assert r.json == d["response"], (d["path"], d["body"], r.json, d["response"])      # stage-3 shape, byte for byte
    assert norm(read_state()) == base_state(meta)


@pytest.mark.parametrize("tag", TAGS)
def test_key_reuse_stale_and_conflicts_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    first = [d for d in meta["done"] if d["path"] == "/releases" and d["status"] == 201][0]
    b = dict(first["body"]); b["version"] = "7.7.7"
    assert_err(call("POST", "/releases", S3_FEED, b, key=first["key"]), 409, "idempotency_key_reuse")
    day = meta["state"]["summary"]["day"]
    assert_err(call("POST", "/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": day - 1}, key=AUTO), 409, "stale_time")
    assert_err(call("POST", "/releases", S3_FEED, {"ecosystem": "heron", "package": "libh", "version": "1.0.0", "day": day}, key=AUTO), 409, "already_released")
    assert_err(call("POST", "/yanks", S3_FEED, {"ecosystem": "heron", "package": "libh", "version": "2.0", "day": day}, key=AUTO), 409, "already_yanked")


@pytest.mark.parametrize("tag", TAGS)
def test_late_scan_rule_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    assert H >= 9
    for d in (0, 1, H - 1):
        assert_err(call("POST", "/deployments/d1/scans", S3_SCAN_NEW, {"day": d, "packages": []}, key=AUTO), 409, "stale_time")
    r = call("POST", "/deployments/d1/scans", S3_SCAN_NEW, {"day": H, "packages": []}, key=AUTO)
    assert r.status == 200
    assert norm(read_state())["summary"]["day"] == H
    # the highest day moves up: the 14-day window now applies above the imported floor, never below it
    must(call("POST", "/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": H + 30}, key=AUTO), 201)
    assert_err(call("POST", "/deployments/d1/scans", S3_SCAN_NEW, {"day": H + 15, "packages": []}, key=AUTO), 409, "stale_time")
    assert call("POST", "/deployments/d1/scans", S3_SCAN_NEW, {"day": H + 16, "packages": []}, key=AUTO).status == 200


@pytest.mark.parametrize("tag", TAGS)
def test_history_kept_and_known_lower_bound_after_import(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    # the stage-3 document holds the history: every past day reads as the stage-3 service showed it
    for d, want in meta["state"]["as_of"].items():
        d = int(d)
        w = norm(s4(want))
        assert norm(get("/summary", S3_OPS, query={"as_of": d}).json) == w["summary"], d
        assert norm(get("/exposures", S3_OPS, query={"as_of": d, "limit": 500}).json) == w["exposures"], d
        assert norm(get("/deployments/d1", S3_OPS, query={"as_of": d}).json) == w["d1"], d
        if d <= H:
            assert norm(get("/summary", S3_OPS, query={"as_of": d, "known": H}).json) == w["summary"], d
            assert norm(get("/exposures", S3_OPS, query={"as_of": d, "known": H, "limit": 500}).json) == w["exposures"], d
    # known must be at least the highest recorded day
    for bad in (0, 1, H - 1):
        for path in ("/summary", "/exposures"):
            assert_err(get(path, S3_OPS, query={"as_of": 0, "known": bad}), 422, "validation_failed")
            assert_err(get(path, S3_OPS, query={"as_of": bad, "known": bad}), 422, "validation_failed")
    for path in ("/summary", "/exposures"):
        assert get(path, S3_OPS, query={"as_of": H, "known": H}).status == 200
        assert_err(get(path, S3_OPS, query={"as_of": H, "known": H + 1}), 422, "validation_failed")
        assert_err(get(path, S3_OPS, query={"known": H}), 422, "validation_failed")
    assert_err(get("/summary", S3_OPS, query={"as_of": H + 1}), 422, "validation_failed")


@pytest.mark.parametrize("tag", TAGS)
def test_new_features_work_on_imported_state(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    ex = get("/exposures", S3_OPS, query={"limit": 500}).json["exposures"]
    assert ex
    e0 = ex[0]
    d, a = e0["deployment_id"], e0["advisory_id"]
    r = call("POST", "/acceptances", S3_OPS, {"deployment_id": d, "advisory_id": a, "until": H + 10, "day": H}, key=AUTO)
    assert r.status == 201 and r.json == {"acceptance": {"deployment_id": d, "advisory_id": a, "from": H, "until": H + 10}}
    e1 = [e for e in get("/exposures", S3_OPS, query={"limit": 500}).json["exposures"] if (e["deployment_id"], e["advisory_id"]) == (d, a)][0]
    assert e1["accepted_until"] == H + 10 and e1["overdue"] is False
    assert get("/exposures", S3_OPS, query={"as_of": H, "known": H, "limit": 500}).json["exposures"][0]["accepted_until"] == H + 10
    adv0 = get("/advisories/" + a, S3_OPS).json["advisory"]
    r = call("POST", "/advisories/%s/amendments" % a, S3_FEED, {"day": H + 1, "severity": 99}, key=AUTO)
    assert r.status == 200 and r.json["advisory"]["severity"] == 99 and r.json["advisory"]["amended_day"] == H + 1
    assert r.json["advisory"]["published_day"] == adv0["published_day"] and r.json["advisory"]["exploited_day"] == adv0["exploited_day"]
    r = call("POST", "/advisories/%s/withdrawal" % a, S3_FEED, {"day": H + 2}, key=AUTO)
    assert r.status == 200 and r.json["advisory"]["withdrawn_day"] == H + 2
    assert_err(call("POST", "/advisories/%s/amendments" % a, S3_FEED, {"day": H + 2, "severity": 5}, key=AUTO), 409, "withdrawn")
    assert not [e for e in get("/exposures", S3_OPS, query={"limit": 500}).json["exposures"] if e["advisory_id"] == a]
    assert [e for e in get("/exposures", S3_OPS, query={"as_of": H + 1, "limit": 500}).json["exposures"] if e["advisory_id"] == a]
    # a flag found late on another advisory
    others = [x for x in ("A1", "A2", "A3") if x != a and get("/advisories/" + x, S3_OPS).json["advisory"]["exploited_day"] is None]
    for x in others[:1]:
        pub = get("/advisories/" + x, S3_OPS).json["advisory"]["published_day"]
        assert_err(call("POST", "/advisories/%s/exploited" % x, S3_FEED, {"day": H + 3, "since": pub - 1}, key=AUTO), 409, "before_publication")
        assert call("POST", "/advisories/%s/exploited" % x, S3_FEED, {"day": H + 3, "since": pub}, key=AUTO).json["advisory"]["exploited_day"] == pub


@pytest.mark.parametrize("tag", TAGS)
def test_quarter_continues_and_plans_are_valid(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    for dd in range(H, H + 8):
        r = call("POST", "/plans", S3_OPS, {"day": dd, "slots": 4}, key=AUTO)
        if r.status == 409:
            continue
        assert r.status == 201, r
        for u in r.json["plan"]["upgrades"]:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"}


@pytest.mark.parametrize("tag", TAGS)
def test_export_of_imported_state_round_trips_with_history(tag):
    raw, meta = load(tag)
    imp(raw)
    H = meta["state"]["summary"]["day"]
    call("POST", "/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": H + 2}, key="rt-1")
    call("POST", "/deployments/d1/scans", S3_SCAN_NEW, {"day": H + 3, "packages": []}, key="rt-2")
    call("POST", "/deployments/d2/scans", S3_SCAN_NEW, {"day": H + 1, "packages": []}, key="rt-3")           # a late scan
    call("POST", "/advisories/A1/amendments", S3_FEED, {"day": H + 3, "severity": 91}, key="rt-4")
    before = norm(read_state())
    views = {}
    for a_ in range(H, H + 4):
        for k_ in range(a_, H + 4):
            views[(a_, k_)] = (get("/summary", S3_OPS, query={"as_of": a_, "known": k_}).json, exposures(S3_OPS, as_of=a_, known=k_, limit=500))
    ex = call("GET", "/_test/export")
    assert ex.status == 200
    reset()
    imp(ex.raw)
    assert norm(read_state()) == before
    for (a_, k_), v in views.items():
        assert (get("/summary", S3_OPS, query={"as_of": a_, "known": k_}).json, exposures(S3_OPS, as_of=a_, known=k_, limit=500)) == v
    assert get("/summary", S3_OPS, query={"as_of": H - 1}).status == 200
    assert_err(get("/summary", S3_OPS, query={"as_of": H - 1, "known": H - 1}), 422, "validation_failed")
    r = call("POST", "/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": H + 2}, key="rt-1")
    assert r.status == 201
    assert call("POST", "/advisories/A1/amendments", S3_FEED, {"day": H + 3, "severity": 91}, key="rt-4").status == 200


@pytest.mark.parametrize("tag", TAGS)
def test_tampered_stage3_documents_rejected(tag):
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


@pytest.mark.persistence
@pytest.mark.parametrize("tag", TAGS)
def test_imported_stage3_state_survives_kill9(svc, tag):
    raw, meta = load(tag)
    assert svc.c("POST", "/_test/import", raw=raw).status == 204
    H = meta["state"]["summary"]["day"]
    svc.restart_hard()
    g = lambda p, tok, **kw: svc.g(p, tok, **kw)
    assert norm(read_state(g)) == base_state(meta)
    for d in meta["done"][:15]:
        r = svc.c("POST", d["path"], cur(d["token"]), d["body"], key=d["key"])
        assert (r.status, r.json) == (d["status"], d["response"])
    assert svc.g("/summary", S3_OPS, query={"as_of": H - 1}).status == 200
    assert svc.g("/summary", S3_OPS, query={"as_of": H, "known": H - 1}).status == 422
    assert svc.g("/summary", S3_OPS, query={"as_of": H, "known": H}).status == 200
    assert svc.p("/deployments/d1/scans", S3_SCAN_NEW, {"day": H - 1, "packages": []}, key="late-after-import").status == 409
    r = svc.p("/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": H + 1}, key="after")
    assert r.status == 201
    r2 = svc.p("/deployments/d2/scans", S3_SCAN_NEW, {"day": H, "packages": []}, key="late-ok")
    assert r2.status == 200
    svc.restart_hard()
    assert svc.p("/releases", S3_FEED, {"package": "libq", "version": "1.0.0", "day": H + 1}, key="after").json == r.json
    assert svc.p("/deployments/d2/scans", S3_SCAN_NEW, {"day": H, "packages": []}, key="late-ok").json == r2.json
    assert svc.p("/deployments/d1/scans", S3_SCAN_NEW, {"day": H - 1, "packages": []}, key="late-after-import").status == 409
    assert svc.g("/summary", S3_OPS, query={"as_of": H - 1}).status == 200
