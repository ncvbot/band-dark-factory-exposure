"""Export / import (section 13)."""
import copy
import json
import pytest
from conftest import *


def export():
    r = call("GET", "/_test/export")
    assert r.status == 200, r
    assert r.json is not None
    return r


def do_import(doc, expect=204):
    r = call("POST", "/_test/import", raw=json.dumps(doc) if not isinstance(doc, (bytes, str)) else doc)
    assert r.status == expect, r
    return r


def snapshot_api():
    """Everything readable through the API, as one comparable structure."""
    out = {"summary": summary(), "exposures": exp_list(limit=500), "deployments": {}}
    for d in ("d1", "d10", "d2", "d3"):
        out["deployments"][d] = dep_get(d)
    out["advisories"] = {}
    for a in ("A1", "A2"):
        r = get("/advisories/" + a, OPS)
        out["advisories"][a] = r.json if r.status == 200 else r.status
    return out


def build_state():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"])
    rels("libx", ["2.0.0", "2.1.0"])
    must(scan("d1", {"libz": "1.0.0", "libx": "2.0.0"}, 1), 200)
    must(scan("d3", {"libz": "1.1.0"}, 1), 200)
    must(scan("d10", {"libx": "2.0.0"}, 2), 200)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=2), 201)
    must(adv("A2", "libx", [(None, "2.1.0")], sev=95, day=3), 201)
    must(exploit("A2", 4), 200)
    must(change("d1", 5, criticality=5, windows=[2, 5]), 200)
    assert plan(7, 5, key="plan-key-7").status == 201
    must(rotate_team("t1", "t1-rot", 8), 200)
    assert rotate_service("feed", "feed-rot", 9).status == 200
    return snapshot_api()


def test_export_import_roundtrip_same_state():
    snap = build_state()
    doc = export().json
    # wreck the state, then restore
    reset(world(teams=[{"team_id": "zz", "token": "zzt"}], deployments=[]))
    r = do_import(doc)
    assert r.raw == b""
    assert snapshot_api() == snap
    # tokens: rotated ones and history
    assert_err(get("/exposures", T1), 401, "unauthenticated")
    assert get("/exposures", "t1-rot").status == 200
    assert_err(rotate_team("t2", T1, 20), 409, "token_taken")
    assert_err(rotate_team("t2", "t1-rot", 20), 409, "token_taken")
    assert_err(rel("libq", "1.0.0", day=20, tok=FEED), 401, "unauthenticated")
    assert rel("libq", "1.0.0", day=20, tok="feed-rot").status == 201


def test_import_restores_day_plans_keys_and_ordering_state():
    build_state()
    doc = export().json
    reset()
    do_import(doc)
    assert summary()["day"] == 9
    assert_err(rel("libz", "9.9.9", day=8, tok="feed-rot"), 409, "stale_time")
    assert_err(plan(7, 5), 409, "stale_time")
    r = plan(7, 5, key="plan-key-7")             # replay after import returns the first response
    assert r.status == 201 and r.json["plan"]["day"] == 7
    assert_err(plan(7, 6, key="plan-key-7"), 409, "idempotency_key_reuse")
    assert_err(post("/releases", "feed-rot", {"package": "libz", "version": "1.0.0", "day": 9}, key=new_key()), 409, "already_released")
    assert_err(post("/advisories", "feed-rot", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 9}), 409, "already_exists")
    assert_err(exploit("A2", 9, tok="feed-rot"), 409, "already_exploited")


def test_import_keeps_exposure_dates():
    rels("libz", ["1.0.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 4), 200)
    must(scan("d3", {"libz": "1.0.0"}, 6), 200)
    must(rel("libx", "1.0.0", day=50), 201)
    before = exp_list()
    doc = export().json
    reset()
    do_import(doc)
    assert exp_list() == before
    assert [(e["opened_day"], e["fix_by"], e["overdue"]) for e in before] == [(4, 34, True), (6, 36, True)]


def test_import_replaces_all_state():
    snap = build_state()
    doc = export().json
    must(rel("libnew", "1.0.0", day=30, tok="feed-rot"), 201)
    must(rotate_team("t2", "t2-after", 31), 200)
    do_import(doc)
    assert summary()["day"] == 9
    assert_err(get("/exposures", "t2-after"), 401, "unauthenticated")
    assert get("/exposures", T2).status == 200
    assert_err(scan("d1", [("libnew", "1.0.0")], 10), 409, "unknown_release")
    assert snapshot_api() == snap


def test_export_is_pure_and_repeatable():
    build_state()
    snap = snapshot_api()
    d1 = export().json
    assert snapshot_api() == snap
    d2 = export().json
    assert d1 == d2


def test_export_import_export_equal():
    build_state()
    d1 = export().json
    do_import(d1)
    d2 = export().json
    assert d1 == d2


def test_import_of_pristine_and_empty_state():
    doc = export().json
    must(rel("libz", "1.0.0", day=3), 201)
    do_import(doc)
    assert summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert rel("libz", "1.0.0", day=0).status == 201


def test_import_then_behaves_like_exporter_scans_and_plans():
    build_state()
    doc = export().json
    # reference run on the live service
    a = plan(10, 5)
    s_a = (a.json, exp_list(), summary())
    do_import(doc)
    b = plan(10, 5)
    assert (b.status, b.json["plan"]["day"]) == (a.status, 10)
    assert (exp_list(), summary()) == (s_a[1], s_a[2])


# ---------------------------------------------------------------- foreign / tampered input
def snapshot_small():
    return snapshot_api()


@pytest.mark.parametrize("raw", ["", "{", "[]", "{}", "null", "3", '"x"', "[1,2,3]", '{"a":1}', "\x00\x01"])
def test_import_garbage_rejected_and_nothing_changes(raw):
    snap = build_state()
    r = call("POST", "/_test/import", raw=raw)
    assert_err(r, 422, "validation_failed")
    assert snapshot_api() == snap
    assert get("/exposures", "t1-rot").status == 200


def test_import_reset_shaped_document_rejected():
    snap = build_state()
    r = call("POST", "/_test/import", raw=json.dumps(world()))
    assert_err(r, 422, "validation_failed")
    assert snapshot_api() == snap


def test_import_top_level_tampering():
    snap = build_state()
    doc = export().json
    assert isinstance(doc, dict) and doc
    for k in list(doc):
        d = copy.deepcopy(doc)
        del d[k]
        r = call("POST", "/_test/import", raw=json.dumps(d))
        assert_err(r, 422, "validation_failed") if r.status != 204 else pytest.fail("import accepted a document without top-level key %r" % k)
        assert snapshot_api() == snap, k
    for k in list(doc):
        for bad in (None, {"x": [1]}, [[]]):
            if doc[k] == bad:
                continue
            d = copy.deepcopy(doc)
            d[k] = bad
            r = call("POST", "/_test/import", raw=json.dumps(d))
            assert r.status == 422, ("top-level %r replaced by %r accepted" % (k, bad), r)
            assert r.json and r.json["error"]["code"] == "validation_failed"
    assert snapshot_api() == snap


def _leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _leaves(v, path + (i,))
    else:
        yield path, o


def _set(o, path, val):
    for p in path[:-1]:
        o = o[p]
    o[path[-1]] = val


@pytest.mark.strict
def test_import_leaf_type_tampering():
    """Replacing any scalar inside the document by an object is not something the service
    produced; it must be rejected and change nothing."""
    snap = build_state()
    doc = export().json
    leaves = [p for p, _ in _leaves(doc)]
    assert leaves
    step = max(1, len(leaves) // 80)
    tested = 0
    for p in leaves[::step]:
        d = copy.deepcopy(doc)
        _set(d, p, {"__tampered__": [1, 2]})
        r = call("POST", "/_test/import", raw=json.dumps(d))
        assert r.status == 422, ("leaf %r replaced by object was accepted" % (p,), r)
        tested += 1
    assert tested >= 10
    assert snapshot_api() == snap


@pytest.mark.strict
def test_import_dangling_reference_rejected():
    """A plausible-looking document that is internally inconsistent: duplicate the whole
    document body in a list slot / append a junk element to every list."""
    snap = build_state()
    doc = export().json
    def lists(o, path=()):
        if isinstance(o, dict):
            for k, v in o.items():
                yield from lists(v, path + (k,))
        elif isinstance(o, list):
            yield path
            for i, v in enumerate(o):
                yield from lists(v, path + (i,))
    ps = list(lists(doc))
    assert ps
    for p in ps:
        d = copy.deepcopy(doc)
        tgt = d
        for k in p:
            tgt = tgt[k]
        tgt.append({"__junk__": True})
        r = call("POST", "/_test/import", raw=json.dumps(d))
        assert r.status == 422, ("junk appended to list at %r accepted" % (p,), r)
    assert snapshot_api() == snap


def test_import_truncated_document():
    snap = build_state()
    raw = call("GET", "/_test/export").raw
    for cut in (1, len(raw) // 2, len(raw) - 2):
        r = call("POST", "/_test/import", raw=raw[:cut])
        assert_err(r, 422, "validation_failed")
    assert snapshot_api() == snap


def test_import_extra_top_level_key_rejected():
    snap = build_state()
    doc = export().json
    doc["__foreign__"] = {"a": 1}
    r = call("POST", "/_test/import", raw=json.dumps(doc))
    assert_err(r, 422, "validation_failed")
    assert snapshot_api() == snap


def test_import_requires_no_auth_and_returns_204_empty():
    doc = export().json
    r = call("POST", "/_test/import", raw=json.dumps(doc))
    assert r.status == 204 and r.raw == b""
