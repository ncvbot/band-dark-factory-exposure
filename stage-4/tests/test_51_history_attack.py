"""Stage 4 attack on the history design: random streams (late scans, amendments, withdrawals, since, acceptances, plans) are driven
into a managed instance and the reference model; every as_of x known view is compared live, after kill -9, after export -> reset -> import,
after import + kill -9; every keyed request replays with the answer it first got, also after a restart (same-day order included)."""
import json
import os
import random

import pytest

import conftest
from conftest import *
from test_50_s4_differential import gen

pytestmark = pytest.mark.persistence
SEEDS = int(os.environ.get("HISTORY_SEEDS4", "6"))
WHO = {"feed": FEED, "scanner": SCAN, "ops": OPS, ("team", "t1"): T1, ("team", "t2"): T2, ("team", "t3"): T3}


@pytest.fixture
def on(svc, monkeypatch):
    monkeypatch.setattr(conftest, "HOST", "127.0.0.1")
    monkeypatch.setattr(conftest, "PORT", conftest.TEST_PORT)
    return svc


def views(m):
    hi = m.highest
    out = []
    for a in sorted({0, hi, hi // 2, max(0, hi - 3)} | set(range(0, hi + 1, max(1, hi // 6)))):
        out.append(("/summary", {"as_of": str(a)}))
        out.append(("/exposures", {"as_of": str(a), "limit": "500"}))
        for d in ("d1", "d3"):
            out.append(("/deployments/" + d, {"as_of": str(a)}))
        for k in sorted({a, hi, (a + hi) // 2}):
            out.append(("/summary", {"as_of": str(a), "known": str(k)}))
            out.append(("/exposures", {"as_of": str(a), "known": str(k), "limit": "500"}))
    out.append(("/summary", {}))
    out.append(("/exposures", {"limit": "500"}))
    for aid in ("A0", "A1", "A2"):
        out.append(("/advisories/" + aid, {}))
    return out


def sweep(svc, m, tag):
    for path, q in views(m):
        r = svc.g(path, OPS, query=q or None)
        st, body = m.handle("GET", path, OPS, None, None, q)
        assert r.status == st, (tag, path, q, r.raw[:300], st)
        if st == 200:
            assert r.json == body, (tag, path, q, r.raw[:400], json.dumps(body)[:400])


def replay(svc, m, tag):
    n = 0
    for (ck, key), (fp, st, rb) in list(m.idem.items()):
        method, path, body = fp
        if method != "POST" or path.startswith("/_test"):
            continue
        r = svc.c("POST", path, WHO[ck], json.loads(body), key=key)
        assert r.status == st, (tag, path, body, r.raw[:300], st, rb)
        if st >= 400:
            assert r.json["error"]["code"] == rb["error"]["code"], (tag, path, body, r.raw[:300], rb)
        else:
            assert r.json == rb, (tag, path, body, r.raw[:300], rb)
        n += 1
    assert n


@pytest.mark.parametrize("seed", range(SEEDS))
def test_random_history_survives_restart_and_transfer(on, seed):
    svc = on
    tw, day = gen(1000 + seed)
    m = tw.m
    sweep(svc, m, "live")
    replay(svc, m, "live")
    svc.restart_hard()
    sweep(svc, m, "after kill -9")
    replay(svc, m, "after kill -9")
    ex = svc.c("GET", "/_test/export")
    assert ex.status == 200
    reset()
    assert svc.c("POST", "/_test/import", raw=ex.raw).status == 204
    sweep(svc, m, "after import")
    replay(svc, m, "after import")
    svc.restart_hard()
    sweep(svc, m, "import + kill -9")
    # the quarter continues identically after all that
    hi = m.highest
    for step in range(3):
        day2 = hi + 1 + step
        key = "cont-%d-%d" % (seed, step)
        b = {"package": "pa", "ecosystem": "wren", "version": "9.%d.0" % step, "day": day2}
        r = svc.c("POST", "/releases", FEED, b, key=key)
        st, mb = m.handle("POST", "/releases", FEED, key, b)
        assert r.status == st == 201 and r.json == mb
    sweep(svc, m, "continued")


@pytest.mark.parametrize("seed", range(max(1, SEEDS // 2)))
def test_same_day_order_survives_kill9(on, seed):
    svc = on
    r = random.Random(77 + seed)
    reset()
    must(rel("libz", "1.0.0", 0, eco="wren"), 201)
    must(rel("libz", "1.2.0", 0, eco="wren"), 201)
    order = []
    for i in range(6):
        v = r.choice(["1.0.0", "1.2.0"])
        order.append(v)
        must(scan("d3", [("wren", "libz", v)], 5), 200)             # same day: the last accepted wins
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], day=5, eco="wren"), 201)
    must(scan("d3", [("wren", "libz", "1.0.0")], 5), 200)
    live = svc.g("/exposures", OPS).json
    assert [e["deployment_id"] for e in live["exposures"]] == ["d3"] and live["exposures"][0]["opened_day"] == 5
    for _ in range(2):
        svc.restart_hard()
        assert svc.g("/exposures", OPS).json == live
        assert svc.g("/deployments/d3", OPS).json["deployment"]["packages"][0]["version"] == "1.0.0"
