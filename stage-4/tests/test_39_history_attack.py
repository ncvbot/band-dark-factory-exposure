"""Attack on the stage-3 history design (scan logs, checkpoints, day-end snapshots, compressed export):
random worlds on a managed instance, then EVERY past day (as_of 0..highest) of /summary, /exposures and every
deployment is compared with the reference model, before and after kill -9 + restart, after export -> reset -> import,
after import + kill -9; old keyed requests (scans included) replay byte-identically before and after a restart; imports
of stage-1 and stage-2 exports followed by new history and a restart keep every as_of read."""
import json
import os
import random

import pytest

import conftest
from conftest import *
import test_10_differential as td
from helpers_model import fresh_model
from test_22_import_stage1 import load as load1
from test_33_import_stage2 import load as load2

pytestmark = pytest.mark.persistence
SEEDS = int(os.environ.get("HISTORY_SEEDS", "6"))
OPS_BEFORE = int(os.environ.get("HISTORY_OPS", "220"))


@pytest.fixture
def on(svc, monkeypatch):
    """point the module-level helpers (call, reset, get...) at the managed instance"""
    monkeypatch.setattr(conftest, "HOST", "127.0.0.1")
    monkeypatch.setattr(conftest, "PORT", conftest.TEST_PORT)
    for m in (td,):
        pass
    return svc


TOKENS = {}


def raw_of(svc, who, method, path, body, key):
    tok = TOKENS.get(who, who)
    r = svc.c("POST", path, tok, body, key=key)
    return r.status, r.raw


def sweep(svc, model, tag):
    top = model.highest
    for d in range(0, top + 1):
        q = {"as_of": str(d)}
        s = svc.g("/summary", OPS, query=q)
        assert s.status == 200 and s.json == model.handle("GET", "/summary", OPS, None, None, q)[1], (tag, "summary", d, s.raw[:300])
        e = svc.g("/exposures", OPS, query={"as_of": str(d), "limit": "500"})
        want = model.handle("GET", "/exposures", OPS, None, None, {"as_of": str(d), "limit": "500"})[1]
        assert e.json == want, (tag, "exposures", d, e.raw[:300], json.dumps(want)[:300])
        for dep in td.DEPS:
            r = svc.g("/deployments/" + dep, OPS, query=q)
            assert r.json == model.handle("GET", "/deployments/" + dep, OPS, None, None, q)[1], (tag, "deployment", dep, d)
    assert svc.g("/summary", OPS, query={"as_of": str(top + 1)}).status == 422


class Replayer:
    def __init__(self):
        self.sent = []

    def record(self, who, method, path, body, key):
        self.sent.append((who, method, path, body, key))


@pytest.mark.parametrize("seed", range(SEEDS))
def test_random_world_history(on, seed):
    svc = on
    run = td.Run(1000 + seed)
    TOKENS.clear()
    TOKENS.update(run.tok)

    for i in range(OPS_BEFORE):
        run.step(i)
    model = run.m
    sweep(svc, model, "live")
    # every keyed POST that was answered 200/201 replays byte-identically, now and after a hard restart
    sent = [(w, m, p, b, k) for (w, m, p, b, k) in run.keys if m == "POST"]
    assert sent
    TOKENS.update(run.tok)
    before = {}
    for w, m, p, b, k in sent:
        before[(p, k)] = raw_of(svc, w, m, p, b, k)
        assert before[(p, k)][0] in (200, 201)
    svc.restart_hard()
    sweep(svc, model, "after kill -9")
    for w, m, p, b, k in sent:
        assert raw_of(svc, w, m, p, b, k) == before[(p, k)], ("replay differs after restart", p, k)
    # more history after the restart, then export -> reset -> import
    for i in range(OPS_BEFORE, OPS_BEFORE + 80):
        run.step(i)
    sweep(svc, model, "continued")
    TOKENS.update(run.tok)
    ex = svc.c("GET", "/_test/export")
    assert ex.status == 200
    assert svc.c("POST", "/_test/reset", body=world()).status == 204
    assert svc.c("POST", "/_test/import", raw=ex.raw).status == 204
    sweep(svc, model, "after import")
    svc.restart_hard()
    sweep(svc, model, "import then kill -9")
    for w, m, p, b, k in sent[:40]:
        assert raw_of(svc, w, m, p, b, k)[1] == before[(p, k)][1]
    # the exported document is stable across a restart too
    ex2 = svc.c("GET", "/_test/export")
    assert ex2.status == 200 and json.loads(ex2.raw) == json.loads(svc.c("GET", "/_test/export").raw)


def snapshot_reads(svc, lo, hi):
    out = {}
    for d in range(lo, hi + 1):
        q = {"as_of": str(d)}
        out[d] = (svc.g("/summary", OPS, query=q).raw, svc.g("/exposures", OPS, query={"as_of": str(d), "limit": "500"}).raw,
                  [svc.g("/deployments/" + dep, OPS, query=q).raw for dep in ("d1", "d2", "d3")])
    return out


@pytest.mark.parametrize("kind,tag", [("s1", "A"), ("s1", "B"), ("s2", "A"), ("s2", "B")])
def test_old_formats_then_new_history_survive_restart(on, kind, tag):
    svc = on
    if kind == "s1":
        raw, meta = load1(tag)
        feed, scan_tok, ops = "s1-feed-rot", "s1-scan", "s1-ops"
    else:
        raw, meta = load2(tag)
        feed, scan_tok, ops = "s2-feed", "s2-scan-rot", "s2-ops"
    assert svc.c("POST", "/_test/import", raw=raw).status == 204
    H = meta["state"]["summary"]["day"]
    # new history on top of the imported state: scans of different packages, a change, releases
    day = H
    posts = []
    for i in range(12):
        day += 1 + (i % 2)
        posts.append(("/releases", feed, {"package": "libhist", "version": "1.%d.0" % i, "day": day}))
        posts.append(("/deployments/d%d/scans" % (1 + i % 3), scan_tok,
                      {"day": day, "packages": [{"package": "libhist", "version": "1.%d.0" % i}]}))
        if i % 4 == 0:
            posts.append(("/deployments/d2/changes", ops, {"day": day, "criticality": 1 + i % 5}))
    sent = []
    for n, (p, tok, b) in enumerate(posts):
        r = svc.c("POST", p, tok, b, key="hist-%s-%s-%d" % (kind, tag, n))
        assert r.status in (200, 201), (p, b, r)
        sent.append((p, tok, b, "hist-%s-%s-%d" % (kind, tag, n), r.raw))
    top = day
    svc.g("/summary", ops, query={"as_of": str(top)})
    snap = {}
    for d in range(H, top + 1):
        q = {"as_of": str(d)}
        snap[d] = (svc.g("/summary", ops, query=q).raw, svc.g("/exposures", ops, query={"as_of": str(d), "limit": "500"}).raw,
                   [svc.g("/deployments/d%d" % i, ops, query=q).raw for i in (1, 2, 3)])
    svc.restart_hard()
    for d in range(H, top + 1):
        q = {"as_of": str(d)}
        got = (svc.g("/summary", ops, query=q).raw, svc.g("/exposures", ops, query={"as_of": str(d), "limit": "500"}).raw,
               [svc.g("/deployments/d%d" % i, ops, query=q).raw for i in (1, 2, 3)])
        assert got == snap[d], ("as_of read differs after restart", kind, tag, d)
    assert svc.g("/summary", ops, query={"as_of": str(H - 1)}).status == 422
    for p, tok, b, key, first in sent:                       # the scan answers replay byte for byte
        r = svc.c("POST", p, tok, b, key=key)
        assert r.raw == first, ("replay differs", p, key)
    # the imported scans' completed responses still repeat exactly
    for d in meta["done"]:
        if d["path"].endswith("/scans"):
            tok = {"s1-feed": "s1-feed-rot", "s2-scan": "s2-scan-rot", "s2-t1": "s2-t1-rot"}.get(d["token"], d["token"])
            r = svc.c("POST", d["path"], tok, d["body"], key=d["key"])
            assert (r.status, r.json) == (d["status"], d["response"])
