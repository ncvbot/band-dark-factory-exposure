"""State survives a kill -9 of the process (section 2): every response sent stays true.

Needs EXPOSURE_START_CMD (the service is started on EXPOSURE_TEST_PORT by the test)."""
import concurrent.futures as cf
import json
import random
import threading
import time
import pytest
from conftest import *

pytestmark = pytest.mark.persistence


def test_start_is_fast_and_survives_hard_kill(svc):
    t = svc.restart_hard()
    assert t < 60
    assert svc.g("/health", None).status == 200


def test_reset_state_survives_kill(svc):
    svc.restart_hard()
    assert svc.g("/summary", OPS).json["day"] == 0
    assert svc.g("/deployments/d1", T1).status == 200
    assert svc.g("/deployments/d3", T1).status == 404
    assert svc.g("/summary", "nope").status == 401


def test_every_response_is_durable_kill_after_each_step(svc):
    """After EVERY mutating response, kill -9 and check the answer is still true."""
    steps = []

    def step(r, status):
        assert r.status == status, r
        svc.restart_hard()

    step(svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}, key="s1"), 201)
    step(svc.p("/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 1}, key="s2"), 201)
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}).json["error"]["code"] == "already_released"
    step(svc.p("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                    "severity": 75, "likelihood": 5, "day": 2}, key="s3"), 201)
    r = svc.g("/advisories/A1", OPS)
    assert r.status == 200 and r.json["advisory"]["published_day"] == 2
    step(svc.p("/deployments/d1/scans", SCAN, {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, key="s4"), 200)
    d = svc.g("/deployments/d1", T1).json["deployment"]
    assert d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}] and d["last_scan_day"] == 3
    e = svc.g("/exposures", T1).json["exposures"]
    assert len(e) == 1 and (e[0]["opened_day"], e[0]["fix_by"]) == (3, 33)
    step(svc.p("/advisories/A1/exploited", FEED, {"day": 4}, key="s5"), 200)
    assert svc.g("/exposures", T1).json["exposures"][0]["exploited"] is True
    assert svc.p("/advisories/A1/exploited", FEED, {"day": 4}).json["error"]["code"] == "already_exploited"
    step(svc.p("/deployments/d1/changes", OPS, {"day": 5, "criticality": 5, "windows": [6]}, key="s6"), 200)
    d = svc.g("/deployments/d1", OPS).json["deployment"]
    assert d["criticality"] == 5 and d["windows"] == [6]
    assert svc.g("/summary", OPS).json["risk"] == 5 * 75 * 10
    step(svc.p("/plans", OPS, {"day": 6, "slots": 3}, key="s7"), 201)
    assert svc.p("/plans", OPS, {"day": 6, "slots": 3}).json["error"]["code"] == "already_planned"
    p = svc.p("/plans", OPS, {"day": 6, "slots": 3}, key="s7")       # replay after restart
    assert p.status == 201 and p.json["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]
    step(svc.p("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 7}, key="s8"), 200)
    assert svc.g("/exposures", T1).status == 401
    assert svc.g("/exposures", "t1-new").status == 200
    r = svc.p("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 7}, key="s8")        # replay: still 200
    assert r.status == 200
    assert svc.p("/tokens", OPS, {"team_id": "t2", "token": T1, "day": 7}).json["error"]["code"] == "token_taken"
    # highest day survived all of it
    assert svc.g("/summary", OPS).json["day"] == 7
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 6}).json["error"]["code"] == "stale_time"
    # refusals recorded under a key replay after a kill too
    r1 = svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 7}, key="s9")
    assert r1.status == 409
    svc.restart_hard()
    r2 = svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 7}, key="s9")
    assert (r2.status, r2.json) == (r1.status, r1.json)
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 7}, key="s9").json["error"]["code"] == "idempotency_key_reuse"


def test_feed_scanner_token_rotation_survives(svc):
    r = None
    for sh in FEED_SHAPES:
        b = dict(sh); b.update({"token": "feed-n", "day": 1})
        r = svc.p("/tokens", OPS, b, key="rf")
        if r.status != 422:
            break
    assert r.status == 200, r
    svc.restart_hard()
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}).status == 401
    assert svc.p("/releases", "feed-n", {"package": "libz", "version": "1.0.0", "day": 1}).status == 201


def test_export_import_survive_kill(svc):
    for v in ("1.0.0", "1.1.0"):
        assert svc.p("/releases", FEED, {"package": "libz", "version": v, "day": 3}).status == 201
    assert svc.p("/tokens", OPS, {"team_id": "t2", "token": "t2-rot", "day": 4}).status == 200
    doc = svc.c("GET", "/_test/export")
    assert doc.status == 200
    assert svc.c("POST", "/_test/reset", body=world()).status == 204
    r = svc.c("POST", "/_test/import", raw=doc.raw)
    assert r.status == 204
    svc.restart_hard()
    assert svc.g("/summary", OPS).json["day"] == 4
    assert svc.g("/exposures", "t2-rot").status == 200
    assert svc.g("/exposures", T2).status == 401
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 4}).json["error"]["code"] == "already_released"


def test_reset_is_durable(svc):
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 9}).status == 201
    assert svc.c("POST", "/_test/reset", body=world()).status == 204
    svc.restart_hard()
    assert svc.g("/summary", OPS).json["day"] == 0
    assert svc.p("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}).status == 201


def test_kill_during_concurrent_writes_loses_no_acknowledged_write(svc):
    acked, lock = [], threading.Lock()
    stop = threading.Event()

    def worker(w):
        i = 0
        while not stop.is_set():
            i += 1
            v = "%d.%d.0" % (w, i)
            try:
                r = svc.p("/releases", FEED, {"package": "libz", "version": v, "day": 1}, key="w%d-%d" % (w, i))
            except Exception:
                return
            if r.status == 201:
                with lock:
                    acked.append(v)

    ths = [threading.Thread(target=worker, args=(w,)) for w in range(1, 16)]
    for t in ths:
        t.start()
    time.sleep(1.5)
    svc.kill9()
    stop.set()
    for t in ths:
        t.join()
    assert len(acked) > 20, len(acked)
    svc.start()
    missing = []
    for v in acked:
        r = svc.p("/releases", FEED, {"package": "libz", "version": v, "day": 1})
        if not (r.status == 409 and r.json["error"]["code"] == "already_released"):
            missing.append((v, r.status))
    assert not missing, missing[:5]


def test_kill_during_concurrent_scans_state_consistent(svc):
    for v in ("1.0.0", "1.2.0"):
        assert svc.p("/releases", FEED, {"package": "libz", "version": v, "day": 1}).status == 201
    assert svc.p("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 1, "day": 1}).status == 201
    stop = threading.Event()
    last = {}
    lock = threading.Lock()

    def worker(w):
        i = 0
        while not stop.is_set():
            i += 1
            v = "1.0.0" if (i + w) % 2 else "1.2.0"
            try:
                r = svc.p("/deployments/d1/scans", SCAN, {"day": 1 + (i // 20), "packages": [{"package": "libz", "version": v}]}, key="c%d-%d" % (w, i))
            except Exception:
                return

    ths = [threading.Thread(target=worker, args=(w,)) for w in range(8)]
    for t in ths:
        t.start()
    time.sleep(1.2)
    svc.kill9()
    stop.set()
    for t in ths:
        t.join()
    svc.start()
    d = svc.g("/deployments/d1", OPS).json["deployment"]
    e = svc.g("/exposures", OPS).json["exposures"]
    ver = d["packages"][0]["version"]
    assert (len(e) == 1) == (ver == "1.0.0")
    s = svc.g("/summary", OPS).json
    assert s["open_exposures"] == len(e) and s["day"] >= d["last_scan_day"]


def test_repeated_kill_cycles_random_ops(svc):
    rnd = random.Random(11)
    model_rel = set()
    day = 1
    for cycle in range(12):
        for j in range(rnd.randint(1, 5)):
            v = "%d.%d.0" % (cycle, j)
            r = svc.p("/releases", FEED, {"package": "libq", "version": v, "day": day}, key="cy-%d-%d" % (cycle, j))
            assert r.status == 201
            model_rel.add(v)
        day += 1
        svc.restart_hard()
        for v in model_rel:
            r = svc.p("/releases", FEED, {"package": "libq", "version": v, "day": day})
            assert r.status == 409 and r.json["error"]["code"] == "already_released", (cycle, v, r)
        assert svc.g("/summary", OPS).json["day"] == day - 1
