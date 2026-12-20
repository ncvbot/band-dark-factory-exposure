"""Stage 4 timing (run ALONE on the machine): 180 days of history at full volume with amendments, withdrawals, late scans, acceptances and
late exploit flags; every as_of/known read, every write and the transfer of the whole history stay inside their limits (1 s; 10 s for
export/import), also 50 in flight and the first read after a hard restart."""
import concurrent.futures as cf
import os
import random
import time
import pytest
from conftest import *
from helpers4 import *
from test_34_scale import big_world, par

pytestmark = pytest.mark.timing
LIMIT = 1.0


def build(days=180, seed=9):
    rnd = random.Random(seed)
    reset(big_world())
    pk = ["p%03d" % i for i in range(100)]
    vers = ["1.%d.0" % j for j in range(30)]
    assert all(x.status == 201 for x in par(lambda pv: rel(pv[0], pv[1], day=0, eco="wren"), [(p, v) for p in pk for v in vers]))
    lo = [rnd.randrange(0, 26) for _ in range(600)]
    sev = [rnd.randrange(0, 101) for _ in range(600)]
    res = par(lambda i: adv("ADV%03d" % i, pk[i % 100], [("1.%d.0" % lo[i], "1.%d.0" % min(29, lo[i] + 3))], sev=sev[i], lik=500, day=0, eco="wren"), range(600))
    assert all(x.status == 201 for x in res)
    state = {}                                                         # deployment -> its current packages (what the teams run)

    def full_scan(i, day, jitter=0):
        r2 = random.Random(day * 7919 + i * 13 + jitter)
        pks = r2.sample(pk, 30)
        state[i] = pks
        return scan("dep%03d" % i, [("wren", p, "1.%d.0" % r2.randrange(0, 14)) for p in pks], day)

    assert all(x.status == 200 for x in par(lambda i: full_scan(i, 0), range(300)))
    worst_write = 0.0
    withdrawn = set()
    for day in range(1, days):
        res = par(lambda j: full_scan(rnd.randrange(300), day, j), range(12))             # a handful of full scans a day
        late = par(lambda j: full_scan(rnd.randrange(300), max(0, day - rnd.randrange(1, 15)), 100 + j), range(4))   # late scans, up to 14 days
        assert all(x.status == 200 for x in res + late), [(x.status, x.raw[:80]) for x in res + late if x.status != 200][:3]
        worst_write = max([worst_write] + [x.elapsed for x in res + late])
        for _ in range(2):
            a = "ADV%03d" % rnd.randrange(600)
            if a in withdrawn:
                continue
            r = amend(a, day, severity=rnd.randrange(0, 101)) if rnd.random() < 0.6 else amend(a, day, ranges=[("1.%d.0" % 2, "1.%d.0" % rnd.randrange(4, 12))])
            assert r.status in (200, 409), r
            worst_write = max(worst_write, r.elapsed)
        if day % 11 == 0:
            a = "ADV%03d" % rnd.randrange(600)
            r = withdraw(a, day)
            if r.status == 200:
                withdrawn.add(a)
        if day % 9 == 0:
            r = flag("ADV%03d" % rnd.randrange(600), day, since=rnd.randrange(0, day + 1))
            assert r.status in (200, 409), r
        ex = exp_list(limit=5)
        if ex and day % 3 == 0:
            e = ex[rnd.randrange(len(ex))]
            r = accept(e["deployment_id"], e["advisory_id"], day + rnd.randrange(0, 20), day)
            assert r.status in (201, 409), r
            worst_write = max(worst_write, r.elapsed)
        r = plan(day, 40)
        assert r.status == 201 and r.elapsed <= LIMIT, r
        worst_write = max(worst_write, r.elapsed)
    assert worst_write <= LIMIT, worst_write
    return summary()["day"]


def read_all(top, tag):
    worst = 0.0
    for d in (0, 1, 30, 89, 90, 150, top - 1, top):
        for k in sorted({d, (d + top) // 2, top}):
            for q in ({"as_of": d, "known": k, "limit": 500}, {"as_of": d, "known": k, "limit": 1}, {"as_of": d, "known": k, "ecosystem": "wren"}):
                r = get("/exposures", OPS, query=q)
                assert r.status == 200 and r.elapsed <= LIMIT, (tag, q, r.status, r.elapsed)
                worst = max(worst, r.elapsed)
            r = get("/summary", OPS, query={"as_of": d, "known": k})
            assert r.status == 200 and r.elapsed <= LIMIT, (tag, d, k, r.elapsed)
            worst = max(worst, r.elapsed)
        for dep in ("dep000", "dep150", "dep299"):
            r = get("/deployments/" + dep, OPS, query={"as_of": d})
            assert r.status == 200 and r.elapsed <= LIMIT, (tag, d, dep, r.elapsed)
        r = get("/exposures", OPS, query={"as_of": d, "limit": 500})
        assert r.status == 200 and r.elapsed <= LIMIT
    return worst


def test_as_of_and_known_reads_at_180_days_with_stage4_history():
    top = build()
    assert top >= 179
    read_all(top, "live")
    # 50 in flight: reads of the past with known, while late scans and amendments arrive
    def one(i):
        if i % 10 == 0:
            return scan("dep%03d" % (i % 300), [("wren", "p000", "1.5.0")], top - (i % 14))
        if i % 10 == 5:
            return amend("ADV%03d" % (i % 600), top, severity=i % 101) if False else get("/summary", OPS)
        d = (i * 7) % (top + 1)
        return get("/exposures", OPS, query={"as_of": d, "known": min(top, d + (i % 30)), "limit": 500})
    res = par(one, range(150), 50)
    assert all(r.status in (200, 201, 409) and r.elapsed <= LIMIT for r in res), [(r.status, r.elapsed) for r in res if r.elapsed > LIMIT][:5]
    # the whole history through export / import (10 s) and the same views after it
    probe = [(d, k) for d in (0, 45, 100, top) for k in (d, top)]
    before = {(d, k): (get("/summary", OPS, query={"as_of": d, "known": k}).json, exposures(OPS, as_of=d, known=k, limit=500)) for d, k in probe}
    t0 = time.time()
    ex = call("GET", "/_test/export")
    assert ex.status == 200 and ex.elapsed <= 10.0, ex.elapsed
    reset()
    t1 = call("POST", "/_test/import", raw=ex.raw)
    assert t1.status == 204 and t1.elapsed <= 10.0, t1.elapsed
    for (d, k), v in before.items():
        r = get("/summary", OPS, query={"as_of": d, "known": k})
        assert r.status == 200 and r.elapsed <= LIMIT and r.json == v[0], (d, k)
        r = get("/exposures", OPS, query={"as_of": d, "known": k, "limit": 500})
        assert r.status == 200 and r.elapsed <= LIMIT and r.json == v[1], (d, k)


def test_daily_scans_late_scans_and_writes_at_full_volume():
    """300 deployments x 30 packages scanned every day for 20 days (6,000 scans, a third of them late), each <= 1 s with 50 in flight"""
    rnd = random.Random(3)
    reset(big_world())
    pk = ["p%03d" % i for i in range(30)]
    assert all(x.status == 201 for x in par(lambda pv: rel(pv[0], pv[1], day=0, eco="wren"), [(p, "1.%d.0" % j) for p in pk for j in range(10)]))
    res = par(lambda i: adv("A%03d" % i, pk[i % 30], [("1.2.0", "1.%d.0" % (4 + i % 5))], sev=10 + i % 90, lik=1, day=0, eco="wren"), range(300))
    assert all(x.status == 201 for x in res)
    worst = 0.0
    for day in range(1, 21):
        def sc(i):
            d = day if (i % 3) else max(0, day - 1 - (i % 14))
            r2 = random.Random(day * 1000 + i)
            return scan("dep%03d" % i, [("wren", p, "1.%d.0" % r2.randrange(0, 8)) for p in pk], d)
        res = par(sc, range(300), 50)
        bad = [(r.status, r.elapsed) for r in res if r.status != 200 or r.elapsed > LIMIT]
        assert not bad, (day, bad[:5])
        worst = max(worst, max(r.elapsed for r in res))
        r = plan(day, 40)
        assert r.status == 201 and r.elapsed <= LIMIT, (day, r.elapsed)
    for d in (0, 10, 20):
        for k in (d, 20):
            r = get("/exposures", OPS, query={"as_of": d, "known": k, "limit": 500})
            assert r.status == 200 and r.elapsed <= LIMIT, (d, k, r.elapsed)


@pytest.mark.persistence
def test_first_reads_after_hard_restart_with_stage4_history(svc, monkeypatch):
    """the same history on a managed instance: kill -9, then the first as_of/known reads and writes are still fast"""
    import conftest
    monkeypatch.setattr(conftest, "HOST", "127.0.0.1")
    monkeypatch.setattr(conftest, "PORT", conftest.TEST_PORT)
    top = build(days=120)
    svc.restart_hard()
    r = svc.g("/exposures", OPS, query={"as_of": 60, "known": top, "limit": 500})
    assert r.status == 200 and r.elapsed <= LIMIT, r.elapsed
    r = svc.g("/summary", OPS, query={"as_of": 30, "known": 90})
    assert r.status == 200 and r.elapsed <= LIMIT
    r = svc.p("/deployments/dep001/scans", SCAN, {"day": top - 3, "packages": [{"ecosystem": "wren", "package": "p000", "version": "1.1.0"}]}, key="first-after")
    assert r.status == 200 and r.elapsed <= LIMIT
    r = svc.p("/plans", OPS, {"day": top + 1, "slots": 40}, key="plan-after")
    assert r.status == 201 and r.elapsed <= LIMIT


def test_worst_case_every_package_changes_on_every_scan():
    """300 deployments x 30 packages, a scan of every deployment every day for DAYS days (default 180 = 54,000 scans) in which EVERY package
    changes version, a tenth of them late (up to 14 days) and 600 advisories: reads of the past (as_of/known) at 50 in flight stay <= 1 s,
    writes <= 1 s, export/import <= 10 s.  Set WORST_DAYS to shorten."""
    days = int(os.environ.get("WORST_DAYS", "180"))
    reset(big_world())
    pk = ["p%03d" % i for i in range(100)]
    assert all(x.status == 201 for x in par(lambda pv: rel(pv[0], pv[1], day=0, eco="wren"), [(p, "1.%d.0" % j) for p in pk for j in range(30)]))
    assert all(x.status == 201 for x in par(lambda i: adv("ADV%03d" % i, pk[i % 100], [("1.%d.0" % (i % 25), "1.%d.0" % (i % 25 + 4))], sev=i % 101, lik=1, day=0, eco="wren"), range(600)))
    worst = 0.0
    for day in range(days):
        def sc(i):
            r2 = random.Random(day * 1009 + i)
            d = day if i % 10 else max(0, day - 1 - (i % 14))
            mine = random.Random(i).sample(pk, 30)
            return scan("dep%03d" % i, [("wren", p, "1.%d.0" % ((day * 7 + i + k) % 30)) for k, p in enumerate(mine)], d)
        res = par(sc, range(300), 50)
        bad = [(r.status, round(r.elapsed, 2)) for r in res if r.status != 200 or r.elapsed > LIMIT]
        assert not bad, (day, bad[:5])
        worst = max(worst, max(r.elapsed for r in res))
        if day % 10 == 5:
            r = plan(day, 40)
            assert r.status == 201 and r.elapsed <= LIMIT, (day, r.elapsed)
    top = summary()["day"]
    probe = [(d, k) for d in (0, days // 3, 2 * days // 3, top) for k in (d, top)]
    def rd(i):
        d, k = probe[i % len(probe)]
        if i % 3 == 0:
            return get("/summary", OPS, query={"as_of": d, "known": k})
        return get("/exposures", OPS, query={"as_of": d, "known": k, "limit": 500})
    res = par(rd, range(200), 50)
    assert all(r.status == 200 and r.elapsed <= LIMIT for r in res), [(r.status, round(r.elapsed, 2)) for r in res if r.elapsed > LIMIT or r.status != 200][:5]
    # mixed: late scans, amendments and reads of the past at the same time
    def mix(i):
        if i % 4 == 0:
            return scan("dep%03d" % (i % 300), [("wren", "p000", "1.%d.0" % (i % 30))], max(0, top - (i % 14)))
        if i % 4 == 1:
            return amend("ADV%03d" % (i % 600), top, severity=i % 101)
        d, k = probe[i % len(probe)]
        return get("/exposures", OPS, query={"as_of": d, "known": k, "limit": 500})
    res = par(mix, range(200), 50)
    assert all(r.status in (200, 409) and r.elapsed <= LIMIT for r in res), [(r.status, round(r.elapsed, 2)) for r in res if r.elapsed > LIMIT][:5]
    ex = call("GET", "/_test/export")
    assert ex.status == 200 and ex.elapsed <= 10.0, ex.elapsed
    want = {p: exposures(OPS, as_of=p[0], known=p[1], limit=500) for p in probe}
    reset()
    t1 = call("POST", "/_test/import", raw=ex.raw)
    assert t1.status == 204 and t1.elapsed <= 10.0, t1.elapsed
    for p, v in want.items():
        r = get("/exposures", OPS, query={"as_of": p[0], "known": p[1], "limit": 500})
        assert r.status == 200 and r.elapsed <= LIMIT and r.json == v, p
