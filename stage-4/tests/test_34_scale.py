"""Stage 3 timing: as_of reads over 180 days of history at full volume, and cold plans over deep dependency chains
(30 packages per deployment x 100 versions per package, requirements between them).  Run alone on the machine."""
import concurrent.futures as cf
import random
import time
import pytest
from conftest import *

pytestmark = pytest.mark.timing


def par(fn, items, workers=50):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def big_world():
    teams = [{"team_id": "team%02d" % i, "token": "tt-%02d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep%03d" % i, "team_id": "team%02d" % (i % 20), "criticality": 1 + i % 5,
             "windows": sorted({i % 7, (i * 3 + 1) % 7})} for i in range(300)]
    return world(deployments=deps, teams=teams)


def build_history(days=180, seed=5):
    rnd = random.Random(seed)
    reset(big_world())
    pk = ["p%03d" % i for i in range(100)]
    vers = ["1.%d.0" % j for j in range(30)]
    res = par(lambda pv: rel(pv[0], pv[1], day=0, eco="wren"), [(p, v) for p in pk for v in vers])
    assert all(x.status == 201 for x in res)
    def mk(i):
        p = pk[i % 100]
        lo = rnd_lo[i]
        return adv("ADV%03d" % i, p, [("1.%d.0" % lo, "1.%d.0" % min(29, lo + 3))], sev=rnd_sev[i], lik=500, day=0, eco="wren")
    rnd_lo = [rnd.randrange(0, 26) for _ in range(600)]
    rnd_sev = [rnd.randrange(0, 101) for _ in range(600)]
    res = par(mk, range(600))
    assert all(x.status == 201 for x in res)
    def sc(i):
        r2 = random.Random(i)
        return scan("dep%03d" % i, [(("wren", p, "1.%d.0" % r2.randrange(0, 12))) for p in r2.sample(pk, 30)], 0)
    res = par(sc, range(300))
    assert all(x.status == 200 for x in res)
    for day in range(1, days):
        # a handful of scans every day, a plan, an exploit now and then
        def daily(i):
            r2 = random.Random(day * 1000 + i)
            return scan("dep%03d" % r2.randrange(300), [(("wren", p, "1.%d.0" % r2.randrange(0, 20))) for p in r2.sample(pk, 30)], day)
        res = par(daily, range(15))
        assert all(x.status == 200 for x in res)
        if day % 9 == 0:
            exploit("ADV%03d" % rnd.randrange(600), day)
        r = plan(day, 40)
        assert r.status == 201 and r.elapsed <= 1.0


def test_as_of_reads_at_180_days_of_history():
    build_history()
    top = summary()["day"]
    assert top >= 179
    worst = 0.0
    for d in (0, 1, 30, 89, 90, 150, top - 1, top):
        for q in ({"as_of": d, "limit": 500}, {"as_of": d, "limit": 1}, {"as_of": d, "ecosystem": "wren"}):
            r = get("/exposures", OPS, query=q)
            assert r.status == 200 and r.elapsed <= 1.0, (d, q, r.elapsed)
            worst = max(worst, r.elapsed)
        r = get("/summary", OPS, query={"as_of": d})
        assert r.status == 200 and r.elapsed <= 1.0, (d, r.elapsed)
        for dep in ("dep000", "dep150", "dep299"):
            r = get("/deployments/" + dep, OPS, query={"as_of": d})
            assert r.status == 200 and r.elapsed <= 1.0, (d, dep, r.elapsed)
    # concurrent mixed reads of the past while writing today
    def one(i):
        if i % 5 == 0:
            return scan("dep%03d" % (i % 300), [("wren", "p000", "1.5.0")], top)
        return get("/exposures", OPS, query={"as_of": (i * 7) % (top + 1), "limit": 500})
    res = par(one, range(100))
    assert all(r.status in (200, 201) and r.elapsed <= 1.0 for r in res), [(r.status, r.elapsed) for r in res if r.elapsed > 1.0][:5]
    # export / import of the whole history within the 10 s limit, and the past reads identically
    ex = call("GET", "/_test/export")
    assert ex.status == 200 and ex.elapsed <= 10
    want = (get("/summary", OPS, query={"as_of": 45}).json, get("/exposures", OPS, query={"as_of": 45, "limit": 500}).json)
    im = call("POST", "/_test/import", raw=ex.raw)
    assert im.status == 204 and im.elapsed <= 10
    assert (get("/summary", OPS, query={"as_of": 45}).json, get("/exposures", OPS, query={"as_of": 45, "limit": 500}).json) == want


@pytest.mark.persistence
def test_first_as_of_read_after_restart_with_long_history(svc):
    base = svc.c("POST", "/_test/reset", body=big_world())
    assert base.status == 204
    pk = ["p%03d" % i for i in range(30)]
    for p in pk:
        for j in range(10):
            assert svc.p("/releases", FEED, {"ecosystem": "wren", "package": p, "version": "1.%d.0" % j, "day": 0}).status == 201
    for i in range(0, 300, 3):
        svc.p("/deployments/dep%03d/scans" % i, SCAN, {"day": 0, "packages": [{"ecosystem": "wren", "package": p, "version": "1.0.0"} for p in pk]})
    for i in range(40):
        svc.p("/advisories", FEED, {"advisory_id": "A%03d" % i, "ecosystem": "wren", "package": pk[i % 30], "ranges": [{"introduced": None, "fixed": "1.5.0"}], "severity": 50, "likelihood": 1, "day": 0})
    for day in range(1, 180):
        svc.p("/deployments/dep%03d/scans" % ((day * 7) % 300), SCAN, {"day": day, "packages": [{"ecosystem": "wren", "package": p, "version": "1.%d.0" % (day % 9)} for p in pk]})
    t = svc.restart_hard()
    assert t < 60
    for d in (0, 90, 178, 179):
        r = svc.g("/exposures", OPS, query={"as_of": d, "limit": 500})
        assert r.status == 200 and r.elapsed <= 1.0, (d, r.elapsed)
        assert svc.g("/summary", OPS, query={"as_of": d}).elapsed <= 1.0


def test_cold_plan_over_deep_dependency_chains():
    rnd = random.Random(9)
    reset(big_world())
    names = ["m%02d" % i for i in range(30)]
    def release(n_i):
        i, j = n_i
        reqs = []
        for dep in rnd_pick[i]:
            lo = max(0, j - 10 + rnd_off[(i, j, dep)]); hi = lo + 1 + rnd_w[(i, j, dep)]
            reqs.append({"package": names[dep], "range": {"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % hi}})
        return rel(names[i], "1.%d.0" % j, 0, eco="wren") if not reqs else post("/releases", FEED, {"ecosystem": "wren", "package": names[i], "version": "1.%d.0" % j, "day": 0, "requires": reqs})
    rnd_pick = {i: sorted(rnd.sample(range(i + 1, 30), min(2, 29 - i))) if i < 29 else [] for i in range(30)}
    rnd_off = {(i, j, d): rnd.randrange(0, 12) for i in range(30) for j in range(100) for d in rnd_pick[i]}
    rnd_w = {(i, j, d): rnd.randrange(0, 40) for i in range(30) for j in range(100) for d in rnd_pick[i]}
    res = par(release, [(i, j) for i in range(30) for j in range(100)])
    assert all(r.status == 201 for r in res), [r for r in res if r.status != 201][:2]
    assert max(r.elapsed for r in res) <= 1.0
    def sc(i):
        r2 = random.Random(i)
        return scan("dep%03d" % i, [("wren", n, "1.%d.0" % r2.randrange(0, 40)) for n in names], 1)
    res = par(sc, range(300))
    assert all(r.status == 200 for r in res)
    def mkadv(i):
        r2 = random.Random(1000 + i)
        lo = r2.randrange(0, 60)
        return adv("A%03d" % i, names[r2.randrange(0, 30)], [(None, "1.%d.0" % (lo + r2.randrange(5, 40)))], sev=r2.randrange(10, 100), lik=100, day=1, eco="wren")
    res = par(mkadv, range(600))
    assert all(r.status == 201 for r in res)
    assert summary()["open_exposures"] > 1000
    for day, slots in ((7, 1000), (14, 10), (21, 3), (28, 1000)):
        r = plan(day, slots)
        assert r.status == 201 and r.elapsed <= 1.0, (day, slots, r.elapsed)
        ups = r.json["plan"]["upgrades"]
        # carry it out for a few deployments; later plans stay fast
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        def carry(item):
            did, ch = item
            cur = {p["package"]: p["version"] for p in dep_get(did)["packages"]}
            cur.update(ch)
            return scan(did, [("wren", p, v) for p, v in cur.items()], day)
        for x in par(carry, list(by.items())[:60]):
            assert x.status == 200 and x.elapsed <= 1.0
    assert get("/summary", OPS).elapsed <= 1.0
