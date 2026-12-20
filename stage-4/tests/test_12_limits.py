"""Documented volume limits (section 2): 20 teams, 300 deployments, 100 packages, 3000 releases,
600 advisories, 30 packages per deployment, 180 days; 50 requests in flight; 1 s per request
(10 s for reset/import).  Timing test: run it alone on the machine."""
import concurrent.futures as cf
import json
import random
import time
import pytest
from conftest import *

pytestmark = pytest.mark.timing


def big_world():
    teams = [{"team_id": "team%02d" % i, "token": "tt-%02d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep%03d" % i, "team_id": "team%02d" % (i % 20), "criticality": 1 + i % 5,
             "windows": sorted({i % 7, (i * 3 + 1) % 7})} for i in range(300)]
    return world(deployments=deps, teams=teams)


def par(fn, items, workers=50):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def test_full_volume_quarter():
    rnd = random.Random(5)
    t0 = time.time()
    r = call("POST", "/_test/reset", body=big_world())
    assert r.status == 204 and r.elapsed <= 10
    pk = ["p%03d" % i for i in range(100)]
    vers = ["1.%d.0" % j for j in range(30)]
    items = [(p, v) for p in pk for v in vers]
    res = par(lambda pv: rel(pv[0], pv[1], day=0), items)
    assert all(x.status == 201 for x in res)
    assert max(x.elapsed for x in res) <= 1.0
    # 600 advisories
    def mk(i):
        p = pk[i % 100]
        a = rnd_local[i]
        return adv("ADV%03d" % i, p, a[0], sev=a[1], lik=a[2], day=0)
    rnd_local = []
    for i in range(600):
        lo = rnd.randrange(0, 25); hi = lo + rnd.randrange(1, 6)
        rs = [("1.%d.0" % lo, "1.%d.0" % min(29, hi))]
        if rnd.random() < 0.3:
            rs.append((None, "1.%d.0" % rnd.randrange(1, 5)))
        rnd_local.append((rs, rnd.randrange(0, 101), rnd.randrange(0, 1001)))
    res = par(mk, range(600))
    assert all(x.status == 201 for x in res), [x for x in res if x.status != 201][:2]
    # 300 deployments x 30 packages
    def sc(i):
        r2 = random.Random(i)
        ps = r2.sample(pk, 30)
        return scan("dep%03d" % i, [(p, "1.%d.0" % r2.randrange(0, 12)) for p in ps], 0)
    res = par(sc, range(300))
    assert all(x.status == 200 for x in res)
    assert max(x.elapsed for x in res) <= 1.0
    s = summary()
    assert s["open_exposures"] > 1000
    # list everything through pagination at limit 500
    got, after, n = [], None, 0
    while True:
        q = {"limit": 500}
        if after:
            q["after"] = after
        x = get("/exposures", OPS, query=q)
        assert x.status == 200 and x.elapsed <= 1.0
        got += x.json["exposures"]
        if not x.json["has_more"]:
            break
        l = x.json["exposures"][-1]
        after = l["deployment_id"] + "/" + l["advisory_id"]
    assert len(got) == s["open_exposures"]
    assert [(e["deployment_id"], e["advisory_id"]) for e in got] == sorted((e["deployment_id"], e["advisory_id"]) for e in got)
    # a team sees only its own
    tx = get("/exposures", "tt-03", query={"limit": 500})
    assert tx.status == 200 and all(int(e["deployment_id"][3:]) % 20 == 3 for e in tx.json["exposures"])
    # a quarter: plan with 1000 slots every day, carry out, publish a few advisories; every call within 1 s
    worst = 0.0
    day = 0
    for day in range(1, 181):
        pr = plan(day, 1000)
        assert pr.status == 201, pr
        worst = max(worst, pr.elapsed)
        ups = pr.json["plan"]["upgrades"]
        assert len(ups) <= 1000
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        def carry(item):
            did, ch = item
            cur = {p["package"]: p["version"] for p in dep_get(did)["packages"]}
            cur.update(ch)
            return scan(did, list(cur.items()), day)
        for x in par(carry, list(by.items())):
            assert x.status == 200
            worst = max(worst, x.elapsed)
        if day % 10 == 0:
            res = par(lambda i: adv("N%d-%d" % (day, i), pk[(day + i) % 100], [("1.0.0", "1.29.0")], sev=80, day=day), range(5))
            assert all(x.status in (201, 409) for x in res)
        assert summary()["day"] == day
    assert worst <= 1.0
    # export / import at full size within 10 s
    t1 = time.time()
    ex = call("GET", "/_test/export")
    assert ex.status == 200 and ex.elapsed <= 10
    before = (summary(), exp_list(limit=500))
    im = call("POST", "/_test/import", raw=ex.raw)
    assert im.status == 204 and im.elapsed <= 10
    assert (summary(), exp_list(limit=500)) == before


def test_risk_does_not_overflow_32_bit():
    teams = [{"team_id": "t1", "token": "x1"}]
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 5, "windows": [0]} for i in range(300)]
    reset(world(teams=teams, deployments=deps))
    tok = FEED
    must(rel("libz", "1.0.0"), 201)
    def mk(i):
        r = adv("B%03d" % i, "libz", [(None, None)], sev=100, day=0)
        e = exploit("B%03d" % i, 0) if r.status == 201 else None
        return r, e
    res = par(mk, range(600))
    assert all(r.status == 201 and e.status == 200 for r, e in res)
    res = par(lambda i: scan("d%03d" % i, [("libz", "1.0.0")], 0), range(300))
    assert all(x.status == 200 for x in res)
    must(rel("libx", "1.0.0", day=8), 201)             # severity 100 -> fix_by 7: all overdue
    s = summary()
    assert s["open_exposures"] == 180000
    assert s["risk"] == 180000 * 5 * 100 * 10 * 5 == 4_500_000_000
    assert s["overdue"] == 180000 and s["exploited_open"] == 180000
