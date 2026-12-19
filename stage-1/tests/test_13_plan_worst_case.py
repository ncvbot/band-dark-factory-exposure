"""D1 (reviewer): a cold POST /plans must answer within 1 s even when versions and advisories
concentrate on ONE package, inside the stated volumes: 300 deployments (all running the hot
package at old versions plus 29 filler packages), 600 advisories x 10 ranges on the hot package
(up to 180,000 open exposures), plan slots 1000.  Timing test: run alone on the machine."""
import concurrent.futures as cf
import random
import time
import pytest
from conftest import *

pytestmark = pytest.mark.timing


def par(fn, items, workers=50):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def build(nv, na, seed=3):
    rnd = random.Random(seed)
    teams = [{"team_id": "t%d" % i, "token": "T%d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep-%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5),
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(300)]
    reset(world(deployments=deps, teams=teams))
    vers = ["%d.%d.%d" % (a, b, c) for a in range(1, 40) for b in range(0, 20) for c in range(0, 17)][:nv]
    jobs = [("hot", v) for v in vers] + [("f%d" % i, "1.0.0") for i in range(99)]
    res = par(lambda pv: rel(pv[0], pv[1], day=0), jobs)
    assert all(r.status == 201 for r in res)
    assert max(r.elapsed for r in res) <= 1.0
    scans = []
    for i in range(300):
        ps = [("hot", rnd.choice(vers[:max(1, nv // 5)]))] + [("f%d" % j, "1.0.0") for j in rnd.sample(range(99), 29)]
        scans.append(("dep-%03d" % i, ps))
    res = par(lambda s: scan(s[0], s[1], 1), scans)
    assert all(r.status == 200 for r in res)
    advs = []
    for i in range(na):
        rs = []
        for _ in range(10):
            a = rnd.randint(0, max(0, nv - 100)); b = min(a + rnd.randint(1, 100), nv - 1)
            if a == b:
                b = a + 1
            rs.append((vers[a], vers[b]))
        advs.append(("A%03d" % i, rs, rnd.randint(40, 100)))
    res = par(lambda a: adv(a[0], "hot", a[1], sev=a[2], lik=5, day=1), advs)
    assert all(r.status == 201 for r in res), [r for r in res if r.status != 201][:2]
    assert max(r.elapsed for r in res) <= 1.0
    return vers, rnd


@pytest.mark.parametrize("nv,na", [(100, 600), (300, 200), (300, 600), (1000, 600), (2900, 600)])
def test_cold_plan_under_one_second_hot_package(nv, na):
    vers, rnd = build(nv, na)
    s = summary()
    assert s["open_exposures"] > 0
    t0 = time.time()
    r = plan(2, 1000)               # cold: first plan after the writes; call() enforces <= 1.0 s
    assert r.status == 201, r
    assert r.elapsed <= 1.0, r.elapsed
    ups = r.json["plan"]["upgrades"]
    assert 0 < len(ups) <= 1000
    # a write to the hot package invalidates any planner cache: the next cold plan is also <= 1 s
    must(rel("hot", "99.0.0", day=3), 201)
    r = plan(3, 1000)
    assert r.status == 201 and r.elapsed <= 1.0, r.elapsed
    must(adv("AZ", "hot", [(vers[0], vers[-1])], sev=95, day=4), 201)
    r = plan(4, 1000)
    assert r.status == 201 and r.elapsed <= 1.0, r.elapsed
    # other requests are not starved after planning
    assert get("/summary", OPS).elapsed <= 1.0
    assert get("/exposures", OPS, query={"limit": 500}).elapsed <= 1.0


def test_plan_worst_case_while_reading_concurrently():
    build(300, 600)
    def one(i):
        if i == 0:
            return plan(2, 1000)
        return get("/summary", OPS)
    res = par(one, range(50))
    assert all(r.status in (200, 201) and r.elapsed <= 1.0 for r in res), [(r.status, r.elapsed) for r in res if r.elapsed > 1.0][:5]
