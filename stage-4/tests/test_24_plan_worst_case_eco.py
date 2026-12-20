"""Stage-2 timing: the stage-1 cold worst case (one hot package, up to 3000 releases, 600 advisories x 10
ranges, 300 deployments, 1000 slots) in each non-plain ecosystem, with long version texts.
Version parsing and ordering of wren/heron/crane must not make a request slower than 1 s.  Run alone."""
import concurrent.futures as cf
import random
import time
import pytest
from conftest import *

pytestmark = pytest.mark.timing

GEN = {
    "plain": lambda i: "%d.%d.0" % (i // 50 + 1, i % 50),
    "wren": lambda i: "%d.%d.0%s" % (i // 40 + 1, i % 40, "-rc.1" if i % 7 == 3 else ""),
    "heron": lambda i: "%d.%d" % (i // 40 + 1, i % 40) + ("rc1" if i % 5 == 4 else ""),
    "crane": lambda i: "%d.%d+dfsg.%s-%d" % (i // 40 + 1, i % 40, "a" * 30, i % 9),
}


def par(fn, items, workers=50):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def sorted_versions(eco, n):
    vs = [GEN[eco](i) for i in range(n)]
    return vs


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
@pytest.mark.parametrize("nv,na", [(300, 600), (2900, 600)])
def test_cold_plan_hot_package_in_ecosystem(eco, nv, na):
    rnd = random.Random(7)
    teams = [{"team_id": "t%d" % i, "token": "T%d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep-%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5),
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(300)]
    reset(world(deployments=deps, teams=teams))
    vers = sorted_versions(eco, nv)
    jobs = [("hot", v, eco) for v in vers] + [("f%d" % i, GEN["plain"](1) if eco == "plain" else GEN["plain"](1), "plain") for i in range(99)]
    res = par(lambda j: rel(j[0], j[1], 0, eco=j[2]), jobs)
    assert all(r.status == 201 for r in res), [r for r in res if r.status != 201][:2]
    assert max(r.elapsed for r in res) <= 1.0
    scans = []
    for i in range(300):
        ps = [(eco, "hot", rnd.choice(vers[: max(1, nv // 5)]))] + [("f%d" % j, GEN["plain"](1)) for j in rnd.sample(range(99), 29)]
        scans.append(("dep-%03d" % i, [p if len(p) == 3 and p[0] == eco else (p[0], p[1]) for p in ps]))
    res = par(lambda s: scan(s[0], s[1], 1), scans)
    assert all(r.status == 200 for r in res), [r for r in res if r.status != 200][:2]
    assert max(r.elapsed for r in res) <= 1.0
    advs = []
    for i in range(na):
        rs = []
        for _ in range(10):
            a = rnd.randint(0, max(0, nv - 100)); b = min(a + rnd.randint(1, 100), nv - 1)
            if a == b:
                b = a + 1
            rs.append((vers[a], vers[b]))
        advs.append(("A%03d" % i, rs, rnd.randint(40, 100)))
    res = par(lambda a: adv(a[0], "hot", a[1], sev=a[2], lik=5, day=1, eco=eco), advs)
    assert all(r.status == 201 for r in res), [r for r in res if r.status != 201][:2]
    assert max(r.elapsed for r in res) <= 1.0
    assert summary()["open_exposures"] > 0
    r = plan(2, 1000)
    assert r.status == 201 and r.elapsed <= 1.0, r.elapsed
    ups = r.json["plan"]["upgrades"]
    assert ups and all(u["ecosystem"] == eco and u["package"] == "hot" for u in ups)
    # 1000 slots, hot package only: upgrades share slots by version, so far more upgrades than slots may be planned
    assert len({u["version"] for u in ups}) <= 1000
    must(rel("hot", "99.0.0" if eco == "plain" else {"wren": "99.0.0", "heron": "99.0", "crane": "99.0-1"}[eco], 3, eco=eco), 201)
    r = plan(3, 1000)
    assert r.status == 201 and r.elapsed <= 1.0, r.elapsed
    r = plan(4, 3)
    assert r.status == 201 and r.elapsed <= 1.0, r.elapsed
    assert get("/exposures", OPS, query={"limit": 500, "ecosystem": eco}).elapsed <= 1.0
    assert get("/summary", OPS).elapsed <= 1.0
