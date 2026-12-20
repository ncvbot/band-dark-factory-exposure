"""S3-F regression tests for the reviewer's defects D3 and D4 (timing-marked: run alone).

D3 (t48.py): two chains per deployment, chain a broken in the middle (no closing set exists for it), chain b complete;
every deployment has a closing b-set and all of them share the same slots.  The exact pass must serve every deployment's
b-set (one search serves many) within the time cap, while it cannot prove the a-chain unservable.
D4 (t60.py): 30 packages x 100 versions window-chain world, 600 advisories published three a day, a plan every day, the
served deployments' scans carried out: cold-plan latency p50 <= 0.2 s and max <= 0.4 s."""
import concurrent.futures as cf
import random
import time

import pytest

from conftest import *

pytestmark = pytest.mark.timing

V = lambda k: "1.%d.0" % k


def par(fn, items, workers=30):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


@pytest.mark.parametrize("ND,NP,NV,mode", [(100, 10, 100, "window"), (50, 10, 50, "window"), (300, 10, 100, "window"),
                                           (300, 30, 100, "exact"), (300, 30, 100, "window"), (100, 8, 30, "window"),
                                           (300, 10, 30, "exact")])
def test_d3_two_chains_every_servable_deployment_served(ND, NP, NV, mode):
    rnd = random.Random(2)
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(ND)]
    reset(world(deployments=deps))
    def R(k):
        return (k, k + 1) if mode == "exact" else (max(0, k - 2), k + 3)
    rows = []
    for chain in "ab":
        for p in range(NP):
            top = NV if not (chain == "a" and p == NP // 2) else NV // 4
            for k in range(top):
                a, b = R(k)
                reqs = [{"package": "%s%d" % (chain, p + 1), "range": {"introduced": V(a), "fixed": V(b)}}] if p + 1 < NP else []
                rows.append({"ecosystem": "wren", "package": "%s%d" % (chain, p), "version": V(k), "day": 0, "requires": reqs})
    res = par(lambda r: call("POST", "/releases", FEED, r, key="d3-%s-%s" % (r["package"], r["version"])), rows)
    assert all(r.status == 201 for r in res)
    ks = [rnd.randint(0, NV // 4 - 1) for _ in range(ND)]
    def sc(i):
        pk = [{"ecosystem": "wren", "package": "%s%d" % (c, p), "version": V(ks[i])} for c in "ab" for p in range(NP)]
        return call("POST", "/deployments/d%03d/scans" % i, SCAN, {"day": 1, "packages": pk}, key="d3-scan-%d" % i)
    assert all(r.status == 200 for r in par(sc, range(ND)))
    for c in "ab":
        r = call("POST", "/advisories", FEED, {"advisory_id": "A" + c, "ecosystem": "wren", "package": "%s%d" % (c, NP - 1),
                                              "ranges": [{"introduced": None, "fixed": V(NV // 2)}], "severity": 80, "likelihood": 1, "day": 1}, key="d3-adv-" + c)
        assert r.status == 201
    r = plan(2, 1000)
    assert r.status == 201 and r.elapsed <= 0.4, r.elapsed
    ups = r.json["plan"]["upgrades"]
    with_b = {u["deployment_id"] for u in ups if u["package"].startswith("b")}
    assert len(with_b) == ND, "only %d of %d deployments got their b-chain set" % (len(with_b), ND)
    assert len({(u["package"], u["version"]) for u in ups}) <= 1000


def test_d4_cold_plan_latency_window_chain_world_with_600_advisories():
    NP, NV, NA, ND, DAYS = 30, 100, 600, 300, 180
    rnd = random.Random(11)
    teams = [{"team_id": "t%d" % i, "token": "T%d" % i} for i in range(20)]
    deps = [{"deployment_id": "dep-%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5),
             "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(ND)]
    reset(world(deployments=deps, teams=teams))
    def rr(p, k):
        if p + 1 >= NP:
            return []
        return [{"package": "c%d" % (p + 1), "range": {"introduced": V(max(0, k - 3)) if k >= 3 else None, "fixed": V(k + 4)}}]
    rows = [{"ecosystem": "wren", "package": "c%d" % p, "version": V(k), "day": 0, "requires": rr(p, k)} for p in range(NP) for k in range(NV)]
    assert all(r.status == 201 for r in par(lambda r: call("POST", "/releases", FEED, r, key="d4-%s-%s" % (r["package"], r["version"])), rows, 50))
    def scan_dep(i):
        k = rnd_k[i]
        return call("POST", "/deployments/dep-%03d/scans" % i, SCAN,
                    {"day": 1, "packages": [{"ecosystem": "wren", "package": "c%d" % p, "version": V(k)} for p in range(NP)]}, key="d4-scan-%d" % i)
    rnd_k = [rnd.randint(0, NV // 2) for _ in range(ND)]
    assert all(r.status == 200 for r in par(scan_dep, range(ND), 50))
    advs = []
    for i in range(NA):
        p = rnd.randrange(NP); a = rnd.randrange(0, NV - 1); b = min(NV - 1, a + rnd.randint(1, NV // 3))
        advs.append(("A%03d" % i, p, a, b, rnd.randint(10, 100)))
    sent = 0
    lat = []
    for day in range(2, 2 + DAYS):
        for _ in range(3):                                  # 600 advisories over the 180 days
            if sent < NA:
                a = advs[sent]; sent += 1
                r = call("POST", "/advisories", FEED, {"advisory_id": a[0], "ecosystem": "wren", "package": "c%d" % a[1],
                                                       "ranges": [{"introduced": V(a[2]), "fixed": V(a[3])}], "severity": a[4], "likelihood": 5, "day": day}, key="d4-adv-" + a[0])
                assert r.status == 201
        r = plan(day, 1000)
        assert r.status == 201
        lat.append(r.elapsed)
        by = {}
        for u in r.json["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        def carry(item):
            did, ch = item
            cur = {p["package"]: p["version"] for p in dep_get(did)["packages"]}
            cur.update(ch)
            return call("POST", "/deployments/%s/scans" % did, SCAN,
                        {"day": day, "packages": [{"ecosystem": "wren", "package": p, "version": v} for p, v in cur.items()]}, key="d4-c-%d-%s" % (day, did))
        assert all(x.status == 200 for x in par(carry, list(by.items()), 50))
    import os
    if os.environ.get('LAT_DUMP'):
        open(os.environ['LAT_DUMP'], 'w').write(' '.join('%.3f' % x for x in lat))
    lat.sort()
    p50, mx = lat[len(lat) // 2], lat[-1]
    assert mx <= 0.4, ("max plan latency", mx, lat[-5:])
    assert p50 <= 0.2, ("p50 plan latency", p50)
