"""Attack on a bounded planner: large / deep / crowded dependency worlds checked with an EXACT rule-4 oracle
(stage-3/app/closure.py with a big budget, itself verified against brute force in test_closure_oracle.py).
The oracle can only PROVE a violation (it finds a set); when its node budget is exhausted on an unsatisfiable instance it is
inconclusive and the plan passes: a plan is never failed on a guess.

A plan is valid when rule 3 holds (requirements after the upgrades are carried out together, slots, windows...) and,
if it takes fewer than `slots` slots, no deployment has a set of upgrades that rule 3 allows to add and that closes an
open exposure."""
import os
import random
import sys
import time

import pytest

from conftest import *
import closure_path  # noqa: F401  (puts stage-3/app on sys.path)
import closure
import model3
import eco_versions as ev

pytestmark = pytest.mark.attack


class World:
    """service + a fast model copy (no exact search inside the model: the oracle below does it)"""

    def __init__(self, deps=None):
        w = world(deployments=deps) if deps else world()
        reset(w)
        self.m = model3.Model()
        assert self.m.handle("POST", "/_test/reset", None, None, w)[0] == 204
        self.n = 0
        self.cache_n = 0

    def post(self, path, tok, body):
        self.n += 1
        key = "atk-%d" % self.n
        r = call("POST", path, tok, body, key=key)
        st, _ = self.m.handle("POST", path, tok, key, body)
        assert st == r.status == (201 if path in ("/releases", "/advisories") else 200 if "scans" in path else 201), (path, body, r, st)
        return r

    def release_many(self, rows):
        def one(row):
            return call("POST", "/releases", FEED, row, key="atk-r-%s-%s" % (row["package"], row["version"]))
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(32) as ex:
            res = list(ex.map(one, rows))
        for row, r in zip(res and rows, res):
            assert r.status == 201, (row, r)
            self.m.handle("POST", "/releases", FEED, "atk-r-%s-%s" % (row["package"], row["version"]), row)

    # ---------------------------------------------------------------- oracle
    def inside_fn(self, eco, rng):
        m = self.m
        return lambda v: m.inside(eco, v, rng)

    def deployment(self, did):
        m = self.m
        d = m.deployments[did]
        running = dict(d["packages"])
        cand = {}
        for (eco, pkg), v in running.items():
            cand[(eco, pkg)] = [r["version"] for r in m.usable_versions(eco, pkg) if m.vcmp(eco, r["version"], v) > 0]

        def needs(key, v):
            return [((key[0], q), self.inside_fn(key[0], rng), (rng["introduced"], rng["fixed"])) for q, rng in m.needs(key[0], key[1], v)]
        return closure.Deployment(running, cand, needs)

    def violations(self, day, slots, ups):
        m = self.m
        bad = []
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], []).append(u)
            d = m.deployments[u["deployment_id"]]
            if day % 7 not in d["windows"]:
                bad.append("window")
        for did, us in by.items():
            if m.broken(did, us) is not None:
                bad.append("rule 3: requirements broken on %s: %s" % (did, m.broken(did, us)))
        cost = m.slot_cost(ups)
        if cost > slots:
            bad.append("cost %d > slots %d" % (cost, slots))
        if bad or cost >= slots:
            return bad
        deps = {}
        for (did, aid) in m.exposures:
            if day % 7 not in m.deployments[did]["windows"]:
                continue
            a = m.advisories[aid]
            key = (a["ecosystem"], a["package"])
            fixed = {(u["ecosystem"], u["package"]): u["version"] for u in by.get(did, [])}
            if key in fixed:
                continue
            if did not in deps:
                deps[did] = self.deployment(did)
            targets = [v for v in deps[did].candidates.get(key, []) if not m.in_any(a["ecosystem"], v, a["ranges"])]
            if not targets:
                continue
            def accept(extra, did=did):
                return m.slot_cost(ups + [{"deployment_id": did, "ecosystem": k[0], "package": k[1], "version": v} for k, v in extra.items()]) <= slots
            sets = deps[did].find_sets(key, targets, fixed=fixed, accept=accept, limit=1, max_size=40, budget=30000)
            if sets:
                extra = [{"deployment_id": did, "ecosystem": k[0], "package": k[1], "version": v} for k, v in sets[0]]
                # independent re-check of the oracle's claim with the model's own rule-3 code (not the closure module)
                assert m.add_allowed(did, ups, extra, slots), ("oracle found a set the model says rule 3 forbids", did, sets[0])
                assert any(u["package"] == key[1] and not m.in_any(a["ecosystem"], u["version"], a["ranges"]) for u in extra)
                bad.append("rule 4: plan takes %d of %d slots but %s could close %s with %s" % (cost, slots, did, aid, sets[0]))
                break
        return bad

    def plan_checked(self, day, slots):
        key = "atk-p-%d-%d-%d" % (day, slots, self.n)
        t0 = time.time()
        r = call("POST", "/plans", OPS, {"day": day, "slots": slots}, key=key)
        assert r.status == 201, r
        assert r.elapsed <= 1.0
        ups = r.json["plan"]["upgrades"]
        bad = self.violations(day, slots, ups)
        assert not bad, (day, slots, bad, len(ups))
        # record the plan in the model without running the model's own (slow, exact) starting-policy search
        self.m.plans[day] = {"day": day, "slots": slots, "upgrades": ups}
        if day > self.m.highest:
            self.m.snaps[self.m.highest] = self.m._snapshot()
            self.m.highest = day
        return r


def rq(pkg, lo, hi):
    return {"package": pkg, "range": {"introduced": lo, "fixed": hi}}


def ver(n):
    return "%d.0.0" % n


ALL_DEPS = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 61)]


@pytest.mark.parametrize("depth", [3, 5, 8, 12, 16])
@pytest.mark.parametrize("slots_delta", [-1, 0, 3])
def test_deep_lockstep_chain(depth, slots_delta):
    """c0 -> c1 -> ... -> c{n-1}; version k of c_i requires c_{i+1} in [k, k+1).  The advisory on the deepest package
    forces the whole chain to move together (n upgrades, n slots)."""
    w = World(ALL_DEPS[:2])
    rows = []
    for i in range(depth):
        for k in (1, 2):
            rq_ = [] if i == depth - 1 else [rq("c%d" % (i + 1), ver(k), ver(k + 1))]
            rows.append({"ecosystem": "wren", "package": "c%d" % i, "version": ver(k), "day": 0, "requires": rq_})
    w.release_many(rows)
    for did in ("d001", "d002"):
        w.post("/deployments/%s/scans" % did, SCAN, {"day": 1, "packages": [{"ecosystem": "wren", "package": "c%d" % i, "version": ver(1)} for i in range(depth)]})
    w.post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "c%d" % (depth - 1), "ranges": [rq("x", None, ver(2))["range"]], "severity": 90, "likelihood": 5, "day": 1})
    slots = max(0, depth + slots_delta)
    r = w.plan_checked(7, slots)
    n = len(r.json["plan"]["upgrades"])
    if slots >= depth:
        assert n >= depth                          # at least one deployment's whole chain
    else:
        assert n == 0
    if slots >= depth:
        assert n == 2 * depth                      # the second deployment joins the same slots at no cost


@pytest.mark.parametrize("depth,versions", [(4, 100), (6, 60), (3, 100)])
def test_deep_chain_many_candidate_versions(depth, versions):
    """version k of c_i requires c_{i+1} in [k, k+1): 100 versions per package; the advisory forces moving from a low
    version to any of the versions >= 50: lock-step sets of `depth` upgrades exist for every target"""
    w = World(ALL_DEPS[:3])
    rows = []
    for i in range(depth):
        for k in range(1, versions + 1):
            rq_ = [] if i == depth - 1 else [rq("c%d" % (i + 1), ver(k), ver(k + 1))]
            rows.append({"ecosystem": "wren", "package": "c%d" % i, "version": ver(k), "day": 0, "requires": rq_})
    w.release_many(rows)
    for did in ("d001", "d002", "d003"):
        w.post("/deployments/%s/scans" % did, SCAN, {"day": 1, "packages": [{"ecosystem": "wren", "package": "c%d" % i, "version": ver(1)} for i in range(depth)]})
    w.post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "c%d" % (depth - 1), "ranges": [{"introduced": None, "fixed": ver(versions // 2)}], "severity": 70, "likelihood": 5, "day": 1})
    for day, slots in ((7, depth), (14, depth - 1), (21, 1000)):
        w.plan_checked(day, slots)


@pytest.mark.parametrize("n_dep", [20, 60])
def test_many_deployments_share_one_bundle(n_dep):
    """every deployment needs the same 4-package bundle: with exactly 4 slots all of them must be upgraded (shared slots)"""
    w = World(ALL_DEPS[:n_dep])
    rows = []
    for i in range(4):
        for k in (1, 2):
            rq_ = [] if i == 3 else [rq("c%d" % (i + 1), ver(k), ver(k + 1))]
            rows.append({"ecosystem": "wren", "package": "c%d" % i, "version": ver(k), "day": 0, "requires": rq_})
    w.release_many(rows)
    for d in ALL_DEPS[:n_dep]:
        w.post("/deployments/%s/scans" % d["deployment_id"], SCAN, {"day": 1, "packages": [{"ecosystem": "wren", "package": "c%d" % i, "version": ver(1)} for i in range(4)]})
    w.post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren", "package": "c3", "ranges": [{"introduced": None, "fixed": ver(2)}], "severity": 80, "likelihood": 5, "day": 1})
    r = w.plan_checked(7, 4)
    assert len(r.json["plan"]["upgrades"]) == 4 * n_dep
    r = w.plan_checked(8, 3)
    assert r.json["plan"]["upgrades"] == []


@pytest.mark.parametrize("seed", range(int(os.environ.get("ATTACK_SEEDS", "12"))))
def test_random_crowded_worlds(seed):
    """many packages with many versions and crossing requirements, 12 deployments, advisories everywhere"""
    r = random.Random(1000 + seed)
    P = r.randint(8, 14)
    V = r.randint(6, 25)
    w = World(ALL_DEPS[:12])
    rows = []
    for i in range(P):
        for k in range(1, V + 1):
            reqs = []
            for dep in r.sample([j for j in range(P) if j != i], r.randint(0, 3)):
                lo = max(1, k - r.randint(0, 4)); hi = lo + r.randint(1, 6)
                reqs.append(rq("q%d" % dep, ver(lo) if r.random() < 0.8 else None, ver(hi) if r.random() < 0.8 else None))
            rows.append({"ecosystem": "wren", "package": "q%d" % i, "version": ver(k), "day": 0, "requires": reqs})
    w.release_many(rows)
    for d in ALL_DEPS[:12]:
        pk = [("q%d" % i, ver(r.randint(1, max(1, V // 2)))) for i in r.sample(range(P), r.randint(4, P))]
        w.post("/deployments/%s/scans" % d["deployment_id"], SCAN, {"day": 1, "packages": [{"ecosystem": "wren", "package": p, "version": v} for p, v in pk]})
    for a in range(10):
        w.post("/advisories", FEED, {"advisory_id": "A%d" % a, "ecosystem": "wren", "package": "q%d" % r.randrange(P), "ranges": [{"introduced": None, "fixed": ver(r.randint(V // 2, V))}], "severity": r.randint(30, 99), "likelihood": 5, "day": 1})
    day = 1
    for slots in (4, 8, 15, 40, 1000):
        day += 1
        resp = w.plan_checked(day, slots)
        by = {}
        for u in resp.json["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for did, ch in by.items():
            cur = {p["package"]: p["version"] for p in w.m._dep_out(w.m.deployments[did])["packages"]}
            cur.update(ch)
            w.post("/deployments/%s/scans" % did, SCAN, {"day": day, "packages": [{"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(cur.items())]})
