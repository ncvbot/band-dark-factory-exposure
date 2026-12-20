"""Stage 4 differential fuzz: random request streams (releases, scans incl. late ones, advisories, amendments, withdrawals, exploit flags with
since, acceptances, changes, plans carried out or failed) against reference/model4.py; every status and body must agree, and every
as_of x known view is compared at the end (exposures, summary, deployments)."""
import os
import random
import pytest
from conftest import *
from helpers_model import Twin

NSEEDS = int(os.environ.get("FUZZ_SEEDS_DIFF", "30"))
PKGS = ["pa", "pb", "pc"]
ECO = "wren"
V = lambda k: "1.%d.0" % k


def gen(seed):
    r = random.Random(40000 + seed)
    tw = Twin()
    day = 0
    nrel = {p: 0 for p in PKGS}
    advs = []
    deps = ["d1", "d10", "d2", "d3"]
    for p in PKGS:                                              # a base of releases on day 0
        for k in range(1, 5):
            tw.release(p, V(k), day=0)
            nrel[p] = k
    steps = r.randint(25, 60)
    for _ in range(steps):
        op = r.random()
        if op < 0.30:                                            # a (possibly late) scan
            did = r.choice(deps)
            sd = max(0, day - r.choice([0, 0, 0, 1, 3, 7, 14, 15, 20])) if r.random() < 0.5 else day
            pk = [(p, V(r.randint(1, nrel[p]))) for p in PKGS if r.random() < 0.7]
            tw.scan(did, pk, sd, eco=ECO)
        elif op < 0.42:                                          # new release
            p = r.choice(PKGS)
            nrel[p] += 1
            day += r.choice([0, 0, 1])
            tw.release(p, V(nrel[p]), day=day)
        elif op < 0.55:                                          # advisory
            aid = "A%d" % len(advs)
            advs.append(aid)
            day += r.choice([0, 1, 2])
            lo = r.randint(1, 3)
            tw.advisory(aid, r.choice(PKGS), V(lo) if r.random() < 0.8 else None, V(lo + r.randint(1, 3)), day, sev=r.choice([10, 39, 40, 69, 70, 89, 90, 100, r.randint(0, 100)]))
        elif op < 0.68 and advs:                                 # amendment
            day += r.choice([0, 0, 1, 3])
            b = {"day": day}
            if r.random() < 0.6:
                lo = r.randint(1, 3)
                b["ranges"] = [{"introduced": V(lo) if r.random() < 0.8 else None, "fixed": V(lo + r.randint(1, 3))}]
            if r.random() < 0.6 or "ranges" not in b:
                b["severity"] = r.randint(0, 100)
            tw.post("/advisories/%s/amendments" % r.choice(advs), "feed", b)
        elif op < 0.72 and advs:                                 # withdrawal
            day += r.choice([0, 1])
            tw.post("/advisories/%s/withdrawal" % r.choice(advs), "feed", {"day": day})
        elif op < 0.80 and advs:                                 # exploited, maybe since
            day += r.choice([0, 1])
            b = {"day": day}
            if r.random() < 0.6:
                b["since"] = r.randint(0, day)
            tw.post("/advisories/%s/exploited" % r.choice(advs), "feed", b)
        elif op < 0.88 and advs:                                 # acceptance
            day += r.choice([0, 0, 1])
            tw.post("/acceptances", r.choice(["ops", T1, T2]), {"deployment_id": r.choice(deps), "advisory_id": r.choice(advs), "until": day + r.randint(0, 12), "day": day})
        elif op < 0.93:                                          # change
            day += r.choice([0, 1])
            b = {"day": day}
            if r.random() < 0.5:
                b["criticality"] = r.randint(1, 5)
            else:
                b["windows"] = sorted(r.sample(range(7), r.randint(1, 7)))
            tw.post("/deployments/%s/changes" % r.choice(deps), "ops", b)
        else:                                                    # plan, carried out (or not)
            day += r.choice([1, 1, 2])
            resp = tw.plan(day, r.choice([1, 2, 3, 5, 12]))
            if resp.status == 201 and r.random() < 0.6:
                tw.carry(resp, day)
        if r.random() < 0.3:
            tw.get("/exposures", query={"limit": 500})
            tw.get("/summary")
    return tw, day


@pytest.mark.parametrize("seed", range(NSEEDS))
def test_stream_against_the_model(seed):
    tw, day = gen(seed)
    hi = tw.m.highest
    tw.get("/exposures", query={"limit": 500})
    tw.get("/summary")
    for who in (T1, T2):
        tw.get("/exposures", who, query={"limit": 500})
    days = sorted({0, hi, max(0, hi // 2)} | set(range(0, hi + 1, max(1, hi // 8))))
    for a in days:
        tw.get("/exposures", query={"as_of": a, "limit": 500})
        tw.get("/summary", query={"as_of": a})
        for d in ("d1", "d2", "d3"):
            tw.get("/deployments/" + d, query={"as_of": a})
        for k in sorted({a, hi, (a + hi) // 2}):
            tw.get("/exposures", query={"as_of": a, "known": k, "limit": 500})
            tw.get("/summary", query={"as_of": a, "known": k})
    for aid in ("A0", "A1", "A2"):
        tw.get("/advisories/" + aid)
