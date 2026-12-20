"""Stage 3: random dependency worlds (libraries with clients whose requirements bracket the library versions),
plans of random sizes validated by the reference model (rules 3 and 4, exact), carried out, repeated."""
import os
import random
import pytest
from conftest import *
from helpers_model import Twin

LIBS = ["liba", "libb", "libc"]


def v(n):
    return "%d.0.0" % n


@pytest.mark.parametrize("seed", range(int(os.environ.get("FUZZ_SEEDS", "30"))))
def test_random_bundle_worlds(seed):
    r = random.Random(seed)
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1" if i % 2 else "t2", "criticality": 1 + (i + seed) % 5,
             "windows": sorted(r.sample(range(7), r.randint(2, 7)))} for i in range(1, 5)]
    t = Twin(world(deployments=deps))
    clients = {}
    nlib = r.randint(1, 3)
    for lib in LIBS[:nlib]:
        for n in range(1, r.randint(3, 5) + 1):
            t.release(lib, v(n))
        top = max(int(x["version"][0]) for x in t.m.releases[("wren", lib)])
        clients[lib] = []
        for c in range(r.randint(1, 3)):
            cname = "c%s%d" % (lib[-1], c)
            clients[lib].append(cname)
            for n in range(1, r.randint(2, 4) + 1):
                lo = r.choice([None, r.randint(1, top)])
                hi = r.choice([None, (lo or 1) + r.randint(1, 3)])
                t.release(cname, v(n), [{"package": lib, "range": {"introduced": v(lo) if lo else None, "fixed": v(hi) if hi else None}}])
    day = 1
    for d in range(1, 5):
        pk = []
        for lib in LIBS[:nlib]:
            if r.random() < 0.9:
                top = max(int(x["version"][0]) for x in t.m.releases[("wren", lib)])
                pk.append((lib, v(r.randint(1, max(1, top - 1)))))
                for cname in clients[lib]:
                    if r.random() < 0.8:
                        topc = max(int(x["version"][0]) for x in t.m.releases[("wren", cname)])
                        pk.append((cname, v(r.randint(1, topc))))
        t.scan("d%d" % d, pk, day)
    for i, lib in enumerate(LIBS[:nlib] + [c for cs in clients.values() for c in cs][: 2]):
        top = max(int(x["version"][0]) for x in t.m.releases[("wren", lib)])
        t.advisory("A%d" % i, lib, None, v(r.randint(2, top + 1)), day, sev=r.choice([30, 60, 95]))
    for _ in range(8):
        day += r.randint(1, 2)
        slots = r.choice([0, 1, 2, 3, 4, 6, 10, 1000])
        resp = t.plan(day, slots)
        if r.random() < 0.9:
            t.carry(resp, day)
        if r.random() < 0.3:
            lib = r.choice(LIBS[:nlib])
            n = 1 + max(int(x["version"][0]) for x in t.m.releases[("wren", lib)])
            t.release(lib, v(n), day=day)
            for cname in clients[lib]:
                if r.random() < 0.5:
                    t.release(cname, v(1 + max(int(x["version"][0]) for x in t.m.releases[("wren", cname)])),
                              [{"package": lib, "range": {"introduced": v(n), "fixed": None}}], day=day)
        t.get("/summary", "ops")
        t.get("/exposures", "ops", {"limit": 500})
    for d in range(1, day + 1, 2):
        t.get("/summary", "ops", {"as_of": d})
        t.get("/exposures", "ops", {"limit": 500, "as_of": d})
