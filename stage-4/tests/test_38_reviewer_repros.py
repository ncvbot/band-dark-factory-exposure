"""Regression tests for the reviewer's defect D1 (rule 4 exactness within stated volumes).

Repro A (/home/kevin/band/band-work/exposure/review-f/t46.py): one deployment, chains c0..c{NP-1} of 8..20 versions, release
c_i@1.k.0 requires c_{i+1} in [1.(k-2).0, 1.(k+3).0); every package runs at 1.k0.0; an advisory on the deepest package
below 1.half.0; slots 1000: whenever a consistent set exists (checked with the exact oracle) the plan must not be empty.

Repro B (t44b.py): up to 300 deployments run a chain c0..c{NP-1} of NV versions; requirement ranges either exact
(c_i@k requires c_{i+1} in [k, k+1)) or windowed; the advisory on the deepest package; slots 1000.  Every deployment that
can be served must be served (the set found for one is offered to the others at no extra slot) and the cold plan takes
<= 0.5 s."""
import concurrent.futures as cf
import os
import random
import sys
import time

import pytest

from conftest import *
import closure_path  # noqa: F401
import closure

V = lambda k: "1.%d.0" % k


def build_chain(deps, NP, NV, mode, running_k, half, eco="wren"):
    reset(world(deployments=deps))
    def rq(p, k):
        if p + 1 >= NP:
            return []
        lo, hi = (k, k + 1) if mode == "exact" else (max(0, k - 2), k + 3)
        return [{"package": "c%d" % (p + 1), "range": {"introduced": V(lo), "fixed": V(hi)}}]
    rows = [{"ecosystem": eco, "package": "c%d" % p, "version": V(k), "day": 0, "requires": rq(p, k)} for p in range(NP) for k in range(NV)]
    def one(row):
        return call("POST", "/releases", FEED, row, key="rr-%s-%s" % (row["package"], row["version"]))
    with cf.ThreadPoolExecutor(30) as ex:
        assert all(r.status == 201 for r in ex.map(one, rows))
    def sc(d):
        return call("POST", "/deployments/%s/scans" % d["deployment_id"], SCAN,
                    {"day": 1, "packages": [{"ecosystem": eco, "package": "c%d" % p, "version": V(running_k[d["deployment_id"]])} for p in range(NP)]},
                    key="rr-scan-" + d["deployment_id"])
    with cf.ThreadPoolExecutor(30) as ex:
        assert all(r.status == 200 for r in ex.map(sc, deps))
    r = call("POST", "/advisories", FEED, {"advisory_id": "A1", "ecosystem": eco, "package": "c%d" % (NP - 1),
                                           "ranges": [{"introduced": None, "fixed": V(half)}], "severity": 80, "likelihood": 1, "day": 1}, key="rr-adv")
    assert r.status == 201


def exists(NP, NV, k0, mode, half):
    """exact oracle: does a consistent set that closes the exposure exist for a deployment running every package at 1.k0.0?"""
    keys = [("wren", "c%d" % i) for i in range(NP)]
    running = {k: k0 for k in keys}
    cand = {k: list(range(k0 + 1, NV)) for k in keys}

    def needs(k, v):
        i = int(k[1][1:])
        if i + 1 >= NP:
            return []
        lo, hi = (v, v + 1) if mode == "exact" else (max(0, v - 2), v + 3)
        return [(keys[i + 1], (lambda lo, hi: lambda x: lo <= x < hi)(lo, hi), (lo, hi))]
    d = closure.Deployment(running, cand, needs)
    got = d.find_sets(keys[-1], list(range(max(half, k0 + 1), NV)), max_size=NP + 2, budget=300000, deepen=False)
    return bool(got)


@pytest.mark.parametrize("NP", [3, 4, 5, 6])
@pytest.mark.parametrize("NV", [8, 12, 20])
def test_repro_a_single_deployment_chain(NP, NV):
    half = NV // 2
    dep = {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}
    for k0 in range(0, half):
        if not exists(NP, NV, k0, "window", half):
            continue
        build_chain([dep], NP, NV, "window", {"d1": k0}, half)
        r = plan(2, 1000)
        assert r.status == 201 and r.elapsed <= 0.5, r.elapsed
        assert r.json["plan"]["upgrades"], "NP=%d NV=%d k0=%d: a consistent closing set exists but the plan is empty" % (NP, NV, k0)
        # the plan's set closes the exposure and every requirement holds after the upgrades: carry it out and look
        ups = {u["package"]: u["version"] for u in r.json["plan"]["upgrades"]}
        pk = [("wren", "c%d" % p, ups.get("c%d" % p, V(k0))) for p in range(NP)]
        assert scan("d1", pk, 3).status == 200
        assert exp_list() == []


@pytest.mark.timing
@pytest.mark.parametrize("ND,NP,NV,mode", [(300, 10, 20, "exact"), (300, 30, 100, "exact"), (300, 10, 100, "window"), (5, 5, 20, "window"), (300, 6, 30, "window")])
def test_repro_b_fleet_every_servable_deployment_is_served(ND, NP, NV, mode):
    rnd = random.Random(1)
    deps = [{"deployment_id": "d%03d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(ND)]
    half = NV // 2
    ks = {d["deployment_id"]: rnd.randint(0, half - 1) for d in deps}
    build_chain(deps, NP, NV, mode, ks, half)
    r = plan(2, 1000)
    assert r.status == 201 and r.elapsed <= 0.5, r.elapsed
    served = {u["deployment_id"] for u in r.json["plan"]["upgrades"]}
    cache = {}
    unserved_servable = []
    for d in deps:
        k0 = ks[d["deployment_id"]]
        if d["deployment_id"] in served:
            continue
        if k0 not in cache:
            cache[k0] = exists(NP, NV, k0, mode, half)
        if cache[k0]:
            unserved_servable.append((d["deployment_id"], k0))
    assert not unserved_servable, unserved_servable[:5]
    slots_used = len({(u["package"], u["version"]) for u in r.json["plan"]["upgrades"]})
    assert slots_used <= 1000
