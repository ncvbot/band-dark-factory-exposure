"""Concurrent requests (up to 50 in flight)."""
import concurrent.futures as cf
import json
import random
import pytest
from conftest import *

N = 50


def par(fn, items, workers=N):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fn, items))


def test_same_release_different_keys_exactly_one_wins():
    res = par(lambda i: rel("libz", "1.0.0", day=0), range(N))
    codes = sorted(r.status for r in res)
    assert codes == [201] + [409] * (N - 1), codes
    assert all(r.code == "already_released" for r in res if r.status == 409)


def test_same_advisory_id_exactly_one_wins():
    must(rel("libz", "1.0.0"), 201)
    res = par(lambda i: adv("A1", "libz", [(None, None)], sev=i % 100), range(N))
    assert sorted(r.status for r in res) == [201] + [409] * (N - 1)
    assert all(r.code == "already_exists" for r in res if r.status == 409)
    win = [r for r in res if r.status == 201][0].json["advisory"]
    assert get("/advisories/A1", OPS).json["advisory"] == win


def test_exploited_exactly_once():
    must(adv("A1", "libz", [(None, None)]), 201)
    res = par(lambda i: exploit("A1", 5 + i % 3), range(30))
    ok = [r for r in res if r.status == 200]
    # day ordering races can make some refusals stale_time; exactly one flag may succeed
    assert len(ok) == 1, [r.raw for r in res]
    assert all(r.code in ("already_exploited", "stale_time") for r in res if r.status != 200)
    assert get("/advisories/A1", OPS).json["advisory"]["exploited_day"] == ok[0].json["advisory"]["exploited_day"]


def test_one_plan_per_day():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75), 201)
    res = par(lambda i: plan(7, 5), range(N))
    assert sorted(r.status for r in res) == [201] + [409] * (N - 1)
    assert all(r.code == "already_planned" for r in res if r.status == 409)


def test_same_key_replays_are_identical():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75), 201)
    res = par(lambda i: plan(7, 5, key="same-plan-key"), range(N))
    assert all(r.status == 201 for r in res)
    assert len({json.dumps(r.json, sort_keys=True) for r in res}) == 1


def test_concurrent_scans_final_state_is_one_of_them():
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0"])
    rels("libx", ["1.0.0", "1.1.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=60), 201)
    must(adv("A2", "libx", [(None, "1.1.0")], sev=60), 201)
    variants = [
        [("libz", "1.0.0")], [("libz", "1.3.0"), ("libx", "1.0.0")], [("libx", "1.1.0")], [],
        [("libz", "1.1.0"), ("libx", "1.0.0")], [("libz", "1.2.0")],
    ]
    res = par(lambda i: scan("d1", variants[i % len(variants)], 1), range(N))
    assert all(r.status == 200 for r in res)
    final = [(p["package"], p["version"]) for p in dep_get("d1")["packages"]]
    assert sorted(final) in [sorted(v) for v in variants]
    # exposures consistent with the final package list
    expect = set()
    d = dict(final)
    if "libz" in d and d["libz"] in ("1.0.0", "1.1.0"):
        expect.add("A1")
    if "libx" in d and d["libx"] == "1.0.0":
        expect.add("A2")
    assert {e["advisory_id"] for e in exp_list()} == expect
    s = summary()
    assert s["open_exposures"] == len(expect)


def test_concurrent_publish_vs_scan_consistency():
    """advisories published while deployments are scanned: every (deployment, advisory) pair
    that holds in the end must be an open exposure, and nothing else."""
    rels("libz", ["1.0.0", "1.1.0", "1.2.0"])
    advs = ["A%02d" % i for i in range(20)]
    jobs = []
    for a in advs:
        jobs.append(("adv", a))
    for d in ("d1", "d10", "d2", "d3"):
        for v in ("1.0.0", "1.2.0", "1.1.0"):
            jobs.append(("scan", d, v))
    random.Random(7).shuffle(jobs)
    def run(j):
        if j[0] == "adv":
            return adv(j[1], "libz", [("1.0.0", "1.2.0")], sev=50)
        return scan(j[1], [("libz", j[2])], 0)
    res = par(run, jobs)
    assert all(r.status in (200, 201) for r in res), [r for r in res if r.status not in (200, 201)][:3]
    running = {d: dep_get(d)["packages"][0]["version"] for d in ("d1", "d10", "d2", "d3")}
    exposed = {d for d, v in running.items() if v in ("1.0.0", "1.1.0")}
    got = {(e["deployment_id"], e["advisory_id"]) for e in exp_list(limit=500)}
    assert got == {(d, a) for d in exposed for a in advs}


def test_concurrent_days_never_go_backwards():
    days = list(range(1, 41)) * 2
    random.Random(3).shuffle(days)
    cnt = {"i": 0}
    def run(d):
        return post("/plans", OPS, {"day": d, "slots": 1}), d
    res = par(run, days)
    accepted = [d for r, d in res if r.status == 201]
    others = [(r.code, d) for r, d in res if r.status != 201]
    assert all(c in ("stale_time", "already_planned") for c, _ in others), others
    assert len(accepted) == len(set(accepted))
    assert summary()["day"] == max(accepted) == 40
    assert_err(plan(39, 1), 409, "stale_time")
    # every accepted day was a first-time plan for that day; each day accepted at most once
    for d in set(days):
        # either accepted or refused as stale/already_planned
        pass


def test_concurrent_mixed_requests_no_5xx_and_consistent_reads():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75), 201)
    stop = {"v": False}
    def writer(i):
        out = []
        for j in range(15):
            out.append(scan("d1", [("libz", "1.0.0" if (i + j) % 2 else "1.2.0")], 1))
            out.append(change("d1", 1, criticality=1 + (i + j) % 5))
        return out
    def reader(i):
        out = []
        for j in range(15):
            out.append(get("/exposures", OPS))
            out.append(get("/summary", OPS))
            out.append(get("/deployments/d1", T1))
        return out
    with cf.ThreadPoolExecutor(N) as ex:
        fs = [ex.submit(writer, i) for i in range(20)] + [ex.submit(reader, i) for i in range(30)]
        allr = [r for f in fs for r in f.result()]
    assert all(r.status < 500 for r in allr)
    assert all(r.status == 200 for r in allr), [r for r in allr if r.status != 200][:3]
    # summary agrees with exposures at rest
    s = summary(); e = exp_list(limit=500)
    assert s["open_exposures"] == len(e)
    assert s["risk"] == sum(dep_get(x["deployment_id"])["criticality"] * 75 for x in e)


def test_reads_consistent_during_writes():
    """A scan changes version AND exposures atomically: a reader must never see the new version
    with the old exposure or vice versa."""
    rels("libz", ["1.0.0", "1.2.0"])
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75), 201)
    must(scan("d1", [("libz", "1.0.0")], 0), 200)
    bad = []
    def writer(i):
        for j in range(30):
            v = "1.2.0" if j % 2 == 0 else "1.0.0"
            scan("d1", [("libz", v)], 0)
    def reader(i):
        for j in range(40):
            r = get("/exposures", OPS, query={"deployment_id": "d1"})
            ex = r.json["exposures"]
            for e in ex:
                if e["version"] != "1.0.0":
                    bad.append(e)
    with cf.ThreadPoolExecutor(20) as ex:
        fs = [ex.submit(writer, i) for i in range(5)] + [ex.submit(reader, i) for i in range(15)]
        [f.result() for f in fs]
    assert not bad, bad[:3]


def test_50_in_flight_reads_under_1s():
    standard_fleet()
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=75), 201)
    res = par(lambda i: get("/exposures", OPS), range(200), workers=50)
    assert all(r.status == 200 and r.elapsed <= 1.0 for r in res)
