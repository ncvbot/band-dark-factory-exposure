"""Brute-force oracle tests for stage-3/app/closure.py (no HTTP, no service)."""
import itertools
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
import closure  # noqa: E402

K = lambda n: ("wren", "p%d" % n)


def make_case(seed):
    r = random.Random(seed)
    P = r.randint(2, 5)
    V = r.randint(1, 4)
    keys = [K(i) for i in range(P)]
    running = {k: r.randint(0, 2) for k in keys}
    candidates = {k: list(range(running[k] + 1, running[k] + 1 + r.randint(0, V))) for k in keys}
    table = {}
    for k in keys:
        for v in [running[k]] + candidates[k]:
            reqs = []
            for dep in r.sample(keys, r.randint(0, min(2, P))):
                if dep == k:
                    continue
                lo = r.choice([None, r.randint(0, 5)])
                hi = r.choice([None, (lo or 0) + r.randint(1, 4)])
                reqs.append((dep, (lo, hi)))
            table[(k, v)] = reqs

    def needs(k, v):
        out = []
        for dep, (lo, hi) in table[(k, v)]:
            out.append((dep, (lambda lo, hi: lambda x: (lo is None or x >= lo) and (hi is None or x < hi))(lo, hi), (lo, hi)))
        return out
    return running, candidates, needs, table, keys


def consistent(running, table, upgrades):
    """independent implementation of the consistency rule"""
    after = dict(running)
    after.update(upgrades)
    for k, v in after.items():
        for dep, (lo, hi) in table[(k, v)]:
            if k in upgrades or dep in upgrades:
                x = after.get(dep)
                if x is None or not ((lo is None or x >= lo) and (hi is None or x < hi)):
                    return False
    return True


def brute(running, candidates, table, key, targets, fixed, accept, max_size):
    """all consistent sets containing one upgrade of key to a target, at most max_size upgrades, by size"""
    others = [k for k in candidates if k != key and k not in fixed and candidates[k]]
    best = {}
    for t in targets:
        for r in range(0, len(others) + 1):
            for combo in itertools.combinations(others, r):
                if 1 + r > max_size:
                    continue
                for vs in itertools.product(*[candidates[k] for k in combo]):
                    chosen = {key: t, **dict(zip(combo, vs))}
                    if accept is not None and not accept(chosen):
                        continue
                    allup = dict(fixed)
                    allup.update(chosen)
                    if consistent(running, table, allup):
                        best.setdefault(len(chosen), []).append(chosen)
    return best


@pytest.mark.parametrize("seed", range(400))
def test_matches_brute_force(seed):
    running, candidates, needs, table, keys = make_case(seed)
    r = random.Random(seed * 7 + 1)
    key = r.choice([k for k in keys if candidates[k]] or [None])
    if key is None:
        pytest.skip("no upgradable package")
    targets = [v for v in candidates[key] if r.random() < 0.7] or candidates[key][:1]
    fixed = {}
    for k in keys:
        if k != key and candidates[k] and r.random() < 0.2:
            fixed[k] = r.choice(candidates[k])
    accept = None
    if r.random() < 0.3:
        cap = r.randint(1, 3)
        accept = lambda e, cap=cap: len(e) <= cap
    d = closure.Deployment(running, candidates, needs)
    got = d.find_sets(key, targets, fixed=fixed, accept=accept, limit=10, max_size=len(keys))
    want = brute(running, candidates, table, key, targets, fixed, accept, len(keys))
    if not want:
        assert got == [], (seed, got)
        return
    smallest = min(want)
    assert got, (seed, "no set found, brute force has size", smallest)
    assert len(got[0]) == smallest, (seed, got[0], smallest)
    sizes = [len(s) for s in got]
    assert sizes == sorted(sizes)
    seen = set()
    for s in got:
        up = dict(s)
        assert len(up) == len(s)                                     # no package twice
        assert up[key] in targets
        assert not (set(up) & set(fixed))
        assert all(v in candidates[k] for k, v in up.items())
        assert consistent(running, table, {**fixed, **up})
        if accept:
            assert accept(up)
        fs = frozenset(up.items())
        assert fs not in seen
        seen.add(fs)
        assert list(s) == sorted(s, key=lambda kv: kv[0])


def test_spec_example():
    V = lambda s: tuple(int(x) for x in s.split("."))
    inside = lambda lo, hi: (lambda v: (lo is None or V(v) >= V(lo)) and (hi is None or V(v) < V(hi)))
    L, A, W = K(0), K(1), K(2)
    running = {L: "1.0.0", A: "1.0.0", W: "1.0.0"}
    cand = {L: ["1.1.0", "2.0.0"], A: ["2.0.0"], W: ["2.0.0"]}
    reqs = {(A, "1.0.0"): [(L, inside(None, "1.1.0"))], (A, "2.0.0"): [(L, inside("1.1.0", None))],
            (W, "1.0.0"): [(L, inside(None, "1.1.0"))], (W, "2.0.0"): [(L, inside("1.1.0", "2.0.0"))]}
    d = closure.Deployment(running, cand, lambda k, v: reqs.get((k, v), ()))
    got = d.find_sets(L, ["1.1.0", "2.0.0"])
    assert got == [((L, "1.1.0"), (A, "2.0.0"), (W, "2.0.0"))]
    assert d.find_sets(L, ["1.1.0", "2.0.0"], max_size=2) == []
    assert d.find_sets(L, ["1.1.0", "2.0.0"], accept=lambda e: len(e) <= 2) == []
    assert d.find_sets(L, ["2.0.0"]) == []                              # libz 2.0.0 breaks the worker
    assert d.broken({L: "2.0.0"}) and d.broken({L: "1.1.0"}) and not d.broken({L: "1.1.0", A: "2.0.0", W: "2.0.0"})
    assert d.broken({L: "1.1.0", A: "2.0.0"})                            # worker 1.0.0 requires libz < 1.1.0
    # api and worker already planned (fixed): libz alone completes the set
    assert d.find_sets(L, ["1.1.0"], fixed={A: "2.0.0", W: "2.0.0"}) == [((L, "1.1.0"),)]


def test_requirement_on_a_package_that_is_not_run_is_broken():
    inside = lambda v: True
    A, B = K(0), K(1)
    d = closure.Deployment({A: 1}, {A: [2]}, lambda k, v: [(B, inside)] if (k, v) == (A, 2) else [])
    assert d.broken({A: 2}) and d.find_sets(A, [2]) == []
    d2 = closure.Deployment({A: 1, B: 1}, {A: [2]}, lambda k, v: [(B, inside)] if (k, v) == (A, 2) else [])
    assert d2.find_sets(A, [2]) == [((A, 2),)]


def test_already_broken_unrelated_requirements_are_ignored():
    A, B, C = K(0), K(1), K(2)
    nothing = lambda v: False
    d = closure.Deployment({A: 1, B: 1, C: 1}, {A: [2]}, lambda k, v: [(C, nothing)] if k == B else [])   # B->C broken already, unrelated
    assert d.find_sets(A, [2]) == [((A, 2),)]
    assert not d.broken({A: 2})


def test_cycle_and_mutual_requirements():
    A, B = K(0), K(1)
    ge = lambda n: (lambda v: v >= n)
    # A v needs B >= v ; B v needs A >= v: they must move together
    d = closure.Deployment({A: 1, B: 1}, {A: [2, 3], B: [2, 3]},
                           lambda k, v: [((B if k == A else A), ge(v))])
    got = d.find_sets(A, [2, 3], limit=5)
    assert got[0] == ((A, 2), (B, 2))
    assert all(len(s) == 2 for s in got)
