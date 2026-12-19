"""Worst-case timing of stage-3/app/closure.py: 30 packages per deployment, 100 candidate versions per package."""
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))
import closure  # noqa: E402

K = lambda n: ("wren", "p%02d" % n)


def worst(seed, P=30, V=100, spread=True):
    r = random.Random(seed)
    keys = [K(i) for i in range(P)]
    running = {k: 0 for k in keys}
    cand = {k: list(range(1, V + 1)) for k in keys}
    table = {}
    for i, k in enumerate(keys):
        for v in range(0, V + 1):
            reqs = []
            for dep in r.sample(keys[:i] + keys[i + 1:], 3):
                if spread:
                    lo = max(0, v - r.randint(0, 30)); hi = lo + r.randint(1, 50)
                else:
                    lo, hi = None, None
                reqs.append((dep, lo, hi))
            table[(k, v)] = reqs

    memo = {}

    def needs(k, v):                      # a caller memoises its predicates (one object per release requirement)
        if (k, v) not in memo:
            memo[(k, v)] = [(d, (lambda lo, hi: lambda x: (lo is None or x >= lo) and (hi is None or x < hi))(lo, hi), (lo, hi)) for d, lo, hi in table[(k, v)]]
        return memo[(k, v)]
    for k in keys:
        for v in range(0, V + 1):
            needs(k, v)
    return running, cand, needs, keys


def test_worst_case_under_50ms_each_after_setup():
    worst_ms = 0.0
    setup_ms = []
    for seed in range(5):
        running, cand, needs, keys = worst(seed)
        t0 = time.perf_counter()
        d = closure.Deployment(running, cand, needs)
        d._universe()
        setup_ms.append((time.perf_counter() - t0) * 1000)
        for key in keys[:10]:
            targets = list(range(50, 101))
            best = 1e9
            for _ in range(3):                       # best of three: the machine may be busy with other work
                t0 = time.perf_counter()
                d.find_sets(key, targets, limit=1)
                best = min(best, (time.perf_counter() - t0) * 1000)
            worst_ms = max(worst_ms, best)
    assert worst_ms < 50, worst_ms
    assert max(setup_ms) < 50, setup_ms


def test_unsatisfiable_exhausts_budget_quickly():
    running, cand, needs, keys = worst(11)
    d = closure.Deployment(running, cand, needs)
    d._universe()
    t0 = time.perf_counter()
    d.find_sets(keys[0], [100], limit=3, max_size=8)
    assert (time.perf_counter() - t0) * 1000 < 250
