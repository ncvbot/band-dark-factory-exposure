"""The exactness pass of the planner: rule 4 of stage 3, exactly.

After the planner's own (value-driven) search, `exact_fill` makes sure that a plan which takes fewer than
`slots` slots leaves no open exposure that some set of upgrades of one deployment, which rule 3 allows to be
added together, would close.  It uses `closure.Deployment` (exact mending search, verified against a brute-force
oracle) on the data of the service state.

Work saved:
* deployments with the same running versions share one `closure.Deployment` (same candidates, same requirement
  universe, same classes of interchangeable versions);
* a set found for one deployment is offered first to every other deployment with the same running versions
  (one search serves 300 identical deployments, and when its slots are already taken it costs nothing);
* a failed search is remembered per (signature, advisory, upgrades already planned for the deployment, pass):
  taking more slots only makes a set dearer, so a failure stays a failure;
* pass 1 only accepts sets that need no new slot (they join slots already taken), pass 2 any set that fits;
* a global deadline keeps the whole plan inside its time (the searches are budgeted in nodes too).
"""
import time
from bisect import bisect_right

from .closure import Deployment

DEADLINE = 0.45          # seconds from the start of the plan after which no more searching is started
SMALL_BUDGET = 1500       # search nodes for the cheap search (sets of up to 6 upgrades, fewest first)
FIND_BUDGET = 12000       # search nodes per exposure and pass
MAX_SET = 40             # most upgrades of one deployment in a set


class _Data:
    """Per-plan caches of requirement lists and candidates, shared by all deployments."""

    def __init__(self, state):
        self.state = state
        self.req = {}            # (pk, key) -> tuple of (required pk, inside, ident)
        self.cand = {}           # (pk, running key) -> tuple of candidate keys, oldest first
        self.closure_cache = {}  # shared requirement memo of the closure objects

    def needs(self, pk, key):
        found = self.req.get((pk, key))
        if found is None:
            release = self.state.releases[pk][key]
            found = self.req[(pk, key)] = tuple(
                ((pk[0], name), rng.contains, (rng.introduced, rng.fixed)) for name, rng in release.requires)
        return found

    def candidates(self, pk, running):
        found = self.cand.get((pk, running))
        if found is None:
            order = self.state.release_order.get(pk, ())
            releases = self.state.releases[pk]
            i = bisect_right(order, running)
            found = self.cand[(pk, running)] = tuple(k for k in order[i:] if releases[k].yanked_day is None)
        return found


def _group(dep_id, pk, key):
    return ("u", dep_id, pk) if pk[0] == "plain" else ("s", pk, key)


def exact_fill(state, day, slots, upgrades, started):
    """`upgrades`: the planner's list of (deployment_id, ecosystem, package, version text).  Returns it extended."""
    taken = set()
    fixed = {}                                  # deployment id -> {pk: version key}
    texts = {}                                  # (pk, key) -> text as released
    for dep_id, eco, name, text in upgrades:
        pk = (eco, name)
        key = state.entry(pk, text)[0]
        fixed.setdefault(dep_id, {})[pk] = key
        taken.add(_group(dep_id, pk, key))
    if len(taken) >= slots:
        return upgrades
    data = _Data(state)
    out = list(upgrades)

    # eligible exposures, heaviest first
    todo = []
    for dep_id in state.deployment_ids:
        dep = state.deployments[dep_id]
        if day % 7 not in dep.window_days or dep.frozen_on(day):
            continue
        for adv_id, ex in state.index.by_deployment.get(dep_id, {}).items():
            todo.append((-ex.weight(day), dep_id, adv_id, ex))
    todo.sort(key=lambda t: t[:3])
    if not todo:
        return upgrades

    closures = {}                               # signature -> closure.Deployment

    def closure_of(dep):
        sig = tuple(sorted((pk, entry[0]) for pk, entry in dep.packages.items()))
        c = closures.get(sig)
        if c is None:
            running = {pk: entry[0] for pk, entry in dep.packages.items()}
            cand = {pk: data.candidates(pk, key) for pk, key in running.items()}
            c = closures[sig] = Deployment(running, cand, data.needs, data.closure_cache)
        return sig, c

    failed = {1: set(), 2: set()}
    offered = {}                                # advisory id -> [set found for some deployment] (most recent first)

    def apply(dep_id, found):
        mine = fixed.setdefault(dep_id, {})
        for pk, key in found:
            mine[pk] = key
            taken.add(_group(dep_id, pk, key))
            out.append((dep_id, pk[0], pk[1], state.releases[pk][key].text))

    def try_one(dep_id, adv_id, ex, phase):
        """add a closing set for this exposure if one exists; True when something was added"""
        adv = ex.advisory
        pk = adv.pk
        mine = fixed.get(dep_id, {})
        if pk in mine:
            return False
        dep = state.deployments[dep_id]
        sig, cl = closure_of(dep)
        memo = (sig, adv_id, tuple(sorted(mine.items())))
        if memo in failed[phase]:
            return False
        limit = len(taken) if phase == 1 else slots

        def accept(extra):
            groups = {_group(dep_id, k, v) for k, v in extra.items()}
            return len(taken | groups) <= limit

        # sets already found for another deployment of this advisory: a set that is consistent here costs a search less
        # (and, when its (package, version) slots are taken already, nothing)
        for cached in offered.get(adv_id, ()):
            if any(k in mine for k, _ in cached):
                continue
            if any(v not in cl.candidates.get(k, ()) for k, v in cached):
                continue
            extra = dict(cached)
            if accept(extra) and not cl.broken({**mine, **extra}):
                apply(dep_id, cached)
                return True
        targets = [k for k in cl.candidates.get(pk, ()) if not adv.contains(k)]
        if not targets:
            failed[phase].add(memo)
            return False
        # small sets first (fewest upgrades, cheapest in slots), then any set at all
        sets = cl.find_sets(pk, targets, fixed=mine, accept=accept, limit=1, max_size=6, budget=SMALL_BUDGET)
        if not sets:
            sets = cl.find_sets(pk, targets, fixed=mine, accept=accept, limit=1, max_size=MAX_SET,
                                budget=FIND_BUDGET, deepen=False)
        if not sets:
            failed[phase].add(memo)
            return False
        lst = offered.setdefault(adv_id, [])
        lst.insert(0, sets[0])
        del lst[12:]
        apply(dep_id, sets[0])
        return True

    for phase in (1, 2):
        progress = True
        while progress and len(taken) < slots:
            progress = False
            for _, dep_id, adv_id, ex in todo:
                if len(taken) >= slots:
                    break
                if time.monotonic() - started > DEADLINE:
                    return out
                if phase == 1 and len(taken) >= slots:
                    break
                if try_one(dep_id, adv_id, ex, phase):
                    progress = True
    return out
