"""The exactness pass of the planner: rule 4 of stage 3, exactly where it can be proven within the time cap.

After the planner's own (value-driven) search, `exact_fill` makes sure that a plan which takes fewer than `slots`
slots leaves no open exposure that some set of upgrades of one deployment, which rule 3 allows to be added together,
would close.  It uses `closure.Deployment` (exact mending search, verified against a brute-force oracle).

Order of work (the time cap is spent on what can be served first):
  1. TEMPLATES.  A set found for one deployment is a template for the advisory: it is offered to every other
     deployment with an open exposure to that advisory (a consistency check, no search), first where it needs no new
     slot (its (package, version) slots are taken already), then where it fits.  Templates found earlier (any day,
     cached until a release or yank changes the world) are offered first.
  2. NEW TEMPLATES.  For every advisory that has none, up to TEMPLATE_TRIES deployments with different running
     versions get a cheap pure search (no slot limit, nothing planned); a hit is offered to all at once.
  3. SEARCHES for the exposures still unserved, heaviest first, in rounds of growing node budgets (80, 1200, 9000); an exposure whose pure
     search ends without a set and without running out of budget is PROVEN unclosable and remembered (so it is never
     searched again until a release or yank changes the world); an exposure whose search ran out of budget is
     remembered as unproven and retried in the next round, with a larger budget, while time is left.
A pure search ignores slots and planned upgrades; "no set at all" implies no set in any plan context, because planned
upgrades only move more packages.  A set found by it is applied when it fits the plan, otherwise a search that knows
the planned upgrades and the slot limit follows.

Time: the whole pass takes at most CAP_EXACT seconds (and ends before CAP_TOTAL seconds after the start of the plan).
Remaining named risk: when the cap is hit with unproven exposures left, a closable exposure may stay open although
slots remain (rule 4).  Within the tested volumes (300 deployments, chains of 30 packages x 100 versions, 600
advisories) the cap is hit only on the first plan after a world change and only for exposures that are unclosable but
too expensive to prove; closable ones are served first.
"""
import os
import sys
import time
from bisect import bisect_right

from .closure import Deployment, Universe

CAP_EXACT = 0.25        # seconds for the whole exact pass
CAP_TOTAL = 0.35        # seconds from the start of the plan
TEMPLATE_TRIES = 3      # distinct signatures tried per advisory without a template
SEARCH_BUDGET = 1200    # largest budget of a search in the ordinary rounds (pure() also tries small sets first below it)
RETRY_BUDGET = 9000     # budget of the last round
ROUNDS = (80, 1200, 9000)   # budgets of the successive rounds over all unserved exposures
RETRY_SLICE = 0.06     # seconds per plan for the expensive rounds (larger budgets) together
MAX_SET = 40            # most upgrades of one deployment in a set


class _Data:
    """Per-plan caches of requirement lists and candidates, shared by all deployments."""

    def __init__(self, state):
        self.state = state
        self.req = {}            # (pk, key) -> tuple of (required pk, inside, ident)
        self.cand = {}           # (pk, running key) -> tuple of candidate keys, oldest first
        self.universe = Universe(self.needs, list(state.releases), lambda pk: state.release_order.get(pk, ()), intervals=True)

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


def _store(state):
    """Cache that outlives a plan: proofs and templates stay true until a release or a yank changes the world."""
    # The tables themselves are kept in the stamp (compared with `is`), not their ids: a reset or an import builds
    # new tables, and a freed table's id can be handed to the next one.
    count = (len(state.yanks), sum(len(r) for r in state.releases.values()))
    store = state.__dict__.get("_exact_store")
    if (store is None or store["tables"][0] is not state.releases or store["tables"][1] is not state.release_order
            or store["stamp"] != count):
        store = state.__dict__["_exact_store"] = {"tables": (state.releases, state.release_order), "stamp": count,
                                                  "dead": set(), "unproven": {}, "templates": {}}
    return store


_DEBUG = bool(os.environ.get("EXACT_DEBUG"))


def exact_fill(state, day, slots, upgrades, started):
    """`upgrades`: the planner's list of (deployment_id, ecosystem, package, version text).  Returns it extended."""
    t0 = time.monotonic()
    end = min(t0 + CAP_EXACT, started + CAP_TOTAL)
    taken = set()
    fixed = {}                                  # deployment id -> {pk: version key}
    for dep_id, eco, name, text in upgrades:
        pk = (eco, name)
        key = state.entry(pk, text)[0]
        fixed.setdefault(dep_id, {})[pk] = key
        taken.add(_group(dep_id, pk, key))
    if len(taken) >= slots:
        return upgrades
    todo = []                                   # [weight, deployment id, advisory id, exposure]
    for dep_id in state.deployment_ids:
        dep = state.deployments[dep_id]
        if day % 7 not in dep.window_days or dep.frozen_on(day):
            continue
        for adv_id, ex in state.index.by_deployment.get(dep_id, {}).items():
            todo.append((-ex.weight(day), dep_id, adv_id, ex))
    if not todo:
        return upgrades
    # an exposure whose package the plan already upgrades for that deployment is closed or cannot be touched again
    todo = [t for t in todo if t[3].advisory.pk not in fixed.get(t[1], ())]
    if not todo:
        return upgrades
    todo.sort(key=lambda t: t[:3])
    store = _store(state)
    dead, unproven, templates = store["dead"], store["unproven"], store["templates"]
    data = store.get("data")
    if data is None:
        data = store["data"] = _Data(state)
    out = list(upgrades)
    stats = {"pure": 0, "pure_s": 0.0, "ctx": 0, "ctx_s": 0.0, "try": 0, "try_s": 0.0}
    closures = {}
    pure_memo = {}                              # (signature, advisory id) -> set | None, within this plan
    by_adv = {}
    for item in todo:
        by_adv.setdefault(item[2], []).append(item)
    served = set()                              # (deployment id, advisory id)

    flags = {"late": False, "new": None}

    slice_end = [end]                           # set to a shorter horizon while the expensive rounds run

    def late():
        if time.monotonic() >= end:
            if _DEBUG and not flags["late"]:
                flags["late"] = True
                dbg("LATE")
            return True
        return False

    def over():
        """the time cap, or the slice of the expensive rounds, is used up"""
        return time.monotonic() >= min(end, slice_end[0])

    sig_of = {}

    def closure_of(dep):
        sig = sig_of.get(dep.deployment_id)
        if sig is None:
            sig = sig_of[dep.deployment_id] = tuple(sorted((pk, entry[0]) for pk, entry in dep.packages.items()))
        c = closures.get(sig)
        if c is None:
            running = {pk: entry[0] for pk, entry in dep.packages.items()}
            cand = {pk: data.candidates(pk, key) for pk, key in running.items()}
            c = closures[sig] = Deployment(running, cand, data.needs, universe=data.universe)
        return sig, c

    def apply(dep_id, found):
        mine = fixed.setdefault(dep_id, {})
        for pk, key in found:
            mine[pk] = key
            taken.add(_group(dep_id, pk, key))
            out.append((dep_id, pk[0], pk[1], state.releases[pk][key].text))

    def try_set(item, cached, limit):
        """apply `cached` (a set of (pk, key)) to this exposure's deployment when it is consistent there and fits"""
        _, dep_id, adv_id, ex = item
        mine = fixed.get(dep_id, {})
        if ex.advisory.pk in mine:
            return False
        dep = state.deployments[dep_id]
        _, cl = closure_of(dep)
        run = cl.running
        for k, v in cached:
            r = run.get(k)
            if k in mine or r is None or not v > r:
                return False
        if len(taken | {_group(dep_id, k, v) for k, v in cached}) > limit:
            return False
        if cl.broken({**mine, **dict(cached)}):
            return False
        apply(dep_id, cached)
        return True

    def offer(adv_id, limit_zero):
        """offer the advisory's templates to its unserved exposures; True when something was applied"""
        did = False
        tpls = templates.get(adv_id, ())
        if not tpls:
            return False
        for item in by_adv.get(adv_id, ()):
            if (item[1], adv_id) in served or late():
                continue
            limit = len(taken) if limit_zero else slots
            for t in tpls:
                if try_set(item, t, limit):
                    served.add((item[1], adv_id))
                    did = True
                    break
        return did

    def offer_one(adv_id, tpl):
        """offer one (new) template to the advisory's unserved exposures, heaviest first, where it fits"""
        did = False
        for item in by_adv.get(adv_id, ()):
            if (item[1], adv_id) in served:
                continue
            if late():
                break
            if try_set(item, tpl, slots):
                served.add((item[1], adv_id))
                did = True
        return did

    def remember(adv_id, found):
        """keep the set as a template of the advisory; True when it is a new one"""
        lst = templates.setdefault(adv_id, [])
        new = found not in lst
        if not new:
            lst.remove(found)
        lst.insert(0, found)
        del lst[10:]
        return new

    def pure(item, budget):
        """a set that closes this exposure ignoring slots and planned upgrades, or None (proof recorded)"""
        _, dep_id, adv_id, ex = item
        dep = state.deployments[dep_id]
        sig, cl = closure_of(dep)
        mk = (sig, adv_id)
        if mk in dead:
            return None
        if mk in pure_memo:
            return pure_memo[mk]
        adv = ex.advisory
        pk = adv.pk
        targets = [k for k in cl.candidates.get(pk, ()) if not adv.contains(k)]
        if not targets:
            dead.add(mk)
            pure_memo[mk] = None
            return None
        if unproven.get(mk, 0) >= budget:
            return None
        size = min(MAX_SET, len(cl.candidates))
        _t = time.monotonic()
        stats["pure"] += 1
        # small sets first (fewest upgrades): iterative deepening to 4 upgrades on a slice of the budget, then one
        # depth-first search to the full size on what is left (it finds long lock-step chains in a few dozen nodes)
        small = min(max(budget // 4, 60), 900)
        sets = cl.find_sets(pk, targets, limit=1, max_size=min(size, 4), budget=small, deepen=True)
        if not sets and (cl.exhausted or size > 4):
            sets = cl.find_sets(pk, targets, limit=1, max_size=size, budget=max(budget - small, 60), deepen=False)
        stats["pure_s"] += time.monotonic() - _t
        if sets:
            pure_memo[mk] = sets[0]
            unproven.pop(mk, None)
            return sets[0]
        if cl.exhausted:
            unproven[mk] = max(unproven.get(mk, 0), budget)
        else:
            dead.add(mk)
            unproven.pop(mk, None)
        return None

    def contextual(item, budget):
        """a set that fits the plan as it stands (planned upgrades, slots), by a search that knows both"""
        _, dep_id, adv_id, ex = item
        adv = ex.advisory
        mine = fixed.get(dep_id, {})
        dep = state.deployments[dep_id]
        sig, cl = closure_of(dep)
        targets = [k for k in cl.candidates.get(adv.pk, ()) if not adv.contains(k)]
        if not targets:
            return None

        def accept(extra):
            return len(taken | {_group(dep_id, k, v) for k, v in extra.items()}) <= slots
        sets = cl.find_sets(adv.pk, targets, fixed=mine, accept=accept, limit=1,
                            max_size=min(MAX_SET, len(cl.candidates)), budget=budget, deepen=False)
        return sets[0] if sets else None

    def serve(item, budget):
        _, dep_id, adv_id, ex = item
        if (dep_id, adv_id) in served or ex.advisory.pk in fixed.get(dep_id, {}):
            served.add((dep_id, adv_id))
            return False
        found = pure(item, budget)
        if found is None:
            # not proven unclosable: the plan's own upgrades of this deployment may already carry most of a set
            # (a single upgrade can close what alone needs a long chain), so ask a search that knows them
            sig, _cl = closure_of(state.deployments[dep_id])
            if (sig, adv_id) in dead or not fixed.get(dep_id):
                return False
            found = contextual(item, min(budget, SEARCH_BUDGET))
            if found is None:
                return False
            if remember(adv_id, found):
                flags["new"] = (adv_id, found)
            apply(dep_id, found)
            served.add((dep_id, adv_id))
            return True
        if remember(adv_id, found):
            flags["new"] = (adv_id, found)
        if try_set(item, found, slots):
            served.add((dep_id, adv_id))
            return True
        found = contextual(item, budget)
        if found is None:
            return False
        if remember(adv_id, found):
            flags["new"] = (adv_id, found)
        apply(dep_id, found)
        served.add((dep_id, adv_id))
        return True

    def dbg(tag):
        if _DEBUG:
            print("exact %s t=%.3f served=%d taken=%d templates=%d dead=%d unproven=%d todo=%d stats=%s" % (tag, time.monotonic() - t0, len(served), len(taken), sum(len(v) for v in templates.values()), len(dead), len(unproven), len(todo), {k: round(v, 3) for k, v in stats.items()}), file=sys.stderr, flush=True)
    # 1. templates found earlier (zero-cost joins first, then any that fit)
    for limit_zero in (True, False):
        for adv_id in list(by_adv):
            if late():
                return out
            offer(adv_id, limit_zero)
    dbg("after templates")
    # 2. new templates: cheap pure searches per advisory that has none, in rounds so that the cheapest likely hits of
    #    every advisory come before the expensive attempts of any (an unclosable advisory must not eat the time cap)
    tried_sigs = {}
    for budget, tries in ((250, 1), (1500, TEMPLATE_TRIES)):
        if budget > 250:
            slice_end[0] = time.monotonic() + RETRY_SLICE
        for adv_id, items in by_adv.items():
            if templates.get(adv_id) or len(taken) >= slots:
                continue
            sigs = tried_sigs.setdefault(adv_id, set())
            fresh = 0
            # a set built for the deployment that runs the NEWEST version fits every older one (its upgrades are newer
            # for them too): try those first, then the oldest
            pkey = items[0][3].advisory.pk
            ranked = sorted(items, key=lambda it: state.deployments[it[1]].packages[pkey][0], reverse=True)
            ranked = ranked[:2] + ranked[-1:] + ranked[2:-1] if len(ranked) > 3 else ranked
            for item in ranked:
                if late():
                    return out
                if over():
                    break
                if (item[1], adv_id) in served:
                    continue
                sig, _cl = closure_of(state.deployments[item[1]])
                if sig in sigs or (sig, adv_id) in dead:
                    continue
                if unproven.get((sig, adv_id), 0) >= budget:
                    continue
                sigs.add(sig)
                fresh += 1
                flags["new"] = None
                if serve(item, budget):
                    if flags["new"] is not None:
                        offer_one(*flags["new"])
                    break
                if fresh >= tries:
                    break
    dbg("after new templates")
    # 3. the rest, heaviest first, in rounds of growing budgets: every exposure gets a cheap look before any gets an
    #    expensive one; proven-unclosable exposures are skipped for good, unproven ones wait for the next round
    slice_end[0] = end
    for budget in ROUNDS:
        if budget > ROUNDS[0] and slice_end[0] == end:
            slice_end[0] = time.monotonic() + RETRY_SLICE
        for item in todo:
            if len(taken) >= slots:
                break
            if late():
                return out
            if over():
                break
            _, dep_id, adv_id, ex = item
            if (dep_id, adv_id) in served:
                continue
            sig, _cl = closure_of(state.deployments[dep_id])
            if (sig, adv_id) in dead or unproven.get((sig, adv_id), 0) >= budget:
                continue
            flags["new"] = None
            if serve(item, budget) and flags["new"] is not None:
                offer_one(*flags["new"])
        dbg("round %d" % budget)
    dbg("end")
    if _DEBUG:
        for _, dep_id, adv_id, ex in todo:
            if (dep_id, adv_id) not in served:
                sig, cl = closure_of(state.deployments[dep_id])
                print("  unserved", dep_id, adv_id, "dead" if (sig, adv_id) in dead else "unproven=%s" % unproven.get((sig, adv_id)),
                      "targets", [k for k in cl.candidates.get(ex.advisory.pk, ()) if not ex.advisory.contains(k)][:3], file=sys.stderr, flush=True)
    return out
