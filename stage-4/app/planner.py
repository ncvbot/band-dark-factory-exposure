"""The daily patch plan (spec section 10; stage-1 rules 3 and 4, with the stage-2 slot counting and
the stage-3 consistency of a deployment's upgrades).

Interface: `plan_upgrades(state, day, slots)` -> list of
(deployment_id, ecosystem, package, version text). It only reads the state.

Rules kept: only deployments whose windows include the day and that are not frozen on it; only
packages they run; only released, not yanked versions newer than the running one; one upgrade
per deployment and package; a deployment's upgrades are consistent when carried out together
(see `bundles.py`); the upgrades of one wren/heron/crane package to one version share a slot,
every plain upgrade takes one; slots are filled while any consistent addition can still close an
exposure.

Method. Deployments are independent except for the slots they share. For each deployment the
planner lists *bundles*: consistent sets of upgrades that close an exposure, each with its net
gain (the weight it removes minus the weight of exposures it would open, on the plan's day) and
the slots it needs. Bundles that need the same new slots form a *unit*; a unit's value is the sum
of the best positive gain of each deployment in it, its score that value per slot. The best unit
is taken first (values only fall as deployments are served; slots already taken make bundles
cheaper and units are re-formed), and the served deployments get new bundles that respect what
they now run. When no unit with a gain is left but slots remain, rule 4 forces the best of what
is left, losers included, while anything fits.
"""
import gc
import heapq
import os
import sys
import time

from .bundles import Budget, DepContext
from .closure_fill import exact_fill
from .package_data import PackageData

POPULAR = 8               # most common best versions offered to every deployment of a package
LOWEST_SUM = 2            # cheapest versions (by S) offered as well
SHARING_BUDGET = 0.08     # seconds after which no more shared targets are offered
SECOND_TRY = 0.07         # a plan that took less than this is planned a second way as well


def _package_data(state, pk) -> PackageData:
    data = state.option_cache.get(pk)
    if data is None:
        data = state.option_cache[pk] = PackageData(state, pk)
    return data


def _contexts(state, day, budget):
    """A context for every deployment that may be upgraded today and has an open exposure."""
    out = []
    data_of = lambda pk: _package_data(state, pk)          # noqa: E731
    for dep_id in state.deployment_ids:
        if not state.index.by_deployment.get(dep_id):
            continue
        dep = state.deployments[dep_id]
        if day % 7 not in dep.window_days or dep.frozen_on(day):
            continue
        out.append(DepContext(state, dep, day, data_of, budget))
    return out


def _shared_targets(contexts, started):
    """Versions worth offering to every deployment of a shared package: the most common best
    versions and the least exposed ones."""
    if time.monotonic() - started >= SHARING_BUDGET:
        return {}
    votes = {}
    for ctx in contexts:
        for pk in ctx.exposed:
            if pk[0] == "plain":
                continue
            pair = ctx.pair(pk)
            data = pair.data
            found = data.best_with_overdue(pair.r, pair.late) if pair.late else None
            j = found[1] if found is not None else data.best_plain(pair.r)
            if j is not None:
                votes.setdefault(pk, {}).setdefault(j, 0)
                votes[pk][j] += 1
    extras = {}
    for pk, counts in votes.items():
        data = _package_data(ctx.state, pk) if contexts else None
        popular = sorted(counts, key=lambda j: (-counts[j], j))[:POPULAR]
        cheapest = [j for j in data.by_sum if not data.yanked[j]][:LOWEST_SUM]
        extras[pk] = list(dict.fromkeys(popular + cheapest))
    return extras


class Plan:
    """Units of bundles, the slots taken so far and the heap that orders the units."""

    def __init__(self, contexts, slots, strict=False):
        self.strict = strict        # share a slot only when it costs no deployment its best gain
        self.reserve = []           # bundles kept out of the units by `strict`
        self.total = 0              # gain of the bundles served
        self.contexts = {c.dep_id: c for c in contexts}
        self.slots = slots
        self.taken = set()
        self.units = {}             # frozenset of new slots -> [Bundle]
        self.by_slot = {}           # slot -> keys of units that need it
        self.version = {}           # key -> counter, to drop stale heap entries
        self.heap = []
        self.upgrades = []
        self.extras = {}

    def taken_count(self):
        return len(self.taken)

    # -- units ---------------------------------------------------------------------------
    def add(self, bundle, touched):
        if self.strict and bundle.gain < bundle.best:
            self.reserve.append(bundle)
            return
        key = bundle.groups - self.taken
        self.units.setdefault(key, []).append(bundle)
        for slot in key:
            self.by_slot.setdefault(slot, set()).add(key)
        touched.add(key)

    def _value(self, key):
        """(value, best positive bundle of each deployment) of a unit."""
        best = {}
        for b in self.units.get(key, ()):
            if b.alive and b.gain > 0 and (b.dep_id not in best or b.gain > best[b.dep_id].gain):
                best[b.dep_id] = b
        return sum(b.gain for b in best.values()), best

    def _push(self, key):
        self.version[key] = self.version.get(key, 0) + 1
        value, best = self._value(key)
        if best and len(self.taken | key) <= self.slots:
            heapq.heappush(self.heap, (-value / max(len(key), 1), tuple(sorted(map(str, key))),
                                       key, self.version[key]))

    def rekey(self, new_slots, touched):
        """Units that needed slots now taken need fewer: form them again."""
        keys = set()
        for slot in new_slots:
            keys |= self.by_slot.pop(slot, set())
        moved = []
        for key in keys:
            moved.extend(b for b in self.units.pop(key, ()) if b.alive)
            touched.discard(key)
            for slot in key:
                if slot in self.by_slot:
                    self.by_slot[slot].discard(key)
        for b in moved:
            self.add(b, touched)

    # -- taking --------------------------------------------------------------------------
    def serve(self, bundle):
        """Carry a bundle into the plan."""
        ctx = self.contexts[bundle.dep_id]
        new_slots = bundle.groups - self.taken
        self.taken |= bundle.groups
        self.total += bundle.gain
        for p, j in bundle.adds:
            self.upgrades.append((bundle.dep_id, p[0], p[1], ctx.data_of(p).texts[j]))
        ctx.apply(bundle)
        if new_slots:
            touched = set()
            self.rekey(new_slots, touched)
            for key in touched:
                if key in self.units:
                    self._push(key)

    def _renew(self, bundle, touched):
        """A stale bundle is searched again before it is taken; True if it is still good."""
        ctx = self.contexts[bundle.dep_id]
        for b in ctx.refresh(bundle, self.extras):
            self.add(b, touched)
        return False

    def run(self, extras):
        self.extras = extras
        touched = set()
        for ctx in self.contexts.values():
            for b in ctx.bundles(extras):
                self.add(b, touched)
        for key in touched:
            self._push(key)
        while len(self.taken) < self.slots:
            self._drain()
            if len(self.taken) >= self.slots or not self._sweep():
                break
        if len(self.taken) < self.slots:
            self._forced()

    def _drain(self):
        while self.heap and len(self.taken) < self.slots:
            negative, tiebreak, key, version = heapq.heappop(self.heap)
            if self.version.get(key) != version or key not in self.units:
                continue
            value, best = self._value(key)
            if not best or len(self.taken | key) > self.slots:
                continue
            if -value / max(len(key), 1) != negative:
                self._push(key)
                continue
            touched = set()
            for b in sorted(best.values(), key=lambda b: b.dep_id):
                if not b.alive:
                    continue
                if b.stale:
                    self._renew(b, touched)
                else:
                    self.serve(b)
            for k in touched:
                if k in self.units:
                    self._push(k)
            self._push(key)

    def _sweep(self):
        """Deployments whose upgrades changed may now allow bundles for packages that had none."""
        touched = set()
        for ctx in self.contexts.values():
            for b in ctx.regenerate_missing(self.extras):
                self.add(b, touched)
        for key in touched:
            self._push(key)
        return bool(touched)

    def _forced(self):
        """Rule 4: slots are left, so anything consistent that closes an exposure is added."""
        while len(self.taken) < self.slots:
            self._sweep()
            heap = []
            for bundles in list(self.units.values()) + [self.reserve]:
                for b in bundles:
                    if b.alive:
                        heap.append((-b.gain, b.dep_id, b.adds, id(b), b))
            heapq.heapify(heap)
            served = False
            while heap and len(self.taken) < self.slots:
                _, _, _, _, b = heapq.heappop(heap)
                if not b.alive or len(self.taken | b.groups) > self.slots:
                    continue
                if b.stale:
                    ctx = self.contexts[b.dep_id]
                    for x in ctx.refresh(b, self.extras):
                        heapq.heappush(heap, (-x.gain, x.dep_id, x.adds, id(x), x))
                    continue
                self.serve(b)
                served = True
                ctx = self.contexts[b.dep_id]
                for x in ctx.regenerate_missing(self.extras):
                    heapq.heappush(heap, (-x.gain, x.dep_id, x.adds, id(x), x))
            if not served:
                return


def plan_upgrades(state, day: int, slots: int):
    """The plan's upgrades.  Cyclic collection is paused while it runs: a full collection of a large live heap
    takes a few hundred milliseconds, as much as the whole time budget of a plan (the planner is called with the
    state locked, so nothing else runs meanwhile)."""
    if slots <= 0:
        return []
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        return _plan_upgrades(state, day, slots)
    finally:
        if was_enabled:
            gc.freeze()             # what the plan left alive (its caches) is not scanned by the next collection
            gc.enable()


def _plan_upgrades(state, day: int, slots: int):
    started = time.monotonic()
    contexts = _contexts(state, day, Budget())
    extras = _shared_targets(contexts, started)
    plan = Plan(contexts, slots)
    plan.run(extras)
    if time.monotonic() - started < SECOND_TRY and plan.taken_count() < slots + 1:
        # Sharing can cost a deployment its best version; try again without that and keep the better.
        again = Plan(_contexts(state, day, Budget()), slots, strict=True)
        again.run(extras)
        if again.total > plan.total:
            plan = again
    upgrades = plan.upgrades
    if os.environ.get("EXACT_DEBUG"):
        print("fast phase %.3f taken=%d" % (time.monotonic() - started, plan.taken_count()), file=sys.stderr, flush=True)
    if plan.taken_count() < slots:
        # rule 4, exactly: nothing closable may be left while slots remain
        upgrades = exact_fill(state, day, slots, upgrades, started)
    return upgrades
