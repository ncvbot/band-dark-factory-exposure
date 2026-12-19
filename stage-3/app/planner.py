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
import heapq
import time

from .bundles import DepContext
from .package_data import PackageData

POPULAR = 8               # most common best versions offered to every deployment of a package
LOWEST_SUM = 2            # cheapest versions (by S) offered as well
SHARING_BUDGET = 0.2      # seconds after which no more shared targets are offered


def _package_data(state, pk) -> PackageData:
    data = state.option_cache.get(pk)
    if data is None:
        data = state.option_cache[pk] = PackageData(state, pk)
    return data


def _contexts(state, day):
    """A context for every deployment that may be upgraded today and has an open exposure."""
    out = []
    data_of = lambda pk: _package_data(state, pk)          # noqa: E731
    for dep_id in state.deployment_ids:
        if not state.index.by_deployment.get(dep_id):
            continue
        dep = state.deployments[dep_id]
        if day % 7 not in dep.window_days or dep.frozen_on(day):
            continue
        out.append(DepContext(state, dep, day, data_of))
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

    def __init__(self, contexts, slots):
        self.contexts = {c.dep_id: c for c in contexts}
        self.slots = slots
        self.taken = set()
        self.units = {}             # frozenset of new slots -> [Bundle]
        self.by_slot = {}           # slot -> keys of units that need it
        self.version = {}           # key -> counter, to drop stale heap entries
        self.heap = []
        self.upgrades = []

    # -- units ---------------------------------------------------------------------------
    def add(self, bundle):
        key = bundle.groups - self.taken
        self.units.setdefault(key, []).append(bundle)
        for slot in key:
            self.by_slot.setdefault(slot, set()).add(key)
        self._push(key)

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
        if best and len(key) <= self.slots - len(self.taken):
            heapq.heappush(self.heap, (-value / max(len(key), 1) if key else float("-inf"),
                                       tuple(sorted(map(str, key))), key, self.version[key]))

    def retire(self, dep_id):
        for bundles in self.units.values():
            for b in bundles:
                if b.dep_id == dep_id:
                    b.alive = False

    def rekey(self, new_slots):
        """Units that needed slots now taken need fewer: form them again."""
        keys = set()
        for slot in new_slots:
            keys |= self.by_slot.pop(slot, set())
        moved = []
        for key in keys:
            moved.extend(b for b in self.units.pop(key, ()) if b.alive)
            for slot in key:
                if slot in self.by_slot:
                    self.by_slot[slot].discard(key)
        for b in moved:
            self.add(b)

    # -- taking --------------------------------------------------------------------------
    def serve(self, bundle):
        """Carry a bundle into the plan and give its deployment new bundles."""
        ctx = self.contexts[bundle.dep_id]
        new_slots = bundle.groups - self.taken
        self.taken |= bundle.groups
        ctx.apply(bundle)
        for p, j in bundle.adds:
            data = ctx.data_of(p)
            self.upgrades.append((bundle.dep_id, p[0], p[1], data.texts[j]))
        self.retire(bundle.dep_id)
        if new_slots:
            self.rekey(new_slots)
        for b in ctx.bundles(self.extras):
            self.add(b)

    def run(self, extras):
        self.extras = extras
        for ctx in self.contexts.values():
            for b in ctx.bundles(extras):
                self.add(b)
        while self.heap and len(self.taken) < self.slots:
            negative, tiebreak, key, version = heapq.heappop(self.heap)
            if self.version.get(key) != version or key not in self.units:
                continue
            value, best = self._value(key)
            if not best:
                continue
            if len(key) > self.slots - len(self.taken):
                continue
            if -value / max(len(key), 1) != negative if key else False:
                self._push(key)
                continue
            picked = sorted(best.values(), key=lambda b: b.dep_id)
            for b in picked:
                if b.alive and b.stamp == self.contexts[b.dep_id].stamp:
                    self.serve(b)
        if len(self.taken) < self.slots:
            self._forced()

    def _forced(self):
        """Rule 4: slots are left, so anything consistent that closes an exposure is added."""
        while len(self.taken) < self.slots:
            room = self.slots - len(self.taken)
            best = None
            for bundles in self.units.values():
                for b in bundles:
                    if not b.alive or len(b.groups - self.taken) > room:
                        continue
                    rank = (-b.gain, b.dep_id, b.adds)
                    if best is None or rank < best[0]:
                        best = (rank, b)
            if best is None:
                return
            self.serve(best[1])


def plan_upgrades(state, day: int, slots: int):
    if slots <= 0:
        return []
    started = time.monotonic()
    contexts = _contexts(state, day)
    plan = Plan(contexts, slots)
    plan.run(_shared_targets(contexts, started))
    return plan.upgrades
