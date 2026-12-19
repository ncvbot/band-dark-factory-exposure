"""The daily patch plan (spec sections 10 and 1 rules 3 and 4, with the stage-2 slot counting).

Interface: `plan_upgrades(state, day, slots)` -> list of
(deployment_id, ecosystem, package, version text). It only reads the state.

Rules kept: only deployments whose windows include the day and that are not frozen on it; only
packages they run; only released, not yanked versions newer than the running one; one upgrade
per deployment and package; the upgrades of one wren/heron/crane package to one version share a
slot, every plain upgrade takes one; slots are filled while any pair can still close an exposure.

Method. A *pair* is a (deployment, package) with open exposures. For a pair running version r,
the net gain of moving to version v is
    criticality * ( weight of the exposures v closes - weight of the exposures v would open )
with the weights as of the plan's day. Per package one sweep over the range boundaries gives
every released version a bit mask of the advisories it is inside and the sum S of their base
weights, so that gain = c * (S[r] + 4*W - (S[v] + 4*W(v))) where W is the base weight of the
pair's overdue exposures (and W(v) the part of it v is still inside). A pair's best version is
found by visiting versions in order of S and stopping early.
Slots are then spent greedily on *groups*: a plain pair on its best version (one slot), or a
(package, version) target of a shared ecosystem with every pair that profits from moving to it
(one slot for all of them). A group's value is the gain of the pairs it still has to serve; the
best group is taken first (lazy greedy: values only fall as pairs are served). A pair is served
once and never moved, so a group never empties.
"""
import heapq
import time
from bisect import bisect_left

MAX_VISITS = 400          # versions examined per pair when it has overdue exposures
POPULAR = 12              # most common best versions evaluated against every pair of a package
LOWEST_SUM = 4            # cheapest versions (by S) also evaluated against every pair
MATRIX_BUDGET = 0.2       # seconds after which pairs are no longer compared with extra targets


class PackageData:
    """Masks and weight sums of one package's released versions and advisories."""

    def __init__(self, state, pk):
        releases = state.releases.get(pk, {})
        self.order = state.release_order.get(pk, [])
        self.texts = [releases[key].text for key in self.order]
        self.yanked = [releases[key].yanked_day is not None for key in self.order]
        advisories = state.advisories_by_package.get(pk, ())
        n = len(self.order)
        self.bit = {}
        self.weight = []
        events = [[] for _ in range(n + 1)]
        for k, adv in enumerate(advisories):
            self.bit[adv.advisory_id] = k
            w = adv.severity * (10 if adv.exploited_day is not None else 1)
            self.weight.append(w)
            spans = sorted(self._span(r, n) for r in adv.ranges)
            merged = []
            for lo, hi in spans:
                if lo >= hi:
                    continue
                if merged and lo <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], hi)
                else:
                    merged.append([lo, hi])
            for lo, hi in merged:
                events[lo].append((k, w))
                events[hi].append((k, -w))
        self.masks = []
        self.sums = []
        current = total = 0
        for i in range(n):
            for k, delta in events[i]:
                current ^= 1 << k
                total += delta
            self.masks.append(current)
            self.sums.append(total)
        self.by_sum = sorted(range(n), key=self.sums.__getitem__)
        self.plain_best = {}

    def _span(self, rng, n):
        lo = 0 if rng.introduced is None else bisect_left(self.order, rng.introduced)
        hi = n if rng.fixed is None else bisect_left(self.order, rng.fixed)
        return lo, hi

    def closes(self, r, j) -> bool:
        """Version j is newer than r, not yanked, and leaves some advisory r is inside."""
        return j > r and not self.yanked[j] and (self.masks[r] & ~self.masks[j]) != 0

    def best_plain(self, r):
        """Candidate with the least S that closes something (oldest on a tie), or None."""
        if r not in self.plain_best:
            found = None
            for j in self.by_sum:
                if self.closes(r, j):
                    found = j
                    break
            self.plain_best[r] = found
        return self.plain_best[r]

    def best_with_overdue(self, r, overdue):
        """(cost, index) minimising S[j] + 4 * (base weight of `overdue` still inside j)."""
        best = None
        visits = 0
        sums, masks = self.sums, self.masks
        for j in self.by_sum:
            if best is not None and sums[j] > best[0]:
                break
            if not self.closes(r, j):
                continue
            cost = sums[j]
            mask = masks[j]
            for k, w in overdue:
                if mask >> k & 1:
                    cost += 4 * w
            if best is None or (cost, j) < best:
                best = (cost, j)
            visits += 1
            if visits >= MAX_VISITS:
                break
        return best

    def gain(self, pair, j):
        """Net gain of pair's upgrade to version j, or None if j is not a closing upgrade."""
        r = pair.r
        if not self.closes(r, j):
            return None
        cost = self.sums[j]
        if pair.late:
            mask = self.masks[j]
            for k, w in pair.late:
                if mask >> k & 1:
                    cost += 4 * w
        return pair.crit * (self.sums[r] + pair.late_weight - cost)


class Pair:
    __slots__ = ("dep_id", "pk", "data", "r", "crit", "late", "late_weight", "best", "gain",
                 "served")

    def __init__(self, dep, pk, data, r, late):
        self.dep_id = dep.deployment_id
        self.pk = pk
        self.data = data
        self.r = r
        self.crit = dep.criticality
        self.late = late
        self.late_weight = 4 * sum(w for _, w in late)
        self.best = None
        self.gain = None
        self.served = False


class Group:
    """One slot: every plain upgrade of its own, or a shared (package, version) target."""
    __slots__ = ("pk", "j", "members", "tiebreak")

    def __init__(self, pk, j, members):
        self.pk = pk
        self.j = j
        self.members = members              # list of (pair, gain), by deployment id
        self.tiebreak = (members[0][0].dep_id, pk, j)

    def joiners(self):
        """(value, pairs) of the pairs this group would still serve, or None if none is left."""
        open_members = [(p, g) for p, g in self.members if not p.served]
        if not open_members:
            return None
        gainers = [(p, g) for p, g in open_members if g > 0]
        if not gainers:
            gainers = [max(open_members, key=lambda m: m[1])]
        return sum(g for _, g in gainers), [p for p, _ in gainers]


def _package_data(state, pk) -> PackageData:
    data = state.option_cache.get(pk)
    if data is None:
        data = state.option_cache[pk] = PackageData(state, pk)
    return data


def _collect_pairs(state, day):
    pairs = []
    for dep_id in state.deployment_ids:
        exposures = state.index.by_deployment.get(dep_id)
        if not exposures:
            continue
        dep = state.deployments[dep_id]
        if day % 7 not in dep.window_days or dep.frozen_on(day):
            continue
        late = {}
        for ex in exposures.values():
            pk = ex.advisory.pk
            if pk not in late:
                late[pk] = []
            if day > ex.fix_by:
                data = _package_data(state, pk)
                k = data.bit[ex.advisory.advisory_id]
                late[pk].append((k, data.weight[k]))
        for pk, overdue in late.items():
            data = _package_data(state, pk)
            pair = Pair(dep, pk, data, bisect_left(data.order, dep.packages[pk][0]), overdue)
            if overdue:
                found = data.best_with_overdue(pair.r, overdue)
                if found is None:
                    continue
                pair.best = found[1]
                pair.gain = pair.crit * (data.sums[pair.r] + pair.late_weight - found[0])
            else:
                pair.best = data.best_plain(pair.r)
                if pair.best is None:
                    continue
                pair.gain = pair.crit * (data.sums[pair.r] - data.sums[pair.best])
            pairs.append(pair)
    return pairs


def _groups(pairs, started):
    """Candidate groups: plain pairs alone; shared pairs by target version."""
    groups = []
    by_package = {}
    for pair in pairs:
        if pair.pk[0] == "plain":
            groups.append(Group(pair.pk, pair.best, [(pair, pair.gain)]))
        else:
            by_package.setdefault(pair.pk, []).append(pair)
    for pk, members in by_package.items():
        data = members[0].data
        by_best = {}
        for pair in members:
            by_best.setdefault(pair.best, []).append(pair)
        targets = {}
        if time.monotonic() - started < MATRIX_BUDGET:
            popular = sorted(by_best, key=lambda j: (-len(by_best[j]), j))[:POPULAR]
            extra = [j for j in data.by_sum if not data.yanked[j]][:LOWEST_SUM]
            for j in set(popular) | set(extra):
                row = []
                for pair in members:
                    g = data.gain(pair, j)
                    if g is not None:
                        row.append((pair, g))
                if row:
                    targets[j] = row
        for j, owners in by_best.items():
            if j not in targets:
                targets[j] = [(pair, pair.gain) for pair in owners]
        for j, row in targets.items():
            groups.append(Group(pk, j, row))
    return groups


def plan_upgrades(state, day: int, slots: int):
    if slots <= 0:
        return []
    started = time.monotonic()
    heap = []
    for group in _groups(_collect_pairs(state, day), started):
        value = group.joiners()[0]
        heap.append((-value, group.tiebreak, group))
    heapq.heapify(heap)
    upgrades = []
    taken = []
    used = 0
    while heap and used < slots:
        negative, tiebreak, group = heapq.heappop(heap)
        found = group.joiners()
        if found is None:
            continue
        value, joiners = found
        if -value != negative:
            heapq.heappush(heap, (-value, tiebreak, group))
            continue
        used += 1
        taken.append(group)
        data = joiners[0].data
        text = data.texts[group.j]
        for pair in joiners:
            pair.served = True
            upgrades.append((pair.dep_id, pair.pk[0], pair.pk[1], text))
    if used < slots:
        # Rule 4: slots are left, so every pair that can still close an exposure must be served;
        # pairs that lose by moving join, at no cost, a slot that is already taken.
        for group in taken:
            text = group.members[0][0].data.texts[group.j]
            for pair, _ in group.members:
                if not pair.served:
                    pair.served = True
                    upgrades.append((pair.dep_id, pair.pk[0], pair.pk[1], text))
    return upgrades
