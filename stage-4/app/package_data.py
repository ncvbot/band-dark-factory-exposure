"""Per-package tables the planner reads: the released versions of one package in order, which
advisories each version is inside (a bit mask), and the sum of those advisories' base weights.

With criticality c, running version r, candidate v, the weight of the exposures a move to v leaves
or opens is  c * (S[r] + 4*W - (S[v] + 4*W(v)))  where S is the sum of base weights of the
advisories a version is inside, W the base weight of the deployment's overdue exposures on the
package and W(v) the part of it that v is still inside (overdue ones weigh five times).
"""
from bisect import bisect_left, bisect_right

MAX_VISITS = 400          # versions examined per pair when it has overdue exposures


class PackageData:
    def __init__(self, state, pk):
        self.pk = pk
        self.releases = state.releases.get(pk, {})
        self.order = state.release_order.get(pk, [])
        self.texts = [self.releases[key].text for key in self.order]
        self.yanked = [self.releases[key].yanked_day is not None for key in self.order]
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
        self._sigs = {}
        # Versions between two consecutive bounds of the ranges that other releases require of
        # this package satisfy the same requirements: they form a bucket.
        bounds = set()
        for rng in state.incoming.get(pk, ()):
            if rng.introduced is not None:
                bounds.add(bisect_left(self.order, rng.introduced))
            if rng.fixed is not None:
                bounds.add(bisect_left(self.order, rng.fixed))
        self.bounds = sorted(bounds)

    def _span(self, rng, n):
        lo = 0 if rng.introduced is None else bisect_left(self.order, rng.introduced)
        hi = n if rng.fixed is None else bisect_left(self.order, rng.fixed)
        return lo, hi

    # -- versions --------------------------------------------------------------------------
    def release(self, j):
        return self.releases[self.order[j]]

    def requires(self, j):
        return self.releases[self.order[j]].requires

    def signature(self, j):
        """What a version asks of others: equal signatures are interchangeable for requirements."""
        found = self._sigs.get(j)
        if found is None:
            found = self._sigs[j] = tuple((name, r.introduced, r.fixed) for name, r in self.requires(j))
        return found

    def bucket(self, j) -> int:
        return bisect_right(self.bounds, j)

    def closes(self, r, j) -> bool:
        """Version j is newer than r, not yanked, and leaves some advisory r is inside."""
        return j > r and not self.yanked[j] and (self.masks[r] & ~self.masks[j]) != 0

    # -- the best version for a pair -------------------------------------------------------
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

    def net_gain(self, pair, j):
        """Weight the pair's deployment sheds by running version j instead of its own."""
        cost = self.sums[j]
        if pair.late:
            mask = self.masks[j]
            for k, w in pair.late:
                if mask >> k & 1:
                    cost += 4 * w
        return pair.crit * (self.sums[pair.r] + pair.late_weight - cost)

    def gain(self, pair, j):
        """Net gain of pair's upgrade to version j, or None if j is not a closing upgrade."""
        if not self.closes(pair.r, j):
            return None
        return self.net_gain(pair, j)


class Pair:
    """A deployment's package with its running version index and overdue exposures."""
    __slots__ = ("dep_id", "pk", "data", "r", "crit", "late", "late_weight")

    def __init__(self, dep, pk, data, r, late):
        self.dep_id = dep.deployment_id
        self.pk = pk
        self.data = data
        self.r = r
        self.crit = dep.criticality
        self.late = late
        self.late_weight = 4 * sum(w for _, w in late)
