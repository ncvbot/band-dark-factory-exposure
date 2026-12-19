"""The daily patch plan (spec section 10; rules 3 and 4 of section 1).

Interface: `plan_upgrades(state, day, slots)` -> list of (deployment_id, package, version tuple).
It only reads the state. The rest of the service does not depend on how the choice is made.

Method: every (deployment, package) pair on a deployment whose windows include the day and that
has some released newer version closing an open exposure is a candidate, with its best version:
the one with the largest net gain (weight of the exposures it closes minus the weight of the
exposures it would newly open), the oldest such version on a tie. Candidates are taken by gain,
highest first (lower deployment_id, then lower package on a tie), until `slots` are used. Because
every candidate pair is considered, a plan is short only when no pair can close an exposure.

Speed: per package, the set of advisories each released version is inside is one bit mask
(built by one sweep over the range boundaries), and `S[v]` is the sum of the advisories' base
weights (severity x 10 if exploited) over that mask. With criticality c, running version r and
candidate v, the net gain is  c * (S[r] + 4*W - (S[v] + 4*W(v))),  where W is the base weight of
the deployment's overdue exposures on the package and W(v) the part of it that v is still inside.
So candidates are visited in order of S and the search stops once S[v] cannot beat the best.
"""
from bisect import bisect_left

MAX_VISITS = 400   # candidate versions examined per pair when overdue exposures exist


class PackageData:
    """Masks and weight sums of one package's released versions and advisories."""

    def __init__(self, state, package):
        self.order = state.release_order.get(package, [])
        advisories = state.advisories_by_package.get(package, ())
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
        return j > r and (self.masks[r] & ~self.masks[j]) != 0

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


def _package_data(state, package) -> PackageData:
    data = state.option_cache.get(package)
    if data is None:
        data = state.option_cache[package] = PackageData(state, package)
    return data


def plan_upgrades(state, day: int, slots: int):
    if slots <= 0:
        return []
    weekday = day % 7
    candidates = []
    for dep_id in state.deployment_ids:
        exposures = state.index.by_deployment.get(dep_id)
        if not exposures:
            continue
        dep = state.deployments[dep_id]
        if weekday not in dep.window_days:
            continue
        overdue = {}
        for ex in exposures.values():
            package = ex.advisory.package
            if package not in overdue:
                overdue[package] = []
            if day > ex.fix_by:
                data = _package_data(state, package)
                k = data.bit[ex.advisory.advisory_id]
                overdue[package].append((k, data.weight[k]))
        for package, late in overdue.items():
            data = _package_data(state, package)
            r = bisect_left(data.order, dep.packages[package])
            if late:
                found = data.best_with_overdue(r, late)
                if found is None:
                    continue
                cost, j = found
                gain = dep.criticality * (data.sums[r] + 4 * sum(w for _, w in late) - cost)
            else:
                j = data.best_plain(r)
                if j is None:
                    continue
                gain = dep.criticality * (data.sums[r] - data.sums[j])
            candidates.append((-gain, dep_id, package, data.order[j]))
    candidates.sort(key=lambda c: c[:3])
    return [(dep_id, package, version) for _, dep_id, package, version in candidates[:slots]]
