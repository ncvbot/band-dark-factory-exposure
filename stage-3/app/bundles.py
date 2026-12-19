"""Consistent sets of upgrades for one deployment (stage-3 spec, rule 3 third sentence).

After a deployment's upgrades are carried out together, every requirement of an upgraded package
holds, and so does every requirement on an upgraded package. `DepContext` holds a deployment's
running packages and the upgrades already planned for it (`upgraded`), and finds *bundles*:
sets of further upgrades that close an exposure and keep the whole set consistent. A bundle is
anchored on one package with an open exposure moved to a closing version; whatever else it needs
(a required package moved into range, a package that requires the anchor moved to a release that
accepts it) is found by a bounded search that prefers the fewest upgrades.
"""
from bisect import bisect_left

from .package_data import Pair

SCAN_LIMIT = 300          # versions examined when looking for a version that fits
FIX_CHOICES = 3           # versions tried for each package that has to move
SEARCH_NODES = 300        # states examined per anchor
OWN_BUNDLES = 2           # bundles kept for the best versions of a package
OWN_CANDIDATES = 60       # versions of a package ranked by gain when looking for those


class Bundle:
    """Upgrades to add to a deployment: adds = ((package, version index), ...)."""
    __slots__ = ("dep_id", "adds", "gain", "groups", "stamp", "alive")

    def __init__(self, dep_id, adds, gain, groups, stamp):
        self.dep_id = dep_id
        self.adds = adds
        self.gain = gain
        self.groups = groups        # the slots it needs: shared (package, version) or its own
        self.stamp = stamp
        self.alive = True


class DepContext:
    def __init__(self, state, dep, day, data_of):
        self.state = state
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        self.data_of = data_of
        self.run = dep.packages
        self.upgraded = {}                  # package -> version index already planned
        self.stamp = 0
        self.pairs = {}
        self.listed_by = {}                 # package -> [(running package that lists it, range)]
        for s, (key, _) in self.run.items():
            for name, rng in state.releases[s][key].requires:
                q = (s[0], name)
                if q in self.run:
                    self.listed_by.setdefault(q, []).append((s, rng))
        self.late = {}
        self.exposed = []
        for ex in state.index.by_deployment.get(self.dep_id, {}).values():
            pk = ex.advisory.pk
            if pk not in self.late:
                self.late[pk] = []
                self.exposed.append(pk)
            if day > ex.fix_by:
                data = data_of(pk)
                k = data.bit[ex.advisory.advisory_id]
                self.late[pk].append((k, data.weight[k]))
        self.exposed.sort()

    # -- helpers -----------------------------------------------------------------------------
    def pair(self, pk) -> Pair:
        found = self.pairs.get(pk)
        if found is None:
            data = self.data_of(pk)
            found = self.pairs[pk] = Pair(self.dep, pk, data,
                                          bisect_left(data.order, self.run[pk][0]),
                                          self.late.get(pk, []))
        return found

    def final_key(self, pk, assignment):
        if pk in assignment:
            return self.data_of(pk).order[assignment[pk]]
        entry = self.run.get(pk)
        return None if entry is None else entry[0]

    def group_of(self, pk, j):
        return ("u", self.dep_id, pk) if pk[0] == "plain" else ("s", pk, j)

    # -- consistency -------------------------------------------------------------------------
    def first_violation(self, assignment):
        """The first condition of rule 3 that fails for the planned upgrades, or None."""
        for p in sorted(assignment):
            j = assignment[p]
            data = self.data_of(p)
            for name, rng in data.requires(j):
                q = (p[0], name)
                key = self.final_key(q, assignment)
                if key is None or not rng.contains(key):
                    return ("a", p, q, rng)
            for s, rng in self.listed_by.get(p, ()):
                if s not in assignment and not rng.contains(data.order[j]):
                    return ("b", s, p)
        return None

    def _fixes(self, assignment, violation):
        """Upgrades that could repair `violation`: [(package, version index)]."""
        if violation[0] == "a":
            _, _p, q, rng = violation
            if q not in self.run or q in assignment:
                return []
            data = self.data_of(q)
            lo = 0 if rng.introduced is None else bisect_left(data.order, rng.introduced)
            hi = len(data.order) if rng.fixed is None else bisect_left(data.order, rng.fixed)
            return [(q, j) for j in self._choose(q, range(max(lo, self.pair(q).r + 1), hi), None)]
        _, s, q = violation
        if s in assignment or s not in self.run:
            return []
        data = self.data_of(s)
        qkey = self.final_key(q, assignment)

        def accepts(j):
            for name, rng in data.requires(j):
                if (s[0], name) == q and not rng.contains(qkey):
                    return False
            return True
        return [(s, j) for j in self._choose(s, range(self.pair(s).r + 1, len(data.order)), accepts)]

    def _choose(self, pk, candidates, accepts):
        """Up to FIX_CHOICES versions among `candidates`: one per signature, best gain first."""
        data = self.data_of(pk)
        pair = self.pair(pk)
        seen = {}
        scanned = 0
        for j in candidates:
            scanned += 1
            if scanned > SCAN_LIMIT:
                break
            if data.yanked[j] or (accepts is not None and not accepts(j)):
                continue
            sig = (data.signature(j), data.masks[j])
            if sig not in seen:
                seen[sig] = j
        ranked = sorted(seen.values(), key=lambda j: (-data.net_gain(pair, j), j))
        return ranked[:FIX_CHOICES]

    def completions(self, start):
        """Consistent assignments that contain `start`, found by a bounded search."""
        solutions = []
        stack = [start]
        seen = set()
        nodes = 0
        while stack and nodes < SEARCH_NODES:
            assignment = stack.pop()
            marker = frozenset(assignment.items())
            if marker in seen:
                continue
            seen.add(marker)
            nodes += 1
            violation = self.first_violation(assignment)
            if violation is None:
                solutions.append(assignment)
                continue
            for pk, j in self._fixes(assignment, violation):
                stack.append({**assignment, pk: j})
        return solutions

    # -- bundles -----------------------------------------------------------------------------
    def candidates(self, pair, extras=()):
        """Closing versions of the pair's package: (own best by gain, extras shared widely)."""
        data = pair.data
        found = {}
        best = (data.best_with_overdue(pair.r, pair.late) if pair.late
                else None)
        first = best[1] if best is not None else data.best_plain(pair.r)
        if first is not None:
            found[first] = None
        classes = set()
        scanned = 0
        for j in data.by_sum:
            if scanned >= OWN_CANDIDATES:
                break
            if not data.closes(pair.r, j):
                continue
            scanned += 1
            sig = (data.masks[j], data.signature(j))
            if sig in classes:
                continue
            classes.add(sig)
            found.setdefault(j, None)
        own = sorted(found, key=lambda j: (-data.net_gain(pair, j), j))
        shared = [j for j in extras if j not in found and data.closes(pair.r, j)]
        return own, shared

    def bundles(self, extras=None):
        """Bundles that close an exposure of a package with no upgrade planned yet."""
        out = []
        for pk in self.exposed:
            if pk in self.upgraded:
                continue
            pair = self.pair(pk)
            own, shared = self.candidates(pair, (extras or {}).get(pk, ()))
            kept = 0
            seen = set()
            for rank, j in enumerate(own + shared):
                if rank < len(own) and kept >= OWN_BUNDLES:
                    continue
                best = self._best_completion({**self.upgraded, pk: j})
                if best is None:
                    continue
                adds = tuple(sorted((p, v) for p, v in best.items() if p not in self.upgraded))
                if adds in seen:
                    continue
                seen.add(adds)
                if rank < len(own):
                    kept += 1
                out.append(self._bundle(adds))
        return out

    def _best_completion(self, start):
        solutions = self.completions(start)
        if not solutions:
            return None
        return min(solutions, key=lambda a: (len(a), -sum(
            self.data_of(p).net_gain(self.pair(p), j) for p, j in a.items()
            if p not in self.upgraded), sorted(a.items())))

    def _bundle(self, adds):
        gain = sum(self.data_of(p).net_gain(self.pair(p), j) for p, j in adds)
        groups = frozenset(self.group_of(p, j) for p, j in adds)
        return Bundle(self.dep_id, adds, gain, groups, self.stamp)

    def apply(self, bundle):
        for p, j in bundle.adds:
            self.upgraded[p] = j
        self.stamp += 1
