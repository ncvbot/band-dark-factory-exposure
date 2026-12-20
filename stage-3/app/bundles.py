"""Consistent sets of upgrades for one deployment (stage-3 spec, rule 3 third sentence).

After a deployment's upgrades are carried out together, every requirement of an upgraded package
holds, and so does every requirement on an upgraded package. `DepContext` holds a deployment's
running packages and the upgrades already planned for it (`upgraded`), and finds *bundles*:
sets of further upgrades that close an exposure and keep the whole set consistent. A bundle is
anchored on one package with an open exposure moved to a closing version; whatever else it needs
(a required package moved into range, a package that requires the anchor moved to a release that
accepts it) is found by a bounded search that prefers the fewest upgrades.
"""
import time
from bisect import bisect_left

from .package_data import Pair

SCAN_LIMIT = 300          # versions examined when looking for a version that fits
FIX_CHOICES = 3           # versions tried for each package that has to move
SEARCH_NODES = 40         # states examined per anchor
TOTAL_NODES = 4000        # states examined per plan; after that only upgrades that need nothing
SEARCH_SECONDS = 0.04     # time for searching; after that the same
OWN_BUNDLES = 2           # bundles kept for the best versions of a package
OWN_CANDIDATES = 60       # versions of a package ranked by gain when looking for those
OWN_TRIES = 10            # of them tried before giving up on a package
LEAN_TRIES = 2            # ... and when the plan is running out of time


class Budget:
    """States the searches of one plan may still examine."""

    def __init__(self, nodes=TOTAL_NODES, seconds=SEARCH_SECONDS):
        self.nodes = nodes
        self.deadline = time.monotonic() + seconds
        self.ranked = {}            # (package, running index, overdue) -> versions by gain

    def lean(self) -> bool:
        return self.nodes <= 0 or time.monotonic() > self.deadline


class Bundle:
    """Upgrades to add to a deployment: adds = ((package, version index), ...)."""
    __slots__ = ("dep_id", "anchor", "adds", "gain", "groups", "stamp", "alive", "packages",
                 "targets", "best", "stale")

    def __init__(self, dep_id, anchor, adds, gain, groups, stamp, targets):
        self.best = gain                    # the best gain among the bundles for its anchor
        self.stale = False                  # an upgrade planned since may have made it inconsistent
        self.dep_id = dep_id
        self.anchor = anchor
        self.packages = frozenset(p for p, _ in adds)
        self.targets = targets              # packages the upgraded releases require
        self.adds = adds
        self.gain = gain
        self.groups = groups        # the slots it needs: shared (package, version) or its own
        self.stamp = stamp
        self.alive = True


class DepContext:
    def __init__(self, state, dep, day, data_of, budget=None):
        self.budget = budget or Budget()
        self.lean = self.budget.lean        # True when the plan has used its share of searching
        self.state = state
        self.dep = dep
        self.dep_id = dep.deployment_id
        self.day = day
        self._data = {}
        self._data_of = data_of
        self._choices = {}
        self.live = []                      # bundles offered and not yet withdrawn
        self.run = dep.packages
        self.upgraded = {}                  # package -> version index already planned
        self.stamp = 0
        self.checked = None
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
    def data_of(self, pk):
        found = self._data.get(pk)
        if found is None:
            found = self._data[pk] = self._data_of(pk)
        return found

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
        for p, j in assignment.items():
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
            return [(q, j) for j in self._choose(q, range(max(lo, self.pair(q).r + 1), hi), None,
                                                 ("a", q, rng.introduced, rng.fixed))]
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
        return [(s, j) for j in self._choose(s, range(self.pair(s).r + 1, len(data.order)), accepts,
                                             ("b", s, q, qkey))]

    def _choose(self, pk, candidates, accepts, memo=None):
        """Up to FIX_CHOICES versions among `candidates`: one per signature, best gain first."""
        if memo is not None and memo in self._choices:
            return self._choices[memo]
        found = self._choose_now(pk, candidates, accepts)
        if memo is not None:
            self._choices[memo] = found
        return found

    def _choose_now(self, pk, candidates, accepts):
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
            sig = (data.signature(j), data.masks[j], data.bucket(j))
            if sig not in seen:
                seen[sig] = j
        ranked = sorted(seen.values(), key=lambda j: (-data.net_gain(pair, j), j))
        return ranked[:FIX_CHOICES]

    def completions(self, start):
        """Consistent assignments that contain `start` with the fewest upgrades, found by a
        bounded breadth-first search (all of the smallest size found are returned)."""
        level = [start]
        seen = {frozenset(start.items())}
        nodes = 0
        limit = 1 if self.budget.lean() else SEARCH_NODES
        while level and nodes < limit:
            solutions = []
            following = []
            for assignment in level:
                if nodes >= limit:
                    break
                nodes += 1
                violation = self.first_violation(assignment)
                if violation is None:
                    solutions.append(assignment)
                    continue
                if nodes >= limit:
                    break
                for pk, j in self._fixes(assignment, violation):
                    grown = {**assignment, pk: j}
                    marker = frozenset(grown.items())
                    if marker not in seen:
                        seen.add(marker)
                        following.append(grown)
            if solutions:
                self.budget.nodes -= nodes
                return solutions
            level = following
        self.budget.nodes -= nodes
        return []

    # -- bundles -----------------------------------------------------------------------------
    def candidates(self, pair, extras=()):
        """Closing versions of the pair's package: (own best by gain, extras shared widely)."""
        data = pair.data
        memo = (pair.pk, pair.r, tuple(pair.late))
        own = self.budget.ranked.get(memo)
        if own is None:
            found = {}
            best = data.best_with_overdue(pair.r, pair.late) if pair.late else None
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
                sig = (data.masks[j], data.signature(j), data.bucket(j))
                if sig in classes:
                    continue
                classes.add(sig)
                found.setdefault(j, None)
            own = sorted(found, key=lambda j: (-data.net_gain(pair, j), j))
            self.budget.ranked[memo] = own
        shared = [j for j in extras if j not in own and data.closes(pair.r, j)]
        return own, shared

    def bundles(self, extras=None, only=None):
        """Bundles that close an exposure of a package with no upgrade planned yet (of the
        packages in `only` when given)."""
        out = []
        for pk in self.exposed:
            if pk in self.upgraded or (only is not None and pk not in only):
                continue
            pair = self.pair(pk)
            lean = self.lean()
            own, shared = self.candidates(pair, () if lean else (extras or {}).get(pk, ()))
            own = own[:LEAN_TRIES if lean else OWN_TRIES]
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
                out.append(self._bundle(pk, adds))
            top = max((b.gain for b in out if b.anchor == pk), default=None)
            for b in out:
                if b.anchor == pk:
                    b.best = top
        self.live.extend(out)
        return out

    def _best_completion(self, start):
        solutions = self.completions(start)
        if not solutions:
            return None
        return min(solutions, key=lambda a: (len(a), -sum(
            self.data_of(p).net_gain(self.pair(p), j) for p, j in a.items()
            if p not in self.upgraded), sorted(a.items())))

    def _bundle(self, anchor, adds):
        gain = sum(self.data_of(p).net_gain(self.pair(p), j) for p, j in adds)
        groups = frozenset(self.group_of(p, j) for p, j in adds)
        return Bundle(self.dep_id, anchor, adds, gain, groups, self.stamp, self._targets(adds))

    def _targets(self, adds):
        return frozenset((p[0], name) for p, j in adds for name, _ in self.data_of(p).requires(j))

    def apply(self, bundle):
        """Carry the bundle out. Bundles that no longer fit with the new upgrades, or may not,
        are marked stale: they are searched again only when one of them is about to be taken."""
        for p, j in bundle.adds:
            self.upgraded[p] = j
        self.stamp += 1
        kept = []
        for b in self.live:
            if not b.alive:
                continue
            if b is bundle:
                b.alive = False
                continue
            if (not b.packages.isdisjoint(self.upgraded)
                    or not (bundle.targets.isdisjoint(b.packages)
                            and b.targets.isdisjoint(bundle.packages))):
                if b.anchor in self.upgraded:
                    b.alive = False
                    continue
                b.stale = True
            kept.append(b)
        self.live = kept
        self.checked = None

    def refresh(self, bundle, extras=None):
        """New bundles for the anchor of a stale bundle (which is withdrawn). When the plan is
        out of search time the bundle itself is kept if it is still consistent."""
        if self.lean():
            if (bundle.alive and bundle.packages.isdisjoint(self.upgraded)
                    and self.first_violation({**self.upgraded, **dict(bundle.adds)}) is None):
                bundle.stale = False
                return [bundle]
            bundle.alive = False
            return []
        bundle.alive = False
        if bundle.anchor in self.upgraded:
            return []
        return self.bundles(extras, {bundle.anchor})

    def regenerate_missing(self, extras=None):
        """Bundles for packages that have none (an upgrade planned since may enable some)."""
        if self.checked == self.stamp:
            return []
        self.checked = self.stamp
        have = {b.anchor for b in self.live if b.alive}
        missing = {pk for pk in self.exposed if pk not in self.upgraded and pk not in have}
        return self.bundles(extras, missing) if missing else []
