"""Dependency closure for one deployment (stage 3): the smallest consistent sets of upgrades that close an exposure.

Pure Python, no I/O, no imports from the service.  The caller (the planner) translates its records into the
plain data described below; this module knows nothing about ecosystems, version texts or ranges.

Vocabulary
----------
Key        ``(ecosystem, package)`` -- a package of a deployment.
Version    any hashable handle the caller chooses for one released version (its text is fine).  The module never
           compares versions: ordering is given by the order of the candidate lists ("oldest first").
Requirement  ``(required_key, inside)``; ``inside(version) -> bool`` tells whether a version of ``required_key`` is
           inside the requirement's range.  A requirement HOLDS when the deployment runs ``required_key`` at a
           version for which ``inside`` is true; a required package that is not run does not hold.

The consistency rule (stage 3, rule 3, third sentence) for ONE deployment
--------------------------------------------------------------------------
A set of upgrades is applied *together*: ``after = running`` with every upgraded key moved to its new version.
It is **consistent** when, in ``after``:
  * every requirement of every moved package holds, and
  * every requirement ON a moved package, listed by any package of ``after``, holds.
Requirements between two packages that are not moved are ignored (they may already be broken).

API
---
``Deployment`` bundles the data of one deployment:

    Deployment(running, candidates, needs)

  running     dict Key -> Version, what the deployment runs now.
  candidates  dict Key -> list[Version], for each package the deployment runs: the versions an upgrade may move it
              to -- released, not yanked, strictly newer than the running one -- OLDEST FIRST.  Keys without
              candidates cannot be upgraded.
  needs       callable ``needs(key, version) -> sequence of (required_key, inside)`` for the release of ``key`` that
              ``version`` is the same version as (``()`` when it requires nothing).  Must be deterministic and cheap
              (the module memoises it).  An entry may carry a third element, a hashable ``ident`` of the range (e.g.
              ``(introduced_text, fixed_text)``): two requirements with equal ``ident`` and equal key are treated as the
              same requirement when versions are grouped into interchangeable classes (without it the identity of
              ``inside`` is used, which merges less but is always correct).

  Build one ``Deployment`` per deployment per planning run and reuse it for every exposure of that deployment: the first
  ``find_sets`` call precomputes the requirement universe (P*V ``needs`` calls) and the per-package version classes.

``Deployment.broken(upgrades) -> bool``                 is the combined set inconsistent?  (``upgrades``: dict Key -> Version)
``Deployment.find_sets(key, targets, *, fixed=None, accept=None, limit=1, max_size=None, budget=None)``
              -> list of sets, each a tuple of ``(key, version)`` sorted by key; sets ordered by
              (number of upgrades, then position of the version of ``key`` in ``targets``, then mending order).

  key      the exposure's package; every returned set upgrades ``key`` to one of ``targets``.
  targets  list of versions of ``key`` that close the exposure (outside every range of the advisory), OLDEST FIRST;
           each must be among ``candidates[key]``.
  fixed    dict Key -> Version, upgrades already in the plan for this deployment (carried out together with the
           returned set).  They count as moved, cannot be changed or repeated, and are not part of the result.
  accept   optional predicate ``accept(extra) -> bool`` on the dict Key -> Version of a candidate set (the planner
           uses it for the slots limit, which is monotone: a superset never fits when a subset does not); candidate
           sets it rejects are discarded and their supersets are not explored.
  limit    maximum number of sets to return (default 1: the cheapest).
  max_size maximum number of upgrades in a returned set (default 8: sets above that are never useful for a plan and
           are not searched).
  After a call, ``Deployment.exhausted`` tells whether the budget ran out: an empty result with ``exhausted`` False and
  ``accept`` None, ``fixed`` empty and ``max_size`` >= the number of upgradable packages PROVES that no consistent set
  exists (for any plan context: planned upgrades can only add moved packages, never remove a need).

  deepen   True (default): iterative deepening, cheapest sets first (exponential in the size of the answer when the
           cheapest set is large).  False: one depth-first search to ``max_size``: the first consistent set found is
           returned, not necessarily the smallest, but a long lock-step chain of 30 packages is found in about 30 nodes.
           Exactness of "a set exists" holds for both (within ``max_size`` and ``budget``).
  budget   maximum number of search nodes (default 4000, about 20 ms in the worst case); when exhausted the sets
           found so far are returned (``find_sets`` then never lies about *what* it returns, only about completeness).
           Typical queries use < 50 nodes; only adversarial instances (hundreds of interchangeable-looking versions
           per package with pairwise crossing ranges and no solution) reach the budget.  A caller that needs exactness
           for a rule-4 check may pass a larger budget.

Guarantees
----------
* Every returned set is consistent together with ``fixed`` and contains exactly one upgrade of ``key`` (to a target).
* Sets are returned cheapest first by number of upgrades, so ``find_sets(...)[0]`` is a minimum-size set whenever the
  budget was not exhausted; a ``None``/empty result with the budget not exhausted means NO such set of at most
  ``max_size`` upgrades exists (exact).
* No set contains a package twice; only packages the deployment runs are upgraded; only ``candidates`` versions are used.
* Exactness comes from the *mending* argument: a set is built by starting from ``{key: target}``; while some requirement
  on or of a moved package is broken, it can only be mended by moving the required package to a version inside the
  requirement's range, or by moving the requiring package to another candidate -- so every minimal consistent set is
  reachable by these choices (each package chosen at most once).

Complexity
----------
Let P <= 30 be the packages of the deployment, R <= 10 requirements per release, V <= 100 candidate versions per package,
k = size of the largest set searched (``max_size``).
* ``broken`` / one consistency check: O(P*R).
* The raw mending tree has branching <= 2V per level, which is too large; two prunings make it small in practice and
  bounded in the worst case:
  (1) versions of one package that are *interchangeable* for the problem (same set of satisfied requirement ranges among
      all requirements that mention the package in this deployment, and the same ``needs`` signature) form a class; only
      the oldest version of each class is tried -- classes are few (a package is mentioned by at most P*R ranges, in
      practice < 6 classes);
  (2) iterative deepening on the set size with memoisation of visited sets and of broken-requirement lookups, and the
      ``accept`` / ``max_size`` / ``budget`` cut-offs.
* Worst case O(budget * P * R) = 4000 * 90 elementary steps (bounded; typical queries touch < 100 nodes) -- about 20 ms
  for P = 30, V = 100 in the stated worst case, thanks to (1) and the budget.

Status: implemented (S3-C step 2); see stage-3/tests/test_closure_*.py for the brute-force oracle tests.
"""
from __future__ import annotations

from bisect import bisect_right
from typing import Callable, Dict, Hashable, Iterable, List, Optional, Sequence, Tuple

Key = Tuple[str, str]
Version = Hashable
Requirement = Tuple[Key, Callable[[Version], bool]]
Upgrade = Tuple[Key, Version]


_DEFAULT_MAX_SIZE = 8
_DEFAULT_BUDGET = 4000


def _split(req):
    """requirement entry -> (required_key, inside, ident)"""
    if len(req) == 3:
        return req[0], req[1], (req[0], req[2])
    return req[0], req[1], (req[0], id(req[1]))


class Universe:
    """What is shared by every deployment planned together: the memo of requirements per (key, version) and the classes
    of interchangeable versions of each package.  ``all_versions(key)`` lists EVERY known version of a package (yanked
    ones included: they may be running); the classes are computed over them once and every deployment only filters its
    own candidates.  Build one per planning run (or per state of the releases) and pass it to every ``Deployment``."""

    def __init__(self, needs: Callable[[Key, Version], Sequence[Requirement]], keys: Iterable[Key],
                 all_versions: Callable[[Key], Sequence[Version]], intervals: bool = False) -> None:
        """``intervals=True``: the caller promises that every requirement's third element is ``(lo, hi)`` (``None`` =
        open end) and that ``inside(v) == (lo is None or v >= lo) and (hi is None or v < hi)`` for comparable versions;
        classes are then found by bisection on the interval ends instead of evaluating every predicate."""
        self._needs = needs
        self.intervals = intervals
        self._bounds: Dict[Key, list] = {}
        self.cache: Dict[Tuple[Key, Version], tuple] = {}
        self.keys = list(keys)
        self.all_versions = all_versions
        self._plist: Optional[Dict[Key, list]] = None
        self._ids: Dict[Key, Dict[Version, int]] = {}

    def requirements(self, key: Key, version: Version) -> tuple:
        c = self.cache.get((key, version))
        if c is None:
            c = tuple(_split(r) for r in self._needs(key, version))
            self.cache[(key, version)] = c
        return c

    def plist(self) -> Dict[Key, list]:
        if self._plist is None:
            preds: Dict[Key, Dict[tuple, Callable[[Version], bool]]] = {}
            ends: Dict[Key, set] = {}
            for k in self.keys:
                for v in self.all_versions(k):
                    for dep, inside, ident in self.requirements(k, v):
                        preds.setdefault(dep, {}).setdefault(ident, inside)
                        if self.intervals:
                            lo, hi = ident[1]
                            e = ends.setdefault(dep, set())
                            if lo is not None:
                                e.add(lo)
                            if hi is not None:
                                e.add(hi)
            if self.intervals:
                self._bounds = {k: sorted(e) for k, e in ends.items()}
                self._plist = {k: [] for k in preds}
            else:
                self._plist = {k: [p for _, p in sorted(d.items(), key=lambda kv: repr(kv[0]))] for k, d in preds.items()}
        return self._plist

    def class_id(self, key: Key, version: Version) -> int:
        """interchangeability class of a version of a package: same own requirements, same answers to every range
        other releases demand of the package"""
        ids = self._ids.get(key)
        if ids is None:
            plist = self.plist().get(key, ())
            bounds = self._bounds.get(key, ())
            interned: Dict[tuple, int] = {}
            ids = self._ids[key] = {}
            for v in self.all_versions(key):
                if self.intervals:
                    sig = (tuple(ident for _, _, ident in self.requirements(key, v)), bisect_right(bounds, v))
                else:
                    sig = (tuple(ident for _, _, ident in self.requirements(key, v)), tuple(bool(p(v)) for p in plist))
                ids[v] = interned.setdefault(sig, len(interned))
        return ids[version]


class Deployment:
    """One deployment's running versions, upgrade candidates and requirements (see the module docstring)."""

    def __init__(self, running: Dict[Key, Version], candidates: Dict[Key, List[Version]],
                 needs: Callable[[Key, Version], Sequence[Requirement]],
                 cache: Optional[Dict[Tuple[Key, Version], tuple]] = None,
                 universe: Optional["Universe"] = None) -> None:
        """``cache``: optional dict shared by several Deployment objects built over the same ``needs`` (the memo of
        requirements per (key, version) does not depend on the deployment); ``candidates`` lists are not copied when
        the caller promises not to mutate them (pass tuples/lists it owns)."""
        self.running = dict(running)
        self.candidates = candidates
        self._needs = needs
        self._universe_obj = universe
        if universe is not None:
            self._ncache = universe.cache
            self._needs = universe._needs
        else:
            self._ncache = cache if cache is not None else {}
        self._reps: Optional[Dict[Key, List[Version]]] = None
        self._plist: Dict[Key, list] = {}
        self.exhausted = False

    # ------------------------------------------------------------------ requirements
    def requirements(self, key: Key, version: Version) -> tuple:
        """memoised ``needs`` as a tuple of (required_key, inside, ident)"""
        c = self._ncache.get((key, version))
        if c is None:
            c = tuple(_split(r) for r in self._needs(key, version))
            self._ncache[(key, version)] = c
        return c

    def _first_broken(self, after: Dict[Key, Version], moved) -> Optional[Tuple[Key, Key, Callable[[Version], bool]]]:
        """first (holder, required key, inside) whose requirement on or of a moved package does not hold in ``after``"""
        for key in self._sorted_keys(after):
            holder_moved = key in moved
            for dep, inside, _ in self.requirements(key, after[key]):
                if (holder_moved or dep in moved):
                    v = after.get(dep)
                    if v is None or not inside(v):
                        return key, dep, inside
        return None

    def _sorted_keys(self, after):
        sk = self.__dict__.get("_sk")
        if sk is None or len(sk) != len(after):
            sk = self.__dict__["_sk"] = sorted(after)
        return sk

    def broken(self, upgrades: Dict[Key, Version]) -> bool:
        """True when applying ``upgrades`` together leaves a requirement on or of a moved package broken."""
        after = dict(self.running)
        after.update(upgrades)
        return self._first_broken(after, set(upgrades)) is not None

    # ------------------------------------------------------------------ interchangeable versions
    def _universe(self) -> None:
        """collect, per package, the requirement predicates other packages (any version) put on it"""
        if self._reps is not None:
            return
        if self._universe_obj is not None:
            self._reps = {}
            return
        keys = set(self.running) | set(self.candidates)
        preds: Dict[Key, Dict[tuple, Callable[[Version], bool]]] = {}
        for k in keys:
            vs = ([self.running[k]] if k in self.running else []) + list(self.candidates.get(k, ()))
            for v in vs:
                for dep, inside, ident in self.requirements(k, v):
                    preds.setdefault(dep, {}).setdefault(ident, inside)
        self._plist = {k: [p for _, p in sorted(d.items(), key=lambda kv: repr(kv[0]))] for k, d in preds.items()}
        self._reps = {}

    def _classes(self, k: Key) -> List[Version]:
        """the oldest version of each class of candidate versions of ``k`` that no requirement of this deployment tells
        apart (computed on first use per package)"""
        self._universe()
        out = self._reps.get(k)
        if out is None:
            seen = set()
            out = []
            for v in self.candidates.get(k, ()):
                sig = self._signature(k, v)
                if sig not in seen:
                    seen.add(sig)
                    out.append(v)
            self._reps[k] = out
        return out

    def _viable(self, k: Key, v: Version, chosen: Dict[Key, Version], locked, base: Dict[Key, Version]) -> bool:
        """forward check: moving ``k`` to ``v`` is not hopeless.  Its own requirements must hold now or be mendable
        (the required package is not final yet and can move into range), and packages whose version is already final
        (planned or chosen) must accept ``v``."""
        for dep, inside, _ in self.requirements(k, v):
            if dep in locked or dep in chosen:
                x = chosen.get(dep, base.get(dep))
                if x is None or not inside(x):
                    return False
            else:
                x = base.get(dep)
                if x is not None and inside(x):
                    continue
                if dep in self.candidates and any(inside(c) for c in self._classes(dep)):
                    continue
                return False
        final = [x for x in locked if x != k] + [x for x in chosen if x != k]
        for x in final:
            xv = chosen.get(x, base.get(x))
            for dep, inside, _ in self.requirements(x, xv):
                if dep == k and not inside(v):
                    return False
        return True

    def _signature(self, key: Key, v: Version):
        """what the requirements of this deployment can tell about version ``v`` of ``key``: its own requirements and
        which of the ranges others demand of ``key`` contain it"""
        if self._universe_obj is not None:
            return self._universe_obj.class_id(key, v)
        plist = self._plist.get(key, ())
        return (tuple(ident for _, _, ident in self.requirements(key, v)), tuple(bool(p(v)) for p in plist))

    # ------------------------------------------------------------------ search
    def find_sets(self, key: Key, targets: Sequence[Version], *, fixed: Optional[Dict[Key, Version]] = None,
                  accept: Optional[Callable[[Dict[Key, Version]], bool]] = None, limit: int = 1,
                  max_size: Optional[int] = None, budget: Optional[int] = None,
                  deepen: bool = True) -> List[Tuple[Upgrade, ...]]:
        fixed = dict(fixed or {})
        self.exhausted = False          # True when the last call stopped because the node budget ran out
        if key in fixed or key not in self.running or key not in self.candidates or limit < 1:
            return []
        max_size = _DEFAULT_MAX_SIZE if max_size is None else max_size
        nodes_left = [_DEFAULT_BUDGET if budget is None else budget]
        self._universe()
        base = dict(self.running)
        base.update(fixed)
        locked = set(fixed)
        # interchangeable targets are tried once (the oldest of each class)
        sig_seen = set()
        tlist = []
        for v in targets:
            if v not in self.candidates[key]:
                continue
            sig = self._signature(key, v)
            if sig not in sig_seen:
                sig_seen.add(sig)
                tlist.append(v)
        results: List[Tuple[Upgrade, ...]] = []
        found = set()

        def dfs(chosen: Dict[Key, Version], lim: int, visited: set) -> bool:
            """returns True when the search must stop (limit reached or budget exhausted)"""
            if nodes_left[0] <= 0:
                self.exhausted = True
                return True
            nodes_left[0] -= 1
            if accept is not None and not accept(chosen):
                return False
            after = dict(base)
            after.update(chosen)
            moved = locked | set(chosen)
            pr = self._first_broken(after, moved)
            if pr is None:
                fs = frozenset(chosen.items())
                if fs not in found:
                    found.add(fs)
                    results.append(tuple(sorted(chosen.items(), key=lambda kv: kv[0])))
                return len(results) >= limit
            if len(chosen) >= lim:
                return False
            holder, dep, inside = pr
            options: List[Tuple[Key, Version]] = []
            if dep in self.candidates and dep in self.running and dep not in locked and dep not in chosen:
                options += [(dep, v) for v in self._classes(dep) if inside(v)]
            if holder in self.candidates and holder not in locked and holder not in chosen:
                options += [(holder, v) for v in self._classes(holder)]
            for k, v in options:
                if not self._viable(k, v, chosen, locked, base):
                    continue
                nxt = dict(chosen)
                nxt[k] = v
                fs = frozenset(nxt.items())
                if fs in visited:
                    continue
                visited.add(fs)
                if dfs(nxt, lim, visited):
                    return True
            return False

        rounds = range(1, max_size + 1) if deepen else (max_size,)
        for lim in rounds:
            visited: set = set()
            for t in tlist:
                if dfs({key: t}, lim, visited):
                    return results
            if results:
                # sets of size <= lim were all reached in this deepening round; later rounds only add larger ones
                if len(results) >= limit:
                    return results
        return results
