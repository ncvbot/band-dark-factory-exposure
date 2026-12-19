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
              (the module memoises it).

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
  budget   maximum number of search nodes (default 20000); when exhausted the sets found so far are returned
           (``find_sets`` then never lies about *what* it returns, only about completeness).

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
* Worst case O(budget * P * R) = 20000 * 300 elementary steps (bounded; typical queries touch < 100 nodes) -- well under
  50 ms for P = 30, V = 100 in the stated worst case thanks to (1).

Status: API stub (S3-C step 1); the implementation follows.
"""
from __future__ import annotations

from typing import Callable, Dict, Hashable, Iterable, List, Optional, Sequence, Tuple

Key = Tuple[str, str]
Version = Hashable
Requirement = Tuple[Key, Callable[[Version], bool]]
Upgrade = Tuple[Key, Version]


class Deployment:
    """One deployment's running versions, upgrade candidates and requirements (see the module docstring)."""

    def __init__(self, running: Dict[Key, Version], candidates: Dict[Key, List[Version]],
                 needs: Callable[[Key, Version], Sequence[Requirement]]) -> None:
        self.running = dict(running)
        self.candidates = {k: list(v) for k, v in candidates.items()}
        self.needs = needs

    def broken(self, upgrades: Dict[Key, Version]) -> bool:
        raise NotImplementedError("closure.Deployment.broken: stub")

    def find_sets(self, key: Key, targets: Sequence[Version], *, fixed: Optional[Dict[Key, Version]] = None,
                  accept: Optional[Callable[[Dict[Key, Version]], bool]] = None, limit: int = 1,
                  max_size: Optional[int] = None, budget: Optional[int] = None) -> List[Tuple[Upgrade, ...]]:
        raise NotImplementedError("closure.Deployment.find_sets: stub")
