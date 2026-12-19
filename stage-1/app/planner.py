"""The daily patch plan (spec section 10; rules 3 and 4 of section 1).

Interface: `plan_upgrades(state, day, slots)` -> list of (deployment_id, package, version tuple).
It only reads the state. The rest of the service does not depend on how the choice is made.

Method: every (deployment, package) pair on a deployment whose windows include the day and that
has some released newer version closing an open exposure is a candidate, with its best version:
the one with the largest net gain (weight of the exposures it closes minus the weight of the
exposures it would newly open), the oldest such version on a tie. Candidates are taken by gain,
highest first (lower deployment_id, then lower package on a tie), until `slots` are used. Because
every candidate pair is considered, a plan is short only when no pair can close an exposure.
"""


def _options(state, package, running):
    """Upgrade options for `package` at version `running`.

    A list of (version, closed advisories, opened advisories), one per distinct effect, with the
    oldest version that has that effect. Only versions that close something are listed.
    """
    cache = state.option_cache.setdefault(package, {})
    found = cache.get(running)
    if found is not None:
        return found
    advisories = state.advisories_by_package.get(package, ())
    exposed = [adv for adv in advisories if adv.contains(running)]
    found = []
    if exposed:
        seen = set()
        for version in state.newer_versions(package, running):
            closed = tuple(adv for adv in exposed if not adv.contains(version))
            if not closed:
                continue
            opened = tuple(adv for adv in advisories
                           if adv not in exposed and adv.contains(version))
            signature = (tuple(a.advisory_id for a in closed), tuple(a.advisory_id for a in opened))
            if signature not in seen:
                seen.add(signature)
                found.append((version, closed, opened))
    cache[running] = found
    return found


def _exploit_factor(advisory, day):
    return 10 if advisory.exploited_day is not None and advisory.exploited_day <= day else 1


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
        packages = {ex.advisory.package for ex in exposures.values()}
        for package in packages:
            best = None
            for version, closed, opened in _options(state, package, dep.packages[package]):
                gain = 0
                for adv in closed:
                    gain += exposures[adv.advisory_id].weight(day)
                for adv in opened:
                    gain -= dep.criticality * adv.severity * _exploit_factor(adv, day)
                if best is None or gain > best[0]:
                    best = (gain, version)
            if best is not None:
                candidates.append((-best[0], dep_id, package, best[1]))
    candidates.sort(key=lambda c: c[:3])
    return [(dep_id, package, version) for _, dep_id, package, version in candidates[:slots]]
