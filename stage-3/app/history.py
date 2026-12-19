"""The past, read from what each deployment's scans changed (stage-3 spec, "Reading the past").

Nothing about closed exposures is stored. An exposure open at the end of a day is a package a
deployment ran then, at a version inside an advisory published by then; it opened when that last
became true, which the package's timeline (the scans that changed it) tells.
"""
from bisect import bisect_right

from . import requirements


def _opened(dep, pk, scan_index, adv) -> int:
    """The day the exposure of `dep` to `adv` (open after scan `scan_index`) opened."""
    timeline = dep.timelines[pk]
    r = bisect_right(timeline, scan_index, key=lambda rec: rec[0]) - 1
    start = timeline[r][1]
    while r > 0:
        before = timeline[r - 1][2]
        if before is None or not adv.contains(before[0]):
            break
        r -= 1
        start = timeline[r][1]
    if r == 0 and dep.imported and timeline[0][0] == 0 and adv.advisory_id in dep.base_opened:
        return dep.base_opened[adv.advisory_id]
    return max(adv.published_day, start)


def exposures_at(state, dep, day):
    """[(advisory, opened_day, version text, via names)] open for `dep` at the end of `day`,
    in advisory order."""
    index = dep.scan_index_at(day)
    if index < 0:
        return []
    packages = dep.packages_at_index(index)
    via = requirements.via_map(state, packages)
    found = []
    for pk, (key, text) in packages.items():
        for adv in state.advisories_by_package.get(pk, ()):
            if adv.published_day <= day and adv.contains(key):
                found.append((adv, _opened(dep, pk, index, adv), text, via[pk]))
    found.sort(key=lambda item: item[0].advisory_id)
    return found


def exposure_json(dep, found, day) -> dict:
    adv, opened, text, via = found
    fix_by = opened + _offset(adv.severity)
    return {"deployment_id": dep.deployment_id, "advisory_id": adv.advisory_id,
            "ecosystem": adv.pk[0], "package": adv.pk[1], "version": text, "via": list(via),
            "opened_day": opened, "fix_by": fix_by,
            "exploited": adv.exploited_day is not None and adv.exploited_day <= day,
            "overdue": day > fix_by}


def _offset(severity):
    from .models import fix_by_offset
    return fix_by_offset(severity)


def page_as_of(state, day, team_id, deployment_id, after, limit, ecosystem=None):
    """Up to limit+1 exposure records open at the end of `day`, in order, after `after`."""
    from bisect import bisect_left
    ids = state.deployment_ids
    if deployment_id is not None:
        candidates = [deployment_id]
    else:
        candidates = ids[0 if after is None else bisect_left(ids, after[0]):]
    out = []
    for dep_id in candidates:
        dep = state.deployments[dep_id]
        if team_id is not None and dep.team_id != team_id:
            continue
        if after is not None and dep_id < after[0]:
            continue
        for found in exposures_at(state, dep, day):
            adv = found[0]
            if ecosystem is not None and adv.pk[0] != ecosystem:
                continue
            if after is not None and dep_id == after[0] and adv.advisory_id <= after[1]:
                continue
            out.append(exposure_json(dep, found, day))
            if len(out) > limit:
                return out
    return out


def summary_derived(state, day) -> dict:
    """The summary at the end of `day` worked out from every deployment (slow: the fallback for
    days no snapshot covers)."""
    total = overdue = exploited = risk = 0
    for dep_id in state.deployment_ids:
        dep = state.deployments[dep_id]
        crit = dep.criticality_on(day)
        for adv, opened, _, _ in exposures_at(state, dep, day):
            w = crit * adv.severity
            total += 1
            if adv.exploited_day is not None and adv.exploited_day <= day:
                exploited += 1
                w *= 10
            if day > opened + _offset(adv.severity):
                overdue += 1
                w *= 5
            risk += w
    return {"day": day, "open_exposures": total, "overdue": overdue,
            "exploited_open": exploited, "risk": risk}
