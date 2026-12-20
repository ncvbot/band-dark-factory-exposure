"""Exposures over time (stage-4 spec, "Exposures over time", "Late scans", "Reading what was known").

Every accepted request has a moment: its place in the order by `day`, then by acceptance number.
A deployment runs, at a moment, what its last scan up to then reported; an advisory has what its
last amendment up to then gave it. An exposure is a run of moments in which rule 2 holds.

The service keeps, for each deployment, its scans in that order (as changes), the runs that have
ended (three small arrays) and, in the exposure index, the runs that are open. A late scan breaks
the runs of its deployment from its own moment on, so they are worked out again from the scans
(`derive_intervals`). Reads of the past use the stored runs when the view is the plain "as known
now"; a `known` view cuts the log to the requests accepted before acceptance number `before`, and
only late scans accepted after the cut (and exploit flags, which are retroactive) can make that
differ, so only the deployments with such scans are worked out again.
"""
from bisect import bisect_right

from . import requirements
from .models import SEQ_BITS, event_key, fix_by_offset

SEQ_MASK = (1 << SEQ_BITS) - 1
INF = float("inf")


# -- the order of one deployment's scans ----------------------------------------------------
def included_scans(dep, before=None):
    """[(key, packages)] for the scans accepted before acceptance number `before`, in order,
    each with everything the deployment ran after it (changes are relative to the scan before
    it in the full order, so the chain is replayed whole)."""
    out = []
    packages = {}
    for day, seq, sets, dels in dep.scans:
        packages = dict(packages)
        for pk in dels:
            packages.pop(pk, None)
        for i in range(0, len(sets), 2):
            packages[sets[i]] = sets[i + 1]
        if before is None or seq < before:
            out.append((event_key(day, seq), packages))
    return out


def _timelines(dep, before):
    """package -> [(key, entry or None)]: when what the deployment runs of the package changed."""
    timelines = {}
    last = {}
    for key, packages in included_scans(dep, before):
        for pk, entry in packages.items():
            if last.get(pk) != entry:
                timelines.setdefault(pk, []).append((key, entry))
        for pk in last:
            if pk not in packages:
                timelines[pk].append((key, None))
        last = packages
    return timelines


def _split(state, pk):
    """The advisories of a package that never changed since they were published, with the moment
    they were ((key, advisory) in order, the keys), and the others."""
    found = state.split.get(pk)
    if found is None:
        plain, others = [], []
        for adv in state.all_advisories.get(pk, ()):
            if len(adv.states) == 1:
                day, seq, _, _, withdrawn = adv.states[0]
                if not withdrawn:
                    plain.append((event_key(day, seq), adv))
            elif adv.states:
                others.append(adv)
        plain.sort(key=lambda item: item[0])
        found = state.split[pk] = (plain, [k for k, _ in plain], others)
    return found


def _holders(state, pk, version, plain):
    """((advisory number, moment it was published) of the unchanged advisories that contain `version`."""
    found = state.holders.get((pk, version))
    if found is None:
        found = state.holders[(pk, version)] = tuple(
            (adv.number, key) for key, adv in plain
            if any(r.contains(version) for r in adv.states[0][2]))
    return found


def derive_intervals(state, dep, before=None):
    """(closed, open): the runs of exposure of `dep`, from its scans and the advisories' states.
    closed is a list of (advisory, first day, day it ended); open maps advisory id to first day."""
    timelines = _timelines(dep, before)
    closed = []
    opened = {}
    for pk, timeline in timelines.items():
        if before is not None:
            for adv in state.all_advisories.get(pk, ()):
                _merge(dep, adv, timeline, before, closed, opened)
            continue
        plain, keys, others = _split(state, pk)
        first = timeline[0][0]
        # Advisories published before the package first ran: what holds changes only when what
        # the deployment runs of the package does, so compare the sets of those that hold.
        ready = bisect_right(keys, first)
        held = frozenset()
        started = {}
        by_version = {}
        for key, entry in timeline:
            if entry is None:
                now = frozenset()
            else:
                now = by_version.get(entry[0])
                if now is None:
                    now = by_version[entry[0]] = frozenset(
                        number for number, published in _holders(state, pk, entry[0], plain)
                        if published <= first)
            if now is not held:
                for number in held - now:
                    closed.append((state.adv_list[number], started.pop(number) >> SEQ_BITS,
                                   key >> SEQ_BITS))
                for number in now - held:
                    started[number] = key
                held = now
        for number, start in started.items():
            _open_run(dep, state.adv_list[number], start, opened)
        for _, adv in plain[ready:]:
            _merge(dep, adv, timeline, None, closed, opened)
        for adv in others:
            _merge(dep, adv, timeline, None, closed, opened)
    return closed, opened


def _open_run(dep, adv, start, opened):
    day = start >> SEQ_BITS
    if dep.imported and start & SEQ_MASK == 0 and adv.advisory_id in dep.base_open:
        day = dep.base_open[adv.advisory_id]
    opened[adv.advisory_id] = day


def _merge(dep, adv, timeline, before, closed, opened):
    """The runs of one advisory on one package's timeline, merging the moments the deployment's
    version changed with the moments the advisory's state did."""
    states = [(event_key(d, s), rng, sev, w)
              for d, s, rng, sev, w in adv.states if before is None or s < before]
    if not states:
        return
    i = j = 0
    entry = current = None
    start = None
    while i < len(timeline) or j < len(states):
        k1 = timeline[i][0] if i < len(timeline) else INF
        k2 = states[j][0] if j < len(states) else INF
        key = min(k1, k2)
        if k1 == key:
            entry = timeline[i][1]
            i += 1
        if k2 == key:
            current = states[j]
            j += 1
        holds = (entry is not None and current is not None and not current[3]
                 and any(r.contains(entry[0]) for r in current[1]))
        if holds and start is None:
            start = key
        elif not holds and start is not None:
            closed.append((adv, start >> SEQ_BITS, key >> SEQ_BITS))
            start = None
    if start is not None:
        _open_run(dep, adv, start, opened)


# -- reading one deployment at the end of a day ------------------------------------------------
def _differs(dep, before) -> bool:
    return before is not None and bool(dep.late_seqs) and dep.late_seqs[-1] >= before


def _runs_at(state, dep, day, before):
    """[(advisory, first day)] of the runs open for `dep` at the end of `day`."""
    if _differs(dep, before):
        key = (dep.deployment_id, before)
        found = state.derived.get(key)
        if found is None:
            found = state.derived[key] = derive_intervals(state, dep, before)
            if len(state.derived) > 512:
                state.derived.pop(next(iter(state.derived)))
        closed, opened = found
        runs = [(adv, start) for adv, start, end in closed if start <= day < end]
        for adv_id, start in opened.items():
            if start <= day:
                runs.append((state.advisories[adv_id], start))
        return runs
    runs = []
    advisories = state.adv_list
    iv_adv, iv_start, iv_end = dep.iv_adv, dep.iv_start, dep.iv_end
    for i in range(len(iv_adv)):
        if iv_start[i] <= day < iv_end[i]:
            runs.append((advisories[iv_adv[i]], iv_start[i]))
    for ex in state.index.of_deployment(dep.deployment_id).values():
        if ex.opened_day <= day:
            runs.append((ex.advisory, ex.opened_day))
    return runs


def _packages_at(state, dep, day, before):
    """What the deployment ran at the end of `day` among the scans accepted before `before`."""
    if _differs(dep, before):
        chain = state.derived.get(("scans", dep.deployment_id, before))
        if chain is None:
            chain = state.derived[("scans", dep.deployment_id, before)] = included_scans(dep, before)
        keys = [k for k, _ in chain]
        i = bisect_right(keys, event_key(day + 1, 0) - 1) - 1
        return chain[i][1] if i >= 0 else {}
    index = dep.scan_index_at(day)
    return dep.packages_at_index(index) if index >= 0 else {}


def exposure_rows(state, dep, day, before=None, with_texts=True):
    """The exposures of `dep` open at the end of `day` as the log up to acceptance number
    `before` knows them, in advisory order: dicts of the exposure's fields."""
    runs = _runs_at(state, dep, day, before)
    if not runs:
        return []
    runs.sort(key=lambda r: r[0].advisory_id)
    packages = _packages_at(state, dep, day, before) if with_texts else None
    via = requirements.via_map(state, packages) if with_texts and packages else {}
    crit = dep.criticality_on(day, before)
    rows = []
    for adv, opened in runs:
        current = adv.state_at(day, before)
        if current is None:
            continue
        severity = current[1]
        fix_by = opened + fix_by_offset(severity)
        accepted = state.accepted_until(dep.deployment_id, adv.advisory_id, day, before)
        exploited = (adv.exploited_day is not None and adv.exploited_day <= day
                     and (before is None or adv.exploit_seq < before))
        weight = 0
        if accepted is None:
            weight = crit * severity * (10 if exploited else 1) * (5 if day > fix_by else 1)
        row = {"adv": adv, "opened": opened, "fix_by": fix_by, "exploited": exploited,
               "accepted_until": accepted, "overdue": day > fix_by and accepted is None,
               "weight": weight}
        if with_texts:
            entry = packages.get(adv.pk)
            row["version"] = entry[1] if entry else None
            row["via"] = via.get(adv.pk, [])
        rows.append(row)
    return rows


def row_json(dep, row) -> dict:
    adv = row["adv"]
    return {"deployment_id": dep.deployment_id, "advisory_id": adv.advisory_id,
            "ecosystem": adv.pk[0], "package": adv.pk[1], "version": row["version"],
            "via": list(row["via"]), "opened_day": row["opened"], "fix_by": row["fix_by"],
            "exploited": row["exploited"], "overdue": row["overdue"],
            "accepted_until": row["accepted_until"]}


def page(state, day, before, team_id, deployment_id, after, limit, ecosystem=None):
    """Up to limit+1 exposure records of the view, in order, after `after`."""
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
        for row in exposure_rows(state, dep, day, before):
            adv = row["adv"]
            if ecosystem is not None and adv.pk[0] != ecosystem:
                continue
            if after is not None and (dep_id, adv.advisory_id) <= after:
                continue
            out.append(row_json(dep, row))
            if len(out) > limit:
                return out
    return out


def _advisory_facts(state, day, before):
    """advisory number -> (severity at the end of `day`, exploited by then, fix-by days)."""
    facts = {}
    for adv in state.adv_list:
        current = adv.state_at(day, before)
        if current is None:
            continue
        exploited = (adv.exploited_day is not None and adv.exploited_day <= day
                     and (before is None or adv.exploit_seq < before))
        facts[adv.number] = (current[1], exploited, fix_by_offset(current[1]))
    return facts


def summary(state, day, before=None) -> dict:
    """The summary of the view (cached; `before` is dropped when the view is the plain one)."""
    if before is not None and not state.cut_matters(before):
        before = None
    key = (day, before)
    found = state.summaries.get(key)
    if found is not None:
        return found
    total = overdue = exploited = risk = 0
    facts = _advisory_facts(state, day, before)
    check_acceptance = bool(state.acceptances)
    adv_list = state.adv_list
    for dep_id in state.deployment_ids:
        dep = state.deployments[dep_id]
        crit = None
        if _differs(dep, before):
            runs = _runs_at(state, dep, day, before)
        else:
            runs = []
            ends = dep.iv_end
            starts = dep.iv_start
            advs = dep.iv_adv
            for i in range(bisect_right(ends, day), len(ends)):
                if starts[i] <= day:
                    runs.append((adv_list[advs[i]], starts[i]))
            for ex in state.index.of_deployment(dep_id).values():
                if ex.opened_day <= day:
                    runs.append((ex.advisory, ex.opened_day))
        if not runs:
            continue
        crit = dep.criticality_on(day, before)
        for adv, opened in runs:
            info = facts.get(adv.number)
            if info is None:
                continue
            severity, is_exploited, offset = info
            total += 1
            if is_exploited:
                exploited += 1
            if check_acceptance and state.accepted_until(dep_id, adv.advisory_id, day, before) is not None:
                continue
            weight = crit * severity * (10 if is_exploited else 1)
            if day > opened + offset:
                overdue += 1
                weight *= 5
            risk += weight
    found = {"day": day, "open_exposures": total, "overdue": overdue,
             "exploited_open": exploited, "risk": risk}
    state.summaries[key] = found
    return found
