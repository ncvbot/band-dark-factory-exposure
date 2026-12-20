"""Open exposures, indexed so that listing and the summary never rescan the fleet.

`by_deployment[deployment_id][advisory_id]` holds the open exposures. `by_advisory` mirrors it.
`buckets[fix_by]` is [count, sum of base weights, exploited count] for exposures with that
fix-by day, so overdue counts and risk at any day need only the few distinct fix-by days.
"""
from bisect import bisect_left, bisect_right

from .models import Exposure, fix_by_offset


class ExposureIndex:
    def __init__(self):
        self.by_deployment = {}
        self.by_advisory = {}
        self.buckets = {}
        self.snapshots = []         # (day, buckets): the fleet at the end of the days from `day`
        self.snapshot_days = []     # ... until the next entry's day

    # -- bucket arithmetic -----------------------------------------------------------
    def _add(self, ex: Exposure, sign: int):
        bucket = self.buckets.get(ex.fix_by)
        if bucket is None:
            bucket = self.buckets[ex.fix_by] = [0, 0, 0]
        bucket[0] += sign
        bucket[1] += sign * ex.base_weight()
        if ex.advisory.exploited_day is not None:
            bucket[2] += sign
        if bucket[0] == 0:
            del self.buckets[ex.fix_by]

    # -- changes ------------------------------------------------------------------------
    def open(self, deployment, advisory, version, day, via=()) -> Exposure:
        ex = Exposure(deployment, advisory, version, day, day + fix_by_offset(advisory.severity),
                      via)
        self.by_deployment.setdefault(deployment.deployment_id, {})[advisory.advisory_id] = ex
        self.by_advisory.setdefault(advisory.advisory_id, {})[deployment.deployment_id] = ex
        self._add(ex, 1)
        return ex

    def close(self, ex: Exposure):
        dep_id = ex.deployment.deployment_id
        adv_id = ex.advisory.advisory_id
        self._add(ex, -1)
        del self.by_deployment[dep_id][adv_id]
        if not self.by_deployment[dep_id]:
            del self.by_deployment[dep_id]
        del self.by_advisory[adv_id][dep_id]
        if not self.by_advisory[adv_id]:
            del self.by_advisory[adv_id]

    def set_criticality(self, deployment, criticality):
        """Reweigh the deployment's open exposures, then store the new criticality."""
        exposures = self.by_deployment.get(deployment.deployment_id, {})
        for ex in exposures.values():
            self._add(ex, -1)
        deployment.criticality = criticality
        for ex in exposures.values():
            self._add(ex, 1)

    def set_exploited(self, advisory, day):
        exposures = self.by_advisory.get(advisory.advisory_id, {})
        for ex in exposures.values():
            self._add(ex, -1)
        advisory.exploited_day = day
        for ex in exposures.values():
            self._add(ex, 1)

    # -- reads --------------------------------------------------------------------------
    def of_deployment(self, deployment_id) -> dict:
        return self.by_deployment.get(deployment_id, {})

    def summary(self, day: int) -> dict:
        total = overdue = exploited = risk = 0
        for fix_by, (count, weight, expl) in self.buckets.items():
            total += count
            exploited += expl
            if day > fix_by:
                overdue += count
                risk += 5 * weight
            else:
                risk += weight
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def page(self, deployment_ids, team_id, deployments, deployment_id, after, limit, ecosystem=None):
        """Up to limit+1 open exposures in (deployment_id, advisory_id) order after `after`."""
        out = []
        if deployment_id is not None:
            candidates = [deployment_id]
        else:
            start = 0 if after is None else bisect_left(deployment_ids, after[0])
            candidates = deployment_ids[start:]
        for dep_id in candidates:
            exposures = self.by_deployment.get(dep_id)
            if not exposures:
                continue
            if team_id is not None and deployments[dep_id].team_id != team_id:
                continue
            ids = sorted(exposures)
            first = 0
            if after is not None and dep_id == after[0]:
                first = bisect_right(ids, after[1])
            elif after is not None and dep_id < after[0]:
                continue
            for adv_id in ids[first:]:
                if ecosystem is not None and exposures[adv_id].advisory.pk[0] != ecosystem:
                    continue
                out.append(exposures[adv_id])
                if len(out) > limit:
                    return out
        return out

    # -- the past -----------------------------------------------------------------------
    def end_of_days(self, day):
        """The state is about to move past `day`: what it is now holds for the days from `day`
        until the next entry."""
        self.snapshots.append((day, {k: tuple(v) for k, v in self.buckets.items()}))
        self.snapshot_days.append(day)

    def summary_as_of(self, day: int):
        """The summary at the end of a day before the highest accepted one, or None when no
        snapshot covers it."""
        i = bisect_right(self.snapshot_days, day) - 1
        if i < 0:
            return None
        total = overdue = exploited = risk = 0
        for fix_by, (count, weight, expl) in self.snapshots[i][1].items():
            total += count
            exploited += expl
            if day > fix_by:
                overdue += count
                risk += 5 * weight
            else:
                risk += weight
        return {"day": day, "open_exposures": total, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
