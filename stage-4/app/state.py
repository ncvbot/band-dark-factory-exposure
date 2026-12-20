"""The service's whole state and the events that change it.

Every state change is an event (a plain dict). `apply` is the only code that mutates state, and it
is used both live (after the event is journaled) and when the journal is replayed.
A package is the pair (ecosystem, name); versions are compared by their ecosystem's key.
"""
import heapq
from bisect import bisect_left, bisect_right, insort

from . import requirements
from .exposure_index import ExposureIndex
from . import moments
from .models import Advisory, Deployment, Release, event_key
from .versions import Range, parse_version

ROLES = ("feed", "scanner", "ops")


class Caller:
    __slots__ = ("role", "team_id", "scope")

    def __init__(self, role, team_id=None):
        self.role = role
        self.team_id = team_id
        # Idempotency keys belong to the caller, not to its token.
        self.scope = role if team_id is None else "team:" + team_id


def _key(ecosystem, text):
    return parse_version(ecosystem, text)


def _range(ecosystem, item):
    first, last = item["introduced"], item["fixed"]
    return Range(None if first is None else _key(ecosystem, first),
                 None if last is None else _key(ecosystem, last), first, last)


class State:
    def __init__(self):
        self.reset_to({"teams": [], "deployments": [], "feed_token": None,
                       "scanner_token": None, "ops_token": None})

    # -- construction -----------------------------------------------------------------
    def reset_to(self, fixture: dict):
        """Replace everything with the fixture of `POST /_test/reset`."""
        self.fixture = fixture
        self.role_tokens = {"feed": fixture["feed_token"], "scanner": fixture["scanner_token"],
                            "ops": fixture["ops_token"]}
        self.team_tokens = {t["team_id"]: t["token"] for t in fixture["teams"]}
        self.callers = {}
        for role, token in self.role_tokens.items():
            if token is not None:
                self.callers[token] = Caller(role)
        for team_id, token in self.team_tokens.items():
            self.callers[token] = Caller("team", team_id)
        self.held_tokens = set(self.callers)
        self.deployments = {}
        for number, d in enumerate(fixture["deployments"]):
            dep = Deployment(d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
            dep.number = number
            self.deployments[d["deployment_id"]] = dep
        self.deployment_ids = sorted(self.deployments)
        self.releases = {}          # package -> {version key: Release}
        self.release_order = {}     # package -> sorted version keys
        self.incoming = {}          # package -> ranges that releases of other packages require of it
        self.yanks = []             # (package, release) in the order yanked
        self.freeze_log = []        # [deployment_id, from, until, day] in the order given
        self.advisories = {}
        self.adv_list = []          # advisories by number
        self.all_advisories = {}    # package -> every advisory, withdrawn ones too
        self.advisories_by_package = {}     # package -> advisories not withdrawn
        self.running = {}           # package -> {version key: set of deployment ids}
        self.index = ExposureIndex()
        self.plans = {}             # day -> plan dict
        self.day = 0
        self.floor = 0              # oldest day that can be read (as_of): what an imported document still holds
        self.base_day = 0           # the day an imported document ended: no scan before it, no `known` below it
        self.seq = 0                # acceptance number of the latest accepted request
        self.rise_days = []         # each time the highest day rose: the new highest ...
        self.rise_seqs = []         # ... and the acceptance number of the request that raised it
        self.acceptances = {}       # (deployment id, advisory id) -> [(from, until, acceptance no.)]
        self.accept_expiry = []     # heap of (until, deployment id, advisory id)
        self.last_late_seq = -1     # acceptance number of the latest scan that came after its day
        self.last_flag_seq = -1
        self.idem = {}              # (scope, key) -> [fingerprint, status, body text]
        self.option_cache = {}      # package -> planner.PackageData (dropped when it goes stale)
        self.entries = {}           # (package, version text) -> shared (version key, text)
        self.replaying = False      # journal replay: scans only go into the orders, see finish_replay
        self.unsettled = set()      # deployments whose runs the replay has not worked out yet
        self.derived = {}           # runs worked out for cut views (see moments.py)
        self.split = {}             # package -> its advisories sorted by whether they ever changed (moments.py)
        self.holders = {}           # (package, version key) -> unchanged advisories that contain it
        self.summaries = {}         # (day, cut) -> summary

    # -- reads ------------------------------------------------------------------------
    def authenticate(self, token):
        return self.callers.get(token)

    def entry(self, pk, text):
        """The shared (version key, text) pair of a package version as scanned."""
        found = self.entries.get((pk, text))
        if found is None:
            found = self.entries[(pk, text)] = (_key(pk[0], text), text)
        return found

    def release_of(self, pk, key):
        return self.releases.get(pk, {}).get(key)

    def cut_for(self, known):
        """Acceptance number of the first accepted request with a day above `known`: the view of
        what was known is the requests accepted before it. None when there is none."""
        i = bisect_right(self.rise_days, known)
        return None if i == len(self.rise_days) else self.rise_seqs[i]

    def cut_matters(self, before) -> bool:
        """Does cutting the log at `before` change any view of days up to the cut's day?"""
        return self.last_late_seq >= before or self.last_flag_seq >= before

    def accepted_until(self, deployment_id, advisory_id, day, before=None):
        """The highest `until` among the acceptances of the pair covering `day` (and accepted
        before acceptance number `before`), or None."""
        best = None
        for first, until, seq in self.acceptances.get((deployment_id, advisory_id), ()):
            if first <= day <= until and (before is None or seq < before):
                if best is None or until > best:
                    best = until
        return best

    # -- event dispatch ---------------------------------------------------------------
    def apply(self, ev: dict):
        """Accept a request's change: it gets the next acceptance number and its moment."""
        self.seq += 1
        day = ev["day"]
        late = day < self.day
        if day > self.day:
            self.expire_acceptances(day)
            self.rise_days.append(day)
            self.rise_seqs.append(self.seq)
            self.day = day
        self.forget_summaries(day)
        getattr(self, "_ev_" + ev["op"])(ev, self.seq, late)

    def forget_summaries(self, from_day):
        """Plain views of days from `from_day` on may have changed."""
        for key in [k for k in self.summaries if k[1] is None and k[0] >= from_day]:
            del self.summaries[key]

    def apply_quietly(self, ev: dict):
        """Apply a change when rebuilding state from a document."""
        self.apply(ev)

    def expire_acceptances(self, new_day):
        """The highest day moves to `new_day`: acceptances that ended before it stop covering."""
        while self.accept_expiry and self.accept_expiry[0][0] < new_day:
            _, dep_id, adv_id = heapq.heappop(self.accept_expiry)
            ex = self.index.of_deployment(dep_id).get(adv_id)
            if ex is not None and ex.accepted:
                self.index.refresh(ex, accepted=self.accepted_until(dep_id, adv_id, new_day) is not None)

    def _ev_release(self, ev, seq, late):
        pk = (ev["ecosystem"], ev["package"])
        key = _key(pk[0], ev["version"])
        requires = [(r["package"], _range(pk[0], r["range"])) for r in ev.get("requires", ())]
        self.releases.setdefault(pk, {})[key] = Release(ev["version"], ev["day"], requires)
        for name, rng in requires:
            self.incoming.setdefault((pk[0], name), []).append(rng)
            self.option_cache.pop((pk[0], name), None)
        insort(self.release_order.setdefault(pk, []), key)
        self.option_cache.pop(pk, None)

    def _ev_yank(self, ev, seq, late):
        pk = (ev["ecosystem"], ev["package"])
        release = self.releases[pk][_key(pk[0], ev["version"])]
        release.yanked_day = ev["day"]
        self.yanks.append((pk, release))
        self.option_cache.pop(pk, None)

    def _ev_freeze(self, ev, seq, late):
        self.deployments[ev["deployment_id"]].freezes.append((ev["from"], ev["until"]))
        self.freeze_log.append([ev["deployment_id"], ev["from"], ev["until"], ev["day"]])

    # -- advisories ---------------------------------------------------------------------
    def _ranges(self, pk, items):
        return [Range(None if r["introduced"] is None else _key(pk[0], r["introduced"]),
                      None if r["fixed"] is None else _key(pk[0], r["fixed"]),
                      r["introduced"], r["fixed"]) for r in items]

    def _ev_advisory(self, ev, seq, late):
        pk = (ev["ecosystem"], ev["package"])
        adv = Advisory(ev["advisory_id"], pk, self._ranges(pk, ev["ranges"]), ev["severity"],
                       ev["likelihood"], ev["day"], seq)
        adv.number = len(self.adv_list)
        self.adv_list.append(adv)
        self.advisories[adv.advisory_id] = adv
        self.all_advisories.setdefault(pk, []).append(adv)
        self.advisories_by_package.setdefault(pk, []).append(adv)
        self.option_cache.pop(pk, None)
        self.split.pop(pk, None)
        self.holders.clear()
        for key, dep_ids in self.running.get(pk, {}).items():
            if adv.contains(key):
                for dep_id in dep_ids:
                    self._open(self.deployments[dep_id], adv, ev["day"])

    def _open(self, dep, adv, day):
        """An exposure that began at a moment of `day` and holds now."""
        entry = dep.packages[adv.pk]
        return self.index.open(dep, adv, entry[1], day, dep.via.get(adv.pk, ()),
                               self.accepted_until(dep.deployment_id, adv.advisory_id,
                                                   self.day) is not None)

    def _close(self, ex, day):
        """The exposure stops holding at a moment of `day`: its run is kept."""
        dep = ex.deployment            # runs are appended as they end, so iv_end never decreases
        dep.iv_adv.append(ex.advisory.number)
        dep.iv_start.append(ex.opened_day)
        dep.iv_end.append(day)
        self.index.close(ex)

    def _ev_amend(self, ev, seq, late):
        adv = self.advisories[ev["advisory_id"]]
        if "ranges" in ev:
            adv.ranges = self._ranges(adv.pk, ev["ranges"])
        if "severity" in ev:
            self.index.set_severity(adv, ev["severity"])
        adv.amended_day = ev["day"]
        adv.states.append((ev["day"], seq, adv.ranges, adv.severity, False))
        self.option_cache.pop(adv.pk, None)
        self.split.pop(adv.pk, None)
        self.holders.clear()
        day = ev["day"]
        held = self.index.by_advisory.get(adv.advisory_id, {})
        for dep_id in [d for d, ex in held.items() if not adv.contains(self.deployments[d].packages[adv.pk][0])]:
            self._close(held[dep_id], day)
        for key, dep_ids in self.running.get(adv.pk, {}).items():
            if adv.contains(key):
                for dep_id in dep_ids:
                    if dep_id not in self.index.by_advisory.get(adv.advisory_id, {}):
                        self._open(self.deployments[dep_id], adv, day)

    def _ev_withdraw(self, ev, seq, late):
        adv = self.advisories[ev["advisory_id"]]
        adv.withdrawn_day = ev["day"]
        adv.states.append((ev["day"], seq, adv.ranges, adv.severity, True))
        for ex in list(self.index.by_advisory.get(adv.advisory_id, {}).values()):
            self._close(ex, ev["day"])
        self.advisories_by_package[adv.pk].remove(adv)
        self.option_cache.pop(adv.pk, None)
        self.split.pop(adv.pk, None)
        self.holders.clear()

    def _ev_exploited(self, ev, seq, late):
        adv = self.advisories[ev["advisory_id"]]
        since = ev.get("since", ev["day"])
        adv.exploit_seq = seq
        self.last_flag_seq = seq
        self.index.set_exploited(adv, since)
        self.forget_summaries(since)
        self.option_cache.pop(adv.pk, None)

    def _ev_acceptance(self, ev, seq, late):
        pair = (ev["deployment_id"], ev["advisory_id"])
        self.acceptances.setdefault(pair, []).append((ev["day"], ev["until"], seq))
        heapq.heappush(self.accept_expiry, (ev["until"], pair[0], pair[1]))
        ex = self.index.of_deployment(pair[0]).get(pair[1])
        if ex is not None and not ex.accepted:
            self.index.refresh(ex, accepted=True)

    # -- scans, deployments ---------------------------------------------------------------
    def _ev_scan(self, ev, seq, late):
        """A scan, as what it changed from the scan before it in the order of moments: `set`
        entries [ecosystem, package, version text] that are new or differ and `del` packages
        [ecosystem, package] it no longer runs."""
        dep = self.deployments[ev["deployment_id"]]
        sets = []
        for eco, name, text in ev["set"]:
            sets.append((eco, name))
            sets.append(self.entry((eco, name), text))
        dels = tuple((eco, name) for eco, name in ev["del"])
        if self.replaying:
            dep.add_scan(ev["day"], seq, tuple(sets), dels, True)
            self.unsettled.add(dep.deployment_id)
            if late:
                dep.late_seqs.append(seq)
                self.last_late_seq = seq
            return
        pos, after = dep.add_scan(ev["day"], seq, tuple(sets), dels)
        if not late:
            if sets or dels:
                self.set_running(dep, after, ev["day"])
            return
        dep.late_seqs.append(seq)
        self.last_late_seq = seq
        self.refresh_deployment(dep)

    def _ev_change(self, ev, seq, late):
        dep = self.deployments[ev["deployment_id"]]
        if "criticality" in ev:
            self.index.set_criticality(dep, ev["criticality"])
            dep.crit_log.append((ev["day"], seq, ev["criticality"]))
        if "windows" in ev:
            dep.set_windows(ev["windows"])
            dep.windows_log.append((ev["day"], seq, list(ev["windows"])))

    def _ev_token(self, ev, seq, late):
        if "role" in ev:
            old = self.role_tokens[ev["role"]]
            self.role_tokens[ev["role"]] = ev["token"]
            caller = Caller(ev["role"])
        else:
            old = self.team_tokens[ev["team_id"]]
            self.team_tokens[ev["team_id"]] = ev["token"]
            caller = Caller("team", ev["team_id"])
        self.callers.pop(old, None)
        self.callers[ev["token"]] = caller
        self.held_tokens.add(ev["token"])

    def _ev_plan(self, ev, seq, late):
        self.plans[ev["day"]] = {"day": ev["day"], "slots": ev["slots"],
                                 "upgrades": [{"deployment_id": d, "ecosystem": e, "package": p,
                                               "version": v} for d, e, p, v in ev["upgrades"]]}

    # -- what a deployment runs -----------------------------------------------------------
    def _move_running(self, dep, new):
        """Update the index of who runs what from dep.packages to `new`; returns the packages
        whose version changed or went away, and those only written differently."""
        old = dep.packages
        changed = set()
        retexted = set()
        for pk in old.keys() | new.keys():
            before, after = old.get(pk), new.get(pk)
            if before is None or after is None or before[0] != after[0]:
                changed.add(pk)
            elif before[1] != after[1]:
                retexted.add(pk)
        dep_id = dep.deployment_id
        for pk in changed:
            if pk in old:
                holders = self.running[pk][old[pk][0]]
                holders.discard(dep_id)
                if not holders:
                    del self.running[pk][old[pk][0]]
            if pk in new:
                self.running.setdefault(pk, {}).setdefault(new[pk][0], set()).add(dep_id)
        dep.packages = new
        dep.via = requirements.via_map(self, new)
        return changed, retexted

    def set_running(self, dep: Deployment, new: dict, day: int):
        """The deployment runs `new` from a moment of `day` (the last in the order): open and
        close its exposures accordingly."""
        changed, retexted = self._move_running(dep, new)
        dep_id = dep.deployment_id
        for adv_id, ex in list(self.index.of_deployment(dep_id).items()):
            pk = ex.advisory.pk
            if pk in changed:
                if pk in new and ex.advisory.contains(new[pk][0]):
                    ex.version, ex.via = new[pk][1], dep.via[pk]
                else:
                    self._close(ex, day)
            elif pk in retexted:
                ex.version, ex.via = new[pk][1], dep.via[pk]
            elif pk in dep.via and ex.via != dep.via[pk]:
                ex.via = dep.via[pk]
        for pk in changed:
            if pk not in new:
                continue
            key = new[pk][0]
            for adv in self.advisories_by_package.get(pk, ()):
                if adv.contains(key) and adv.advisory_id not in self.index.of_deployment(dep_id):
                    self._open(dep, adv, day)

    def finish_replay(self):
        """Replaying has put every scan into its deployment's order without opening or closing
        anything; work out what each deployment runs, its runs and its open exposures now, once,
        from the scans and the advisories as they ended up."""
        self.replaying = False
        unsettled, self.unsettled = self.unsettled, set()
        for dep_id in sorted(unsettled):
            dep = self.deployments[dep_id]
            dep.tail = None
            self.refresh_deployment(dep)

    def refresh_deployment(self, dep: Deployment):
        """A scan went into the middle of the deployment's order: what it runs now, its runs
        and its open exposures are worked out again from its scans."""
        last = dep.packages_at_index(len(dep.scans) - 1)
        self._move_running(dep, last)
        closed, opened = moments.derive_intervals(self, dep, None)
        from array import array
        dep.iv_adv, dep.iv_start, dep.iv_end = array("I"), array("q"), array("q")
        for adv, start, end in sorted(closed, key=lambda run: run[2]):
            dep.iv_adv.append(adv.number)
            dep.iv_start.append(start)
            dep.iv_end.append(end)
        held = self.index.of_deployment(dep.deployment_id)
        for adv_id, ex in list(held.items()):
            if adv_id not in opened:
                self.index.close(ex)
        for adv_id, start in opened.items():
            adv = self.advisories[adv_id]
            ex = held.get(adv_id)
            entry = dep.packages[adv.pk]
            if ex is None:
                self._open(dep, adv, start)
            else:
                ex.version, ex.via = entry[1], dep.via.get(adv.pk, ())
                if ex.opened_day != start:
                    self.index.refresh(ex, opened_day=start)
        for ex in held.values():
            ex.via = dep.via.get(ex.advisory.pk, ())
