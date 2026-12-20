"""The service's whole state and the events that change it.

Every state change is an event (a plain dict). `apply` is the only code that mutates state, and it
is used both live (after the event is journaled) and when the journal is replayed.
A package is the pair (ecosystem, name); versions are compared by their ecosystem's key.
"""
from bisect import bisect_left, insort

from . import requirements
from .exposure_index import ExposureIndex
from .models import Advisory, Deployment, Release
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
        for d in fixture["deployments"]:
            self.deployments[d["deployment_id"]] = Deployment(
                d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
        self.deployment_ids = sorted(self.deployments)
        self.releases = {}          # package -> {version key: Release}
        self.release_order = {}     # package -> sorted version keys
        self.incoming = {}          # package -> ranges that releases of other packages require of it
        self.yanks = []             # (package, release) in the order yanked
        self.freeze_log = []        # [deployment_id, from, until, day] in the order given
        self.advisories = {}
        self.advisories_by_package = {}
        self.running = {}           # package -> {version key: set of deployment ids}
        self.index = ExposureIndex()
        self.plans = {}             # day -> plan dict
        self.day = 0
        self.floor = 0              # oldest day as_of can name (the day an imported document ended)
        self.idem = {}              # (scope, key) -> [fingerprint, status, body text]
        self.option_cache = {}      # package -> planner.PackageData (dropped when it goes stale)
        self.entries = {}           # (package, version text) -> shared (version key, text)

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

    # -- event dispatch ---------------------------------------------------------------
    def apply(self, ev: dict):
        """Apply a change; when it moves the highest accepted day, the fleet as it stands is kept
        for the days it ends (reading the past)."""
        day = ev.get("day")
        if day is not None and day > self.day:
            self.index.end_of_days(self.day)
            self.day = day
        getattr(self, "_ev_" + ev["op"])(ev)

    def apply_quietly(self, ev: dict):
        """Apply a change when rebuilding state from a document (no history is kept)."""
        getattr(self, "_ev_" + ev["op"])(ev)
        day = ev.get("day")
        if day is not None and day > self.day:
            self.day = day

    def _ev_release(self, ev):
        pk = (ev["ecosystem"], ev["package"])
        key = _key(pk[0], ev["version"])
        requires = [(r["package"], _range(pk[0], r["range"])) for r in ev.get("requires", ())]
        self.releases.setdefault(pk, {})[key] = Release(ev["version"], ev["day"], requires)
        for name, rng in requires:
            self.incoming.setdefault((pk[0], name), []).append(rng)
            self.option_cache.pop((pk[0], name), None)
        insort(self.release_order.setdefault(pk, []), key)
        self.option_cache.pop(pk, None)

    def _ev_yank(self, ev):
        pk = (ev["ecosystem"], ev["package"])
        release = self.releases[pk][_key(pk[0], ev["version"])]
        release.yanked_day = ev["day"]
        self.yanks.append((pk, release))
        self.option_cache.pop(pk, None)

    def _ev_freeze(self, ev):
        self.deployments[ev["deployment_id"]].freezes.append((ev["from"], ev["until"]))
        self.freeze_log.append([ev["deployment_id"], ev["from"], ev["until"], ev["day"]])

    def _ev_advisory(self, ev):
        pk = (ev["ecosystem"], ev["package"])
        ranges = [Range(None if r["introduced"] is None else _key(pk[0], r["introduced"]),
                        None if r["fixed"] is None else _key(pk[0], r["fixed"]),
                        r["introduced"], r["fixed"]) for r in ev["ranges"]]
        adv = Advisory(ev["advisory_id"], pk, ranges, ev["severity"], ev["likelihood"], ev["day"])
        self.advisories[adv.advisory_id] = adv
        self.advisories_by_package.setdefault(pk, []).append(adv)
        self.option_cache.pop(pk, None)
        for key, dep_ids in self.running.get(pk, {}).items():
            if adv.contains(key):
                for dep_id in dep_ids:
                    dep = self.deployments[dep_id]
                    self.index.open(dep, adv, dep.packages[pk][1], ev["day"],
                                    dep.via.get(pk, ()))

    def _ev_exploited(self, ev):
        adv = self.advisories[ev["advisory_id"]]
        self.index.set_exploited(adv, ev["day"])
        self.option_cache.pop(adv.pk, None)

    def _ev_scan(self, ev):
        """A scan, as what it changed: `set` entries [ecosystem, package, version text] that
        are new or differ, and `del` packages [ecosystem, package] no longer run."""
        dep = self.deployments[ev["deployment_id"]]
        old = dep.packages
        sets = []
        for eco, name, text in ev["set"]:
            sets.append((eco, name))
            sets.append(self.entry((eco, name), text))
        dels = tuple((eco, name) for eco, name in ev["del"])
        if sets or dels:
            new = dict(old)
            for pk in dels:
                new.pop(pk, None)
            for i in range(0, len(sets), 2):
                new[sets[i]] = sets[i + 1]
            self.set_running(dep, new, ev["day"])
        else:
            new = old
        dep.log_scan(ev["day"], tuple(sets), dels, new)
        dep.last_scan_day = ev["day"]

    def _ev_change(self, ev):
        dep = self.deployments[ev["deployment_id"]]
        if "criticality" in ev:
            self.index.set_criticality(dep, ev["criticality"])
            dep.crit_log.append((ev["day"], ev["criticality"]))
        if "windows" in ev:
            dep.set_windows(ev["windows"])
            dep.windows_log.append((ev["day"], list(ev["windows"])))

    def _ev_token(self, ev):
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

    def _ev_plan(self, ev):
        self.plans[ev["day"]] = {"day": ev["day"], "slots": ev["slots"],
                                 "upgrades": [{"deployment_id": d, "ecosystem": e, "package": p,
                                               "version": v} for d, e, p, v in ev["upgrades"]]}

    # -- what a deployment runs -----------------------------------------------------------
    def set_running(self, dep: Deployment, new: dict, day: int):
        """Replace what `dep` runs and open or close its exposures accordingly."""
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
        for adv_id, ex in list(self.index.of_deployment(dep_id).items()):
            pk = ex.advisory.pk
            if pk in changed:
                if pk in new and ex.advisory.contains(new[pk][0]):
                    ex.version, ex.via = new[pk][1], dep.via[pk]
                else:
                    self.index.close(ex)
            elif pk in retexted:
                ex.version, ex.via = new[pk][1], dep.via[pk]
            elif pk in dep.via and ex.via != dep.via[pk]:
                ex.via = dep.via[pk]
        for pk in changed:
            if pk not in new:
                continue
            key, text = new[pk]
            for adv in self.advisories_by_package.get(pk, ()):
                if adv.contains(key) and adv.advisory_id not in self.index.of_deployment(dep_id):
                    self.index.open(dep, adv, text, day, dep.via[pk])
