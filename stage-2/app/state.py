"""The service's whole state and the events that change it.

Every state change is an event (a plain dict). `apply` is the only code that mutates state, and it
is used both live (after the event is journaled) and when the journal is replayed.
"""
from bisect import bisect_right, insort

from .exposure_index import ExposureIndex
from .models import Advisory, Deployment
from .versions import Range, format_version, parse_version

ROLES = ("feed", "scanner", "ops")


class Caller:
    __slots__ = ("role", "team_id", "scope")

    def __init__(self, role, team_id=None):
        self.role = role
        self.team_id = team_id
        # Idempotency keys belong to the caller, not to its token.
        self.scope = role if team_id is None else "team:" + team_id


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
        self.releases = {}          # package -> {version tuple: day}
        self.release_order = {}     # package -> sorted version tuples
        self.advisories = {}
        self.advisories_by_package = {}
        self.running = {}           # package -> {version tuple: set of deployment ids}
        self.index = ExposureIndex()
        self.plans = {}             # day -> plan dict
        self.day = 0
        self.idem = {}              # (scope, key) -> [fingerprint, status, body text]
        self.option_cache = {}      # package -> planner.PackageData (dropped when it goes stale)

    # -- reads ------------------------------------------------------------------------
    def authenticate(self, token):
        return self.callers.get(token)

    def newer_versions(self, package, version):
        order = self.release_order.get(package, ())
        return order[bisect_right(order, version):]

    # -- event dispatch ---------------------------------------------------------------
    def apply(self, ev: dict):
        getattr(self, "_ev_" + ev["op"])(ev)
        day = ev.get("day")
        if day is not None and day > self.day:
            self.day = day

    def _ev_release(self, ev):
        version = parse_version(ev["version"])
        package = ev["package"]
        self.releases.setdefault(package, {})[version] = ev["day"]
        insort(self.release_order.setdefault(package, []), version)
        self.option_cache.pop(package, None)

    def _ev_advisory(self, ev):
        ranges = [Range(parse_version(r["introduced"]) if r["introduced"] is not None else None,
                        parse_version(r["fixed"]) if r["fixed"] is not None else None)
                  for r in ev["ranges"]]
        adv = Advisory(ev["advisory_id"], ev["package"], ranges, ev["severity"],
                       ev["likelihood"], ev["day"])
        self.advisories[adv.advisory_id] = adv
        self.advisories_by_package.setdefault(adv.package, []).append(adv)
        self.option_cache.pop(adv.package, None)
        for version, dep_ids in self.running.get(adv.package, {}).items():
            if adv.contains(version):
                for dep_id in dep_ids:
                    self.index.open(self.deployments[dep_id], adv, version, ev["day"])

    def _ev_exploited(self, ev):
        adv = self.advisories[ev["advisory_id"]]
        self.index.set_exploited(adv, ev["day"])
        self.option_cache.pop(adv.package, None)

    def _ev_scan(self, ev):
        dep = self.deployments[ev["deployment_id"]]
        new = {p: parse_version(v) for p, v in ev["packages"]}
        self.set_running(dep, new, ev["day"])
        dep.last_scan_day = ev["day"]

    def _ev_change(self, ev):
        dep = self.deployments[ev["deployment_id"]]
        if "criticality" in ev:
            self.index.set_criticality(dep, ev["criticality"])
        if "windows" in ev:
            dep.set_windows(ev["windows"])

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
                                 "upgrades": [{"deployment_id": d, "package": p, "version": v}
                                              for d, p, v in ev["upgrades"]]}

    # -- what a deployment runs -----------------------------------------------------------
    def set_running(self, dep: Deployment, new: dict, day: int):
        """Replace what `dep` runs and open or close its exposures accordingly."""
        old = dep.packages
        changed = {p for p in old.keys() | new.keys() if old.get(p) != new.get(p)}
        dep_id = dep.deployment_id
        for package in changed:
            version = old.get(package)
            if version is not None:
                holders = self.running[package][version]
                holders.discard(dep_id)
                if not holders:
                    del self.running[package][version]
            version = new.get(package)
            if version is not None:
                self.running.setdefault(package, {}).setdefault(version, set()).add(dep_id)
        dep.packages = new
        open_now = self.index.of_deployment(dep_id)
        for adv_id, ex in list(open_now.items()):
            package = ex.advisory.package
            if package in changed:
                version = new.get(package)
                if version is not None and ex.advisory.contains(version):
                    ex.version = version
                else:
                    self.index.close(ex)
        open_now = self.index.of_deployment(dep_id)
        for package in changed:
            version = new.get(package)
            if version is None:
                continue
            for adv in self.advisories_by_package.get(package, ()):
                if adv.advisory_id not in open_now and adv.contains(version):
                    self.index.open(dep, adv, version, day)
                    open_now = self.index.of_deployment(dep_id)

    # -- helpers for responses ------------------------------------------------------------
    def is_released(self, package, version) -> bool:
        return version in self.releases.get(package, ())

    @staticmethod
    def version_text(version) -> str:
        return format_version(version)
