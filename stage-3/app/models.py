"""Plain records held in memory. A package is the pair (ecosystem, name)."""
from bisect import bisect_right


class Release:
    __slots__ = ("text", "day", "yanked_day", "requires")

    def __init__(self, text, day, requires=()):
        self.text = text            # the version as it was released
        self.day = day
        self.yanked_day = None
        self.requires = tuple(requires)     # of (package name, Range); same ecosystem

    def requires_json(self) -> list:
        return [{"package": name, "range": rng.to_json()} for name, rng in self.requires]


CHECKPOINT = 16             # a full copy of what a deployment runs every this many scans


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_days",
                 "packages", "last_scan_day", "freezes", "via", "crit_log", "windows_log",
                 "scan_log", "scan_days", "checkpoints", "timelines", "imported", "base_opened")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}          # (ecosystem, name) -> (version key, version text as scanned)
        self.last_scan_day = None
        self.freezes = []           # (from, until) of every freeze
        self.via = {}               # package -> names of the top-level packages that reach it
        self.crit_log = [(0, criticality)]      # (day, criticality) after each change
        self.windows_log = [(0, list(windows))]
        # What changed with each scan, never the whole list: (day, sets, dels) with sets a flat
        # tuple (package, entry, package, entry, ...) and dels a tuple of packages.
        self.scan_log = []
        self.scan_days = []         # the days of scan_log, for searching
        self.checkpoints = {}       # scan index (a multiple of CHECKPOINT) -> what ran after it
        self.timelines = {}         # package -> [(scan index, day, entry or None)] as it changed
        self.imported = False       # the oldest entry of scan_log is an imported snapshot
        self.base_opened = {}       # advisory id -> opened day, of exposures open at the import

    def set_windows(self, windows):
        self.windows = list(windows)
        self.window_days = frozenset(windows)

    def frozen_on(self, day: int) -> bool:
        for first, last in self.freezes:
            if first <= day <= last:
                return True
        return False

    def package_records(self, packages=None):
        packages = self.packages if packages is None else packages
        return [{"ecosystem": eco, "package": name, "version": packages[(eco, name)][1]}
                for eco, name in sorted(packages)]

    def to_json(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": self.package_records(), "last_scan_day": self.last_scan_day}

    def criticality_on(self, day: int) -> int:
        """Criticality at the end of `day`."""
        return _at(self.crit_log, day)

    # -- scans and what they changed -----------------------------------------------------
    def log_scan(self, day, sets, dels, packages):
        """Record a scan (its changes) whose result is `packages` (not changed afterwards)."""
        index = len(self.scan_log)
        self.scan_log.append((day, sets, dels))
        self.scan_days.append(day)
        if index % CHECKPOINT == 0:
            self.checkpoints[index] = packages
        for i in range(0, len(sets), 2):
            self.timelines.setdefault(sets[i], []).append((index, day, sets[i + 1]))
        for pk in dels:
            self.timelines.setdefault(pk, []).append((index, day, None))
        return index

    def packages_at_index(self, index) -> dict:
        """What the deployment ran after scan number `index` of its log."""
        base = index - index % CHECKPOINT
        packages = dict(self.checkpoints[base])
        for j in range(base + 1, index + 1):
            _, sets, dels = self.scan_log[j]
            for pk in dels:
                packages.pop(pk, None)
            for i in range(0, len(sets), 2):
                packages[sets[i]] = sets[i + 1]
        return packages

    def scan_index_at(self, day) -> int:
        """Index of the last scan made on or before `day`, -1 when there was none."""
        return bisect_right(self.scan_days, day) - 1

    def as_of_json(self, day: int) -> dict:
        """The deployment as it stood at the end of `day`."""
        index = self.scan_index_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": _at(self.crit_log, day), "windows": list(_at(self.windows_log, day)),
                "packages": [] if index < 0 else self.package_records(self.packages_at_index(index)),
                "last_scan_day": None if index < 0 else self.scan_days[index]}


def _at(log, day, default=...):
    """Value of the last entry of `log` (day, value...) with entry day <= day."""
    lo, hi = 0, len(log)
    while lo < hi:
        mid = (lo + hi) // 2
        if log[mid][0] <= day:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        if default is ...:
            raise ValueError("no history")
        return default
    entry = log[lo - 1]
    return entry[1] if default is ... else entry


class Advisory:
    __slots__ = ("advisory_id", "pk", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, advisory_id, pk, ranges, severity, likelihood, published_day,
                 exploited_day=None):
        self.advisory_id = advisory_id
        self.pk = pk
        self.ranges = ranges
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = exploited_day

    @property
    def ecosystem(self):
        return self.pk[0]

    @property
    def package(self):
        return self.pk[1]

    def contains(self, key) -> bool:
        for rng in self.ranges:
            if rng.contains(key):
                return True
        return False

    def to_json(self, exploited_day=...) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.pk[0], "package": self.pk[1],
                "ranges": [r.to_json() for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day,
                "exploited_day": self.exploited_day if exploited_day is ... else exploited_day}


class Exposure:
    """An open exposure. Closed ones are not kept: the past is read from the scan logs."""
    __slots__ = ("deployment", "advisory", "version", "via", "opened_day", "fix_by")

    def __init__(self, deployment, advisory, version, opened_day, fix_by, via=()):
        self.deployment = deployment
        self.advisory = advisory
        self.version = version      # text, as the latest scan wrote it
        self.via = via
        self.opened_day = opened_day
        self.fix_by = fix_by

    def base_weight(self) -> int:
        """criticality x severity x the exploited factor (the overdue factor depends on the day)."""
        return (self.deployment.criticality * self.advisory.severity
                * (10 if self.advisory.exploited_day is not None else 1))

    def weight(self, day: int) -> int:
        """Weight on `day` (spec section 11)."""
        adv = self.advisory
        w = self.deployment.criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            w *= 10
        if day > self.fix_by:
            w *= 5
        return w

    def to_json(self, highest_day: int) -> dict:
        return {"deployment_id": self.deployment.deployment_id,
                "advisory_id": self.advisory.advisory_id,
                "ecosystem": self.advisory.pk[0], "package": self.advisory.pk[1],
                "version": self.version, "via": list(self.via),
                "opened_day": self.opened_day, "fix_by": self.fix_by,
                "exploited": self.advisory.exploited_day is not None,
                "overdue": highest_day > self.fix_by}


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180
