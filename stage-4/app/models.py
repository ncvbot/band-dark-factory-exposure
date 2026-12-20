"""Plain records held in memory. A package is the pair (ecosystem, name)."""
from array import array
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
SEQ_BITS = 40               # an event's place in the order is (day, acceptance number)


def event_key(day: int, seq: int) -> int:
    return (day << SEQ_BITS) | seq


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_days",
                 "packages", "last_scan_day", "freezes", "via", "crit_log", "windows_log",
                 "scans", "scan_keys", "checkpoints", "late_seqs", "iv_adv", "iv_start",
                 "iv_end", "imported", "base_open", "number", "tail")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.set_windows(windows)
        self.packages = {}          # (ecosystem, name) -> (version key, version text as scanned)
        self.last_scan_day = None   # the highest day among the scans
        self.freezes = []           # (from, until) of every freeze
        self.via = {}               # package -> names of the top-level packages that reach it
        self.crit_log = [(0, 0, criticality)]       # (day, acceptance number, value) per change
        self.windows_log = [(0, 0, list(windows))]
        # The scans in the order of their moments, each as what it changed relative to the scan
        # before it in that order: (day, seq, sets, dels), sets a flat tuple (package, entry,
        # package, entry, ...), dels a tuple of packages.
        self.scans = []
        self.scan_keys = []         # event_key of each scan, for searching
        self.tail = None            # while replaying: what the last scan left running (else None)
        self.checkpoints = {}       # scan index (a multiple of CHECKPOINT) -> what ran after it
        self.late_seqs = []         # acceptance numbers of scans that went in before others
        # Closed runs of exposures: advisory number, first day, day it ended (the run is open at
        # the end of day d when first <= d < ended).
        self.iv_adv = array("I")
        self.iv_start = array("q")
        self.iv_end = array("q")
        self.imported = False       # the oldest scan is a snapshot read from an imported document
        self.base_open = {}         # advisory id -> day its exposure opened, as the document says
        self.number = 0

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

    # -- criticality and windows ---------------------------------------------------------
    def criticality_on(self, day: int, before: int = None) -> int:
        """Criticality at the end of `day`, counting only changes accepted before acceptance
        number `before` when given."""
        return _last_by_day(self.crit_log, day, before)

    def windows_on(self, day: int, before: int = None):
        return _last_by_day(self.windows_log, day, before)

    # -- scans, in the order of their moments --------------------------------------------
    def packages_at_index(self, index) -> dict:
        """What the deployment ran after the scan at position `index` of its order."""
        base = index - index % CHECKPOINT
        packages = dict(self.checkpoints[base])
        for j in range(base + 1, index + 1):
            _, _, sets, dels = self.scans[j]
            for pk in dels:
                packages.pop(pk, None)
            for i in range(0, len(sets), 2):
                packages[sets[i]] = sets[i + 1]
        return packages

    def scan_index_at(self, day) -> int:
        """Position of the last scan with a moment on or before the end of `day`, -1 if none."""
        return bisect_right(self.scan_keys, event_key(day + 1, 0) - 1) - 1

    def add_scan(self, day, seq, sets, dels, replaying=False):
        """Put a scan into the order. `sets`/`dels` are its changes relative to the scan before it
        in the order. Returns (position, what the deployment runs after it). When replaying the
        journal, a scan that ends the order does not build what runs after it (None): only
        the closing derivation needs that."""
        key = event_key(day, seq)
        pos = bisect_right(self.scan_keys, key)
        if replaying and pos == len(self.scans):
            tail = self.tail
            if tail is None:
                tail = self.tail = dict(self.packages_at_index(pos - 1)) if pos else {}
            for pk in dels:
                tail.pop(pk, None)
            for i in range(0, len(sets), 2):
                tail[sets[i]] = sets[i + 1]
            self.scans.append((day, seq, sets, dels))
            self.scan_keys.append(key)
            if pos % CHECKPOINT == 0:
                self.checkpoints[pos] = dict(tail)
            if self.last_scan_day is None or day > self.last_scan_day:
                self.last_scan_day = day
            return pos, None
        self.tail = None
        before = self.packages_at_index(pos - 1) if pos else {}
        after = dict(before)
        for pk in dels:
            after.pop(pk, None)
        for i in range(0, len(sets), 2):
            after[sets[i]] = sets[i + 1]
        if pos == len(self.scans):
            self.scans.append((day, seq, sets, dels))
            self.scan_keys.append(key)
            if pos % CHECKPOINT == 0:
                self.checkpoints[pos] = after
        else:
            # The scan that was next now follows this one: its changes are measured from it.
            nday, nseq, _, _ = self.scans[pos]
            nxt = self.packages_at_index(pos)
            nsets, ndels = diff_packages(after, nxt)
            self.scans.insert(pos, (day, seq, sets, dels))
            self.scan_keys.insert(pos, key)
            self.scans[pos + 1] = (nday, nseq, nsets, ndels)
            self.rebuild_checkpoints(pos)
        if self.last_scan_day is None or day > self.last_scan_day:
            self.last_scan_day = day
        return pos, after

    def rebuild_checkpoints(self, start):
        """Recompute the full copies at and after position `start` (the order changed there)."""
        for index in [i for i in self.checkpoints if i >= start]:
            del self.checkpoints[index]
        packages = self.packages_at_index(start - 1) if start else {}
        for j in range(start, len(self.scans)):
            _, _, sets, dels = self.scans[j]
            packages = dict(packages)
            for pk in dels:
                packages.pop(pk, None)
            for i in range(0, len(sets), 2):
                packages[sets[i]] = sets[i + 1]
            if j % CHECKPOINT == 0:
                self.checkpoints[j] = packages

    def as_of_json(self, day: int) -> dict:
        """The deployment as it stood at the end of `day`."""
        index = self.scan_index_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality_on(day), "windows": list(self.windows_on(day)),
                "packages": [] if index < 0 else self.package_records(self.packages_at_index(index)),
                "last_scan_day": None if index < 0 else self.scans[index][0]}


def diff_packages(before: dict, after: dict):
    """(sets, dels) turning the package map `before` into `after`."""
    sets = []
    for pk in sorted(after):
        if before.get(pk) != after[pk]:
            sets.append(pk)
            sets.append(after[pk])
    return tuple(sets), tuple(pk for pk in sorted(before) if pk not in after)


def _last_by_day(log, day, before=None):
    """Value of the last entry (day, seq, value) of `log` made on or before `day` (and accepted
    before acceptance number `before`)."""
    lo, hi = 0, len(log)
    while lo < hi:
        mid = (lo + hi) // 2
        if log[mid][0] <= day:
            lo = mid + 1
        else:
            hi = mid
    while lo > 0 and before is not None and log[lo - 1][1] >= before:
        lo -= 1
    return log[lo - 1][2] if lo else log[0][2]


class Advisory:
    __slots__ = ("advisory_id", "pk", "ranges", "severity", "likelihood", "published_day",
                 "exploited_day", "exploit_seq", "amended_day", "withdrawn_day", "states",
                 "number")

    def __init__(self, advisory_id, pk, ranges, severity, likelihood, published_day, seq=0):
        self.advisory_id = advisory_id
        self.pk = pk
        self.ranges = ranges
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None       # the day it has been exploited from (`since` or the flag's)
        self.exploit_seq = None         # acceptance number of the flag
        self.amended_day = None
        self.withdrawn_day = None
        # What the advisory was from each of its moments: (day, seq, ranges, severity, withdrawn).
        self.states = [(published_day, seq, ranges, severity, False)]
        self.number = 0

    @property
    def ecosystem(self):
        return self.pk[0]

    @property
    def package(self):
        return self.pk[1]

    @property
    def withdrawn(self):
        return self.withdrawn_day is not None

    def contains(self, key) -> bool:
        for rng in self.ranges:
            if rng.contains(key):
                return True
        return False

    def state_at(self, day, before=None):
        """(ranges, severity, withdrawn) at the end of `day` among the moments accepted before
        acceptance number `before`; None before the advisory was published."""
        found = None
        for entry in self.states:
            if entry[0] > day or (before is not None and entry[1] >= before):
                break
            found = entry
        return None if found is None else (found[2], found[3], found[4])

    def to_json(self, exploited_day=...) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.pk[0], "package": self.pk[1],
                "ranges": [r.to_json() for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day,
                "exploited_day": self.exploited_day if exploited_day is ... else exploited_day,
                "amended_day": self.amended_day, "withdrawn_day": self.withdrawn_day}


class Exposure:
    """An open exposure. Closed ones are kept as runs in the deployment (iv_*)."""
    __slots__ = ("deployment", "advisory", "version", "via", "opened_day", "fix_by", "accepted")

    def __init__(self, deployment, advisory, version, opened_day, via=()):
        self.deployment = deployment
        self.advisory = advisory
        self.version = version      # text, as the latest scan wrote it
        self.via = via
        self.opened_day = opened_day
        self.fix_by = opened_day + fix_by_offset(advisory.severity)
        self.accepted = False       # accepted on the day the state is read (the highest day)

    def base_weight(self) -> int:
        """criticality x severity x the exploited factor; 0 while accepted (the overdue factor
        depends on the day)."""
        if self.accepted:
            return 0
        return (self.deployment.criticality * self.advisory.severity
                * (10 if self.advisory.exploited_day is not None else 1))

    def weight(self, day: int) -> int:
        """Weight on `day` as if not accepted (a plan leaves accepted exposures off its list)."""
        adv = self.advisory
        w = self.deployment.criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            w *= 10
        if day > self.fix_by:
            w *= 5
        return w

    def to_json(self, highest_day: int, accepted_until=None) -> dict:
        return {"deployment_id": self.deployment.deployment_id,
                "advisory_id": self.advisory.advisory_id,
                "ecosystem": self.advisory.pk[0], "package": self.advisory.pk[1],
                "version": self.version, "via": list(self.via),
                "opened_day": self.opened_day, "fix_by": self.fix_by,
                "exploited": self.advisory.exploited_day is not None,
                "overdue": highest_day > self.fix_by and accepted_until is None,
                "accepted_until": accepted_until}


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180
