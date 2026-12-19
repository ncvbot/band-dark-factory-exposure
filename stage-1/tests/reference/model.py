"""In-process reference model of the Exposure stage-1 specification.

Pure Python, no I/O.  `Model.handle(...)` mirrors the HTTP API and returns
(status, body_dict_or_None).  Used for differential tests, plan validity /
closure-maximality checks, the section 11 loss, and the section 14 baseline
policy.  It follows the written requirements only; where the text is
ambiguous the choice made is listed in RULES.md section "Ambiguities".
"""
import copy
import json
import re

VERSION_RE = re.compile(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})')
PKG_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
ID_RE = re.compile(r'[A-Za-z0-9_.:-]{1,64}')

INVALID_JSON = object()  # sentinel: body that is not parseable JSON


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def vparse(s):
    m = VERSION_RE.fullmatch(s) if isinstance(s, str) else None
    if not m:
        return None
    return tuple(int(g) for g in m.groups())


def in_range(v, rng):
    """v, introduced, fixed: version strings (introduced/fixed may be None)."""
    t = vparse(v)
    if rng["introduced"] is not None and t < vparse(rng["introduced"]):
        return False
    if rng["fixed"] is not None and not (t < vparse(rng["fixed"])):
        return False
    return True


def in_any_range(v, ranges):
    return any(in_range(v, r) for r in ranges)


def fix_delta(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


class Err(Exception):
    def __init__(self, status, code, msg=""):
        self.status, self.code, self.msg = status, code, msg


def E(status, code):
    return Err(status, code, code)


def V():
    return Err(422, "validation_failed", "validation_failed")


def err_body(code, msg=""):
    return {"error": {"code": code, "message": msg or code}}


def exact_keys(body, required, optional=()):
    if not isinstance(body, dict):
        raise V()
    for k in required:
        if k not in body:
            raise V()
    for k in body:
        if k not in required and k not in optional:
            raise V()


def chk_day(d):
    if not is_int(d) or d < 0:
        raise V()


def chk_version(v):
    if not isinstance(v, str) or vparse(v) is None:
        raise V()


def chk_pkg(p):
    if not isinstance(p, str) or PKG_RE.fullmatch(p) is None:
        raise V()


def chk_id(p):
    if not isinstance(p, str) or ID_RE.fullmatch(p) is None:
        raise V()


class Model:
    def __init__(self):
        self.reset_state({"teams": [], "deployments": [], "feed_token": "feed-t",
                          "scanner_token": "scan-t", "ops_token": "ops-t"})

    # ------------------------------------------------------------ reset
    @staticmethod
    def validate_reset(b):
        exact_keys(b, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
        if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
            raise V()
        tokens = []
        tids = set()
        for t in b["teams"]:
            exact_keys(t, ["team_id", "token"])
            for k in ("team_id", "token"):
                if not isinstance(t[k], str) or t[k] == "":
                    raise V()
            if t["team_id"] in tids:
                raise V()
            tids.add(t["team_id"])
            tokens.append(t["token"])
        for k in ("feed_token", "scanner_token", "ops_token"):
            if not isinstance(b[k], str) or b[k] == "":
                raise V()
            tokens.append(b[k])
        if len(set(tokens)) != len(tokens):
            raise V()
        dids = set()
        for d in b["deployments"]:
            exact_keys(d, ["deployment_id", "team_id", "criticality", "windows"])
            if not isinstance(d["deployment_id"], str) or d["deployment_id"] == "":
                raise V()
            if d["deployment_id"] in dids:
                raise V()
            dids.add(d["deployment_id"])
            if d["team_id"] not in tids or not isinstance(d["team_id"], str):
                raise V()
            if not is_int(d["criticality"]) or not 1 <= d["criticality"] <= 5:
                raise V()
            Model._chk_windows(d["windows"])

    @staticmethod
    def _chk_windows(w):
        if not isinstance(w, list) or not w:
            raise V()
        if not all(is_int(x) and 0 <= x <= 6 for x in w) or len(set(w)) != len(w):
            raise V()

    def reset_state(self, b):
        self.validate_reset(b)
        self.team_tokens = {t["token"]: t["team_id"] for t in b["teams"]}
        self.teams = {t["team_id"] for t in b["teams"]}
        self.feed_token, self.scanner_token, self.ops_token = b["feed_token"], b["scanner_token"], b["ops_token"]
        self.caller_of = {t["token"]: ("team", t["team_id"]) for t in b["teams"]}
        self.caller_of[b["feed_token"]] = ("feed",)
        self.caller_of[b["scanner_token"]] = ("scanner",)
        self.caller_of[b["ops_token"]] = ("ops",)
        self.tokens_ever = set(self.caller_of)
        self.deployments = {}
        for d in b["deployments"]:
            self.deployments[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": {}, "last_scan_day": None}
        self.releases = {}      # package -> {version: day}
        self.advisories = {}    # id -> record
        self.exposures = {}     # (dep, adv) -> {opened_day, fix_by}
        self.plans = {}         # day -> plan
        self.highest = 0
        self.idem = {}          # (caller, key) -> (fingerprint, status, body)

    # ------------------------------------------------------------ dispatch
    def handle(self, method, path, token=None, idem=None, body=None, query=None):
        """-> (status, body).  body may be INVALID_JSON."""
        query = query or {}
        try:
            if path == "/_test/reset" and method == "POST":
                try:
                    self.validate_reset(body)
                except Err:
                    raise
                self.reset_state(body)
                return 204, None
            caller = self._auth(token)
            parts = [p for p in path.split("/") if p]
            r = self._route(method, parts)
            if r is None:
                raise E(404, "not_found")
            name, allowed, pathvars = r
            if caller not in allowed and caller[0] not in allowed:
                raise E(403, "forbidden")
            return self._exec(name, caller, pathvars, method, path, idem, body, query)
        except Err as e:
            return e.status, err_body(e.code, e.msg)

    def _auth(self, token):
        if token is None or token not in self.caller_of:
            raise E(401, "unauthenticated")
        return self.caller_of[token]

    def _route(self, method, p):
        n = len(p)
        if method == "POST":
            if p == ["releases"]:
                return "release", {"feed"}, {}
            if p == ["advisories"]:
                return "advisory", {"feed"}, {}
            if n == 3 and p[0] == "advisories" and p[2] == "exploited":
                return "exploited", {"feed"}, {"advisory_id": p[1]}
            if n == 3 and p[0] == "deployments" and p[2] == "scans":
                return "scan", {"scanner"}, {"deployment_id": p[1]}
            if n == 3 and p[0] == "deployments" and p[2] == "changes":
                return "change", {"ops"}, {"deployment_id": p[1]}
            if p == ["tokens"]:
                return "token", {"ops"}, {}
            if p == ["plans"]:
                return "plan", {"ops"}, {}
        if method == "GET":
            if n == 2 and p[0] == "advisories":
                return "get_advisory", {"ops"}, {"advisory_id": p[1]}
            if n == 2 and p[0] == "deployments":
                return "get_deployment", {"team", "ops"}, {"deployment_id": p[1]}
            if p == ["exposures"]:
                return "get_exposures", {"team", "ops"}, {}
            if p == ["summary"]:
                return "summary", {"ops"}, {}
        return None

    IDEMPOTENT = {"release", "advisory", "exploited", "scan", "change", "token", "plan"}

    def _exec(self, name, caller, pv, method, path, idem, body, query):
        # path ids
        if name in ("exploited", "get_advisory"):
            if pv["advisory_id"] not in self.advisories:
                raise E(404, "not_found")
        if name in ("scan", "change", "get_deployment"):
            dep = self.deployments.get(pv["deployment_id"])
            if dep is None:
                raise E(404, "not_found")
            if caller[0] == "team" and dep["team_id"] != caller[1]:
                raise E(404, "not_found")
        # reads
        if name == "get_advisory":
            return 200, {"advisory": self._adv_out(self.advisories[pv["advisory_id"]])}
        if name == "get_deployment":
            return 200, {"deployment": self._dep_out(self.deployments[pv["deployment_id"]])}
        if name == "get_exposures":
            return self._get_exposures(caller, query)
        if name == "summary":
            return 200, self._summary()
        # body
        if body is INVALID_JSON:
            raise V()
        if name in self.IDEMPOTENT:
            if idem is None or not (1 <= len(idem) <= 200):
                raise V()
        fn = getattr(self, "_v_" + name)
        fn(body)
        # repeated key
        ck = caller[0] if caller[0] != "team" else caller
        fp = (method, path, json.dumps(body, sort_keys=True))
        if (ck, idem) in self.idem:
            ofp, st, rb = self.idem[(ck, idem)]
            if ofp != fp:
                raise E(409, "idempotency_key_reuse")
            return st, copy.deepcopy(rb)
        # stale
        if body["day"] < self.highest:
            return self._store(ck, idem, fp, 409, err_body("stale_time", "stale_time"))
        try:
            st, rb = getattr(self, "_do_" + name)(body, pv)
        except Err as e:
            return self._store(ck, idem, fp, e.status, err_body(e.code, e.msg))
        self.highest = max(self.highest, body["day"])
        return self._store(ck, idem, fp, st, rb)

    def _store(self, ck, idem, fp, st, rb):
        self.idem[(ck, idem)] = (fp, st, copy.deepcopy(rb))
        return st, rb

    # ------------------------------------------------------------ validators
    def _v_release(self, b):
        exact_keys(b, ["package", "version", "day"])
        chk_pkg(b["package"]); chk_version(b["version"]); chk_day(b["day"])

    def _v_advisory(self, b):
        exact_keys(b, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"])
        chk_id(b["advisory_id"]); chk_pkg(b["package"]); chk_day(b["day"])
        rs = b["ranges"]
        if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
            raise V()
        for r in rs:
            exact_keys(r, ["introduced", "fixed"])
            for k in ("introduced", "fixed"):
                if r[k] is not None:
                    chk_version(r[k])
            if r["introduced"] is not None and r["fixed"] is not None:
                if not vparse(r["introduced"]) < vparse(r["fixed"]):
                    raise V()
        if not is_int(b["severity"]) or not 0 <= b["severity"] <= 100:
            raise V()
        if not is_int(b["likelihood"]) or not 0 <= b["likelihood"] <= 1000:
            raise V()

    def _v_exploited(self, b):
        exact_keys(b, ["day"]); chk_day(b["day"])

    def _v_scan(self, b):
        exact_keys(b, ["day", "packages"]); chk_day(b["day"])
        if not isinstance(b["packages"], list):
            raise V()
        seen = set()
        for p in b["packages"]:
            exact_keys(p, ["package", "version"])
            chk_pkg(p["package"]); chk_version(p["version"])
            if p["package"] in seen:
                raise V()
            seen.add(p["package"])

    def _v_change(self, b):
        exact_keys(b, ["day"], ["criticality", "windows"]); chk_day(b["day"])
        if "criticality" not in b and "windows" not in b:
            raise V()
        if "criticality" in b and (not is_int(b["criticality"]) or not 1 <= b["criticality"] <= 5):
            raise V()
        if "windows" in b:
            self._chk_windows(b["windows"])

    def _v_token(self, b):
        # Body: {"token", "day"} plus exactly one of "team_id" (a team) or "role" ("feed" | "scanner").
        # (Shape confirmed by the stage-1 simulator: {"role": "feed"|"scanner", ...} / {"team_id": ...}.)
        if not isinstance(b, dict):
            raise V()
        for k in b:
            if k not in ("token", "day", "team_id", "role"):
                raise V()
        if "token" not in b or "day" not in b:
            raise V()
        if not isinstance(b["token"], str) or b["token"] == "":
            raise V()
        chk_day(b["day"])
        if ("team_id" in b) == ("role" in b):
            raise V()
        if "team_id" in b:
            chk_id(b["team_id"])
        elif b["role"] not in ("feed", "scanner"):
            raise V()

    def _v_plan(self, b):
        exact_keys(b, ["day", "slots"]); chk_day(b["day"])
        if not is_int(b["slots"]) or not 0 <= b["slots"] <= 1000:
            raise V()

    # ------------------------------------------------------------ actions
    def _do_release(self, b, pv):
        vs = self.releases.setdefault(b["package"], {})
        if b["version"] in vs:
            if not vs:  # pragma: no cover
                del self.releases[b["package"]]
            raise E(409, "already_released")
        vs[b["version"]] = b["day"]
        return 201, {"release": {"package": b["package"], "version": b["version"], "day": b["day"]}}

    def _do_advisory(self, b, pv):
        if b["advisory_id"] in self.advisories:
            raise E(409, "already_exists")
        a = {"advisory_id": b["advisory_id"], "package": b["package"],
             "ranges": copy.deepcopy(b["ranges"]), "severity": b["severity"],
             "likelihood": b["likelihood"], "published_day": b["day"], "exploited_day": None}
        self.advisories[a["advisory_id"]] = a
        for did, d in self.deployments.items():
            v = d["packages"].get(a["package"])
            if v is not None and in_any_range(v, a["ranges"]):
                self.exposures[(did, a["advisory_id"])] = {
                    "opened_day": b["day"], "fix_by": b["day"] + fix_delta(a["severity"])}
        return 201, {"advisory": self._adv_out(a)}

    def _do_exploited(self, b, pv):
        a = self.advisories[pv["advisory_id"]]
        if a["exploited_day"] is not None:
            raise E(409, "already_exploited")
        a["exploited_day"] = b["day"]
        return 200, {"advisory": self._adv_out(a)}

    def _do_scan(self, b, pv):
        for p in b["packages"]:
            if p["version"] not in self.releases.get(p["package"], {}):
                raise E(409, "unknown_release")
        d = self.deployments[pv["deployment_id"]]
        d["packages"] = {p["package"]: p["version"] for p in b["packages"]}
        d["last_scan_day"] = b["day"]
        self._recompute(d, b["day"])
        return 200, {"deployment": self._dep_out(d)}

    def _recompute(self, d, day):
        did = d["deployment_id"]
        holds = set()
        for aid, a in self.advisories.items():
            v = d["packages"].get(a["package"])
            if v is not None and in_any_range(v, a["ranges"]):
                holds.add(aid)
        for key in [k for k in self.exposures if k[0] == did]:
            if key[1] not in holds:
                del self.exposures[key]
        for aid in holds:
            if (did, aid) not in self.exposures:
                a = self.advisories[aid]
                self.exposures[(did, aid)] = {"opened_day": day, "fix_by": day + fix_delta(a["severity"])}

    def _do_change(self, b, pv):
        d = self.deployments[pv["deployment_id"]]
        if "criticality" in b:
            d["criticality"] = b["criticality"]
        if "windows" in b:
            d["windows"] = list(b["windows"])
        return 200, {"deployment": self._dep_out(d)}

    def _do_token(self, b, pv):
        if "team_id" in b:
            if b["team_id"] not in self.teams:
                raise E(404, "not_found")
            who = ("team", b["team_id"])
        else:
            who = (b["role"],)
        if b["token"] in self.tokens_ever:
            raise E(409, "token_taken")
        for t in [t for t, c in self.caller_of.items() if c == who]:
            del self.caller_of[t]
        self.caller_of[b["token"]] = who
        self.tokens_ever.add(b["token"])
        out = {"day": b["day"]}
        if who[0] == "team":
            out = {"team_id": who[1], "day": b["day"]}
        else:
            out = {"role": who[0], "day": b["day"]}
        return 200, {"token": out}

    def _do_plan(self, b, pv):
        if b["day"] in self.plans:
            raise E(409, "already_planned")
        ups = self.baseline_plan(b["day"], b["slots"])
        plan = {"day": b["day"], "slots": b["slots"], "upgrades": ups}
        self.plans[b["day"]] = plan
        return 201, {"plan": copy.deepcopy(plan)}

    # ------------------------------------------------------------ reads
    def _adv_out(self, a):
        return copy.deepcopy(a)

    def _dep_out(self, d):
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": list(d["windows"]),
                "packages": [{"package": p, "version": d["packages"][p]} for p in sorted(d["packages"])],
                "last_scan_day": d["last_scan_day"]}

    def exposure_out(self, key, day=None):
        did, aid = key
        e = self.exposures[key]
        a = self.advisories[aid]
        day = self.highest if day is None else day
        return {"deployment_id": did, "advisory_id": aid, "package": a["package"],
                "version": self.deployments[did]["packages"][a["package"]],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": a["exploited_day"] is not None, "overdue": day > e["fix_by"]}

    def weight(self, key, day=None):
        day = self.highest if day is None else day
        did, aid = key
        e = self.exposures[key]
        a = self.advisories[aid]
        w = self.deployments[did]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        return w

    def _get_exposures(self, caller, q):
        limit, after, depf = 100, None, None
        if "limit" in q:
            if not re.fullmatch(r"[0-9]+", q["limit"]) or not 1 <= int(q["limit"]) <= 500:
                raise V()
            limit = int(q["limit"])
        if "after" in q:
            parts = q["after"].split("/")
            if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                raise V()
            after = tuple(parts)
        if "deployment_id" in q:
            depf = q["deployment_id"]
            dep = self.deployments.get(depf)
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise E(404, "not_found")
        keys = sorted(k for k in self.exposures
                      if (caller[0] != "team" or self.deployments[k[0]]["team_id"] == caller[1])
                      and (depf is None or k[0] == depf)
                      and (after is None or k > after))
        page = keys[:limit]
        return 200, {"exposures": [self.exposure_out(k) for k in page], "has_more": len(keys) > limit}

    def _summary(self):
        d = self.highest
        keys = list(self.exposures)
        return {"day": d, "open_exposures": len(keys),
                "overdue": sum(1 for k in keys if d > self.exposures[k]["fix_by"]),
                "exploited_open": sum(1 for k in keys if self.advisories[k[1]]["exploited_day"] is not None),
                "risk": sum(self.weight(k, d) for k in keys)}

    # ------------------------------------------------------------ plans
    def released_versions(self, pkg):
        return sorted(self.releases.get(pkg, {}), key=vparse)

    def closing_versions(self, did, pkg):
        """released versions newer than the running one, per advisory: returns
        dict adv_id -> list of closing versions, for open exposures on (did,pkg)."""
        d = self.deployments[did]
        run = vparse(d["packages"][pkg])
        out = {}
        for (dd, aid) in self.exposures:
            if dd == did and self.advisories[aid]["package"] == pkg:
                out[aid] = [v for v in self.released_versions(pkg) if vparse(v) > run
                            and not in_any_range(v, self.advisories[aid]["ranges"])]
        return out

    def eligible_deployments(self, day):
        return [did for did, d in self.deployments.items() if day % 7 in d["windows"]]

    def baseline_plan(self, day, slots):
        """Section 14 starting policy."""
        elig = set(self.eligible_deployments(day))
        cands = []
        for key in self.exposures:
            did, aid = key
            if did not in elig:
                continue
            a = self.advisories[aid]
            run = self.deployments[did]["packages"][a["package"]]
            closers = [v for v in self.released_versions(a["package"])
                       if vparse(v) > vparse(run) and not in_any_range(v, a["ranges"])]
            if closers:
                cands.append((-self.weight(key, day), did, aid, closers[0]))
        cands.sort()
        ups, used = [], set()
        for _, did, aid, v in cands:
            if len(ups) >= slots:
                break
            pkg = self.advisories[aid]["package"]
            if (did, pkg) in used:
                continue
            used.add((did, pkg))
            ups.append({"deployment_id": did, "package": pkg, "version": v})
        return ups

    def plan_violations(self, day, slots, upgrades):
        """Check a plan against rules 3 and 4 of section 1.  Returns list of strings."""
        bad = []
        if not isinstance(upgrades, list):
            return ["upgrades not a list"]
        if len(upgrades) > slots:
            bad.append("more than slots upgrades")
        used = set()
        for u in upgrades:
            if not isinstance(u, dict) or set(u) != {"deployment_id", "package", "version"}:
                bad.append("bad upgrade shape %r" % (u,)); continue
            did, pkg, ver = u["deployment_id"], u["package"], u["version"]
            d = self.deployments.get(did)
            if d is None:
                bad.append("unknown deployment %r" % did); continue
            if day % 7 not in d["windows"]:
                bad.append("%s not in window on day %d" % (did, day))
            if pkg not in d["packages"]:
                bad.append("%s does not run %s" % (did, pkg)); continue
            if (did, pkg) in used:
                bad.append("duplicate %s/%s" % (did, pkg))
            used.add((did, pkg))
            if ver not in self.releases.get(pkg, {}):
                bad.append("%s %s not released" % (pkg, ver)); continue
            if not vparse(ver) > vparse(d["packages"][pkg]):
                bad.append("%s/%s %s not newer than running" % (did, pkg, ver))
        if len(upgrades) < slots and not bad:
            for did in self.eligible_deployments(day):
                for pkg in self.deployments[did]["packages"]:
                    if (did, pkg) in used:
                        continue
                    if any(self.closing_versions(did, pkg).values()):
                        bad.append("plan has free slots but %s/%s can close an exposure" % (did, pkg))
        return bad

    def plan_loss_after(self, day, upgrades):
        """Weight sum on `day` of the exposures that would hold after the upgrades
        are carried out (section 11), without mutating the model."""
        total = 0
        ups = {(u["deployment_id"], u["package"]): u["version"] for u in upgrades}
        for key in self.exposures:
            did, aid = key
            a = self.advisories[aid]
            v = ups.get((did, a["package"]))
            if v is not None and not in_any_range(v, a["ranges"]):
                continue
            total += self.weight(key, day)
        return total

    def carry_out(self, upgrades, day, scanner_token, idem_prefix="co"):
        """Team carries out the plan; scanner reports the result (section 8/10)."""
        by = {}
        for u in upgrades:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for did, ch in sorted(by.items()):
            pk = dict(self.deployments[did]["packages"]); pk.update(ch)
            st, _ = self.handle("POST", "/deployments/%s/scans" % did, scanner_token,
                                "%s-%s-%d" % (idem_prefix, did, day),
                                {"day": day, "packages": [{"package": p, "version": v} for p, v in sorted(pk.items())]})
            assert st == 200, st

    def snapshot(self):
        return copy.deepcopy(self.__dict__)

    def restore(self, snap):
        self.__dict__.clear(); self.__dict__.update(copy.deepcopy(snap))
