"""In-process reference model of Exposure stage 2 (stage 1 + ecosystems, slots, yanks, freezes).

`Model.handle(method, path, token, idem, body, query)` -> (status, body).  Pure Python.
Written from the stage-2 and stage-1 texts only; ambiguities are listed in ../RULES.md.
"""
import copy
import json
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eco_versions as ev  # noqa: E402

PKG_RE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
ID_RE = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
ECOS = ev.ECOSYSTEMS
INVALID_JSON = object()


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def fix_delta(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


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


def chk_pkg(p):
    if not isinstance(p, str) or PKG_RE.fullmatch(p) is None:
        raise V()


def chk_id(p):
    if not isinstance(p, str) or ID_RE.fullmatch(p) is None:
        raise V()


def chk_eco(b):
    e = b.get("ecosystem", "plain")
    if not isinstance(e, str) or e not in ECOS:
        raise V()
    return e


def chk_ver(eco, v):
    k = ev.parse(eco, v)
    if k is None:
        raise V()
    return k


class Model:
    def __init__(self):
        self.reset_state({"teams": [], "deployments": [], "feed_token": "feed-t",
                          "scanner_token": "scan-t", "ops_token": "ops-t"})

    # ------------------------------------------------------------ version helpers
    def pk(self, eco, text):
        c = self.__dict__.setdefault("_pc", {})
        k = (eco, text)
        if k not in c:
            c[k] = ev.parse(eco, text)
        return c[k]

    def vcmp(self, eco, a, b):
        return ev.cmp(eco, self.pk(eco, a), self.pk(eco, b))

    def inside(self, eco, v, rng):
        if rng["introduced"] is not None and self.vcmp(eco, v, rng["introduced"]) < 0:
            return False
        if rng["fixed"] is not None and not self.vcmp(eco, v, rng["fixed"]) < 0:
            return False
        return True

    def in_any(self, eco, v, ranges):
        return any(self.inside(eco, v, r) for r in ranges)

    def find_release(self, eco, pkg, text):
        idx = self.rindex.get((eco, pkg))
        if not idx:
            return None
        return idx.get(self._canon(eco, text))

    # ------------------------------------------------------------ reset
    @staticmethod
    def validate_reset(b):
        exact_keys(b, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
        if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
            raise V()
        tokens, tids = [], set()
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
            if not isinstance(d["deployment_id"], str) or d["deployment_id"] == "" or d["deployment_id"] in dids:
                raise V()
            dids.add(d["deployment_id"])
            if not isinstance(d["team_id"], str) or d["team_id"] not in tids:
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
        self.teams = {t["team_id"] for t in b["teams"]}
        self.caller_of = {t["token"]: ("team", t["team_id"]) for t in b["teams"]}
        self.caller_of[b["feed_token"]] = ("feed",)
        self.caller_of[b["scanner_token"]] = ("scanner",)
        self.caller_of[b["ops_token"]] = ("ops",)
        self.tokens_ever = set(self.caller_of)
        self.deployments = {d["deployment_id"]: {
            "deployment_id": d["deployment_id"], "team_id": d["team_id"], "criticality": d["criticality"],
            "windows": list(d["windows"]), "packages": {}, "last_scan_day": None} for d in b["deployments"]}
        self.releases = {}      # (eco, pkg) -> [ {version, day, yanked} ]
        self.rindex = {}        # (eco, pkg) -> {canonical version: record}
        self.advisories = {}
        self.exposures = {}     # (dep, adv) -> {opened_day, fix_by}
        self.plans = {}
        self.freezes = {}       # dep -> [(from, until)]
        self.highest = 0
        self.idem = {}

    # ------------------------------------------------------------ dispatch
    def handle(self, method, path, token=None, idem=None, body=None, query=None):
        query = query or {}
        try:
            if path == "/_test/reset" and method == "POST":
                self.reset_state(body)
                return 204, None
            caller = self._auth(token)
            parts = [p for p in path.split("/") if p]
            r = self._route(method, parts)
            if r is None:
                raise E(404, "not_found")
            name, allowed, pv = r
            if caller not in allowed and caller[0] not in allowed:
                raise E(403, "forbidden")
            return self._exec(name, caller, pv, method, path, idem, body, query)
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
            if p == ["yanks"]:
                return "yank", {"feed"}, {}
            if p == ["freezes"]:
                return "freeze", {"team", "ops"}, {}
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

    IDEMPOTENT = {"release", "advisory", "exploited", "scan", "change", "token", "plan", "yank", "freeze"}

    def _exec(self, name, caller, pv, method, path, idem, body, query):
        if name in ("exploited", "get_advisory") and pv["advisory_id"] not in self.advisories:
            raise E(404, "not_found")
        if name in ("scan", "change", "get_deployment"):
            dep = self.deployments.get(pv["deployment_id"])
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise E(404, "not_found")
        if name == "get_advisory":
            return 200, {"advisory": self._adv_out(self.advisories[pv["advisory_id"]])}
        if name == "get_deployment":
            return 200, {"deployment": self._dep_out(self.deployments[pv["deployment_id"]])}
        if name == "get_exposures":
            return self._get_exposures(caller, query)
        if name == "summary":
            return 200, self._summary()
        if body is INVALID_JSON:
            raise V()
        if idem is None or not (1 <= len(idem) <= 200):
            raise V()
        getattr(self, "_v_" + name)(body)
        ck = caller[0] if caller[0] != "team" else caller
        fp = (method, path, json.dumps(body, sort_keys=True))
        if (ck, idem) in self.idem:
            ofp, st, rb = self.idem[(ck, idem)]
            if ofp != fp:
                raise E(409, "idempotency_key_reuse")
            return st, copy.deepcopy(rb)
        if body["day"] < self.highest:
            return self._store(ck, idem, fp, 409, err_body("stale_time", "stale_time"))
        try:
            st, rb = getattr(self, "_do_" + name)(body, pv, caller)
        except Err as e:
            return self._store(ck, idem, fp, e.status, err_body(e.code, e.msg))
        self.highest = max(self.highest, body["day"])
        return self._store(ck, idem, fp, st, rb)

    def _store(self, ck, idem, fp, st, rb):
        self.idem[(ck, idem)] = (fp, st, copy.deepcopy(rb))
        return st, rb

    # ------------------------------------------------------------ validators
    def _v_release(self, b):
        exact_keys(b, ["package", "version", "day"], ["ecosystem"])
        eco = chk_eco(b); chk_pkg(b["package"]); chk_ver(eco, b["version"]); chk_day(b["day"])

    def _v_yank(self, b):
        self._v_release(b)

    def _v_advisory(self, b):
        exact_keys(b, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"], ["ecosystem"])
        eco = chk_eco(b)
        chk_id(b["advisory_id"]); chk_pkg(b["package"]); chk_day(b["day"])
        rs = b["ranges"]
        if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
            raise V()
        for r in rs:
            exact_keys(r, ["introduced", "fixed"])
            keys = {}
            for k in ("introduced", "fixed"):
                if r[k] is not None:
                    keys[k] = chk_ver(eco, r[k])
            if len(keys) == 2 and not ev.cmp(eco, keys["introduced"], keys["fixed"]) < 0:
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
            exact_keys(p, ["package", "version"], ["ecosystem"])
            eco = chk_eco(p); chk_pkg(p["package"]); chk_ver(eco, p["version"])
            if (eco, p["package"]) in seen:
                raise V()
            seen.add((eco, p["package"]))

    def _v_change(self, b):
        exact_keys(b, ["day"], ["criticality", "windows"]); chk_day(b["day"])
        if "criticality" not in b and "windows" not in b:
            raise V()
        if "criticality" in b and (not is_int(b["criticality"]) or not 1 <= b["criticality"] <= 5):
            raise V()
        if "windows" in b:
            self._chk_windows(b["windows"])

    def _v_token(self, b):
        if not isinstance(b, dict):
            raise V()
        for k in b:
            if k not in ("token", "day", "team_id", "role"):
                raise V()
        if "token" not in b or "day" not in b or not isinstance(b["token"], str) or b["token"] == "":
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

    def _v_freeze(self, b):
        exact_keys(b, ["deployment_id", "from", "until", "day"])
        if not isinstance(b["deployment_id"], str) or ID_RE.fullmatch(b["deployment_id"]) is None:
            raise V()
        chk_day(b["day"])
        if not is_int(b["from"]) or b["from"] < b["day"]:
            raise V()
        if not is_int(b["until"]) or b["until"] < b["from"]:
            raise V()

    # ------------------------------------------------------------ actions
    def _do_release(self, b, pv, caller):
        eco = b.get("ecosystem", "plain")
        if self.find_release(eco, b["package"], b["version"]) is not None:
            raise E(409, "already_released")
        rec = {"version": b["version"], "day": b["day"], "yanked": False}
        self.releases.setdefault((eco, b["package"]), []).append(rec)
        self.rindex.setdefault((eco, b["package"]), {})[self._canon(eco, b["version"])] = rec
        return 201, {"release": {"ecosystem": eco, "package": b["package"], "version": b["version"], "day": b["day"]}}

    def _do_yank(self, b, pv, caller):
        eco = b.get("ecosystem", "plain")
        rec = self.find_release(eco, b["package"], b["version"])
        if rec is None:
            raise E(409, "unknown_release")
        if rec["yanked"]:
            raise E(409, "already_yanked")
        rec["yanked"] = True
        return 200, {"yank": {"ecosystem": eco, "package": b["package"], "version": rec["version"], "day": b["day"]}}

    def _do_advisory(self, b, pv, caller):
        if b["advisory_id"] in self.advisories:
            raise E(409, "already_exists")
        eco = b.get("ecosystem", "plain")
        a = {"advisory_id": b["advisory_id"], "ecosystem": eco, "package": b["package"],
             "ranges": copy.deepcopy(b["ranges"]), "severity": b["severity"], "likelihood": b["likelihood"],
             "published_day": b["day"], "exploited_day": None}
        self.advisories[a["advisory_id"]] = a
        for did, d in self.deployments.items():
            v = d["packages"].get((eco, a["package"]))
            if v is not None and self.in_any(eco, v, a["ranges"]):
                self.exposures[(did, a["advisory_id"])] = {"opened_day": b["day"], "fix_by": b["day"] + fix_delta(a["severity"])}
        return 201, {"advisory": self._adv_out(a)}

    def _do_exploited(self, b, pv, caller):
        a = self.advisories[pv["advisory_id"]]
        if a["exploited_day"] is not None:
            raise E(409, "already_exploited")
        a["exploited_day"] = b["day"]
        return 200, {"advisory": self._adv_out(a)}

    def _do_scan(self, b, pv, caller):
        for p in b["packages"]:
            if self.find_release(p.get("ecosystem", "plain"), p["package"], p["version"]) is None:
                raise E(409, "unknown_release")
        d = self.deployments[pv["deployment_id"]]
        d["packages"] = {(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in b["packages"]}
        d["last_scan_day"] = b["day"]
        self._recompute(d, b["day"])
        return 200, {"deployment": self._dep_out(d)}

    def _recompute(self, d, day):
        did = d["deployment_id"]
        holds = set()
        for aid, a in self.advisories.items():
            v = d["packages"].get((a["ecosystem"], a["package"]))
            if v is not None and self.in_any(a["ecosystem"], v, a["ranges"]):
                holds.add(aid)
        for key in [k for k in self.exposures if k[0] == did]:
            if key[1] not in holds:
                del self.exposures[key]
        for aid in holds:
            if (did, aid) not in self.exposures:
                self.exposures[(did, aid)] = {"opened_day": day, "fix_by": day + fix_delta(self.advisories[aid]["severity"])}

    def _do_change(self, b, pv, caller):
        d = self.deployments[pv["deployment_id"]]
        if "criticality" in b:
            d["criticality"] = b["criticality"]
        if "windows" in b:
            d["windows"] = list(b["windows"])
        return 200, {"deployment": self._dep_out(d)}

    def _do_token(self, b, pv, caller):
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
        out = {"team_id": who[1], "day": b["day"]} if who[0] == "team" else {"role": who[0], "day": b["day"]}
        return 200, {"token": out}

    def _do_freeze(self, b, pv, caller):
        d = self.deployments.get(b["deployment_id"])
        if d is None or (caller[0] == "team" and d["team_id"] != caller[1]):
            raise E(404, "not_found")
        self.freezes.setdefault(b["deployment_id"], []).append((b["from"], b["until"]))
        return 201, {"freeze": {"deployment_id": b["deployment_id"], "from": b["from"], "until": b["until"], "day": b["day"]}}

    def _do_plan(self, b, pv, caller):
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
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": [{"ecosystem": e, "package": p, "version": d["packages"][(e, p)]} for e, p in sorted(d["packages"])],
                "last_scan_day": d["last_scan_day"]}

    def exposure_out(self, key, day=None):
        did, aid = key
        e = self.exposures[key]
        a = self.advisories[aid]
        day = self.highest if day is None else day
        return {"deployment_id": did, "advisory_id": aid, "ecosystem": a["ecosystem"], "package": a["package"],
                "version": self.deployments[did]["packages"][(a["ecosystem"], a["package"])],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": a["exploited_day"] is not None, "overdue": day > e["fix_by"]}

    def weight(self, key, day=None):
        day = self.highest if day is None else day
        did, aid = key
        e, a = self.exposures[key], self.advisories[aid]
        w = self.deployments[did]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        return w

    def _get_exposures(self, caller, q):
        limit, after, depf, eco = 100, None, None, None
        if "limit" in q:
            if not re.fullmatch(r"[0-9]+", q["limit"]) or not 1 <= int(q["limit"]) <= 500:
                raise V()
            limit = int(q["limit"])
        if "after" in q:
            parts = q["after"].split("/")
            if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                raise V()
            after = tuple(parts)
        if "ecosystem" in q:
            if q["ecosystem"] not in ECOS:
                raise V()
            eco = q["ecosystem"]
        if "deployment_id" in q:
            depf = q["deployment_id"]
            dep = self.deployments.get(depf)
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise E(404, "not_found")
        keys = sorted(k for k in self.exposures
                      if (caller[0] != "team" or self.deployments[k[0]]["team_id"] == caller[1])
                      and (depf is None or k[0] == depf)
                      and (eco is None or self.advisories[k[1]]["ecosystem"] == eco)
                      and (after is None or k > after))
        return 200, {"exposures": [self.exposure_out(k) for k in keys[:limit]], "has_more": len(keys) > limit}

    def _summary(self):
        d = self.highest
        keys = list(self.exposures)
        return {"day": d, "open_exposures": len(keys),
                "overdue": sum(1 for k in keys if d > self.exposures[k]["fix_by"]),
                "exploited_open": sum(1 for k in keys if self.advisories[k[1]]["exploited_day"] is not None),
                "risk": sum(self.weight(k, d) for k in keys)}

    # ------------------------------------------------------------ plans
    def frozen(self, did, day):
        return any(f <= day <= u for f, u in self.freezes.get(did, []))

    def eligible_deployments(self, day):
        return [did for did, d in self.deployments.items() if day % 7 in d["windows"] and not self.frozen(did, day)]

    def usable_versions(self, eco, pkg):
        """released, not yanked, oldest first (ecosystem order)"""
        import functools
        recs = [r for r in self.releases.get((eco, pkg), []) if not r["yanked"]]
        return sorted(recs, key=functools.cmp_to_key(lambda x, y: self.vcmp(eco, x["version"], y["version"])))

    def closers(self, did, aid, usable=None):
        """usable released versions newer than the running one that close exposure (did, aid), oldest first"""
        a = self.advisories[aid]
        eco, pkg = a["ecosystem"], a["package"]
        run = self.deployments[did]["packages"][(eco, pkg)]
        if usable is None:
            usable = self.usable_versions(eco, pkg)
        return [r["version"] for r in usable if self.vcmp(eco, r["version"], run) > 0 and not self.in_any(eco, r["version"], a["ranges"])]

    def _canon(self, eco, text):
        # canonical hashable form of a version (equal versions -> equal values)
        return repr(self.pk(eco, text))

    def baseline_plan(self, day, slots):
        """Stage-2 starting policy."""
        elig = set(self.eligible_deployments(day))
        usable = {}
        cands = []
        for key in self.exposures:
            did, aid = key
            if did not in elig:
                continue
            a = self.advisories[aid]
            k = (a["ecosystem"], a["package"])
            if k not in usable:
                usable[k] = self.usable_versions(*k)
            if self.closers(did, aid, usable[k]):
                cands.append((-self.weight(key, day), did, aid))
        cands.sort()
        ups, used = [], set()
        plain, shared = 0, set()
        for _, did, aid in cands:
            a = self.advisories[aid]
            eco, pkg = a["ecosystem"], a["package"]
            if (did, eco, pkg) in used:
                continue
            for v in self.closers(did, aid, usable[(eco, pkg)]):
                if eco == "plain":
                    cost = plain + 1 + len(shared)
                    grp = None
                else:
                    grp = (eco, pkg, self._canon(eco, v))
                    cost = plain + len(shared) + (0 if grp in shared else 1)
                if cost <= slots:
                    ups.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": v})
                    used.add((did, eco, pkg))
                    if grp is None:
                        plain += 1
                    else:
                        shared.add(grp)
                    break
        return ups

    def slot_cost(self, upgrades):
        """slots taken: each plain upgrade 1; non-plain upgrades of one package to the same version share one"""
        plain = 0
        shared = set()
        for u in upgrades:
            eco = u.get("ecosystem", "plain")
            if eco == "plain":
                plain += 1
            else:
                shared.add((eco, u["package"], self._canon(eco, u["version"])))
        return plain + len(shared)

    def plan_violations(self, day, slots, upgrades):
        """Rules 3 and 4 with slots, yanks and freezes.  Returns a list of problems."""
        bad = []
        if not isinstance(upgrades, list):
            return ["upgrades not a list"]
        used = set()
        for u in upgrades:
            if not isinstance(u, dict) or set(u) != {"deployment_id", "ecosystem", "package", "version"}:
                bad.append("bad upgrade shape %r" % (u,)); continue
            did, eco, pkg, ver = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
            d = self.deployments.get(did)
            if d is None:
                bad.append("unknown deployment %r" % did); continue
            if eco not in ECOS:
                bad.append("bad ecosystem"); continue
            if day % 7 not in d["windows"]:
                bad.append("%s not in window on day %d" % (did, day))
            if self.frozen(did, day):
                bad.append("%s frozen on day %d" % (did, day))
            if (eco, pkg) not in d["packages"]:
                bad.append("%s does not run %s %s" % (did, eco, pkg)); continue
            if (did, eco, pkg) in used:
                bad.append("duplicate %s/%s/%s" % (did, eco, pkg))
            used.add((did, eco, pkg))
            rec = self.find_release(eco, pkg, ver) if ev.parse(eco, ver) is not None else None
            if rec is None:
                bad.append("%s %s %s not released" % (eco, pkg, ver)); continue
            if rec["version"] != ver:
                bad.append("%s %s %s must be written as released (%s)" % (eco, pkg, ver, rec["version"]))
            if rec["yanked"]:
                bad.append("%s %s %s is yanked" % (eco, pkg, ver))
            if not self.vcmp(eco, ver, d["packages"][(eco, pkg)]) > 0:
                bad.append("%s/%s %s not newer than running" % (did, pkg, ver))
        if not bad:
            cost = self.slot_cost(upgrades)
            if cost > slots:
                bad.append("upgrades take %d slots of %d" % (cost, slots))
            elif cost < slots:
                for did in self.eligible_deployments(day):
                    for (eco, pkg) in self.deployments[did]["packages"]:
                        if (did, eco, pkg) in used:
                            continue
                        for (dd, aid) in self.exposures:
                            a = self.advisories[aid]
                            if dd == did and a["ecosystem"] == eco and a["package"] == pkg and self.closers(did, aid):
                                bad.append("plan takes %d of %d slots but %s/%s %s can close %s" % (cost, slots, did, eco, pkg, aid))
                                break
        return bad

    def loss_after(self, day, upgrades):
        """Section 11 weight sum on `day` of exposures holding after the upgrades are carried out."""
        ups = {(u["deployment_id"], u.get("ecosystem", "plain"), u["package"]): u["version"] for u in upgrades}
        total = 0
        for key in self.exposures:
            did, aid = key
            a = self.advisories[aid]
            v = ups.get((did, a["ecosystem"], a["package"]))
            if v is not None and not self.in_any(a["ecosystem"], v, a["ranges"]):
                continue
            total += self.weight(key, day)
        return total
