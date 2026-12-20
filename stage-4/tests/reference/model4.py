"""In-process reference model of Exposure stage 4 (stage 3 + amendments/withdrawals, exploits found late, late scans, `known`, acceptances).

`Model.handle(method, path, token, idem, body, query)` -> (status, body).  Pure Python, written from the stage-4 text (see ../RULES.md).

Design: every accepted (200/201) request is appended to an ORDERED LOG with its acceptance sequence number.  A *view* is built by replay:
the log is cut to the prefix accepted before the first accepted request with day > known (`known`), the events of day <= as_of are sorted
by (day, acceptance order) and applied to a fresh state (exploit flags are applied whatever their day: they say when the advisory has been
exploited since, "as known now").  The live state (`self.deployments`, `self.advisories`, `self.exposures`) is the replay of the whole log
and is refreshed after every accepted request, so the stage-3 helpers (rule 3/4 search, baseline plan) work on it unchanged.

Public helpers used by tests: `view(as_of, known)`, `exposure_out`, `plan_violations(day, slots, upgrades)` (rules 3/4; exposures accepted on the
plan's day are not open for rule 4), `baseline_plan`, `loss_after`, `export_log` / `import_log` (state transfer of this model).
"""
import copy
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model3 as m3  # noqa: E402
from model3 import (E, V, Err, err_body, exact_keys, chk_day, chk_pkg, chk_id, chk_eco, chk_ver, is_int, fix_delta,  # noqa: E402,F401
                    ID_RE, INVALID_JSON, ECOS)
import eco_versions as ev  # noqa: E402

LATE = 14


class View:
    """State obtained by replaying a prefix of the log up to a day."""

    def __init__(self):
        self.deps = {}
        self.advs = {}
        self.exposures = {}     # (did, aid) -> {"opened_day"}
        self.acc = []           # (did, aid, from, until)
        self.day = 0


class Model(m3.Model):
    def reset_state(self, b):
        super().reset_state(b)
        self.log = []                   # accepted requests: dicts with seq, day, kind, ...
        self.base = {d["deployment_id"]: (d["criticality"], list(d["windows"])) for d in b["deployments"]}
        self.floor = 0                  # imported documents: no history below, scans below are stale
        self._vc = {}
        self._live = None
        self._last = None
        self._live_log = 0
        self._scan_last = {}
        self._refresh()

    # ------------------------------------------------------------ routing
    def _route(self, method, p):
        n = len(p)
        if method == "POST":
            if n == 3 and p[0] == "advisories" and p[2] == "amendments":
                return "amend", {"feed"}, {"advisory_id": p[1]}
            if n == 3 and p[0] == "advisories" and p[2] == "withdrawal":
                return "withdraw", {"feed"}, {"advisory_id": p[1]}
            if p == ["acceptances"]:
                return "acceptance", {"team", "ops"}, {}
        return super()._route(method, p)

    # ------------------------------------------------------------ replay
    def _cut(self, known):
        """events accepted before the first accepted request with day > known"""
        if known is None:
            return self.log
        for i, e in enumerate(self.log):
            if e["day"] > known:
                return self.log[:i]
        return self.log

    def view(self, as_of=None, known=None):
        as_of = self.highest if as_of is None else as_of
        key = (len(self.log), as_of, known)
        if key in self._vc:
            return self._vc[key]
        v = View()
        v.day = as_of
        for did, (c, w) in self.base.items():
            v.deps[did] = {"deployment_id": did, "team_id": self.deployments[did]["team_id"], "criticality": c, "windows": list(w),
                           "packages": {}, "last_scan_day": None}
        cut = self._cut(known)
        evs = [e for e in cut if e["kind"] != "other" and (e["day"] <= as_of or e["kind"] == "exploited")]
        evs.sort(key=lambda e: (e["day"], e["seq"]))
        late_flags = [e for e in evs if e["kind"] == "exploited" and e["day"] > as_of]
        evs = [e for e in evs if not (e["kind"] == "exploited" and e["day"] > as_of)]
        for e in evs:
            self._apply(v, e)
        for e in late_flags:          # a flag found later says the advisory has been exploited since `exploited_day` (as known now)
            if e["aid"] in v.advs:
                v.advs[e["aid"]]["exploited_day"] = e["exploited_day"]
        self._vc[key] = v
        return v

    def _holds(self, v, did, aid):
        a = v.advs.get(aid)
        if a is None or a["withdrawn_day"] is not None:
            return False
        run = v.deps[did]["packages"].get((a["ecosystem"], a["package"]))
        return run is not None and self.in_any(a["ecosystem"], run, a["ranges"])

    def _settle(self, v, dids, aids, day):
        for did in dids:
            for aid in aids:
                h = self._holds(v, did, aid)
                if (did, aid) in v.exposures and not h:
                    del v.exposures[(did, aid)]
                elif h and (did, aid) not in v.exposures:
                    v.exposures[(did, aid)] = {"opened_day": day}

    def _apply(self, v, e):
        k = e["kind"]
        if k == "advisory":
            a = copy.deepcopy(e["adv"])
            a.update(amended_day=None, withdrawn_day=None, exploited_day=None)
            v.advs[a["advisory_id"]] = a
            self._settle(v, list(v.deps), [a["advisory_id"]], e["day"])
        elif k == "amend":
            a = v.advs[e["aid"]]
            if "ranges" in e:
                a["ranges"] = copy.deepcopy(e["ranges"])
            if "severity" in e:
                a["severity"] = e["severity"]
            a["amended_day"] = e["day"]
            self._settle(v, list(v.deps), [e["aid"]], e["day"])
        elif k == "withdraw":
            v.advs[e["aid"]]["withdrawn_day"] = e["day"]
            self._settle(v, list(v.deps), [e["aid"]], e["day"])
        elif k == "exploited":
            v.advs[e["aid"]]["exploited_day"] = e["exploited_day"]
        elif k == "scan":
            d = v.deps[e["did"]]
            d["packages"] = dict(e["packages"])
            d["last_scan_day"] = e["day"]
            self._settle(v, [e["did"]], list(v.advs), e["day"])
        elif k == "change":
            d = v.deps[e["did"]]
            if "criticality" in e:
                d["criticality"] = e["criticality"]
            if "windows" in e:
                d["windows"] = list(e["windows"])
        elif k == "acceptance":
            v.acc.append((e["did"], e["aid"], e["day"], e["until"]))

    def _refresh(self, ev_=None):
        """live state = replay of the whole log; the stage-3 helpers read self.deployments / advisories / exposures.
        An event that lands at the end of the order (the usual case) is applied to the live view directly; a late scan
        (lower day than something already applied) rebuilds it by replay."""
        v = getattr(self, "_live", None)
        if ev_ is not None and v is not None and getattr(self, "_last", None) is not None and self._live_log == len(self.log) - 1:
            k = ev_["kind"]
            if k == "other":
                pass
            elif k == "exploited":
                if ev_["aid"] in v.advs:
                    v.advs[ev_["aid"]]["exploited_day"] = ev_["exploited_day"]
            elif (ev_["day"], ev_["seq"]) > self._last:
                self._apply(v, ev_)
                self._last = (ev_["day"], ev_["seq"])
            else:
                v = None
            if v is not None:
                v.day = self.highest
        else:
            v = None
        if v is None:
            v = self.view(self.highest)
            v = self._rebuild_live()
        self._live_log = len(self.log)
        for did, d in v.deps.items():
            live = self.deployments[did]
            live["packages"] = dict(d["packages"])
            live["last_scan_day"] = d["last_scan_day"]
            live["criticality"] = d["criticality"]
            live["windows"] = list(d["windows"])
        self.advisories = v.advs
        self.exposures = {k: dict(e) for k, e in v.exposures.items()}
        self._live = v
        if os.environ.get("MODEL4_CHECK"):
            self._vc.clear()
            w = self.view(self.highest)
            assert {k: (d["packages"], d["criticality"], d["windows"], d["last_scan_day"]) for k, d in w.deps.items()} == \
                {k: (d["packages"], d["criticality"], d["windows"], d["last_scan_day"]) for k, d in v.deps.items()}, "live deployments differ from replay"
            assert w.advs == v.advs, "live advisories differ from replay"
            assert w.exposures == v.exposures and w.acc == v.acc, "live exposures differ from replay"

    def _rebuild_live(self):
        v = View()
        v.day = self.highest
        for did, (c, w) in self.base.items():
            v.deps[did] = {"deployment_id": did, "team_id": self.deployments[did]["team_id"], "criticality": c, "windows": list(w),
                           "packages": {}, "last_scan_day": None}
        evs = [e for e in self.log if e["kind"] not in ("other", "exploited")]
        evs.sort(key=lambda e: (e["day"], e["seq"]))
        for e in evs:
            self._apply(v, e)
        self._last = (evs[-1]["day"], evs[-1]["seq"]) if evs else (-1, -1)
        for e in self.log:
            if e["kind"] == "exploited" and e["aid"] in v.advs:
                v.advs[e["aid"]]["exploited_day"] = e["exploited_day"]
        return v

    def accepted_until(self, v, key, day):
        ends = [u for did, aid, f, u in v.acc if (did, aid) == key and f <= day <= u]
        return max(ends) if ends else None

    # ------------------------------------------------------------ dispatch
    IDEMPOTENT = m3.Model.IDEMPOTENT | {"amend", "withdraw", "acceptance"}

    def _exec(self, name, caller, pv, method, path, idem, body, query):
        if name in ("exploited", "get_advisory", "amend", "withdraw") and pv["advisory_id"] not in self.advisories:
            raise E(404, "not_found")
        if name in ("scan", "change", "get_deployment"):
            dep = self.deployments.get(pv["deployment_id"])
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise E(404, "not_found")
        if name == "get_advisory":
            return 200, {"advisory": self._adv_out(self.advisories[pv["advisory_id"]])}
        if name == "get_deployment":
            asof = self._as_of(query)
            if asof is None:
                return 200, {"deployment": self._dep_out(self.deployments[pv["deployment_id"]])}
            return 200, {"deployment": self._dep_out(self.view(asof).deps[pv["deployment_id"]])}
        if name == "get_exposures":
            return self._get_exposures(caller, query)
        if name == "summary":
            return 200, self._summary(query)
        if body is INVALID_JSON:
            raise V()
        if idem is None or not (1 <= len(idem) <= 200):
            raise V()
        if name == "amend":
            self._v_amend(body, self.advisories[pv["advisory_id"]])
        else:
            getattr(self, "_v_" + name)(body)
        ck = caller[0] if caller[0] != "team" else caller
        fp = (method, path, m3.json.dumps(body, sort_keys=True))
        if (ck, idem) in self.idem:
            ofp, st, rb = self.idem[(ck, idem)]
            if ofp != fp:
                raise E(409, "idempotency_key_reuse")
            return st, copy.deepcopy(rb)
        low = max(self.highest - LATE, self.floor) if name == "scan" else self.highest
        if body["day"] < low:
            return self._store(ck, idem, fp, 409, err_body("stale_time", "stale_time"))
        try:
            st, rb = getattr(self, "_do_" + name)(body, pv, caller)
        except Err as e:
            return self._store(ck, idem, fp, e.status, err_body(e.code, e.msg))
        # accepted: log it (kind-specific events were queued by the action)
        ev_ = self._pending or {"kind": "other"}
        self._pending = None
        ev_.update(seq=len(self.log), day=body["day"])
        self.log.append(ev_)
        if ev_["kind"] == "scan":
            prev = self._scan_last.get(ev_["did"])
            if prev is None or (ev_["day"], ev_["seq"]) > prev:
                self._scan_last[ev_["did"]] = (ev_["day"], ev_["seq"])
        if body["day"] > self.highest:
            self.highest = body["day"]
        self._refresh(ev_)
        return self._store(ck, idem, fp, st, rb)

    _pending = None

    # ------------------------------------------------------------ validators
    def _v_amend(self, b, adv):
        exact_keys(b, ["day"], ["ranges", "severity"])
        chk_day(b["day"])
        if "ranges" not in b and "severity" not in b:
            raise V()
        eco = adv["ecosystem"]
        if "ranges" in b:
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
        if "severity" in b and (not is_int(b["severity"]) or not 0 <= b["severity"] <= 100):
            raise V()

    def _v_withdraw(self, b):
        exact_keys(b, ["day"])
        chk_day(b["day"])

    def _v_exploited(self, b):
        exact_keys(b, ["day"], ["since"])
        chk_day(b["day"])
        if "since" in b and (not is_int(b["since"]) or not 0 <= b["since"] <= b["day"]):
            raise V()

    def _v_acceptance(self, b):
        exact_keys(b, ["deployment_id", "advisory_id", "until", "day"])
        for k in ("deployment_id", "advisory_id"):
            if not isinstance(b[k], str) or ID_RE.fullmatch(b[k]) is None:
                raise V()
        chk_day(b["day"])
        if not is_int(b["until"]) or b["until"] < b["day"]:
            raise V()

    # ------------------------------------------------------------ actions
    def _do_advisory(self, b, pv, caller):
        if b["advisory_id"] in self.advisories:
            raise E(409, "already_exists")
        eco = b.get("ecosystem", "plain")
        a = {"advisory_id": b["advisory_id"], "ecosystem": eco, "package": b["package"], "ranges": copy.deepcopy(b["ranges"]),
             "severity": b["severity"], "likelihood": b["likelihood"], "published_day": b["day"]}
        self._pending = {"kind": "advisory", "adv": a}
        out = copy.deepcopy(a)
        out.update(exploited_day=None, amended_day=None, withdrawn_day=None)
        return 201, {"advisory": self._adv_out(out)}

    def _do_amend(self, b, pv, caller):
        a = self.advisories[pv["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise E(409, "withdrawn")
        e = {"kind": "amend", "aid": a["advisory_id"]}
        for k in ("ranges", "severity"):
            if k in b:
                e[k] = copy.deepcopy(b[k])
        self._pending = e
        out = copy.deepcopy(a)
        out.update({k: e[k] for k in ("ranges", "severity") if k in e}, amended_day=b["day"])
        return 200, {"advisory": self._adv_out(out)}

    def _do_withdraw(self, b, pv, caller):
        a = self.advisories[pv["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise E(409, "withdrawn")
        self._pending = {"kind": "withdraw", "aid": a["advisory_id"]}
        out = copy.deepcopy(a)
        out["withdrawn_day"] = b["day"]
        return 200, {"advisory": self._adv_out(out)}

    def _do_exploited(self, b, pv, caller):
        a = self.advisories[pv["advisory_id"]]
        if a["withdrawn_day"] is not None:
            raise E(409, "withdrawn")
        if a["exploited_day"] is not None:
            raise E(409, "already_exploited")
        since = b.get("since", b["day"])
        if since < a["published_day"]:
            raise E(409, "before_publication")
        self._pending = {"kind": "exploited", "aid": a["advisory_id"], "exploited_day": since}
        out = copy.deepcopy(a)
        out["exploited_day"] = since
        return 200, {"advisory": self._adv_out(out)}

    def _do_scan(self, b, pv, caller):
        for p in b["packages"]:
            if self.find_release(p.get("ecosystem", "plain"), p["package"], p["version"]) is None:
                raise E(409, "unknown_release")
        did = pv["deployment_id"]
        pk = {(p.get("ecosystem", "plain"), p["package"]): p["version"] for p in b["packages"]}
        self._pending = {"kind": "scan", "did": did, "packages": pk}
        # the answer shows the deployment as the live state will be after this scan (late scans do not change it)
        prev = self._scan_last.get(did)
        d = copy.deepcopy(self.deployments[did])
        if prev is None or prev[0] <= b["day"]:
            d["packages"] = pk
        d["last_scan_day"] = max(b["day"], prev[0] if prev else b["day"])
        return 200, {"deployment": self._dep_out(d)}

    def _do_change(self, b, pv, caller):
        e = {"kind": "change", "did": pv["deployment_id"]}
        for k in ("criticality", "windows"):
            if k in b:
                e[k] = copy.deepcopy(b[k])
        self._pending = e
        d = copy.deepcopy(self.deployments[pv["deployment_id"]])
        d.update({k: e[k] for k in ("criticality", "windows") if k in e})
        return 200, {"deployment": self._dep_out(d)}

    def _do_acceptance(self, b, pv, caller):
        d = self.deployments.get(b["deployment_id"])
        if d is None or (caller[0] == "team" and d["team_id"] != caller[1]):
            raise E(404, "not_found")
        if (b["deployment_id"], b["advisory_id"]) not in self.exposures:
            raise E(409, "not_exposed")
        self._pending = {"kind": "acceptance", "did": b["deployment_id"], "aid": b["advisory_id"], "until": b["until"]}
        return 201, {"acceptance": {"deployment_id": b["deployment_id"], "advisory_id": b["advisory_id"], "from": b["day"], "until": b["until"]}}

    # ------------------------------------------------------------ reads
    def _adv_out(self, a):
        keys = ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day",
                "amended_day", "withdrawn_day")
        return {k: copy.deepcopy(a[k]) for k in keys}

    def _as_of(self, q):
        return super()._as_of(q)

    def _read_view(self, q):
        """(as_of or None, known or None, View, day read)"""
        asof = self._as_of(q)
        known = None
        if "known" in q:
            if asof is None or not re.fullmatch(r"[0-9]+", q["known"]):
                raise V()
            known = int(q["known"])
            if known < asof or known > self.highest:
                raise V()
        if asof is not None and asof < self.floor:
            raise V()
        if known is not None and known < self.floor:
            raise V()
        if asof is None:
            return None, None, self._live, self.highest
        return asof, known, self.view(asof, known), asof

    def exposure_out(self, key, day, v):
        did, aid = key
        a = v.advs[aid]
        d = v.deps[did]
        acc = self.accepted_until(v, key, day)
        fix_by = v.exposures[key]["opened_day"] + fix_delta(a["severity"])
        return {"deployment_id": did, "advisory_id": aid, "ecosystem": a["ecosystem"], "package": a["package"],
                "version": d["packages"][(a["ecosystem"], a["package"])],
                "via": self.tops(d["packages"])[(a["ecosystem"], a["package"])],
                "opened_day": v.exposures[key]["opened_day"], "fix_by": fix_by,
                "exploited": a["exploited_day"] is not None and a["exploited_day"] <= day,
                "overdue": day > fix_by and acc is None, "accepted_until": acc}

    def weight_at(self, key, day, v):
        did, aid = key
        a = v.advs[aid]
        if self.accepted_until(v, key, day) is not None:
            return 0
        w = v.deps[did]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > v.exposures[key]["opened_day"] + fix_delta(a["severity"]):
            w *= 5
        return w

    def weight(self, key, day=None, state=None):
        return self.weight_at(key, self.highest if day is None else day, self._live)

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
        asof, known, v, day = self._read_view(q)
        if "ecosystem" in q:
            if q["ecosystem"] not in ECOS:
                raise V()
            eco = q["ecosystem"]
        if "deployment_id" in q:
            depf = q["deployment_id"]
            dep = self.deployments.get(depf)
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise E(404, "not_found")
        keys = sorted(k for k in v.exposures
                      if (caller[0] != "team" or v.deps[k[0]]["team_id"] == caller[1])
                      and (depf is None or k[0] == depf)
                      and (eco is None or v.advs[k[1]]["ecosystem"] == eco)
                      and (after is None or k > after))
        return 200, {"exposures": [self.exposure_out(k, day, v) for k in keys[:limit]], "has_more": len(keys) > limit}

    def _summary(self, q=None):
        asof, known, v, day = self._read_view(q or {})
        outs = [self.exposure_out(k, day, v) for k in v.exposures]
        return {"day": day, "open_exposures": len(outs), "overdue": sum(1 for o in outs if o["overdue"]),
                "exploited_open": sum(1 for o in outs if o["exploited"]),
                "risk": sum(self.weight_at(k, day, v) for k in v.exposures)}

    # ------------------------------------------------------------ plans (accepted exposures on the plan's day are off the list)
    def _open_on(self, day):
        return [k for k in self.exposures if self.accepted_until(self._live, k, day) is None]

    def ranked(self, day):
        elig = set(self.eligible_deployments(day))
        out = [(-self.weight_at(k, day, self._live), k[0], k[1]) for k in self._open_on(day) if k[0] in elig]
        out.sort()
        return [(did, aid) for _, did, aid in out]

    def loss_after(self, day, upgrades):
        ups = {(u["deployment_id"], u.get("ecosystem", "plain"), u["package"]): u["version"] for u in upgrades}
        total = 0
        for key in self.exposures:
            did, aid = key
            a = self.advisories[aid]
            v = ups.get((did, a["ecosystem"], a["package"]))
            if v is not None and not self.in_any(a["ecosystem"], v, a["ranges"]):
                continue
            total += self.weight_at(key, day, self._live)
        return total

    # ------------------------------------------------------------ state transfer of this model (log based)
    def export_log(self):
        return copy.deepcopy({"log": self.log, "highest": self.highest, "floor": self.floor})
