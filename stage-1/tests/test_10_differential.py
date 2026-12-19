"""Differential fuzz: the service against the in-process reference model (reference/model.py).

Random but seeded operation sequences, valid and invalid, replays and key reuse, reads with
random query parameters.  Statuses and bodies must be identical, except plan contents which
are checked against rules 3 and 4 and then adopted by the model (and the section 11 weights
are re-derived by the model from its own state)."""
import copy
import json
import random
import pytest
from conftest import *
from helpers_model import fresh_model

PKGS = ["pa", "pb", "pc"]
VERS = ["0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0"]
ADVS = ["A1", "A2", "A10", "B1", "_a", "a1", "A:1", "A-2", "A3", "A4", "A5", "A6"]
DEPS = ["d1", "d10", "d2", "d3"]
NSEEDS = 30
NOPS = 300


class Run:
    def __init__(self, seed):
        self.rnd = random.Random(seed)
        self.m = fresh_model()
        self.tok = {"feed": FEED, "scanner": SCAN, "ops": OPS, "t1": T1, "t2": T2, "t3": T3}
        self.day = 0
        self.keys = []      # (token_role, method, path, body, key, (status, body))
        self.log = []
        self.plan_days = set()
        self.nrot = 0

    # -- generation helpers
    def pick_day(self):
        r = self.rnd.random()
        if r < 0.03 and self.day > 0:
            return self.rnd.randint(0, self.day - 1)      # stale
        if r < 0.78:
            return self.day
        self.day += self.rnd.choice([1, 1, 1, 2, 3, 9])
        return self.day

    def ranges(self):
        n = self.rnd.choice([1, 1, 1, 2, 3])
        out = []
        sv = sorted(VERS, key=refmodel.vparse)
        for _ in range(n):
            a = self.rnd.choice(sv + [None, None]); b = self.rnd.choice(sv + [None, None])
            if a is not None and b is not None and refmodel.vparse(a) >= refmodel.vparse(b):
                if self.rnd.random() < 0.95:
                    a, b = (b, a) if refmodel.vparse(a) > refmodel.vparse(b) else (a, None)
            out.append({"introduced": a, "fixed": b})
        return out

    def released(self, pkg):
        return sorted(self.m.releases.get(pkg, {}))

    def scan_version(self, pkg):
        rv = self.released(pkg)
        if rv and self.rnd.random() < 0.9:
            return self.rnd.choice(rv)
        return self.rnd.choice(VERS)

    def mutate(self, body):
        """make a body invalid in a random way (or sometimes leave a harmless variant)"""
        b = copy.deepcopy(body)
        k = self.rnd.choice(list(b)) if b else None
        r = self.rnd.random()
        if k is None:
            return b
        if r < 0.25:
            del b[k]
        elif r < 0.45:
            b["extra"] = 1
        elif r < 0.65:
            b[k] = "x"
        elif r < 0.8:
            b[k] = -1
        elif r < 0.9:
            b[k] = None
        else:
            b[k] = [b[k]]
        return b

    def gen(self):
        r = self.rnd.random()
        R = self.rnd
        if r < 0.12:
            body = {"package": R.choice(PKGS), "version": R.choice(VERS), "day": self.pick_day()}
            return "feed", "POST", "/releases", body
        if r < 0.20:
            body = {"advisory_id": R.choice(ADVS), "package": R.choice(PKGS), "ranges": self.ranges(),
                    "severity": R.choice([0, 10, 39, 40, 69, 70, 89, 90, 100, R.randint(0, 100)]),
                    "likelihood": R.randint(0, 1000), "day": self.pick_day()}
            return "feed", "POST", "/advisories", body
        if r < 0.23:
            return "feed", "POST", "/advisories/%s/exploited" % R.choice(ADVS + ["NOPE"]), {"day": self.pick_day()}
        if r < 0.45:
            pk = R.sample(PKGS, R.randint(0, 3))
            body = {"day": self.pick_day(), "packages": [{"package": p, "version": self.scan_version(p)} for p in pk]}
            return "scanner", "POST", "/deployments/%s/scans" % R.choice(DEPS + ["nope"]), body
        if r < 0.50:
            body = {"day": self.pick_day()}
            if R.random() < 0.7:
                body["criticality"] = R.randint(1, 5)
            if R.random() < 0.5:
                body["windows"] = R.sample(range(7), R.randint(1, 7))
            return "ops", "POST", "/deployments/%s/changes" % R.choice(DEPS), body
        if r < 0.58:
            day = self.pick_day()
            return "ops", "POST", "/plans", {"day": day, "slots": R.choice([0, 1, 2, 3, 5, 1000])}
        if r < 0.65:
            self.nrot += 1
            who = R.choice(["t1", "t2", "t3"])
            tk = R.choice(["rot-%d" % self.nrot, "rot-%d" % self.nrot, T1, FEED, "rot-%d" % max(1, self.nrot - 1)])
            return "ops", "POST", "/tokens", {"team_id": who, "token": tk, "day": self.pick_day()}
        if r < 0.69 and self.keys:
            return "replay", None, None, None
        if r < 0.80:
            q = {}
            if R.random() < 0.5:
                q["limit"] = str(R.choice([1, 2, 3, 5, 100, 500]))
            if R.random() < 0.3:
                q["after"] = R.choice(DEPS) + "/" + R.choice(ADVS)
            if R.random() < 0.3:
                q["deployment_id"] = R.choice(DEPS + ["nope"])
            if R.random() < 0.08:
                q["limit"] = R.choice(["0", "501", "x", ""])
            if R.random() < 0.05:
                q["after"] = R.choice(["x", "a/b/c", "/"])
            return R.choice(["ops", "ops", "t1", "t2", "t3"]), "GET", "/exposures", q
        if r < 0.86:
            return "ops", "GET", "/summary", None
        if r < 0.93:
            return R.choice(["ops", "t1", "t2", "t3", "scanner"]), "GET", "/deployments/" + R.choice(DEPS + ["nope"]), None
        return R.choice(["ops", "feed", "t1"]), "GET", "/advisories/" + R.choice(ADVS + ["NOPE"]), None

    # -- execution
    def step(self, i):
        who, method, path, body = self.gen()
        key = None
        pre = None
        if who == "replay":
            who, method, path, body, key, pre = self.rnd.choice(self.keys)
            if self.rnd.random() < 0.25:         # key reuse with a variation
                body = copy.deepcopy(body)
                if self.rnd.random() < 0.5 and isinstance(body, dict) and "day" in body:
                    body["day"] = body["day"] + 1
                elif "advisory_id" in body:
                    body["advisory_id"] = "ZZ"
                else:
                    path = path + ""  # same
        elif method == "POST":
            key = "k%d" % i if self.rnd.random() < 0.97 else None
            if self.rnd.random() < 0.06:
                body = self.mutate(body)
            if self.rnd.random() < 0.02:
                key = ""            # invalid key
        if method == "GET":
            r = call("GET", path, self.tok[who], query=body)
            st, mb = self.m.handle("GET", path, self.tok[who], None, None, body)
        else:
            token = self.tok[who]
            if self.rnd.random() < 0.02:
                token = "bogus"
            r = call("POST", path, token, body, key=key)
            st, mb = self.m.handle("POST", path, token, key, body)
        self.log.append((i, who, method, path, body, key, r.status, st))
        self.compare(i, who, method, path, body, key, r, st, mb)
        if method == "POST" and key and r.status in (200, 201) and self.tok.get(who) and path != "/plans":
            self.keys.append((who, method, path, body, key, (r.status, r.json)))
        if method == "POST" and path == "/tokens" and r.status == 200:
            self.tok[body["team_id"]] = body["token"]
        if method == "POST" and key and r.status == 409 and r.json and r.json["error"]["code"] in ("already_released",):
            self.keys.append((who, method, path, body, key, (r.status, r.json)))

    def compare(self, i, who, method, path, body, key, r, st, mb):
        ctx = "seed op#%d %s %s %s body=%s key=%r -> service %s %s | model %s %s" % (
            i, who, method, path, json.dumps(body)[:300], key, r.status, r.raw[:300], st, json.dumps(mb)[:300])
        assert r.status == st, ctx
        if st >= 400:
            assert r.json["error"]["code"] == mb["error"]["code"], ctx
            return
        if path == "/plans" and method == "POST" and st == 201 and key is not None:
            p = r.json["plan"]
            if mb["plan"]["day"] == p["day"] and (p["day"] in self.plan_days or True):
                pass
            bad = None
            # adopt only fresh plans (replays already adopted)
            if p["day"] not in self.plan_days:
                bad = self.m.plan_violations(p["day"], p["slots"], p["upgrades"])
                assert not bad, ctx + " VIOLATIONS %s" % bad
                self.plan_days.add(p["day"])
                self.m.plans[p["day"]]["upgrades"] = copy.deepcopy(p["upgrades"])
                fp, _, _ = self.m.idem[("ops", key)]
                self.m.idem[("ops", key)] = (fp, 201, copy.deepcopy(r.json))
                # team carries the plan out, scanner reports (50 % of the time)
                if self.rnd.random() < 0.85:
                    self.carry(p)
            else:
                # replay of a plan under a different key cannot happen (already_planned); same key -> same body
                pass
            assert (r.json["plan"]["day"], r.json["plan"]["slots"]) == (mb["plan"]["day"], mb["plan"]["slots"]), ctx
            return
        if r.json != mb:
            if path == "/tokens":
                pass
            assert r.json == mb, ctx
        if method == "GET" or st in (200, 201):
            pass

    def carry(self, p):
        by = {}
        for u in p["upgrades"]:
            by.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        for n, (did, ch) in enumerate(sorted(by.items())):
            cur = {x["package"]: x["version"] for x in self.m._dep_out(self.m.deployments[did])["packages"]}
            cur.update(ch)
            body = {"day": p["day"], "packages": [{"package": k, "version": v} for k, v in sorted(cur.items())]}
            key = "carry-%d-%s" % (p["day"], did)
            r = call("POST", "/deployments/%s/scans" % did, self.tok["scanner"], body, key=key)
            st, mb = self.m.handle("POST", "/deployments/%s/scans" % did, self.tok["scanner"], key, body)
            assert r.status == st == 200, (r, st)
            assert r.json == mb


@pytest.mark.parametrize("seed", range(NSEEDS))
def test_differential(seed):
    run = Run(seed)
    for i in range(NOPS):
        run.step(i)
    # final full state agreement
    s = summary()
    st, ms = run.m.handle("GET", "/summary", OPS)
    assert s == ms
    assert exp_list(limit=500) == run.m.handle("GET", "/exposures", OPS, None, None, {"limit": "500"})[1]["exposures"]
