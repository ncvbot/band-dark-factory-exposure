"""Differential fuzz (stage 2): the service against reference/model2.py.

Random seeded operation sequences over all four ecosystems (equivalent spellings, invalid texts,
yanks, freezes, slots, filters, replays, key reuse).  Statuses and bodies must be identical, except
plan contents, which are validated by the model (rules 3/4 in slots, yanks, freezes) and adopted."""
import copy
import json
import random
import pytest
from conftest import *
from helpers_model import fresh_model
import version_cases as vc
import eco_versions as ev

PKGS = ["pa", "pb"]
ECOS = ["plain", "wren", "heron", "crane"]
POOL = {
    "plain": ["0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.9.0", "1.10.0", "2.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-rc.1", "1.0.0", "1.0.0+b1", "1.1.0", "1.1.0+x", "2.0.0-0", "2.0.0"],
    "heron": ["1.0.dev0", "1.0a1", "1.0rc1", "1.0", "1.0.0", "1.0.post1", "1.1", "1.1.0.0", "2.0", "1!0.1"],
    "crane": ["1.0~rc1", "1.0", "1.0-0", "1.0-1", "1.0+dfsg", "1.0a", "1.1", "1.01", "1.10", "2:0.1", "1.0.0"],
}
ADVS = ["A1", "A2", "A10", "B1", "_a", "A:1", "A3", "A4", "A5", "A6"]
DEPS = ["d1", "d2", "d3", "d4", "d5", "d6"]
NSEEDS = 30
NOPS = 300


def dworld():
    deps = [{"deployment_id": d, "team_id": "t1" if i % 2 == 0 else "t2", "criticality": 1 + i % 5,
             "windows": [0, 1, 2, 3, 4, 5, 6] if i % 3 else [0, 3]} for i, d in enumerate(DEPS)]
    return world(deployments=deps)


class Run:
    def __init__(self, seed):
        self.rnd = random.Random(seed)
        self.m = fresh_model(dworld())
        reset(dworld())
        self.tok = {"feed": FEED, "scanner": SCAN, "ops": OPS, "t1": T1, "t2": T2, "t3": T3}
        self.day = 0
        self.keys = []
        self.plan_days = set()
        self.nrot = 0

    def pick_day(self):
        r = self.rnd.random()
        if r < 0.03 and self.day > 0:
            return self.rnd.randint(0, self.day - 1)
        if r < 0.78:
            return self.day
        self.day += self.rnd.choice([1, 1, 1, 2, 3, 9])
        return self.day

    def vtext(self, eco):
        r = self.rnd.random()
        if r < 0.05:
            return self.rnd.choice(vc.INVALID[eco])
        if r < 0.9:
            rel_ = [x["version"] for x in self.m.releases.get((eco, self.rnd.choice(PKGS)), [])]
            if rel_ and self.rnd.random() < 0.6:
                return self.rnd.choice(rel_)
        return self.rnd.choice(POOL[eco])

    def ranges(self, eco):
        out = []
        for _ in range(self.rnd.choice([1, 1, 1, 2, 3])):
            k = self.rnd.random()
            if k < 0.4:
                a, b = None, self.rnd.choice(POOL[eco][2:])
            elif k < 0.55:
                a, b = self.rnd.choice(POOL[eco][:4]), None
            else:
                a = self.rnd.choice(POOL[eco] + [None, None]); b = self.rnd.choice(POOL[eco] + [None, None])
            out.append({"introduced": a, "fixed": b})
        return out

    def mutate(self, body):
        b = copy.deepcopy(body)
        k = self.rnd.choice(list(b))
        r = self.rnd.random()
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

    def eco_field(self, body, eco):
        if eco != "plain" or self.rnd.random() < 0.3:
            body["ecosystem"] = eco
        return body

    def gen(self):
        R = self.rnd
        r = R.random()
        eco = R.choice(ECOS)
        if r < 0.20:
            return "feed", "POST", "/releases", self.eco_field({"package": R.choice(PKGS), "version": self.vtext(eco), "day": self.pick_day()}, eco)
        if r < 0.28:
            b = {"advisory_id": R.choice(ADVS), "package": R.choice(PKGS), "ranges": self.ranges(eco), "severity": R.choice([0, 10, 39, 40, 69, 70, 89, 90, 100, R.randint(0, 100)]),
                 "likelihood": R.randint(0, 1000), "day": self.pick_day()}
            return "feed", "POST", "/advisories", self.eco_field(b, eco)
        if r < 0.31:
            return "feed", "POST", "/advisories/%s/exploited" % R.choice(ADVS + ["NOPE"]), {"day": self.pick_day()}
        if r < 0.33:
            return "feed", "POST", "/yanks", self.eco_field({"package": R.choice(PKGS), "version": self.vtext(eco), "day": self.pick_day()}, eco)
        if r < 0.35:
            who = R.choice(["ops", "t1", "t2"])
            f = self.pick_day() + R.choice([0, 0, 1, 2, 5])
            return who, "POST", "/freezes", {"deployment_id": R.choice(DEPS + ["nope"]), "from": f, "until": f + R.choice([0, 1, 3, 8]), "day": self.day if R.random() < 0.9 else max(0, f - 1)}
        if r < 0.55:
            pks = []
            known = sorted(k for k, v in self.m.releases.items() if v)
            for (e, p) in R.sample(known, min(len(known), R.randint(0, 4))) if known else []:
                v = self.vtext(e) if R.random() < 0.1 else R.choice([x["version"] for x in self.m.releases[(e, p)]])
                pks.append(self.eco_field({"package": p, "version": v}, e))
            return "scanner", "POST", "/deployments/%s/scans" % R.choice(DEPS + ["nope"]), {"day": self.pick_day(), "packages": pks}
        if r < 0.58:
            body = {"day": self.pick_day()}
            if R.random() < 0.7:
                body["criticality"] = R.randint(1, 5)
            if R.random() < 0.5:
                body["windows"] = R.sample(range(7), R.randint(1, 7))
            return "ops", "POST", "/deployments/%s/changes" % R.choice(DEPS), body
        if r < 0.66:
            return "ops", "POST", "/plans", {"day": self.pick_day(), "slots": R.choice([0, 1, 2, 3, 5, 1000])}
        if r < 0.68:
            self.nrot += 1
            return "ops", "POST", "/tokens", {"team_id": R.choice(["t1", "t2"]), "token": "rot-%d" % self.nrot, "day": self.pick_day()}
        if r < 0.72 and self.keys:
            return "replay", None, None, None
        if r < 0.82:
            q = {}
            if R.random() < 0.5:
                q["limit"] = str(R.choice([1, 2, 3, 5, 100, 500]))
            if R.random() < 0.3:
                q["after"] = R.choice(DEPS) + "/" + R.choice(ADVS)
            if R.random() < 0.3:
                q["deployment_id"] = R.choice(DEPS + ["nope"])
            if R.random() < 0.4:
                q["ecosystem"] = R.choice(ECOS)
            if R.random() < 0.05:
                q["ecosystem"] = R.choice(["npm", "Plain", "x"])
            if R.random() < 0.05:
                q["limit"] = R.choice(["0", "501", "x", ""])
            return R.choice(["ops", "ops", "t1", "t2"]), "GET", "/exposures", q
        if r < 0.87:
            return "ops", "GET", "/summary", None
        if r < 0.94:
            return R.choice(["ops", "t1", "t2", "scanner"]), "GET", "/deployments/" + R.choice(DEPS + ["nope"]), None
        return R.choice(["ops", "feed", "t1"]), "GET", "/advisories/" + R.choice(ADVS + ["NOPE"]), None

    def step(self, i):
        who, method, path, body = self.gen()
        key = None
        if who == "replay":
            who, method, path, body, key = self.rnd.choice(self.keys)[:5]
            if self.rnd.random() < 0.25:
                body = copy.deepcopy(body)
                if isinstance(body, dict) and "day" in body:
                    body["day"] += 1
        elif method == "POST":
            key = "k%d" % i if self.rnd.random() < 0.97 else None
            if self.rnd.random() < 0.06:
                body = self.mutate(body)
            if self.rnd.random() < 0.02:
                key = ""
        if method == "GET":
            r = call("GET", path, self.tok[who], query=body)
            st, mb = self.m.handle("GET", path, self.tok[who], None, None, body)
        else:
            token = self.tok[who]
            if self.rnd.random() < 0.02:
                token = "bogus"
            r = call("POST", path, token, body, key=key)
            st, mb = self.m.handle("POST", path, token, key, body)
        self.compare(i, who, method, path, body, key, r, st, mb)
        if method == "POST" and key and r.status in (200, 201):
            self.keys.append((who, method, path, body, key))
        if method == "POST" and path == "/tokens" and r.status == 200:
            self.tok[body["team_id"]] = body["token"]

    def compare(self, i, who, method, path, body, key, r, st, mb):
        ctx = "op#%d %s %s %s body=%s key=%r -> service %s %s | model %s %s" % (
            i, who, method, path, json.dumps(body)[:300], key, r.status, r.raw[:400], st, json.dumps(mb)[:400])
        assert r.status == st, ctx
        if st >= 400:
            assert r.json["error"]["code"] == mb["error"]["code"], ctx
            return
        if path == "/plans" and method == "POST":
            p = r.json["plan"]
            if p["day"] not in self.plan_days:
                bad = self.m.plan_violations(p["day"], p["slots"], p["upgrades"])
                assert not bad, ctx + " VIOLATIONS %s" % bad
                self.plan_days.add(p["day"])
                self.m.plans[p["day"]]["upgrades"] = copy.deepcopy(p["upgrades"])
                fp, _, _ = self.m.idem[("ops", key)]
                self.m.idem[("ops", key)] = (fp, 201, copy.deepcopy(r.json))
                if self.rnd.random() < 0.85:
                    self.carry(p)
            assert (p["day"], p["slots"]) == (mb["plan"]["day"], mb["plan"]["slots"]), ctx
            return
        assert r.json == mb, ctx

    def carry(self, p):
        by = {}
        for u in p["upgrades"]:
            by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for did, ch in sorted(by.items()):
            cur = {(x["ecosystem"], x["package"]): x["version"] for x in self.m._dep_out(self.m.deployments[did])["packages"]}
            cur.update(ch)
            body = {"day": p["day"], "packages": [{"ecosystem": e, "package": k, "version": v} for (e, k), v in sorted(cur.items())]}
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
    assert summary() == run.m.handle("GET", "/summary", OPS)[1]
    assert exp_list(limit=500) == run.m.handle("GET", "/exposures", OPS, None, None, {"limit": "500"})[1]["exposures"]
