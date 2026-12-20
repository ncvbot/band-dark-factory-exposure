"""Build a reference Model that mirrors the service state through the same API calls."""
from conftest import *
import model4 as refmodel


def fresh_model(w=None):
    m = refmodel.Model()
    st, _ = m.handle("POST", "/_test/reset", body=w if w is not None else world())
    assert st == 204
    return m


def check_plan(m, day, slots, upgrades):
    bad = m.plan_violations(day, slots, upgrades)
    assert not bad, bad


class Twin:
    """The service and the reference model driven through the same requests; every status and body must agree
    (plans are validated by the model, then adopted)."""

    def __init__(self, w=None):
        w = w if w is not None else world()
        reset(w)
        self.m = fresh_model(w)
        self.n = 0
        self.tok = {"feed": FEED, "scanner": SCAN, "ops": OPS}

    def key(self):
        self.n += 1
        return "tw-%d-%s" % (self.n, new_key())

    def post(self, path, who, body, key=None):
        tok = self.tok.get(who, who)
        key = key or self.key()
        r = call("POST", path, tok, body, key=key)
        st, mb = self.m.handle("POST", path, tok, key, body)
        assert st == r.status, (path, body, "model", st, mb, "service", r)
        if st >= 400:
            assert r.json["error"]["code"] == mb["error"]["code"], (path, body, r.json, mb)
        elif path != "/plans":
            assert r.json == mb, (path, body, r.json, mb)
        return r

    def get(self, path, who="ops", query=None):
        tok = self.tok.get(who, who)
        r = call("GET", path, tok, query=query)
        st, mb = self.m.handle("GET", path, tok, None, None, {k: str(v) for k, v in (query or {}).items()})
        assert st == r.status, (path, query, "model", st, mb, "service", r)
        if st >= 400:
            assert r.json["error"]["code"] == mb["error"]["code"], (path, query, r.json, mb)
        else:
            assert r.json == mb, (path, query, r.json, mb)
        return r

    def release(self, pkg, ver, requires=None, eco="wren", day=0):
        b = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
        if requires is not None:
            b["requires"] = requires
        return self.post("/releases", "feed", b)

    def scan(self, dep, pkgs, day, eco="wren"):
        return self.post("/deployments/%s/scans" % dep, "scanner",
                         {"day": day, "packages": [{"ecosystem": eco, "package": p, "version": v} for p, v in pkgs]})

    def advisory(self, aid, pkg, lo, hi, day, sev=80, eco="wren"):
        return self.post("/advisories", "feed", {"advisory_id": aid, "ecosystem": eco, "package": pkg,
                                                  "ranges": [{"introduced": lo, "fixed": hi}], "severity": sev, "likelihood": 5, "day": day})

    def plan(self, day, slots):
        key = self.key()
        r = call("POST", "/plans", OPS, {"day": day, "slots": slots}, key=key)
        st, mb = self.m.handle("POST", "/plans", OPS, key, {"day": day, "slots": slots})
        assert st == r.status, (day, slots, st, mb, r)
        if r.status == 201:
            ups = r.json["plan"]["upgrades"]
            bad = self.m.plan_violations(day, slots, ups)
            assert not bad, (day, slots, bad, r.json)
            self.m.plans[day]["upgrades"] = ups
            fp, _, _ = self.m.idem[("ops", key)]
            self.m.idem[("ops", key)] = (fp, 201, r.json)
        return r

    def carry(self, plan_resp, day):
        by = {}
        for u in plan_resp.json["plan"]["upgrades"]:
            by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for did, ch in sorted(by.items()):
            cur = {(x["ecosystem"], x["package"]): x["version"] for x in self.m._dep_out(self.m.deployments[did])["packages"]}
            cur.update(ch)
            self.post("/deployments/%s/scans" % did, "scanner",
                      {"day": day, "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(cur.items())]})
