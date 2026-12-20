"""Produce stage-1 exports with the FINAL stage-1 service (a copy outside the repo).

usage: make_stage1_exports.py STAGE1_DIR OUTDIR
  STAGE1_DIR: a checkout of stage-1/ at the final stage-1 revision (git archive of 6a72734...),
              started here with `python3 -m app.main`, PORT and DATA_DIR from the environment.
Writes OUTDIR/s1_export_A.json (+ s1_meta_A.json) from a plain run and
       OUTDIR/s1_export_B.json (+ s1_meta_B.json) from a run that was killed with kill -9 midway
       and restarted before the export.
A meta file holds the requests the stage-1 service completed (path, token, key, body, status,
response) and the state read through the API just before the export.
"""
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

S1, OUT = sys.argv[1], sys.argv[2]
PORT = 18400
FEED, SCAN, OPS, T1, T2 = "s1-feed", "s1-scan", "s1-ops", "s1-t1", "s1-t2"
WORLD = {"teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                         {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
                         {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}


def req(method, path, token=None, body=None, key=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    h = {}
    if token:
        h["Authorization"] = "Bearer " + token
    if key:
        h["Idempotency-Key"] = key
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    if data is not None:
        h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    t = r.read()
    c.close()
    return r.status, (json.loads(t) if t else None), t


class Svc:
    def __init__(self, datadir):
        self.dd, self.p = datadir, None

    def start(self):
        env = dict(os.environ, PORT=str(PORT), DATA_DIR=self.dd)
        self.p = subprocess.Popen([sys.executable, "-m", "app.main"], cwd=S1, env=env, start_new_session=True,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(200):
            try:
                if req("GET", "/health")[0] == 200:
                    return
            except Exception:
                time.sleep(0.1)
        raise SystemExit("service did not start")

    def kill9(self):
        os.killpg(self.p.pid, signal.SIGKILL)
        self.p.wait()


class Rec:
    def __init__(self):
        self.done = []
        self.n = 0

    def post(self, path, token, body, key=None):
        self.n += 1
        key = key or "s1k-%03d" % self.n
        st, js, _ = req("POST", path, token, body, key)
        self.done.append({"path": path, "token": token, "key": key, "body": body, "status": st, "response": js})
        return st, js


def rel(r, pkg, ver, day):
    return r.post("/releases", FEED, {"package": pkg, "version": ver, "day": day})


def scan(r, dep, pkgs, day):
    return r.post("/deployments/%s/scans" % dep, SCAN, {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})


def state():
    s = {"summary": req("GET", "/summary", OPS)[1]}
    s["exposures"] = req("GET", "/exposures?limit=500", OPS)[1]
    s["deployments"] = {d: req("GET", "/deployments/" + d, OPS)[1] for d in ("d1", "d2", "d3")}
    s["advisories"] = {a: req("GET", "/advisories/" + a, OPS)[1] for a in ("A1", "A2", "A3")}
    return s


def phase1(r):
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        rel(r, "libz", v, 0)
    rel(r, "libz", "1.0.0", 0)                                  # refusal under a key: already_released
    for v in ("2.0.0", "2.1.0", "2.2.0"):
        rel(r, "libx", v, 1)
    scan(r, "d1", [("libz", "1.0.0"), ("libx", "2.0.0")], 2)
    scan(r, "d2", [("libz", "1.1.0")], 2)
    scan(r, "d3", [("libz", "1.0.0"), ("libx", "2.1.0")], 2)
    r.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                 "severity": 75, "likelihood": 120, "day": 3})
    r.post("/advisories", FEED, {"advisory_id": "A2", "package": "libx", "ranges": [{"introduced": None, "fixed": "2.2.0"}],
                                 "severity": 95, "likelihood": 800, "day": 3})
    r.post("/advisories/A2/exploited", FEED, {"day": 5})
    r.post("/deployments/d2/changes", OPS, {"day": 5, "criticality": 4, "windows": [0, 3, 6]})
    r.post("/tokens", OPS, {"team_id": "t1", "token": "s1-t1-rot", "day": 6})
    r.post("/tokens", OPS, {"role": "feed", "token": "s1-feed-rot", "day": 6})
    st, js = r.post("/plans", OPS, {"day": 7, "slots": 3})
    for u in js["plan"]["upgrades"]:                            # teams carry the plan out, scanner reports
        pk = {p["package"]: p["version"] for p in req("GET", "/deployments/" + u["deployment_id"], OPS)[1]["deployment"]["packages"]}
        pk[u["package"]] = u["version"]
        scan(r, u["deployment_id"], sorted(pk.items()), 7)
    rel(r, "libz", "1.4.0", 8)                                  # feed token rotated: uses the new one below
    r.done[-1]["token"] = FEED                                  # (old token no longer valid: replay below uses new token)
    r.done.pop()                                               # drop it: do not record an unreproducible request
    st, js = r.post("/releases", "s1-feed-rot", {"package": "libz", "version": "1.4.0", "day": 8})
    r.post("/releases", "s1-feed-rot", {"package": "libz", "version": "1.4.0", "day": 3})  # refusal: stale_time
    r.post("/plans", OPS, {"day": 9, "slots": 2})


def phase2(r):
    """after the kill -9 restart"""
    r.post("/advisories", "s1-feed-rot", {"advisory_id": "A3", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.4.0"}],
                                          "severity": 45, "likelihood": 10, "day": 10})
    rel(r, "libx", "2.3.0", 10)
    r.done[-1]["token"] = FEED
    r.done.pop()
    r.post("/releases", "s1-feed-rot", {"package": "libx", "version": "2.3.0", "day": 10})
    scan(r, "d3", [("libx", "2.1.0"), ("libz", "1.0.0")], 11)
    r.post("/advisories/A3/exploited", "s1-feed-rot", {"day": 12})


def main():
    os.makedirs(OUT, exist_ok=True)
    for tag in ("A", "B"):
        dd = tempfile.mkdtemp(prefix="s1exp-")
        svc = Svc(dd)
        svc.start()
        assert req("POST", "/_test/reset", body=WORLD)[0] == 204
        r = Rec()
        # tokens used in phase 1 are the reset ones; the rotated ones are recorded as they were used
        phase1(r)
        if tag == "B":
            svc.kill9()
            svc.start()
            phase2(r)
        meta = {"world": WORLD, "done": r.done, "state": state(), "kind": "plain" if tag == "A" else "killed-and-restarted"}
        st, js, raw = req("GET", "/_test/export")
        assert st == 200
        with open(os.path.join(OUT, "s1_export_%s.json" % tag), "wb") as f:
            f.write(raw)
        with open(os.path.join(OUT, "s1_meta_%s.json" % tag), "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
        svc.kill9()
        shutil.rmtree(dd, ignore_errors=True)
        print(tag, "done", len(r.done), "requests;", len(raw), "bytes export")


main()
