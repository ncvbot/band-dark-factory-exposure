"""Produce stage-3 exports with the FINAL stage-3 service (a copy outside the repo, git archive of stage-3 at 214e33612cef).

usage: make_stage3_exports.py STAGE3_DIR OUTDIR
  STAGE1_DIR: a checkout of stage-1/ at the final stage-1 revision (git archive of 6a72734...),
              started here with `python3 -m app.main`, PORT and DATA_DIR from the environment.
Writes OUTDIR/s3_export_A.json (+ s3_meta_A.json) from a plain run and
       OUTDIR/s3_export_B.json (+ s3_meta_B.json) from a run that was killed with kill -9 midway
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
PORT = 18430
FEED, SCAN, OPS, T1, T2 = "s3-feed", "s3-scan", "s3-ops", "s3-t1", "s3-t2"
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


def rel(r, pkg, ver, day, eco=None, tok=None):
    b = {"package": pkg, "version": ver, "day": day}
    if eco:
        b["ecosystem"] = eco
    return r.post("/releases", tok or FEED, b)


def scan(r, dep, pkgs, day, tok=None):
    """pkgs: (package, version) or (ecosystem, package, version)"""
    out = []
    for p in pkgs:
        out.append({"package": p[0], "version": p[1]} if len(p) == 2 else {"ecosystem": p[0], "package": p[1], "version": p[2]})
    return r.post("/deployments/%s/scans" % dep, tok or SCAN, {"day": day, "packages": out})


def state():
    s = {"summary": req("GET", "/summary", OPS)[1]}
    s["exposures"] = req("GET", "/exposures?limit=500", OPS)[1]
    s["deployments"] = {d: req("GET", "/deployments/" + d, OPS)[1] for d in ("d1", "d2", "d3")}
    s["advisories"] = {a: req("GET", "/advisories/" + a, OPS)[1] for a in ("A1", "A2", "A3", "A4")}
    hi = s["summary"]["day"]
    s["as_of"] = {str(d): {"summary": req("GET", "/summary?as_of=%d" % d, OPS)[1], "exposures": req("GET", "/exposures?limit=500&as_of=%d" % d, OPS)[1],
                           "d1": req("GET", "/deployments/d1?as_of=%d" % d, OPS)[1]} for d in range(0, hi + 1)}
    return s


def phase1(r):
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        rel(r, "libz", v, 0)
    rel(r, "libz", "1.0.0", 0)                                        # refusal under a key
    for v in ("1.0", "1.1", "2.0", "2.1"):
        rel(r, "libh", v, 0, eco="heron")
    for v, lo, hi in (("1.0.0", "1.0.0", "1.2.0"), ("2.0.0", "1.2.0", None)):
        r.post("/releases", FEED, {"ecosystem": "wren", "package": "app", "version": v, "day": 1,
                                   "requires": [{"package": "libw", "range": {"introduced": lo, "fixed": hi}}]})
    for v in ("1.0.0", "1.1.0-rc.1", "1.1.0", "2.0.0"):
        rel(r, "libw", v, 1, eco="wren")
    for v in ("1.0-1", "1.0-2", "1.2"):
        rel(r, "libc", v, 1, eco="crane")
    scan(r, "d1", [("libz", "1.0.0"), ("heron", "libh", "1.0"), ("wren", "libw", "1.0.0"), ("wren", "app", "1.0.0")], 2)
    scan(r, "d2", [("libz", "1.1.0"), ("heron", "libh", "1.0.0"), ("crane", "libc", "1.0-1")], 2)
    scan(r, "d3", [("libz", "1.0.0"), ("heron", "libh", "1.1"), ("wren", "libw", "1.0.0+local")], 2)
    r.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "day": 3})
    r.post("/advisories", FEED, {"advisory_id": "A2", "ecosystem": "heron", "package": "libh", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 95, "likelihood": 800, "day": 3})
    r.post("/advisories", FEED, {"advisory_id": "A3", "ecosystem": "wren", "package": "libw", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 45, "likelihood": 10, "day": 4})
    r.post("/advisories/A2/exploited", FEED, {"day": 5})
    r.post("/deployments/d2/changes", OPS, {"day": 5, "criticality": 4, "windows": [0, 3, 6]})
    r.post("/yanks", FEED, {"ecosystem": "heron", "package": "libh", "version": "2.0.0", "day": 5})
    r.post("/freezes", OPS, {"deployment_id": "d3", "from": 9, "until": 10, "day": 5})
    r.post("/freezes", T1, {"deployment_id": "d1", "from": 12, "until": 12, "day": 5})
    r.post("/tokens", OPS, {"team_id": "t1", "token": "s3-t1-rot", "day": 6})
    r.post("/tokens", OPS, {"role": "scanner", "token": "s3-scan-rot", "day": 6})
    st, js = r.post("/plans", OPS, {"day": 7, "slots": 3})
    for u in js["plan"]["upgrades"]:
        dep = req("GET", "/deployments/" + u["deployment_id"], OPS)[1]["deployment"]
        pk = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}
        pk[(u["ecosystem"], u["package"])] = u["version"]
        r.post("/deployments/%s/scans" % u["deployment_id"], "s3-scan-rot",
               {"day": 7, "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(pk.items())]})
    r.post("/releases", FEED, {"package": "libz", "version": "1.4.0", "day": 8})
    r.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3})                # stale_time refusal
    r.post("/plans", OPS, {"day": 9, "slots": 2})


def phase2(r):
    """after the kill -9 restart"""
    r.post("/advisories", FEED, {"advisory_id": "A4", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.4.0"}], "severity": 45, "likelihood": 10, "day": 10})
    r.post("/releases", FEED, {"ecosystem": "heron", "package": "libh", "version": "2.2", "day": 10})
    scan(r, "d3", [("libz", "1.0.0"), ("heron", "libh", "1.1")], 11, tok="s3-scan-rot")
    r.post("/advisories/A4/exploited", FEED, {"day": 12})
    r.post("/yanks", FEED, {"ecosystem": "crane", "package": "libc", "version": "1.0-02", "day": 12})


def main():
    os.makedirs(OUT, exist_ok=True)
    for tag in ("A", "B"):
        dd = tempfile.mkdtemp(prefix="s3exp-")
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
        with open(os.path.join(OUT, "s3_export_%s.json" % tag), "wb") as f:
            f.write(raw)
        with open(os.path.join(OUT, "s3_meta_%s.json" % tag), "w") as f:
            json.dump(meta, f, indent=1, sort_keys=True)
        svc.kill9()
        shutil.rmtree(dd, ignore_errors=True)
        print(tag, "done", len(r.done), "requests;", len(raw), "bytes export")


main()
