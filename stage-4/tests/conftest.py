"""Shared HTTP-level test harness for the Exposure service.

Environment:
  EXPOSURE_BASE_URL   base url of the service under test (default http://127.0.0.1:8080)
  EXPOSURE_START_CMD  (persistence tests) shell command that starts the service in the
                      foreground, listening on $PORT, keeping its data across runs
  EXPOSURE_START_CWD  working directory for that command (default: parent of tests/)
  EXPOSURE_TEST_PORT  port used by persistence tests (default 18081)

Every request uses the limits of the specification: 1 s, 10 s for reset/import.
"""
import http.client
import itertools
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "reference"))
import model3 as refmodel  # noqa: E402

BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080")
_u = urllib.parse.urlparse(BASE_URL)
HOST, PORT = _u.hostname, _u.port or 80

FEED, SCAN, OPS = "feed-tok", "scan-tok", "ops-tok"
T1, T2, T3 = "tok-t1", "tok-t2", "tok-t3"
AUTO = object()
_counter = itertools.count(1)
_clock = threading.Lock()


def new_key(prefix="k"):
    return "%s-%s" % (prefix, uuid.uuid4().hex)


class Resp:
    def __init__(self, status, raw, headers, elapsed):
        self.status, self.raw, self.headers, self.elapsed = status, raw, headers, elapsed
        try:
            self.json = json.loads(raw) if raw else None
        except ValueError:
            self.json = None

    def __repr__(self):
        return "<Resp %s %s>" % (self.status, self.raw[:300])

    @property
    def code(self):
        return (self.json or {}).get("error", {}).get("code")


def call(method, path, token=None, body=None, key=None, raw=None, query=None,
         timeout=None, headers=None, host=None, port=None):
    """key: None -> no Idempotency-Key header; AUTO -> fresh unique key."""
    if timeout is None:
        timeout = 10.0 if path in ("/_test/reset", "/_test/import") else 1.0
    if query:
        path = path + "?" + urllib.parse.urlencode(query)
    h = {}
    if token is not None:
        h["Authorization"] = "Bearer " + token
    if key is AUTO:
        key = new_key()
    if key is not None:
        h["Idempotency-Key"] = key
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        h["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    t0 = time.time()
    c = http.client.HTTPConnection(host or HOST, port or PORT, timeout=timeout)
    try:
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        rawb = r.read()
        el = time.time() - t0
        resp = Resp(r.status, rawb, dict(r.getheaders()), el)
    finally:
        c.close()
    assert el <= timeout, "request %s %s took %.3fs > %.1fs" % (method, path, el, timeout)
    return resp


def post(path, token, body, key=AUTO, **kw):
    return call("POST", path, token, body, key=key, **kw)


def get(path, token, **kw):
    return call("GET", path, token, **kw)


def assert_err(r, status, code):
    assert r.status == status, r
    assert isinstance(r.json, dict) and set(r.json) == {"error"}, r
    e = r.json["error"]
    assert isinstance(e, dict) and e.get("code") == code and isinstance(e.get("message"), str), r


# ----------------------------------------------------------------- world
def world(deployments=None, teams=None):
    return {
        "teams": teams if teams is not None else [
            {"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}, {"team_id": "t3", "token": T3}],
        "deployments": deployments if deployments is not None else [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d10", "team_id": "t2", "criticality": 1, "windows": [3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
    }


def reset(w=None):
    r = call("POST", "/_test/reset", body=w if w is not None else world())
    assert r.status == 204, r
    return r


@pytest.fixture(autouse=True)
def fresh(request):
    if "svc" in request.fixturenames or request.module.__name__.startswith("test_closure"):
        yield
        return
    r = call("GET", "/health")
    assert r.status == 200, r
    reset()
    yield


# ----------------------------------------------------------------- helpers
def rel(pkg, ver, day=0, tok=FEED, key=AUTO, eco=None):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/releases", tok, b, key=key)


def must(r, status):
    assert r.status == status, r
    return r.json


def rels(pkg, versions, day=0, eco=None):
    for v in versions:
        must(rel(pkg, v, day, eco=eco), 201)


def adv(aid, pkg, ranges, sev=50, lik=100, day=0, tok=FEED, key=AUTO, eco=None):
    rs = [{"introduced": a, "fixed": b} for a, b in ranges]
    b = {"advisory_id": aid, "package": pkg, "ranges": rs, "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/advisories", tok, b, key=key)


def _pk(p):
    """(package, version) -> plain entry; (ecosystem, package, version) -> entry with ecosystem"""
    if len(p) == 2:
        return {"package": p[0], "version": p[1]}
    return {"ecosystem": p[0], "package": p[1], "version": p[2]}


def scan(dep, pkgs, day, tok=SCAN, key=AUTO):
    if isinstance(pkgs, dict):
        pkgs = list(pkgs.items())
    return post("/deployments/%s/scans" % dep, tok, {"day": day, "packages": [_pk(p) for p in pkgs]}, key=key)


def exploit(aid, day, tok=FEED, key=AUTO):
    return post("/advisories/%s/exploited" % aid, tok, {"day": day}, key=key)


def change(dep, day, tok=OPS, key=AUTO, **kw):
    b = {"day": day}
    b.update(kw)
    return post("/deployments/%s/changes" % dep, tok, b, key=key)


def yank(pkg, ver, day, tok=FEED, key=AUTO, eco=None):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    return post("/yanks", tok, b, key=key)


def freeze(dep, frm, until, day, tok=OPS, key=AUTO):
    return post("/freezes", tok, {"deployment_id": dep, "from": frm, "until": until, "day": day}, key=key)


def plan(day, slots, tok=OPS, key=AUTO):
    return post("/plans", tok, {"day": day, "slots": slots}, key=key)


def exposures(tok=OPS, **q):
    r = get("/exposures", tok, query=q or None)
    assert r.status == 200, r
    return r.json


def exp_list(tok=OPS, **q):
    return exposures(tok, **q)["exposures"]


def summary():
    r = get("/summary", OPS)
    assert r.status == 200, r
    return r.json


def dep_get(dep, tok=OPS):
    r = get("/deployments/%s" % dep, tok)
    assert r.status == 200, r
    return r.json["deployment"]


def rotate_team(team, newtok, day, key=AUTO):
    return post("/tokens", OPS, {"team_id": team, "token": newtok, "day": day}, key=key)


# Body shape confirmed by the stage-1 simulator (challenges/exposure/test/world_1.py, World.rotate):
# {"role": "feed" | "scanner", "token": ..., "day": ...}.  Coordinator ruling: any other shape is 422.
FEED_SHAPES = [{"role": "feed"}]
SCAN_SHAPES = [{"role": "scanner"}]


def rotate_service(kind, newtok, day, key=AUTO):
    """Rotate the feed or scanner token. The spec text is ambiguous about the body
    (RULES.md A1); try the plausible shapes and return the first non-422 response."""
    last = None
    for sh in (FEED_SHAPES if kind == "feed" else SCAN_SHAPES):
        b = dict(sh)
        b.update({"token": newtok, "day": day})
        last = post("/tokens", OPS, b, key=key)
        if last.status != 422:
            return last
    return last


def standard_fleet(day=0):
    """libz 1.0.0..1.5.0 ; advisory A1 affects [1.0.0,1.2.0); d1 and d3 run libz 1.0.0."""
    rels("libz", ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.5.0"], day)
    must(scan("d1", {"libz": "1.0.0"}, day), 200)
    must(scan("d3", {"libz": "1.1.0"}, day), 200)


# ----------------------------------------------------------------- service control (persistence)
import signal
import subprocess

START_CMD = os.environ.get("EXPOSURE_START_CMD")
START_CWD = os.environ.get("EXPOSURE_START_CWD", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEST_PORT = int(os.environ.get("EXPOSURE_TEST_PORT", "18081"))


class Managed:
    def __init__(self):
        self.proc = None

    def start(self, wait=60.0):
        env = dict(os.environ)
        env["PORT"] = str(TEST_PORT)
        self.proc = subprocess.Popen(START_CMD, shell=True, cwd=START_CWD, env=env, start_new_session=True,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < wait:
            try:
                r = call("GET", "/health", host="127.0.0.1", port=TEST_PORT, timeout=1.0)
                if r.status == 200:
                    return time.time() - t0
            except Exception:
                pass
            time.sleep(0.1)
        raise AssertionError("service did not become healthy within %.0fs" % wait)

    def kill9(self):
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait()
            self.proc = None

    def restart_hard(self):
        self.kill9()
        return self.start()

    # same helper API against the managed instance
    def c(self, method, path, token=None, body=None, key=None, **kw):
        return call(method, path, token, body, key=key, host="127.0.0.1", port=TEST_PORT, **kw)

    def p(self, path, token, body, key=AUTO, **kw):
        return self.c("POST", path, token, body, key=key, **kw)

    def g(self, path, token, **kw):
        return self.c("GET", path, token, **kw)


@pytest.fixture
def svc():
    if not START_CMD:
        pytest.skip("EXPOSURE_START_CMD not set: persistence tests need a start command")
    m = Managed()
    m.start()
    r = m.c("POST", "/_test/reset", body=world())
    assert r.status == 204, r
    yield m
    m.kill9()
