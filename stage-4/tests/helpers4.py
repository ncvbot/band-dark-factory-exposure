"""Stage-4 request helpers (amendments, withdrawal, since, acceptances, as_of/known reads)."""
from conftest import *


def amend(aid, day, tok=FEED, key=AUTO, **kw):
    b = {"day": day}
    for k, v in kw.items():
        b[k] = ([{"introduced": a, "fixed": c} for a, c in v] if k == "ranges" and v and isinstance(v[0], tuple) else v)
    return post("/advisories/%s/amendments" % aid, tok, b, key=key)


def withdraw(aid, day, tok=FEED, key=AUTO):
    return post("/advisories/%s/withdrawal" % aid, tok, {"day": day}, key=key)


def flag(aid, day, since=None, tok=FEED, key=AUTO):
    b = {"day": day}
    if since is not None:
        b["since"] = since
    return post("/advisories/%s/exploited" % aid, tok, b, key=key)


def accept(dep, aid, until, day, tok=OPS, key=AUTO):
    return post("/acceptances", tok, {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, key=key)


def adv_get(aid):
    r = get("/advisories/%s" % aid, OPS)
    assert r.status == 200, r
    return r.json["advisory"]


def at(as_of=None, known=None, tok=OPS, **q):
    """exposures list as of a day (and known)"""
    if as_of is not None:
        q["as_of"] = as_of
    if known is not None:
        q["known"] = known
    r = get("/exposures", tok, query=q)
    assert r.status == 200, r
    return r.json["exposures"]


def summ(as_of=None, known=None):
    q = {}
    if as_of is not None:
        q["as_of"] = as_of
    if known is not None:
        q["known"] = known
    r = get("/summary", OPS, query=q or None)
    assert r.status == 200, r
    return r.json


def one(lst, dep, aid):
    m = [e for e in lst if e["deployment_id"] == dep and e["advisory_id"] == aid]
    assert len(m) <= 1
    return m[0] if m else None


def d3_exposed(sev=50, day=2, rng=(("1.0.0", "1.2.0"),), aid="A1", pkg="libz", versions=("1.0.0", "1.1.0", "1.2.0"), run="1.0.0", scan_day=1):
    """d3 (criticality 5, every window) runs libz `run`; advisory `aid` published on `day` exposes it"""
    for v in versions:
        must(rel(pkg, v, 0), 201)
    must(scan("d3", [(pkg, run)], scan_day), 200)
    must(adv(aid, pkg, list(rng), sev=sev, day=day), 201)
