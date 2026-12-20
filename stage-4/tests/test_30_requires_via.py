"""Stage 3: requires on releases, holds, top-level packages and `via` on exposures."""
import pytest
from conftest import *


def R(lo, hi):
    return {"introduced": lo, "fixed": hi}


def req(pkg, lo=None, hi=None):
    return {"package": pkg, "range": R(lo, hi)}


def relr(pkg, ver, requires=None, eco="wren", day=0, key=AUTO, tok=FEED):
    b = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
    if requires is not None:
        b["requires"] = requires
    return post("/releases", tok, b, key=key)


# ------------------------------------------------------------------ shape and validation
def test_release_always_shows_requires():
    r = relr("libz", "1.0.0")
    assert r.status == 201 and r.json["release"] == {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}
    r = relr("libz", "1.1.0", [])
    assert r.status == 201 and r.json["release"]["requires"] == []
    rq = [req("libz", "1.0.0", "2.0.0"), req("zlib", None, None), req("aaa", "1.0.0", None), req("bbb", None, "3.0.0")]
    r = relr("app", "2.1.0", rq)
    assert r.status == 201 and r.json["release"]["requires"] == rq              # echoed exactly, order kept
    r = rel("app", "1.0.0", eco="plain")
    assert r.json["release"] == {"ecosystem": "plain", "package": "app", "version": "1.0.0", "day": 0, "requires": []}
    r = post("/releases", FEED, {"package": "app", "version": "2.0.0", "day": 0, "requires": [req("libz", "1.0.0", "2.0.0")]})
    assert r.status == 201 and r.json["release"]["requires"] == [req("libz", "1.0.0", "2.0.0")]


def test_requires_text_kept_as_written():
    r = relr("app", "1.0.0", [req("libz", "1.0", "2.0.0")], eco="heron")
    assert r.status == 201 and r.json["release"]["requires"] == [req("libz", "1.0", "2.0.0")]
    r = relr("app2", "1.0.0", [req("libz", "1.0.0+x", "2.0.0+y")], eco="wren")
    assert r.json["release"]["requires"] == [req("libz", "1.0.0+x", "2.0.0+y")]


def test_requires_limit_ten():
    ten = [req("lib%d" % i) for i in range(10)]
    assert relr("app", "1.0.0", ten).status == 201
    assert_err(relr("app", "2.0.0", ten + [req("lib10")]), 422, "validation_failed")
    assert_err(relr("app", "3.0.0", [req("lib%d" % i) for i in range(11)]), 422, "validation_failed")


BAD = [
    None, {}, "x", 5, True, [None], ["libz"], [[]], [{"package": "libz"}], [{"range": R(None, None)}],
    [{"package": "libz", "range": {"introduced": None}}], [{"package": "libz", "range": {"fixed": None}}],
    [{"package": "libz", "range": {}}], [{"package": "libz", "range": None}], [{"package": "libz", "range": []}],
    [{"package": "libz", "range": R(None, None), "x": 1}], [{"package": "libz", "range": R(None, None), "ecosystem": "wren"}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "LIBZ", "range": R(None, None)}], [{"package": "", "range": R(None, None)}], [{"package": 5, "range": R(None, None)}],
    [{"package": "lib z", "range": R(None, None)}], [{"package": "a" * 65, "range": R(None, None)}],
    [req("app")],                                           # its own package
    [req("libz"), req("libz", "1.0.0", None)],              # twice
    [req("libz", "01.0.0", None)], [req("libz", "1.0", None)], [req("libz", "x", None)], [req("libz", None, 5)],
    [req("libz", "2.0.0", "1.0.0")], [req("libz", "1.0.0", "1.0.0")], [req("libz", "1.0.0+a", "1.0.0+b")],
]


@pytest.mark.parametrize("i", range(len(BAD)))
def test_bad_requires_422(i):
    assert_err(post("/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": BAD[i]}), 422, "validation_failed")
    assert summary()["day"] == 0
    assert relr("app", "1.0.0").status == 201                  # nothing was created by the refused request


def test_requires_bounds_checked_in_the_releases_ecosystem():
    assert_err(relr("app", "1.0.0", [req("libz", "1.0.0-rc.1", "2.0.0")], eco="heron"), 422, "validation_failed")
    assert_err(relr("app", "1.0.0", [req("libz", "1.0", "2.0")], eco="plain"), 422, "validation_failed")
    assert_err(relr("app", "1.0.0", [req("libz", "2.0", "2.0.0.0")], eco="heron"), 422, "validation_failed")   # same version twice
    assert relr("app", "1.0.0", [req("libz", "1.0.0-rc.1", "1.0.0")], eco="wren").status == 201
    assert relr("app", "1.0", [req("libz", "0.1", "1:0")], eco="crane").status == 201


def test_required_package_need_not_exist():
    r = relr("app", "1.0.0", [req("ghost", "1.0.0", "2.0.0")])
    assert r.status == 201
    assert_err(scan("d1", [("wren", "ghost", "1.0.0")], 0), 409, "unknown_release")


def test_requires_idempotency():
    b = {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": [req("libz", "1.0.0", None)]}
    r1 = post("/releases", FEED, b, key="RQ1")
    r2 = post("/releases", FEED, b, key="RQ1")
    assert r1.status == 201 and (r2.status, r2.json) == (201, r1.json)
    assert_err(post("/releases", FEED, dict(b, requires=[]), key="RQ1"), 409, "idempotency_key_reuse")
    b2 = {k: v for k, v in b.items() if k != "requires"}
    assert_err(post("/releases", FEED, b2, key="RQ1"), 409, "idempotency_key_reuse")
    assert_err(post("/releases", FEED, dict(b, requires=[req("libz", "1.0.0", None)]), key="RQ2"), 409, "already_released")


# ------------------------------------------------------------------ via
def run_fleet(packages, advisories, day=1, dep="d1"):
    """packages: {name: (version, requires)}; a release per package (wren), a scan on `dep`, and one advisory per
    entry of `advisories` {advisory_id: package} covering every version."""
    for name, (ver, rq) in packages.items():
        must(relr(name, ver, rq), 201)
    must(scan(dep, [("wren", n, v) for n, (v, _) in packages.items()], day), 200)
    for aid, pkg in advisories.items():
        must(adv(aid, pkg, [(None, None)], eco="wren", day=day), 201)


def via_of(dep="d1", **q):
    return {e["advisory_id"]: e["via"] for e in exp_list(deployment_id=dep, limit=500, **q)}


def test_via_single_package_is_itself():
    run_fleet({"libz": ("1.0.0", None)}, {"A1": "libz"})
    assert via_of() == {"A1": ["libz"]}


def test_via_chain():
    run_fleet({"a": ("1.0.0", [req("b")]), "b": ("1.0.0", [req("c")]), "c": ("1.0.0", None)}, {"Aa": "a", "Ab": "b", "Ac": "c"})
    assert via_of() == {"Aa": ["a"], "Ab": ["a"], "Ac": ["a"]}


def test_via_diamond_and_multiple_tops_sorted_without_repeats():
    run_fleet({"a": ("1.0.0", [req("b"), req("c")]), "b": ("1.0.0", [req("d")]), "c": ("1.0.0", [req("d")]), "d": ("1.0.0", None)},
              {"Ad": "d", "Ab": "b"})
    assert via_of() == {"Ad": ["a"], "Ab": ["a"]}
    reset()
    run_fleet({"worker": ("1.0.0", [req("libz")]), "api": ("1.0.0", [req("libz")]), "aaa": ("1.0.0", [req("libz")]), "libz": ("1.0.0", None)}, {"A1": "libz", "A2": "api"})
    assert via_of() == {"A1": ["aaa", "api", "worker"], "A2": ["api"]}


def test_via_sorted_as_strings():
    # package names are lower case: compare digits, '-' and letters
    run_fleet({"b2": ("1.0.0", [req("lib")]), "b10": ("1.0.0", [req("lib")]), "a-b": ("1.0.0", [req("lib")]), "a9": ("1.0.0", [req("lib")]), "lib": ("1.0.0", None)}, {"A1": "lib"})
    assert via_of() == {"A1": ["a-b", "a9", "b10", "b2"]}


def test_via_requirement_that_does_not_hold_is_still_an_edge():
    must(relr("libz", "2.0.0"), 201)
    must(relr("api", "1.0.0", [req("libz", "1.0.0", "2.0.0")]), 201)     # wants libz < 2.0.0 but 2.0.0 runs
    must(scan("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "2.0.0")], 1), 200)
    must(adv("A1", "libz", [(None, None)], eco="wren", day=1), 201)
    assert via_of() == {"A1": ["api"]}


def test_via_required_package_not_run_gives_no_path():
    must(relr("api", "1.0.0", [req("libz"), req("ghost")]), 201)
    must(relr("libz", "1.0.0"), 201)
    must(scan("d1", [("wren", "api", "1.0.0")], 1), 200)                  # libz not run
    must(adv("A1", "api", [(None, None)], eco="wren", day=1), 201)
    must(adv("A2", "libz", [(None, None)], eco="wren", day=1), 201)
    assert via_of() == {"A1": ["api"]}                                      # no exposure for libz (not run)
    must(scan("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")], 2), 200)
    assert via_of() == {"A1": ["api"], "A2": ["api"]}


def test_via_cycles():
    run_fleet({"t": ("1.0.0", [req("a")]), "a": ("1.0.0", [req("b")]), "b": ("1.0.0", [req("a")])}, {"Aa": "a", "Ab": "b", "At": "t"})
    assert via_of() == {"Aa": ["t"], "Ab": ["t"], "At": ["t"]}
    reset()
    run_fleet({"a": ("1.0.0", [req("b")]), "b": ("1.0.0", [req("a")]), "c": ("1.0.0", None)}, {"Aa": "a", "Ab": "b", "Ac": "c"})
    assert via_of() == {"Aa": [], "Ab": [], "Ac": ["c"]}                    # a pure cycle has no top-level package


def test_via_changes_with_scans():
    run_fleet({"api": ("1.0.0", [req("libz")]), "worker": ("1.0.0", [req("libz")]), "libz": ("1.0.0", None)}, {"A1": "libz"})
    assert via_of() == {"A1": ["api", "worker"]}
    must(scan("d1", [("wren", "worker", "1.0.0"), ("wren", "libz", "1.0.0")], 2), 200)      # api dropped
    assert via_of() == {"A1": ["worker"]}
    must(scan("d1", [("wren", "libz", "1.0.0")], 3), 200)                  # all clients dropped: libz is top-level
    assert via_of() == {"A1": ["libz"]}
    e = exp_list(deployment_id="d1")[0]
    assert (e["opened_day"], e["via"]) == (1, ["libz"])                    # opened_day kept, via current


def test_via_follows_the_running_release_not_the_latest():
    must(relr("libz", "1.0.0"), 201)
    must(relr("api", "1.0.0", [req("libz")]), 201)
    must(relr("api", "2.0.0"), 201)                                          # newer api requires nothing
    must(scan("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")], 1), 200)
    must(adv("A1", "libz", [(None, None)], eco="wren", day=1), 201)
    assert via_of() == {"A1": ["api"]}
    must(scan("d1", [("wren", "api", "2.0.0"), ("wren", "libz", "1.0.0")], 2), 200)
    assert via_of() == {"A1": ["libz"]}
    # a spelling of the same version selects the same release
    must(scan("d1", [("wren", "api", "1.0.0+local"), ("wren", "libz", "1.0.0")], 3), 200)
    assert via_of() == {"A1": ["api"]}


def test_via_is_per_deployment_and_per_ecosystem():
    must(relr("libz", "1.0.0"), 201)
    must(relr("api", "1.0.0", [req("libz")]), 201)
    must(rel("libz", "1.0", eco="crane"), 201)
    must(scan("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1), 200)
    must(scan("d2", [("wren", "libz", "1.0.0")], 1), 200)
    must(adv("AW", "libz", [(None, None)], eco="wren", day=1), 201)
    must(adv("AC", "libz", [(None, None)], eco="crane", day=1), 201)
    got = {(e["deployment_id"], e["advisory_id"]): e["via"] for e in exp_list(limit=500)}
    assert got == {("d1", "AW"): ["api"], ("d1", "AC"): ["libz"], ("d2", "AW"): ["libz"]}   # crane libz is not required by wren api


def test_via_plain_and_team_view_and_filters():
    must(rel("libz", "1.0.0"), 201)
    must(post("/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0, "requires": [req("libz")]}), 201)
    for d in ("d1", "d2"):
        must(scan(d, [("app", "1.0.0"), ("libz", "1.0.0")], 1), 200)
    must(adv("A1", "libz", [(None, None)], day=1), 201)
    for tok in (OPS, T1):
        got = [(e["deployment_id"], e["via"]) for e in exp_list(tok, limit=500)]
        assert got == [("d1", ["app"]), ("d2", ["app"])]
    r = exposures(ecosystem="plain", limit=1)
    assert r["exposures"][0]["via"] == ["app"] and r["has_more"] is True
    assert exposures(ecosystem="wren") == {"exposures": [], "has_more": False}


def test_exposure_object_has_via_always():
    must(rel("libz", "1.0.0"), 201)
    must(scan("d1", [("libz", "1.0.0")], 1), 200)
    must(adv("A1", "libz", [(None, None)], day=1), 201)
    e = exp_list()[0]
    assert set(e) == {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by", "exploited", "overdue", "accepted_until"}
    assert isinstance(e["via"], list) and all(isinstance(x, str) for x in e["via"])
