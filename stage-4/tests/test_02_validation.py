"""Versions, ranges, names, ids, numeric limits (section 3 and endpoint bodies)."""
import pytest
from conftest import *

GOOD_VERSIONS = ["0.0.0", "1.2.0", "1.10.0", "10.0.0", "999999999.999999999.999999999", "0.0.1", "100.200.300",
                 "123456789.0.0"]
BAD_VERSIONS = ["01.0.0", "1.00.0", "1.0.00", "1.0", "1", "1.0.0.0", "1.0.0-rc1", "1.0.0+b", "v1.0.0", " 1.0.0", "1.0.0 ",
                "1.0.0\n", "\n1.0.0", "1000000000.0.0", "1.1000000000.0", "1.0.1000000000", "-1.0.0", "1.-1.0", "1.a.0",
                "", "..", "1..0", ".1.0", "1.0.", "+1.0.0", "1.0.0\t", "１.0.0", "0x1.0.0", "1e1.0.0", "1.0.0.", "latest", "1,0,0"]
BAD_VERSION_TYPES = [1, 1.0, None, True, [], {}, ["1.0.0"]]


def test_good_versions_accepted_in_releases():
    for i, v in enumerate(GOOD_VERSIONS):
        r = rel("libz", v)
        assert r.status == 201, (v, r)
        assert r.json == {"release": {"ecosystem": "plain", "package": "libz", "version": v, "day": 0, "requires": []}}


@pytest.mark.parametrize("v", BAD_VERSIONS + [None])
def test_bad_versions_rejected_in_release(v):
    assert_err(rel("libz", v), 422, "validation_failed")


@pytest.mark.parametrize("v", BAD_VERSION_TYPES)
def test_bad_version_types_rejected(v):
    assert_err(rel("libz", v), 422, "validation_failed")


def test_bad_versions_rejected_in_scan_and_ranges():
    must(rel("libz", "1.0.0"), 201)
    for v in BAD_VERSIONS:
        assert_err(scan("d1", [("libz", v)], 0), 422, "validation_failed")   # 422, not unknown_release
        assert_err(adv("AX", "libz", [(v, None)]), 422, "validation_failed")
        assert_err(adv("AX", "libz", [(None, v)]), 422, "validation_failed")
    assert get("/advisories/AX", OPS).status == 404


GOOD_PKGS = ["a", "0", "libz", "a-b", "0abc", "a" * 64, "9-", "a--b"]
BAD_PKGS = ["", "A", "Libz", "-a", "a_b", "a.b", "a b", "a" * 65, "a/b", "é", "a\n", " a"]


@pytest.mark.parametrize("p", GOOD_PKGS)
def test_good_package_names(p):
    assert rel(p, "1.0.0").status == 201


@pytest.mark.parametrize("p", BAD_PKGS + [None, 1, True, []])
def test_bad_package_names(p):
    assert_err(rel(p, "1.0.0"), 422, "validation_failed")
    assert_err(adv("AX", p, [(None, None)]), 422, "validation_failed")
    assert_err(scan("d1", [(p, "1.0.0")], 0), 422, "validation_failed")


GOOD_IDS = ["A", "a.b:c_d-E", "0", "_", ":", "-", "x" * 64, "A1", "a-b"]
BAD_IDS = ["", "a b", "a/b", "a" * 65, "é", "a\n", "a,b", "a@b", "a#"]


@pytest.mark.parametrize("i", GOOD_IDS)
def test_good_advisory_ids(i):
    r = adv(i, "libz", [(None, None)])
    assert r.status == 201, r
    assert r.json["advisory"]["advisory_id"] == i
    assert get("/advisories/" + i, OPS).status == 200


@pytest.mark.parametrize("i", BAD_IDS + [None, 1, True, []])
def test_bad_advisory_ids(i):
    assert_err(adv(i, "libz", [(None, None)]), 422, "validation_failed")


def test_path_ids_with_odd_chars_are_404():
    for p in ["/advisories/a%20b", "/advisories/" + "x" * 65, "/deployments/d1%2Fx", "/deployments/D1", "/advisories/a1"]:
        assert_err(get(p, OPS), 404, "not_found")
    assert_err(post("/advisories/a%20b/exploited", FEED, {"day": 0}), 404, "not_found")
    assert_err(post("/deployments/nope%20x/scans", SCAN, {"day": 0, "packages": []}), 404, "not_found")


def test_ids_are_case_sensitive():
    must(rel("libz", "1.0.0"), 201)
    assert adv("a1", "libz", [(None, None)]).status == 201
    assert adv("A1", "libz", [(None, None)]).status == 201
    assert get("/deployments/D1", OPS).status == 404


def test_range_validation():
    must(rel("libz", "1.0.0"), 201)
    ok = [[("1.0.0", "1.0.1")], [(None, "1.0.0")], [("1.0.0", None)], [(None, None)], [("0.0.0", "0.0.1")],
          [("1.0.0", "1.1.0"), ("2.0.0", "3.0.0")], [("1.9.0", "1.10.0")]]
    for i, rs in enumerate(ok):
        assert adv("ok%d" % i, "libz", rs).status == 201, rs
    bad = [[("1.0.0", "1.0.0")], [("2.0.0", "1.0.0")], [("1.10.0", "1.9.0")], [("0.0.1", "0.0.0")]]
    for rs in bad:
        assert_err(adv("bad", "libz", rs), 422, "validation_failed")
    # zero and eleven ranges
    assert_err(post("/advisories", FEED, {"advisory_id": "z", "package": "libz", "ranges": [], "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
    ten = [{"introduced": "1.%d.0" % i, "fixed": "1.%d.0" % (i + 1)} for i in range(10)]
    r = post("/advisories", FEED, {"advisory_id": "ten", "package": "libz", "ranges": ten, "severity": 1, "likelihood": 1, "day": 0})
    assert r.status == 201 and r.json["advisory"]["ranges"] == ten
    eleven = ten + [{"introduced": "2.0.0", "fixed": "2.1.0"}]
    assert_err(post("/advisories", FEED, {"advisory_id": "eleven", "package": "libz", "ranges": eleven, "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
    # range entry shapes
    for r_ in [{"introduced": "1.0.0"}, {"fixed": "1.0.1"}, {}, [], None, "1.0.0", {"introduced": 1, "fixed": None}, {"introduced": "1.0.0", "fixed": "1.0.1", "x": 1}]:
        assert_err(post("/advisories", FEED, {"advisory_id": "bad", "package": "libz", "ranges": [r_], "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
    assert_err(post("/advisories", FEED, {"advisory_id": "bad", "package": "libz", "ranges": {"introduced": None, "fixed": None}, "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
    assert get("/advisories/bad", OPS).status == 404


@pytest.mark.parametrize("field,good,bad", [
    ("severity", [0, 1, 50, 100], [-1, 101, 1.5, "50", True, None, 1000]),
    ("likelihood", [0, 1, 500, 1000], [-1, 1001, 1.5, "5", False, None, 100000]),
])
def test_advisory_numeric_limits(field, good, bad):
    must(rel("libz", "1.0.0"), 201)
    for i, g in enumerate(good):
        b = {"advisory_id": "g%d" % i, "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 5, "likelihood": 5, "day": 0}
        b[field] = g
        r = post("/advisories", FEED, b)
        assert r.status == 201 and r.json["advisory"][field] == g, r
    for i, g in enumerate(bad):
        b = {"advisory_id": "b%d" % i, "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 5, "likelihood": 5, "day": 0}
        b[field] = g
        assert_err(post("/advisories", FEED, b), 422, "validation_failed")


@pytest.mark.parametrize("c", [0, 6, -1, "3", 3.5, True, None, [3]])
def test_change_criticality_validation(c):
    assert_err(change("d1", 0, criticality=c), 422, "validation_failed")
    assert dep_get("d1")["criticality"] == 3


@pytest.mark.parametrize("w", [[], [7], [-1], [1, 1], ["1"], [True], [1.5], 3, None, "1", {}, [[1]], [0, 1, 2, 3, 4, 5, 6, 6]])
def test_change_windows_validation(w):
    assert_err(change("d1", 0, windows=w), 422, "validation_failed")
    assert dep_get("d1")["windows"] == [0, 3]


def test_change_requires_something():
    assert_err(post("/deployments/d1/changes", OPS, {"day": 0}), 422, "validation_failed")
    assert_err(post("/deployments/d1/changes", OPS, {"day": 0, "criticality": None}), 422, "validation_failed")
    assert_err(post("/deployments/d1/changes", OPS, {"day": 0, "windows": None}), 422, "validation_failed")


def test_change_valid_variants():
    r = change("d1", 1, criticality=5)
    assert r.status == 200 and r.json["deployment"]["criticality"] == 5 and r.json["deployment"]["windows"] == [0, 3]
    r = change("d1", 2, windows=[6, 2, 4])
    assert r.status == 200 and sorted(r.json["deployment"]["windows"]) == [2, 4, 6] and r.json["deployment"]["criticality"] == 5
    r = change("d1", 3, windows=[0, 1, 2, 3, 4, 5, 6], criticality=1)
    assert r.status == 200 and r.json["deployment"]["criticality"] == 1
    assert sorted(dep_get("d1")["windows"]) == list(range(7))
    r = change("d1", 3, windows=[5])
    assert r.status == 200 and dep_get("d1")["windows"] == [5]


@pytest.mark.parametrize("s", [-1, 1001, "5", 1.5, True, None, 10 ** 9])
def test_plan_slots_validation(s):
    assert_err(post("/plans", OPS, {"day": 0, "slots": s}), 422, "validation_failed")


def test_plan_slots_bounds():
    assert plan(0, 0).json == {"plan": {"day": 0, "slots": 0, "upgrades": []}}
    assert plan(1, 1000).status == 201


def test_scan_package_shape():
    must(rel("libz", "1.0.0"), 201)
    for pk in [None, "libz", {"package": "libz", "version": "1.0.0"}, [None], ["libz"], [{"package": "libz"}], [{"version": "1.0.0"}],
               [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}]]:
        assert_err(post("/deployments/d1/scans", SCAN, {"day": 0, "packages": pk}), 422, "validation_failed")
    assert dep_get("d1")["last_scan_day"] is None


def test_scan_duplicate_beats_unknown_release():
    assert_err(scan("d1", [("libz", "1.0.0"), ("libz", "2.0.0")], 0), 422, "validation_failed")
    assert_err(scan("d1", [("libz", "9.0.0")], 0), 409, "unknown_release")


def test_token_body_other_shapes_rejected():
    for extra in ({"feed": True}, {"scanner": True}, {"feed": "feed"}, {"role": "feed", "team_id": "t1"},
                  {"role": "feed", "feed": True}, {"role": "FEED"}, {"role": "ops"}):
        b = dict(extra, token="shape-x", day=0)
        assert_err(post("/tokens", OPS, b), 422, "validation_failed")
    assert_err(get("/exposures", "shape-x"), 401, "unauthenticated")


def test_token_response_shapes():
    r = post("/tokens", OPS, {"team_id": "t2", "token": "shape-t", "day": 3})
    assert r.status == 200 and r.json == {"token": {"team_id": "t2", "day": 3}}
    for role, tok in (("feed", "shape-f"), ("scanner", "shape-s")):
        r = post("/tokens", OPS, {"role": role, "token": tok, "day": 4})
        assert r.status == 200 and r.json == {"token": {"role": role, "day": 4}}, r


def test_token_body_validation():
    for b in [{"token": "x", "day": 0}, {"team_id": "t1", "day": 0}, {"team_id": "t1", "token": "x"},
              {"team_id": "t1", "token": "", "day": 0}, {"team_id": "t1", "token": 5, "day": 0},
              {"team_id": 5, "token": "x", "day": 0}, {"team_id": "t1", "token": None, "day": 0},
              {"role": "ops", "token": "x", "day": 0}, {"role": "team", "token": "x", "day": 0}, {"role": "feed", "token": "", "day": 0},
              {"role": "feed", "token": "x"}, {"role": 1, "token": "x", "day": 0},
              {"team_id": "t1", "token": "x", "day": -1}, {"team_id": "t1", "token": ["x"], "day": 0}, {}]:
        assert_err(post("/tokens", OPS, b), 422, "validation_failed")
    assert get("/summary", OPS).status == 200
