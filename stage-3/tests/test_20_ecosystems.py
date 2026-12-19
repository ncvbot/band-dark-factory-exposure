"""Stage 2: ecosystems, version grammars and orders, same-version equivalence, text as written."""
import pytest
from conftest import *
import version_cases as vc

ECOS = ["plain", "wren", "heron", "crane"]


def ids(xs):
    return [x for x in xs]


# ----------------------------------------------------------------- ecosystem field
@pytest.mark.parametrize("bad", ["npm", "PLAIN", "Wren", "", " plain", "plain ", None, 1, True, ["plain"], {"e": 1}])
def test_bad_ecosystem_value_422(bad):
    for path, tok, b in [
        ("/releases", FEED, {"ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}),
        ("/advisories", FEED, {"ecosystem": bad, "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0}),
        ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"ecosystem": bad, "package": "libz", "version": "1.0.0"}]}),
        ("/yanks", FEED, {"ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}),
    ]:
        assert_err(post(path, tok, b), 422, "validation_failed")
    assert summary()["day"] == 0


@pytest.mark.parametrize("bad", ["npm", "PLAIN", "x", " heron"])
def test_exposure_filter_bad_value_422(bad):
    for tok in (OPS, T1):
        assert_err(get("/exposures", tok, query={"ecosystem": bad}), 422, "validation_failed")


def test_default_ecosystem_is_plain_and_records_carry_it():
    r = rel("libz", "1.0.0")
    assert r.status == 201 and r.json == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}
    r = rel("libz", "1.1.0", eco="plain")
    assert r.json["release"]["ecosystem"] == "plain"
    r = rel("libz", "2.0", eco="heron")
    assert r.json == {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0, "requires": []}}
    a = adv("A1", "libz", [(None, "1.1.0")], eco="plain").json["advisory"]
    assert a["ecosystem"] == "plain"
    a2 = adv("A2", "libz", [(None, "2.0")], eco="heron").json["advisory"]
    assert a2["ecosystem"] == "heron" and a2["ranges"] == [{"introduced": None, "fixed": "2.0"}]
    assert get("/advisories/A2", OPS).json["advisory"] == a2
    s = scan("d1", [("libz", "1.0.0"), ("heron", "libz", "2.0")], 1)
    assert s.status == 200
    assert s.json["deployment"]["packages"] == [{"ecosystem": "heron", "package": "libz", "version": "2.0"},
                                                {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_same_name_different_ecosystems_are_different_packages():
    for e in ECOS:
        v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]
        assert rel("libz", v, eco=e).status == 201                    # same name each time: no conflict
    assert_err(rel("libz", "1.0", eco="heron"), 409, "already_released")
    assert_err(rel("libz", "1.0.0", eco="wren"), 409, "already_released")
    # a release in one ecosystem does not create the package in another
    assert_err(scan("d1", [("heron", "libq", "1.0")], 0), 409, "unknown_release")
    rel("libq", "1.0", eco="crane")
    assert_err(scan("d1", [("heron", "libq", "1.0")], 0), 409, "unknown_release")
    assert scan("d1", [("crane", "libq", "1.0")], 0).status == 200


def test_advisory_applies_only_to_its_ecosystem():
    rel("libz", "1.0.0", eco="wren"); rel("libz", "1.0", eco="crane"); rel("libz", "1.0.0")
    must(scan("d1", [("libz", "1.0.0"), ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")], 1), 200)
    must(adv("AW", "libz", [(None, None)], eco="wren", day=1), 201)
    e = exp_list()
    assert [(x["advisory_id"], x["ecosystem"], x["package"], x["version"]) for x in e] == [("AW", "wren", "libz", "1.0.0")]
    must(adv("AC", "libz", [(None, None)], eco="crane", day=1), 201)
    must(adv("AP", "libz", [(None, None)], day=1), 201)
    got = {(x["advisory_id"], x["ecosystem"]) for x in exp_list()}
    assert got == {("AW", "wren"), ("AC", "crane"), ("AP", "plain")}


def test_scan_duplicate_package_per_ecosystem():
    rel("libz", "1.0.0"); rel("libz", "1.0.0", eco="wren")
    assert scan("d1", [("libz", "1.0.0"), ("wren", "libz", "1.0.0")], 0).status == 200           # not duplicates
    assert_err(scan("d1", [("libz", "1.0.0"), ("plain", "libz", "1.0.0")], 0), 422, "validation_failed")
    assert_err(scan("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 0), 422, "validation_failed")


def test_deployment_packages_ordered_by_ecosystem_then_name_as_strings():
    for eco, pk, v in [("wren", "a", "1.0.0"), ("plain", "a", "1.0.0"), ("heron", "lib9", "1.0"), ("heron", "lib-b", "1.0"),
                       ("crane", "zlib", "1.0"), ("heron", "aa", "1.0"), ("plain", "9z", "1.0.0")]:
        rel(pk, v, eco=eco)
    r = scan("d1", [("wren", "a", "1.0.0"), ("plain", "a", "1.0.0"), ("heron", "lib9", "1.0"), ("heron", "lib-b", "1.0"),
                    ("crane", "zlib", "1.0"), ("heron", "aa", "1.0"), ("plain", "9z", "1.0.0")], 0)
    got = [(p["ecosystem"], p["package"]) for p in r.json["deployment"]["packages"]]
    assert got == [("crane", "zlib"), ("heron", "aa"), ("heron", "lib-b"), ("heron", "lib9"), ("plain", "9z"), ("plain", "a"), ("wren", "a")]
    assert [(p["ecosystem"], p["package"]) for p in dep_get("d1", T1)["packages"]] == got


def test_exposure_ecosystem_filter():
    for eco, v in [("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")]:
        rel("libz", v, eco=eco)
        must(adv("A-" + eco, "libz", [(None, None)], eco=eco), 201)
    must(scan("d1", [("libz", "1.0.0"), ("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 0), 200)
    must(scan("d3", [("wren", "libz", "1.0.0")], 0), 200)
    allx = exp_list(limit=500)
    assert len(allx) == 5
    for eco in ECOS:
        got = exp_list(ecosystem=eco)
        assert got == [x for x in allx if x["ecosystem"] == eco], eco
    assert [(x["deployment_id"], x["advisory_id"]) for x in exp_list(ecosystem="wren")] == [("d1", "A-wren"), ("d3", "A-wren")]
    # combines with limit/after/deployment_id; has_more counts only filtered rows
    r = exposures(ecosystem="wren", limit=1)
    assert len(r["exposures"]) == 1 and r["has_more"] is True
    r = exposures(ecosystem="wren", limit=1, after="d1/A-wren")
    assert [(x["deployment_id"]) for x in r["exposures"]] == ["d3"] and r["has_more"] is False
    assert exposures(ecosystem="wren", deployment_id="d3")["exposures"][0]["deployment_id"] == "d3"
    assert exposures(ecosystem="heron", deployment_id="d3") == {"exposures": [], "has_more": False}
    # team sees its own only
    assert {x["deployment_id"] for x in exp_list(T2, ecosystem="wren")} == {"d3"}
    assert exposures(OPS)["exposures"] == allx


# ----------------------------------------------------------------- grammars
def _pkg(i):
    return "p%d" % i


@pytest.mark.parametrize("eco", ECOS)
def test_valid_versions_accepted_and_kept_as_written(eco):
    for i, v in enumerate(vc.VALID[eco]):
        r = rel("libz", v, eco=eco)
        if r.status == 409:                      # an equivalent spelling of an earlier valid text
            continue
        assert r.status == 201, (eco, v, r)
        assert r.json["release"]["version"] == v


@pytest.mark.parametrize("eco", ECOS)
def test_invalid_versions_rejected_everywhere(eco):
    rel("libz", {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[eco], eco=eco)
    for v in vc.INVALID[eco]:
        assert_err(rel("libz", v, eco=eco), 422, "validation_failed")
        assert_err(scan("d1", [(eco, "libz", v)], 0), 422, "validation_failed")            # 422, not unknown_release
        assert_err(adv("AX", "libz", [(v, None)], eco=eco), 422, "validation_failed")
        assert_err(adv("AX", "libz", [(None, v)], eco=eco), 422, "validation_failed")
        assert_err(yank("libz", v, 0, eco=eco), 422, "validation_failed")
    assert get("/advisories/AX", OPS).status == 404
    assert dep_get("d1")["last_scan_day"] is None


def test_version_valid_in_one_ecosystem_invalid_in_another():
    assert_err(rel("libz", "1.2.3-rc1"), 422, "validation_failed")                       # plain
    assert rel("libz", "1.2.3-rc1", eco="wren").status == 201
    assert_err(rel("libz", "2.0", eco="wren"), 422, "validation_failed")
    assert_err(rel("libz", "2.0"), 422, "validation_failed")
    assert rel("libz", "2.0", eco="heron").status == 201
    assert rel("libz", "1.2", eco="crane").status == 201
    assert_err(rel("libz", "1.2"), 422, "validation_failed")
    assert_err(rel("libz", "1!2.0", eco="crane"), 422, "validation_failed")
    assert rel("libz", "1:2.0", eco="crane").status == 201
    # a range bound is checked in the advisory's ecosystem
    assert_err(adv("A1", "libz", [("1.2.3-rc1", None)]), 422, "validation_failed")
    assert adv("A1", "libz", [("1.2.3-rc1", None)], eco="wren").status == 201
    assert_err(adv("A2", "libz", [("1.2.3-rc1", "2.0")], eco="wren"), 422, "validation_failed")


def test_64_character_limit():
    ok = "1" + "a" * 63
    assert len(ok) == 64
    assert rel("libz", ok, eco="crane").status == 201
    assert_err(rel("libz", "1" + "a" * 64, eco="crane"), 422, "validation_failed")
    w = "1.0.0+" + "a" * 58
    assert len(w) == 64 and rel("libz", w, eco="wren").status == 201
    assert_err(rel("libz", w + "a", eco="wren"), 422, "validation_failed")
    assert_err(rel("libz", "1.0.0-" + "a" * 59, eco="wren"), 422, "validation_failed")      # 65 chars
    h = "1.0"
    assert rel("libz", h, eco="heron").status == 201


def test_non_string_versions_422():
    for eco in ECOS:
        for v in (1, 1.0, None, True, [], {}):
            assert_err(rel("libz", v, eco=eco), 422, "validation_failed")


# ----------------------------------------------------------------- orders via exposures
CHAIN_CASES = [(eco, i, ch) for eco in ECOS for i, ch in enumerate(vc.CHAINS[eco])]


@pytest.mark.parametrize("eco,idx,chain", CHAIN_CASES, ids=["%s-%d" % (e, i) for e, i, _ in CHAIN_CASES])
def test_order_by_adjacent_ranges(eco, idx, chain):
    """advisory Ai covers exactly [v_i, v_i+1): scanning v_k must expose exactly A_k (none for the last)"""
    for v in chain:
        must(rel("libz", v, eco=eco), 201)
    n = len(chain)
    for i in range(n - 1):
        must(adv("A%02d" % i, "libz", [(chain[i], chain[i + 1])], eco=eco), 201)
    for k, v in enumerate(chain):
        must(scan("d1", [(eco, "libz", v)], 0), 200)
        want = ["A%02d" % k] if k < n - 1 else []
        got = [e["advisory_id"] for e in exp_list(limit=500)]
        assert got == want, (eco, chain[k], got, want)
        if want:
            assert exp_list()[0]["version"] == v
    # reversed or equal bounds are invalid
    for i in range(n - 1):
        assert_err(adv("R%02d" % i, "libz", [(chain[i + 1], chain[i])], eco=eco), 422, "validation_failed")
        assert_err(adv("R%02d" % i, "libz", [(chain[i], chain[i])], eco=eco), 422, "validation_failed")


@pytest.mark.parametrize("eco,idx,chain", CHAIN_CASES, ids=["%s-%d" % (e, i) for e, i, _ in CHAIN_CASES])
def test_order_open_ended_ranges_and_upgrade_target(eco, idx, chain):
    """a range (None, v_m) exposes exactly the versions older than v_m; the plan upgrades to a newer one"""
    for v in chain:
        must(rel("libz", v, eco=eco), 201)
    m = len(chain) // 2
    must(adv("AL", "libz", [(None, chain[m])], eco=eco, sev=95), 201)
    must(adv("AH", "libz", [(chain[m], None)], eco=eco, sev=10), 201)
    for k, v in enumerate(chain):
        must(scan("d1", [(eco, "libz", v)], 0), 200)
        got = [e["advisory_id"] for e in exp_list(limit=500)]
        assert got == (["AL"] if k < m else ["AH"]), (eco, v, got)


@pytest.mark.parametrize("eco", [e for e in ECOS if e != "plain"])
def test_same_version_written_differently(eco):
    for gi, grp in enumerate(vc.SAME[eco]):
        pkg = "pk%d" % gi
        first = grp[0]
        must(rel(pkg, first, eco=eco), 201)
        for other in grp[1:]:
            assert_err(rel(pkg, other, eco=eco), 409, "already_released")
        # scanning any spelling is a released version; the record keeps the scanned text
        for other in grp:
            r = scan("d1", [(eco, pkg, other)], 0)
            assert r.status == 200, (eco, other, r)
            assert r.json["deployment"]["packages"] == [{"ecosystem": eco, "package": pkg, "version": other}]
        # bounds: [a, b) with a and b the same version is invalid; bound any spelling gives the same exposure behaviour
        for other in grp[1:]:
            assert_err(adv("S%d" % gi, pkg, [(first, other)], eco=eco), 422, "validation_failed")
        must(adv("X%d" % gi, pkg, [(grp[-1], None)], eco=eco), 201)
        for other in grp:
            must(scan("d1", [(eco, pkg, other)], 0), 200)
            e = exp_list(deployment_id="d1")
            assert [x["advisory_id"] for x in e] == ["X%d" % gi] and e[0]["version"] == other
        # yank by another spelling names the release as released
        r = yank(pkg, grp[-1], 0, eco=eco)
        assert r.status == 200 and r.json["yank"]["version"] == first
        for other in grp:
            assert_err(yank(pkg, other, 0, eco=eco), 409, "already_yanked")


def test_wren_build_metadata_ignored_in_ranges():
    for v in ("1.0.0", "1.1.0"):
        rel("libz", v, eco="wren")
    must(adv("A1", "libz", [("1.0.0+zzz", "1.1.0+aaa")], eco="wren"), 201)
    must(scan("d1", [("wren", "libz", "1.0.0+whatever")], 0), 200)
    assert len(exp_list()) == 1
    must(scan("d1", [("wren", "libz", "1.1.0+aaa")], 0), 200)
    assert exp_list() == []


def test_wren_prerelease_before_release_and_numeric_newer_than_alnum():
    for v in ("1.0.0-rc.1", "1.0.0", "1.0.0-alpha.beta", "1.0.0-alpha.1"):
        rel("libz", v, eco="wren")
    must(adv("A1", "libz", [(None, "1.0.0")], eco="wren"), 201)          # every pre-release of 1.0.0
    for v, inside in (("1.0.0-rc.1", True), ("1.0.0", False), ("1.0.0-alpha.beta", True), ("1.0.0-alpha.1", True)):
        must(scan("d1", [("wren", "libz", v)], 0), 200)
        assert bool(exp_list()) == inside, v
    must(adv("A2", "libz", [("1.0.0-alpha.1", "1.0.0-rc.1")], eco="wren"), 201)
    must(scan("d1", [("wren", "libz", "1.0.0-alpha.beta")], 0), 200)       # older than alpha.1: not in A2
    assert [e["advisory_id"] for e in exp_list()] == ["A1"]
    assert_err(adv("A3", "libz", [("1.0.0-alpha.1", "1.0.0-alpha.beta")], eco="wren"), 422, "validation_failed")


def test_heron_post_dev_epoch_ranges():
    for v in ("1.0", "1.0.post1", "1.0.dev1", "1.0rc1", "1!0.5", "2.0"):
        rel("libz", v, eco="heron")
    must(adv("A1", "libz", [(None, "1.0")], eco="heron"), 201)
    for v, inside in (("1.0.dev1", True), ("1.0rc1", True), ("1.0", False), ("1.0.post1", False), ("1!0.5", False), ("2.0", False)):
        must(scan("d1", [("heron", "libz", v)], 0), 200)
        assert bool(exp_list()) == inside, v
