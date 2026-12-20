"""Stage 3 plans: rule 3 (requirements hold after a deployment's upgrades are carried out together) and the
exact rule 4 over sets of one deployment's upgrades.  Every plan is also validated by the reference model."""
import pytest
from conftest import *
from helpers_model import Twin


def R(lo, hi):
    return {"introduced": lo, "fixed": hi}


def req(pkg, lo=None, hi=None):
    return {"package": pkg, "range": R(lo, hi)}


def bundle(t, day=0, extra_slots=None):
    """libz/api/worker of the spec example on d1 (windows 0,3) at 1.0.0; advisory covers libz < 1.1.0"""
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        t.release("libz", v, day=day)
    t.release("api", "1.0.0", [req("libz", None, "1.1.0")], day=day)
    t.release("api", "2.0.0", [req("libz", "1.1.0", None)], day=day)
    t.release("worker", "1.0.0", [req("libz", None, "1.1.0")], day=day)
    t.release("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")], day=day)
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], day)
    t.advisory("A1", "libz", None, "1.1.0", day)


def names(r):
    return sorted((u["package"], u["version"]) for u in r.json["plan"]["upgrades"])


FULL = [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")]


def test_spec_example_three_slots_takes_the_whole_bundle():
    t = Twin()
    bundle(t)
    r = t.plan(3, 3)                  # day 3: window of d1
    assert names(r) == FULL


def test_spec_example_two_slots_nothing_fits():
    t = Twin()
    bundle(t)
    r = t.plan(3, 2)
    assert r.json["plan"]["upgrades"] == []
    assert exp_list()[0]["via"] == ["api", "worker"]


@pytest.mark.parametrize("slots", [0, 1])
def test_spec_example_fewer_slots(slots):
    t = Twin()
    bundle(t)
    assert t.plan(3, slots).json["plan"]["upgrades"] == []


@pytest.mark.parametrize("slots", [4, 5, 1000])
def test_spec_example_more_slots_still_closes_it(slots):
    t = Twin()
    bundle(t)
    r = t.plan(3, slots)
    ups = {(u["package"], u["version"]) for u in r.json["plan"]["upgrades"]}
    assert {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")} <= ups       # the only way to close it
    assert ("libz", "2.0.0") not in ups                                              # would break the worker


def test_outside_window_no_bundle():
    t = Twin()
    bundle(t)
    assert t.plan(2, 5).json["plan"]["upgrades"] == []                                # day 2: d1 windows [0, 3]


def test_frozen_deployment_no_bundle():
    t = Twin()
    bundle(t)
    t.post("/freezes", "ops", {"deployment_id": "d1", "from": 3, "until": 3, "day": 1})
    assert t.plan(3, 5).json["plan"]["upgrades"] == []


def test_yanked_client_makes_the_exposure_unclosable():
    t = Twin()
    bundle(t)
    t.post("/yanks", "feed", {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 1})
    assert t.plan(3, 5).json["plan"]["upgrades"] == []            # api 1.0.0 needs libz < 1.1.0: no consistent set closes it


def test_carry_out_then_exposure_closed_and_via_updates():
    t = Twin()
    bundle(t)
    r = t.plan(3, 3)
    t.carry(r, 3)
    assert exp_list() == []
    assert summary()["open_exposures"] == 0
    t.get("/exposures", "ops", {"as_of": 2})
    t.get("/deployments/d1", "ops", {"as_of": 2})


def test_requirement_on_a_package_that_is_not_run_blocks_a_version():
    t = Twin()
    for v in ("1.0.0", "1.1.0"):
        t.release("libz", v)
    t.release("api", "1.0.0")
    t.release("api", "2.0.0", [req("ghost")])                       # api 2.0.0 requires something the deployment does not run
    t.release("api", "3.0.0")
    t.scan("d1", [("api", "1.0.0"), ("libz", "1.0.0")], 0)
    t.advisory("A1", "api", None, "2.0.0", 0)
    r = t.plan(0, 3)
    assert names(r) == [("api", "3.0.0")]                           # 2.0.0 closes it but cannot be installed


def test_upgrading_a_library_breaks_clients_that_are_not_upgraded():
    t = Twin()
    for v in ("1.0.0", "1.1.0"):
        t.release("libz", v)
    t.release("api", "1.0.0", [req("libz", None, "1.1.0")])
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 0)
    t.advisory("A1", "libz", None, "1.1.0", 0)
    assert t.plan(0, 5).json["plan"]["upgrades"] == []              # no api release accepts libz 1.1.0


def test_unrelated_broken_requirement_does_not_block():
    t = Twin()
    for v in ("1.0.0", "1.1.0"):
        t.release("libz", v)
    t.release("other", "1.0.0", [req("libz", "9.0.0", None)])       # already broken, not related to the upgrade of... libz!
    t.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], 0)
    t.advisory("A1", "libz", None, "1.1.0", 0)
    # `other` requires libz >= 9: a requirement ON libz, which is moved -> it must hold -> libz cannot move
    assert t.plan(0, 5).json["plan"]["upgrades"] == []
    t2 = Twin()
    for v in ("1.0.0", "1.1.0"):
        t2.release("libz", v)
    t2.release("zzz", "1.0.0")
    t2.release("other", "1.0.0", [req("zzz", "9.0.0", None)])       # broken, between two packages that do not move
    t2.scan("d1", [("libz", "1.0.0"), ("other", "1.0.0"), ("zzz", "1.0.0")], 0)
    t2.advisory("A1", "libz", None, "1.1.0", 0)
    assert names(t2.plan(0, 5)) == [("libz", "1.1.0")]


def test_two_deployments_share_slots_for_the_same_bundle():
    t = Twin(world(deployments=[
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2]}]))
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        t.release("libz", v)
    t.release("api", "1.0.0", [req("libz", None, "1.1.0")])
    t.release("api", "2.0.0", [req("libz", "1.1.0", None)])
    t.release("worker", "1.0.0", [req("libz", None, "1.1.0")])
    t.release("worker", "2.0.0", [req("libz", "1.1.0", "2.0.0")])
    for d in ("d1", "d2", "d3"):
        t.scan(d, [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")], 0)
    t.advisory("A1", "libz", None, "1.1.0", 0)
    r = t.plan(3, 3)
    assert {u["deployment_id"] for u in r.json["plan"]["upgrades"]} == {"d1", "d2"}       # d3 has no window on day 3
    assert len(r.json["plan"]["upgrades"]) == 6
    r0 = t.plan(7, 3)                                                                        # day 7 = 0 mod 7: all three
    assert {u["deployment_id"] for u in r0.json["plan"]["upgrades"]} == {"d1", "d2", "d3"}


def test_slots_exactly_two_three_deployments_scarce():
    """the three-package bundle costs 3 slots; with 3 slots and two different bundles only one bundle fits"""
    t = Twin(world(deployments=[
        {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0]}]))
    for lib in ("liba", "libb"):
        for v in ("1.0.0", "1.1.0"):
            t.release(lib, v)
        t.release("c" + lib, "1.0.0", [req(lib, None, "1.1.0")])
        t.release("c" + lib, "2.0.0", [req(lib, "1.1.0", None)])
    t.scan("d1", [("liba", "1.0.0"), ("cliba", "1.0.0")], 0)
    t.scan("d2", [("libb", "1.0.0"), ("clibb", "1.0.0")], 0)
    t.advisory("A1", "liba", None, "1.1.0", 0, sev=50)
    t.advisory("A2", "libb", None, "1.1.0", 0, sev=50)
    r = t.plan(7, 2)                                   # one bundle = 2 slots: the heavier exposure (d2, criticality 5) first
    assert {u["deployment_id"] for u in r.json["plan"]["upgrades"]} == {"d2"}
    r = t.plan(14, 4)
    assert {u["deployment_id"] for u in r.json["plan"]["upgrades"]} == {"d1", "d2"}


def test_plain_ecosystem_bundle_counts_one_slot_per_upgrade():
    t = Twin()
    for v in ("1.0.0", "1.1.0"):
        t.release("libz", v, eco="plain")
    t.release("api", "1.0.0", [req("libz", None, "1.1.0")], eco="plain")
    t.release("api", "2.0.0", [req("libz", "1.1.0", None)], eco="plain")
    t.scan("d1", [("libz", "1.0.0"), ("api", "1.0.0")], 0, eco="plain")
    t.advisory("A1", "libz", None, "1.1.0", 0, eco="plain")
    assert t.plan(0, 1).json["plan"]["upgrades"] == []
    assert len(t.plan(3, 2).json["plan"]["upgrades"]) == 2


def test_closing_version_choice_leaves_requirements_holding_deep_chain():
    """a chain a -> b -> c -> d: a vulnerability in d whose fix needs c, b and a to move as well"""
    t = Twin()
    t.release("d", "1.0.0"); t.release("d", "2.0.0")
    t.release("c", "1.0.0", [req("d", None, "2.0.0")]); t.release("c", "2.0.0", [req("d", "2.0.0", None)])
    t.release("b", "1.0.0", [req("c", None, "2.0.0")]); t.release("b", "2.0.0", [req("c", "2.0.0", None)])
    t.release("a", "1.0.0", [req("b", None, "2.0.0")]); t.release("a", "2.0.0", [req("b", "2.0.0", None)])
    t.scan("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0"), ("d", "1.0.0")], 0)
    t.advisory("A1", "d", None, "2.0.0", 0)
    assert names(t.plan(0, 3)) == []
    assert len(t.plan(3, 4).json["plan"]["upgrades"]) == 4
    assert exp_list()[0]["via"] == ["a"]


def test_cycle_must_move_together():
    t = Twin()
    t.release("x", "1.0.0", [req("y", None, "2.0.0")]); t.release("x", "2.0.0", [req("y", "2.0.0", None)])
    t.release("y", "1.0.0", [req("x", None, "2.0.0")]); t.release("y", "2.0.0", [req("x", "2.0.0", None)])
    t.release("top", "1.0.0", [req("x")])
    t.scan("d1", [("top", "1.0.0"), ("x", "1.0.0"), ("y", "1.0.0")], 0)
    t.advisory("A1", "x", None, "2.0.0", 0)
    assert t.plan(0, 1).json["plan"]["upgrades"] == []
    r = t.plan(3, 2)
    assert names(r) == [("x", "2.0.0"), ("y", "2.0.0")]
