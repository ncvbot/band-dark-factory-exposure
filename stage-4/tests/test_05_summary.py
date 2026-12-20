"""Weights, risk and summary (section 11); exact arithmetic."""
import pytest
from conftest import *


def test_empty_summary():
    assert summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
    assert set(get("/summary", OPS).json) == {"day", "open_exposures", "overdue", "exploited_open", "risk"}


def test_weight_formula_all_factors():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=95, day=0), 201)     # fix_by = open+7
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)                      # crit 3, fix_by 7
    assert summary()["risk"] == 3 * 95
    must(exploit("A1", 2), 200)
    s = summary()
    assert s["risk"] == 3 * 95 * 10 and s["exploited_open"] == 1 and s["overdue"] == 0 and s["day"] == 2
    must(rel("libx", "1.0.0", day=7), 201)                           # day == fix_by: not overdue yet
    assert summary()["risk"] == 3 * 95 * 10 and summary()["overdue"] == 0
    must(rel("libx", "1.0.1", day=8), 201)                           # overdue: x5
    s = summary()
    assert s["risk"] == 3 * 95 * 10 * 5 and s["overdue"] == 1


def test_weight_overdue_without_exploit_and_multiple():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=40, day=0), 201)      # delta 90
    must(adv("A2", "libz", [(None, None)], sev=39, day=0), 201)      # delta 180
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    must(scan("d3", {"libz": "1.0.0"}, 0), 200)
    must(rel("libx", "1.0.0", day=91), 201)       # A1 overdue (91 > 90), A2 not
    s = summary()
    assert s["open_exposures"] == 4 and s["overdue"] == 2
    assert s["risk"] == (3 + 5) * 40 * 5 + (3 + 5) * 39
    must(rel("libx", "1.0.1", day=181), 201)
    s = summary()
    assert s["overdue"] == 4 and s["risk"] == (3 + 5) * (40 + 39) * 5


def test_criticality_of_current_day_used():
    rels("libz", ["1.0.0"])
    must(adv("A1", "libz", [(None, None)], sev=10, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    assert summary()["risk"] == 30
    must(change("d1", 4, criticality=1), 200)
    assert summary()["risk"] == 10 and summary()["day"] == 4
    must(change("d1", 4, criticality=5), 200)
    assert summary()["risk"] == 50


def test_severity_zero_counts_as_open_with_zero_weight():
    rels("libz", ["1.0.0"])
    must(adv("A0", "libz", [(None, None)], sev=0, day=0), 201)
    must(scan("d1", {"libz": "1.0.0"}, 0), 200)
    assert summary() == {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0}


def test_summary_day_tracks_highest_accepted_only():
    must(rel("libz", "1.0.0", day=9), 201)
    assert summary()["day"] == 9
    assert_err(rel("libz", "1.0.0", day=20), 409, "already_released")
    assert summary()["day"] == 9
    assert_err(post("/releases", FEED, {"package": "BAD", "version": "1.0.0", "day": 30}), 422, "validation_failed")
    assert summary()["day"] == 9
    assert_err(rel("libz", "1.0.1", day=8), 409, "stale_time")
    assert summary()["day"] == 9
    assert_err(post("/deployments/zz/scans", SCAN, {"day": 40, "packages": []}), 404, "not_found")
    assert_err(post("/releases", SCAN, {"package": "libz", "version": "1.0.5", "day": 50}), 403, "forbidden")
    assert_err(scan("d1", [("libz", "7.7.7")], 60), 409, "unknown_release")
    assert_err(exploit("NOPE", 60), 404, "not_found")
    assert summary()["day"] == 9
    must(rel("libz", "1.0.1", day=9), 201)           # equal to highest is fine
    assert summary()["day"] == 9


def test_big_sums_exact():
    """risk must not overflow 32 bit nor lose precision: 4 deployments x 40 advisories at max weight."""
    w = world(deployments=[{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": 5, "windows": [0]} for i in range(50)])
    reset(w)
    rels("libz", ["1.0.0"])
    for i in range(60):
        must(adv("A%02d" % i, "libz", [(None, None)], sev=100, day=0), 201)
        must(exploit("A%02d" % i, 0), 200)
    for i in range(50):
        must(scan("d%02d" % i, {"libz": "1.0.0"}, 0), 200)
    must(rel("libx", "1.0.0", day=8), 201)             # all overdue (fix_by 7)
    s = summary()
    assert s["open_exposures"] == 3000 and s["overdue"] == 3000 and s["exploited_open"] == 3000
    assert s["risk"] == 3000 * 5 * 100 * 10 * 5 == 75_000_000
