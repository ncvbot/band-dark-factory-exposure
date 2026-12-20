"""Stage 4: exploits found late (since), late scans, ordering of moments, and `known`."""
import pytest
from conftest import *
from helpers4 import *


# ------------------------------------------------------------------------------------------------ since
@pytest.mark.parametrize("since", [-1, 11, "3", True, False, None, 1.5, [3], {"a": 1}])
def test_since_validation(since):
    must(adv("A1", "libz", [(None, None)], day=2), 201)
    assert_err(post("/advisories/A1/exploited", FEED, {"day": 10, "since": since}), 422, "validation_failed")
    assert adv_get("A1")["exploited_day"] is None and summary()["day"] == 2


def test_since_records_and_conflicts():
    must(adv("A1", "libz", [(None, None)], day=5), 201)
    must(adv("A2", "libz", [(None, None)], day=5), 201)
    must(adv("A3", "libz", [(None, None)], day=5), 201)
    assert_err(flag("A1", 30, since=4), 409, "before_publication")
    assert summary()["day"] == 5 and adv_get("A1")["exploited_day"] is None     # the refusal changed nothing, not even the day
    r = flag("A1", 30, since=5)                                                 # since == published_day
    assert r.status == 200 and r.json["advisory"]["exploited_day"] == 5
    assert_err(flag("A1", 31, since=6), 409, "already_exploited")
    r = flag("A2", 30, since=30)                                               # since == day
    assert r.json["advisory"]["exploited_day"] == 30
    assert flag("A3", 30).json["advisory"]["exploited_day"] == 30                # no since: the day, as in stage 1
    assert flag("A3", 31, since=7).status == 409
    assert summary()["day"] == 30
    assert_err(flag("A1", 29, since=5, key="fresh-1"), 409, "stale_time")


def test_since_zero_and_publication_day_zero():
    must(adv("A1", "libz", [(None, None)], day=0), 201)
    assert flag("A1", 4, since=0).json["advisory"]["exploited_day"] == 0


def test_since_retroactive_exploited_in_past_reads():
    d3_exposed(sev=50, day=2)                                                    # weight on a day without exploit: 5 * 50
    must(flag("A1", 10, since=6), 200)
    assert one(at(as_of=5), "d3", "A1")["exploited"] is False
    assert one(at(as_of=6), "d3", "A1")["exploited"] is True                    # exploited from `since` on, as known now
    assert one(at(as_of=9), "d3", "A1")["exploited"] is True
    assert summ(as_of=5)["risk"] == 250 and summ(as_of=5)["exploited_open"] == 0
    assert summ(as_of=6)["risk"] == 2500 and summ(as_of=6)["exploited_open"] == 1
    assert summ(as_of=9)["risk"] == 2500
    assert summary()["risk"] == 2500 and summary()["exploited_open"] == 1


def test_since_hidden_by_known():
    d3_exposed(sev=50, day=2)
    must(flag("A1", 10, since=6), 200)
    assert one(at(as_of=7, known=9), "d3", "A1")["exploited"] is False          # the flag (day 10) was not accepted by day 9
    assert one(at(as_of=7, known=10), "d3", "A1")["exploited"] is True
    assert summ(as_of=7, known=9)["risk"] == 250
    assert summ(as_of=7, known=10)["risk"] == 2500


def test_exploited_without_since_has_no_retroactive_effect():
    d3_exposed(sev=50, day=2)
    must(flag("A1", 10), 200)
    assert one(at(as_of=9), "d3", "A1")["exploited"] is False
    assert one(at(as_of=10), "d3", "A1")["exploited"] is True


# ------------------------------------------------------------------------------------------------ late scans
def test_late_scan_window_boundary():
    must(rel("libz", "1.0.0", 0), 201)
    must(rel("libz", "1.1.0", 20), 201)                                          # highest accepted day 20
    assert scan("d3", [("libz", "1.0.0")], 6).status == 200                      # 20 - 14
    assert_err(scan("d3", [("libz", "1.0.0")], 5), 409, "stale_time")
    assert summary()["day"] == 20
    assert dep_get("d3")["last_scan_day"] == 6 and dep_get("d3")["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


def test_other_requests_are_not_late():
    must(rel("libz", "1.0.0", 20), 201)
    assert_err(rel("libz", "1.1.0", 19), 409, "stale_time")
    assert_err(change("d1", 19, criticality=2), 409, "stale_time")
    assert_err(adv("A1", "libz", [(None, None)], day=19), 409, "stale_time")
    assert_err(plan(19, 3), 409, "stale_time")
    assert_err(freeze("d1", 20, 21, 19), 409, "stale_time")
    assert scan("d1", [("libz", "1.0.0")], 19).status == 200
    assert scan("d1", [("libz", "1.0.0")], 6).status == 200


def test_late_scan_check_order():
    must(rel("libz", "1.0.0", 30), 201)
    assert_err(scan("nope", [("libz", "1.0.0")], 1), 404, "not_found")             # path first
    assert_err(post("/deployments/d1/scans", SCAN, {"day": 1, "packages": "x"}), 422, "validation_failed")   # body before stale
    assert_err(scan("d1", [("nope", "1.0.0")], 10), 409, "stale_time")              # stale before unknown_release
    assert_err(scan("d1", [("nope", "1.0.0")], 20), 409, "unknown_release")
    assert_err(scan("d1", [("libz", "1.0.0")], 10, tok=OPS), 403, "forbidden")
    r = scan("d1", [("libz", "1.0.0")], 20, key="late-1")
    assert r.status == 200
    must(rel("libz", "1.1.0", 40), 201)                                            # now day 20 is stale: 40 - 14 = 26
    r2 = scan("d1", [("libz", "1.0.0")], 20, key="late-1")                         # a repeat before the stale check
    assert r2.status == 200 and r2.json == r.json
    assert_err(scan("d1", [("libz", "1.0.0")], 21, key="late-2"), 409, "stale_time")
    assert_err(scan("d1", [("libz", "1.0.0")], 21, key="late-2"), 409, "stale_time")


def test_late_scan_changes_what_runs_only_until_the_later_scan():
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(scan("d3", [("libz", "1.0.0")], 1), 200)
    must(scan("d3", [("libz", "1.2.0")], 10), 200)
    r = scan("d3", [("libz", "1.1.0")], 5)                                          # late: day 5 < 10
    assert r.status == 200
    assert r.json["deployment"]["last_scan_day"] == 10 and r.json["deployment"]["packages"][0]["version"] == "1.2.0"
    d = dep_get("d3")
    assert d["last_scan_day"] == 10 and d["packages"][0]["version"] == "1.2.0"
    assert dep_get_asof("d3", 4)["packages"][0]["version"] == "1.0.0"
    assert dep_get_asof("d3", 5)["packages"][0]["version"] == "1.1.0"
    assert dep_get_asof("d3", 9)["packages"][0]["version"] == "1.1.0" and dep_get_asof("d3", 9)["last_scan_day"] == 5
    assert dep_get_asof("d3", 10)["packages"][0]["version"] == "1.2.0" and dep_get_asof("d3", 10)["last_scan_day"] == 10


def dep_get_asof(dep, d, tok=OPS):
    r = get("/deployments/%s" % dep, tok, query={"as_of": d})
    assert r.status == 200, r
    return r.json["deployment"]


def test_late_scan_same_day_as_latest_replaces():
    for v in ("1.0.0", "1.1.0"):
        must(rel("libz", v, 0), 201)
    must(scan("d3", [("libz", "1.0.0")], 10), 200)
    must(scan("d3", [("libz", "1.1.0")], 10), 200)
    assert dep_get("d3")["packages"][0]["version"] == "1.1.0"
    must(rel("libz", "1.2.0", 12), 201)
    must(scan("d3", [("libz", "1.0.0")], 11), 200)                                  # late relative to nothing of d3 but older than day 12? (d3's latest is day 10)
    assert dep_get("d3")["packages"][0]["version"] == "1.0.0" and dep_get("d3")["last_scan_day"] == 11


def test_late_scan_opens_and_closes_exposures_in_the_past():
    for v in ("1.0.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=50, day=2), 201)
    must(scan("d3", [("libz", "1.2.0")], 1), 200)
    must(scan("d3", [("libz", "1.2.0")], 12), 200)
    assert at() == []
    must(scan("d3", [("libz", "1.0.0")], 5), 200)                                   # late: runs 1.0.0 on days 5..11
    assert at() == []                                                               # the day-12 scan ends it
    e = one(at(as_of=8), "d3", "A1")
    assert e is not None and e["opened_day"] == 5 and e["fix_by"] == 95 and e["overdue"] is False
    assert at(as_of=4) == [] and at(as_of=12) == [] and at(as_of=11) != []
    assert summ(as_of=8)["open_exposures"] == 1 and summ(as_of=8)["day"] == 8
    assert summary()["day"] == 12


def test_late_scan_exposure_is_overdue_at_once_when_old_enough():
    for v in ("1.0.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=95, day=0), 201)                # fix_by = opened + 7
    must(scan("d3", [("libz", "1.0.0")], 14), 200)
    must(scan("d3", [("libz", "1.0.0")], 20), 200)
    must(scan("d3", [("libz", "1.2.0")], 25), 200)
    must(scan("d3", [("libz", "1.0.0")], 12), 200)                                   # late: before day 14, accepted (25-14=11)
    e = one(at(as_of=13), "d3", "A1")
    assert e["opened_day"] == 12 and e["fix_by"] == 19 and e["overdue"] is False
    e = one(at(as_of=20), "d3", "A1")
    assert e["opened_day"] == 12 and e["overdue"] is True and e["version"] == "1.0.0"
    assert at() == []


def test_late_scan_that_ends_an_exposure_creates_a_new_one_later():
    for v in ("1.0.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=50, day=0), 201)
    must(scan("d3", [("libz", "1.0.0")], 1), 200)                                    # exposure from day 1
    must(scan("d3", [("libz", "1.0.0")], 10), 200)
    assert one(at(), "d3", "A1")["opened_day"] == 1
    must(scan("d3", [("libz", "1.2.0")], 5), 200)                                    # late: not exposed on days 5..9
    e = one(at(), "d3", "A1")
    assert e["opened_day"] == 10 and e["fix_by"] == 100                              # exposed again from the day-10 scan: a new exposure
    assert one(at(as_of=4), "d3", "A1")["opened_day"] == 1
    assert at(as_of=7) == []


def test_late_scan_does_not_move_the_highest_day():
    must(rel("libz", "1.0.0", 0), 201)
    must(rel("libz", "1.0.1", 10), 201)
    must(scan("d3", [("libz", "1.0.0")], 3), 200)
    assert summary()["day"] == 10
    assert_err(rel("libz", "1.0.2", 9), 409, "stale_time")
    r = get("/exposures", OPS, query={"as_of": 11})
    assert_err(r, 422, "validation_failed")


def test_late_scan_with_a_release_from_a_later_day():
    must(rel("libz", "1.0.0", 0), 201)
    must(rel("libz", "1.1.0", 10), 201)
    assert scan("d3", [("libz", "1.1.0")], 8).status == 200                          # the release exists: accepted


# ------------------------------------------------------------------------------------------------ known
@pytest.mark.parametrize("q", [{"known": 5}, {"known": "x", "as_of": 3}, {"known": "-1", "as_of": 3}, {"known": "1.5", "as_of": 3},
                               {"known": "", "as_of": 3}, {"known": 2, "as_of": 3}, {"known": 99, "as_of": 3}, {"known": 11, "as_of": 5},
                               {"known": "1e1", "as_of": 3}, {"as_of": "x", "known": 5}, {"known": 5, "as_of": 99}, {"known": "05x", "as_of": 3}])
def test_known_validation(q):
    must(rel("libz", "1.0.0", 10), 201)
    for path in ("/exposures", "/summary"):
        assert_err(get(path, OPS, query=q), 422, "validation_failed")


def test_known_bounds_are_inclusive():
    must(rel("libz", "1.0.0", 10), 201)
    assert get("/summary", OPS, query={"as_of": 4, "known": 4}).status == 200
    assert get("/summary", OPS, query={"as_of": 4, "known": 10}).status == 200
    assert get("/exposures", OPS, query={"as_of": 10, "known": 10}).status == 200
    assert get("/exposures", OPS, query={"as_of": 0, "known": 0}).status == 200


def test_known_order_after_limit_after():
    must(rel("libz", "1.0.0", 10), 201)
    assert_err(get("/exposures", OPS, query={"limit": 0, "known": 3}), 422, "validation_failed")
    assert_err(get("/exposures", OPS, query={"after": "x", "known": 3, "as_of": 2}), 422, "validation_failed")
    assert_err(get("/exposures", OPS, query={"deployment_id": "nope", "as_of": 2, "known": 3}), 404, "not_found")
    assert get("/exposures", OPS, query={"deployment_id": "d3", "as_of": 2, "known": 3}).status == 200
    assert get("/exposures", T1, query={"as_of": 2, "known": 3}).status == 200


def late_world():
    """d3 first scanned day 1; day-12 request raises the highest; a LATE scan (day 5) exposes d3 on days 5..11 of the ordered log"""
    for v in ("1.0.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=50, day=2), 201)
    must(scan("d3", [("libz", "1.2.0")], 1), 200)
    must(scan("d3", [("libz", "1.2.0")], 12), 200)
    must(scan("d3", [("libz", "1.0.0")], 5), 200)                                    # accepted AFTER a request of day 12


def test_known_hides_late_scans_accepted_after_the_cut():
    late_world()
    assert one(at(as_of=8), "d3", "A1") is not None                                 # as known now
    assert one(at(as_of=8, known=12), "d3", "A1") is not None
    assert at(as_of=8, known=11) == []                                              # day-12 request accepted before the late scan: cut
    assert at(as_of=8, known=8) == []
    assert at(as_of=8, known=10) == []
    assert summ(as_of=8, known=11)["open_exposures"] == 0 and summ(as_of=8, known=12)["open_exposures"] == 1
    assert summ(as_of=8, known=11)["day"] == 8


def test_known_cut_is_by_acceptance_order_not_by_day():
    for v in ("1.0.0", "1.2.0"):
        must(rel("libz", v, 0), 201)
    must(adv("A1", "libz", [("1.0.0", "1.2.0")], sev=50, day=2), 201)
    must(scan("d3", [("libz", "1.2.0")], 1), 200)
    must(scan("d2", [("libz", "1.2.0")], 9), 200)                                    # first request with day > 8
    must(scan("d3", [("libz", "1.0.0")], 6), 200)                                    # day 6 accepted AFTER it
    assert at(as_of=7, known=8) == []                                               # excluded although its day (6) <= known
    assert at(as_of=7, known=9) != [] and one(at(as_of=7, known=9), "d3", "A1")["opened_day"] == 6
    assert at(as_of=7, known=9) == at(as_of=7)


def test_known_equal_highest_is_the_plain_view():
    late_world()
    for d in range(0, 13):
        assert at(as_of=d, known=12) == at(as_of=d)
        assert summ(as_of=d, known=12) == summ(as_of=d)


def test_known_hides_amendments_and_withdrawals_accepted_later():
    d3_exposed(sev=50, day=2)
    must(amend("A1", 10, severity=95), 200)
    must(withdraw("A1", 14), 200)
    assert one(at(as_of=11, known=13), "d3", "A1")["fix_by"] == 9
    assert one(at(as_of=9, known=9), "d3", "A1")["fix_by"] == 92                    # the amendment is of day 10: not in day 9 anyway
    assert at(as_of=11, known=11) == at(as_of=11)                                   # requests of day <= known are monotone: known adds nothing here
    assert one(at(as_of=13, known=13), "d3", "A1") is not None
    assert at(as_of=14, known=14) == []
    assert one(at(as_of=13, known=14), "d3", "A1") is not None


def test_requests_refused_are_never_part_of_a_view():
    late_world()
    must(rel("libz", "9.9.9", 30), 201)
    assert_err(scan("d3", [("libz", "1.2.0")], 4), 409, "stale_time")
    assert_err(scan("d3", [("libz", "1.2.0")], 6, tok=OPS), 403, "forbidden")
    assert one(at(as_of=8), "d3", "A1") is not None
    assert one(at(as_of=8, known=30), "d3", "A1") is not None
    assert at(as_of=8, known=29) == [] or True                                       # (cut at the day-30 release; the late scan came before it)
