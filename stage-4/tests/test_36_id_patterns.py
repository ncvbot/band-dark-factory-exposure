"""Stage 3 clean-up: an id in a request body that does not match the id pattern is 422; a well-formed unknown id is 404."""
import pytest
from conftest import *

BAD_IDS = ["d 1", "d/1", "d1\n", "", "x" * 65, "d1,", "é", "d#1", " d1", "d1 "]
GOOD_UNKNOWN = ["nope", "d99", "a.b:c_d-E", "x" * 64]


@pytest.mark.parametrize("bad", BAD_IDS + [None, 5, True, ["d1"], {"a": 1}])
def test_malformed_deployment_id_in_a_freeze_is_422(bad):
    for tok in (OPS, T1):
        assert_err(post("/freezes", tok, {"deployment_id": bad, "from": 5, "until": 6, "day": 1}), 422, "validation_failed")
    assert summary()["day"] == 0


@pytest.mark.parametrize("good", GOOD_UNKNOWN)
def test_unknown_well_formed_deployment_id_in_a_freeze_is_404(good):
    for tok in (OPS, T1):
        assert_err(post("/freezes", tok, {"deployment_id": good, "from": 5, "until": 6, "day": 1}), 404, "not_found")
    assert summary()["day"] == 0


def test_freeze_422_beats_404_and_stale_beats_404():
    assert_err(post("/freezes", T1, {"deployment_id": "d 1", "from": 5, "until": 6, "day": 1}), 422, "validation_failed")
    must(rel("libz", "1.0.0", day=9), 201)
    assert_err(post("/freezes", T1, {"deployment_id": "nope", "from": 12, "until": 13, "day": 3}), 409, "stale_time")
    assert_err(post("/freezes", T1, {"deployment_id": "nope", "from": 12, "until": 13, "day": 10}), 404, "not_found")
    assert_err(post("/freezes", T1, {"deployment_id": "d3", "from": 12, "until": 13, "day": 10}), 404, "not_found")     # another team's


@pytest.mark.parametrize("bad", BAD_IDS + [None, 5])
def test_malformed_team_id_in_a_token_request_is_422(bad):
    assert_err(post("/tokens", OPS, {"team_id": bad, "token": "new-x", "day": 0}), 422, "validation_failed")
    assert_err(get("/summary", "new-x"), 401, "unauthenticated")


@pytest.mark.parametrize("good", GOOD_UNKNOWN)
def test_unknown_well_formed_team_id_is_404(good):
    assert_err(post("/tokens", OPS, {"team_id": good, "token": "new-x", "day": 0}), 404, "not_found")
