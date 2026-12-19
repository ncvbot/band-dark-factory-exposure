"""Build a reference Model that mirrors the service state through the same API calls."""
from conftest import *
import model2 as refmodel


def fresh_model(w=None):
    m = refmodel.Model()
    st, _ = m.handle("POST", "/_test/reset", body=w if w is not None else world())
    assert st == 204
    return m


def check_plan(m, day, slots, upgrades):
    bad = m.plan_violations(day, slots, upgrades)
    assert not bad, bad
