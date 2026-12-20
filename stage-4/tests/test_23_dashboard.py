"""Stage 2 dashboard: GET /dashboard (no token), data-testid contract, error state, filter, refresh,
responsiveness at 375 px and desktop, nothing loaded from another host.  Uses a real browser (playwright)."""
import re
import urllib.parse
import pytest
from conftest import *

playwright = pytest.importorskip("playwright.sync_api")

ECOS = ["plain", "wren", "heron", "crane"]
VER0 = {"plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0", "crane": "1.0-1"}
FIX = {"plain": "1.1.0", "wren": "1.0.0", "heron": "1.1", "crane": "1.1-1"}


def seed(n_dep=30, n_adv=4):
    deps = [{"deployment_id": ("a%02d.x:eu_west-1" % i) if i % 3 == 0 else "dep-%02d" % i, "team_id": "t1" if i % 2 else "t2",
             "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(n_dep)]
    reset(world(deployments=deps))
    for eco in ECOS:
        for v in (VER0[eco], FIX[eco]):
            must(rel("libz", v, eco=eco), 201)
        for j in range(n_adv):
            must(adv("ADV.%s:%d" % (eco, j), "libz", [(None, FIX[eco])], sev=[95, 75, 50, 10][j], eco=eco), 201)
    for d in deps:
        must(scan(d["deployment_id"], [(e, "libz", VER0[e]) for e in ECOS], 1), 200)
    must(exploit("ADV.plain:1", 3), 200)
    must(rel("libq", "1.0.0", day=40), 201)
    return deps


@pytest.fixture(scope="module")
def browser():
    with playwright.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser, request):
    width = getattr(request, "param", 1280)
    ctx = browser.new_context(viewport={"width": width, "height": 800 if width > 500 else 740})
    pg = ctx.new_page()
    pg.requests = []
    pg.on("request", lambda r: pg.requests.append(r.url))
    pg.set_default_timeout(5000)
    yield pg
    ctx.close()


def TID(t):
    return '[data-testid="%s"]' % t


def open_with(page, token, eco=None):
    page.goto(BASE_URL + "/dashboard")
    page.fill(TID("dashboard-token"), token)
    if eco:
        page.select_option(TID("exposures-ecosystem"), eco)
    page.click(TID("dashboard-open"))


def test_dashboard_served_without_token_and_self_contained():
    r = call("GET", "/dashboard")
    assert r.status == 200
    assert "text/html" in r.headers.get("Content-Type", r.headers.get("content-type", "")).lower()
    html = r.raw.decode("utf-8")
    assert "<html" in html.lower() and 'name="viewport"' in html.replace("'", '"')
    for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "summary-day", "summary-open-exposures",
              "summary-overdue", "summary-exploited-open", "summary-risk", "exposures-ecosystem", "exposures"):
        assert 'data-testid="%s"' % t in html, t
    # nothing loaded from another host
    for m in re.finditer(r'(?:src|href|action)\s*=\s*["\']([^"\']+)["\']', html, re.I):
        assert not re.match(r"(?:https?:)?//", m.group(1)), m.group(0)
    assert not re.search(r"url\(\s*[\"']?(?:https?:)?//", html, re.I)
    assert not re.search(r"@import\s+(?:url\()?[\"']?(?:https?:)?//", html, re.I)
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", html))
    assert hosts <= {"www.w3.org"}, hosts                      # only an XML namespace string would be tolerated
    assert r.status == 200 and call("GET", "/dashboard", token="nope").status == 200


def test_initial_page_shows_no_fleet_part(page):
    seed()
    page.goto(BASE_URL + "/dashboard")
    for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
        assert not page.is_visible(TID(t)), t
    assert page.locator('[data-testid^="exposure-"]').count() == 0 or not page.locator('[data-testid^="exposure-"]:visible').count()
    assert not page.is_visible(TID("dashboard-error"))
    assert page.is_visible(TID("dashboard-token")) and page.is_visible(TID("dashboard-open")) and page.is_visible(TID("dashboard-refresh"))
    opts = page.eval_on_selector_all(TID("exposures-ecosystem") + " option", "els => els.map(e => e.value)")
    assert opts == ["", "plain", "wren", "heron", "crane"]
    assert page.eval_on_selector(TID("exposures-ecosystem"), "e => e.tagName") == "SELECT"


@pytest.mark.parametrize("token", ["not-a-token", T1, FEED, SCAN, ""])
def test_wrong_token_shows_error_and_no_fleet(page, token):
    seed()
    open_with(page, token)
    page.wait_for_selector(TID("dashboard-error"), state="visible")
    assert page.inner_text(TID("dashboard-error")).strip() != ""
    for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
        assert not page.is_visible(TID(t)), t
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    # the fleet's ids are not in the visible text either
    body = page.inner_text("body")
    assert "dep-01" not in body and "ADV." not in body


def test_error_clears_after_good_token_and_returns_after_bad(page):
    seed()
    open_with(page, "wrong")
    page.wait_for_selector(TID("dashboard-error"), state="visible")
    page.fill(TID("dashboard-token"), OPS)
    page.click(TID("dashboard-open"))
    page.wait_for_selector(TID("summary-day"), state="visible")
    assert not page.is_visible(TID("dashboard-error"))
    page.fill(TID("dashboard-token"), "wrong-again")
    page.click(TID("dashboard-refresh"))                         # refresh uses the token now in the box
    page.wait_for_selector(TID("dashboard-error"), state="visible")
    assert not page.is_visible(TID("summary-day"))
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0


def summary_texts(page):
    return {k: page.inner_text(TID("summary-" + k)).strip() for k in ("day", "open-exposures", "overdue", "exploited-open", "risk")}


def test_ops_token_shows_summary_and_first_50_in_order(page):
    seed()
    open_with(page, OPS)
    page.wait_for_selector(TID("summary-day"), state="visible")
    s = summary()
    got = summary_texts(page)
    assert got == {"day": str(s["day"]), "open-exposures": str(s["open_exposures"]), "overdue": str(s["overdue"]),
                   "exploited-open": str(s["exploited_open"]), "risk": str(s["risk"])}
    for v in got.values():
        assert re.fullmatch(r"[0-9]+", v)
    want = get("/exposures", OPS, query={"limit": 50}).json
    assert len(want["exposures"]) == 50 and want["has_more"] is True
    kids = page.eval_on_selector(TID("exposures"), "e => [...e.children].map(c => c.getAttribute('data-testid'))")
    assert kids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in want["exposures"]]
    for e in want["exposures"]:
        key = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
        assert page.inner_text(TID(key + "-package")).strip() == "%s %s" % (e["ecosystem"], e["package"])
        assert page.inner_text(TID(key + "-version")).strip() == e["version"]
        assert page.inner_text(TID(key + "-due")).strip() == str(e["fix_by"])
        state = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
        assert page.inner_text(TID(key + "-state")).strip() == state
    states = {page.inner_text(TID("exposure-%s/%s-state" % (e["deployment_id"], e["advisory_id"]))).strip() for e in want["exposures"]}
    assert {"exploited", "overdue", "open"} <= states or states <= {"exploited", "overdue", "open"}


def test_ids_with_special_characters_are_escaped_and_addressable(page):
    seed()
    open_with(page, OPS)
    page.wait_for_selector(TID("summary-day"), state="visible")
    key = "exposure-a00.x:eu_west-1/ADV.crane:0"
    assert page.is_visible(TID(key))
    assert page.inner_text(TID(key + "-package")).strip() == "crane libz"
    assert page.locator("body script").count() >= 0 and "<" not in page.inner_text("body")


def test_ecosystem_filter_and_refresh_keep_token_and_filter(page):
    seed()
    open_with(page, OPS)
    page.wait_for_selector(TID("summary-day"), state="visible")
    for eco in ("heron", "wren", "crane", "plain"):
        page.select_option(TID("exposures-ecosystem"), eco)
        want = get("/exposures", OPS, query={"limit": 50, "ecosystem": eco}).json["exposures"]
        page.wait_for_function("([n, eco]) => { const c = document.querySelector('[data-testid=\"exposures\"]').children; return c.length === n && n > 0 && [...c].every(r => r.getAttribute('data-testid').includes('ADV.' + eco + ':')); }", arg=[len(want), eco])
        kids = page.eval_on_selector(TID("exposures"), "e => [...e.children].map(c => c.getAttribute('data-testid'))")
        assert kids == ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in want]
        assert all(page.inner_text(TID(k + "-package")).startswith(eco + " ") for k in kids)
    # a new exposure appears in the data, refresh shows it without retyping the token or reselecting
    page.select_option(TID("exposures-ecosystem"), "heron")
    page.wait_for_function("() => document.querySelector('[data-testid=\"exposures\"]').children.length > 0")
    before = page.inner_text(TID("summary-open-exposures"))
    must(adv("ADV.new:1", "libz", [(None, "1.1")], sev=60, eco="heron", day=40), 201)
    page.click(TID("dashboard-refresh"))
    page.wait_for_function("(b) => document.querySelector('[data-testid=\"summary-open-exposures\"]').textContent.trim() !== b", arg=before)
    assert page.input_value(TID("dashboard-token")) == OPS
    assert page.input_value(TID("exposures-ecosystem")) == "heron"
    assert page.inner_text(TID("summary-open-exposures")).strip() == str(summary()["open_exposures"])
    assert page.is_visible(TID("exposure-a00.x:eu_west-1/ADV.new:1"))
    assert not page.is_visible(TID("dashboard-error"))
    # choosing "all ecosystems" again
    page.select_option(TID("exposures-ecosystem"), "")
    page.wait_for_function("() => document.querySelector('[data-testid=\"exposures\"]').children.length === 50")


def test_open_with_filter_chosen_first(page):
    seed()
    open_with(page, OPS, eco="crane")
    page.wait_for_selector(TID("summary-day"), state="visible")
    page.wait_for_function("() => document.querySelector('[data-testid=\"exposures\"]').children.length > 0")
    kids = page.eval_on_selector_all('[data-testid$="-package"]', "els => els.map(e => e.textContent.trim())")
    assert kids and all(k == "crane libz" for k in kids)


def test_empty_fleet_state(page):
    reset()
    open_with(page, OPS)
    page.wait_for_selector(TID("summary-day"), state="visible")
    assert page.inner_text(TID("summary-open-exposures")).strip() == "0"
    assert page.eval_on_selector(TID("exposures"), "e => e.children.length") == 0
    assert "no open exposures" in page.inner_text("body").lower()


def test_no_requests_to_other_hosts(page):
    seed()
    open_with(page, OPS)
    page.wait_for_selector(TID("summary-day"), state="visible")
    page.select_option(TID("exposures-ecosystem"), "wren")
    page.wait_for_timeout(300)
    origin = urllib.parse.urlparse(BASE_URL)
    for u in page.requests:
        pu = urllib.parse.urlparse(u)
        assert pu.scheme in ("http", "https", "data", "blob", "about") and (pu.scheme in ("data", "blob", "about") or pu.netloc == origin.netloc), u
    sent = [u for u in page.requests if "/summary" in u or "/exposures" in u]
    assert any("/exposures" in u and "limit=50" in u for u in sent)


@pytest.mark.parametrize("page", [375, 1280], indirect=True, ids=["phone375", "desktop"])
def test_responsive_no_horizontal_scroll_and_usable(page):
    seed()
    page.goto(BASE_URL + "/dashboard")
    for state in ("initial", "error", "open"):
        if state == "error":
            page.fill(TID("dashboard-token"), "wrong"); page.click(TID("dashboard-open"))
            page.wait_for_selector(TID("dashboard-error"), state="visible")
        if state == "open":
            page.fill(TID("dashboard-token"), OPS); page.click(TID("dashboard-open"))
            page.wait_for_selector(TID("summary-day"), state="visible")
            page.wait_for_selector(TID("exposures") + " > *")
        sw = page.evaluate("document.documentElement.scrollWidth")
        cw = page.evaluate("document.documentElement.clientWidth")
        assert sw <= cw, (state, sw, cw)
    # the controls are reachable and big enough to tap
    for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
        box = page.locator(TID(t)).bounding_box()
        assert box and box["height"] >= 36 and box["x"] >= 0 and box["x"] + box["width"] <= page.viewport_size["width"] + 0.5, (t, box)
    # rows stay inside the viewport
    r = page.locator(TID("exposures") + " > *").first.bounding_box()
    assert r["x"] >= 0 and r["x"] + r["width"] <= page.viewport_size["width"] + 0.5
    assert page.evaluate("document.querySelector('meta[name=viewport]') !== null")
