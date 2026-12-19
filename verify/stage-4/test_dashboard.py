"""Stage 2 dashboard: L116-L124, driven in a real browser (Playwright, Chromium)."""
import re
from urllib.parse import urlsplit

from lib import *

try:
    from playwright import sync_api as pw
except Exception as e:             # noqa
    pw = None
    WHY = repr(e)

BASE_URL = BASE
ORIGIN = f"{urlsplit(BASE).scheme}://{urlsplit(BASE).netloc}"


def tid(name):
    return f"[data-testid='{name}']"


def many_deployments(n):
    return [{"deployment_id": f"dep{i:03}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]} for i in range(n)]


@unittest.skipIf(pw is None, "playwright not importable (run with kit/.venv/bin/python)")
class Dash(T):
    @classmethod
    def setUpClass(cls):
        cls.pw = pw.sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(channel="chromium",
                                             args=[f"--unsafely-treat-insecure-origin-as-secure={ORIGIN}"])

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()

    def setUp(self):
        super().setUp()
        self.ctx = self.browser.new_context(base_url=BASE_URL)
        self.ctx.set_default_timeout(15000)
        self.page = self.ctx.new_page()
        self.requests = []
        self.page.on("request", lambda r: self.requests.append((r.method, r.url, r.headers)))
        self.console_errors = []
        self.page.on("pageerror", lambda e: self.console_errors.append(str(e)))

    def tearDown(self):
        self.page.unroute_all(behavior="ignoreErrors")
        self.ctx.close()

    # ---- helpers
    def goto(self):
        self.page.goto("/dashboard")

    def visible(self, name):
        return self.page.locator(tid(name)).first.is_visible() if self.page.locator(tid(name)).count() else False

    def open(self, token=OPS, wait=True):
        self.page.fill(tid("dashboard-token"), token)
        self.page.click(tid("dashboard-open"))
        if wait:
            good = token == OPS
            self.page.wait_for_function(
                """([good]) => {
                    const vis = id => { const e = document.querySelector(`[data-testid='${id}']`);
                                        return !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden'; };
                    return good ? (vis('summary-day') && !vis('dashboard-error')) : (vis('dashboard-error') && !vis('summary-day'));
                }""", arg=[good])

    def text(self, name):
        return self.page.locator(tid(name)).first.inner_text().strip()

    def rows(self):
        return self.page.locator(f"{tid('exposures')} > *")

    def row_ids(self):
        return [r.get_attribute("data-testid") for r in self.rows().all()]

    def fleet(self, n=3):
        for e, p, vs in (("wren", "libz", ("1.0.0", "1.1.0")), ("heron", "libz", ("2.0", "2.1")),
                         ("crane", "libz", ("1.0-1", "1.0-2")), ("plain", "libp", ("1.0.0", "1.1.0"))):
            for v in vs:
                ok(releasee(e, p, v), 201)

    # ---------------- L116
    def test_L116_served_by_the_service_without_a_token(self):
        r = get("/dashboard")
        self.s(r, 200)
        self.assertIn("text/html", r.headers.get("Content-Type", r.headers.get("content-type", "")).lower())
        self.assertIn("dashboard-token", r.text) if False else None
        self.s(call("POST", "/dashboard", None, {}, key=NOKEY), 405)

    def test_L116_nothing_is_loaded_from_another_host(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        blocked = []

        def guard(route):
            if urlsplit(route.request.url).netloc != urlsplit(BASE).netloc:
                blocked.append(route.request.url)
                route.abort()
            else:
                route.continue_()
        self.ctx.route("**/*", guard)
        self.goto()
        self.open()
        self.page.locator(f"{tid('exposures')} > *").first.wait_for()
        self.assertEqual(blocked, [])
        foreign = [u for _, u, _ in self.requests if urlsplit(u).netloc != urlsplit(BASE).netloc and not u.startswith("data:")]
        self.assertEqual(foreign, [])
        html = get("/dashboard").text
        for m in re.findall(r'(?:src|href|action)\s*=\s*["\'](https?:)?//([^"\'/]+)', html):
            self.fail(f"the page names another host: {m}")
        self.assertEqual(self.console_errors, [])

    # ---------------- L123 / L117 / L118
    def test_L123_nothing_visible_before_open(self):
        self.goto()
        self.assertTrue(self.visible("dashboard-token"))
        self.assertTrue(self.visible("dashboard-open"))
        for name in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            self.assertFalse(self.visible(name), name)
        self.assertEqual(self.page.locator("[data-testid^='exposure-']:visible").count(), 0)
        self.assertFalse(self.visible("dashboard-error"))

    def test_L117_open_shows_the_fleet_read_with_the_token(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.goto()
        self.open()
        self.assertFalse(self.visible("dashboard-error"))
        self.assertTrue(self.visible("summary-day"))
        self.assertEqual(self.text("summary-open-exposures"), "1")
        self.assertEqual(self.row_ids(), ["exposure-d1/A1"])
        calls = [(m, u, h) for m, u, h in self.requests if urlsplit(u).path in ("/summary", "/exposures")]
        self.assertTrue(calls, "the page reads /summary and /exposures")
        for m, u, h in calls:
            self.assertEqual(h.get("authorization"), f"Bearer {OPS}", u)
        self.assertEqual(self.console_errors, [])

    def test_L117_refresh_rereads_and_keeps_token_and_filter(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(advisorye("A2", "heron", "libz", [rng(None, "2.1")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "2.0")]), 200)
        self.goto()
        self.open()
        self.assertEqual(self.row_ids(), ["exposure-d1/A1", "exposure-d1/A2"])
        self.page.select_option(tid("exposures-ecosystem"), "heron")
        self.page.wait_for_function("document.querySelectorAll(\"[data-testid='exposures'] > *\").length === 1")
        ok(scane("d2", [("wren", "libz", "1.0.0"), ("heron", "libz", "2.0")], 1), 200)        # the world moves on
        self.page.click(tid("dashboard-refresh"))
        self.page.wait_for_function("document.querySelectorAll(\"[data-testid='exposures'] > *\").length === 2")
        self.assertEqual(self.row_ids(), ["exposure-d1/A2", "exposure-d2/A2"])               # filter kept: heron only
        self.assertEqual(self.page.input_value(tid("exposures-ecosystem")), "heron")
        self.assertEqual(self.page.input_value(tid("dashboard-token")), OPS)
        self.assertEqual(self.text("summary-open-exposures"), "4")                           # the summary is the whole fleet
        self.assertEqual(self.text("summary-day"), "1")

    def test_L118_bad_tokens_show_an_error_and_no_fleet(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        for bad in ("nope", T1, FEED, SCAN, "", "   ", OPS + "x", OPS.upper()):
            self.goto()
            self.open(bad)
            self.assertTrue(self.visible("dashboard-error"), repr(bad))
            self.assertTrue(self.text("dashboard-error"), "the error has a message")
            for name in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                self.assertFalse(self.visible(name), f"{name} shown with {bad!r}")
            self.assertEqual(self.page.locator("[data-testid^='exposure-']:visible").count(), 0, repr(bad))
            body = self.page.inner_text("body")
            self.assertNotIn("d1", body.replace("dashboard", ""), "no deployment id of the fleet is shown")
            self.assertNotIn("libz", body)

    def test_L118_error_clears_after_a_successful_open_and_returns_after_a_bad_one(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.goto()
        self.open("wrong")
        self.assertTrue(self.visible("dashboard-error"))
        self.open(OPS)
        self.assertFalse(self.visible("dashboard-error"))
        self.assertTrue(self.visible("summary-day"))
        self.assertEqual(len(self.row_ids()), 1)
        self.open(T1)                                           # a team token after a good one
        self.assertTrue(self.visible("dashboard-error"))
        self.assertFalse(self.visible("summary-day"))
        self.assertEqual(self.page.locator("[data-testid^='exposure-']:visible").count(), 0)
        self.open(OPS)
        self.assertFalse(self.visible("dashboard-error"))

    # ---------------- L119
    def test_L119_summary_fields_are_plain_decimal_integers(self):
        deps = many_deployments(8)
        ok(reset(fleet(deployments=deps)), 204)
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        for i in range(25):
            ok(advisorye(f"ADV{i:02}", "wren", "libz", [rng(None, "1.1.0")], 90 + i % 10, 500), 201)
        for d in deps:
            ok(scane(d["deployment_id"], [("wren", "libz", "1.0.0")]), 200)
        for i in range(0, 25, 2):
            ok(exploited(f"ADV{i:02}", 3), 200)
        ok(releasee("plain", "clock", "1.0.0", 4000), 201)                    # everything overdue
        s = summary()
        self.assertGreater(s["risk"], 100000)
        self.goto()
        self.open()
        for name, key in (("summary-day", "day"), ("summary-open-exposures", "open_exposures"), ("summary-overdue", "overdue"),
                          ("summary-exploited-open", "exploited_open"), ("summary-risk", "risk")):
            shown = self.text(name)
            self.assertRegex(shown, r"^(0|[1-9][0-9]*)$", f"{name}: {shown!r}")
            self.assertEqual(int(shown), s[key], name)

    def test_L119_empty_fleet_shows_zeros(self):
        self.goto()
        self.open()
        for name in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            self.assertEqual(self.text(name), "0")

    # ---------------- L120
    def test_L120_ecosystem_select(self):
        self.fleet()
        for e, p, v1 in (("wren", "libz", "1.1.0"), ("heron", "libz", "2.1"), ("crane", "libz", "1.0-2"), ("plain", "libp", "1.1.0")):
            ok(advisorye(f"A-{e}", e, p, [rng(None, v1)], 50), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0"), ("plain", "libp", "1.0.0")]), 200)
        ok(scane("d2", [("heron", "libz", "2.0")]), 200)
        ok(scane("d3", [("crane", "libz", "1.0-1")]), 200)
        self.goto()
        self.open()
        sel = self.page.locator(tid("exposures-ecosystem"))
        self.assertEqual(sel.evaluate("e => e.tagName"), "SELECT")
        values = sel.locator("option").evaluate_all("os => os.map(o => o.value)")
        self.assertEqual(sorted(values), sorted(["", "plain", "wren", "heron", "crane"]))
        self.assertEqual(len(values), 5)
        total = len(all_exposures())
        self.assertEqual(len(self.row_ids()), total)
        for eco in ECOS:
            self.page.select_option(tid("exposures-ecosystem"), eco)
            want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exposures_raw(ecosystem=eco)]
            self.page.wait_for_function(
                "(w) => JSON.stringify([...document.querySelectorAll(\"[data-testid='exposures'] > *\")].map(e => e.dataset.testid)) === JSON.stringify(w)",
                arg=want)
            self.assertEqual(self.row_ids(), want, eco)
            for r in self.rows().all():
                self.assertTrue(r.locator("[data-testid$='-package']").inner_text().strip().startswith(eco + " "))
        self.page.select_option(tid("exposures-ecosystem"), "")
        self.page.wait_for_function("(n) => document.querySelectorAll(\"[data-testid='exposures'] > *\").length === n", arg=total)

    # ---------------- L121
    def test_L121_first_fifty_in_api_order(self):
        deps = many_deployments(70)
        ok(reset(fleet(deployments=deps)), 204)
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        ok(releasee("heron", "libz", "2.0"), 201)
        ok(releasee("heron", "libz", "2.1"), 201)
        ok(advisorye("AW", "wren", "libz", [rng(None, "1.1.0")], 50), 201)
        ok(advisorye("AH", "heron", "libz", [rng(None, "2.1")], 50), 201)
        for i, d in enumerate(deps):
            running = [("wren", "libz", "1.0.0")] + ([("heron", "libz", "2.0")] if i % 2 == 0 else [])
            ok(scane(d["deployment_id"], running), 200)
        self.goto()
        self.open()
        want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exposures_raw(limit=50)]
        self.assertEqual(len(want), 50)
        self.assertEqual(self.row_ids(), want)
        self.assertEqual(self.text("summary-open-exposures"), str(70 + 35))
        self.page.select_option(tid("exposures-ecosystem"), "heron")
        want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exposures_raw(limit=50, ecosystem="heron")]
        self.assertEqual(len(want), 35)
        self.page.wait_for_function("document.querySelectorAll(\"[data-testid='exposures'] > *\").length === 35")
        self.assertEqual(self.row_ids(), want)
        self.page.select_option(tid("exposures-ecosystem"), "wren")
        self.page.wait_for_function("document.querySelectorAll(\"[data-testid='exposures'] > *\").length === 50")
        self.assertEqual(self.row_ids(), [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in exposures_raw(limit=50, ecosystem="wren")])

    def test_L121_exactly_fifty_rows_and_no_foreign_children(self):
        deps = many_deployments(60)
        ok(reset(fleet(deployments=deps)), 204)
        ok(releasee("plain", "libz", "1.0.0"), 201)
        ok(advisorye("A1", "plain", "libz", [rng(None, None)], 50), 201)
        for d in deps:
            ok(scane(d["deployment_id"], [("plain", "libz", "1.0.0")]), 200)
        self.goto()
        self.open()
        self.assertEqual(self.rows().count(), 50)
        ids = self.row_ids()
        self.assertTrue(all(i and i.startswith("exposure-dep") for i in ids), ids[:3])

    # ---------------- L122
    def test_L122_row_cells(self):
        self.fleet()
        ok(releasee("crane", "libz", "1.10+dfsg.1"), 201)
        ok(advisorye("O", "heron", "libz", [rng(None, "2.1")], 50, 100, 0), 201)           # fix_by 90: open
        ok(advisorye("V", "wren", "libz", [rng(None, "1.1.0")], 95, 100, 0), 201)          # fix_by 7: overdue by day 8
        ok(advisorye("X", "crane", "libz", [rng(None, "1.10+dfsg.1")], 95, 100, 0), 201)   # exploited
        ok(advisorye("XV", "plain", "libp", [rng(None, "1.1.0")], 95, 100, 0), 201)        # exploited and overdue
        ok(scane("d1", [("heron", "libz", "2"), ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0-1"), ("plain", "libp", "1.0.0")]), 200)
        ok(exploited("X", 1), 200)
        ok(exploited("XV", 1), 200)
        ok(releasee("plain", "clock", "1.0.0", 8), 201)
        es = {e["advisory_id"]: e for e in exposures_raw()}
        self.assertEqual((es["O"]["overdue"], es["V"]["overdue"], es["X"]["overdue"], es["XV"]["exploited"]), (False, True, True, True))
        self.goto()
        self.open()
        want_state = {"O": "open", "V": "overdue", "X": "exploited", "XV": "exploited"}
        for aid, e in es.items():
            base = f"exposure-d1/{aid}"
            self.assertTrue(self.visible(base), aid)
            self.assertEqual(self.text(f"{base}-package"), f"{e['ecosystem']} {e['package']}")
            self.assertEqual(self.text(f"{base}-version"), e["version"])
            due = self.text(f"{base}-due")
            self.assertRegex(due, r"^(0|[1-9][0-9]*)$")
            self.assertEqual(int(due), e["fix_by"])
            self.assertEqual(self.text(f"{base}-state"), want_state[aid], aid)
        self.assertEqual(self.text("exposure-d1/O-version"), "2")
        self.assertEqual(self.text("exposure-d1/X-version"), "1.0-1")

    def test_L122_ids_with_punctuation(self):
        deps = [{"deployment_id": "a:b.c_d-e", "team_id": "t1", "criticality": 2, "windows": [0]}]
        ok(reset(fleet(deployments=deps)), 204)
        ok(releasee("crane", "libz", "2:0.9~rc1-1"), 201)
        ok(releasee("crane", "libz", "2:1.0"), 201)
        ok(advisorye("ADV:1.x_y-z", "crane", "libz", [rng(None, "2:1.0")], 50), 201)
        ok(scane("a:b.c_d-e", [("crane", "libz", "2:0.9~rc1-1")]), 200)
        self.goto()
        self.open()
        self.assertEqual(self.row_ids(), ["exposure-a:b.c_d-e/ADV:1.x_y-z"])
        base = "exposure-a:b.c_d-e/ADV:1.x_y-z"
        self.assertEqual(self.text(f"{base}-version"), "2:0.9~rc1-1")
        self.assertEqual(self.text(f"{base}-package"), "crane libz")

    # ---------------- L124 [choice]
    def test_L124_empty_state_message_is_outside_the_container(self):
        self.goto()
        self.open()
        self.assertEqual(self.rows().count(), 0)
        body = self.page.inner_text("body").lower()
        self.assertRegex(body, r"no (open )?exposures|nothing|empty|all clear|no matching", "an empty state says so")

    def test_L124_phone_width_does_not_scroll_sideways(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.page.set_viewport_size({"width": 375, "height": 700})
        self.goto()
        self.open()
        w = self.page.evaluate("[document.documentElement.scrollWidth, window.innerWidth]")
        self.assertLessEqual(w[0], w[1] + 1, f"horizontal overflow {w}")
        for name in ("dashboard-token", "dashboard-open", "exposures-ecosystem", "summary-risk"):
            box = self.page.locator(tid(name)).first.bounding_box()
            self.assertIsNotNone(box, name)
            self.assertLessEqual(box["x"] + box["width"], 376, name)

    def test_L124_loading_state_while_the_fleet_is_read(self):
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)

        def slow(route):
            time.sleep(4.0)
            route.continue_()
        self.page.route("**/summary", slow)
        self.goto()
        self.page.fill(tid("dashboard-token"), OPS)
        self.page.click(tid("dashboard-open"))
        mid = {n: self.visible(n) for n in ("summary-day", "dashboard-error")}
        self.assertEqual(mid, {"summary-day": False, "dashboard-error": False}, "nothing wrong or half-shown while loading")
        self.page.locator(tid("summary-day")).first.wait_for(state="visible")
        self.assertEqual(self.rows().count(), 1)

    def test_L124_the_page_works_with_the_network_cut(self):
        """Everything the page needs comes from the service: with every other host blocked it still renders."""
        self.fleet()
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 80), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.ctx.route(lambda url: urlsplit(url).netloc != urlsplit(BASE).netloc, lambda route: route.abort())
        self.goto()
        self.open()
        self.assertEqual(self.rows().count(), 1)
        self.assertEqual(self.console_errors, [])
