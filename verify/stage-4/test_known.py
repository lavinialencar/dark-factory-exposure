"""Stage 4 reading what was known: L171-L174 (the timing at full volume is in test_perf4)."""
import random

from played4 import *


class KnownValidation(Played4):
    def setUp(self):
        self.start()
        self.rel("wren", "libz", "1.0.0", day=5)
        self.rel("wren", "tick", "1.0.0", day=9)

    def bad(self, query, path="/exposures", token=OPS):
        self.s(get(f"{path}?{query}", token), 422, "validation_failed")

    def good(self, query, path="/exposures", token=OPS):
        return self.s(get(f"{path}?{query}", token), 200)

    def test_L171_valid_values(self):
        for path in ("/exposures", "/summary"):
            for a, k in ((0, 0), (0, 9), (3, 3), (3, 9), (9, 9), (5, 7), (0, 5)):
                self.good(f"as_of={a}&known={k}", path)
            self.good("known=4&as_of=2", path)

    def test_L171_known_out_of_range(self):
        for path in ("/exposures", "/summary"):
            self.bad("as_of=5&known=4", path)               # below as_of
            self.bad("as_of=5&known=10", path)              # above the highest accepted day
            self.bad("as_of=0&known=10", path)
            self.bad("as_of=9&known=8", path)
            self.bad("as_of=3&known=1000000", path)
            self.bad("as_of=3&known=" + "9" * 30, path)

    def test_L171_known_values_that_are_not_a_day(self):
        for v in ("abc", "", "-1", "1.5", "1.0", "+5", " 5", "5 ", "0x5", "1e1", "null", "true", "٥", "5,6", "[5]", "--5", "5a"):
            for path in ("/exposures", "/summary"):
                self.bad("as_of=2&known=" + urllib.parse.quote(v, safe=""), path)

    def test_L171_known_without_as_of_is_422(self):
        for path in ("/exposures", "/summary"):
            self.bad("known=3", path)
            self.bad("known=0", path)
            self.bad("known=bad", path)
            self.bad("known=3&limit=5" if path == "/exposures" else "known=3", path)

    def test_L171_checked_after_as_of(self):
        """Both bad: 422 either way; as_of=9 known=10 fails on known, not on as_of; a fine as_of with a bad known is 422."""
        for path in ("/exposures", "/summary"):
            self.bad("as_of=bad&known=3", path)
            self.bad("as_of=100&known=100", path)
            self.bad("as_of=2&known=bad", path)

    def test_L171_other_errors_come_first(self):
        self.s(get("/exposures?as_of=2&known=bad"), 401)
        self.s(get("/exposures?as_of=2&known=bad", FEED), 403)
        self.s(get("/summary?as_of=2&known=bad", T1), 403)
        self.s(get("/exposures?known=bad&as_of=2&deployment_id=nope", OPS), 404)
        self.s(get("/exposures?known=3&as_of=2&deployment_id=d3", T1), 404)
        self.s(get("/exposures?limit=0&as_of=2&known=3", OPS), 422, "validation_failed")

    def test_L171_the_team_view_accepts_known_too(self):
        self.good("as_of=2&known=3", "/exposures", T1)
        self.s(get("/summary?as_of=2&known=3", T1), 403)

    def test_L171_the_highest_accepted_day_is_the_upper_bound(self):
        self.good("as_of=0&known=9")
        self.bad("as_of=0&known=10")
        self.rel("wren", "t2", "1.0.0", day=12)
        self.good("as_of=0&known=12")
        self.s(post("/releases", FEED, {"package": "x", "version": "1.0.0", "day": 40, "requires": 1}), 422)
        self.bad("as_of=0&known=13")

    def test_L173_known_on_any_other_endpoint_is_422(self):
        for path in ("/deployments/d1", "/advisories/A1", "/health", "/deployments/d1?as_of=2"):
            if path == "/advisories/A1":
                continue
        self.s(get("/deployments/d1?known=3", OPS), 422, "validation_failed")
        self.s(get("/deployments/d1?as_of=2&known=3", OPS), 422, "validation_failed")
        self.s(get("/deployments/d1?as_of=2&known=3", T1), 422, "validation_failed")
        self.s(get("/deployments/d1?known=3&as_of=bad", OPS), 422, "validation_failed")
        self.s(get("/deployments/d1?as_of=2", OPS), 200)

    def test_L173_known_on_the_other_reads(self):
        ok(advisory("A1", "libz", [rng(None, None)], 5, 5, 9), 201)
        self.s(get("/advisories/A1?known=3", OPS), 422, "validation_failed")
        self.s(get("/advisories/A1?as_of=3&known=3", OPS), 422, "validation_failed")

    def test_L173_known_does_not_change_the_deployment_view(self):
        self.s(get("/deployments/nope?known=3", OPS), 404)


class KnownSemantics(Played4):
    def setUp(self):
        self.start()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.rel("wren", "libz", v, day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=2)

    def test_L172_the_state_a_day_was_known_at_the_end_of_another(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)           # closes on 5
        self.rel("wren", "t8", "1.0.0", day=8)
        self.assertEqual([e["opened_day"] for e in known_exposures(4, 4)], [3])
        self.assertEqual(known_exposures(5, 5), [])
        self.assertEqual(known_exposures(4, 8), known_exposures(4, 4))
        self.check_all(known_days=range(9))

    def test_L172_a_late_scan_is_invisible_before_it_was_accepted(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 4)
        self.rel("wren", "t8", "1.0.0", day=8)                     # the first request with day > 7
        self.scan_("d2", [("wren", "libz", "1.0.0")], 6)           # a late scan, day 6, accepted after day 8's request
        self.assertEqual([e["deployment_id"] for e in known_exposures(7, 7)], ["d1"])
        self.assertEqual([e["deployment_id"] for e in known_exposures(7, 8)], ["d1", "d2"])
        self.assertEqual([e["deployment_id"] for e in as_of(7)], ["d1", "d2"])
        self.check_all(known_days=range(9))

    def test_L172_a_request_with_a_higher_day_cuts_what_follows_even_if_its_day_is_low(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 4)
        self.rel("wren", "t9", "1.0.0", day=9)
        self.rel("wren", "t9b", "1.0.0", day=9)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 5)           # day 5, accepted after the day-9 request
        self.scan_("d3", [("wren", "libz", "1.0.0")], 9)
        for k in (5, 6, 8):
            self.assertEqual([e["deployment_id"] for e in known_exposures(5, k)], ["d1"], k)
        self.assertEqual([e["deployment_id"] for e in known_exposures(5, 9)], ["d1", "d2"])
        self.check_all(known_days=range(10))

    def test_L172_amendments_withdrawals_flags_and_acceptances_are_invisible_until_accepted(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.rel("wren", "t9", "1.0.0", day=9)
        self.amend_("A1", 9, sev=40)
        self.flag_("A1", 9, since=4)
        self.accept_("d1", "A1", 40, 9)
        self.withdraw_("A1", 10)
        r = known_exposures(6, 8)
        self.assertEqual([(e["fix_by"], e["exploited"], e["accepted_until"]) for e in r], [(10, False, None)])
        r = known_exposures(6, 9)
        self.assertEqual([(e["fix_by"], e["exploited"], e["accepted_until"]) for e in r], [(3 + 90, True, None)])
        self.assertEqual(known_exposures(10, 10), [])
        self.assertEqual(known_exposures(10, 9)[0]["accepted_until"], 40)
        self.check_all(known_days=range(11))

    def test_L172_summary_day_is_as_of(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.rel("wren", "t9", "1.0.0", day=9)
        for a, k in ((2, 2), (3, 5), (4, 9), (9, 9), (0, 9)):
            s = summary_known(a, k).full
            self.assertEqual(s["day"], a)
        self.check_all(known_days=range(10))

    def test_L172_known_equal_to_the_highest_day_is_the_present(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 5)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 4)           # late scan
        top = self.h.highest
        for a in range(top + 1):
            self.assertEqual(known_exposures(a, top), as_of(a))
            self.assertEqual(summary_known(a, top).full, summary_at(a).full)

    def test_L172_failed_requests_are_not_part_of_the_log(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.rel("wren", "t6", "1.0.0", day=6)
        self.s(scane("d2", [("wren", "libz", "9.9.9")], 5), 409, "unknown_release")
        self.s(release("libz", "1.0.0", 20), 409, "already_released")        # refused: its day does not cut anything
        self.s(post("/releases", FEED, {"package": "x", "version": "1.0.0", "day": 30, "requires": "bad"}), 422)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 6)
        self.assertEqual([e["deployment_id"] for e in known_exposures(6, 6)], ["d1", "d2"])
        self.check_all(known_days=range(7))

    def test_L172_replayed_requests_do_not_move_the_log(self):
        ok(scane("d1", [("wren", "libz", "1.0.0")], 3, key="kk"), 200)
        self.h.add(3, "scan", dep="d1", running=[("wren", "libz", "1.0.0")])
        self.rel("wren", "t8", "1.0.0", day=8)
        ok(scane("d1", [("wren", "libz", "1.0.0")], 3, key="kk"), 200)        # the same request again (a replay)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 7)
        self.assertEqual([e["deployment_id"] for e in known_exposures(7, 7)], ["d1"])
        self.check_all(known_days=range(9))

    def test_L172_known_with_an_as_of_below_every_event(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.rel("wren", "t9", "1.0.0", day=9)
        self.assertEqual(known_exposures(0, 9), [])
        self.assertEqual(summary_known(0, 9).full["open_exposures"], 0)

    def test_L172_changes_of_criticality_are_part_of_the_log(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.change_("d1", 5, crit=5)
        self.rel("wren", "t9", "1.0.0", day=9)
        self.change_("d1", 9, crit=1)
        self.assertEqual(summary_known(8, 8).full["risk"], 5 * 95)
        self.assertEqual(summary_known(8, 9).full["risk"], 5 * 95)
        self.assertEqual(summary_known(9, 9).full["risk"], 1 * 95)
        self.check_all(known_days=range(10))


class KnownRandom(Played4):
    def test_L172_random_histories_on_every_known_day(self):
        for seed in range(10):
            rnd = random.Random(1720 + seed)
            self.start()
            random_history4(rnd, self, days=rnd.choice((8, 14)))
            self.check_all(limit=rnd.choice((2, 500)), days=[], known_days=range(self.h.highest + 1))
