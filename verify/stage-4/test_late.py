"""Stage 4 late scans: L168-L170, and the moment model: L165-L167."""
import random

from played4 import *


class Late(Played4):
    def setUp(self):
        self.start()
        self.rel("wren", "libz", "1.0.0", day=0)
        self.rel("wren", "libz", "1.1.0", day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=2)

    def top(self, n):
        """Raise the highest accepted day to n."""
        self.rel("wren", f"tick{n}", "1.0.0", day=n)

    def test_L168_a_scan_may_be_14_days_late_not_15(self):
        self.top(30)
        self.s(scane("d1", [("wren", "libz", "1.0.0")], 15), 409, "stale_time")
        self.s(scane("d1", [("wren", "libz", "1.0.0")], 0), 409, "stale_time")
        self.s(scane("d1", [("wren", "libz", "1.0.0")], 14), 409, "stale_time")
        self.s(scane("d1", [("wren", "libz", "1.0.0")], 16), 200)
        self.s(scane("d2", [("wren", "libz", "1.0.0")], 29), 200)
        self.s(scane("d3", [("wren", "libz", "1.0.0")], 30), 200)

    def test_L168_the_14_follows_the_highest_day_not_the_last_scan(self):
        self.top(40)
        self.s(scane("d1", [], 26), 200)
        self.s(scane("d1", [], 25), 409, "stale_time")
        self.top(41)
        self.s(scane("d1", [], 26), 409, "stale_time")
        self.s(scane("d1", [], 27), 200)
        self.top(60)
        self.s(scane("d2", [], 46), 200)
        self.s(scane("d2", [], 45), 409, "stale_time")

    def test_L168_every_other_request_keeps_its_day_rule(self):
        self.top(10)
        self.s(release("libz", "1.2.0", 9), 409, "stale_time")
        self.s(advisory("A9", "libz", [rng(None, None)], 5, 5, 9), 409, "stale_time")
        self.s(amend("A1", 9, severity=5), 409, "stale_time")
        self.s(withdraw("A1", 9), 409, "stale_time")
        self.s(flag("A1", 9), 409, "stale_time")
        self.s(accept("d1", "A1", 20, 9), 409, "stale_time")
        self.s(change("d1", 9, criticality=2), 409, "stale_time")
        self.s(plan(9, 5), 409, "stale_time")
        self.s(yank("wren", "libz", "1.0.0", 9), 409, "stale_time")
        self.s(freeze("d1", 20, 21, 9), 409, "stale_time")
        self.s(post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 9}), 409, "stale_time")
        self.s(release("libz", "1.2.0", 10), 201)

    def test_L168_a_late_scan_neither_lowers_nor_raises_the_highest_day(self):
        self.top(20)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 8)
        self.s(get("/summary?as_of=20", OPS), 200)
        self.s(get("/summary?as_of=21", OPS), 422, "validation_failed")
        self.scan_("d2", [("wren", "libz", "1.0.0")], 20)
        self.s(get("/summary?as_of=21", OPS), 422, "validation_failed")
        self.s(scane("d3", [], 5), 409, "stale_time")
        self.s(scane("d3", [], 5, key="k-x"), 409, "stale_time")
        self.s(scane("d3", [], 6), 200)                         # exactly 14 below the highest day: allowed
        self.s(get("/summary?as_of=21", OPS), 422, "validation_failed")

    def test_L168_the_new_14_day_window_validation_order(self):
        self.top(30)
        self.s(post("/deployments/d1/scans", SCAN, {"day": 1, "packages": "x"}), 422, "validation_failed")    # body before stale_time
        self.s(scane("nope", [], 1), 404, "not_found")                                                     # path before stale_time
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 1), 409, "stale_time")                              # stale_time before unknown_release
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 20), 409, "unknown_release")
        self.s(scane("d1", [], 20, token=OPS), 403)

    def test_L169_a_late_scan_changes_what_runs_only_until_the_later_scan(self):
        self.scan_("d1", [("wren", "libz", "1.1.0")], 10)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 7)              # accepted late
        d = deployment("d1").full["deployment"]
        self.assertEqual(d["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}])
        self.assertEqual(d["last_scan_day"], 10)
        self.assertEqual(all_exposures(), [])
        self.assertEqual([(e["opened_day"], e["version"]) for e in as_of(8)], [(7, "1.0.0")])
        self.assertEqual([(e["opened_day"], e["version"]) for e in as_of(9)], [(7, "1.0.0")])
        self.assertEqual(as_of(10), [])
        self.assertEqual(as_of(6), [])
        self.check_all()

    def test_L169_the_deployment_runs_the_last_scan_by_moment_not_by_arrival(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 12)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        d = deployment("d1").full["deployment"]
        self.assertEqual(d["packages"], [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(d["last_scan_day"], 12)
        self.assertEqual([(e["opened_day"], e["version"]) for e in all_exposures()], [(12, "1.0.0")])
        self.assertEqual(as_of(11), [])
        self.check_all()

    def test_L169_scans_of_one_day_are_ordered_by_acceptance(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 5)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        self.assertEqual(all_exposures(), [])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 5)
        self.assertEqual([e["opened_day"] for e in all_exposures()], [5])
        self.scan_("d1", [("wren", "libz", "1.1.0")], 3)
        self.assertEqual([e["opened_day"] for e in all_exposures()], [5])
        self.check_all()

    def test_L169_last_scan_day_is_the_highest_scan_day(self):
        self.assertIsNone(deployment("d1").full["deployment"]["last_scan_day"])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 9)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 4)
        self.assertEqual(deployment("d1").full["deployment"]["last_scan_day"], 9)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 9)
        self.assertEqual(deployment("d1").full["deployment"]["last_scan_day"], 9)
        self.assertEqual(deployment_at("d1", 8).full["deployment"]["last_scan_day"], 4)
        self.assertEqual(deployment_at("d1", 3).full["deployment"]["last_scan_day"], None)
        self.check_all()

    def test_L169_exposures_may_open_and_close_on_past_days(self):
        self.scan_("d1", [("wren", "libz", "1.1.0")], 3)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 12)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 6)               # 6..11 inside, then 12 outside again
        self.scan_("d1", [("wren", "libz", "1.1.0")], 8)               # closed on 8
        self.assertEqual({d: [e["opened_day"] for e in as_of(d)] for d in range(3, 13)},
                         {3: [], 4: [], 5: [], 6: [6], 7: [6], 8: [], 9: [], 10: [], 11: [], 12: []})
        self.check_all()

    def test_L169_a_late_scan_before_the_advisory_exists_opens_it_at_publication(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 10)               # A1 was published on 2: opened at 10
        self.adv("A2", "wren", "libz", [rng(None, "1.1.0")], 50, day=12)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 11)
        self.assertEqual(sorted((e["advisory_id"], e["opened_day"]) for e in all_exposures()), [("A1", 10), ("A2", 12)])
        self.scan_("d2", [("wren", "libz", "1.0.0")], 1)
        self.check_all()

    def test_L169_other_deployments_are_not_touched(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 10)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 12)
        before = full_exposures(OPS, deployment_id="d2")
        self.scan_("d1", [("wren", "libz", "1.1.0")], 8)
        self.assertEqual(full_exposures(OPS, deployment_id="d2"), before)

    def test_L170_a_late_scan_of_a_version_not_yet_released_that_day_is_unknown_release(self):
        self.top(10)
        self.rel("wren", "libz", "2.0.0", day=10)
        self.s(scane("d1", [("wren", "libz", "2.0.0")], 9), 409, "unknown_release")
        self.s(scane("d1", [("wren", "libz", "2.0.0")], 10), 200)
        self.s(scane("d1", [("wren", "libz", "2.0.0")], 10, key="k-y"), 200)
        self.s(scane("d1", [("wren", "libz", "1.1.0"), ("wren", "libz", "2.0.0")], 9), 422)

    def test_L170_the_same_version_spelled_differently_uses_the_equal_releases_day(self):
        self.rel("crane", "q", "1.0", day=3)
        self.rel("crane", "q", "2.0", day=10)
        self.top(12)
        self.s(scane("d1", [("crane", "q", "2.0")], 9), 409, "unknown_release")
        self.s(scane("d1", [("crane", "q", "1.0")], 4), 200)
        self.s(scane("d1", [("crane", "q", "1.0")], 2), 409, "unknown_release")

    def test_L170_a_rejected_late_scan_changes_nothing(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 5)
        self.top(8)
        before = (full_exposures(), deployment("d1").full, summary())
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 6), 409, "unknown_release")
        self.assertEqual((full_exposures(), deployment("d1").full, summary()), before)
        self.s(get("/summary?as_of=9", OPS), 422, "validation_failed")

    def test_L170_L168_unknown_release_and_stale_time_order(self):
        self.top(40)
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 5), 409, "stale_time")
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 30), 409, "unknown_release")

    def test_L168_a_late_scan_is_idempotent(self):
        self.top(20)
        body = [("wren", "libz", "1.0.0")]
        r1 = ok(scane("d1", body, 8, key="late-1"), 200)
        r2 = ok(scane("d1", body, 8, key="late-1"), 200)
        self.assertEqual(r1.full, r2.full)
        self.s(scane("d1", [], 8, key="late-1"), 409, "idempotency_key_reuse")


class Moments(Played4):
    def setUp(self):
        self.start()

    def base(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.rel("wren", "libz", v, day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.2.0")], 50, day=1)

    def test_L166_holding_again_later_is_a_new_exposure(self):
        self.base()
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.amend_("A1", 6, ranges=[rng("1.1.0", None)])         # 1.0.0 outside now: closed
        self.amend_("A1", 6, ranges=[rng(None, "1.2.0")])         # inside again, the same day: a new exposure
        self.assertEqual([e["opened_day"] for e in all_exposures()], [6])
        self.assertEqual([e["opened_day"] for e in as_of(5)], [3])
        self.assertEqual([e["opened_day"] for e in as_of(6)], [6])
        self.check_all()

    def test_L166_an_exposure_that_starts_and_stops_on_one_day_is_not_seen_at_the_end_of_it(self):
        self.base()
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.scan_("d1", [("wren", "libz", "1.2.0")], 3)
        self.assertEqual(all_exposures(), [])
        self.assertEqual(as_of(3), [])
        self.assertEqual(summary_at(3).full["open_exposures"], 0)
        self.check_all()

    def test_L166_a_version_change_inside_the_range_keeps_the_exposure(self):
        self.base()
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 7)
        self.assertEqual([(e["opened_day"], e["version"]) for e in all_exposures()], [(3, "1.1.0")])
        self.assertEqual([(e["opened_day"], e["version"]) for e in as_of(5)], [(3, "1.0.0")])
        self.check_all()

    def test_L165_an_advisory_covers_nothing_before_its_publication(self):
        self.rel("wren", "libz", "1.0.0", day=0)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.adv("A1", "wren", "libz", [rng(None, None)], 50, day=5)
        self.assertEqual([e["opened_day"] for e in as_of(5)], [5])
        self.assertEqual(as_of(4), [])
        self.check_all()

    def test_L165_the_last_amendment_up_to_a_moment_wins(self):
        self.base()
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.amend_("A1", 5, sev=95)
        self.amend_("A1", 5, sev=10)
        self.amend_("A1", 7, sev=75)
        self.assertEqual([e["fix_by"] for e in as_of(4)], [3 + 90])
        self.assertEqual([e["fix_by"] for e in as_of(5)], [3 + 180])
        self.assertEqual([e["fix_by"] for e in as_of(6)], [3 + 180])
        self.assertEqual([e["fix_by"] for e in as_of(7)], [3 + 30])
        self.check_all()

    def test_L167_reading_the_past_shows_each_day_as_known_now(self):
        """A late scan rewrites version, via, opened_day, fix_by, exploited, overdue for the days it covers."""
        self.rel("wren", "app", "1.0.0", [("libz", None, None)], day=0)
        self.rel("wren", "libz", "1.0.0", day=0)
        self.rel("wren", "libz", "1.1.0", day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 95, day=2)
        self.scan_("d1", [("wren", "app", "1.0.0"), ("wren", "libz", "1.1.0")], 9)
        self.flag_("A1", 9)
        self.scan_("d1", [("wren", "app", "1.0.0"), ("wren", "libz", "1.0.0")], 4)           # late: libz 1.0.0 from day 4 to day 9
        rows = {d: as_of(d) for d in range(10)}
        self.assertEqual(rows[3], [])
        self.assertEqual([(e["opened_day"], e["fix_by"], e["via"], e["version"], e["exploited"], e["overdue"]) for e in rows[8]],
                         [(4, 11, ["app"], "1.0.0", False, False)])
        self.assertEqual(rows[9], [])
        self.check_all()

    def test_L165_requests_are_ordered_by_day_then_acceptance(self):
        """A flag at day 6 accepted before an amendment at day 6: exploited and the new severity both show on day 6."""
        self.base()
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.flag_("A1", 6)
        self.amend_("A1", 6, sev=95)
        self.check_all()

    def test_L165_an_amendment_between_two_scans_of_a_late_scan(self):
        self.base()
        self.scan_("d1", [("wren", "libz", "1.2.0")], 3)
        self.amend_("A1", 8, ranges=[rng(None, "1.2.0")])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 6)            # late: 1.0.0 from day 6 until 3's replacement... (3 < 6)
        self.scan_("d1", [("wren", "libz", "1.2.0")], 10)
        self.check_all()


class Random(Played4):
    def test_L165_L166_L167_random_histories_on_every_day(self):
        for seed in range(12):
            rnd = random.Random(1650 + seed)
            self.start()
            random_history4(rnd, self)
            self.check_all(limit=rnd.choice((1, 3, 500)), known_days=range(0, self.h.highest + 1, 2))

    def test_L165_L169_random_histories_with_many_late_scans(self):
        for seed in range(6):
            rnd = random.Random(1690 + seed)
            self.start()
            random_history4(rnd, self, days=10, steps=70)
            self.check_all(known_days=[0, self.h.highest // 2, self.h.highest])
