"""Stage 4 amendments, withdrawals, the advisory record, `since` on exploit flags, and rule 5 (fix_by follows the severity on the
day read): L154-L164."""
from played4 import *


def bad_ranges():
    return [[], [rng("1.0.0", "1.0.0")], [rng("2.0.0", "1.0.0")], [rng(None, "x")], [rng("1.0.0")], [{"introduced": "1.0.0"}],
            [rng(None, None)] * 11, "x", None, {"introduced": None, "fixed": None}, [None], [rng(1, 2)], [{**rng(None, None), "x": 1}]]


class Amend(Played4):
    def setUp(self):
        self.start()
        self.rel("wren", "libz", "1.0.0", day=0)
        self.rel("wren", "libz", "1.1.0", day=0)
        self.rel("wren", "libz", "1.2.0", day=0)
        self.rel("wren", "libz", "1.3.0", day=0)
        self.adv("A1", "wren", "libz", [rng("1.0.0", "1.2.0")], sev=75, day=1)

    def test_L154_the_response_is_the_advisory_record(self):
        r = ok(amend("A1", 2, severity=95), 200)
        a = r.full["advisory"]
        self.assertEqual({k: a[k] for k in ("advisory_id", "package", "ranges", "severity")},
                         {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")], "severity": 95})
        self.assertEqual((a["amended_day"], a["withdrawn_day"]), (2, None))
        self.assertEqual(advisory_get("A1").full, r.full)

    def test_L154_either_field_alone_or_both(self):
        ok(amend("A1", 2, severity=10), 200)
        ok(amend("A1", 3, ranges=[rng(None, "1.1.0")]), 200)
        ok(amend("A1", 4, ranges=[rng("1.1.0", None)], severity=99), 200)
        a = advisory_get("A1").full["advisory"]
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), ([rng("1.1.0", None)], 99, 4))

    def test_L154_neither_field_or_other_fields_is_422(self):
        for body in ({"day": 2}, {"day": 2, "likelihood": 5, "severity": 5}, {"day": 2, "package": "libz", "severity": 5},
                     {"day": 2, "ecosystem": "wren", "severity": 5}, {"day": 2, "advisory_id": "A1", "severity": 5},
                     {"day": 2, "severity": 5, "x": 1}, {"day": 2, "ranges": None}, {"day": 2, "severity": None},
                     {"day": 2, "severity": None, "ranges": [rng(None, None)]}, {"severity": 5}, {"day": "2", "severity": 5},
                     {"day": -1, "severity": 5}, {"day": True, "severity": 5}, {"day": 2.5, "severity": 5}):
            self.s(post("/advisories/A1/amendments", FEED, body), 422, "validation_failed")
        for sev in (-1, 101, 5.5, "5", True, [], {}):
            self.s(amend("A1", 2, severity=sev), 422, "validation_failed")
        for rs in bad_ranges():
            self.s(post("/advisories/A1/amendments", FEED, {"day": 2, "ranges": rs}), 422, "validation_failed")
        for body in ([], "x", 1, None):
            self.s(post("/advisories/A1/amendments", FEED, body), 422, "validation_failed")
        self.s(post("/advisories/A1/amendments", FEED, None, raw=b"{"), 422, "validation_failed")
        self.assertEqual(advisory_get("A1").full["advisory"]["amended_day"], None)

    def test_L154_ranges_are_validated_in_the_advisorys_ecosystem(self):
        self.rel("crane", "q", "1.0", day=1)
        self.rel("crane", "q", "2.0", day=1)
        self.adv("AC", "crane", "q", [rng(None, None)], 10, day=1)
        self.s(amend("AC", 2, ranges=[rng("1.0", "2.0")]), 200)
        self.s(amend("AC", 2, ranges=[rng("2.0", "1.0")]), 422, "validation_failed")      # introduced must be older
        self.s(amend("AC", 2, ranges=[rng("1.0.0", "2.0.0")]), 422, "validation_failed")  # not crane versions? 1.0.0 is a crane version
        self.s(amend("A1", 2, ranges=[rng("1.0", "2.0")]), 422, "validation_failed")      # not a valid wren version
        self.s(amend("A1", 2, ranges=[rng("1.0.0-a", "1.0.0-b")]), 200)
        self.s(amend("A1", 2, ranges=[rng("1.0.0", "1.0.0+x")]), 422, "validation_failed")  # equal versions

    def test_L154_range_count_one_to_ten(self):
        ten = [rng(f"1.{i}.0", f"1.{i}.5") for i in range(10)]
        self.s(amend("A1", 2, ranges=ten), 200)
        self.s(amend("A1", 3, ranges=ten + [rng("2.0.0", None)]), 422, "validation_failed")
        self.assertEqual(advisory_get("A1").full["advisory"]["ranges"], ten)

    def test_L154_unknown_id_is_404_and_auth_comes_first(self):
        self.s(amend("nope", 2, severity=5), 404, "not_found")
        self.s(amend("nope", 2, severity=5, token=SCAN), 403)
        self.s(amend("A1", 2, severity=5, token=OPS), 403)
        self.s(amend("A1", 2, severity=5, token=T1), 403)
        self.s(amend("A1", 2, severity=5, token="bad"), 401)
        self.s(post("/advisories/A1/amendments", None, {"day": 2, "severity": 5}), 401)
        self.s(amend("A1", 2, severity=5, token=SCAN), 403)
        self.s(amend("A1", 2), 422, "validation_failed")
        self.s(amend("nope", 2), 404, "not_found")          # the path comes before the body
        self.s(amend("A1", 0, severity=5), 409, "stale_time")
        self.s(amend("nope", 0, severity=5), 404, "not_found")      # the path comes before stale_time

    def test_L154_an_unchanged_value_is_still_an_amendment(self):
        r = ok(amend("A1", 3, severity=75, ranges=[rng("1.0.0", "1.2.0")]), 200)
        self.assertEqual(r.full["advisory"]["amended_day"], 3)

    def test_L155_a_field_not_carried_keeps_its_value_and_the_last_amendment_wins(self):
        self.amend_("A1", 2, sev=95)
        self.amend_("A1", 3, ranges=[rng(None, "1.1.0")])
        a = advisory_get("A1").full["advisory"]
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), ([rng(None, "1.1.0")], 95, 3))
        self.amend_("A1", 3, sev=20)
        self.amend_("A1", 5, sev=80, ranges=[rng("1.0.0", "1.3.0")])
        a = advisory_get("A1").full["advisory"]
        self.assertEqual((a["ranges"], a["severity"], a["amended_day"]), ([rng("1.0.0", "1.3.0")], 80, 5))
        self.scan_("d1", [("wren", "libz", "1.2.0")], 6)
        self.check_all()

    def test_L158_the_record_always_carries_amended_day_and_withdrawn_day(self):
        r = advisory_get("A1").full["advisory"]
        self.assertEqual((r["amended_day"], r["withdrawn_day"]), (None, None))
        self.assertIn("amended_day", r)
        self.assertIn("withdrawn_day", r)
        r2 = ok(advisory("A2", "libz", [rng(None, None)], 5, 5, 1), 201).full["advisory"]
        self.assertEqual((r2["amended_day"], r2["withdrawn_day"]), (None, None))
        self.assertIn("amended_day", r2)
        self.assertIn("withdrawn_day", r2)
        w = ok(withdraw("A2", 3), 200).full["advisory"]
        self.assertEqual((w["amended_day"], w["withdrawn_day"]), (None, 3))
        f = ok(flag("A1", 2), 200).full["advisory"]
        self.assertEqual((f["amended_day"], f["withdrawn_day"], f["exploited_day"]), (None, None, 2))
        for a in (r, r2, w, f):
            self.assertEqual(sorted(a), sorted(set(a)))

    def test_L158_flag_and_amend_responses_show_current_values(self):
        self.amend_("A1", 2, sev=11)
        f = ok(flag("A1", 3), 200).full["advisory"]
        self.assertEqual((f["severity"], f["amended_day"], f["exploited_day"]), (11, 2, 3))

    def test_L159_amendments_and_withdrawals_are_keyed_requests(self):
        r1 = ok(amend("A1", 2, severity=11, key="k-am-1"), 200)
        r2 = ok(amend("A1", 2, severity=11, key="k-am-1"), 200)
        self.assertEqual(r1.full, r2.full)
        self.s(amend("A1", 2, severity=12, key="k-am-1"), 409, "idempotency_key_reuse")
        self.s(post("/advisories/A1/amendments", FEED, {"day": 2, "severity": 12}, key=NOKEY), 400)
        w1 = ok(withdraw("A1", 3, key="k-wd-1"), 200)
        self.assertEqual(ok(withdraw("A1", 3, key="k-wd-1"), 200).full, w1.full)
        self.s(withdraw("A1", 3, key="k-wd-2"), 409, "withdrawn")
        self.assertEqual(ok(withdraw("A1", 3, key="k-wd-1"), 200).full, w1.full)             # the replay is stored, not recomputed
        self.assertEqual(ok(amend("A1", 2, severity=11, key="k-am-1"), 200).full, r1.full)

    def test_L159_amendments_follow_the_day_rules(self):
        self.amend_("A1", 5, sev=20)
        self.s(amend("A1", 4, severity=30), 409, "stale_time")
        self.s(withdraw("A1", 4), 409, "stale_time")
        self.s(amend("A1", 5, severity=30), 200)
        self.s(amend("A1", 9, severity=30), 200)
        self.s(get("/summary?as_of=9", OPS), 200)
        self.s(get("/summary?as_of=10", OPS), 422, "validation_failed")
        self.s(amend("A1", 3, severity=1), 409, "stale_time")          # a lower day does not become acceptable

    def test_L156_withdrawal_validation(self):
        for body in ({}, {"day": 2, "x": 1}, {"day": 2, "severity": 5}, {"day": 2, "ranges": []}, {"day": "2"}, {"day": -1},
                     {"day": 2.0}, {"day": True}, {"day": None}):
            self.s(post("/advisories/A1/withdrawal", FEED, body), 422, "validation_failed")
        self.s(withdraw("nope", 2), 404, "not_found")
        self.s(withdraw("A1", 2, token=OPS), 403)
        self.s(withdraw("A1", 2, token=SCAN), 403)
        self.s(withdraw("A1", 2, token="bad"), 401)
        self.s(withdraw("A1", 0), 409, "stale_time")
        r = ok(withdraw("A1", 2), 200).full["advisory"]
        self.assertEqual((r["withdrawn_day"], r["amended_day"], r["advisory_id"]), (2, None, "A1"))

    def test_L156_from_its_moment_the_advisory_exposes_nothing(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)
        self.scan_("d2", [("wren", "libz", "1.1.0")], 2)
        self.scan_("d3", [("wren", "libz", "1.3.0")], 2)
        self.assertEqual(len(all_exposures()), 2)
        self.withdraw_("A1", 4)
        self.assertEqual(all_exposures(), [])
        self.assertEqual(summary()["open_exposures"], 0)
        self.assertEqual([e["advisory_id"] for e in as_of(3)], ["A1", "A1"])
        self.assertEqual(as_of(4), [])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 5)       # still nothing after another scan
        self.assertEqual(all_exposures(), [])
        self.check_all()

    def test_L157_a_withdrawn_advisory_takes_no_amendment_withdrawal_or_flag(self):
        self.withdraw_("A1", 3)
        self.s(amend("A1", 4, severity=5), 409, "withdrawn")
        self.s(withdraw("A1", 4), 409, "withdrawn")
        self.s(flag("A1", 4), 409, "withdrawn")
        self.s(flag("A1", 4, 2), 409, "withdrawn")
        self.s(exploited("A1", 4), 409, "withdrawn")
        a = advisory_get("A1").full["advisory"]
        self.assertEqual((a["withdrawn_day"], a["amended_day"], a["exploited_day"]), (3, None, None))

    def test_L157_withdrawn_is_a_state_step_after_validation_and_stale_time(self):
        self.withdraw_("A1", 5)
        self.s(amend("A1", 6), 422, "validation_failed")
        self.s(amend("A1", 6, severity=500), 422, "validation_failed")
        self.s(amend("A1", 2, severity=5), 409, "stale_time")
        self.s(withdraw("A1", 2), 409, "stale_time")
        self.s(post("/advisories/A1/withdrawal", FEED, {"day": 6, "x": 1}), 422, "validation_failed")
        self.s(flag("A1", 2), 409, "stale_time")
        self.s(post("/advisories/A1/exploited", FEED, {"day": 6, "since": "x"}), 422, "validation_failed")

    def test_L157_the_withdrawal_stays_after_a_restart_and_import(self):
        self.withdraw_("A1", 3)
        doc = call("GET", "/_test/export", key=NOKEY).full
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.s(amend("A1", 4, severity=5), 409, "withdrawn")
        self.assertEqual(advisory_get("A1").full["advisory"]["withdrawn_day"], 3)

    def test_L160_a_range_amendment_opens_and_closes_exposures_at_its_moment(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)             # inside [1.0.0,1.2.0)
        self.scan_("d2", [("wren", "libz", "1.2.0")], 2)             # outside
        self.scan_("d3", [("wren", "libz", "1.3.0")], 2)             # outside
        self.assertEqual([e["deployment_id"] for e in all_exposures()], ["d1"])
        self.amend_("A1", 4, ranges=[rng("1.2.0", "1.4.0")])          # d1 outside now, d2 and d3 inside
        got = {e["deployment_id"]: e["opened_day"] for e in all_exposures()}
        self.assertEqual(got, {"d2": 4, "d3": 4})
        self.assertEqual([e["deployment_id"] for e in as_of(3)], ["d1"])
        self.assertEqual({e["deployment_id"]: e["opened_day"] for e in as_of(4)}, {"d2": 4, "d3": 4})
        self.check_all()

    def test_L160_a_version_still_inside_keeps_its_exposure(self):
        self.scan_("d1", [("wren", "libz", "1.1.0")], 2)
        self.assertEqual(all_exposures()[0]["opened_day"], 2)
        self.amend_("A1", 6, ranges=[rng("1.1.0", "1.3.0")])           # 1.1.0 is inside before and after
        e = all_exposures()
        self.assertEqual([(x["opened_day"], x["version"]) for x in e], [(2, "1.1.0")])
        self.amend_("A1", 7, ranges=[rng(None, "1.1.0")])             # now outside: closed
        self.assertEqual(all_exposures(), [])
        self.amend_("A1", 8, ranges=[rng("1.0.0", "1.2.0")])          # inside again: a new exposure
        self.assertEqual([x["opened_day"] for x in all_exposures()], [8])
        self.check_all()

    def test_L160_a_severity_only_amendment_opens_or_closes_nothing(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)
        self.scan_("d2", [("wren", "libz", "1.3.0")], 2)
        before = full_exposures()
        for sev in (0, 100, 40, 69):
            self.amend_("A1", 3, sev=sev)
            got = full_exposures()
            self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in got],
                             [(e["deployment_id"], e["opened_day"]) for e in before])

    def test_L160_amending_before_any_deployment_runs_it_and_for_other_packages(self):
        self.rel("wren", "other", "1.0.0", day=1)
        self.adv("A2", "wren", "other", [rng(None, None)], 40, day=1)
        self.scan_("d1", [("wren", "libz", "1.0.0"), ("wren", "other", "1.0.0")], 2)
        self.amend_("A2", 3, sev=95)
        self.amend_("A1", 3, ranges=[rng(None, "1.0.0")])
        self.assertEqual([e["advisory_id"] for e in all_exposures()], ["A2"])
        self.check_all()

    def test_L155_L160_an_amended_range_applies_to_a_later_scan(self):
        self.amend_("A1", 2, ranges=[rng("1.3.0", None)])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.assertEqual(all_exposures(), [])
        self.scan_("d1", [("wren", "libz", "1.3.0")], 4)
        self.assertEqual([e["opened_day"] for e in all_exposures()], [4])
        self.check_all()

    def test_L160_a_missed_exposure_before_the_amendment_is_still_shown_in_the_past(self):
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)
        self.amend_("A1", 5, ranges=[rng(None, "1.0.0")])
        self.assertEqual(len(as_of(4)), 1)
        self.assertEqual(len(as_of(5)), 0)
        self.assertEqual(len(as_of(2)), 1)


class Since(Played4):
    def setUp(self):
        self.start()
        self.rel("wren", "libz", "1.0.0", day=0)
        self.adv("A1", "wren", "libz", [rng(None, None)], sev=50, day=3)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 4)

    def test_L162_since_sets_exploited_day(self):
        r = ok(flag("A1", 10, since=6), 200).full["advisory"]
        self.assertEqual(r["exploited_day"], 6)
        self.assertEqual(advisory_get("A1").full["advisory"]["exploited_day"], 6)

    def test_L162_without_since_the_flags_day(self):
        self.assertEqual(ok(flag("A1", 10), 200).full["advisory"]["exploited_day"], 10)

    def test_L162_since_bounds_and_types(self):
        for since in (-1, 11, 10.0, 5.5, "5", True, False, None, [], {}, 10 ** 12):
            self.s(post("/advisories/A1/exploited", FEED, {"day": 10, "since": since}), 422, "validation_failed")
        self.assertIsNone(advisory_get("A1").full["advisory"]["exploited_day"])
        ok(flag("A1", 10, since=10), 200)

    def test_L162_since_zero_is_an_integer_but_before_publication(self):
        self.s(flag("A1", 10, since=0), 409, "before_publication")
        self.start()
        self.rel("wren", "libz", "1.0.0", day=0)
        self.adv("A0", "wren", "libz", [rng(None, None)], 50, day=0)
        self.s(flag("A0", 10, since=0), 200)
        self.assertEqual(advisory_get("A0").full["advisory"]["exploited_day"], 0)

    def test_L162_before_publication(self):
        self.s(flag("A1", 10, since=2), 409, "before_publication")
        self.assertIsNone(advisory_get("A1").full["advisory"]["exploited_day"])
        ok(flag("A1", 10, since=3), 200)                             # the publication day itself is fine
        self.assertEqual(advisory_get("A1").full["advisory"]["exploited_day"], 3)

    def test_L163_state_order_withdrawn_then_already_exploited_then_before_publication(self):
        self.flag_("A1", 6, since=5)
        self.s(flag("A1", 7, since=1), 409, "already_exploited")      # already_exploited before before_publication
        self.s(flag("A1", 7, since=5), 409, "already_exploited")
        self.s(flag("A1", 7), 409, "already_exploited")
        self.adv("A2", "wren", "libz", [rng(None, None)], 50, day=7)
        self.withdraw_("A2", 8)
        self.s(flag("A2", 9, since=1), 409, "withdrawn")              # withdrawn before before_publication
        self.adv("A3", "wren", "libz", [rng(None, None)], 50, day=9)
        self.withdraw_("A3", 9)
        self.s(flag("A3", 9, since=9), 409, "withdrawn")

    def test_L162_validation_before_state_and_stale_time(self):
        self.flag_("A1", 6, since=5)
        self.s(post("/advisories/A1/exploited", FEED, {"day": 7, "since": "x"}), 422, "validation_failed")   # before already_exploited
        self.s(post("/advisories/A1/exploited", FEED, {"day": 7, "since": 9}), 422, "validation_failed")
        self.s(flag("A1", 2, since=1), 409, "stale_time")              # stale_time before before_publication
        self.s(post("/advisories/A1/exploited", FEED, {"day": 7, "x": 1}), 422, "validation_failed")
        self.s(flag("nope", 7, since=1), 404, "not_found")

    def test_L162_since_equal_to_the_flags_day_and_replay(self):
        k = "k-since-1"
        r1 = ok(flag("A1", 8, since=8, key=k), 200)
        self.assertEqual(ok(flag("A1", 8, since=8, key=k), 200).full, r1.full)
        self.s(flag("A1", 8, since=7, key=k), 409, "idempotency_key_reuse")

    def test_L164_a_late_since_rewrites_the_past(self):
        self.scan_("d2", [("wren", "libz", "1.0.0")], 5)
        self.flag_("A1", 12, since=6)
        self.assertEqual([e["exploited"] for e in as_of(5)], [False, False])
        self.assertEqual([e["exploited"] for e in as_of(6)], [True, True])
        self.assertEqual([e["exploited"] for e in as_of(12)], [True, True])
        self.assertEqual(summary_at(5).full["exploited_open"], 0)
        self.assertEqual(summary_at(6).full["exploited_open"], 2)
        self.check_all()

    def test_L164_the_weight_uses_exploited_day_not_the_flags_day(self):
        self.change_("d1", 4, crit=2)
        s0 = summary_at(8).full["risk"]
        self.flag_("A1", 12, since=7)
        self.assertEqual(summary_at(8).full["risk"], s0 * 10)       # exploited from day 7, weight x10 on day 8
        self.assertEqual(summary_at(6).full["risk"], summary_at(6).full["risk"])
        self.check_all()

    def test_L164_L172_known_hides_a_flag_accepted_later(self):
        self.flag_("A1", 12, since=6)
        self.s(post("/releases", FEED, {"package": "z", "version": "1.0.0", "day": 13}), 201)
        self.h.add(13, "release", eco="plain", pkg="z", ver="1.0.0")
        self.assertEqual([e["exploited"] for e in known_exposures(7, 11)], [False])
        self.assertEqual([e["exploited"] for e in known_exposures(7, 12)], [True])
        self.check_all()


class FixBy(Played4):
    """Rule 5: fix_by = opened_day + the days §9 gives for the advisory's severity on the day read."""

    def setUp(self):
        self.start()
        self.rel("wren", "libz", "1.0.0", day=0)
        self.rel("wren", "libz", "1.1.0", day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=2)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)           # fix_by 3 + 7 = 10

    def bump(self, day):
        """Move the highest accepted day up to `day` with a request that changes nothing here."""
        self.rel("wren", f"tick{day}", "1.0.0", day=day)

    def row(self, d=None):
        return (full_exposures() if d is None else as_of(d))[0]

    def test_L161_the_new_severity_moves_fix_by(self):
        self.assertEqual(self.row()["fix_by"], 10)
        self.amend_("A1", 5, sev=75)
        self.assertEqual(self.row()["fix_by"], 33)
        self.amend_("A1", 6, sev=45)
        self.assertEqual(self.row()["fix_by"], 93)
        self.amend_("A1", 7, sev=39)
        self.assertEqual(self.row()["fix_by"], 183)
        self.amend_("A1", 8, sev=90)
        self.assertEqual(self.row()["fix_by"], 10)
        self.check_all()

    def test_L161_the_day_read_decides_which_severity_applies(self):
        self.amend_("A1", 6, sev=45)
        self.bump(9)
        self.assertEqual([self.row(d)["fix_by"] for d in (3, 4, 5)], [10, 10, 10])
        self.assertEqual([self.row(d)["fix_by"] for d in (6, 7, 9)], [93, 93, 93])
        self.check_all()

    def test_L161_overdue_follows_the_new_fix_by(self):
        self.bump(12)
        self.assertEqual([self.row(d)["overdue"] for d in (9, 10, 11)], [False, False, True])
        self.assertTrue(self.row()["overdue"])
        self.amend_("A1", 12, sev=40)                    # fix_by now 93
        self.assertFalse(self.row()["overdue"])
        self.assertEqual(summary()["overdue"], 0)
        self.assertTrue(self.row(11)["overdue"])          # day 11 as the severity then was
        self.assertEqual(summary_at(11).full["overdue"], 1)
        self.amend_("A1", 13, sev=95)
        self.assertTrue(self.row()["overdue"])
        self.assertEqual(summary()["overdue"], 1)
        self.check_all()

    def test_L161_summary_risk_follows_the_severity_of_the_day(self):
        self.bump(8)
        base = summary_at(8).full["risk"]
        self.assertEqual(base, 3 * 95)
        self.amend_("A1", 9, sev=50)
        self.assertEqual(summary_at(8).full["risk"], base)
        self.assertEqual(summary_at(9).full["risk"], 3 * 50)
        self.check_all()

    def test_L161_criticality_changes_never_move_fix_by(self):
        self.change_("d1", 5, crit=5)
        self.assertEqual(self.row()["fix_by"], 10)
        self.amend_("A1", 6, sev=75)
        self.change_("d1", 7, crit=1)
        self.assertEqual(self.row()["fix_by"], 33)

    def test_L161_opened_day_is_untouched_by_the_amendment(self):
        self.amend_("A1", 6, sev=75)
        self.assertEqual(self.row()["opened_day"], 3)

    def test_L161_the_boundaries_of_the_bands(self):
        for sev, days in ((100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)):
            self.amend_("A1", 6, sev=sev)
            self.assertEqual(self.row()["fix_by"], 3 + days, sev)

    def test_L161_a_reopened_exposure_takes_the_severity_of_the_day_read(self):
        self.amend_("A1", 4, sev=45)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 6)
        self.assertEqual(self.row()["opened_day"], 6)
        self.assertEqual(self.row()["fix_by"], 96)
        self.check_all()
