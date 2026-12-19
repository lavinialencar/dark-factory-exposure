"""Stage 4 accepted risk: L175-L180 (rule 4 with acceptances is in test_rules4), L181 failed upgrades are the harness's world."""
import random

from played4 import *


class AcceptBase(Played4):
    def setUp(self):
        self.start()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.rel("wren", "libz", v, day=0)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=1)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)           # exposure A1 on d1: opened 2, fix_by 9
        self.scan_("d3", [("wren", "libz", "1.0.0")], 2)           # on d3 (team t2)


class AcceptRequests(AcceptBase):
    def test_L175_the_response_shape(self):
        r = ok(accept("d1", "A1", 40, 12), 201)
        self.assertEqual(r.full, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}})

    def test_L175_who_may_accept(self):
        self.s(accept("d1", "A1", 40, 3, token=T1), 201)
        self.s(accept("d3", "A1", 40, 3, token=T2), 201)
        self.s(accept("d1", "A1", 40, 3, token=OPS), 201)
        self.s(accept("d1", "A1", 40, 3, token=FEED), 403)
        self.s(accept("d1", "A1", 40, 3, token=SCAN), 403)
        self.s(accept("d1", "A1", 40, 3, token="nope"), 401)
        self.s(post("/acceptances", None, {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 3}), 401)
        self.s(accept("d3", "A1", 40, 3, token=T1), 404, "not_found")      # another team's
        self.s(accept("d1", "A1", 40, 3, token=T2), 404, "not_found")

    def test_L175_until_is_an_integer_at_least_day(self):
        for until in (2, -1, 2.5, "40", True, False, None, [], {}):
            body = {"deployment_id": "d1", "advisory_id": "A1", "until": until, "day": 3}
            self.s(post("/acceptances", OPS, body), 422, "validation_failed")
        self.s(accept("d1", "A1", 3, 3), 201)                          # until = day is allowed
        self.s(accept("d1", "A1", 4, 3), 201)

    def test_L175_fields_ids_and_extras(self):
        base = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 3}
        for k in base:
            self.s(post("/acceptances", OPS, {x: v for x, v in base.items() if x != k}), 422, "validation_failed")
        for bad in ({"deployment_id": 1}, {"deployment_id": None}, {"advisory_id": 5}, {"advisory_id": None}, {"day": -1},
                    {"day": "3"}, {"day": True}, {"day": 3.5}, {"extra": 1}, {"from": 3},
                    {"deployment_id": ""}, {"advisory_id": ""}, {"deployment_id": "d" * 200}):
            self.s(post("/acceptances", OPS, {**base, **bad}), 422, "validation_failed")
        for body in ([], "x", None, 1):
            self.s(post("/acceptances", OPS, body), 422, "validation_failed")
        self.s(post("/acceptances", OPS, None, raw=b"{x"), 422, "validation_failed")

    def test_L176_unknown_deployment_and_other_team_are_404(self):
        self.s(accept("nope", "A1", 40, 3), 404, "not_found")
        self.s(accept("nope", "nope", 40, 3), 404, "not_found")
        self.s(accept("d3", "A1", 40, 3, token=T1), 404, "not_found")
        self.s(accept("nope", "A1", 40, 3, token=T1), 404, "not_found")

    def test_L176_not_exposed(self):
        self.s(accept("d2", "A1", 40, 3), 409, "not_exposed")             # d2 runs nothing
        self.s(accept("d1", "nope", 40, 3), 409, "not_exposed")           # unknown advisory
        self.adv("A2", "wren", "libz", [rng("1.1.0", None)], 50, day=3)
        self.s(accept("d1", "A2", 40, 3), 409, "not_exposed")             # d1 runs 1.0.0: outside
        self.scan_("d1", [("wren", "libz", "1.1.0")], 4)
        self.s(accept("d1", "A1", 40, 4), 409, "not_exposed")             # A1 no longer holds on d1
        self.s(accept("d1", "A2", 40, 4), 201)

    def test_L176_a_withdrawn_advisory_has_no_open_exposure(self):
        self.withdraw_("A1", 4)
        self.s(accept("d1", "A1", 40, 4), 409, "not_exposed")

    def test_L176_the_check_order(self):
        self.s(post("/acceptances", OPS, {"deployment_id": "nope", "advisory_id": "nope", "until": "x", "day": 3}), 422, "validation_failed")
        self.s(accept("nope", "nope", 40, 0), 409, "stale_time")          # stale before 404
        self.s(accept("d3", "nope", 40, 0, token=T1), 409, "stale_time")
        self.s(accept("d3", "nope", 40, 3, token=T1), 404, "not_found")   # 404 before not_exposed
        self.s(accept("d1", "nope", 40, 3), 409, "not_exposed")
        self.s(accept("d1", "A1", 40, 0), 409, "stale_time")

    def test_L176_not_exposed_looks_at_the_state_now(self):
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)                  # a late scan: d1 runs 1.1.0 now
        self.s(accept("d1", "A1", 40, 5), 409, "not_exposed")

    def test_L175_acceptance_is_idempotent(self):
        r1 = ok(accept("d1", "A1", 40, 3, key="acc-1"), 201)
        r2 = ok(accept("d1", "A1", 40, 3, key="acc-1"), 201)
        self.assertEqual(r1.full, r2.full)
        self.s(accept("d1", "A1", 41, 3, key="acc-1"), 409, "idempotency_key_reuse")
        self.s(post("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 3}, key=NOKEY), 422, "validation_failed")
        self.assertEqual([e["accepted_until"] for e in full_exposures(OPS, deployment_id="d1")], [40])
        self.s(accept("d1", "A1", 40, 3, key="acc-1", token=T1), 201)     # keys are scoped to the caller (L76): another caller, a new request

    def test_L175_the_second_acceptance_of_a_pair_is_a_new_one(self):
        self.s(accept("d1", "A1", 40, 3), 201)
        self.s(accept("d1", "A1", 50, 4), 201)
        self.s(accept("d1", "A1", 10, 5), 201)

    def test_L175_a_replay_after_the_exposure_closed_still_answers_as_stored(self):
        r1 = ok(accept("d1", "A1", 40, 3, key="acc-2"), 201)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        r2 = ok(accept("d1", "A1", 40, 3, key="acc-2"), 201)
        self.assertEqual(r1.full, r2.full)


class AcceptSemantics(AcceptBase):
    def row(self, dep="d1", d=None, token=OPS):
        rows = full_exposures(token, deployment_id=dep) if d is None else full_exposures(token, as_of=d, deployment_id=dep)
        return rows[0] if rows else None

    def test_L177_L178_accepted_between_from_and_until(self):
        self.accept_("d1", "A1", 12, 5)
        self.rel("wren", "t20", "1.0.0", day=20)
        got = {d: self.row("d1", d)["accepted_until"] for d in range(2, 21)}
        self.assertEqual(got, {d: (12 if 5 <= d <= 12 else None) for d in range(2, 21)})
        self.assertIsNone(self.row("d3", 8)["accepted_until"])
        self.check_all()

    def test_L178_every_view_carries_accepted_until(self):
        self.assertIn("accepted_until", self.row("d1"))
        self.assertIsNone(self.row("d1")["accepted_until"])
        self.accept_("d1", "A1", 30, 3)
        self.assertEqual(self.row("d1")["accepted_until"], 30)
        self.assertEqual(self.row("d1", None, T1)["accepted_until"], 30)
        self.assertEqual(full_exposures(T1)[0]["accepted_until"], 30)
        self.assertEqual(full_exposures(T2)[0]["accepted_until"], None)
        self.assertEqual(self.row("d1", 3)["accepted_until"], 30)
        self.assertIsNone(self.row("d1", 2)["accepted_until"])
        self.assertEqual(known_exposures(3, 3, T1)[0]["accepted_until"], 30)
        keys = sorted(self.row("d1"))
        self.assertEqual(keys, sorted(["deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by",
                                       "exploited", "overdue", "via", "accepted_until"]))

    def test_L178_the_highest_until_among_the_acceptances_covering_the_day(self):
        self.accept_("d1", "A1", 12, 3)
        self.accept_("d1", "A1", 30, 5)
        self.accept_("d1", "A1", 8, 6)
        self.rel("wren", "t40", "1.0.0", day=40)
        got = {d: self.row("d1", d)["accepted_until"] for d in (2, 3, 4, 5, 6, 8, 9, 12, 13, 30, 31)}
        self.assertEqual(got, {2: None, 3: 12, 4: 12, 5: 30, 6: 30, 8: 30, 9: 30, 12: 30, 13: 30, 30: 30, 31: None})
        self.check_all()

    def test_L179_acceptance_zeroes_the_weight_in_the_summary(self):
        self.rel("wren", "t12", "1.0.0", day=12)
        before = summary()
        self.assertEqual(before["overdue"], 2)
        d1w = 3 * 95 * 5
        d3w = 5 * 95 * 5
        self.assertEqual(before["risk"], d1w + d3w)
        self.accept_("d1", "A1", 30, 12)
        after = summary()
        self.assertEqual((after["open_exposures"], after["overdue"], after["exploited_open"], after["risk"]), (2, 1, 0, d3w))
        self.assertFalse(self.row("d1")["overdue"])
        self.assertTrue(self.row("d3")["overdue"])
        self.assertEqual(summary_at(11).full["risk"], d1w + d3w)           # the day before the acceptance
        self.check_all()

    def test_L179_exploited_open_still_counts_an_accepted_exposure(self):
        self.flag_("A1", 6)
        self.accept_("d1", "A1", 30, 6)
        s = summary()
        self.assertEqual((s["open_exposures"], s["exploited_open"]), (2, 2))
        self.assertEqual(s["risk"], 5 * 95 * 10)                                # d3's only: exploited, not overdue yet
        self.assertTrue(self.row("d1")["exploited"])
        self.check_all()

    def test_L179_an_acceptance_that_has_ended_weighs_again(self):
        self.accept_("d1", "A1", 10, 3)
        self.rel("wren", "t20", "1.0.0", day=20)
        self.assertFalse(self.row("d1", 10)["overdue"])
        self.assertTrue(self.row("d1", 11)["overdue"])
        self.assertEqual(summary_at(10).full["risk"], 5 * 95 * 5)       # d1 weighs 0 while accepted; d3 is overdue (fix_by 9)
        self.assertEqual(summary_at(10).full["overdue"], 1)
        self.assertEqual(summary_at(11).full["overdue"], 2)
        self.check_all()

    def test_L177_acceptances_belong_to_the_pair_and_cover_a_later_exposure(self):
        self.accept_("d1", "A1", 30, 3)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)                   # closed
        self.assertEqual(full_exposures(OPS, deployment_id="d1"), [])
        self.scan_("d1", [("wren", "libz", "1.0.0")], 8)                   # a new exposure, opened 8
        r = self.row("d1")
        self.assertEqual((r["opened_day"], r["accepted_until"]), (8, 30))
        self.check_all()

    def test_L177_another_deployment_or_advisory_is_not_covered(self):
        self.adv("A2", "wren", "libz", [rng(None, "1.2.0")], 60, day=3)
        self.accept_("d1", "A1", 30, 3)
        got = {(e["deployment_id"], e["advisory_id"]): e["accepted_until"] for e in full_exposures()}
        self.assertEqual(got, {("d1", "A1"): 30, ("d1", "A2"): None, ("d3", "A1"): None, ("d3", "A2"): None})
        self.check_all()

    def test_L177_an_acceptance_before_the_exposure_opened_covers_it_from_its_from_day(self):
        self.accept_("d1", "A1", 30, 3)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 5)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 9)
        self.assertEqual([self.row("d1", d)["accepted_until"] if self.row("d1", d) else "none" for d in (4, 6, 9)], [30, "none", 30])

    def test_L178_L177_acceptance_in_known_reads(self):
        self.accept_("d1", "A1", 30, 5)
        self.rel("wren", "t9", "1.0.0", day=9)
        self.assertEqual(self.row("d1", 6)["accepted_until"], 30)
        self.check_all(known_days=range(10))

    def test_L175_acceptance_responses_after_a_restart_and_import(self):
        r1 = ok(accept("d1", "A1", 40, 3, key="acc-3"), 201)
        doc = call("GET", "/_test/export", key=NOKEY).full
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(ok(accept("d1", "A1", 40, 3, key="acc-3"), 201).full, r1.full)
        self.assertEqual(self.row("d1")["accepted_until"], 40)


class AcceptRandom(Played4):
    def test_L177_L178_L179_random_histories(self):
        for seed in range(10):
            rnd = random.Random(1770 + seed)
            self.start()
            random_history4(rnd, self, steps=rnd.randint(60, 100))
            n = sum(1 for e in self.h.events if e[1] == "accept")
            self.check_all(known_days=[0, self.h.highest // 2, self.h.highest])
