"""Stage 2 yanks and freezes API: L107, L108, L110, L111 (and their stage-1 inherited behaviour)."""
from lib import *


class Yanks(T):
    def test_L107_response_names_the_release_as_released(self):
        ok(releasee("heron", "libz", "2.0"), 201)
        r = ok(yank("heron", "libz", "2.0.0", 9), 200)
        self.assertEqual(r.raw, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}})

    def test_L107_ecosystem_optional(self):
        ok(releasee(None, "libz", "1.0.0"), 201)
        r = ok(yank(None, "libz", "1.0.0", 1), 200)
        self.assertEqual(r.raw, {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1}})

    def test_L107_feed_only(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        for tok, code in ((OPS, 403), (SCAN, 403), (T1, 403), ("nope", 401)):
            self.s(yank("wren", "libz", "1.0.0", 0, token=tok), code)
        self.s(call("POST", "/yanks", None, {"package": "libz", "version": "1.0.0", "day": 0}, key=NOKEY), 401)

    def test_L107_validation(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        bads = [{}, {"package": "libz", "version": "1.0.0"}, {"package": "libz", "day": 0}, {"version": "1.0.0", "day": 0},
                {"package": "Libz", "version": "1.0.0", "day": 0}, {"package": "libz", "version": "1.0.0", "day": -1},
                {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}, {"package": 1, "version": "1.0.0", "day": 0},
                {"ecosystem": "wren", "package": "libz", "version": 1, "day": 0}]
        for b in bads:
            self.s(post("/yanks", FEED, {"ecosystem": "wren", **b} if "ecosystem" not in b else b), 422, "validation_failed")
        self.s(call("POST", "/yanks", FEED, raw=b"{"), 422)
        self.s(call("POST", "/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, key=NOKEY), 422)

    def test_L108_unknown_release_and_already_yanked(self):
        ok(releasee("heron", "libz", "2.0"), 201)
        self.s(yank("heron", "libz", "2.1"), 409, "unknown_release")             # no such version
        self.s(yank("wren", "libz", "2.0.0"), 409, "unknown_release")            # other ecosystem
        self.s(yank("heron", "libq", "2.0"), 409, "unknown_release")             # other package
        self.s(yank(None, "libz", "2.0.0"), 409, "unknown_release")
        ok(yank("heron", "libz", "2.0.0.0"), 200)
        self.s(yank("heron", "libz", "2.0"), 409, "already_yanked")
        self.s(yank("heron", "libz", "2.0.0"), 409, "already_yanked")
        self.assertEqual(summary()["day"], 0)

    def test_L108_refusals_do_not_raise_the_day(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        self.s(yank("wren", "libz", "9.9.9", 50), 409, "unknown_release")
        self.assertEqual(summary()["day"], 0)
        ok(yank("wren", "libz", "1.0.0", 3), 200)
        self.s(yank("wren", "libz", "1.0.0", 50), 409, "already_yanked")
        self.assertEqual(summary()["day"], 3)

    def test_L108_check_order(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(yank("wren", "libz", "1.0.0", 5), 200)
        self.s(yank("wren", "libz", "9.9.9", 1), 409, "stale_time")              # stale before state
        self.s(yank("wren", "libz", "1.0.0", 1), 409, "stale_time")
        self.s(post("/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "bad", "day": 1}), 422)
        self.s(yank("wren", "libz", "1.0.0", 1, token=SCAN), 403)

    def test_L107_idempotent(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        k = uid()
        a = ok(yank("wren", "libz", "1.0.0", 2, key=k), 200)
        b = ok(yank("wren", "libz", "1.0.0", 2, key=k), 200)                     # a replay, not already_yanked
        self.assertEqual(a.raw, b.raw)
        self.s(yank("wren", "libz", "1.0.0", 2, key=uid()), 409, "already_yanked")
        self.s(yank("wren", "libz", "1.0.0", 3, key=k), 409, "idempotency_key_reuse")
        self.s(release_dup(k), 409, "idempotency_key_reuse")

    def test_L107_yank_survives_a_kill(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        k = uid()
        a = ok(yank("wren", "libz", "1.0.0", 4, key=k), 200)
        kill_and_start()
        self.s(yank("wren", "libz", "1.0.0", 4), 409, "already_yanked")
        b = yank("wren", "libz", "1.0.0", 4, key=k)
        self.assertEqual((b.status, b.raw), (200, a.raw))
        self.assertEqual(summary()["day"], 4)

    def test_L107_yank_does_not_change_records(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        before = (exposures_raw(), deployment("d1").raw, summary()["open_exposures"])
        ok(yank("wren", "libz", "1.0.0", 0), 200)
        self.assertEqual((exposures_raw(), deployment("d1").raw, summary()["open_exposures"]), before)
        self.s(releasee("wren", "libz", "1.0.0"), 409, "already_released")       # still released (yanked, not deleted)


def release_dup(k):
    return post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key=k)


class Freezes(T):
    def test_L110_response_and_callers(self):
        r = ok(freeze("d1", 12, 15, 10, token=T1), 201)
        self.assertEqual(r.raw, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}})
        r = ok(freeze("d1", 12, 12, 10, token=OPS), 201)
        self.assertEqual(r.raw["freeze"]["from"], 12)
        r = ok(freeze("d3", 10, 10, 10, token=T2), 201)
        self.assertEqual(r.raw["freeze"]["deployment_id"], "d3")

    def test_L110_feed_and_scanner_are_forbidden(self):
        for tok in (FEED, SCAN):
            self.s(freeze("d1", 1, 2, 0, token=tok), 403, "forbidden")
        self.s(freeze("d1", 1, 2, 0, token="nope"), 401)
        self.s(call("POST", "/freezes", None, {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}), 401)

    def test_L111_from_until_validation(self):
        bads = [(5, 4, 5), (5, 4, 0), (3, 9, 4), (1, 2, 5), (-1, 2, 0), (0, -1, 0)]
        for frm, until, day in bads:
            self.s(freeze("d1", frm, until, day), 422, "validation_failed")
        for bad in (1.5, "1", None, True, [], {}):
            self.s(post("/freezes", OPS, {"deployment_id": "d1", "from": bad, "until": 5, "day": 0}), 422)
            self.s(post("/freezes", OPS, {"deployment_id": "d1", "from": 1, "until": bad, "day": 0}), 422)
        for missing in ("deployment_id", "from", "until", "day"):
            b = {k: v for k, v in {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}.items() if k != missing}
            self.s(post("/freezes", OPS, b), 422, "validation_failed")
        self.s(post("/freezes", OPS, {"deployment_id": "d1", "from": 1, "until": 2, "day": 0, "x": 1}), 422)
        self.s(post("/freezes", OPS, {"deployment_id": "bad id", "from": 1, "until": 2, "day": 0}), 422)
        self.s(call("POST", "/freezes", OPS, raw=b"[]"), 422)
        self.s(call("POST", "/freezes", OPS, {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}, key=NOKEY), 422)

    def test_L111_boundaries_accepted(self):
        self.s(freeze("d1", 4, 4, 4), 201)             # from == day, until == from
        self.s(freeze("d1", 4, 400, 4), 201)
        self.s(freeze("d1", 5, 5, 4), 201)

    def test_L111_unknown_and_foreign_deployment_404(self):
        self.s(freeze("zzz", 1, 2, 0), 404, "not_found")
        self.s(freeze("zzz", 1, 2, 0, token=T1), 404, "not_found")
        self.s(freeze("d3", 1, 2, 0, token=T1), 404, "not_found")         # t2's deployment
        self.s(freeze("d1", 1, 2, 0, token=T2), 404, "not_found")
        self.s(freeze("d1", 1, 2, 0, token=T1), 201)

    def test_L111_stale_before_unknown_deployment(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        self.s(freeze("zzz", 6, 7, 1), 409, "stale_time")                 # the body id is a state check: after stale_time
        self.s(freeze("zzz", 6, 7, 5), 404, "not_found")
        self.s(freeze("d1", 6, 7, 1), 409, "stale_time")
        self.s(freeze("d3", 6, 7, 1, token=T1), 409, "stale_time")

    def test_L110_day_rises_only_on_success(self):
        self.s(freeze("zzz", 60, 70, 50), 404)
        self.s(freeze("d1", 60, 59, 50), 422)
        self.assertEqual(summary()["day"], 0)
        ok(freeze("d1", 60, 70, 50), 201)
        self.assertEqual(summary()["day"], 50)
        self.s(freeze("d1", 60, 70, 49), 409, "stale_time")

    def test_L110_idempotent_and_reuse(self):
        k = uid()
        a = ok(freeze("d1", 3, 4, 1, key=k), 201)
        b = ok(freeze("d1", 3, 4, 1, key=k), 201)
        self.assertEqual(a.raw, b.raw)
        self.s(freeze("d1", 3, 5, 1, key=k), 409, "idempotency_key_reuse")
        self.s(freeze("d2", 3, 4, 1, key=k), 409, "idempotency_key_reuse")
        self.s(freeze("d1", 3, 4, 1, key=k, token=T1), 201)               # keys are scoped to the caller

    def test_L110_replay_after_kill(self):
        k = uid()
        a = ok(freeze("d1", 3, 4, 1, key=k, token=T1), 201)
        kill_and_start()
        b = freeze("d1", 3, 4, 1, key=k, token=T1)
        self.assertEqual((b.status, b.raw), (201, a.raw))

    def test_L110_team_rotation_keeps_freeze_keys(self):
        k = uid()
        a = ok(freeze("d1", 3, 4, 1, key=k, token=T1), 201)
        ok(post("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 1}), 200)
        b = freeze("d1", 3, 4, 1, key=k, token="t1-new")
        self.assertEqual((b.status, b.raw), (201, a.raw))
        self.s(freeze("d1", 3, 4, 1, token=T1), 401)

    def test_L112_freeze_survives_a_kill(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        ok(scane("d3", [("wren", "libz", "1.0.0")]), 200)
        ok(freeze("d3", 1, 3, 0), 201)
        kill_and_start()
        self.assertEqual(upgrades(ok(plan(2, 5), 201)), [])
        self.assertEqual(len(upgrades(ok(plan(4, 5), 201))), 1)
