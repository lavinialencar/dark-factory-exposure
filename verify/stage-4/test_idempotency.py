"""§12 retries: L75-L79, L81 (L80 is in test_persistence)."""
from lib import *


def seven():
    """One valid request per keyed endpoint on a fresh fixture. Returns list of (label, path, token, body-fn(day))."""
    return [
        ("release", "/releases", FEED, lambda n, d: {"package": "libz", "version": f"1.{n}.0", "day": d}),
        ("advisory", "/advisories", FEED, lambda n, d: {"advisory_id": f"A{n}", "package": "libz",
                                                        "ranges": [rng(None, None)], "severity": 10, "likelihood": 5, "day": d}),
        ("exploited", "/advisories/A0/exploited", FEED, lambda n, d: {"day": d}),
        ("scan", "/deployments/d1/scans", SCAN, lambda n, d: {"day": d, "packages": []}),
        ("change", "/deployments/d1/changes", OPS, lambda n, d: {"day": d, "criticality": 1 + n % 5}),
        ("tokens", "/tokens", OPS, lambda n, d: {"team_id": "t2", "token": f"tk-{n}-{uid()}", "day": d}),
        ("plan", "/plans", OPS, lambda n, d: {"day": d, "slots": 1}),
    ]


class Header(T):
    def setUp(self):
        super().setUp()
        ok(advisory("A0", "libz", [rng(None, None)]), 201)

    def test_L75_key_required_on_each_of_seven(self):
        for label, path, tok, body in seven():
            r = call("POST", path, tok, body(1, 0), key=NOKEY)
            self.s(r, 422, "validation_failed")

    def test_L75_empty_and_too_long_rejected(self):
        for label, path, tok, body in seven():
            self.s(call("POST", path, tok, body(1, 0), key=""), 422, "validation_failed")
            self.s(call("POST", path, tok, body(1, 0), key="k" * 201), 422, "validation_failed")
            self.s(call("POST", path, tok, body(1, 0), key="k" * 1000), 422, "validation_failed")

    def test_L75_one_and_200_chars_accepted(self):
        self.s(release("libz", "1.0.0", key="k"), 201)
        self.s(release("libz", "1.1.0", key="z" * 200), 201)
        self.s(release("libz", "1.2.0", key="z" * 199), 201)

    def test_L75_rejection_has_no_effect(self):
        call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 5}, key=NOKEY)
        self.assertEqual(summary()["day"], 0)
        self.s(release("libz", "1.0.0", 0), 201)

    def test_L75_gets_and_test_endpoints_need_no_key(self):
        self.s(get("/summary", OPS), 200)
        self.s(get("/exposures", OPS), 200)
        self.s(reset(), 204)


class Replay(T):
    def setUp(self):
        super().setUp()
        ok(advisory("A0", "libz", [rng(None, None)]), 201)

    def test_L77_replay_returns_first_response_for_each_endpoint(self):
        for n, (label, path, tok, body) in enumerate(seven(), start=1):
            k = uid()
            b = body(n, 0)
            first = call("POST", path, tok, b, key=k)
            self.assertIn(first.status, (200, 201), f"{label}: {first!r}")
            again = call("POST", path, tok, b, key=k)
            self.assertEqual((again.status, again.json), (first.status, first.json), label)
            third = call("POST", path, tok, b, key=k)
            self.assertEqual((third.status, third.json), (first.status, first.json), label)

    def test_L77_no_second_effect_release(self):
        k = uid()
        ok(release("libz", "1.0.0", key=k), 201)
        ok(release("libz", "1.0.0", key=k), 201)             # not already_released
        self.s(release("libz", "1.0.0"), 409, "already_released")

    def test_L77_no_second_effect_advisory_and_exploited(self):
        k1, k2 = uid(), uid()
        ok(advisory("B1", "libz", [rng(None, None)], key=k1), 201)
        ok(advisory("B1", "libz", [rng(None, None)], key=k1), 201)      # not already_exists
        ok(exploited("B1", 0, key=k2), 200)
        r = ok(exploited("B1", 0, key=k2), 200)                          # not already_exploited
        self.assertEqual(r.json["advisory"]["exploited_day"], 0)

    def test_L77_replayed_scan_does_not_reapply(self):
        for v in ("1.0.0", "1.1.0"):
            ok(release("libz", v), 201)
        ka, kb = uid(), uid()
        ra = ok(scan("d1", pk(libz="1.0.0"), 1, key=ka), 200)
        ok(scan("d1", pk(libz="1.1.0"), 2, key=kb), 200)
        again = ok(scan("d1", pk(libz="1.0.0"), 1, key=ka), 200)        # stale day, but a replay
        self.assertEqual(again.json, ra.json)
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), (pk(libz="1.1.0"), 2))

    def test_L77_replayed_change_does_not_reapply(self):
        ka = uid()
        ra = ok(post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key=ka), 200)
        ok(change("d1", 2, criticality=2), 200)
        again = ok(post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key=ka), 200)
        self.assertEqual(again.json, ra.json)
        self.assertEqual(deployment("d1").json["deployment"]["criticality"], 2)

    def test_L77_replayed_plan_not_already_planned_and_same_body(self):
        for v in ("1.0.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("B", "libz", [rng("1.0.0", "1.2.0")]), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)
        k = uid()
        a = ok(plan(0, 4, key=k), 201)
        self.assertTrue(a.json["plan"]["upgrades"])
        ok(scan("d1", pk(libz="1.2.0"), 0), 200)                        # the world moved on
        b = ok(plan(0, 4, key=k), 201)
        self.assertEqual(b.json, a.json)
        self.s(plan(0, 4), 409, "already_planned")

    def test_L77_replayed_token_not_token_taken(self):
        k = uid()
        a = ok(post("/tokens", OPS, {"team_id": "t1", "token": "once", "day": 0}, key=k), 200)
        b = ok(post("/tokens", OPS, {"team_id": "t1", "token": "once", "day": 0}, key=k), 200)
        self.assertEqual(a.json, b.json)
        self.s(get("/deployments/d1", "once"), 200)
        self.s(post("/tokens", OPS, {"team_id": "t1", "token": "once", "day": 0}), 409, "token_taken")

    def test_L77_stored_refusals_are_replayed(self):
        ok(release("libz", "1.0.0", 5), 201)
        k = uid()
        r1 = self.s(release("libz", "1.0.0", 5, key=k), 409, "already_released")
        r2 = self.s(release("libz", "1.0.0", 5, key=k), 409, "already_released")
        self.assertEqual(r1.json, r2.json)
        # unknown_release stays unknown_release for that key, even after the release exists
        ks = uid()
        self.s(scan("d1", pk(libz="1.1.0"), 5, key=ks), 409, "unknown_release")
        ok(release("libz", "1.1.0", 5), 201)
        self.s(scan("d1", pk(libz="1.1.0"), 5, key=ks), 409, "unknown_release")
        ok(scan("d1", pk(libz="1.1.0"), 5), 200)                          # a fresh key works
        # stale_time stays stale_time
        kt = uid()
        self.s(release("libz", "2.0.0", 1, key=kt), 409, "stale_time")
        self.s(release("libz", "2.0.0", 1, key=kt), 409, "stale_time")
        self.s(release("libz", "2.0.0", 5), 201)
        self.s(release("libz", "2.0.0", 1, key=kt), 409, "stale_time")
        # already_exploited stored
        ok(advisory("B", "libz", [rng(None, None)], day=5), 201)
        ok(exploited("B", 5), 200)
        ke = uid()
        self.s(exploited("B", 6, key=ke), 409, "already_exploited")
        self.s(exploited("B", 6, key=ke), 409, "already_exploited")

    def test_L77_stored_refusal_does_not_raise_day(self):
        k = uid()
        self.s(scan("d1", pk(libz="9.9.9"), 77, key=k), 409, "unknown_release")
        self.s(scan("d1", pk(libz="9.9.9"), 77, key=k), 409, "unknown_release")
        self.assertEqual(summary()["day"], 0)

    def test_L77_replay_of_earlier_after_day_moved(self):
        """L79: a retry of an earlier request still returns its response although its day is now stale."""
        k = uid()
        first = ok(release("libz", "1.0.0", 3, key=k), 201)
        ok(release("libz", "1.1.0", 40), 201)
        again = call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 3}, key=k)
        self.assertEqual((again.status, again.json), (201, first.json))

    def test_L79_replay_before_stale_for_every_endpoint(self):
        keys = {}
        ok(reset(), 204)
        ok(advisory("A0", "libz", [rng(None, None)]), 201)
        for n, (label, path, tok, body) in enumerate(seven(), start=1):
            keys[label] = (uid(), body(n, 1))
            r = call("POST", path, tok, keys[label][1], key=keys[label][0])
            self.assertIn(r.status, (200, 201), label)
            keys[label] += (r,)
        ok(release("libq", "1.0.0", 100), 201)
        for n, (label, path, tok, body) in enumerate(seven(), start=1):
            k, b, first = keys[label]
            again = call("POST", path, tok, b, key=k)
            self.assertEqual((again.status, again.json), (first.status, first.json), label)

    def test_L76_keys_scoped_to_caller(self):
        k = uid()
        a = ok(release("libz", "1.0.0", 0, key=k), 201)                    # feed
        b = ok(scan("d1", [], 0, key=k), 200)                              # scanner uses the same key
        c = ok(plan(0, 1, key=k), 201)                                     # ops too
        self.assertIn("release", a.json)
        self.assertIn("deployment", b.json)
        self.assertIn("plan", c.json)
        # each caller's replay is its own
        self.assertEqual(release("libz", "1.0.0", 0, key=k).json, a.json)
        self.assertEqual(scan("d1", [], 0, key=k).json, b.json)
        self.assertEqual(plan(0, 1, key=k).json, c.json)

    def test_L76_two_tokens_of_one_caller_share_keys(self):
        k = uid()
        a = ok(release("libz", "1.0.0", 0, key=k), 201)
        ok(post("/tokens", OPS, {"role": "feed", "token": "feed-b", "day": 0}), 200)
        again = ok(release("libz", "1.0.0", 0, key=k, token="feed-b"), 201)
        self.assertEqual(again.json, a.json)
        ok(post("/tokens", OPS, {"role": "feed", "token": "feed-c", "day": 0}), 200)
        self.assertEqual(release("libz", "1.0.0", 0, key=k, token="feed-c").json, a.json)

    def test_L76_team_rotation_keeps_keys_for_ops_calls(self):
        k = uid()
        a = ok(post("/tokens", OPS, {"team_id": "t1", "token": "t1-b", "day": 0}, key=k), 200)
        again = ok(post("/tokens", OPS, {"team_id": "t1", "token": "t1-b", "day": 0}, key=k), 200)
        self.assertEqual(a.json, again.json)

    def test_L78_same_key_different_body_or_path(self):
        k = uid()
        ok(release("libz", "1.0.0", 0, key=k), 201)
        self.s(release("libz", "1.0.1", 0, key=k), 409, "idempotency_key_reuse")
        self.s(release("libz", "1.0.0", 1, key=k), 409, "idempotency_key_reuse")        # only the day differs
        self.s(release("libq", "1.0.0", 0, key=k), 409, "idempotency_key_reuse")
        self.s(advisory("B", "libz", [rng(None, None)], key=k), 409, "idempotency_key_reuse")   # different path
        self.s(release("libz", "1.0.1", 0), 201)            # and the refusals did nothing
        self.assertEqual(summary()["day"], 0)

    def test_L78_different_path_same_body_shape(self):
        k = uid()
        ok(scan("d1", [], 0, key=k), 200)
        self.s(scan("d2", [], 0, key=k), 409, "idempotency_key_reuse")
        self.assertIsNone(deployment("d2").json["deployment"]["last_scan_day"])
        k2 = uid()
        ok(post("/deployments/d1/changes", OPS, {"day": 0, "criticality": 4}, key=k2), 200)
        self.s(post("/deployments/d1/changes", OPS, {"day": 0, "criticality": 5}, key=k2), 409, "idempotency_key_reuse")
        self.s(post("/deployments/d2/changes", OPS, {"day": 0, "criticality": 4}, key=k2), 409, "idempotency_key_reuse")
        self.assertEqual(deployment("d1").json["deployment"]["criticality"], 4)

    def test_L78_reuse_beats_stale(self):
        k = uid()
        ok(release("libz", "1.0.0", 9, key=k), 201)
        self.s(release("libz", "1.0.9", 1, key=k), 409, "idempotency_key_reuse")

    def test_L81_same_body_means_equal_json(self):
        k = uid()
        a = ok(call("POST", "/releases", FEED, raw=b'{"package":"libz","version":"1.0.0","day":0}',
                    headers={"Idempotency-Key": k}), 201)
        b = ok(call("POST", "/releases", FEED,
                    raw=b'{ "day": 0,\n "version": "1.0.0",   "package": "libz" }',
                    headers={"Idempotency-Key": k}), 201)
        self.assertEqual(a.json, b.json)
        ks = uid()
        ok(post("/deployments/d1/scans", SCAN, {"day": 0, "packages": [
            {"package": "libz", "version": "1.0.0"}]}, key=ks), 200)
        again = call("POST", "/deployments/d1/scans", SCAN,
                     raw=b'{"packages":[{"version":"1.0.0","package":"libz"}],"day":0}', headers={"Idempotency-Key": ks})
        self.s(again, 200)

    def test_L81_unstored_responses_are_not_replayed(self):
        # 422: the same key with a valid body afterwards is a new request, not a reuse
        k = uid()
        self.s(post("/releases", FEED, {"package": "libz", "version": "BAD", "day": 0}, key=k), 422)
        self.s(release("libz", "1.0.0", 0, key=k), 201)
        # 401 and 403
        k = uid()
        self.s(release("libz", "1.1.0", 0, key=k, token="nope"), 401)
        self.s(release("libz", "1.1.0", 0, key=k, token=SCAN), 403)
        self.s(release("libz", "1.1.0", 0, key=k), 201)
        # 404 on the path
        k = uid()
        self.s(scan("nope", [], 0, key=k), 404)
        self.s(scan("d1", [], 0, key=k), 200)
        # 404 unknown advisory (path)
        k = uid()
        self.s(exploited("NOPE", 0, key=k), 404)
        ok(advisory("NOPE", "libz", [rng(None, None)]), 201)
        self.s(exploited("NOPE", 0, key=k), 200)

    def test_L81_validation_error_with_reused_key_is_422_not_conflict(self):
        k = uid()
        ok(release("libz", "1.0.0", 0, key=k), 201)
        self.s(post("/releases", FEED, {"package": "libz", "version": "x", "day": 0}, key=k), 422, "validation_failed")
        self.s(release("libz", "1.0.0", 0, key=k), 201)

    def test_L77_replay_responses_have_identical_json_text(self):
        k = uid()
        a = ok(advisory("B", "libz", [rng("1.0.0", "2.0.0")], 33, 44, 0, key=k), 201)
        b = ok(advisory("B", "libz", [rng("1.0.0", "2.0.0")], 33, 44, 0, key=k), 201)
        self.assertEqual(json.loads(a.text), json.loads(b.text))
        self.assertEqual(a.json["advisory"]["exploited_day"], None)
        ok(exploited("B", 3), 200)
        c = ok(advisory("B", "libz", [rng("1.0.0", "2.0.0")], 33, 44, 0, key=k), 201)
        self.assertIsNone(c.json["advisory"]["exploited_day"])      # the first response, not current state
