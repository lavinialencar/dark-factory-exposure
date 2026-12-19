"""§3 days/versions/names, §4 runtime contract: ledger L9, L15-L35."""
import json

from lib import *

BIG = "1" * 9
BAD_VERSIONS = ["01.0.0", "1.2", "1.2.3.4", "v1.2.3", " 1.2.3", "1.2.3 ", "1.2.3-rc1", "1.2.3+b", "1.-2.3",
                "+1.2.3", "1..3", "", "1.2.3\n", "١.٢.٣", "1.2.3a", "1000000000.0.0",
                "1.2.x", "1.02.3", "1.2.03", "1.2.3.", ".1.2.3", "1,2,3", "1.2.3​", "١.٢.٣", 1, 1.5, None,
                True, ["1.0.0"], {"v": "1.0.0"}]


class Health(T):
    RESET = False

    def test_L26_health_ok_without_auth(self):
        self.s(get("/health"), 200)
        self.s(get("/health", token="whatever"), 200)

    def test_L26_health_after_reset_still_ok(self):
        ok(reset(), 204)
        self.s(get("/health"), 200)


class ErrorShape(T):
    def test_L27_error_envelope(self):
        for r in (get("/deployments/d1"), get("/deployments/nope", OPS), post("/releases", FEED, {}),
                  get("/nope", OPS)):
            self.assertIn(r.status, (401, 404, 422), r)
            self.assertIsInstance(r.json, dict, r)
            self.assertEqual(list(r.json), ["error"], r)
            e = r.json["error"]
            self.assertEqual(sorted(e), ["code", "message"], r)
            self.assertIsInstance(e["code"], str)
            self.assertIsInstance(e["message"], str)

    def test_L27_codes_are_snake_case_names(self):
        self.assertEqual(get("/deployments/d1").code, "unauthenticated")
        self.assertEqual(get("/summary", FEED).code, "forbidden")
        self.assertEqual(get("/deployments/nope", OPS).code, "not_found")
        self.assertEqual(post("/releases", FEED, {}).code, "validation_failed")


class Validation(T):
    def test_L28_malformed_and_wrong_shapes(self):
        for raw in (b"{", b"", b"nope", b"[]", b"null", b"1", b'"x"', b"[1,2]", b'{"a":'):
            r = call("POST", "/releases", FEED, raw=raw)
            self.s(r, 422, "validation_failed")
        self.s(post("/releases", FEED, {"version": "1.0.0", "day": 0}), 422, "validation_failed")
        self.s(post("/releases", FEED, {"package": "libz", "day": 0}), 422, "validation_failed")
        self.s(post("/releases", FEED, {"package": "libz", "version": "1.0.0"}), 422, "validation_failed")
        self.s(post("/releases", FEED, {"package": 5, "version": "1.0.0", "day": 0}), 422, "validation_failed")
        self.s(post("/releases", FEED, {"package": "libz", "version": 5, "day": 0}), 422, "validation_failed")
        self.s(post("/releases", FEED, {"package": None, "version": "1.0.0", "day": 0}), 422, "validation_failed")
        # nothing was released by any of those
        self.s(release("libz", "1.0.0"), 201)

    def test_L28_malformed_body_on_every_post(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        targets = [("/releases", FEED), ("/advisories", FEED), ("/advisories/A1/exploited", FEED),
                   ("/deployments/d1/scans", SCAN), ("/deployments/d1/changes", OPS), ("/tokens", OPS),
                   ("/plans", OPS)]
        for path, tok in targets:
            for raw in (b"{", b"[]", b"null", b'"s"', b""):
                self.s(call("POST", path, tok, raw=raw), 422, "validation_failed")
            self.s(post(path, tok, {}), 422, "validation_failed")

    def test_L29_extra_fields_at_every_level(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        cases = [
            ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 0, "x": 1}),
            ("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [rng(None, None)],
                                   "severity": 1, "likelihood": 1, "day": 0, "extra": True}),
            ("/advisories", FEED, {"advisory_id": "A2", "package": "libz",
                                   "ranges": [{"introduced": None, "fixed": None, "also": 1}],
                                   "severity": 1, "likelihood": 1, "day": 0}),
            ("/advisories/A1/exploited", FEED, {"day": 0, "x": 1}),
            ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [], "x": 1}),
            ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}),
            ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "x": 1}),
            ("/tokens", OPS, {"team_id": "t1", "token": "new", "day": 0, "x": 1}),
            ("/plans", OPS, {"day": 0, "slots": 1, "x": 1}),
        ]
        for path, tok, body in cases:
            self.s(post(path, tok, body), 422, "validation_failed")
        # none of those had an effect
        self.s(release("libz", "1.1.0"), 201)
        self.s(advisory("A2", "libz", [rng(None, None)]), 201)
        self.s(plan(0, 1), 201)

    def test_L30_unknown_path_ids_404(self):
        self.s(get("/deployments/nope", OPS), 404, "not_found")
        self.s(scan("nope", []), 404, "not_found")
        self.s(post("/deployments/nope/changes", OPS, {"day": 0, "criticality": 1}), 404, "not_found")
        self.s(exploited("nope"), 404, "not_found")
        self.s(get("/advisories/nope", OPS), 404, "not_found")

    def test_L24_ids_in_bodies(self):
        for good in ("a", "A1", "a_b.c:d-e", "x" * 64, "0", "-", ".", ":", "_"):
            self.s(advisory(good, "libz", [rng(None, None)]), 201)
        for bad in ("", " ", "a b", "a/b", "x" * 65, "é", "a\n", "a,b", "a#", "a?", "日本", None, 5, ["A"]):
            self.s(advisory(bad, "libz", [rng(None, None)]), 422, "validation_failed")
        self.s(post("/tokens", OPS, {"team_id": "bad id", "token": "n", "day": 0}), 422, "validation_failed")
        self.s(post("/tokens", OPS, {"team_id": "", "token": "n", "day": 0}), 422, "validation_failed")

    def test_L23_package_names(self):
        for good in ("a", "0a", "a-b", "a" * 64, "9", "a0-b1-", "0-0"):
            self.s(release(good, "1.0.0"), 201)
        for bad in ("", "-a", "A", "a_b", "a" * 65, "a.b", "é", "a b", "a/b", "Libz", "a\n", None, 1):
            self.s(release(bad, "1.0.0"), 422, "validation_failed")
            self.s(advisory("X1", bad, [rng(None, None)]), 422, "validation_failed")
        ok(release("libz", "1.0.0"), 201)
        for bad in ("A", "-a", "a_b"):
            self.s(scan("d1", [{"package": bad, "version": "1.0.0"}]), 422, "validation_failed")

    def test_L25_codepoint_ordering_of_ids(self):
        ids = ["d-1", "d.1", "d1", "d10", "d2", "dA", "d_", "da", "d:1"]
        body = fleet(deployments=[{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in ids])
        ok(reset(body), 204)
        ok(release("libz", "1.0.0"), 201)
        adv = ["A-", "A.", "A1", "A10", "A2", "AB", "A_", "Aa", "A:"]
        for a in adv:
            ok(advisory(a, "libz", [rng(None, None)]), 201)
        for i in ids:
            ok(scan(i, pk(libz="1.0.0")), 200)
        got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(limit=500)]
        want = sorted((i, a) for i in ids for a in adv)
        self.assertEqual(got, want)


class Days(T):
    def test_L15_day_must_be_integer_ge_0(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        bads = [-1, 1.5, "1", True, False, None, [], {}, "0", 1e3 + 0.5]
        for bad in bads:
            reqs = [
                post("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": bad}),
                post("/advisories", FEED, {"advisory_id": "B", "package": "libz", "ranges": [rng(None, None)],
                                           "severity": 1, "likelihood": 1, "day": bad}),
                post("/advisories/A1/exploited", FEED, {"day": bad}),
                post("/deployments/d1/scans", SCAN, {"day": bad, "packages": []}),
                post("/deployments/d1/changes", OPS, {"day": bad, "criticality": 2}),
                post("/tokens", OPS, {"team_id": "t1", "token": "nt", "day": bad}),
                post("/plans", OPS, {"day": bad, "slots": 1}),
            ]
            for r in reqs:
                self.s(r, 422, "validation_failed")
        for path, tok, b in [("/releases", FEED, {"package": "libz", "version": "1.1.0"}),
                             ("/advisories/A1/exploited", FEED, {}), ("/plans", OPS, {"slots": 1}),
                             ("/deployments/d1/scans", SCAN, {"packages": []}),
                             ("/deployments/d1/changes", OPS, {"criticality": 2}),
                             ("/tokens", OPS, {"team_id": "t1", "token": "nt"})]:
            self.s(post(path, tok, b), 422, "validation_failed")

    def test_L15_day_zero_ok_and_big_ok(self):
        self.s(release("libz", "1.0.0", 0), 201)
        self.s(release("libz", "1.1.0", 1000000), 201)

    def test_L16_stale_time_on_every_endpoint(self):
        ok(release("libz", "1.0.0", 0), 201)
        ok(advisory("A1", "libz", [rng(None, None)], day=0), 201)
        ok(release("libz", "1.1.0", 20), 201)
        stale = [
            post("/releases", FEED, {"package": "libz", "version": "1.5.0", "day": 9}),
            post("/advisories", FEED, {"advisory_id": "B", "package": "libz", "ranges": [rng(None, None)],
                                       "severity": 1, "likelihood": 1, "day": 9}),
            post("/advisories/A1/exploited", FEED, {"day": 9}),
            post("/deployments/d1/scans", SCAN, {"day": 5, "packages": []}),         # stage 4: 15 below the highest day
            post("/deployments/d1/changes", OPS, {"day": 9, "criticality": 2}),
            post("/tokens", OPS, {"team_id": "t1", "token": "nt", "day": 9}),
            post("/plans", OPS, {"day": 9, "slots": 1}),
        ]
        for r in stale:
            self.s(r, 409, "stale_time")
        # none of them changed anything
        self.s(release("libz", "1.5.0", 20), 201)
        self.s(advisory("B", "libz", [rng(None, None)], day=20), 201)
        self.s(get("/advisories/A1", OPS), 200)
        self.assertIsNone(get("/advisories/A1", OPS).json["advisory"]["exploited_day"])
        self.assertIsNone(deployment("d1").json["deployment"]["last_scan_day"])
        self.assertEqual(deployment("d1").json["deployment"]["criticality"], 3)
        self.s(post("/tokens", OPS, {"team_id": "t1", "token": "nt", "day": 20}), 200)
        self.s(plan(20, 1), 201)

    def test_L16_equal_day_accepted(self):
        self.s(release("libz", "1.0.0", 5), 201)
        self.s(release("libz", "1.1.0", 5), 201)
        self.s(release("libz", "1.2.0", 4), 409, "stale_time")

    def test_L17_day_rises_only_on_success(self):
        ok(release("libz", "1.0.0", 0), 201)
        self.assertEqual(summary()["day"], 0)
        self.s(release("libz", "1.0.0", 100), 409, "already_released")     # state refusal
        self.assertEqual(summary()["day"], 0)
        self.s(release("libz", "BAD", 100), 422)
        self.s(post("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 100, "x": 1}), 422)
        self.s(release("libz", "1.1.0", 100, token="nope"), 401)
        self.s(release("libz", "1.1.0", 100, token=SCAN), 403)
        self.s(exploited("nope", 100), 404)
        self.s(scan("nope", [], 100), 404)
        self.s(scan("d1", pk(libz="9.9.9"), 100), 409, "unknown_release")
        self.s(post("/tokens", OPS, {"team_id": "zz", "token": "q", "day": 100}), 404)
        self.s(post("/tokens", OPS, {"team_id": "t1", "token": FEED, "day": 100}), 409, "token_taken")
        self.assertEqual(summary()["day"], 0)
        self.s(release("libz", "1.1.0", 7), 201)      # lower than 100: would be stale if 100 had been taken
        self.assertEqual(summary()["day"], 7)
        # an idempotent replay does not move it either
        k = uid()
        ok(release("libz", "1.2.0", 8, key=k), 201)
        ok(release("libz", "1.2.0", 8, key=k), 201)
        self.assertEqual(summary()["day"], 8)

    def test_L17_summary_day_follows_each_success_kind(self):
        ok(release("libz", "1.0.0", 1), 201)
        self.assertEqual(summary()["day"], 1)
        ok(advisory("A1", "libz", [rng(None, None)], day=2), 201)
        self.assertEqual(summary()["day"], 2)
        ok(exploited("A1", 3), 200)
        self.assertEqual(summary()["day"], 3)
        ok(scan("d1", pk(libz="1.0.0"), 4), 200)
        self.assertEqual(summary()["day"], 4)
        ok(change("d1", 5, criticality=1), 200)
        self.assertEqual(summary()["day"], 5)
        ok(post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 6}), 200)
        self.assertEqual(summary()["day"], 6)
        ok(plan(7, 1), 201)
        self.assertEqual(summary()["day"], 7)

    def test_L18_windows_use_day_mod_7(self):
        # d1 windows {0,3}: days 0,3,7,10,14,... d2 windows {1,4}
        for v in ("1.0.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")]), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)
        ok(scan("d2", pk(libz="1.0.0")), 200)
        want = {0: {"d1"}, 1: {"d2"}, 2: set(), 3: {"d1"}, 4: {"d2"}, 5: set(), 6: set(), 7: {"d1"}, 8: {"d2"},
                9: set(), 10: {"d1"}, 11: {"d2"}, 14: {"d1"}, 15: {"d2"}, 700: {"d1"}, 701: {"d2"}}
        for day in sorted(want):
            r = ok(plan(day, 10), 201)
            self.assertEqual({u["deployment_id"] for u in r.json["plan"]["upgrades"]}, want[day], f"day {day}")


class Exactness(T):
    def test_L9_integers_exact(self):
        big = 9007199254740993          # 2**53 + 1: a float cannot hold it
        ok(release("libz", "1.0.0", big), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=95, day=big), 201)
        ok(scan("d1", pk(libz="1.0.0"), big), 200)
        e = all_exposures()[0]
        self.assertEqual(e["opened_day"], big)
        self.assertEqual(e["fix_by"], big + 7)
        self.assertEqual(summary()["day"], big)
        self.assertEqual(summary()["risk"], 3 * 95)

    def test_L9_summary_numbers_are_integers_not_floats(self):
        seed_basic()
        r = get("/summary", OPS)
        for k in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
            self.assertRegex(r.text, r'"%s":\s*-?\d+(?=[,}\s])' % k, r.text)

    def test_L9_risk_sum_exact(self):
        ok(release("libz", "1.0.0"), 201)
        for i in range(30):
            ok(advisory(f"A{i:02}", "libz", [rng(None, None)], sev=99, day=0), 201)
            ok(exploited(f"A{i:02}", 0), 200)
        ok(scan("d3", pk(libz="1.0.0")), 200)
        self.assertEqual(summary()["risk"], 30 * 5 * 99 * 10)


class Versions(T):
    def test_L19_valid_versions(self):
        for v in ("0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999", "100000000.0.0", "0.10.0"):
            self.s(release("libz", v), 201)

    def test_L19_invalid_versions_rejected_in_every_place(self):
        ok(release("libz", "1.0.0"), 201)
        for v in BAD_VERSIONS:
            self.s(post("/releases", FEED, {"package": "libz", "version": v, "day": 0}), 422, "validation_failed")
            if v is not None:                                   # null is a valid bound
                self.s(advisory("X", "libz", [rng(v, None)]), 422, "validation_failed")
                self.s(advisory("X", "libz", [rng(None, v)]), 422, "validation_failed")
            self.s(scan("d1", [{"package": "libz", "version": v}]), 422, "validation_failed")
        # nothing slipped in
        self.s(advisory("X", "libz", [rng(None, None)]), 201)
        self.assertEqual(deployment("d1").json["deployment"]["packages"], [])

    def test_L20_numeric_comparison(self):
        for v in ("1.9.0", "1.10.0", "9.9.9", "10.0.0", "2.0.0", "100.0.0", "99999999.0.0", "999999999.0.0"):
            ok(release("libz", v), 201)
        # range [10.0.0, null) must include 10.0.0 and 100.0.0, but not 9.9.9 or 2.0.0
        ok(advisory("A1", "libz", [rng("10.0.0", None)]), 201)
        for i, v in enumerate(("9.9.9", "10.0.0", "100.0.0", "2.0.0", "999999999.0.0")):
            ok(scan("d3", pk(libz=v)), 200)
            inside = v in ("10.0.0", "100.0.0", "999999999.0.0")
            self.assertEqual(len(all_exposures()), 1 if inside else 0, v)
        # 1.9.0 < 1.10.0
        ok(advisory("A2", "libz", [rng("1.10.0", "2.0.0")]), 201)
        ok(scan("d3", pk(libz="1.9.0")), 200)
        self.assertNotIn("A2", [e["advisory_id"] for e in all_exposures()])
        ok(scan("d3", pk(libz="1.10.0")), 200)
        self.assertIn("A2", [e["advisory_id"] for e in all_exposures()])
        # 99999999.0.0 is older than 999999999.0.0
        ok(advisory("A3", "libz", [rng(None, "999999999.0.0")]), 201)
        ok(scan("d3", pk(libz="99999999.0.0")), 200)
        self.assertIn("A3", [e["advisory_id"] for e in all_exposures()])

    def test_L20_plan_picks_newer_numerically(self):
        for v in ("1.2.0", "1.9.0", "1.10.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.2.0", "1.10.0")]), 201)
        ok(scan("d1", pk(libz="1.2.0")), 200)
        up = ok(plan(0, 5), 201).json["plan"]["upgrades"]
        self.assertEqual(up, [{"deployment_id": "d1", "package": "libz", "version": "1.10.0"}])

    def test_L21_range_boundaries(self):
        for v in ("0.9.9", "1.0.0", "1.5.0", "1.9.9", "2.0.0", "2.0.1"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "2.0.0")]), 201)
        want = {"0.9.9": False, "1.0.0": True, "1.5.0": True, "1.9.9": True, "2.0.0": False, "2.0.1": False}
        for v, inside in want.items():
            ok(scan("d1", pk(libz=v)), 200)
            self.assertEqual(len(all_exposures()), 1 if inside else 0, v)

    def test_L21_null_bounds_and_union(self):
        for v in ("0.0.0", "1.0.0", "3.0.0", "5.0.0", "9.0.0"):
            ok(release("libz", v), 201)
        ok(advisory("LOW", "libz", [rng(None, "1.0.0")]), 201)
        ok(advisory("HIGH", "libz", [rng("5.0.0", None)]), 201)
        ok(advisory("ALL", "libz", [rng(None, None)]), 201)
        ok(advisory("TWO", "libz", [rng("1.0.0", "2.0.0"), rng("5.0.0", "6.0.0")]), 201)
        want = {"0.0.0": {"LOW", "ALL"}, "1.0.0": {"ALL", "TWO"}, "3.0.0": {"ALL"},
                "5.0.0": {"HIGH", "ALL", "TWO"}, "9.0.0": {"HIGH", "ALL"}}
        for v, ids in want.items():
            ok(scan("d3", pk(libz=v)), 200)
            self.assertEqual({e["advisory_id"] for e in all_exposures()}, ids, v)

    def test_L21_missing_range_key_or_bad_shape(self):
        for bad in ([{"introduced": "1.0.0"}], [{"fixed": "1.0.0"}], [{}], [], "x", None, [None], [[]],
                    [{"introduced": "1.0.0", "fixed": "2.0.0"}] * 11, [1], {"introduced": None, "fixed": None}):
            self.s(post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": bad,
                                              "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")
        self.s(post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 1,
                                          "likelihood": 1, "day": 0}), 422, "validation_failed")
        ten = [rng(f"{i}.0.0", f"{i}.5.0") for i in range(10)]
        self.s(advisory("A1", "libz", ten), 201)
        self.s(advisory("A2", "libz", [rng(None, None)]), 201)

    def test_L22_introduced_must_be_older_than_fixed(self):
        for a, b in (("1.0.0", "1.0.0"), ("2.0.0", "1.0.0"), ("1.10.0", "1.9.0"), ("0.0.0", "0.0.0")):
            self.s(advisory("A1", "libz", [rng(a, b)]), 422, "validation_failed")
        self.s(advisory("A1", "libz", [rng("1.0.0", "1.0.1")]), 201)
        self.s(advisory("A2", "libz", [rng(None, None)]), 201)
        self.s(advisory("A3", "libz", [rng("5.0.0", "6.0.0"), rng("3.0.0", "1.0.0")]), 422, "validation_failed")
        self.s(advisory("A4", "libz", [rng("0.0.0", None)]), 201)
        self.s(advisory("A5", "libz", [rng(None, "0.0.0")]), 201)


class Order(T):
    """L31: token, permission, path ids, body, repeated key, stale_time, state."""
    RESET = True

    def test_L31_token_before_everything(self):
        r = call("POST", "/releases", None, {"bad": 1}, key=NOKEY)
        self.s(r, 401, "unauthenticated")
        self.s(call("POST", "/deployments/nope/scans", "unknown", {"x": 1}, key=NOKEY), 401)
        self.s(call("POST", "/_test/nope", None, {}, key=NOKEY), 404)

    def test_L31_permission_before_path_ids(self):
        self.s(exploited("nope", 0, token=SCAN), 403, "forbidden")
        self.s(post("/deployments/nope/scans", FEED, {"day": 0, "packages": []}), 403)
        self.s(get("/advisories/nope", T1), 403)
        self.s(get("/deployments/nope", FEED), 403)

    def test_L31_path_ids_before_body(self):
        self.s(post("/deployments/nope/scans", SCAN, {"bad": 1}), 404, "not_found")
        self.s(call("POST", "/deployments/nope/changes", OPS, raw=b"{"), 404, "not_found")
        self.s(post("/advisories/nope/exploited", FEED, {"day": "x"}), 404, "not_found")
        self.s(call("POST", "/deployments/nope/scans", SCAN, {"day": 0, "packages": []}, key=NOKEY), 404)

    def test_L31_body_before_stale_time(self):
        ok(release("libz", "1.0.0", 5), 201)
        self.s(post("/releases", FEED, {"package": "libz", "version": "BAD", "day": 1}), 422, "validation_failed")
        self.s(post("/plans", OPS, {"day": 1, "slots": -1}), 422, "validation_failed")
        self.s(call("POST", "/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 1}, key=NOKEY),
               422, "validation_failed")

    def test_L31_stale_time_before_state(self):
        ok(release("libz", "1.0.0", 5), 201)
        self.s(release("libz", "1.0.0", 1), 409, "stale_time")              # not already_released
        self.s(exploited("A-none-yet", 1), 404)                              # 404 path comes first
        ok(advisory("A1", "libz", [rng(None, None)], day=5), 201)
        ok(release("libz", "2.0.0", 30), 201)                              # stage 4: a scan may be 14 days late
        self.s(scan("d1", pk(libz="9.9.9"), 5), 409, "stale_time")         # not unknown_release
        ok(exploited("A1", 30), 200)
        self.s(exploited("A1", 2), 409, "stale_time")                        # not already_exploited
        ok(plan(30, 1), 201)
        self.s(plan(3, 1), 409, "stale_time")                                # not already_planned
        self.s(post("/tokens", OPS, {"team_id": "t1", "token": FEED, "day": 1}), 409, "stale_time")  # not token_taken
        self.s(post("/tokens", OPS, {"team_id": "nope", "token": "zzz", "day": 1}), 409, "stale_time")  # not 404

    def test_L31_state_404_after_stale_check_passes(self):
        self.s(post("/tokens", OPS, {"team_id": "nope", "token": "zzz", "day": 0}), 404, "not_found")

    def test_L31_repeated_key_before_stale(self):
        k = uid()
        ok(release("libz", "1.0.0", 5, key=k), 201)
        ok(release("libz", "1.1.0", 9), 201)
        self.s(release("libz", "1.0.0", 5, key=k), 201)                      # replay, not stale_time
        self.s(release("libz", "1.0.1", 2, key=k), 409, "idempotency_key_reuse")   # reuse, not stale_time

    def test_L31_invalid_body_before_repeated_key(self):
        k = uid()
        ok(release("libz", "1.0.0", 0, key=k), 201)
        self.s(post("/releases", FEED, {"package": "libz", "version": "BAD", "day": 0}, key=k), 422, "validation_failed")

    def test_L31_key_header_is_part_of_body_step(self):
        self.s(call("POST", "/deployments/nope/scans", SCAN, {"day": 0, "packages": []}, key=NOKEY), 404)
        self.s(call("POST", "/releases", None, {"package": "libz", "version": "1.0.0", "day": 0}, key=NOKEY), 401)
        self.s(call("POST", "/releases", SCAN, {"package": "libz", "version": "1.0.0", "day": 0}, key=NOKEY), 403)
        self.s(call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}, key=NOKEY), 422)


class ResetContract(T):
    RESET = False

    def invalid(self, body, why):
        ok(reset(), 204)
        ok(release("libz", "1.0.0", 3), 201)
        r = reset(body)
        self.s(r, 422, "validation_failed")
        # nothing changed: release still there, day kept, tokens kept
        self.s(release("libz", "1.0.0", 3), 409, "already_released")
        self.assertEqual(summary()["day"], 3, why)
        self.s(get("/deployments/d3", OPS), 200)

    def test_L32_reset_204_and_replaces(self):
        ok(release("libz", "1.0.0", 3), 201)
        self.s(reset(), 204)
        self.s(release("libz", "1.0.0", 0), 201)
        self.assertEqual(summary()["day"], 0)

    def test_L32_invalid_reset_changes_nothing(self):
        self.invalid({"teams": []}, "missing keys")
        self.invalid([], "array")
        self.invalid("x", "string")
        ok(reset(), 204)
        self.s(call("POST", "/_test/reset", None, raw=b"null", key=NOKEY), 422, "validation_failed")
        self.s(get("/deployments/d3", OPS), 200)

    def test_L32_unparseable_reset(self):
        ok(reset(), 204)
        ok(release("libz", "1.0.0", 3), 201)
        self.s(call("POST", "/_test/reset", None, raw=b"{", key=NOKEY), 422, "validation_failed")
        self.s(release("libz", "1.0.0", 3), 409, "already_released")

    def test_L33_reset_validation_matrix(self):
        b = fleet
        d = lambda **k: {"deployment_id": "d9", "team_id": "t1", "criticality": 3, "windows": [0], **k}
        cases = {
            "no feed_token": {k: v for k, v in b().items() if k != "feed_token"},
            "no scanner_token": {k: v for k, v in b().items() if k != "scanner_token"},
            "no ops_token": {k: v for k, v in b().items() if k != "ops_token"},
            "no teams": {k: v for k, v in b().items() if k != "teams"},
            "no deployments": {k: v for k, v in b().items() if k != "deployments"},
            "extra top": b(extra=1),
            "empty feed": b(feed_token=""),
            "int ops": b(ops_token=5),
            "null scanner": b(scanner_token=None),
            "dup team id": b(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]),
            "dup team token": b(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t2", "token": "a"}]),
            "team token = feed": b(teams=[{"team_id": "t1", "token": FEED}, {"team_id": "t2", "token": "b"}]),
            "feed = scanner": b(scanner_token=FEED),
            "ops = scanner": b(ops_token=SCAN),
            "team extra key": b(teams=[{"team_id": "t1", "token": "a", "x": 1}, {"team_id": "t2", "token": "b"}]),
            "team no token": b(teams=[{"team_id": "t1"}, {"team_id": "t2", "token": "b"}]),
            "team empty token": b(teams=[{"team_id": "t1", "token": ""}, {"team_id": "t2", "token": "b"}]),
            "team bad id": b(teams=[{"team_id": "t 1", "token": "a"}, {"team_id": "t2", "token": "b"}]),
            "team id 65": b(teams=[{"team_id": "t" * 65, "token": "a"}, {"team_id": "t2", "token": "b"}]),
            "dup dep": b(deployments=[d(), d()]),
            "dep unknown team": b(deployments=[d(team_id="zz")]),
            "dep extra": b(deployments=[d(extra=1)]),
            "dep no windows": b(deployments=[{k: v for k, v in d().items() if k != "windows"}]),
            "dep no crit": b(deployments=[{k: v for k, v in d().items() if k != "criticality"}]),
            "dep no team": b(deployments=[{k: v for k, v in d().items() if k != "team_id"}]),
            "dep bad id": b(deployments=[d(deployment_id="a b")]),
            "dep id slash": b(deployments=[d(deployment_id="a/b")]),
            "dep id empty": b(deployments=[d(deployment_id="")]),
            "dep id 65": b(deployments=[d(deployment_id="d" * 65)]),
            "crit 0": b(deployments=[d(criticality=0)]),
            "crit 6": b(deployments=[d(criticality=6)]),
            "crit str": b(deployments=[d(criticality="3")]),
            "crit float": b(deployments=[d(criticality=3.5)]),
            "crit bool": b(deployments=[d(criticality=True)]),
            "crit null": b(deployments=[d(criticality=None)]),
            "windows empty": b(deployments=[d(windows=[])]),
            "windows 7": b(deployments=[d(windows=[7])]),
            "windows -1": b(deployments=[d(windows=[-1])]),
            "windows dup": b(deployments=[d(windows=[1, 1])]),
            "windows str": b(deployments=[d(windows=["1"])]),
            "windows float": b(deployments=[d(windows=[1.5])]),
            "windows bool": b(deployments=[d(windows=[True])]),
            "windows not list": b(deployments=[d(windows=3)]),
            "windows null": b(deployments=[d(windows=None)]),
            "teams not list": b(teams={"t1": "a"}),
            "deployments not list": b(deployments={}),
            "dep not object": b(deployments=["d1"]),
        }
        for why, body in cases.items():
            self.invalid(body, why)

    def test_L33_valid_reset_variants(self):
        ok_body = fleet(deployments=[
            {"deployment_id": "x" * 64, "team_id": "t1", "criticality": 1, "windows": [6]},
            {"deployment_id": "a_b.c:d-e", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
        self.s(reset(ok_body), 204)
        self.s(get("/deployments/" + "x" * 64, OPS), 200)
        self.s(get("/deployments/a_b.c:d-e", OPS), 200)
        self.s(reset(fleet(deployments=[])), 204)
        self.s(reset(fleet(teams=[{"team_id": "tt", "token": "weird token é ~!"}], deployments=[
            {"deployment_id": "q", "team_id": "tt", "criticality": 2, "windows": [3]}])), 204)
        self.s(get("/deployments/q", "weird token é ~!") if False else get("/deployments/q", OPS), 200)

    def test_L34_reset_clears_everything(self):
        ok(reset(), 204)
        seed_basic(day=4)
        k = uid()
        ok(plan(5, 1, key=k), 201)
        ok(exploited("A1", 7), 200)
        ok(post("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 7}), 200)
        ok(change("d1", 8, criticality=1), 200)
        self.s(reset(), 204)
        self.assertEqual(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(all_exposures(), [])
        self.s(get("/advisories/A1", OPS), 404)
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"], d["criticality"], d["windows"]), ([], None, 3, [0, 3]))
        self.s(release("libz", "1.0.0", 0), 201)             # day is 0 again, release gone
        self.s(plan(5, 1, key=k, token=OPS), 201)           # same key is a fresh request (records gone)
        self.s(get("/health"), 200)
        # tokens: rotated feed token no longer valid; the original feed token is again valid and not "held" by another
        self.s(release("libz", "2.0.0", 5, token="feed-new"), 401)
        self.s(post("/tokens", OPS, {"role": "scanner", "token": "feed-new", "day": 6}), 200)   # not held any more

    def test_L34_reset_state_with_different_fleet(self):
        ok(reset(), 204)
        ok(reset(fleet(teams=[{"team_id": "z1", "token": "zz1"}],
                       deployments=[{"deployment_id": "z", "team_id": "z1", "criticality": 1, "windows": [0]}],
                       feed_token="F", scanner_token="S", ops_token="O")), 204)
        self.s(get("/deployments/d1", OPS), 401)
        self.s(get("/deployments/d1", "O"), 404)
        self.s(get("/deployments/z", "zz1"), 200)
        ok(reset(), 204)


class Routing(T):
    def test_L35_unknown_route_404(self):
        for p in ("/nope", "/deployments", "/deployments/d1/unknown", "/", "/advisories", "/plans/1"):
            r = get(p, OPS)
            self.assertIn(r.status, (404, 405), p)
            self.assertEqual(r.code, "not_found" if r.status == 404 else r.code)
        r = get("/nope", OPS)
        self.s(r, 404, "not_found")
        r = call("POST", "/nope", OPS, {})
        self.s(r, 404, "not_found")

    def test_L35_wrong_method_405(self):
        for method, path in (("GET", "/releases"), ("GET", "/plans"), ("GET", "/tokens"), ("GET", "/advisories"),
                             ("DELETE", "/deployments/d1"), ("PUT", "/releases"), ("POST", "/health"),
                             ("POST", "/summary"), ("POST", "/exposures"), ("GET", "/deployments/d1/scans"),
                             ("DELETE", "/advisories/A1"), ("PATCH", "/deployments/d1")):
            r = call(method, path, OPS, {} if method != "GET" else None, key=NOKEY)
            self.s(r, 405)
            self.assertEqual(sorted((r.json or {}).get("error", {})), ["code", "message"], r)
