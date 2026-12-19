"""§5 callers and tokens: L36-L43."""
from lib import *


def endpoints():
    """(label, method, path, body or None, allowed callers) with bodies valid on a fresh fixture at day 0."""
    return [
        ("release", "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, {"feed"}),
        ("advisory", "POST", "/advisories", {"advisory_id": "A9", "package": "libz", "ranges": [rng(None, None)],
                                             "severity": 1, "likelihood": 1, "day": 0}, {"feed"}),
        ("exploited", "POST", "/advisories/A1/exploited", {"day": 0}, {"feed"}),
        ("scan", "POST", "/deployments/d1/scans", {"day": 0, "packages": []}, {"scanner"}),
        ("change", "POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, {"ops"}),
        ("tokens", "POST", "/tokens", {"team_id": "t2", "token": "fresh-{n}", "day": 0}, {"ops"}),
        ("plan", "POST", "/plans", {"day": 0, "slots": 1}, {"ops"}),
        ("get deployment", "GET", "/deployments/d1", None, {"team", "ops"}),
        ("get exposures", "GET", "/exposures", None, {"team", "ops"}),
        ("get advisory", "GET", "/advisories/A1", None, {"ops"}),
        ("get summary", "GET", "/summary", None, {"ops"}),
    ]


CALLERS = {"feed": FEED, "scanner": SCAN, "team": T1, "ops": OPS}


def prep():
    ok(release("libz", "1.0.0"), 201)
    ok(advisory("A1", "libz", [rng(None, None)]), 201)


class Auth(T):
    def setUp(self):
        super().setUp()
        prep()

    def test_L36_missing_token_401_everywhere(self):
        for label, m, path, body, _ in endpoints():
            r = call(m, path, None, body, key=uid())
            self.s(r, 401, "unauthenticated")

    def test_L36_malformed_and_unknown_tokens_401(self):
        for label, m, path, body, _ in endpoints():
            for hdr in ({"Authorization": "Bearer nope"}, {"Authorization": "Bearer "}, {"Authorization": "Bearer"},
                        {"Authorization": FEED}, {"Authorization": "Basic " + FEED}, {"Authorization": "Token " + FEED},
                        {"Authorization": f"Bearer {FEED} "}, {"Authorization": f"Bearer {FEED}x"},
                        {"Authorization": f"Bearer {FEED[:-1]}"}, {"Authorization": "Bearer " + FEED.upper()},
                        {"Authorization": ""}):
                r = call(m, path, None, body, headers=hdr, key=uid())
                self.s(r, 401, "unauthenticated")

    def test_L36_401_wins_over_404_and_422(self):
        self.s(call("GET", "/deployments/nope", None), 401)
        self.s(call("GET", "/advisories/nope", None), 401)
        self.s(call("POST", "/releases", None, {"junk": 1}, key=NOKEY), 401)
        self.s(call("POST", "/deployments/nope/scans", "zzz", {"junk": 1}), 401)
        self.s(call("GET", "/exposures?limit=0", None), 401)

    def test_L36_health_and_test_endpoints_need_no_token(self):
        self.s(get("/health"), 200)
        self.s(call("GET", "/_test/export", key=NOKEY), 200)

    def test_L37_permission_matrix(self):
        n = 0
        for label, m, path, body, allowed in endpoints():
            for caller, tok in CALLERS.items():
                n += 1
                b = None if body is None else json.loads(json.dumps(body).replace("{n}", str(n)))
                r = call(m, path, tok, b, key=uid())
                if caller in allowed:
                    self.assertNotIn(r.status, (401, 403), f"{caller} should reach {label}: {r!r}")
                else:
                    self.s(r, 403, "forbidden")

    def test_L37_each_caller_succeeds_where_allowed(self):
        ok(release("libz", "1.1.0", 0, token=FEED), 201)
        ok(scan("d1", pk(libz="1.0.0"), 0, token=SCAN), 200)
        ok(plan(0, 1, token=OPS), 201)
        ok(get("/deployments/d1", T1), 200)
        ok(get("/exposures", T1), 200)
        ok(get("/summary", OPS), 200)

    def test_L37_ops_cannot_publish_or_scan(self):
        self.s(release("libz", "2.0.0", token=OPS), 403, "forbidden")
        self.s(scan("d1", [], token=OPS), 403, "forbidden")
        self.s(exploited("A1", token=OPS), 403, "forbidden")
        self.s(advisory("A8", "libz", [rng(None, None)], token=OPS), 403, "forbidden")

    def test_L37_feed_and_scanner_cannot_read_or_plan(self):
        for tok in (FEED, SCAN):
            self.s(get("/summary", tok), 403)
            self.s(get("/exposures", tok), 403)
            self.s(get("/deployments/d1", tok), 403)
            self.s(get("/advisories/A1", tok), 403)
            self.s(plan(0, 1, token=tok), 403)
            self.s(post("/tokens", tok, {"role": "feed", "token": "zz", "day": 0}), 403)
            self.s(change("d1", 0, criticality=1) if False else post("/deployments/d1/changes", tok,
                                                                       {"day": 0, "criticality": 1}), 403)

    def test_L37_team_cannot_do_anything_but_read_own(self):
        self.s(release("libz", "2.0.0", token=T1), 403)
        self.s(scan("d1", [], token=T1), 403)
        self.s(plan(0, 1, token=T1), 403)
        self.s(get("/summary", T1), 403)
        self.s(get("/advisories/A1", T1), 403)
        self.s(post("/tokens", T1, {"team_id": "t1", "token": "zz", "day": 0}), 403)
        self.s(post("/deployments/d1/changes", T1, {"day": 0, "criticality": 1}), 403)

    def test_L37_forbidden_has_no_effect_and_no_day(self):
        self.s(release("libz", "2.0.0", 50, token=T1), 403)
        self.assertEqual(summary()["day"], 0)
        self.s(release("libz", "2.0.0", 0), 201)

    def test_L38_other_teams_deployment_is_404(self):
        self.s(get("/deployments/d3", T1), 404, "not_found")      # d3 belongs to t2
        self.s(get("/deployments/d1", T2), 404, "not_found")
        self.s(get("/deployments/d2", T2), 404, "not_found")
        self.s(get("/deployments/d1", T1), 200)
        self.s(get("/deployments/d2", T1), 200)
        self.s(get("/deployments/d3", T2), 200)
        self.s(get("/deployments/d3", OPS), 200)
        self.s(get("/deployments/zzz", T1), 404, "not_found")

    def test_L38_exposures_filter_404_for_other_team(self):
        self.s(exposures(T1, deployment_id="d3"), 404, "not_found")
        self.s(exposures(T2, deployment_id="d1"), 404, "not_found")
        self.s(exposures(T1, deployment_id="nope"), 404, "not_found")
        self.s(exposures(T1, deployment_id="d1"), 200)
        self.s(exposures(OPS, deployment_id="d3"), 200)
        self.s(exposures(OPS, deployment_id="nope"), 404, "not_found")


class Tokens(T):
    def tok(self, day=0, **body):
        return post("/tokens", OPS, {"day": day, **body})

    def test_L39_exactly_one_of_role_or_team(self):
        self.s(self.tok(token="n1", team_id="t1", role="feed"), 422, "validation_failed")
        self.s(self.tok(token="n1"), 422, "validation_failed")
        self.s(self.tok(token="n1", role="ops"), 422, "validation_failed")
        self.s(self.tok(token="n1", role="team"), 422, "validation_failed")
        self.s(self.tok(token="n1", role="FEED"), 422, "validation_failed")
        self.s(self.tok(token="n1", role=None), 422, "validation_failed")
        self.s(self.tok(token="n1", role=["feed"]), 422, "validation_failed")
        self.s(self.tok(token="n1", role="feed", feed=True), 422, "validation_failed")
        self.s(self.tok(token="n1", role="feed", scanner=True), 422, "validation_failed")
        self.s(self.tok(token="n1", team_id="t1", extra=1), 422, "validation_failed")
        self.s(self.tok(token="n1", team_id=5), 422, "validation_failed")
        self.s(self.tok(token="n1", team_id="bad id"), 422, "validation_failed")
        self.s(self.tok(token="", team_id="t1"), 422, "validation_failed")
        self.s(self.tok(token=5, team_id="t1"), 422, "validation_failed")
        self.s(self.tok(token=None, team_id="t1"), 422, "validation_failed")
        self.s(post("/tokens", OPS, {"team_id": "t1", "token": "n1"}), 422, "validation_failed")
        # all of that changed nothing: the original tokens still work and "n1" is not held
        self.s(get("/deployments/d1", T1), 200)
        self.s(self.tok(token="n1", role="feed"), 200)

    def test_L39_role_scanner_and_feed_accepted(self):
        self.s(self.tok(token="n-feed", role="feed"), 200)
        self.s(self.tok(token="n-scan", role="scanner"), 200)
        self.s(self.tok(token="n-team", team_id="t2"), 200)

    def test_L40_unknown_team_404_after_stale(self):
        self.s(self.tok(token="n1", team_id="nope"), 404, "not_found")
        ok(release("libz", "1.0.0", 5), 201)
        self.s(self.tok(day=1, token="n1", team_id="nope"), 409, "stale_time")
        self.s(self.tok(day=1, token="n1", team_id="t1"), 409, "stale_time")
        # a refused call does not hold the token
        self.s(self.tok(day=5, token="n1", team_id="t1"), 200)

    def test_L41_token_taken_by_any_holder(self):
        for held in (FEED, SCAN, OPS, T1, T2):
            self.s(self.tok(token=held, role="feed"), 409, "token_taken")
            self.s(self.tok(token=held, team_id="t1"), 409, "token_taken")
        self.s(self.tok(token="mine", team_id="t1"), 200)
        self.s(self.tok(token="mine", team_id="t1"), 409, "token_taken")     # own current token too
        self.s(self.tok(token="mine", team_id="t2"), 409, "token_taken")

    def test_L41_historic_tokens_stay_taken(self):
        ok(self.tok(token="f2", role="feed"), 200)
        # FEED was held by feed, now replaced; nobody may take it
        for who in ({"role": "scanner"}, {"team_id": "t1"}, {"role": "feed"}):
            self.s(self.tok(token=FEED, **who), 409, "token_taken")
        ok(self.tok(token="f3", role="feed"), 200)
        self.s(self.tok(token="f2", team_id="t2"), 409, "token_taken")      # f2 held earlier, replaced by f3
        self.s(self.tok(token="f2", role="feed"), 409, "token_taken")      # even by its former holder
        ok(self.tok(token="t1b", team_id="t1"), 200)
        self.s(self.tok(token=T1, role="scanner"), 409, "token_taken")
        self.s(self.tok(token=T1, team_id="t1"), 409, "token_taken")

    def test_L41_token_taken_does_not_rise_day(self):
        self.s(self.tok(day=40, token=OPS, role="feed"), 409, "token_taken")
        self.assertEqual(summary()["day"], 0)

    def test_L42_old_token_unknown_new_one_acts(self):
        ok(self.tok(token="feed2", role="feed"), 200)
        self.s(release("libz", "1.0.0", token=FEED), 401, "unauthenticated")
        self.s(release("libz", "1.0.0", token="feed2"), 201)
        ok(self.tok(token="scan2", role="scanner"), 200)
        self.s(scan("d1", [], token=SCAN), 401)
        self.s(scan("d1", [], token="scan2"), 200)
        self.s(scan("d1", [], token="feed2"), 403)       # new feed token is a feed token only
        ok(self.tok(token="team1b", team_id="t1"), 200)
        self.s(get("/deployments/d1", T1), 401)
        self.s(get("/deployments/d1", "team1b"), 200)
        self.s(get("/deployments/d3", "team1b"), 404)
        self.s(get("/deployments/d3", T2), 200)           # other team untouched
        self.s(get("/summary", "team1b"), 403)

    def test_L42_ops_token_not_rotatable_but_ops_still_works(self):
        ok(self.tok(token="x1", team_id="t1"), 200)
        ok(self.tok(token="x2", team_id="t1"), 200)
        self.s(get("/deployments/d1", "x1"), 401)
        self.s(get("/deployments/d1", "x2"), 200)

    def test_L42_keys_and_data_kept_across_rotation(self):
        k = uid()
        ok(release("libz", "1.0.0", 0, key=k), 201)
        ok(self.tok(token="f2", role="feed"), 200)
        self.s(release("libz", "1.0.0", 0, key=k, token="f2"), 201)              # replay, scoped to the caller
        self.s(release("libz", "1.0.0", 0, key=uid(), token="f2"), 409, "already_released")
        self.s(release("libz", "1.0.1", 0, key=k, token="f2"), 409, "idempotency_key_reuse")

    def test_L43_response_shape(self):
        r = ok(self.tok(day=12, token="secret-new-1", team_id="t1"), 200)
        self.assertEqual(r.json, {"token": {"team_id": "t1", "day": 12}})
        self.assertNotIn("secret-new-1", r.text)
        r = ok(self.tok(day=13, token="secret-new-2", role="feed"), 200)
        self.assertEqual(r.json, {"token": {"role": "feed", "day": 13}})
        self.assertNotIn("secret-new-2", r.text)
        r = ok(self.tok(day=13, token="secret-new-3", role="scanner"), 200)
        self.assertEqual(r.json, {"token": {"role": "scanner", "day": 13}})
