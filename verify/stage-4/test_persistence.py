"""State survives a restart with no chance to shut down: L14, L80, L12 (restart side)."""
from lib import *


def snapshot():
    """Everything an HTTP client can see, as one comparable value."""
    out = {"summary": summary(), "exposures": all_exposures(limit=500)}
    for d in ("d1", "d2", "d3"):
        out[d] = deployment(d).json
    for a in ("A1", "A2"):
        out[a] = get(f"/advisories/{a}", OPS).json
    return out


def build_state():
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        ok(release("libz", v, 1), 201)
    ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 95, 300, 2), 201)
    ok(advisory("A2", "libz", [rng(None, "1.1.0")], 20, 10, 2), 201)
    ok(scan("d1", pk(libz="1.0.0"), 3), 200)
    ok(scan("d3", pk(libz="1.1.0"), 3), 200)
    ok(exploited("A1", 4), 200)
    ok(change("d3", 5, criticality=2, windows=[6]), 200)
    ok(post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 6}), 200)
    ok(post("/tokens", OPS, {"team_id": "t1", "token": "t1-2", "day": 6}), 200)


class Kill(T):
    def test_L14_every_kind_of_write_survives_sigkill(self):
        ok(release("libz", "1.0.0", 1), 201)
        kill_and_start()
        self.s(release("libz", "1.0.0", 1), 409, "already_released")
        ok(advisory("A1", "libz", [rng(None, None)], 50, 5, 2), 201)
        kill_and_start()
        self.s(advisory("A1", "libz", [rng(None, None)], 50, 5, 2), 409, "already_exists")
        ok(scan("d1", pk(libz="1.0.0"), 3), 200)
        kill_and_start()
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), (pk(libz="1.0.0"), 3))
        self.assertEqual([e["advisory_id"] for e in all_exposures()], ["A1"])
        ok(exploited("A1", 4), 200)
        kill_and_start()
        self.s(exploited("A1", 5), 409, "already_exploited")
        self.assertTrue(all_exposures()[0]["exploited"])
        ok(change("d1", 5, criticality=1, windows=[2, 5]), 200)
        kill_and_start()
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["criticality"], d["windows"]), (1, [2, 5]))
        ok(plan(6, 2), 201)
        kill_and_start()
        self.s(plan(6, 2), 409, "already_planned")
        self.assertEqual(summary()["day"], 6)
        self.s(release("libz", "2.0.0", 5), 409, "stale_time")
        ok(post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 7}), 200)
        kill_and_start()
        self.s(scan("d1", [], 7, token=SCAN), 401)
        self.s(scan("d1", [], 7, token="scan-2"), 200)
        self.s(post("/tokens", OPS, {"team_id": "t2", "token": SCAN, "day": 7}), 409, "token_taken")

    def test_L14_full_snapshot_identical_after_kill(self):
        build_state()
        before = snapshot()
        kill_and_start()
        self.assertEqual(snapshot(), before)
        kill_and_start()
        self.assertEqual(snapshot(), before)
        self.s(release("libz", "1.0.0", 6, token="feed-2"), 409, "already_released")

    def test_L14_write_in_flight_kill_keeps_every_acknowledged_write(self):
        ok(release("libz", "1.0.0", 0), 201)
        acked = []
        done = threading.Event()

        def writer(i):
            r = None
            try:
                r = call("POST", "/releases", FEED, {"package": f"p{i}", "version": "1.0.0", "day": 0}, timeout=3)
            except OSError:
                return
            if r.status == 201:
                acked.append(i)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(60)]
        for t in threads:
            t.start()
        time.sleep(0.15)
        kill_and_start()
        for t in threads:
            t.join()
        self.assertTrue(acked, "no write was acknowledged before the kill")
        for i in acked:
            self.s(release(f"p{i}", "1.0.0", 0), 409, "already_released")

    def test_L14_graceful_restart_keeps_state(self):
        build_state()
        before = snapshot()
        graceful_restart()
        self.assertEqual(snapshot(), before)

    def test_L14_reset_state_is_what_survives(self):
        build_state()
        ok(reset(fleet(feed_token="F2")), 204)
        kill_and_start()
        self.s(get("/summary", OPS), 200)
        self.assertEqual(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.s(release("libz", "1.0.0", 0, token=FEED), 401)
        self.s(release("libz", "1.0.0", 0, token="F2"), 201)

    def test_L14_highest_day_survives(self):
        ok(release("libz", "1.0.0", 77), 201)
        kill_and_start()
        self.assertEqual(summary()["day"], 77)
        self.s(release("libz", "1.1.0", 76), 409, "stale_time")
        self.s(release("libz", "1.1.0", 77), 201)

    def test_L14_acknowledged_refusal_is_not_a_write(self):
        ok(release("libz", "1.0.0", 3), 201)
        self.s(release("libz", "1.0.0", 90), 409, "already_released")
        kill_and_start()
        self.assertEqual(summary()["day"], 3)

    def test_L12_health_within_60s_after_restart(self):
        build_state()
        t = kill_and_start()
        self.assertLess(t, 60.0)
        env = os.environ.get("EXPOSURE_STARTUP_SECONDS")
        if env:
            self.assertLess(float(env), 60.0, "first healthy response after docker run")


class Replay(T):
    def test_L80_keys_and_stored_responses_survive_kill(self):
        ok(advisory("A1", "libz", [rng(None, None)], 50, 5, 0), 201)
        keys = {}
        reqs = [
            ("rel", lambda k: release("libz", "1.0.0", 1, key=k)),
            ("adv", lambda k: advisory("B1", "libz", [rng("1.0.0", "2.0.0")], 5, 5, 1, key=k)),
            ("exp", lambda k: exploited("A1", 1, key=k)),
            ("scan", lambda k: scan("d1", pk(libz="1.0.0"), 1, key=k)),
            ("chg", lambda k: post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key=k)),
            ("tok", lambda k: post("/tokens", OPS, {"team_id": "t2", "token": "t2-new", "day": 1}, key=k)),
            ("plan", lambda k: plan(1, 2, key=k)),
            ("refusal", lambda k: release("libz", "1.0.0", 1, key=k)),      # already_released
            ("stale", lambda k: release("libz", "3.0.0", 0, key=k)),        # stale_time
        ]
        first = {}
        for name, f in reqs:
            keys[name] = uid()
            first[name] = f(keys[name])
        self.assertEqual([first[n].status for n, _ in reqs], [201, 201, 200, 200, 200, 200, 201, 409, 409])
        kill_and_start()
        for name, f in reqs:
            again = f(keys[name])
            self.assertEqual((again.status, again.json), (first[name].status, first[name].json), name)
        # nothing was applied twice
        self.assertEqual(len(all_exposures()), 2 if True else 0)

    def test_L80_key_reuse_detected_after_restart(self):
        k = uid()
        ok(release("libz", "1.0.0", 0, key=k), 201)
        kill_and_start()
        self.s(release("libz", "1.0.1", 0, key=k), 409, "idempotency_key_reuse")
        self.s(advisory("A", "libz", [rng(None, None)], key=k), 409, "idempotency_key_reuse")

    def test_L80_replay_after_restart_beats_stale_and_state(self):
        k = uid()
        a = ok(release("libz", "1.0.0", 1, key=k), 201)
        ok(release("libz", "1.1.0", 50), 201)
        kill_and_start()
        again = call("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}, key=k)
        self.assertEqual((again.status, again.json), (201, a.json))

    def test_L80_replay_after_token_rotation_and_restart(self):
        k = uid()
        a = ok(release("libz", "1.0.0", 0, key=k), 201)
        ok(post("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 0}), 200)
        kill_and_start()
        again = release("libz", "1.0.0", 0, key=k, token="feed-new")
        self.assertEqual((again.status, again.json), (201, a.json))

    def test_L80_graceful_restart_too(self):
        k = uid()
        a = ok(plan(2, 3, key=k), 201)
        graceful_restart()
        again = plan(2, 3, key=k)
        self.assertEqual((again.status, again.json), (201, a.json))
        self.s(plan(2, 3), 409, "already_planned")

    def test_L80_unstored_responses_stay_unstored_after_restart(self):
        k = uid()
        self.s(post("/releases", FEED, {"package": "libz", "version": "BAD", "day": 0}, key=k), 422)
        kill_and_start()
        self.s(release("libz", "1.0.0", 0, key=k), 201)
