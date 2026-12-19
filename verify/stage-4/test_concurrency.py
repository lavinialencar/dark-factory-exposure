"""L8: 50 requests in flight, state changes atomic and serialised."""
from collections import Counter

from lib import *


def tally(rs):
    return Counter((r.status, r.code) for r in rs)


class Concurrent(T):
    def test_L8_same_release_fifty_times(self):
        rs = parallel([lambda: release("libz", "1.0.0", 0) for _ in range(50)])
        self.assertEqual(tally(rs), Counter({(201, None): 1, (409, "already_released"): 49}))

    def test_L8_same_key_fifty_times_one_effect(self):
        k = uid()
        rs = parallel([lambda: release("libz", "1.0.0", 0, key=k) for _ in range(50)])
        self.assertEqual({(r.status, json.dumps(r.json, sort_keys=True)) for r in rs}.__len__(), 1, tally(rs))
        self.assertEqual(rs[0].status, 201)
        self.s(release("libz", "1.0.0", 0), 409, "already_released")

    def test_L8_same_key_different_bodies(self):
        k = uid()
        rs = parallel([(lambda i=i: release("libz", f"1.{i}.0", 0, key=k)) for i in range(50)])
        t = tally(rs)
        self.assertEqual(t[(201, None)], 1, t)
        self.assertEqual(t[(409, "idempotency_key_reuse")], 49, t)

    def test_L8_same_advisory_fifty_times(self):
        rs = parallel([lambda: advisory("A1", "libz", [rng(None, None)]) for _ in range(50)])
        self.assertEqual(tally(rs), Counter({(201, None): 1, (409, "already_exists"): 49}))

    def test_L8_exploited_fifty_times(self):
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        rs = parallel([lambda: exploited("A1", 1) for _ in range(50)])
        self.assertEqual(tally(rs), Counter({(200, None): 1, (409, "already_exploited"): 49}))

    def test_L8_one_plan_per_day(self):
        ok(release("libz", "1.0.0"), 201)
        rs = parallel([(lambda i=i: plan(0, i)) for i in range(50)])
        self.assertEqual(tally(rs), Counter({(201, None): 1, (409, "already_planned"): 49}))

    def test_L8_one_holder_per_token(self):
        bodies = [{"role": "feed"}, {"role": "scanner"}, {"team_id": "t1"}, {"team_id": "t2"}]
        rs = parallel([(lambda i=i: post("/tokens", OPS, {"token": "contested", "day": 0, **bodies[i % 4]}))
                       for i in range(50)])
        t = tally(rs)
        self.assertEqual(t, Counter({(200, None): 1, (409, "token_taken"): 49}))

    def test_L8_scans_of_one_deployment_never_merge(self):
        for p in ("liba", "libb", "libc"):
            ok(release(p, "1.0.0"), 201)
            ok(advisory("A-" + p, p, [rng(None, None)]), 201)
        lists = [pk(liba="1.0.0"), pk(libb="1.0.0"), pk(libc="1.0.0"), pk(liba="1.0.0", libb="1.0.0"), []]
        parallel([(lambda i=i: scan("d1", lists[i % 5], 0)) for i in range(50)])
        d = deployment("d1").json["deployment"]
        self.assertIn(d["packages"], lists)
        have = {e["package"] for e in all_exposures()}
        self.assertEqual(have, {p["package"] for p in d["packages"]})
        self.assertEqual(summary()["open_exposures"], len(d["packages"]))

    def test_L8_parallel_scans_different_deployments_then_consistent(self):
        deps = [{"deployment_id": f"d{i:02}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]} for i in range(50)]
        ok(reset(fleet(deployments=deps)), 204)
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], 50), 201)
        rs = parallel([(lambda i=i: scan(f"d{i:02}", pk(libz="1.0.0"), 0)) for i in range(50)])
        self.assertEqual(tally(rs), Counter({(200, None): 50}))
        self.assertEqual(summary()["open_exposures"], 50)
        self.assertEqual(summary()["risk"], sum((1 + i % 5) * 50 for i in range(50)))

    def test_L8_days_are_monotonic_under_concurrency(self):
        results = parallel([(lambda i=i: release(f"p{i}", "1.0.0", i)) for i in range(1, 51)])
        for i, r in enumerate(results, start=1):
            self.assertIn((r.status, r.code), ((201, None), (409, "stale_time")), r)
        self.assertEqual(summary()["day"], 50)
        # every stale refusal changed nothing: the package can still be released at the top day
        for i, r in enumerate(results, start=1):
            if r.status == 409:
                self.s(release(f"p{i}", "1.0.0", 50), 201)
            else:
                self.s(release(f"p{i}", "1.0.0", 50), 409, "already_released")

    def test_L8_reads_during_writes_stay_consistent(self):
        deps = [{"deployment_id": f"d{i:02}", "team_id": "t1", "criticality": 1, "windows": [0]} for i in range(20)]
        ok(reset(fleet(deployments=deps)), 204)
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], 10), 201)
        writes = [(lambda i=i: scan(f"d{i:02}", pk(libz="1.0.0"), 0)) for i in range(20)]
        reads = [(lambda: get("/summary", OPS)) for _ in range(30)] + [(lambda: exposures()) for _ in range(30)]
        rs = parallel(writes + reads)
        for r in rs[20:]:
            self.assertEqual(r.status, 200, r)
        for r in rs[20:50]:
            s = r.json
            self.assertEqual(s["risk"], s["open_exposures"] * 10, s)       # never a half-applied scan
        self.assertEqual(summary()["open_exposures"], 20)

    def test_L8_every_response_within_one_second_at_fifty_in_flight(self):
        ok(release("libz", "1.0.0"), 201)
        rs = parallel([(lambda i=i: release("libz", f"2.{i}.0", 0)) for i in range(50)])
        self.assertTrue(all(r.status == 201 for r in rs))
        self.assertLess(max(r.elapsed for r in rs), 1.0)

    def test_L8_concurrent_retries_of_many_requests(self):
        ks = [uid() for _ in range(10)]
        thunks = [(lambda i=i: release("libz", f"3.{i % 10}.0", 0, key=ks[i % 10])) for i in range(50)]
        rs = parallel(thunks)
        self.assertEqual(tally(rs), Counter({(201, None): 50}))
        for i in range(10):
            self.assertEqual(len({json.dumps(r.json) for k, r in enumerate(rs) if k % 10 == i}), 1)
        for i in range(10):
            self.s(release("libz", f"3.{i}.0", 0), 409, "already_released")
