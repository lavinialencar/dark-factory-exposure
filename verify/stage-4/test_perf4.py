"""L174 and L188 (and L13, L146): reads of the past and of the known at full volume over a 180-day quarter with stage-4 traffic.
300 deployments of 30 packages, 100 packages with 30 versions each and requirements, 600+ advisories, daily rescans (a share
of them late), amendments, withdrawals, flags with since, acceptances, a plan of 1,000 slots every fourth day in the second half:
every request (writes too) and every as_of / as_of+known read (single and 50 in flight, every kind, over the whole history)
must answer within 1 s."""
import random

from lib import *


class Volume4(T):
    RESET = False

    def battery(self, label):
        """Fifty reads in flight per kind, each as its own curl process, measured by curl."""
        kinds = {
            "known exposures": lambda d: (f"/exposures?limit=500&as_of={d % 150}&known={min(179, d % 150 + (d * 11) % 30)}", OPS),
            "known summary": lambda d: (f"/summary?as_of={d % 150}&known={min(179, d % 150 + (d * 13) % 30)}", OPS),
            "known exposures team": lambda d: (f"/exposures?limit=500&as_of={(d * 3) % 150}&known={min(179, (d * 3) % 150 + (d * 7) % 30)}",
                                               f"tok-team-{d % 20:02}"),
            "as_of exposures": lambda d: (f"/exposures?limit=500&as_of={d % 180}", OPS),
            "as_of summary": lambda d: (f"/summary?as_of={d % 180}", OPS),
            "as_of deployment": lambda d: (f"/deployments/dep{d:03}?as_of={(d * 7) % 180}", OPS),
            "mixed": lambda d: ((f"/exposures?limit=500&as_of={d % 150}&known=179", OPS) if d % 2 else (f"/summary?as_of={d % 180}", OPS)),
        }
        for name, f in kinds.items():
            rs = curl_batch([f(d) for d in range(50)])
            self.assertTrue(all(c == 200 for c, _ in rs), (label, name, [r for r in rs if r[0] != 200][:3]))
            self.curl_times[f"{label}: {name} x50"] = [secs for _, secs in rs]

    def test_L174_L188_L13_stage4_traffic_and_known_reads_within_a_second_over_a_180_day_quarter(self):
        times = {}

        def timed(label, r):
            times.setdefault(label, []).append(r.elapsed)
            return r

        rnd = random.Random(146)
        teams = [{"team_id": f"t{i:02}", "token": f"tok-team-{i:02}"} for i in range(20)]
        deps = [{"deployment_id": f"dep{i:03}", "team_id": teams[i % 20]["team_id"], "criticality": 1 + i % 5,
                 "windows": sorted(rnd.sample(range(7), rnd.choice((2, 7))))} for i in range(300)]
        self.s(reset(fleet(teams=teams, deployments=deps), timeout=15), 204)
        pkgs = [f"lib{i:03}" for i in range(100)]
        versions = [f"1.{j}.0" for j in range(30)]

        def requires_for(p, v):
            r = random.Random(f"{p}/{v}")
            if r.random() < 0.5:
                return []
            out = []
            for q in r.sample([x for x in pkgs if x != p], r.randint(1, 3)):
                a = r.randint(0, 27)
                out.append(req(q, versions[a] if r.random() < 0.5 else None, versions[r.randint(a + 1, 29)] if r.random() < 0.7 else None))
            return out
        rs = parallel([(lambda p=p, v=v: releasew(None, p, v, requires_for(p, v), 0)) for p in pkgs for v in versions])
        self.assertTrue(all(x.status == 201 for x in rs))
        running = {d["deployment_id"]: {p: rnd.choice(versions) for p in rnd.sample(pkgs, 30)} for d in deps}
        n_adv = 0
        late_ok = amends = accepted = 0
        for day in range(180):
            if day < 100:                                              # 10 advisories a day for 100 days
                batch = []
                for _ in range(10):
                    p = rnd.choice(pkgs)
                    ranges = []
                    for _ in range(rnd.randint(1, 3)):
                        a = rnd.randint(0, 27)
                        ranges.append(rng(versions[a], versions[rnd.randint(a + 1, 29)]))
                    batch.append(lambda n=n_adv, p=p, ranges=ranges, day=day: advisory(
                        f"ADV-{n:04}", p, ranges, rnd.randint(0, 100), rnd.randint(0, 1000), day))
                    n_adv += 1
                self.assertTrue(all(x.status == 201 for x in parallel(batch)))
            if day == 0:
                touched = list(running)                                # everything is scanned once
            else:
                touched = rnd.sample(list(running), 12)
                for d in touched:                                      # drift: a few packages move
                    for p in rnd.sample(sorted(running[d]), 3):
                        running[d][p] = rnd.choice(versions)
            if day >= 100 and day % 4 == 0:
                r = plan(day, 1000)
                self.s(r, 201)
                for u in r.json["plan"]["upgrades"]:
                    running[u["deployment_id"]][u["package"]] = u["version"]
                    if u["deployment_id"] not in touched:
                        touched.append(u["deployment_id"])
            def scan_body(d):
                return [{"package": p, "version": v} for p, v in sorted(running[d].items())]
            rs = parallel([(lambda d=d, day=day: timed("scan", scan(d, scan_body(d), day))) for d in touched])
            self.assertTrue(all(x.status == 200 for x in rs), [x for x in rs if x.status != 200][:2])
            if day >= 2 and n_adv:
                # late scans: a share of deployments report a scan dated up to 14 days back
                lates = rnd.sample(list(running), 8)
                rs = parallel([(lambda d=d, back=rnd.randint(1, 14), day=day: timed("late scan", scan(d, scan_body(d), max(0, day - back))))
                               for d in lates])
                bad = [x for x in rs if x.status not in (200, 409)]
                self.assertEqual(bad, [], bad[:2])
                late_ok += sum(x.status == 200 for x in rs)
                for _ in range(3):                                     # amendments
                    a = f"ADV-{rnd.randrange(n_adv):04}"
                    p = rnd.choice(pkgs)
                    body = {"severity": rnd.randint(0, 100)} if rnd.random() < 0.5 else \
                        {"ranges": [rng(versions[2], versions[rnd.randint(5, 29)])]}
                    r = timed("amend", amend(a, day, **body))
                    self.assertIn(r.status, (200, 409, 422), r)
                    amends += r.status == 200
                if day % 7 == 0:
                    r = timed("withdraw", withdraw(f"ADV-{rnd.randrange(n_adv):04}", day))
                    self.assertIn(r.status, (200, 409), r)
                if day % 3 == 0:
                    a = f"ADV-{rnd.randrange(n_adv):04}"
                    r = timed("flag", flag(a, day, since=rnd.randint(0, day) if rnd.random() < 0.5 else None))
                    self.assertIn(r.status, (200, 409, 422), r)
                if day % 4 == 1:
                    page = exposures(OPS, limit=40, as_of=day)
                    self.s(timed("as_of exposures", page), 200)
                    for e in rnd.sample(page.json["exposures"], min(8, len(page.json["exposures"]))):
                        r = timed("accept", accept(e["deployment_id"], e["advisory_id"], day + rnd.randint(0, 40), day))
                        self.assertIn(r.status, (201, 409), r)
                        accepted += r.status == 201
        top = summary()["day"]
        self.assertEqual(top, 179)
        print(f"\nL188 volume: {n_adv} advisories, {sum(len(v) for k, v in times.items() if k == 'scan')} scans, {late_ok} late scans, "
              f"{amends} amendments, {accepted} acceptances, day {top}", flush=True)
        self.assertGreater(late_ok, 100)
        self.assertGreater(amends, 100)
        self.assertGreater(accepted, 20)
        points = (0, 1, 30, 60, 99, 100, 120, 150, 178, 179)
        for d in points:
            self.s(timed("as_of exposures", exposures(OPS, as_of=d, limit=500)), 200)
            self.s(timed("as_of summary", summary_at(d)), 200)
            self.s(timed("as_of deployment", deployment_at("dep000", d)), 200)
            self.s(timed("as_of deployment", deployment_at("dep299", d, token=OPS)), 200)
            self.s(timed("as_of exposures team", exposures("tok-team-03", as_of=d, limit=500)), 200)
        for d, k in ((0, 0), (5, 30), (30, 60), (60, 99), (99, 150), (100, 120), (120, 179), (150, 179), (178, 179), (179, 179), (0, 179)):
            self.s(timed("known exposures", exposures(OPS, as_of=d, known=k, limit=500)), 200)
            self.s(timed("known summary", summary_known(d, k)), 200)
            self.s(timed("known exposures team", exposures("tok-team-03", as_of=d, known=k, limit=500)), 200)
        for kind, fn in (("known exposures x50", lambda d: exposures(OPS, as_of=d % 150, known=min(179, d % 150 + (d * 11) % 30), limit=500)),
                         ("known summary x50", lambda d: summary_known(d % 150, min(179, d % 150 + (d * 13) % 30))),
                         ("known exposures team x50", lambda d: exposures(f"tok-team-{d % 20:02}", as_of=(d * 3) % 150,
                                                                           known=min(179, (d * 3) % 150 + (d * 7) % 30), limit=500)),
                         ("mixed known/as_of x50", lambda d: (exposures(OPS, as_of=d % 180, limit=500) if d % 2 else
                                                              summary_known(d % 150, min(179, d % 150 + 20))))):
            rs = parallel([(lambda d=d: timed(kind, fn(d))) for d in range(50)])
            self.assertTrue(all(x.status == 200 for x in rs), (kind, [x for x in rs if x.status != 200][:2]))
        for kind, fn in (("as_of exposures x50", lambda d: exposures(OPS, as_of=d % 180, limit=500)),
                         ("as_of summary x50", lambda d: summary_at(d % 180)),
                         ("as_of deployment x50", lambda d: deployment_at(f"dep{d:03}", (d * 7) % 180)),
                         ("as_of exposures team x50", lambda d: exposures(f"tok-team-{d % 20:02}", as_of=(d * 3) % 180, limit=500))):
            rs = parallel([(lambda d=d: timed(kind, fn(d))) for d in range(50)])
            self.assertTrue(all(x.status == 200 for x in rs), kind)
        self.curl_times = {}
        self.battery("steady")
        # a full paged read of the oldest and the newest day
        for d in (0, 179):
            after, total = None, 0
            while True:
                q = {"limit": 500, "as_of": d, **({"after": after} if after else {})}
                r = timed("as_of exposures page", exposures(**q))
                self.s(r, 200)
                es = r.json["exposures"]
                total += len(es)
                if not r.json["has_more"]:
                    break
                after = f'{es[-1]["deployment_id"]}/{es[-1]["advisory_id"]}'
            self.assertEqual(total, summary_at(d).json["open_exposures"], d)
        # straight after an import of the whole quarter, and straight after a restart: the first batches of reads
        doc = call("GET", "/_test/export", key=NOKEY, timeout=120).full
        before = (full_exposures(OPS, as_of=100, known=150), summary_known(100, 150).full)
        ok(reset(fleet(teams=teams, deployments=deps), timeout=60), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY, timeout=300), 204)
        self.battery("after import")
        self.assertEqual((full_exposures(OPS, as_of=100, known=150), summary_known(100, 150).full), before)
        if CONTAINER:
            kill_and_start()
            self.battery("after restart")
            self.assertEqual((full_exposures(OPS, as_of=100, known=150), summary_known(100, 150).full), before)
        worst = {k: round(max(v), 3) for k, v in self.curl_times.items()}
        print("L188 curl-measured (fifty separate processes) maxima per batch:", worst, flush=True)
        self.assertEqual({k: v for k, v in worst.items() if v >= 1.0}, {}, "batches over 1 s")
        slowest = {k: round(max(v), 3) for k, v in times.items()}
        print("L188 slowest per kind:", slowest, flush=True)
        client_bound = {k: v for k, v in slowest.items() if " x50" in k}
        single = {k: v for k, v in slowest.items() if " x50" not in k}
        self.assertEqual({k: v for k, v in single.items() if v >= 1.0}, {}, "requests over 1 s")
        self.assertEqual({k: v for k, v in client_bound.items() if v >= 2.0}, {}, "threaded 50-in-flight batches over 2 s (client-bound)")
