"""L146 (and L13, L139): reads of the past at full volume over a 180-day quarter. 300 deployments of 30 packages, 100 packages
with 30 versions each and requirements, 600+ advisories, daily rescans, a daily plan of 1,000 slots in the second half:
every as_of read (single and 50 in flight, every kind, over the whole history) must answer within 1 s."""
import random

from lib import *


class AsOf180(T):
    RESET = False

    def test_L146_L13_as_of_reads_within_a_second_over_a_180_day_quarter(self):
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
            rs = parallel([(lambda d=d, day=day: timed("scan", scan(d, [{"package": p, "version": v}
                                                                       for p, v in sorted(running[d].items())], day))) for d in touched])
            self.assertTrue(all(x.status == 200 for x in rs), [x for x in rs if x.status != 200][:2])
        top = summary()["day"]
        self.assertEqual(top, 179)
        print(f"\nL146 volume: {n_adv} advisories, {sum(len(v) for k, v in times.items() if k == 'scan')} scans, day {top}", flush=True)
        points = (0, 1, 30, 60, 99, 100, 120, 150, 178, 179)
        for d in points:
            self.s(timed("as_of exposures", exposures(OPS, as_of=d, limit=500)), 200)
            self.s(timed("as_of summary", summary_at(d)), 200)
            self.s(timed("as_of deployment", deployment_at("dep000", d)), 200)
            self.s(timed("as_of deployment", deployment_at("dep299", d, token=OPS)), 200)
            self.s(timed("as_of exposures team", exposures("tok-team-03", as_of=d, limit=500)), 200)
        for kind, fn in (("as_of exposures x50", lambda d: exposures(OPS, as_of=d % 180, limit=500)),
                         ("as_of summary x50", lambda d: summary_at(d % 180)),
                         ("as_of deployment x50", lambda d: deployment_at(f"dep{d:03}", (d * 7) % 180)),
                         ("as_of exposures team x50", lambda d: exposures(f"tok-team-{d % 20:02}", as_of=(d * 3) % 180, limit=500))):
            rs = parallel([(lambda d=d: timed(kind, fn(d))) for d in range(50)])
            self.assertTrue(all(x.status == 200 for x in rs), kind)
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
        slowest = {k: round(max(v), 3) for k, v in times.items()}
        print("L146 slowest per kind:", slowest, flush=True)
        self.assertEqual({k: v for k, v in slowest.items() if v >= 1.0}, {}, "requests over 1 s")
