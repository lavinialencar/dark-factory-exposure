"""L13 timing at full data volume (with requirements: L139, and reads of the past: L146), L12 start memory with that volume loaded."""
import random
import subprocess

from lib import *

SLOW = os.environ.get("EXPOSURE_FAST") == "1"


def loaded_request_times():
    return []


class Volume(T):
    RESET = False

    @unittest.skipIf(SLOW, "--fast")
    def test_L13_L139_L146_full_volume_timing_restart_export_import(self):
        times = {}

        def timed(label, r):
            times.setdefault(label, []).append(r.elapsed)
            return r

        rnd = random.Random(13)
        teams = [{"team_id": f"t{i:02}", "token": f"tok-team-{i:02}"} for i in range(20)]
        deps = [{"deployment_id": f"dep{i:03}", "team_id": teams[i % 20]["team_id"], "criticality": 1 + i % 5,
                 "windows": sorted(rnd.sample(range(7), rnd.choice((1, 2, 7))))} for i in range(300)]
        r = reset(fleet(teams=teams, deployments=deps), timeout=15)
        self.s(r, 204)
        self.assertLess(r.elapsed, 10.0, "reset at full volume")

        pkgs = [f"lib{i:03}" for i in range(100)]
        versions = [f"1.{j}.0" for j in range(30)]
        def requires_for(p, v):
            r = random.Random(f"{p}/{v}")
            if r.random() < 0.5:
                return []
            others = [q for q in pkgs if q != p]
            out = []
            for q in r.sample(others, r.randint(1, 3)):
                a = r.randint(0, 27)
                out.append(req(q, versions[a] if r.random() < 0.5 else None, versions[r.randint(a + 1, 29)] if r.random() < 0.7 else None))
            return out
        rs = parallel([(lambda p=p, v=v: timed("release", releasew(None, p, v, requires_for(p, v), 0)))
                       for p in pkgs for v in versions])
        self.assertTrue(all(x.status == 201 for x in rs), [x for x in rs if x.status != 201][:3])

        for day in range(60):                                       # 600 advisories, 10 a day
            batch = []
            for k in range(10):
                n = day * 10 + k
                p = rnd.choice(pkgs)
                ranges = []
                for _ in range(rnd.randint(1, 3)):
                    a = rnd.randint(0, 27)
                    ranges.append(rng(versions[a], versions[rnd.randint(a + 1, 29)]))
                batch.append(lambda n=n, p=p, ranges=ranges, day=day: timed(
                    "advisory", advisory(f"ADV-{n:04}", p, ranges, rnd.randint(0, 100), rnd.randint(0, 1000), day)))
            self.assertTrue(all(x.status == 201 for x in parallel(batch)))

        running = {}
        for d in deps:
            names = rnd.sample(pkgs, 30)
            running[d["deployment_id"]] = {p: rnd.choice(versions) for p in names}
        rs = parallel([(lambda d=d: timed("scan", scan(d, [{"package": p, "version": v} for p, v in sorted(m.items())], 60)))
                       for d, m in running.items()])
        self.assertTrue(all(x.status == 200 for x in rs), [x for x in rs if x.status != 200][:3])

        s = timed("summary", get("/summary", OPS)).json
        self.assertGreater(s["open_exposures"], 100)
        after, pages, total = None, 0, 0
        while True:
            q = {"limit": 500, **({"after": after} if after else {})}
            r = timed("exposures page", exposures(**q))
            self.s(r, 200)
            es = r.json["exposures"]
            total += len(es)
            pages += 1
            if not r.json["has_more"]:
                break
            after = f'{es[-1]["deployment_id"]}/{es[-1]["advisory_id"]}'
        self.assertEqual(total, s["open_exposures"])
        timed("exposures team", exposures(token="tok-team-00", limit=500))
        timed("deployment", deployment("dep000"))
        parallel([(lambda: timed("exposures x50", exposures(limit=500))) for _ in range(50)])
        parallel([(lambda i=i: timed("deployment x50", deployment(f"dep{i:03}"))) for i in range(50)])
        parallel([(lambda: timed("summary x50", get("/summary", OPS))) for _ in range(50)])

        # a week of plans at 1,000 slots, carried out through scans
        for day in range(61, 68):
            r = timed("plan", plan(day, 1000))
            self.s(r, 201)
            ups = r.json["plan"]["upgrades"]
            self.assertLessEqual(len(ups), 1000)
            touched = {}
            for u in ups:
                running[u["deployment_id"]][u["package"]] = u["version"]
                touched[u["deployment_id"]] = True
            parallel([(lambda d=d: timed("scan", scan(d, [{"package": p, "version": v}
                                                          for p, v in sorted(running[d].items())], day))) for d in touched])
        r = timed("plan", plan(180, 1000))
        self.s(r, 201)

        # reads of the past at full volume (L146): the quarter so far is 68 days
        top = summary()["day"]
        for d in (0, 1, 30, 59, 60, 64, top - 1, top):
            r = timed("as_of exposures", exposures(OPS, as_of=d, limit=500))
            self.s(r, 200)
            timed("as_of summary", summary_at(d))
            timed("as_of deployment", deployment_at("dep000", d))
            timed("as_of deployment", deployment_at("dep299", d, token=OPS))
            timed("as_of exposures team", exposures("tok-team-03", as_of=d, limit=500))
        parallel([(lambda d=d: timed("as_of exposures x50", exposures(OPS, as_of=d % (top + 1), limit=500))) for d in range(50)])
        parallel([(lambda d=d: timed("as_of summary x50", summary_at(d % (top + 1)))) for d in range(50)])
        parallel([(lambda d=d: timed("as_of deployment x50", deployment_at(f"dep{d:03}", d % (top + 1)))) for d in range(50)])
        past = [(as_of_day, full_exposures(as_of=as_of_day)) for as_of_day in (0, 60, top)]
        self.assertEqual(past[-1][1], full_exposures())
        self.assertEqual(len(past[1][1]), summary_at(60).json["open_exposures"])

        # export, kill, restart with all of it, import
        t0 = time.monotonic()
        ex = call("GET", "/_test/export", key=NOKEY, timeout=20)
        export_s = time.monotonic() - t0
        self.s(ex, 200)
        before = (summary(), all_exposures(limit=500), [(d, full_exposures(as_of=d)) for d in (0, 60, top)])
        if CONTAINER:
            up = kill_and_start()
            self.assertLess(up, 60.0, "first healthy response after restart with full volume")
            self.assertEqual((summary(), all_exposures(limit=500), [(d, full_exposures(as_of=d)) for d in (0, 60, top)]), before)
        t0 = time.monotonic()
        self.s(reset(fleet(), timeout=15), 204)
        imp = call("POST", "/_test/import", None, ex.json, key=NOKEY, timeout=15)
        import_s = time.monotonic() - t0
        self.s(imp, 204)
        self.assertLess(import_s, 10.0, "reset + import at full volume")
        self.assertEqual((summary(), all_exposures(limit=500), [(d, full_exposures(as_of=d)) for d in (0, 60, top)]), before)
        self.assertLess(export_s, 10.0, "export at full volume (10 s, as the harness allows it)")

        # every ordinary request stayed within the 1 s limit
        slow = {k: round(max(v), 3) for k, v in times.items() if max(v) >= 1.0}
        print("\nL13 plan times:", [round(x, 3) for x in times.get("plan", [])], "slowest per kind:",
              {k: round(max(v), 3) for k, v in times.items()}, flush=True)
        self.assertEqual(slow, {}, f"requests over 1 s (label: slowest seconds); export took {export_s:.2f}s")
        print("\nL13 slowest per kind:", {k: round(max(v), 3) for k, v in times.items()}, "export", round(export_s, 2),
              "import", round(import_s, 2), "exposures", total, flush=True)

        if CONTAINER:
            out = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER],
                                 capture_output=True, text=True).stdout.strip()
            used = out.split("/")[0].strip()
            mib = float(used[:-3]) * (1024 if used.endswith("GiB") else 1) if used.endswith(("MiB", "GiB")) else 0
            self.assertLess(mib, 3 * 1024, f"memory {out}")


class Limits(T):
    def test_L13_max_packages_per_deployment_and_names(self):
        for i in range(31):
            ok(release(f"lib{i:03}", "1.0.0"), 201)
        ok(scan("d1", [{"package": f"lib{i:03}", "version": "1.0.0"} for i in range(30)], 0), 200)
        r = ok(deployment("d1"), 200)
        self.assertEqual(len(r.json["deployment"]["packages"]), 30)
        self.assertLess(r.elapsed, 1.0)

    def test_L13_request_latency_small_state(self):
        ok(release("libz", "1.0.0"), 201)
        for r in (get("/summary", OPS), exposures(), deployment("d1"), plan(0, 10), get("/health")):
            self.assertLess(r.elapsed, 1.0)
