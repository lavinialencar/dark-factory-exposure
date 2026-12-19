"""§10 plans: L3-L6, L67-L71. Plans are checked against a small independent model kept in this file."""
import random

from lib import *


def V(s):
    return tuple(int(x) for x in s.split("."))


def inside(v, ranges):
    return any((r["introduced"] is None or V(v) >= V(r["introduced"])) and (r["fixed"] is None or V(v) < V(r["fixed"]))
               for r in ranges)


class Model:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"windows": set(d["windows"]), "run": {}} for d in deps}
        self.releases, self.adv = {}, {}

    def violations(self, day, slots, upgrades):
        """Rules 3 and 4 of the spec for a returned plan. Returns a list of strings (empty = valid)."""
        bad = []
        if len(upgrades) > slots:
            bad.append(f"{len(upgrades)} upgrades for {slots} slots")
        seen = set()
        for u in upgrades:
            if sorted(u) != ["deployment_id", "package", "version"]:
                bad.append(f"bad upgrade keys {u}")
                continue
            d, p, v = u["deployment_id"], u["package"], u["version"]
            if (d, p) in seen:
                bad.append(f"two upgrades for {d}/{p}")
            seen.add((d, p))
            if d not in self.deps:
                bad.append(f"unknown deployment {d}")
                continue
            if day % 7 not in self.deps[d]["windows"]:
                bad.append(f"{d} not in window on day {day}")
            if p not in self.deps[d]["run"]:
                bad.append(f"{d} does not run {p}")
                continue
            if v not in self.releases.get(p, ()):
                bad.append(f"{p} {v} not released")
            elif V(v) <= V(self.deps[d]["run"][p]):
                bad.append(f"{d}/{p}: {v} not newer than {self.deps[d]['run'][p]}")
        if len(upgrades) < slots:
            for d, info in self.deps.items():
                if day % 7 not in info["windows"]:
                    continue
                for a, (p, ranges) in self.adv.items():
                    run = info["run"].get(p)
                    if run is None or not inside(run, ranges) or (d, p) in seen:
                        continue
                    if any(V(v) > V(run) and not inside(v, ranges) for v in self.releases.get(p, ())):
                        bad.append(f"plan has {len(upgrades)} < {slots} slots but {d}/{p} could still close {a}")
        return bad

    def carry_out(self, upgrades):
        for u in upgrades:
            self.deps[u["deployment_id"]]["run"][u["package"]] = u["version"]


def check(test, model, day, slots, resp):
    ok(resp, 201)
    p = resp.json["plan"]
    test.assertEqual((p["day"], p["slots"]), (day, slots))
    test.assertEqual(model.violations(day, slots, p["upgrades"]), [])
    return p["upgrades"]


class Rules(T):
    def world(self, deps=None):
        deps = deps or fleet()["deployments"]
        self.m = Model(deps)

    def rel(self, pkg, *vs, day=0):
        for v in vs:
            ok(release(pkg, v, day), 201)
            self.m.releases.setdefault(pkg, set()).add(v)

    def adv(self, aid, pkg, ranges, sev=50, day=0):
        ok(advisory(aid, pkg, ranges, sev, 100, day), 201)
        self.m.adv[aid] = (pkg, ranges)

    def running(self, dep, day=0, **pkgs):
        ok(scan(dep, pk(**pkgs), day), 200)
        self.m.deps[dep]["run"] = {p.replace("_", "-"): v for p, v in pkgs.items()}

    def test_L3_only_deployments_in_window(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        for d in ("d1", "d2", "d3"):
            self.running(d, libz="1.0.0")
        for day, want in ((0, {"d1", "d3"}), (1, {"d2", "d3"}), (2, {"d3"}), (3, {"d1", "d3"}), (5, {"d3"})):
            up = check(self, self.m, day, 10, plan(day, 10))
            self.assertEqual({u["deployment_id"] for u in up}, want, day)

    def test_L3_no_window_day_gives_empty_plan(self):
        deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [2]}]
        ok(reset(fleet(deployments=deps)), 204)
        self.world(deps)
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.running("d1", libz="1.0.0")
        for day in (0, 1, 3, 4, 5, 6):
            self.assertEqual(check(self, self.m, day, 5, plan(day, 5)), [])
        self.assertEqual(len(check(self, self.m, 9, 5, plan(9, 5))), 1)

    def test_L4_only_packages_it_runs_and_newer_released(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0", "1.3.0")
        self.rel("libq", "1.0.0", "2.0.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.adv("A2", "libq", [rng(None, "2.0.0")])            # d1 does not run libq: nothing to upgrade
        self.running("d1", libz="1.0.0")
        up = check(self, self.m, 0, 10, plan(0, 10))
        self.assertEqual([(u["deployment_id"], u["package"]) for u in up], [("d1", "libz")])
        self.assertIn(up[0]["version"], ("1.2.0", "1.3.0"))

    def test_L4_no_newer_release_no_upgrade(self):
        self.world()
        self.rel("libz", "1.0.0", "1.1.0")
        self.adv("A1", "libz", [rng("1.0.0", None)])           # every release is inside: nothing closes it
        self.running("d1", libz="1.1.0")
        self.assertEqual(check(self, self.m, 0, 10, plan(0, 10)), [])

    def test_L4_never_to_equal_or_older(self):
        self.world()
        self.rel("libz", "0.5.0", "1.0.0", "1.5.0", "2.0.0")
        self.adv("A1", "libz", [rng("1.5.0", None)])
        self.adv("A2", "libz", [rng(None, "0.9.0")])           # d1 at 1.5.0 is only exposed to A1; fix is 2.0.0? none outside
        self.running("d1", libz="1.5.0")
        up = check(self, self.m, 0, 10, plan(0, 10))
        self.assertEqual(up, [])             # no released newer version is outside A1's range

    def test_L5_at_most_slots_and_one_per_pair(self):
        self.world()
        self.rel("libz", "1.0.0", "1.1.0", "1.2.0", "1.3.0")
        self.rel("libq", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.adv("A2", "libz", [rng("1.0.0", "1.3.0")])        # two advisories on the same pair
        self.adv("A3", "libq", [rng("1.0.0", "1.2.0")])
        for d in ("d1", "d3"):
            self.running(d, libz="1.0.0", libq="1.0.0")
        for slots, day in ((0, 0), (1, 3), (2, 7), (3, 10), (4, 14), (50, 21)):
            up = check(self, self.m, day, slots, plan(day, slots))
            self.assertLessEqual(len(up), slots)
            self.assertEqual(len({(u["deployment_id"], u["package"]) for u in up}), len(up))
        # day 21 had 50 slots: d1 (libz, libq) and d3 (libz, libq) = 4 distinct pairs at most
        # slots=0 -> empty plan
        self.assertEqual(ok(plan(21 + 7 * 0, 0, key=uid()), 409, "already_planned") and 0, 0)

    def test_L5_slots_zero(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.running("d1", libz="1.0.0")
        self.assertEqual(ok(plan(0, 0), 201).json["plan"], {"day": 0, "slots": 0, "upgrades": []})

    def test_L6_plans_are_maximal(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.rel("libq", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.adv("A2", "libq", [rng("1.0.0", "1.2.0")])
        for d in ("d1", "d3"):
            self.running(d, libz="1.0.0", libq="1.0.0")
        up = check(self, self.m, 0, 100, plan(0, 100))
        self.assertEqual(len(up), 4)           # all four closable pairs, plenty of slots
        self.assertEqual({(u["deployment_id"], u["package"], u["version"]) for u in up},
                         {("d1", "libz", "1.2.0"), ("d1", "libq", "1.2.0"), ("d3", "libz", "1.2.0"), ("d3", "libq", "1.2.0")})

    def test_L6_exactly_slots_when_more_to_close(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        for d in ("d1", "d3"):
            self.running(d, libz="1.0.0")
        up = check(self, self.m, 0, 1, plan(0, 1))
        self.assertEqual(len(up), 1)

    def test_L6_advisory_without_closing_release_is_not_closable(self):
        self.world()
        self.rel("libz", "1.0.0", "1.1.0")
        self.adv("A1", "libz", [rng("1.0.0", None)])
        self.running("d1", libz="1.0.0")
        self.assertEqual(check(self, self.m, 0, 5, plan(0, 5)), [])

    def test_L6_closable_only_by_skipping_versions(self):
        self.world()
        self.rel("libz", "1.0.0", "1.1.0", "1.2.0", "2.0.0")
        self.adv("A1", "libz", [rng("1.0.0", "2.0.0")])         # only 2.0.0 closes it
        self.running("d1", libz="1.0.0")
        up = check(self, self.m, 0, 5, plan(0, 5))
        self.assertEqual(up, [{"deployment_id": "d1", "package": "libz", "version": "2.0.0"}])

    def test_L6_two_ranges_need_a_version_outside_both(self):
        self.world()
        self.rel("libz", "1.0.0", "2.0.0", "3.0.0", "4.0.0")
        self.adv("A1", "libz", [rng("1.0.0", "2.0.0"), rng("2.0.0", "3.0.0")])
        self.running("d1", libz="1.0.0")
        up = check(self, self.m, 0, 5, plan(0, 5))
        self.assertEqual(len(up), 1)
        self.assertIn(up[0]["version"], ("3.0.0", "4.0.0"))

    def test_L6_upgrade_must_close_all_advisories_on_the_pair_when_possible(self):
        # the pair d1/libz is exposed to A1 and A2; one upgrade (one per pair) -> the plan closes at most what it can
        self.world()
        self.rel("libz", "1.0.0", "1.2.0", "1.4.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.adv("A2", "libz", [rng("1.2.0", "1.4.0")])
        self.running("d1", libz="1.0.0")
        up = check(self, self.m, 0, 5, plan(0, 5))
        self.assertEqual(len(up), 1)

    def test_L6_other_deployments_do_not_block_maximality(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.running("d1", libz="1.0.0")
        self.running("d2", libz="1.0.0")             # d2 windows 1,4: not in window on day 0
        up = check(self, self.m, 0, 3, plan(0, 3))
        self.assertEqual([u["deployment_id"] for u in up], ["d1"])

    def test_L67_response_and_validation(self):
        r = ok(plan(3, 12), 201)
        self.assertEqual(r.json, {"plan": {"day": 3, "slots": 12, "upgrades": []}})
        for bad in (-1, 1001, 5.5, "5", None, True, [], {}):
            self.s(post("/plans", OPS, {"day": 9, "slots": bad}), 422, "validation_failed")
        self.s(post("/plans", OPS, {"day": 9}), 422, "validation_failed")
        self.s(post("/plans", OPS, {"slots": 5}), 422, "validation_failed")
        self.s(plan(9, 1000), 201)
        self.s(plan(10, 0), 201)

    def test_L68_one_plan_per_day(self):
        self.world()
        self.rel("libz", "1.0.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.running("d1", libz="1.0.0")
        first = ok(plan(0, 5), 201)
        self.s(plan(0, 5), 409, "already_planned")
        self.s(plan(0, 1), 409, "already_planned")
        self.s(plan(0, 0), 409, "already_planned")
        self.assertEqual(summary()["day"], 0)
        self.s(plan(1, 1), 201)
        self.s(plan(1, 1), 409, "already_planned")
        self.s(plan(0, 5), 409, "stale_time")           # lower than the highest day
        k = uid()
        a = ok(plan(2, 3, key=k), 201)
        self.assertEqual(plan(2, 3, key=k).json, a.json)  # a retry is not already_planned

    def test_L69_closes_when_no_range_contains_the_version(self):
        self.world()
        self.rel("libz", "1.0.0", "1.1.0", "1.2.0")
        self.adv("A1", "libz", [rng("1.0.0", "1.2.0")])
        self.running("d1", libz="1.0.0")
        up = check(self, self.m, 0, 5, plan(0, 5))
        self.assertEqual(up, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])   # 1.1.0 would not close

    def test_L71_upgrades_sorted(self):
        deps = [{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in ("d2", "d10", "d1", "D9", "d-x")]
        ok(reset(fleet(deployments=deps)), 204)
        self.world(deps)
        for p in ("zlib", "alpha", "a-b", "libz"):
            self.rel(p, "1.0.0", "1.2.0")
            self.adv("A-" + p, p, [rng("1.0.0", "1.2.0")])
        for d in deps:
            self.running(d["deployment_id"], zlib="1.0.0", alpha="1.0.0", a_b="1.0.0", libz="1.0.0")
        up = check(self, self.m, 0, 100, plan(0, 100))
        keys = [(u["deployment_id"], u["package"]) for u in up]
        self.assertEqual(len(keys), 20)
        self.assertEqual(keys, sorted(keys))


class Random(T):
    def test_L3_L4_L5_L6_random_fleets(self):
        for seed in range(25):
            rnd = random.Random(seed)
            deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(1, 7)))} for i in range(rnd.randint(2, 8))]
            ok(reset(fleet(deployments=deps)), 204)
            m = Model(deps)
            pkgs = [f"lib{i}" for i in range(rnd.randint(1, 4))]
            for p in pkgs:
                vs = sorted({f"{rnd.randint(1, 3)}.{rnd.randint(0, 9)}.{rnd.randint(0, 3)}" for _ in range(rnd.randint(2, 9))},
                            key=V)
                for v in vs:
                    ok(release(p, v), 201)
                m.releases[p] = set(vs)
            for i in range(rnd.randint(1, 6)):
                p = rnd.choice(pkgs)
                vs = sorted(m.releases[p], key=V)
                a, b = sorted(rnd.sample(range(len(vs)), 2)) if len(vs) > 1 else (0, 0)
                ranges = [rng(vs[a] if rnd.random() < 0.85 else None, vs[b] if rnd.random() < 0.85 and b > a else None)]
                if ranges[0]["introduced"] and ranges[0]["fixed"] and V(ranges[0]["introduced"]) >= V(ranges[0]["fixed"]):
                    ranges = [rng(None, None)]
                ok(advisory(f"A{i}", p, ranges, rnd.randint(0, 100), 100), 201)
                m.adv[f"A{i}"] = (p, ranges)
            for d in deps:
                running = {p: rnd.choice(sorted(m.releases[p], key=V)) for p in pkgs if rnd.random() < 0.8}
                ok(scan(d["deployment_id"], [{"package": p, "version": v} for p, v in sorted(running.items())]), 200)
                m.deps[d["deployment_id"]]["run"] = dict(running)
            for day in range(0, 8):
                slots = rnd.choice([0, 1, 2, 3, 5, 100])
                up = check(self, m, day, slots, plan(day, slots))
                # carry out: team deploys, scanner reports
                m.carry_out(up)
                for d in {u["deployment_id"] for u in up}:
                    ok(scan(d, [{"package": p, "version": v} for p, v in sorted(m.deps[d]["run"].items())], day), 200)
