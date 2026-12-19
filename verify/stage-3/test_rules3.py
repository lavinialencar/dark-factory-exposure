"""Stage 3 plans: rule 3 on the combined upgrades of a deployment and rule 4 over sets: L136-L139."""
import random

import ref
from model3 import Model3
from tables import CHAINS
from lib import *
from test_requires import rel_body, put, entry


def deps_all_days(n):
    return [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": [3, 2, 5, 1, 4, 3, 2, 5][i % 8],
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, n + 1)]


class Scen(T):
    RESET = False

    def start(self, n=4, deps=None):
        deps = deps or deps_all_days(n)
        ok(reset(fleet(teams=[{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}], deployments=deps)), 204)
        self.m = Model3(deps)

    def rel(self, eco, pkg, ver, requires=(), day=0):
        """requires: list of (package, introduced, fixed)."""
        ok(put(rel_body(eco, pkg, ver, [entry(*r) for r in requires], day)), 201)
        self.m.release(eco or "plain", pkg, ver, [(n, {"introduced": a, "fixed": b}) for n, a, b in requires])

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0):
        ok(advisorye(aid, eco, pkg, ranges, sev, 100, day), 201)
        self.m.adv[aid] = (eco or "plain", pkg, ranges)

    def runs(self, dep, running, day=0):
        ok(scane(dep, running, day), 200)
        self.m.run(dep, [(e or "plain", p, v) for e, p, v in running])

    def plan_ok(self, day, slots):
        r = ok(plan(day, slots), 201)
        ups = upgrades(r)
        self.assertEqual(self.m.violations(day, slots, ups), [], f"plan {ups}")
        return ups

    def by_pkg(self, ups, dep=None):
        return {u["package"]: u["version"] for u in ups if dep is None or u["deployment_id"] == dep}


def spec_example(s, eco="wren", day=0):
    """libz, api, worker at 1.0.0 on d3; both clients require libz below 1.1.0; api 2.0.0 requires libz >= 1.1.0;
    worker 2.0.0 requires libz in [1.1.0, 2.0.0); libz 1.0.0, 1.1.0, 2.0.0 released; the advisory covers libz < 1.1.0."""
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        s.rel(eco, "libz", v)
    s.rel(eco, "api", "1.0.0", [("libz", None, "1.1.0")])
    s.rel(eco, "worker", "1.0.0", [("libz", None, "1.1.0")])
    s.rel(eco, "api", "2.0.0", [("libz", "1.1.0", None)])
    s.rel(eco, "worker", "2.0.0", [("libz", "1.1.0", "2.0.0")])
    s.adv("A1", eco, "libz", [rng(None, "1.1.0")], 80)
    s.runs("d3", [(eco, "libz", "1.0.0"), (eco, "api", "1.0.0"), (eco, "worker", "1.0.0")])


class Rule3(Scen):
    def test_L136_L137_the_spec_example_with_three_slots(self):
        self.start(4)
        spec_example(self)
        ups = self.plan_ok(0, 3)
        self.assertEqual(sorted((u["deployment_id"], u["package"], u["version"]) for u in ups),
                         [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"), ("d3", "worker", "2.0.0")])
        self.assertEqual({u["ecosystem"] for u in ups}, {"wren"})

    def test_L136_L137_the_spec_example_in_every_ecosystem(self):
        for eco, v in (("heron", ("1.0", "1.1", "2.0", "1.0", "2.0")), ("crane", ("1.0", "1.1", "2.0", "1.0", "2.0")),
                       (None, ("1.0.0", "1.1.0", "2.0.0", "1.0.0", "2.0.0"))):
            self.start(4)
            for lib in v[:3]:
                self.rel(eco, "libz", lib)
            e = eco or "plain"
            self.rel(eco, "api", v[3], [("libz", None, v[1])])
            self.rel(eco, "worker", v[3], [("libz", None, v[1])])
            self.rel(eco, "api", v[4], [("libz", v[1], None)])
            self.rel(eco, "worker", v[4], [("libz", v[1], v[2])])
            self.adv("A1", eco, "libz", [rng(None, v[1])], 80)
            self.runs("d3", [(eco, "libz", v[0]), (eco, "api", v[3]), (eco, "worker", v[3])])
            ups = self.plan_ok(0, 3)
            self.assertEqual(sorted((u["package"], u["version"]) for u in ups),
                             [("api", v[4]), ("libz", v[1]), ("worker", v[4])], e)

    def test_L137_two_slots_cannot_close_it(self):
        self.start(4)
        spec_example(self)
        for day, slots in enumerate((0, 1, 2)):
            self.assertEqual(self.plan_ok(day, slots), [], slots)

    def test_L137_more_slots_do_not_add_unsafe_upgrades(self):
        self.start(4)
        spec_example(self)
        ups = self.plan_ok(0, 50)
        self.assertEqual(len(ups), 3)
        self.assertNotIn(("libz", "2.0.0"), [(u["package"], u["version"]) for u in ups])

    def test_L136_newest_libz_would_break_the_worker(self):
        self.start(4)
        spec_example(self)
        self.adv("A2", "wren", "libz", [rng(None, "2.0.0")], 99)         # only libz 2.0.0 closes this
        ups = self.plan_ok(0, 10)
        self.assertEqual(sorted(self.by_pkg(ups).items()), [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])
        self.m.carry_out(ups)
        self.runs("d3", [(e, p, v) for e, p, v in self.m.scan_list("d3")], 1)
        self.assertEqual(self.plan_ok(2, 10), [])                        # libz 2.0.0 breaks worker 2.0.0
        self.rel("wren", "worker", "3.0.0", [("libz", "2.0.0", None)], 3)
        ups = self.plan_ok(4, 2)
        self.assertEqual(sorted(self.by_pkg(ups).items()), [("libz", "2.0.0"), ("worker", "3.0.0")])
        self.assertEqual(self.plan_ok(5, 1), [])

    def test_L136_a_requirement_on_a_package_that_is_not_run_does_not_hold(self):
        self.start(4)
        self.rel("wren", "app", "1.0.0")
        self.rel("wren", "app", "2.0.0", [("extra", None, None)])
        self.adv("A1", "wren", "app", [rng(None, "2.0.0")])
        self.runs("d1", [("wren", "app", "1.0.0")])
        self.assertEqual(self.plan_ok(0, 5), [])
        self.rel("wren", "extra", "1.0.0")
        self.assertEqual(self.plan_ok(1, 5), [])                         # extra is released, not run
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "extra", "1.0.0")], 2)
        ups = self.plan_ok(2, 5)
        self.assertEqual(self.by_pkg(ups), {"app": "2.0.0"})

    def test_L136_requirement_of_the_new_release_must_hold_for_the_version_run(self):
        self.start(4)
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0")
        self.rel("wren", "app", "2.0.0", [("lib", "1.5.0", None)])
        self.adv("A1", "wren", "app", [rng(None, "2.0.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0")])        # lib 1.0.0 is outside
        self.runs("d2", [("wren", "app", "1.0.0"), ("wren", "lib", "1.5.0")])        # inside
        self.runs("d3", [("wren", "app", "1.0.0"), ("wren", "lib", "2.0.0")])        # inside
        ups = self.plan_ok(0, 10)
        # d1: app 2.0.0 needs lib >= 1.5.0 too; which lib version (1.5.0 or 2.0.0) is the planner's choice, and d2/d3 may ride
        # along on it. Rule 3 and rule 4 are checked by plan_ok; the closure is what is pinned here.
        by = {(u["deployment_id"], u["package"]): u["version"] for u in ups}
        for d in ("d1", "d2", "d3"):
            self.assertEqual(by.get((d, "app")), "2.0.0", f"{d} app stays open: {ups}")
        self.assertIn(by.get(("d1", "lib")), ("1.5.0", "2.0.0"))

    def test_L136_requirement_on_an_upgraded_package_from_a_package_not_upgraded(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0", [("lib", None, "2.0.0")])
        self.adv("A1", "wren", "lib", [rng(None, "1.1.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0")])
        ups = self.plan_ok(0, 10)
        self.assertEqual(self.by_pkg(ups), {"lib": "1.1.0"})             # 1.1.0 is inside app's range, 2.0.0 is not
        self.adv("A2", "wren", "lib", [rng(None, "2.0.0")], 99)
        self.assertEqual(self.by_pkg(self.plan_ok(1, 10)), {"lib": "1.1.0"})   # only 2.0.0 closes A2 and app needs lib < 2.0.0

    def test_L136_a_requirement_already_broken_on_an_upgraded_package_must_hold_after(self):
        self.start(4)
        for v in ("1.0.0", "1.2.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0", [("lib", "5.0.0", None)])      # broken: lib 1.0.0 runs
        self.adv("A1", "wren", "lib", [rng(None, "1.2.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0")])
        self.assertEqual(self.plan_ok(0, 10), [])                        # lib 1.2.0 would still not satisfy app
        self.rel("wren", "lib", "5.0.0", day=1)
        self.adv("A2", "wren", "lib", [rng(None, "5.0.0")], day=1)
        ups = self.plan_ok(1, 10)
        self.assertEqual(self.by_pkg(ups), {"lib": "5.0.0"})             # 5.0.0 mends it

    def test_L136_an_unrelated_upgrade_is_allowed_beside_a_broken_requirement(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0"):
            self.rel("wren", "other", v)
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0", [("lib", "9.0.0", None)])      # broken before and after
        self.adv("A1", "wren", "other", [rng(None, "1.1.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0"), ("wren", "other", "1.0.0")])
        self.assertEqual(self.by_pkg(self.plan_ok(0, 5)), {"other": "1.1.0"})

    def test_L138_combined_not_one_by_one(self):
        """Each of the three upgrades alone breaks a requirement; together they hold."""
        self.start(4)
        spec_example(self)
        for single in ({"libz": "1.1.0"}, {"api": "2.0.0"}, {"worker": "2.0.0"}, {"libz": "1.1.0", "api": "2.0.0"}):
            moved = {("wren", k): v for k, v in single.items()}
            self.assertTrue(self.m.broken("d3", moved), single)
        full = {("wren", "libz"): "1.1.0", ("wren", "api"): "2.0.0", ("wren", "worker"): "2.0.0"}
        self.assertFalse(self.m.broken("d3", full))
        self.assertEqual(len(self.plan_ok(0, 3)), 3)

    def test_L138_deployments_are_independent_of_each_other(self):
        self.start(4)
        spec_example(self)
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
        self.runs("d2", [("wren", "libz", "1.0.0")])                     # nothing requires libz here
        ups = self.plan_ok(0, 4)                                         # d2's libz may take a slot of its own: 4 in all
        self.assertEqual({(u["deployment_id"], u["package"]) for u in ups},
                         {("d1", "libz"), ("d1", "api"), ("d1", "worker"), ("d3", "libz"), ("d3", "api"), ("d3", "worker"),
                          ("d2", "libz")})
        self.assertFalse(any(u["package"] == "worker" for u in ups if u["deployment_id"] == "d2"))

    def test_L137_a_set_may_not_fit_while_a_single_does(self):
        self.start(4)
        spec_example(self)
        self.rel("wren", "solo", "1.0.0")
        self.rel("wren", "solo", "1.1.0")
        self.adv("A9", "wren", "solo", [rng(None, "1.1.0")], 1)
        self.runs("d1", [("wren", "solo", "1.0.0")])
        ups = self.plan_ok(0, 2)
        self.assertEqual(self.by_pkg(ups), {"solo": "1.1.0"})            # the 3-slot set does not fit; the single does
        self.plan_ok(1, 3)
        ups = self.plan_ok(2, 4)
        self.assertEqual(len(ups), 4)

    def test_L137_set_of_two_that_needs_a_non_closing_upgrade(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0", [("lib", None, "1.1.0")])
        self.rel("wren", "app", "1.1.0", [("lib", "1.1.0", None)])
        self.adv("A1", "wren", "lib", [rng(None, "1.1.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0")])
        self.assertEqual(self.plan_ok(0, 1), [])
        self.assertEqual(self.by_pkg(self.plan_ok(1, 2)), {"lib": "1.1.0", "app": "1.1.0"})

    def test_L137_shared_slots_in_a_set(self):
        """Two deployments move the same bundle to the same versions: three slots, not six."""
        self.start(4)
        spec_example(self)
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
        ups = self.plan_ok(0, 3)
        self.assertEqual(len(ups), 6)
        self.assertEqual(self.m.slots_of(ups), 3)

    def test_L137_plain_set_takes_one_slot_per_upgrade(self):
        self.start(4)
        spec_example(self, eco=None)
        self.runs("d1", [(None, "libz", "1.0.0"), (None, "api", "1.0.0"), (None, "worker", "1.0.0")])
        self.assertEqual(len(self.plan_ok(0, 5)), 3)
        self.assertEqual(len(self.plan_ok(1, 6)), 6)

    def test_L137_frozen_and_out_of_window_deployments_are_left_out(self):
        deps = deps_all_days(4)
        deps[0]["windows"] = [0]
        self.start(deps=deps)
        spec_example(self)
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
        ups = self.plan_ok(1, 9)                                         # day 1: d1 is out of window
        self.assertEqual({u["deployment_id"] for u in ups}, {"d3"})
        ok(freeze("d3", 7, 7, 1), 201)
        self.m.deps["d3"]["freezes"].append((7, 7))
        ups = self.plan_ok(7, 9)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1"})
        self.assertEqual(len(ups), 3)

    def test_L136_yanked_versions_are_not_part_of_a_set(self):
        self.start(4)
        spec_example(self)
        ok(yank("wren", "worker", "2.0.0", 0), 200)
        self.m.yank("wren", "worker", "2.0.0")
        self.assertEqual(self.plan_ok(0, 5), [])                         # the bundle needs worker 2.0.0
        self.rel("wren", "worker", "2.1.0", [("libz", "1.1.0", "2.0.0")], 1)
        ups = self.plan_ok(1, 3)
        self.assertEqual(self.by_pkg(ups), {"libz": "1.1.0", "api": "2.0.0", "worker": "2.1.0"})

    def test_L137_equal_versions_in_requirements_use_the_ecosystems_order(self):
        self.start(4)
        self.rel("heron", "lib", "1.0")
        self.rel("heron", "lib", "2.0")
        self.rel("heron", "app", "1.0", [("lib", None, "2.0")])
        self.rel("heron", "app", "2.0", [("lib", "2.0.0", None)])         # 2.0.0 is the same version as 2.0
        self.adv("A1", "heron", "lib", [rng(None, "2.0.0.0")])
        self.runs("d1", [("heron", "app", "1.0.0"), ("heron", "lib", "1.0")])
        ups = self.plan_ok(0, 2)
        self.assertEqual(self.by_pkg(ups), {"lib": "2.0", "app": "2.0"})

    def test_L136_random_requirement_worlds_against_the_model(self):
        for seed in range(40):
            rnd = random.Random(1360 + seed)
            deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(2, 7)))} for i in range(rnd.randint(2, 4))]
            self.start(deps=deps)
            eco = rnd.choice(("wren", "heron", "crane", None))
            chain = CHAINS[eco or "plain"]
            names = [f"p{i}" for i in range(rnd.randint(2, 4))]
            idx = {p: sorted(rnd.sample(range(len(chain)), rnd.randint(2, 4))) for p in names}
            texts = {p: [chain[i] for i in idx[p]] for p in names}
            for p in names:
                for t in texts[p]:
                    needs = []
                    for n in rnd.sample([x for x in names if x != p], rnd.randint(0, min(2, len(names) - 1))):
                        pair = sorted(rnd.sample(texts[n], 2), key=texts[n].index) if len(texts[n]) > 1 else [texts[n][0], None]
                        lo, hi = pair
                        needs.append((n, lo if rnd.random() < 0.7 else None, hi if rnd.random() < 0.8 else None))
                    self.rel(eco, p, t, needs)
            for i in range(rnd.randint(1, 3)):
                p = rnd.choice(names)
                t = texts[p]
                a, b = sorted(rnd.sample(range(len(t)), 2)) if len(t) > 1 else (0, 0)
                self.adv(f"A{i}", eco, p, [rng(t[a] if rnd.random() < 0.6 else None, t[b] if b else None)], rnd.randint(1, 100))
            for d in deps:
                run = [(eco, p, rnd.choice(texts[p])) for p in names if rnd.random() < 0.85]
                self.runs(d["deployment_id"], run)
            if rnd.random() < 0.4:
                p = rnd.choice(names)
                y = rnd.choice(texts[p])
                ok(yank(eco, p, y, 0), 200)
                self.m.yank(eco or "plain", p, y)
            for day in range(4):
                slots = rnd.choice((0, 1, 2, 3, 4, 6, 20))
                ups = self.plan_ok(day, slots)
                self.m.carry_out(ups)
                for dd in {u["deployment_id"] for u in ups}:
                    self.runs(dd, [(None if e == "plain" else e, p, v) for e, p, v in self.m.scan_list(dd)], day)

    def test_L139_plan_with_requirements_is_fast(self):
        """The full-volume timing is in test_perf (L13/L139); here a bundle-heavy fleet."""
        n = 60
        deps = [{"deployment_id": f"d{i:03}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
                for i in range(n)]
        self.start(deps=deps)
        for lib in range(10):
            L, A, W = f"lib{lib}", f"api{lib}", f"wrk{lib}"
            for v in ("1.0.0", "1.1.0", "2.0.0"):
                self.rel("wren", L, v)
            self.rel("wren", A, "1.0.0", [(L, None, "1.1.0")])
            self.rel("wren", W, "1.0.0", [(L, None, "1.1.0")])
            self.rel("wren", A, "2.0.0", [(L, "1.1.0", None)])
            self.rel("wren", W, "2.0.0", [(L, "1.1.0", "2.0.0")])
            self.adv(f"A{lib}", "wren", L, [rng(None, "1.1.0")], 90)
        for d in deps:
            self.runs(d["deployment_id"], [("wren", f"{k}{i}", "1.0.0") for i in range(10) for k in ("lib", "api", "wrk")])
        t0 = time.monotonic()
        r = ok(plan(0, 1000), 201)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(len(upgrades(r)), 60 * 30)
