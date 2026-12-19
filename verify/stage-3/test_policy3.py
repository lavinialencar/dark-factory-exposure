"""L151: the stage-3 starting policy, reproduced independently here (model3.Model3.start_policy), against a service
started with PLAN_POLICY=start (EXPOSURE_BASELINE_URL)."""
import random

import ref
from tables import CHAINS
from lib import *
from test_rules3 import Scen, spec_example, deps_all_days

BASELINE = os.environ.get("EXPOSURE_BASELINE_URL", "")


def sorted_ups(ups):
    return sorted(ups, key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))


@unittest.skipUnless(BASELINE, "EXPOSURE_BASELINE_URL not set")
class Policy3(Scen):
    def setUp(self):
        self._t = target(BASELINE)
        self._t.__enter__()

    def tearDown(self):
        self._t.__exit__(None, None, None)

    def expect(self, day, slots):
        crit = {d: v["criticality"] for d, v in zip(self.m.deps, self.deps_list)}
        sev = {a: self.sev[a] for a in self.m.adv}
        want, amb = self.m.start_policy(day, slots, crit, sev, exposures_raw(limit=500))
        got = sorted_ups(upgrades(ok(plan(day, slots), 201)))
        self.assertEqual(self.m.violations(day, slots, got), [], "the policy's plan must obey rules 3-5")
        return want, got, amb

    def start(self, n=4, deps=None):
        super().start(n, deps)
        self.deps_list = deps or deps_all_days(n)
        self.sev = {}

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0):
        super().adv(aid, eco, pkg, ranges, sev, day)
        self.sev[aid] = sev

    def test_L151_the_spec_example(self):
        self.start(4)
        spec_example(self)
        want, got, amb = self.expect(0, 3)
        self.assertEqual(sorted((u["package"], u["version"]) for u in got), [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])
        self.assertEqual(got, want)

    def test_L151_two_slots_pass_the_exposure_over(self):
        self.start(4)
        spec_example(self)
        for day, slots in enumerate((0, 1, 2)):
            self.assertEqual(upgrades(ok(plan(day, slots), 201)), [], slots)

    def test_L151_the_oldest_version_rule_3_allows(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "x", "1.0.0", [("lib", "1.2.0", None)])        # broken now; lib 1.1.0 would not mend it
        self.adv("A1", "wren", "lib", [rng(None, "1.1.0")], 80)
        self.runs("d1", [("wren", "lib", "1.0.0"), ("wren", "x", "1.0.0")])
        want, got, amb = self.expect(0, 5)
        self.assertEqual([(u["package"], u["version"]) for u in got], [("lib", "1.2.0")])
        self.assertEqual(got, want)

    def test_L151_pinned_list_for_the_new_release_requirement_scenario(self):
        """The scenario of test_L136_requirement_of_the_new_release_must_hold_for_the_version_run, where the default planner's
        choice is its own: under PLAN_POLICY=start the spec defines the versions, so the list is pinned against the model."""
        self.start(4)
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0")
        self.rel("wren", "app", "2.0.0", [("lib", "1.5.0", None)])
        self.adv("A1", "wren", "app", [rng(None, "2.0.0")])
        self.runs("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0")])
        self.runs("d2", [("wren", "app", "1.0.0"), ("wren", "lib", "1.5.0")])
        self.runs("d3", [("wren", "app", "1.0.0"), ("wren", "lib", "2.0.0")])
        want, got, amb = self.expect(0, 10)
        by = {(u["deployment_id"], u["package"]): u["version"] for u in got}
        self.assertEqual(by.get(("d1", "app")), "2.0.0")
        self.assertEqual(by.get(("d1", "lib")), "1.5.0")        # the oldest version that satisfies lib >= 1.5.0
        self.assertEqual(by.get(("d2", "app")), "2.0.0")
        self.assertEqual(by.get(("d3", "app")), "2.0.0")
        self.assertEqual(got, want)

    def test_L151_a_second_walk_adds_what_the_first_could_not(self):
        self.start(4)
        for v in ("1.0.0", "2.0.0"):
            self.rel("wren", "a", v)
        self.rel("wren", "b", "1.0.0")
        self.rel("wren", "b", "2.0.0", [("a", "2.0.0", None)])
        self.adv("AB", "wren", "b", [rng(None, "2.0.0")], 100)           # heavier: met first, blocked until a moves
        self.adv("AA", "wren", "a", [rng(None, "2.0.0")], 10)
        self.runs("d1", [("wren", "a", "1.0.0"), ("wren", "b", "1.0.0")])
        want, got, amb = self.expect(0, 2)
        self.assertEqual(sorted((u["package"], u["version"]) for u in got), [("a", "2.0.0"), ("b", "2.0.0")])
        self.assertEqual(got, want)
        want, got, amb = self.expect(1, 1)
        self.assertEqual([(u["package"], u["version"]) for u in got], [("a", "2.0.0")])
        self.assertEqual(got, want)

    def test_L151_a_set_for_the_first_closable_exposure(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0"):
            self.rel("wren", "lib", v)
        self.rel("wren", "app", "1.0.0", [("lib", None, "1.1.0")])
        self.rel("wren", "app", "1.1.0", [("lib", "1.1.0", None)])
        self.rel("wren", "solo", "1.0.0")
        self.rel("wren", "solo", "1.1.0")
        self.adv("A1", "wren", "lib", [rng(None, "1.1.0")], 99)
        self.adv("A2", "wren", "solo", [rng(None, "1.1.0")], 5)
        self.runs("d1", [("wren", "lib", "1.0.0"), ("wren", "app", "1.0.0"), ("wren", "solo", "1.0.0")])
        want, got, amb = self.expect(0, 2)                               # solo is added by the first walk, then the set does not fit
        self.assertEqual([(u["package"]) for u in got], ["solo"])
        self.assertEqual(got, want)
        want, got, amb = self.expect(1, 3)
        self.assertEqual(sorted(u["package"] for u in got), ["app", "lib", "solo"])
        self.assertEqual(got, want)

    def test_L151_random_requirement_worlds_against_the_reimplementation(self):
        compared = ambiguous = 0
        for seed in range(60):
            rnd = random.Random(1510 + seed)
            deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(1, rnd.randint(2, 4) + 1)]
            self.start(deps=deps)
            eco = rnd.choice(("wren", "heron", "crane", None))
            chain = CHAINS[eco or "plain"]
            names = [f"p{i}" for i in range(rnd.randint(2, 4))]
            texts = {p: [chain[i] for i in sorted(rnd.sample(range(len(chain)), rnd.randint(2, 4)))] for p in names}
            # strict chains only: no equal spellings, so the oldest closing release is unambiguous
            for p in names:
                for t in texts[p]:
                    needs = []
                    for n in rnd.sample([x for x in names if x != p], rnd.randint(0, min(2, len(names) - 1))):
                        pair = sorted(rnd.sample(texts[n], 2), key=texts[n].index) if len(texts[n]) > 1 else [texts[n][0], None]
                        needs.append((n, pair[0] if rnd.random() < 0.6 else None, pair[1] if rnd.random() < 0.8 else None))
                    self.rel(eco, p, t, needs)
            for i in range(rnd.randint(2, 5)):
                p = rnd.choice(names)
                t = texts[p]
                a, b = sorted(rnd.sample(range(len(t)), 2))
                self.adv(f"A{i}", eco, p, [rng(t[a] if rnd.random() < 0.5 else None, t[b])], rnd.randint(1, 100))
            for d in deps:
                self.runs(d["deployment_id"], [(eco, p, rnd.choice(texts[p])) for p in names if rnd.random() < 0.85])
            if self.m.adv and rnd.random() < 0.5:
                a = rnd.choice(sorted(self.m.adv))
                ok(exploited(a, 0), 200)
            for day in range(3):
                slots = rnd.choice((1, 2, 3, 4, 6, 20))
                want, got, amb = self.expect(day, slots)
                if amb:
                    ambiguous += 1
                else:
                    compared += 1
                    self.assertEqual(got, want, f"seed {seed} day {day} slots {slots}")
                self.m.carry_out(got)
                for dd in {u["deployment_id"] for u in got}:
                    self.runs(dd, [(None if e == "plain" else e, p, v) for e, p, v in self.m.scan_list(dd)], day)
        self.assertGreaterEqual(compared, 60, f"only {compared} unambiguous comparisons ({ambiguous} ambiguous)")
