"""Stage 2 plans: slot sharing, yanked releases, frozen deployments: L104-L106, L109, L112 (L125 in test_policy2)."""
import random

import ref
from model2 import Model2
from tables import CHAINS
from lib import *


def deps_all_days(n, crit=None):
    return [{"deployment_id": f"d{i}", "team_id": "t1" if i % 2 else "t2", "criticality": (crit or [3, 2, 5, 1, 4, 3, 2, 5])[i % 8],
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, n + 1)]


class Scenario(T):
    RESET = False

    def start(self, n=6, deps=None):
        deps = deps or deps_all_days(n)
        ok(reset(fleet(teams=[{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}], deployments=deps)), 204)
        self.m = Model2(deps)

    def rel(self, eco, pkg, *vs, day=0):
        for v in vs:
            ok(releasee(eco, pkg, v, day), 201)
            self.m.release(eco or "plain", pkg, v)

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0):
        ok(advisorye(aid, eco, pkg, ranges, sev, 100, day), 201)
        self.m.adv[aid] = (eco or "plain", pkg, ranges)

    def runs(self, dep, running, day=0):
        ok(scane(dep, running, day), 200)
        self.m.run(dep, [(e or "plain", p, v) for e, p, v in running])

    def yank_(self, eco, pkg, v, day=0):
        ok(yank(eco, pkg, v, day), 200)
        self.m.yank(eco or "plain", pkg, v)

    def freeze_(self, dep, a, b, day=0):
        ok(freeze(dep, a, b, day), 201)
        self.m.deps[dep]["freezes"].append((a, b))

    def plan_ok(self, day, slots):
        r = ok(plan(day, slots), 201)
        ups = upgrades(r)
        self.assertEqual(self.m.violations(day, slots, ups), [], f"plan {ups}")
        return ups


class Slots(Scenario):
    def test_L104_shared_slot_for_one_version_across_deployments(self):
        self.start(6)
        self.rel("heron", "libz", "1.0", "2.0", "2.1")
        self.rel("crane", "libz", "1.0", "2.0")
        self.adv("A1", "heron", "libz", [rng(None, "2.0")])
        self.adv("A2", "heron", "libz", [rng("1.0", "2.1")])
        self.adv("A3", "crane", "libz", [rng(None, "2.0")])
        for d in ("d1", "d2", "d3"):
            self.runs(d, [("heron", "libz", "1.0")])
        self.runs("d4", [("heron", "libz", "1.0")])
        self.runs("d5", [("crane", "libz", "1.0")])
        ups = self.plan_ok(0, 100)
        used = self.m.slots_of(ups)
        self.assertGreaterEqual(len(ups), 5)                  # everything closable fits in 100 slots
        self.assertLessEqual(used, len(ups))
        self.assertEqual({(u["deployment_id"]) for u in ups}, {"d1", "d2", "d3", "d4", "d5"})

    def test_L104_three_deployments_one_version_fit_in_one_slot(self):
        self.start(6)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3"):
            self.runs(d, [("wren", "libz", "1.0.0")])
        ups = self.plan_ok(0, 1)
        self.assertEqual(self.m.slots_of(ups), 1)
        self.assertGreaterEqual(len(ups), 1)

    def test_L104_plain_upgrades_take_a_slot_each(self):
        self.start(6)
        self.rel(None, "libz", "1.0.0", "1.1.0")
        self.adv("A1", None, "libz", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3", "d4"):
            self.runs(d, [(None, "libz", "1.0.0")])
        for day, slots in ((0, 1), (1, 2), (2, 3), (3, 4), (4, 100)):
            ups = self.plan_ok(day, slots)
            self.assertEqual(len(ups), min(slots, 4), day)

    def test_L104_same_version_other_ecosystem_is_another_slot(self):
        self.start(6)
        for e in ("wren", "heron", "crane"):
            v0, v1 = ("1.0.0", "1.1.0") if e == "wren" else ("1.0", "1.1")
            self.rel(e, "libz", v0, v1)
            self.adv(f"A-{e}", e, "libz", [rng(None, v1)])
            self.runs({"wren": "d1", "heron": "d2", "crane": "d3"}[e], [(e, "libz", v0)])
        ups = self.plan_ok(0, 2)
        self.assertEqual(self.m.slots_of(ups), 2)
        self.assertEqual(len(ups), 2)
        ups = self.plan_ok(1, 3)
        self.assertEqual(len(ups), 3)

    def test_L104_different_versions_do_not_share(self):
        self.start(6)
        self.rel("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])       # d1,d2 -> 1.1.0 or 1.2.0
        self.adv("A2", "wren", "libz", [rng("1.1.0", "1.2.0")])    # d3 at 1.1.0 -> 1.2.0
        self.runs("d1", [("wren", "libz", "1.0.0")])
        self.runs("d2", [("wren", "libz", "1.0.0")])
        self.runs("d3", [("wren", "libz", "1.1.0")])
        ups = self.plan_ok(0, 1)
        self.assertEqual(self.m.slots_of(ups), 1)
        self.assertGreaterEqual(len(ups), 1)
        ups = self.plan_ok(1, 100)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d2", "d3"})

    def test_L104_equal_versions_share_regardless_of_text(self):
        """Two deployments run different spellings of the same version; both upgrade to the one release."""
        self.start(6)
        self.rel("heron", "libz", "1.0", "2.0")
        self.adv("A1", "heron", "libz", [rng(None, "2.0")])
        self.runs("d1", [("heron", "libz", "1.0")])
        self.runs("d2", [("heron", "libz", "1.0.0")])
        ups = self.plan_ok(0, 1)
        self.assertEqual(self.m.slots_of(ups), 1)

    def test_L105_at_most_slots_and_one_per_pair(self):
        self.start(6)
        self.rel("wren", "libz", "1.0.0", "1.1.0", "1.2.0", "1.3.0")
        self.rel("crane", "libq", "1.0", "1.1", "1.2")
        self.rel(None, "libp", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.adv("A2", "wren", "libz", [rng("1.0.0", "1.2.0")])        # second advisory on the same pair
        self.adv("A3", "crane", "libq", [rng(None, "1.2")])
        self.adv("A4", None, "libp", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3", "d4", "d5"):
            self.runs(d, [("wren", "libz", "1.0.0"), ("crane", "libq", "1.0"), (None, "libp", "1.0.0")])
        for day, slots in enumerate((0, 1, 2, 3, 4, 5, 6, 50)):
            ups = self.plan_ok(day, slots)
            self.assertLessEqual(self.m.slots_of(ups), slots)
            self.assertEqual(len({(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups}), len(ups))

    def test_L105_slots_zero(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d1", [("wren", "libz", "1.0.0")])
        self.assertEqual(upgrades(ok(plan(0, 0), 201)), [])

    def test_L106_maximal_in_slots(self):
        """With slots to spare, every closable pair is upgraded; with a shared slot nothing is left behind."""
        self.start(6)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.rel("heron", "libz", "1.0", "1.1")
        self.rel(None, "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.adv("A2", "heron", "libz", [rng(None, "1.1")])
        self.adv("A3", None, "libz", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3"):
            self.runs(d, [("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), (None, "libz", "1.0.0")])
        ups = self.plan_ok(0, 5)                              # wren 1 slot + heron 1 slot + 3 plain = 5: all nine fit
        self.assertGreaterEqual(len(ups), 5)
        ups = self.plan_ok(1, 4)                              # plain takes three, so one of the shared slots is not used by both
        self.assertLessEqual(self.m.slots_of(ups), 4)

    def test_L106_exposure_no_release_can_close_leaves_slots_unused(self):
        self.start(3)
        self.rel("crane", "libz", "1.0", "1.1")
        self.adv("A1", "crane", "libz", [rng("1.0", None)])      # every release is inside
        self.runs("d1", [("crane", "libz", "1.0")])
        self.assertEqual(self.plan_ok(0, 5), [])

    def test_L106_random_ecosystem_fleets(self):
        for seed in range(30):
            rnd = random.Random(seed)
            deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(1, 7)))} for i in range(rnd.randint(3, 9))]
            self.start(deps=deps)
            pk_ = {}
            for e in ECOS:
                for pname in ("libz", "libq")[: rnd.randint(1, 2)]:
                    chain = CHAINS[e]
                    vs = sorted(rnd.sample(range(len(chain)), rnd.randint(3, 8)))
                    texts = [chain[i] for i in vs]
                    pk_[(e, pname)] = texts
                    self.rel(e, pname, *texts)
            for i in range(rnd.randint(2, 8)):
                (e, pname), texts = rnd.choice(sorted(pk_.items()))
                a, b = sorted(rnd.sample(range(len(texts)), 2))
                ranges = [rng(texts[a] if rnd.random() < 0.8 else None, texts[b] if rnd.random() < 0.9 else None)]
                self.adv(f"A{i}", e, pname, ranges, rnd.randint(0, 100))
            for d in deps:
                running = [(e, p, rnd.choice(t)) for (e, p), t in sorted(pk_.items()) if rnd.random() < 0.6]
                self.runs(d["deployment_id"], running)
            for day in range(8):
                if day == 2 and pk_:                       # a yank and a freeze in the middle of the week
                    (e, p), t = rnd.choice(sorted(pk_.items()))
                    self.yank_(e, p, rnd.choice(t), day)
                    self.freeze_(rnd.choice(deps)["deployment_id"], day + 1, day + 3, day)
                slots = rnd.choice([0, 1, 2, 3, 5, 8, 100])
                ups = self.plan_ok(day, slots)
                self.m.carry_out(ups)
                for d in {u["deployment_id"] for u in ups}:
                    self.runs(d, self.m.scan_list(d), day)


class Yanks(Scenario):
    def test_L109_a_yanked_release_is_never_planned(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0")])
        self.yank_("wren", "libz", "1.1.0")
        ups = self.plan_ok(0, 5)
        self.assertEqual(ups, [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "1.2.0"}])

    def test_L109_only_a_yanked_closer_leaves_the_exposure_open(self):
        self.start(3)
        self.rel("crane", "libz", "1.0", "1.1")
        self.adv("A1", "crane", "libz", [rng(None, "1.1")])
        self.runs("d3", [("crane", "libz", "1.0")])
        self.yank_("crane", "libz", "1.1")
        self.assertEqual(self.plan_ok(0, 5), [])            # rule 4 ignores yanked versions: nothing to close it with

    def test_L109_yank_takes_effect_from_the_yank_on(self):
        self.start(3)
        self.rel("heron", "libz", "1.0", "1.1", "1.2")
        self.adv("A1", "heron", "libz", [rng(None, "1.1")])
        self.runs("d3", [("heron", "libz", "1.0")])
        first = self.plan_ok(0, 5)
        self.assertEqual(len(first), 1)
        self.yank_("heron", "libz", "1.1", 1)
        self.yank_("heron", "libz", "1.2", 1)
        self.assertEqual(self.plan_ok(1, 5), [])

    def test_L109_scan_may_still_report_a_yanked_release(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.yank_("wren", "libz", "1.1.0")
        r = ok(scane("d1", [("wren", "libz", "1.1.0")]), 200)
        self.assertEqual(r.raw["deployment"]["packages"][0]["version"], "1.1.0")
        r = ok(scane("d1", [("wren", "libz", "1.1.0+other")]), 200)         # equal to the yanked release

    def test_L109_yanking_by_another_spelling_yanks_the_release(self):
        self.start(3)
        self.rel("heron", "libz", "1.0", "2.0", "3.0")
        self.adv("A1", "heron", "libz", [rng(None, "2.0")])
        self.runs("d3", [("heron", "libz", "1.0")])
        ok(yank("heron", "libz", "2.0.0.0"), 200)           # same version as the release "2.0"
        self.m.yank("heron", "libz", "2.0")
        ups = self.plan_ok(0, 5)
        self.assertEqual(ups, [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "3.0"}])

    def test_L109_a_yanked_version_in_the_start_of_a_range_still_matches_the_exposure(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "2.0.0")
        self.adv("A1", "wren", "libz", [rng("1.0.0", "2.0.0")])
        self.runs("d1", [("wren", "libz", "1.0.0")])
        self.yank_("wren", "libz", "1.0.0")
        self.assertEqual(len(exposures_raw()), 1)            # yanks do not change what is exposed

    def test_L109_other_ecosystem_same_name_is_not_yanked(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.rel("plain", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.adv("A2", "plain", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0")])
        self.yank_("wren", "libz", "1.1.0")
        ups = self.plan_ok(0, 5)
        self.assertEqual(ups, [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}])


class Freezes(Scenario):
    def test_L112_frozen_days_inclusive(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0")])
        self.freeze_("d3", 3, 5, 0)
        for day, frozen in ((1, False), (2, False), (3, True), (4, True), (5, True), (6, False)):
            ups = self.plan_ok(day, 2)
            self.assertEqual(bool(ups), not frozen, f"day {day}")

    def test_L112_freeze_beats_windows_and_only_that_deployment(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3"):
            self.runs(d, [("wren", "libz", "1.0.0")])
        self.freeze_("d2", 0, 0, 0)
        ups = self.plan_ok(0, 3)
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d1", "d3"])

    def test_L112_several_freezes_of_one_deployment(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0")])
        self.freeze_("d3", 1, 1, 0)
        self.freeze_("d3", 4, 5, 0)
        self.assertEqual(len(self.plan_ok(0, 2)), 1)
        self.freeze_("d3", 2, 2, 1)             # a freeze added later, from the day after the request's day
        for day, frozen in ((1, True), (2, True), (3, False), (4, True), (5, True), (6, False)):
            self.assertEqual(bool(self.plan_ok(day, 2)), not frozen, day)

    def test_L112_freeze_does_not_close_exposures_or_change_state(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0")])
        before = (exposures_raw(), summary(), deployment("d3").raw)
        self.freeze_("d3", 0, 10, 0)
        self.assertEqual((exposures_raw(), summary(), deployment("d3").raw), before)

    def test_L112_frozen_deployment_does_not_hold_a_shared_slot(self):
        self.start(4)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        for d in ("d1", "d2", "d3"):
            self.runs(d, [("wren", "libz", "1.0.0")])
        self.freeze_("d1", 0, 0, 0)
        ups = self.plan_ok(0, 1)
        self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d2", "d3"])

    def test_L112_freeze_in_the_past_of_plan_day_is_over(self):
        self.start(3)
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")])
        self.runs("d3", [("wren", "libz", "1.0.0")])
        self.freeze_("d3", 0, 1, 0)
        self.assertTrue(self.plan_ok(2, 1))
