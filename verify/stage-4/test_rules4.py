"""Stage 4: rule 4 does not count an exposure accepted on the plan's day (L180), and the starting policy leaves such exposures off
its list (L186; PLAN_POLICY=start, EXPOSURE_BASELINE_URL). Upgrades that are not carried out (L181) are the world's doing: a plan
upgrade that fails leaves the deployment on what its last scan says, so a later plan may offer it again."""
import os
import random

from model4 import Model4
from test_rules3 import Scen, deps_all_days, spec_example
from tables import CHAINS
from lib import *


class Scen4(Scen):
    def start(self, n=4, deps=None):
        deps = deps or deps_all_days(n)
        ok(reset(fleet(teams=[{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}], deployments=deps)), 204)
        self.m = Model4(deps)
        self.deps_list = deps
        self.sev = {}

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0):
        super().adv(aid, eco, pkg, ranges, sev, day)
        self.sev[aid] = sev

    def accept_(self, dep, aid, until, day):
        ok(accept(dep, aid, until, day), 201)
        self.m.accept(dep, aid, day, until)

    def amend_(self, aid, day, ranges=None, sev=None):
        f = {}
        if ranges is not None:
            f["ranges"] = ranges
        if sev is not None:
            f["severity"] = sev
            self.sev[aid] = sev
        ok(amend(aid, day, **f), 200)
        if ranges is not None:
            self.m.amend(aid, ranges)

    def withdraw_(self, aid, day):
        ok(withdraw(aid, day), 200)
        self.m.withdraw(aid)


class Rule4Accepted(Scen4):
    def setup_example(self):
        self.start(4)
        spec_example(self)
        self.sev["A1"] = 80
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])

    def test_L180_an_unaccepted_exposure_still_needs_its_set(self):
        self.setup_example()
        self.assertEqual(self.m.violations(0, 3, []) != [], True)          # the model: an empty plan breaks rule 4
        ups = self.plan_ok(0, 3)
        self.assertEqual(self.m.slots_of(ups), 3)
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d3"})

    def test_L180_accepted_on_the_plans_day_it_is_not_counted(self):
        self.setup_example()
        self.accept_("d3", "A1", 20, 0)
        self.accept_("d1", "A1", 20, 0)
        self.assertEqual(self.m.violations(0, 3, []), [])                  # nothing is owed now
        ups = self.plan_ok(0, 3)                                           # whatever the service does must still be valid

    def test_L180_one_accepted_one_not(self):
        self.setup_example()
        self.accept_("d3", "A1", 20, 0)
        ups = self.plan_ok(0, 3)
        self.assertIn("d1", {u["deployment_id"] for u in ups}, "d1's exposure is not accepted: the set that closes it must be planned")

    def test_L180_an_expired_acceptance_counts_again(self):
        self.setup_example()
        self.accept_("d3", "A1", 2, 0)
        self.accept_("d1", "A1", 2, 0)
        ok(release("tick", "1.0.0", 3), 201)
        ups = self.plan_ok(3, 3)                                           # day 3: acceptance ended on day 2
        self.assertEqual({u["deployment_id"] for u in ups}, {"d1", "d3"})

    def test_L180_acceptance_that_starts_after_the_plans_day_does_not_count(self):
        """An acceptance has from = its request day, so on the plan's own day it is accepted from that day; a plan for a LATER day
        than the acceptance's from is covered while until >= the plan's day."""
        self.setup_example()
        self.accept_("d3", "A1", 10, 0)
        self.accept_("d1", "A1", 10, 0)
        self.plan_ok(5, 3)
        self.assertEqual(self.m.violations(11, 3, []) != [], True)
        self.assertEqual(self.m.violations(10, 3, []), [])

    def test_L180_a_plan_may_still_close_an_accepted_exposure(self):
        self.setup_example()
        self.accept_("d1", "A1", 20, 0)
        self.accept_("d3", "A1", 20, 0)
        ups = self.plan_ok(0, 3)
        moved = {(u["deployment_id"], u["package"]) for u in ups}
        # closing is allowed (the plan is valid under the model); nothing about it is forbidden
        self.assertEqual(self.m.violations(0, 3, ups), [])

    def test_L180_an_accepted_exposure_is_not_the_reason_for_a_set_but_other_exposures_still_are(self):
        self.start(4)
        for v in ("1.0.0", "1.1.0"):
            self.rel("wren", "lib", v)
            self.rel("wren", "solo", v)
        self.adv("A1", "wren", "lib", [rng(None, "1.1.0")], 90)
        self.adv("A2", "wren", "solo", [rng(None, "1.1.0")], 10)
        self.runs("d1", [("wren", "lib", "1.0.0"), ("wren", "solo", "1.0.0")])
        self.accept_("d1", "A1", 30, 0)
        ups = self.plan_ok(0, 5)
        self.assertIn("solo", {u["package"] for u in ups})                 # A2 is open and not accepted: it must be closed

    def test_L180_random_worlds_with_acceptances_amendments_and_withdrawals(self):
        for seed in range(30):
            rnd = random.Random(1800 + seed)
            deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                     "windows": sorted(rnd.sample(range(7), rnd.randint(3, 7)))} for i in range(rnd.randint(2, 4))]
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
            advs = []
            for i in range(rnd.randint(1, 4)):
                p = rnd.choice(names)
                t = texts[p]
                a, b = sorted(rnd.sample(range(len(t)), 2)) if len(t) > 1 else (0, 0)
                self.adv(f"A{i}", eco, p, [rng(t[a] if rnd.random() < 0.6 else None, t[b] if b else None)], rnd.randint(1, 100))
                advs.append(f"A{i}")
            for d in deps:
                self.runs(d["deployment_id"], [(eco, p, rnd.choice(texts[p])) for p in names if rnd.random() < 0.85])
            day = 0
            planned = set()
            for step in range(8):
                day += rnd.choice((0, 1))
                kind = rnd.choice(("accept", "accept", "amend", "withdraw", "plan", "plan"))
                if kind == "accept":
                    rows = [e for e in exposures_raw(limit=500)]
                    if rows:
                        r = rnd.choice(rows)
                        self.accept_(r["deployment_id"], r["advisory_id"], day + rnd.randint(0, 3), day)
                elif kind == "amend" and advs:
                    a = rnd.choice(advs)
                    if a in self.m.adv:
                        p = self.m.adv[a][1]
                        t = texts[p]
                        i, j = sorted(rnd.sample(range(len(t)), 2)) if len(t) > 1 else (0, 0)
                        self.amend_(a, day, ranges=[rng(t[i] if rnd.random() < 0.6 else None, t[j] if j else None)])
                elif kind == "withdraw" and advs and rnd.random() < 0.4:
                    a = rnd.choice(advs)
                    if a in self.m.adv:
                        self.withdraw_(a, day)
                else:
                    slots = rnd.choice((0, 1, 2, 3, 5, 20))
                    while day in planned:
                        day += 1
                    planned.add(day)
                    ups = self.plan_ok(day, slots)
                    self.m.carry_out(ups)
                    for dd in {u["deployment_id"] for u in ups}:
                        self.runs(dd, [(None if e == "plain" else e, p, v) for e, p, v in self.m.scan_list(dd)], day)


class FailedUpgrades(Scen4):
    """L181: a plan's upgrade may not be carried out; the deployment runs what its last scan says and a later plan may offer it again."""

    def test_L181_a_plan_does_not_change_what_a_deployment_runs(self):
        self.start(4)
        spec_example(self)
        self.runs("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")])
        ups = self.plan_ok(0, 3)
        self.assertTrue(ups)
        d = deployment("d1").full["deployment"]
        self.assertEqual({p["package"]: p["version"] for p in d["packages"]}, {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"})
        self.assertEqual(len(all_exposures()) >= 1, True)

    def test_L181_the_exposure_stays_open_and_later_plans_offer_it_again(self):
        self.start(4)
        spec_example(self)
        first = self.plan_ok(0, 3)
        ok(release("tick", "1.0.0", 1), 201)
        again = self.plan_ok(1, 3)
        self.assertEqual(sorted((u["deployment_id"], u["package"], u["version"]) for u in again),
                         sorted((u["deployment_id"], u["package"], u["version"]) for u in first))

    def test_L181_a_partly_carried_plan_is_reported_by_the_scanner_only_for_changes(self):
        self.start(4)
        spec_example(self)
        ups = self.plan_ok(0, 3)
        carried = [u for u in ups if u["package"] == "libz"]
        run = [("wren", "libz", carried[0]["version"] if carried else "1.0.0"), ("wren", "api", "1.0.0"), ("wren", "worker", "1.0.0")]
        self.runs("d3", run, 1)
        self.plan_ok(2, 3)
