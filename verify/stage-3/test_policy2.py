"""L125: the stage-2 starting policy, reproduced independently here, against a service started with PLAN_POLICY=start
(EXPOSURE_BASELINE_URL). L126 is measured in test_world2."""
import random

import ref
from tables import CHAINS
from lib import *
from model2 import Model2
import test_slots as ts

BASELINE = os.environ.get("EXPOSURE_BASELINE_URL", "")


def start_policy(m, day, slots, crit, sev, exposures):
    """Ledger L125 written from the text: section 14 + ecosystems, shared slots, no frozen deployment, no yanked release."""
    import functools
    cands = []
    for e in exposures:
        d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
        if day % 7 not in m.deps[d]["windows"] or m.frozen(d, day):
            continue
        run = m.deps[d]["run"][(eco, p)]
        ranges = m.adv[a][2]
        closers = sorted((v for v in m.candidates(eco, p, run) if not ref.inside(eco, v, ranges)),
                         key=functools.cmp_to_key(lambda x, y, eco=eco: ref.cmp(eco, x, y)))
        w = crit[d] * sev[a] * (10 if e["exploited"] else 1) * (5 if day > e["fix_by"] else 1)
        cands.append((-w, d, a, eco, p, closers))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))
    plan_, shared, used = {}, set(), 0
    for _, d, a, eco, p, closers in cands:
        if (d, eco, p) in plan_ or not closers:
            continue
        for v in closers:                                  # oldest first
            k = (eco, p, ref.cmp_key(eco, v))
            cost = 1 if (eco == "plain" or k not in shared) else 0
            if used + cost <= slots:
                plan_[(d, eco, p)] = v
                used += cost
                shared.add(k)
                break
    return sorted(({"deployment_id": d, "ecosystem": e, "package": p, "version": v} for (d, e, p), v in plan_.items()),
                  key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))


@unittest.skipUnless(BASELINE, "EXPOSURE_BASELINE_URL not set")
class Policy(ts.Scenario):
    RESET = False

    def test_L125_start_policy_matches_the_spec(self):
        with target(BASELINE):
            for seed in range(14):
                rnd = random.Random(1250 + seed)
                deps = [{"deployment_id": f"d{i:02}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                         "windows": sorted(rnd.sample(range(7), rnd.randint(1, 7)))} for i in range(rnd.randint(4, 12))]
                self.start(deps=deps)
                crit = {d["deployment_id"]: d["criticality"] for d in deps}
                pk_ = {}
                for e in ECOS:
                    for pname in ("libz", "libq")[: rnd.randint(1, 2)]:
                        chain = CHAINS[e]
                        idx = sorted(rnd.sample(range(len(chain)), rnd.randint(3, 9)))
                        pk_[(e, pname)] = [chain[i] for i in idx]
                        self.rel(e, pname, *pk_[(e, pname)])
                sev = {}
                for i in range(rnd.randint(4, 14)):
                    (e, pname), texts = rnd.choice(sorted(pk_.items()))
                    a, b = sorted(rnd.sample(range(len(texts)), 2))
                    sev[f"A{i:02}"] = rnd.randint(0, 100)
                    self.adv(f"A{i:02}", e, pname, [rng(texts[a] if rnd.random() < 0.8 else None, texts[b] if rnd.random() < 0.9 else None)],
                             sev[f"A{i:02}"])
                for d in deps:
                    running = [(e, p, rnd.choice(t)) for (e, p), t in sorted(pk_.items()) if rnd.random() < 0.6]
                    self.runs(d["deployment_id"], running)
                if self.m.adv:
                    ok(exploited(rnd.choice(sorted(self.m.adv)), 1), 200)
                day = 1
                for step in range(7):
                    day += rnd.choice((1, 1, 2, 8, 30))
                    ok(releasee("plain", "zz-clock", f"{step + 1}.0.0", day), 201)
                    if step == 2:
                        (e, p), t = rnd.choice(sorted(pk_.items()))
                        self.yank_(e, p, rnd.choice(t), day)
                    if step in (1, 4):
                        self.freeze_(rnd.choice(deps)["deployment_id"], day, day + rnd.choice((0, 2, 5)), day)
                    slots = rnd.choice((1, 2, 3, 4, 6))
                    want = start_policy(self.m, day, slots, crit, sev, exposures_raw(limit=500))
                    got = upgrades(ok(plan(day, slots), 201))
                    self.assertEqual(self.m.violations(day, slots, got), [], f"seed {seed} day {day}")
                    self.assertEqual(sorted(got, key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"])), want,
                                     f"seed {seed} day {day} slots {slots}")
                    self.m.carry_out(got)
                    for dd in {u["deployment_id"] for u in got}:
                        self.runs(dd, self.m.scan_list(dd), day)

    def test_L125_shared_slot_example_from_the_spec(self):
        with target(BASELINE):
            self.start(6)
            self.rel("heron", "libz", "1.0", "2.0", "2.1")
            self.rel("crane", "libz", "1.0", "2.0")
            self.adv("A1", "heron", "libz", [rng(None, "2.0")], 50)
            self.adv("A4", "heron", "libz", [rng("1.0", "2.0")], 60)
            self.adv("A5", "crane", "libz", [rng(None, "2.0")], 40)
            for d in ("d1", "d2", "d3", "d4"):
                self.runs(d, [("heron", "libz", "1.0")])
            self.runs("d5", [("crane", "libz", "1.0")])
            ups = upgrades(ok(plan(0, 3), 201))
            by = {u["deployment_id"]: u for u in ups}
            self.assertEqual(sorted(by), ["d1", "d2", "d3", "d4", "d5"])         # three slots: heron 2.0, ... fits all five
            self.assertEqual({u["version"] for u in ups if u["ecosystem"] == "heron"}, {"2.0"})
            self.assertEqual(self.m.slots_of(ups), 2)

    def test_L125_joining_a_full_slot_is_allowed(self):
        with target(BASELINE):
            self.start(6)
            self.rel("wren", "libz", "1.0.0", "1.1.0")
            self.rel(None, "libp", "1.0.0", "1.1.0")
            self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 90)
            self.adv("A2", None, "libp", [rng(None, "1.1.0")], 10)
            for d in ("d1", "d2", "d3"):
                self.runs(d, [("wren", "libz", "1.0.0")])
            self.runs("d4", [(None, "libp", "1.0.0")])
            self.runs("d5", [(None, "libp", "1.0.0")])
            ups = upgrades(ok(plan(0, 1), 201))
            self.assertEqual(sorted(u["deployment_id"] for u in ups), ["d1", "d2", "d3"])     # one slot: all three wren, no plain

    def test_L125_oldest_version_that_fits_the_slots(self):
        """The oldest closing version would open a second slot; a newer one joins the slot already taken."""
        with target(BASELINE):
            self.start(6)
            self.rel("heron", "libz", "1.0", "2.0", "2.1")
            self.adv("A1", "heron", "libz", [rng(None, "2.0")], 10)                  # d1: 2.0 or 2.1
            self.adv("A2", "heron", "libz", [rng("1.1", "2.1")], 90)                 # d2 runs 2.0: only 2.1 closes it, and goes first
            self.runs("d1", [("heron", "libz", "1.0")])
            self.runs("d2", [("heron", "libz", "2.0")])
            ups = upgrades(ok(plan(0, 1), 201))
            self.assertEqual({u["deployment_id"]: u["version"] for u in ups}, {"d1": "2.1", "d2": "2.1"})

    def test_L125_skips_what_it_cannot_close_and_goes_on(self):
        with target(BASELINE):
            self.start(6)
            self.rel("wren", "libz", "1.0.0", "1.1.0")
            self.rel("crane", "libz", "1.0", "1.1")
            self.adv("A1", "wren", "libz", [rng(None, "9.9.9")], 99)                  # nothing closes it: every release inside
            self.adv("A2", "crane", "libz", [rng(None, "1.1")], 10)
            self.runs("d1", [("wren", "libz", "1.0.0")])
            self.runs("d2", [("crane", "libz", "1.0")])
            ups = upgrades(ok(plan(0, 1), 201))
            self.assertEqual([u["deployment_id"] for u in ups], ["d2"])

    def test_L125_yanked_and_frozen_are_left_out(self):
        with target(BASELINE):
            self.start(6)
            self.rel("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
            self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 50)
            self.runs("d1", [("wren", "libz", "1.0.0")])
            self.runs("d2", [("wren", "libz", "1.0.0")])
            self.yank_("wren", "libz", "1.1.0")
            self.freeze_("d2", 0, 0)
            ups = upgrades(ok(plan(0, 5), 201))
            self.assertEqual(ups, [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.2.0"}])
