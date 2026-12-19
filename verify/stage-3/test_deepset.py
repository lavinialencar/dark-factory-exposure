"""L137 (rule 4 over sets), deep searches: the only closing set is long and sits in a huge space of other upgrades.
A planner that caps its set search must not treat the exposure as unclosable and spend the slots elsewhere."""
import time

from test_rules3 import Scen
from lib import *


class DeepSet(Scen):
    def chain(self, n, decoys, decoy_versions, eco=None, extra_chain_versions=3):
        """Packages c0..c{n-1}: ci 1.0.0 needs c{i+1} < 2.0.0, ci 2.0.0 needs c{i+1} in [2.0.0, 3.0.0), c{n-1} needs nothing.
        The advisory covers c0 < 2.0.0. Moving c0 to 2.0.0 forces every ci to 2.0.0, and c(i-1) at 1.x forbids c_i 2.0.0,
        so the closing set is exactly all n packages at 2.0.0. In between each has extra non-closing 1.x versions.
        Decoys d0..: independent packages with several newer versions each."""
        s = self
        mids = [f"1.{k}.0" for k in range(1, extra_chain_versions + 1)]
        for i in range(n):
            last = i == n - 1
            nxt = f"c{i + 1}"
            for v in ["1.0.0"] + mids:
                s.rel(eco, f"c{i}", v, [] if last else [(nxt, None, "2.0.0")])
            s.rel(eco, f"c{i}", "2.0.0", [] if last else [(nxt, "2.0.0", "3.0.0")])
        for j in range(decoys):
            for k in range(decoy_versions + 1):
                s.rel(eco, f"d{j}", f"1.{k}.0")
        s.adv("A1", eco, "c0", [rng(None, "2.0.0")], 80)
        run = [(eco, f"c{i}", "1.0.0") for i in range(n)] + [(eco, f"d{j}", "1.0.0") for j in range(decoys)]
        s.runs("d1", run)

    def closing_plan(self, slots):
        t0 = time.monotonic()
        r = ok(plan(0, slots), 201)
        took = time.monotonic() - t0
        ups = upgrades(r)
        moved = {(u["ecosystem"], u["package"]): u["version"] for u in ups if u["deployment_id"] == "d1"}
        eco = "plain"
        self.assertEqual(self.m.broken("d1", moved), [], f"rule 3 broken by {ups}")
        return ups, moved, took

    def check(self, n, decoys, decoy_versions, slots, eco=None, **kw):
        self.start(4)
        self.chain(n, decoys, decoy_versions, eco, **kw)
        ups, moved, took = self.closing_plan(slots)
        e = eco or "plain"
        self.assertEqual({k[1]: v for k, v in moved.items() if k[1].startswith("c")},
                         {f"c{i}": "2.0.0" for i in range(n)},
                         f"the only closing set is every chain package at 2.0.0; plan {ups}")
        print(f"deep set n={n} decoys={decoys}x{decoy_versions} slots={slots} plan {took:.3f}s")
        return took

    def test_L137_deep_set_of_four_among_many_decoys(self):
        self.check(4, 6, 5, 4)

    def test_L137_deep_set_of_six_among_many_decoys(self):
        self.check(6, 6, 6, 6)

    def test_L137_deep_set_of_eight_with_spare_slots(self):
        self.check(8, 5, 6, 12)

    def test_L137_deep_set_in_a_slot_sharing_ecosystem(self):
        """In wren, two deployments moving the same bundle share slots; one deployment still needs n slots here."""
        self.check(5, 5, 5, 5, eco="wren")

    def test_L137_deep_set_too_many_slots_needed_leaves_it_open(self):
        """One slot short: no set closes, so the plan may do anything rule 3 allows; it must not break rule 3."""
        self.start(4)
        self.chain(6, 5, 5)
        r = ok(plan(0, 5), 201)
        ups = upgrades(r)
        moved = {(u["ecosystem"], u["package"]): u["version"] for u in ups if u["deployment_id"] == "d1"}
        self.assertEqual(self.m.broken("d1", moved), [])
        self.assertLessEqual(self.m.slots_of(ups), 5)
        self.assertNotIn(("plain", "c0"), {k for k, v in moved.items() if v == "2.0.0"})

    def test_L137_deep_set_on_one_of_several_deployments(self):
        """d1 has the deep chain, d2 a cheap single closing upgrade; with slots n + 1 both close."""
        self.start(4)
        self.chain(5, 4, 5)
        self.rel(None, "solo", "1.0.0")
        self.rel(None, "solo", "1.1.0")
        self.adv("A2", None, "solo", [rng(None, "1.1.0")], 70)
        self.runs("d2", [(None, "solo", "1.0.0")])
        ups, moved, took = self.closing_plan(6)
        self.assertEqual({k[1]: v for k, v in moved.items() if k[1].startswith("c")}, {f"c{i}": "2.0.0" for i in range(5)})
        self.assertIn({"deployment_id": "d2", "package": "solo", "version": "1.1.0"},
                      [{k: u[k] for k in ("deployment_id", "package", "version")} for u in ups])
