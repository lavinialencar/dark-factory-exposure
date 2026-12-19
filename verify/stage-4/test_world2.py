"""Quarters played with the kit's stage-2 simulator (kit/challenges/exposure/test/world_2.py) and audited:
L1-L7, L13, L58-L62, L72-L74, L86-L127 (ecosystems, version order, slots, yanks, freezes), L126. The simulator keeps the truth independently of the service."""
import json as _json
import pathlib
import sys

from lib import *

KIT = pathlib.Path(os.environ.get("EXPOSURE_KIT", pathlib.Path(__file__).resolve().parents[4] / "kit" / "challenges" / "exposure" / "test"))
FAST = os.environ.get("EXPOSURE_FAST") == "1"
SEEDS = [int(x) for x in os.environ.get("EXPOSURE_SEEDS", "1,2,3" if not FAST else "1").split(",")]
BASELINE = os.environ.get("EXPOSURE_BASELINE_URL", "")     # a second service started with PLAN_POLICY=start
RESULTS = pathlib.Path(__file__).resolve().parent / "world_results.json"

try:
    sys.path.insert(0, str(KIT))
    import world_2 as sim
except Exception as e:           # httpx missing or kit absent
    sim = None
    WHY = repr(e)


def play(url, seed, **size):
    svc = sim.Http(url)
    try:
        w = sim.World(sim.make_quarter(seed, **size), svc, 2)
        w.play()
        sim.audit(w)
        return {"seed": seed, "loss": w.result.loss, "days": w.result.days, "calls": svc.calls,
                "slowest": round(svc.slowest, 3)}
    finally:
        svc.close()


def record(kind, row):
    try:
        data = _json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    except ValueError:
        data = {}
    data.setdefault(kind, []).append(row)
    RESULTS.write_text(_json.dumps(data, indent=1))


@unittest.skipIf(sim is None, "kit world_2 not importable (run with kit/.venv/bin/python)")
class World(T):
    RESET = False

    def test_L1_L2_L3_L4_L5_L6_L58_L59_L60_L61_L62_L72_L73_L87_L89_L94_L104_L105_L106_L109_L112_small_quarters_audit(self):
        """The simulator checks every day: exposures (open/close/fix_by/exploited/overdue), summary risk, plan rules,
        retries, token rotation. WorldError on the first difference."""
        for seed in SEEDS:
            row = play(BASE, seed, deployments=40, teams=5, packages=25, advisories=80, days=40)
            record("small", row)

    @unittest.skipIf(FAST, "--fast")
    def test_L7_L8_L13_L14_L94_default_size_quarter(self):
        row = play(BASE, 7, deployments=200, teams=8, packages=60, advisories=400, days=90)
        record("default", row)
        self.assertLess(row["slowest"], 1.0)

    @unittest.skipIf(FAST, "--fast")
    def test_L13_largest_quarter_within_the_data_volume(self):
        row = play(BASE, 11, **{k: v for k, v in sim.largest().items()})
        record("largest", row)
        self.assertLess(row["slowest"], 1.0)

    @unittest.skipIf(FAST, "--fast")
    def test_L74_L86_L126_loss_against_the_starting_policy(self):
        """[verifier threshold] needs EXPOSURE_BASELINE_URL (service with PLAN_POLICY=start). The service's quarter loss
        must be below the baseline's on a clear majority of seeds and not above it in total."""
        if not BASELINE:
            self.skipTest("EXPOSURE_BASELINE_URL not set: losses are recorded in world_results.json only")
        wins = ties = 0
        total_s = total_b = 0
        rows = []
        for seed in range(21, 21 + 6):
            size = dict(deployments=120, teams=8, packages=40, advisories=240, days=60)
            s = play(BASE, seed, **size)
            b = play(BASELINE, seed, **size)
            rows.append((seed, s["loss"], b["loss"]))
            total_s += s["loss"]
            total_b += b["loss"]
            wins += s["loss"] < b["loss"]
            ties += s["loss"] == b["loss"]
        record("loss_vs_baseline", {"rows": rows})
        self.assertLess(total_s, total_b, rows)
        self.assertGreaterEqual(wins + ties, len(rows) - 1, rows)
        self.assertGreater(wins, len(rows) // 2, rows)
