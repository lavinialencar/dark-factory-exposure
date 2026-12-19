"""Quarters played with the kit's stage-4 simulator (kit/challenges/exposure/test/world_4.py) and audited (L154-L190):
amendments, withdrawals, late scans and flags, failed upgrades, acceptances, known reads, for every profile including
interrupted. L1-L7, L13, L58-L62, L72-L74, L128-L152 still hold. The simulator keeps the truth independently of the service."""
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
    import world_4 as sim
except Exception as e:           # httpx missing or kit absent
    sim = None
    WHY = repr(e)


def play(url, seed, profile="standard", audit_days=None, **size):
    svc = sim.Http(url)
    try:
        w = sim.World(sim.make_quarter(seed, profile=profile, **size), svc, 4)
        w.play()
        sim.audit(w, audit_days)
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


PROFILES = ("standard", "shared", "staggered", "interrupted")


@unittest.skipIf(sim is None, "kit world_4 not importable (run with kit/.venv/bin/python)")
class World4(T):
    RESET = False

    def test_L154_L158_L165_L166_L167_L170_L171_L173_L175_L179_L181_L187_small_quarters_every_day_audit(self):
        """Every profile, small quarters, reads of the past checked on every day of the quarter."""
        for profile in PROFILES:
            for seed in SEEDS:
                row = play(BASE, seed, profile, "all", deployments=30, teams=4, packages=22, advisories=60, days=30)
                record("small4", {**row, "profile": profile})

    def test_L187_bundle_profiles_audit(self):
        for profile in ("shared", "staggered", "interrupted"):
            for seed in (31, 32):
                row = play(BASE, seed, profile, None, deployments=60, teams=5, packages=30, advisories=90, days=60)
                record("bundles4", {**row, "profile": profile})

    @unittest.skipIf(FAST, "--fast")
    def test_L174_L187_L188_default_size_quarters_within_a_second(self):
        for profile in PROFILES:
            row = play(BASE, 7, profile, None, deployments=200, teams=8, packages=60, advisories=400, days=90)
            record("default4", {**row, "profile": profile})
            self.assertLess(row["slowest"], 1.0, profile)

    @unittest.skipIf(FAST, "--fast")
    def test_L13_L174_L188_largest_quarters_within_a_second(self):
        for profile in PROFILES:
            row = play(BASE, 11, profile, None, **sim.largest(profile))
            record("largest4", {**row, "profile": profile})
            self.assertLess(row["slowest"], 1.0, profile)

    @unittest.skipIf(FAST, "--fast")
    def test_L152_L187_loss_against_the_start_policy_every_profile(self):
        """[verifier threshold] needs EXPOSURE_BASELINE_URL (service with PLAN_POLICY=start). On each profile the
        service's quarter loss is below the baseline's in total and on a clear majority of seeds."""
        if not BASELINE:
            self.skipTest("EXPOSURE_BASELINE_URL not set: losses are recorded in world_results.json only")
        for profile in PROFILES:
            wins = ties = 0
            total_s = total_b = 0
            rows = []
            for seed in range(21, 21 + 6):
                size = dict(deployments=120, teams=8, packages=40, advisories=240, days=60)
                s = play(BASE, seed, profile, None, **size)
                b = play(BASELINE, seed, profile, None, **size)
                rows.append((seed, s["loss"], b["loss"]))
                total_s += s["loss"]
                total_b += b["loss"]
                wins += s["loss"] < b["loss"]
                ties += s["loss"] == b["loss"]
            record("loss_vs_baseline4", {"profile": profile, "rows": rows})
            self.assertLess(total_s, total_b, (profile, rows))
            self.assertGreaterEqual(wins + ties, len(rows) - 1, (profile, rows))
            self.assertGreater(wins, len(rows) // 2, (profile, rows))

    @unittest.skipUnless(FAST, "the full L187 test covers this")
    def test_L152_L187_fast_one_normal_size_quarter_per_profile_against_the_baseline(self):
        """--fast: one normal-size, audited quarter per profile against the start-policy baseline (lead's decision)."""
        if not BASELINE:
            self.skipTest("EXPOSURE_BASELINE_URL not set")
        rows = {}
        for profile in PROFILES:
            s = play(BASE, 21, profile, None)
            b = play(BASELINE, 21, profile, None)
            rows[profile] = (s["loss"], b["loss"], s["slowest"], b["slowest"])
            print(f"L187 fast {profile} seed 21: service loss {s['loss']}, baseline loss {b['loss']}, slowest {s['slowest']} / {b['slowest']}")
            record("loss_fast4", {"profile": profile, "service": s, "baseline": b})
        for profile, (sl, bl, _, _) in rows.items():
            self.assertLess(sl, bl, (profile, rows))

