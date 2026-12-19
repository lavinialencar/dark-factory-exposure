"""L85: the starting policy of section 14, reproduced independently here, against a service started with
PLAN_POLICY=start (EXPOSURE_BASELINE_URL). Skipped when no baseline service is given."""
import random

from lib import *
from test_plans import Model, V, inside

BASELINE = os.environ.get("EXPOSURE_BASELINE_URL", "")


def start_policy(m, day, slots, crit, sev, open_exposures):
    """Section 14, written from the spec text. open_exposures: list of dicts as /exposures returns them."""
    cand = []
    for e in open_exposures:
        d, a, p = e["deployment_id"], e["advisory_id"], e["package"]
        if day % 7 not in m.deps[d]["windows"]:
            continue
        run = m.deps[d]["run"][p]
        ranges = m.adv[a][1]
        newer = sorted((v for v in m.releases[p] if V(v) > V(run) and not inside(v, ranges)), key=V)
        if not newer:
            continue
        w = crit[d] * sev[a] * (10 if e["exploited"] else 1) * (5 if day > e["fix_by"] else 1)
        cand.append((-w, d, a, p, newer[0]))
    cand.sort(key=lambda c: (c[0], c[1], c[2]))
    plan_, seen = [], set()
    for _, d, a, p, v in cand:
        if len(plan_) >= slots:
            break
        if (d, p) in seen:
            continue
        seen.add((d, p))
        plan_.append({"deployment_id": d, "package": p, "version": v})
    return sorted(plan_, key=lambda u: (u["deployment_id"], u["package"]))


@unittest.skipUnless(BASELINE, "EXPOSURE_BASELINE_URL not set")
class Baseline(T):
    RESET = False

    def test_L85_baseline_matches_section_14(self):
        with target(BASELINE):
            for seed in range(10):
                rnd = random.Random(850 + seed)
                deps = [{"deployment_id": f"d{i:02}", "team_id": "t1", "criticality": rnd.randint(1, 5),
                         "windows": sorted(rnd.sample(range(7), rnd.randint(1, 7)))} for i in range(rnd.randint(4, 12))]
                ok(reset(fleet(deployments=deps)), 204)
                m = Model(deps)
                crit = {d["deployment_id"]: d["criticality"] for d in deps}
                pkgs = [f"lib{i}" for i in range(rnd.randint(1, 4))]
                for p in pkgs:
                    vs = sorted({f"1.{rnd.randint(0, 12)}.{rnd.randint(0, 2)}" for _ in range(rnd.randint(3, 10))}, key=V)
                    for v in vs:
                        ok(release(p, v), 201)
                    m.releases[p] = set(vs)
                sev = {}
                for i in range(rnd.randint(3, 10)):
                    p = rnd.choice(pkgs)
                    vs = sorted(m.releases[p], key=V)
                    a, b = sorted(rnd.sample(range(len(vs)), 2))
                    ranges = [rng(vs[a], vs[b])]
                    sev[f"A{i:02}"] = rnd.randint(0, 100)
                    ok(advisory(f"A{i:02}", p, ranges, sev[f"A{i:02}"], 100), 201)
                    m.adv[f"A{i:02}"] = (p, ranges)
                for d in deps:
                    run = {p: rnd.choice(sorted(m.releases[p], key=V)) for p in pkgs if rnd.random() < 0.85}
                    ok(scan(d["deployment_id"], [{"package": p, "version": v} for p, v in sorted(run.items())]), 200)
                    m.deps[d["deployment_id"]]["run"] = run
                    m.deps[d["deployment_id"]]["windows"] = set(d["windows"])
                if m.adv:
                    ok(exploited(rnd.choice(sorted(m.adv)), 1), 200)
                day = 0
                for step in range(6):
                    day += rnd.choice((1, 2, 9, 31))
                    ok(release("zz-clock", f"1.{step}.0", day), 201)          # moves the highest day
                    slots = rnd.choice((1, 2, 3, 5))
                    es = all_exposures(limit=500)
                    want = start_policy(m, day, slots, crit, sev, es)
                    got = ok(plan(day, slots), 201).json["plan"]["upgrades"]
                    self.assertEqual(got, want, f"seed {seed} day {day} slots {slots}")
                    m.carry_out(got)
                    for dd in {u["deployment_id"] for u in got}:
                        ok(scan(dd, [{"package": p, "version": v} for p, v in sorted(m.deps[dd]["run"].items())], day), 200)
