"""Run policies over generated scenarios and report quarter loss (§11).

usage: python3 run.py [--seeds N] [--profiles a,b] [--policies x,y]
"""
import argparse, sys, time
from multiprocessing import Pool
from core import World, Advisory, validate_plan
from gen import generate, PROFILES
from policies import POLICIES


def simulate(scn, policy, check=True):
    w = World(scn["deployments"])
    loss = 0
    violations = []
    max_plan_s = 0.0
    for d, ev in enumerate(scn["days"]):
        w.day = d
        for pk, v in ev["releases"]:
            w.release(pk, v)
        for aid, pk, ranges, sev, lik in ev["advisories"]:
            w.publish(Advisory(aid, pk, ranges, sev, lik, d), d)
        for aid in ev["exploits"]:
            w.exploit(aid, d)
        for dep, crit, win in ev["changes"]:
            w.change(dep, crit, win)
        for dep, sc in ev["scans"]:
            if isinstance(sc, tuple):
                w.set_version(dep, sc[1], sc[2], d)
            else:
                w.scan(dep, sc, d)
        t0 = time.perf_counter()
        plan = policy(w, d, ev["slots"])
        max_plan_s = max(max_plan_s, time.perf_counter() - t0)
        if check:
            errs = validate_plan(w, d, ev["slots"], plan)
            if errs:
                violations.append((d, errs[:3]))
        for dep, pk, v in plan:
            w.set_version(dep, pk, v, d)
        loss += w.day_loss(d)
    return {"loss": loss, "violations": violations, "max_plan_s": max_plan_s,
            "opened": w.opened_count}


def _one(job):
    s, prof, pols = job
    scn = generate(s, prof)
    return {p: simulate(scn, POLICIES[p]) for p in pols}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=20)
    ap.add_argument("--profiles", default=",".join(k for k in PROFILES if k != "full"))
    ap.add_argument("--policies", default=",".join(POLICIES))
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    pols = a.policies.split(",")
    print("%-11s" % "profile" + "".join("%16s" % p for p in pols))
    grand = {p: [] for p in pols}
    for prof in a.profiles.split(","):
        tot = {p: 0 for p in pols}
        wins = {p: 0 for p in pols}
        worst = {p: 0.0 for p in pols}
        viol = {p: 0 for p in pols}
        tmax = {p: 0.0 for p in pols}
        jobs = [(s, prof, pols) for s in range(a.seeds)]
        with Pool(a.jobs) as pool:
            allres = pool.map(_one, jobs)
        for res in allres:
            b = res[pols[0]]["loss"] or 1
            for p in pols:
                r = res[p]
                tot[p] += r["loss"]
                viol[p] += len(r["violations"])
                tmax[p] = max(tmax[p], r["max_plan_s"])
                rel = r["loss"] / b
                worst[p] = max(worst[p], rel)
                grand[p].append(rel)
                if r["loss"] < res[pols[0]]["loss"]:
                    wins[p] += 1
        base = tot[pols[0]] or 1
        print("%-11s" % prof + "".join("%16s" % ("%.3f w%d/%d" % (tot[p] / base, wins[p], a.seeds)) for p in pols)
              + ("   VIOLATIONS %s" % viol if any(viol.values()) else ""))
        print("%-11s" % "  worst" + "".join("%16.3f" % worst[p] for p in pols)
              + "   max plan s " + " ".join("%.3f" % tmax[p] for p in pols))
    print("%-11s" % "mean ratio" + "".join("%16.4f" % (sum(grand[p]) / len(grand[p])) for p in pols))


if __name__ == "__main__":
    main()
