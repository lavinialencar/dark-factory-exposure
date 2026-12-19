import argparse, sys, time
from multiprocessing import Pool
from fake3 import play
from policies3 import POLICIES


def qs(loss, base):
    return round(100 * min(1.0, max(0.0, (base - loss) / base)), 1)


def one(job):
    seed, prof, pols = job
    out = {}
    for p in pols:
        t = time.time()
        try:
            l, s = play(seed, POLICIES[p], prof)
            out[p] = (l, s, None)
        except Exception as e:
            out[p] = (None, 0, repr(e)[:300])
    return seed, prof, out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0-3")
    ap.add_argument("--profiles", default="standard,shared,staggered")
    ap.add_argument("--policies", default="start,bundle")
    ap.add_argument("--jobs", type=int, default=8)
    a = ap.parse_args()
    lo, _, hi = a.seeds.partition("-")
    seeds = range(int(lo), int(hi or lo) + 1)
    pols = a.policies.split(",")
    jobs = [(s, pr, pols) for pr in a.profiles.split(",") for s in seeds]
    with Pool(a.jobs) as pool:
        res = pool.map(one, jobs)
    print("%-10s %4s" % ("profile", "seed") + "".join("%28s" % p for p in pols))
    sc = {}
    for s, pr, out in res:
        base = out[pols[0]][0]
        row = "%-10s %4d" % (pr, s)
        for p in pols:
            l, t, err = out[p]
            if l is None or not base:
                row += "%28s" % "BROKE"; sc.setdefault((pr, p), []).append(0)
                print(pr, s, p, err, file=sys.stderr)
            else:
                q = qs(l, base); sc.setdefault((pr, p), []).append(q)
                row += "%28s" % ("%d (%.1f) %.2fs" % (l, q, t))
        print(row)
    for pr in a.profiles.split(","):
        print("%-15s" % ("mean " + pr) + "".join("%28.2f" % (sum(sc[(pr, p)]) / len(sc[(pr, p)])) for p in pols))
