import argparse, sys
from multiprocessing import Pool
from fake import play
from policies2 import POLICIES


def qs(loss, base):
    return round(100 * min(1.0, max(0.0, (base - loss) / base)), 1)


def one(job):
    seed, pols = job
    out = {}
    for p in pols:
        try:
            out[p] = play(seed, POLICIES[p])
        except Exception as e:
            out[p] = (None, repr(e)[:200])
    return seed, out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0-7")
    ap.add_argument("--policies", default="start,grp")
    ap.add_argument("--jobs", type=int, default=8)
    a = ap.parse_args()
    lo, _, hi = a.seeds.partition("-")
    seeds = range(int(lo), int(hi or lo) + 1)
    pols = a.policies.split(",")
    with Pool(a.jobs) as pool:
        res = pool.map(one, [(s, pols) for s in seeds])
    print("seed" + "".join("%26s" % p for p in pols))
    sc = {p: [] for p in pols}
    for s, out in res:
        base = out[pols[0]][0]
        row = "%4d" % s
        for p in pols:
            l, t = out[p]
            if l is None:
                row += "%26s" % "BROKE"; sc[p].append(0); print(p, s, t, file=sys.stderr)
            else:
                q = qs(l, base); sc[p].append(q)
                row += "%26s" % ("%d (%.1f) %.3fs" % (l, q, t))
        print(row)
    print("mean" + "".join("%26.2f" % (sum(v) / len(v)) for v in sc.values()))
