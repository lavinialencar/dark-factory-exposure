"""In-process stage-4 sweep: run4.py <policies,...> <seeds a-b> [profiles,...] [jobs]
Prints loss per (profile, seed, policy) and quarter_score of each policy vs the first."""
import sys, time, pathlib
from multiprocessing import Pool
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fake4  # noqa
import policies4  # noqa
import held  # noqa  (kit test dir is on sys.path via fake modules)


def one(args):
    profile, seed, name = args
    t = time.time()
    try:
        loss, slow = fake4.play(seed, policies4.POLICIES[name], profile)
        return profile, seed, name, loss, slow, time.time() - t, None
    except Exception as e:  # noqa
        return profile, seed, name, None, 0, time.time() - t, repr(e)[:300]


def main():
    names = sys.argv[1].split(",")
    a, b = map(int, sys.argv[2].split("-"))
    profiles = sys.argv[3].split(",") if len(sys.argv) > 3 else list(fake4.W4.PROFILES)
    jobs = int(sys.argv[4]) if len(sys.argv) > 4 else 6
    import json, os
    cache = json.load(open("start_cache.json")) if os.path.exists("start_cache.json") else {}
    work = [(p, s, n) for p in profiles for s in range(a, b + 1) for n in names
            if not (n == "start" and "%s/%d" % (p, s) in cache)]
    with Pool(jobs) as pool:
        res = pool.map(one, work, chunksize=1)
    for r in res:
        if r[2] == "start" and r[3] is not None:
            cache["%s/%d" % (r[0], r[1])] = r[3]
    json.dump(cache, open("start_cache.json", "w"), indent=0, sort_keys=True)
    res += [(p, s, "start", cache["%s/%d" % (p, s)], 0, 0, None) for p in profiles
            for s in range(a, b + 1) if "start" in names and
            not any(r[:3] == (p, s, "start") for r in res)]
    loss = {(p, s, n): l for p, s, n, l, *_ in res}
    for r in res:
        if r[6]:
            print("ERROR", r[:3], r[6])
    for p in profiles:
        print("==", p)
        print("seed " + " ".join("%22s" % n for n in names))
        means = {n: [] for n in names}
        for s in range(a, b + 1):
            base = loss[(p, s, names[0])]
            row = []
            for n in names:
                l = loss[(p, s, n)]
                sc = held.quarter_score(l, base) if l is not None and base else float("nan")
                means[n].append(sc)
                row.append("%12s (%5.1f)" % (l, sc))
            print("%4d " % s + " ".join("%22s" % c for c in row))
        print("mean " + " ".join("%22.2f" % (sum(v) / len(v)) for v in means.values()))
    print("slowest plan %.3fs" % max(r[4] for r in res))


if __name__ == "__main__":
    main()
