"""startcheck.py profile seeds -> in-process stage-4 start losses."""
import sys
from multiprocessing import Pool
import fake4, policies4


def f(a):
    p, s = a
    return p, s, fake4.play(s, policies4.start, p)[0]


if __name__ == "__main__":
    prof = sys.argv[1].split(",")
    lo, hi = map(int, sys.argv[2].split("-"))
    with Pool(int(sys.argv[3]) if len(sys.argv) > 3 else 6) as pool:
        for p, s, l in pool.map(f, [(p, s) for p in prof for s in range(lo, hi + 1)]):
            print(p, s, l, flush=True)
