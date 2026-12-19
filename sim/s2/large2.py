from fake import play, W2
from policies2 import POLICIES
from concurrent.futures import ProcessPoolExecutor
def f(a):
    s, p = a
    return s, p, play(s, POLICIES[p], **W2.largest())
if __name__ == "__main__":
    with ProcessPoolExecutor(6) as ex:
        for r in ex.map(f, [(s, p) for s in (0, 1) for p in ("start", "pairs", "grp_riders")]):
            print(r)
