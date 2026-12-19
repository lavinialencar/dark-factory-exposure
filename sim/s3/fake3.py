"""In-process stand-in for the stage-3 service (plan-policy experiments only).

Extends sim/s2/fake.py with release requirements. world_3.World still holds every plan to
rule 3 (requirements of and on upgraded packages hold) and to rule 4 as stage 3 replaces it
(its exact set search), and counts loss on the truth.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "s2"))
import fake as F2  # noqa
from fake import order, fix_by, W2  # noqa
import world_3 as W3  # noqa


class State(F2.State):
    def __init__(self, reset):
        super().__init__(reset)
        self.req = {}          # (key, ok) -> [(dep key, lo_ok, hi_ok)]

    def needs(self, key, ok):
        return self.req.get((key, ok), ())

    def holds(self, dkey, ok, lo, hi):
        return ok is not None and (lo is None or ok >= lo) and (hi is None or ok < hi)

    def run_ok(self, dep):
        return {k: self.ok(k, t) for k, t in self.running[dep].items()}

    def broken(self, dep, moves, base=None):
        """First requirement on/of a moved package not holding: (holder, dep key, lo, hi) or None.
        moves: {key: ok} (all of dep's upgrades in the plan)."""
        run = dict(base if base is not None else self.run_ok(dep))
        run.update(moves)
        for key, v in run.items():
            for d, lo, hi in self.needs(key, v):
                if (key in moves or d in moves) and not self.holds(d, run.get(d), lo, hi):
                    return key, d, lo, hi
        return None


class FakeService(F2.FakeService):
    def reset(self, body):
        self.st = State(body)

    def post(self, path, token, body, key):
        if path == "/releases":
            st = self.st
            eco = body.get("ecosystem", "plain")
            k = "%s/%s" % (eco, body["package"])
            ok = st.ok(k, body["version"])
            st.req[(k, ok)] = [("%s/%s" % (eco, r["package"]),
                                None if r["range"]["introduced"] is None else order(eco, r["range"]["introduced"]),
                                None if r["range"]["fixed"] is None else order(eco, r["range"]["fixed"]))
                               for r in body.get("requires", [])]
        return super().post(path, token, body, key)


class FakeWorld(W3.World):
    def compare(self):
        pass

    def step(self):
        # skip the per-day snapshot of shown() (needs only for audit of the past)
        return W2.World.step(self)


def play(seed, policy, profile="standard", **sizes):
    q = W3.make_quarter(seed, profile=profile, **sizes)
    svc = FakeService(policy)
    w = FakeWorld(q, svc, 3)
    w.play()
    return w.result.loss, svc.slowest
