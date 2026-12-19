"""fakecheck.py profile seed: play the fake with policies4.start and compare its open
exposures (deployment, advisory, opened_day, fix_by) with world_4's own account each day."""
import sys
import fake4, policies4
W4 = fake4.W4


class CheckWorld(fake4.FakeWorld):
    def compare(self):
        st = self.service.st
        want = {(r["deployment_id"], r["advisory_id"]): (r["opened_day"], r["fix_by"])
                for r in self.shown()}
        got = {(d, a): (e[0], fix_by_now(st, a, e[0])) for d, held in st.open.items()
               for a, e in held.items()}
        if got != want:
            bad = [(k, got.get(k), want.get(k)) for k in sorted(set(got) | set(want))
                   if got.get(k) != want.get(k)]
            print("day", self.day, "mismatches", len(bad), bad[:8])
            raise SystemExit


def fix_by_now(st, aid, opened):
    return fake4.fix_by(opened, st.advs[aid].sev)


prof, seed = sys.argv[1], int(sys.argv[2])
f = fake4.FakeService(policies4.start)
w = CheckWorld(W4.make_quarter(seed, profile=prof), f, 4)
w.play()
print("no mismatch; loss", w.result.loss)
