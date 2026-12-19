"""In-process stand-in for the stage-4 service (plan-policy experiments only).

Extends sim/s3/fake3.py with amendments, withdrawals, late exploit flags (`since`), late
scans and acceptances. world_4.World still holds every plan to rules 3/4 (rule 4 skips
exposures accepted on the plan's day), decides failed upgrades, late reports and
acceptances from the quarter's play key, and counts the loss on the truth (severity of the
day, accepted 0, exploitation from when it truly began). Final numbers come from the real
service over HTTP + audit.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "s3"))
import fake3 as F3  # noqa
from fake3 import order, fix_by, W2  # noqa
import world_1  # noqa
import world_4 as W4  # noqa


class Adv(F3.F2.Adv):
    __slots__ = ("revs",)


class State(F3.State):
    def __init__(self, reset):
        super().__init__(reset)
        self.acc = {}          # (dep, aid) -> [(from, until)]
        self.last_scan = {}    # dep -> (day, seq) of the latest scan
        self.seq = 0

    def accepted_until(self, dep, aid, day):
        return max((u for f, u in self.acc.get((dep, aid), ()) if f <= day <= u), default=None)

    def accepted(self, dep, aid, day):
        return self.accepted_until(dep, aid, day) is not None

    def opened_from(self, a, ok, d):
        """Rule 2 by moment: the day the advisory's coverage of version `ok`, still holding
        now, began, for a deployment running `ok` since day `d`."""
        opened = None
        for day, lo_hi in a.revs:
            cov = any((lo is None or ok >= lo) and (hi is None or ok < hi) for lo, hi in lo_hi)
            if day <= d:
                opened = d if cov else None
            elif cov and opened is None:
                opened = day
            elif not cov:
                opened = None
        return d if opened is None else opened

    def covered_at(self, a, ok, d):
        lo_hi = None
        for day, lh in a.revs:
            if day <= d:
                lo_hi = lh
        return lo_hi is not None and any((lo is None or ok >= lo) and (hi is None or ok < hi)
                                         for lo, hi in lo_hi)

    def refresh(self, dep, key, day):
        text = self.running[dep].get(key)
        ok = None if text is None else self.ok(key, text)
        for a in self.adv_by_key.get(key, ()):
            holds = ok is not None and a.contains(ok)
            if holds and a.id not in self.open[dep]:
                o = self.opened_from(a, ok, day)
                self.open[dep][a.id] = (o, fix_by(o, a.sev))
            elif not holds and a.id in self.open[dep]:
                del self.open[dep][a.id]

    def refresh_key(self, key, day):
        self._inside.pop(key, None)
        for dep in sorted(self.deps_by_key.get(key, ())):
            self.refresh(dep, key, day)


class FakeService(F3.FakeService):
    def reset(self, body):
        self.st = State(body)

    def post(self, path, token, body, key):
        st = self.st
        st.seq += 1
        parts = path.strip("/").split("/")
        day = body.get("day")
        if parts[0] == "advisories" and len(parts) == 3:
            a = st.advs[parts[1]]
            if parts[2] == "exploited":
                a.expl = body.get("since", day)
                return 200, {}
            if parts[2] == "amendments":
                if "ranges" in body:
                    a.ranges = body["ranges"]
                    a.lo_hi = [(None if r["introduced"] is None else order(a.eco, r["introduced"]),
                                None if r["fixed"] is None else order(a.eco, r["fixed"]))
                               for r in a.ranges]
                if "severity" in body:
                    a.sev = body["severity"]
                    for dep in st.dep_order:
                        e = st.open[dep].get(a.id)
                        if e is not None:
                            st.open[dep][a.id] = (e[0], fix_by(e[0], a.sev))
                if "ranges" in body:
                    a.revs.append((day, a.lo_hi))
                    st.refresh_key(a.key, day)
                return 200, {}
            if parts[2] == "withdrawal":
                a.lo_hi = []
                a.revs.append((day, []))
                st.refresh_key(a.key, day)
                return 200, {}
        if parts == ["advisories"]:
            a = Adv(body, day)
            a.revs = [(day, a.lo_hi)]
            st.advs[a.id] = a
            st.adv_by_key.setdefault(a.key, []).append(a)
            st._inside.pop(a.key, None)
            for dep in sorted(st.deps_by_key.get(a.key, ())):
                st.refresh(dep, a.key, day)
            return 201, {}
        if parts == ["acceptances"]:
            st.acc.setdefault((body["deployment_id"], body["advisory_id"]), []).append(
                (day, body["until"]))
            return 201, {}
        if parts[0] == "deployments" and parts[2] == "scans":
            dep = parts[1]
            moment = (day, st.seq)
            if dep in st.last_scan and moment < st.last_scan[dep]:
                return 200, {}           # older than the latest scan: changes nothing now
            st.last_scan[dep] = moment
            old = dict(st.running[dep])
            out = super().post(path, token, body, key)
            for k, text in st.running[dep].items():
                if old.get(k) == text:
                    continue
                ok = st.ok(k, text)
                for a in st.adv_by_key.get(k, ()):
                    e = st.open[dep].get(a.id)
                    if e is not None and not (e[0] <= day and st.covered_at(a, ok, day)):
                        # the old version's exposure closed at the scan's moment; the new
                        # version's began when the advisory came to cover it
                        o = st.opened_from(a, ok, day)
                        st.open[dep][a.id] = (o, fix_by(o, a.sev))
            return out
        return super().post(path, token, body, key)


class FakeWorld(W4.World):
    def compare(self):
        pass

    def send(self, path, token, body, *expected):
        # skip world_4's snapshots of known days (only the audit reads them)
        return world_1.World.send(self, path, token, body, *expected)


def play(seed, policy, profile="standard", **sizes):
    q = W4.make_quarter(seed, profile=profile, **sizes)
    svc = FakeService(policy)
    w = FakeWorld(q, svc, 4)
    w.play()
    return w.result.loss, svc.slowest
