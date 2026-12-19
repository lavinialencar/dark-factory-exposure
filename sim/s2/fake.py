"""In-process stand-in for the stage-2 service, for fast plan-policy experiments only.

It answers the requests world_2.World sends while playing a quarter (no auth, no validation,
no exposure listing). world_2 still holds every plan to rules 3/4 with slot costs, and
counts the loss on the truth, so loss numbers equal what a real service with the same
policy would score. Final numbers must come from the real service over HTTP + audit.
"""
import sys, pathlib
KIT = pathlib.Path(__file__).resolve().parents[4] / "kit" / "challenges" / "exposure" / "test"
sys.path.insert(0, str(KIT))
import world_1  # noqa
import world_2 as W2  # noqa

order = W2.order


def fix_by(opened, sev):
    return world_1.fix_by(opened, sev)


class Adv:
    __slots__ = ("id", "eco", "key", "ranges", "sev", "lik", "pub", "expl", "lo_hi")

    def __init__(self, body, day):
        self.id = body["advisory_id"]
        self.eco = body.get("ecosystem", "plain")
        self.key = "%s/%s" % (self.eco, body["package"])
        self.ranges = body["ranges"]
        self.sev, self.lik, self.pub, self.expl = body["severity"], body["likelihood"], day, None
        self.lo_hi = [(None if r["introduced"] is None else order(self.eco, r["introduced"]),
                       None if r["fixed"] is None else order(self.eco, r["fixed"])) for r in self.ranges]

    def contains(self, ok):
        for lo, hi in self.lo_hi:
            if (lo is None or ok >= lo) and (hi is None or ok < hi):
                return True
        return False


class State:
    def __init__(self, reset):
        self.crit = {d["deployment_id"]: d["criticality"] for d in reset["deployments"]}
        self.windows = {d["deployment_id"]: set(d["windows"]) for d in reset["deployments"]}
        self.dep_order = sorted(self.crit)
        self.running = {d: {} for d in self.crit}          # dep -> key -> text
        self.releases = {}                                 # key -> sorted [(order, text)]
        self.yanked = {}                                   # key -> set(order)
        self.advs = {}
        self.adv_by_key = {}
        self.deps_by_key = {}
        self.open = {d: {} for d in self.crit}             # dep -> adv_id -> (opened, fix_by)
        self.freezes = {d: [] for d in self.crit}
        self._inside = {}

    def eco(self, key):
        return key.split("/")[0]

    def ok(self, key, text):
        return order(self.eco(key), text)

    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.freezes[dep])

    def can_plan(self, dep, day):
        return (day % 7) in self.windows[dep] and not self.frozen(dep, day)

    def inside_set(self, key, ok):
        c = self._inside.setdefault(key, {})
        s = c.get(ok)
        if s is None:
            s = c[ok] = frozenset(a.id for a in self.adv_by_key.get(key, ()) if a.contains(ok))
        return s

    def targets(self, key, cur_ok):
        """Non-yanked released (order, text) strictly newer than cur_ok, oldest first."""
        y = self.yanked.get(key, ())
        return [(o, t) for o, t in self.releases.get(key, ()) if o > cur_ok and o not in y]

    def weight(self, dep, aid, day):
        a = self.advs[aid]
        w = self.crit[dep] * a.sev
        if a.expl is not None and a.expl <= day:
            w *= 10
        if day > self.open[dep][aid][1]:
            w *= 5
        return w

    def refresh(self, dep, key, day):
        text = self.running[dep].get(key)
        ok = None if text is None else self.ok(key, text)
        for a in self.adv_by_key.get(key, ()):
            holds = ok is not None and a.contains(ok)
            if holds and a.id not in self.open[dep]:
                self.open[dep][a.id] = (day, fix_by(day, a.sev))
            elif not holds and a.id in self.open[dep]:
                del self.open[dep][a.id]


class FakeService:
    def __init__(self, policy):
        self.policy = policy
        self.calls = 0
        self.slowest = 0.0

    def close(self):
        pass

    def reset(self, body):
        self.st = State(body)

    def get(self, path, token, **params):
        raise NotImplementedError(path)

    def post(self, path, token, body, key):
        import time
        self.calls += 1
        st = self.st
        parts = path.strip("/").split("/")
        day = body.get("day")
        if parts == ["releases"]:
            k = "%s/%s" % (body.get("ecosystem", "plain"), body["package"])
            lst = st.releases.setdefault(k, [])
            lst.append((st.ok(k, body["version"]), body["version"]))
            lst.sort()
            st._inside.pop(k, None)
            return 201, {}
        if parts == ["advisories"]:
            a = Adv(body, day)
            st.advs[a.id] = a
            st.adv_by_key.setdefault(a.key, []).append(a)
            st._inside.pop(a.key, None)
            for dep in list(st.deps_by_key.get(a.key, ())):
                st.refresh(dep, a.key, day)
            return 201, {}
        if parts[0] == "advisories" and parts[2] == "exploited":
            st.advs[parts[1]].expl = day
            return 200, {}
        if parts[0] == "deployments" and parts[2] == "scans":
            dep = parts[1]
            new = {"%s/%s" % (p.get("ecosystem", "plain"), p["package"]): p["version"] for p in body["packages"]}
            old = st.running[dep]
            st.running[dep] = new
            for k in set(old) | set(new):
                s = st.deps_by_key.setdefault(k, set())
                (s.add if k in new else s.discard)(dep)
                st.refresh(dep, k, day)
            return 200, {}
        if parts[0] == "deployments" and parts[2] == "changes":
            dep = parts[1]
            if "criticality" in body:
                st.crit[dep] = body["criticality"]
            if "windows" in body:
                st.windows[dep] = set(body["windows"])
            return 200, {}
        if parts == ["tokens"]:
            return 200, {}
        if parts == ["yanks"]:
            k = "%s/%s" % (body.get("ecosystem", "plain"), body["package"])
            st.yanked.setdefault(k, set()).add(st.ok(k, body["version"]))
            return 200, {}
        if parts == ["freezes"]:
            st.freezes[body["deployment_id"]].append((body["from"], body["until"]))
            return 201, {}
        if parts == ["plans"]:
            t0 = time.perf_counter()
            ups = self.policy(st, day, body["slots"])
            self.slowest = max(self.slowest, time.perf_counter() - t0)
            out = []
            for dep, k, text in sorted(ups):
                e, p = k.split("/")
                out.append({"deployment_id": dep, "ecosystem": e, "package": p, "version": text})
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": out}}
        raise NotImplementedError(path)


class FakeWorld(W2.World):
    def compare(self):
        pass


def play(seed, policy, **sizes):
    q = W2.make_quarter(seed, **sizes)
    svc = FakeService(policy)
    w = FakeWorld(q, svc, 2)
    w.play()
    return w.result.loss, svc.slowest
