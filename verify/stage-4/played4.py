"""Stage 4 harness: drives the service and keeps the independent oracle (model4.Replay4) beside it; a random history
generator that makes amendments, withdrawals, late scans, late flags (since), acceptances and changes."""
import random

import ref
from model4 import Replay4
from tables import CHAINS, EQUAL
from lib import *
from test_requires import rel_body, put, entry

DEPS = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}]
TEAMS = {"t1": T1, "t2": T2}


class Played4(T):
    RESET = False

    def start(self, deps=None):
        self.deps = deps or [dict(d) for d in DEPS]
        ok(reset(fleet(deployments=self.deps)), 204)
        self.h = Replay4(self.deps, TEAMS)
        self.published = {}                     # aid -> day
        self.sent = {}                          # aid -> eco, pkg
        self.relday = {}                        # (eco, pkg, ver text) -> day
        self.withdrawn = set()
        self.flagged = set()

    # --- requests that must be accepted ---
    def rel(self, eco, pkg, ver, requires=(), day=0):
        ok(put(rel_body(eco, pkg, ver, [entry(*r) for r in requires], day)), 201)
        self.h.add(day, "release", eco=eco or "plain", pkg=pkg, ver=ver, requires=list(requires))
        self.relday[(eco or "plain", pkg, ver)] = day

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0, lik=100):
        ok(advisorye(aid, eco, pkg, ranges, sev, lik, day), 201)
        self.h.add(day, "advisory", aid=aid, eco=eco or "plain", pkg=pkg, ranges=ranges, sev=sev)
        self.published[aid] = day
        self.sent[aid] = (eco or "plain", pkg)

    def amend_(self, aid, day, ranges=None, sev=None):
        f = {}
        if ranges is not None:
            f["ranges"] = ranges
        if sev is not None:
            f["severity"] = sev
        ok(amend(aid, day, **f), 200)
        self.h.add(day, "amend", aid=aid, ranges=ranges, sev=sev)

    def withdraw_(self, aid, day):
        ok(withdraw(aid, day), 200)
        self.h.add(day, "withdraw", aid=aid)
        self.withdrawn.add(aid)

    def flag_(self, aid, day, since=None):
        ok(flag(aid, day, since), 200)
        self.h.add(day, "exploit", aid=aid, since=since)
        self.flagged.add(aid)

    def expl(self, aid, day):
        self.flag_(aid, day)

    def scan_(self, dep, running, day):
        ok(scane(dep, running, day), 200)
        self.h.add(day, "scan", dep=dep, running=[(e or "plain", p, v) for e, p, v in running])

    def accept_(self, dep, aid, until, day, token=OPS):
        r = ok(accept(dep, aid, until, day, token), 201)
        self.h.add(day, "accept", dep=dep, aid=aid, until=until)
        return r

    def change_(self, dep, day, crit=None, windows=None):
        f = {}
        if crit is not None:
            f["criticality"] = crit
        if windows is not None:
            f["windows"] = windows
        ok(change(dep, day, **f), 200)
        self.h.add(day, "change", dep=dep, crit=crit, windows=windows)

    # --- comparison ---
    def check_day(self, d, known=None, limit=500, deployments=True):
        want = self.h.at(d, known)
        tag = f"as_of={d}" + (f" known={known}" if known is not None else "")
        got = full_exposures(OPS, as_of=d, **({} if known is None else {"known": known}), limit=limit)
        self.assertEqual(got, want["rows"], f"exposures {tag}")
        r = summary_at(d) if known is None else summary_known(d, known)
        self.s(r, 200)
        self.assertEqual(r.full, want["summary"], f"summary {tag}")
        if deployments and known is None:
            for dep in self.h.start:
                r = deployment_at(dep, d)
                self.s(r, 200)
                self.assertEqual(r.full["deployment"], want["deployments"][dep], f"deployment {dep} {tag}")
        return want

    def check_all(self, limit=500, days=None, known_days=None):
        top = self.h.highest
        for d in (range(top + 1) if days is None else days):
            self.check_day(d, None, limit)
        # as of the highest day is the present
        self.assertEqual(full_exposures(OPS, as_of=top), full_exposures(OPS))
        self.assertEqual(summary_at(top).full, get("/summary", OPS).full)
        for k in (range(top + 1) if known_days is None else known_days):
            for d in sorted({0, max(0, k - 3), k - 1 if k else 0, k}):
                if 0 <= d <= k:
                    self.check_day(d, k, limit)


def random_history4(rnd, h, days=14, steps=None):
    """Plays a random valid history through h (a Played4): releases, advisories, amendments, withdrawals, scans (some late),
    flags (some with since), acceptances, changes. Every request is valid, so every one is accepted."""
    pk = {}                                                       # (eco, pkg) -> released texts
    names = {"plain": ["libz", "libq"], "wren": ["libz", "app", "api"], "heron": ["libz", "app"], "crane": ["libz"]}
    advs = []
    aid = 0
    day = 0
    for _ in range(steps or rnd.randint(40, 90)):
        day = min(days, day + rnd.choice((0, 0, 0, 1, 1, 2)))
        kind = rnd.choice(("release", "release", "release", "advisory", "advisory", "scan", "scan", "scan", "scan", "late_scan",
                           "amend", "amend", "withdraw", "exploit", "exploit", "accept", "accept", "change"))
        if kind == "release" or not pk:
            e = rnd.choice(list(names))
            p = rnd.choice(names[e])
            chain = CHAINS[e]
            t = rnd.choice(chain)
            if any(ref.cmp(e, t, x) == 0 for x in pk.get((e, p), ())):
                continue
            needs = []
            if rnd.random() < 0.4:
                others = [n for n in names[e] if n != p]
                for n in rnd.sample(others, rnd.randint(0, min(2, len(others)))):
                    needs.append((n, None, None) if rnd.random() < 0.5 else (n, chain[0], None))
            h.rel(None if e == "plain" else e, p, t, needs, day)
            pk.setdefault((e, p), []).append(t)
        elif kind == "advisory":
            e, p = rnd.choice(sorted(pk))
            texts = sorted(pk[(e, p)], key=lambda t: ref.cmp_key(e, t))
            lo = rnd.choice([None] + texts[:-1])
            fixed_choices = [t for t in texts if lo is None or ref.cmp(e, t, lo) > 0]
            hi = rnd.choice([None] + fixed_choices) if fixed_choices else None
            h.adv(f"A{aid}", None if e == "plain" else e, p, [rng(lo, hi)], rnd.choice((5, 30, 50, 75, 95, 100)), day)
            advs.append(f"A{aid}")
            aid += 1
        elif kind in ("scan", "late_scan"):
            dep = rnd.choice(["d1", "d2", "d3"])
            sday = day
            if kind == "late_scan":
                sday = max(0, day - rnd.randint(1, 14))
            run = []
            for (e, p), texts in sorted(pk.items()):
                if rnd.random() < 0.6:
                    usable = [t for t in texts if h.relday[(e, p, t)] <= sday]
                    if not usable:
                        continue
                    t = rnd.choice(usable)
                    for g in EQUAL[e]:
                        if t in g and rnd.random() < 0.5:
                            alt = rnd.choice(g)
                            if (e, p, alt) in h.relday and h.relday[(e, p, alt)] > sday:
                                continue
                            if any(ref.cmp(e, alt, x) == 0 for x in texts) and all(h.relday.get((e, p, x), 0) <= sday for x in texts if ref.cmp(e, alt, x) == 0):
                                t = alt
                    run.append((None if e == "plain" else e, p, t))
            h.scan_(dep, run, sday)
        elif kind == "amend" and advs:
            a = rnd.choice([x for x in advs if x not in h.withdrawn] or [None])
            if a is None:
                continue
            e, p = h.sent[a]
            texts = sorted(pk[(e, p)], key=lambda t: ref.cmp_key(e, t))
            f = rnd.choice(("ranges", "severity", "both"))
            ranges = sev = None
            if f in ("ranges", "both"):
                lo = rnd.choice([None] + texts[:-1])
                fixed_choices = [t for t in texts if lo is None or ref.cmp(e, t, lo) > 0]
                ranges = [rng(lo, rnd.choice([None] + fixed_choices) if fixed_choices else None)]
            if f in ("severity", "both"):
                sev = rnd.choice((0, 10, 39, 40, 69, 70, 89, 90, 100))
            h.amend_(a, day, ranges, sev)
        elif kind == "withdraw" and advs and rnd.random() < 0.5:
            a = rnd.choice([x for x in advs if x not in h.withdrawn] or [None])
            if a is None:
                continue
            h.withdraw_(a, day)
        elif kind == "exploit" and advs:
            cands = [x for x in advs if x not in h.withdrawn and x not in h.flagged]
            if not cands:
                continue
            a = rnd.choice(cands)
            lo = h.published[a]
            since = None if rnd.random() < 0.5 or day < lo else rnd.randint(lo, day)
            if day < lo:
                continue
            h.flag_(a, day, since)
        elif kind == "accept":
            rows = h.h.at(h.h.highest)["rows"]
            if not rows:
                continue
            r = rnd.choice(rows)
            until = day + rnd.randint(0, 25)
            h.accept_(r["deployment_id"], r["advisory_id"], until, day, token=rnd.choice((OPS, T1 if r["deployment_id"] in ("d1", "d2") else T2)))
        elif kind == "change":
            dep = rnd.choice(["d1", "d2", "d3"])
            if rnd.random() < 0.5:
                h.change_(dep, day, crit=rnd.randint(1, 5))
            else:
                h.change_(dep, day, windows=sorted(rnd.sample(range(7), rnd.randint(1, 7))))
