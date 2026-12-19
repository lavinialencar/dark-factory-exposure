"""An independent oracle for stage 4, written from the spec text only (stage-4.md, "Exposures over time", "Late scans",
"Reading what was known", "Accepted risk"). The history is the list of requests the service accepted, in accept order.
A request's moment is (day, accept order). `at(d, known)` returns what the service should show for the end of day d, as
known at the end of day `known` (None: as known now): the prefix of requests accepted before the first accepted request
with a day above `known`, replayed in moment order up to day d."""
import ref
from model3 import Model3


def fix_by(opened, severity):
    return opened + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


class Replay4:
    def __init__(self, deps, teams=None):
        self.start = {d["deployment_id"]: d for d in deps}
        self.team_of = {d["deployment_id"]: d["team_id"] for d in deps}
        self.events = []            # (day, kind, payload) in accept order
        self.highest = 0

    def add(self, day, kind, **kw):
        self.events.append((day, kind, kw))
        self.highest = max(self.highest, day)

    # ------------------------------------------------------------------
    def prefix(self, known):
        if known is None:
            return list(enumerate(self.events))
        out = []
        for i, ev in enumerate(self.events):
            if ev[0] > known:
                break
            out.append((i, ev))
        return out

    def at(self, d, known=None):
        evs = [(i, e) for i, e in self.prefix(known)]
        m = Model3([{"deployment_id": k, "windows": v["windows"]} for k, v in self.start.items()])
        crit = {k: v["criticality"] for k, v in self.start.items()}
        windows = {k: sorted(v["windows"]) for k, v in self.start.items()}
        last_scan = {k: None for k in self.start}
        scanned = {k: [] for k in self.start}
        adv = {}
        open_ = {}
        accepts = {}                # (dep, aid) -> [(from, until)]
        # a flag's `since` rewrites the past: it counts for every day from `since` on, whatever the flag's own day
        exploited = {}
        for _, (day, kind, kw) in evs:
            if kind == "exploit":
                exploited[kw["aid"]] = kw["since"] if kw.get("since") is not None else day

        def holding(dep, aid):
            a = adv[aid]
            if a["withdrawn"]:
                return None
            v = m.deps[dep]["run"].get((a["eco"], a["pkg"]))
            return v if v is not None and ref.inside(a["eco"], v, a["ranges"]) else None

        def recheck(dep, aid, day):
            v = holding(dep, aid)
            cur = open_.get((dep, aid))
            if v is None:
                open_.pop((dep, aid), None)
            elif cur is None:
                open_[(dep, aid)] = {"opened_day": day, "version": v}
            else:
                cur["version"] = v

        for _, (day, kind, kw) in sorted(((i, e) for i, e in evs if e[0] <= d), key=lambda x: (x[1][0], x[0])):
            if kind == "release":
                m.release(kw["eco"], kw["pkg"], kw["ver"], [(n, {"introduced": a, "fixed": b}) for n, a, b in kw.get("requires", ())])
            elif kind == "advisory":
                adv[kw["aid"]] = {"eco": kw["eco"], "pkg": kw["pkg"], "ranges": kw["ranges"], "sev": kw["sev"], "withdrawn": False}
                for dep in m.deps:
                    recheck(dep, kw["aid"], day)
            elif kind == "amend":
                a = adv[kw["aid"]]
                if kw.get("ranges") is not None:
                    a["ranges"] = kw["ranges"]
                if kw.get("sev") is not None:
                    a["sev"] = kw["sev"]
                for dep in m.deps:
                    recheck(dep, kw["aid"], day)
            elif kind == "withdraw":
                adv[kw["aid"]]["withdrawn"] = True
                for dep in m.deps:
                    recheck(dep, kw["aid"], day)
            elif kind == "scan":
                dep = kw["dep"]
                m.run(dep, kw["running"])
                scanned[dep] = sorted(kw["running"], key=lambda t: (t[0], t[1]))
                last_scan[dep] = max(day, last_scan[dep] if last_scan[dep] is not None else day)
                for aid in adv:
                    recheck(dep, aid, day)
            elif kind == "accept":
                accepts.setdefault((kw["dep"], kw["aid"]), []).append((day, kw["until"]))
            elif kind == "change":
                dep = kw["dep"]
                if kw.get("crit") is not None:
                    crit[dep] = kw["crit"]
                if kw.get("windows") is not None:
                    windows[dep] = sorted(kw["windows"])
        rows, via = [], {dep: m.via(dep) for dep in m.deps}
        for (dep, aid), o in sorted(open_.items()):
            a = adv[aid]
            e, p = a["eco"], a["pkg"]
            ex = exploited.get(aid)
            until = max((u for f, u in accepts.get((dep, aid), ()) if f <= d <= u), default=None)
            fb = fix_by(o["opened_day"], a["sev"])
            run_text = next(v for (ee, pp, v) in scanned[dep] if (ee, pp) == (e, p))
            rows.append({"deployment_id": dep, "advisory_id": aid, "ecosystem": e, "package": p, "version": run_text,
                         "via": via[dep][(e, p)], "opened_day": o["opened_day"], "fix_by": fb,
                         "exploited": ex is not None and ex <= d, "overdue": d > fb and until is None,
                         "accepted_until": until})
        risk = 0
        for r in rows:
            if r["accepted_until"] is None:
                risk += crit[r["deployment_id"]] * adv[r["advisory_id"]]["sev"] * (10 if r["exploited"] else 1) * (5 if r["overdue"] else 1)
        summary = {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                   "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        deployments = {dep: {"deployment_id": dep, "team_id": self.team_of[dep], "criticality": crit[dep], "windows": windows[dep],
                             "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in scanned[dep]],
                             "last_scan_day": last_scan[dep]} for dep in m.deps}
        return {"rows": rows, "summary": summary, "deployments": deployments}

    # ---- what the plan sees: current state ----
    def now(self):
        return self.at(self.highest)




class Model4(Model3):
    """Stage 3's plan model with stage 4's changes: amendments move an advisory's ranges, a withdrawn advisory exposes nothing,
    and rule 4 does not count an exposure accepted on the plan's day."""

    def __init__(self, deps):
        super().__init__(deps)
        self.accepted = {}          # (dep, aid) -> [(from, until)]
        self.plan_day = None

    def accept(self, dep, aid, frm, until):
        self.accepted.setdefault((dep, aid), []).append((frm, until))

    def is_accepted(self, dep, aid, day):
        return any(f <= day <= u for f, u in self.accepted.get((dep, aid), ()))

    def amend(self, aid, ranges):
        e, p, _ = self.adv[aid]
        self.adv[aid] = (e, p, ranges)

    def withdraw(self, aid):
        self.adv.pop(aid, None)

    def open_exposures(self, dep):
        out = super().open_exposures(dep)
        if self.plan_day is None:
            return out
        return [(a, k) for a, k in out if not self.is_accepted(dep, a, self.plan_day)]

    def violations(self, day, slots, ups):
        self.plan_day = day
        try:
            return super().violations(day, slots, ups)
        finally:
            self.plan_day = None
