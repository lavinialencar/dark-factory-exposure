"""A replay model for "reading the past": the whole history is kept as the requests that were made, and the fleet as it
stood at the end of any day is rebuilt from the requests whose day is at most that day. Written from the spec text."""
import ref
from model3 import Model3


def fix_by(opened, severity):
    return opened + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)


class Replay:
    def __init__(self, deps, teams):
        self.start = {d["deployment_id"]: d for d in deps}
        self.team_of = {d["deployment_id"]: d["team_id"] for d in deps}
        self.events = []           # (day, kind, payload) in request order
        self.highest = 0

    def add(self, day, kind, **kw):
        self.events.append((day, kind, kw))
        self.highest = max(self.highest, day)

    # ------------------------------------------------------------------
    def at(self, d):
        """The state at the end of day d: dict(rows, summary, deployments)."""
        m = Model3([{"deployment_id": k, "windows": v["windows"]} for k, v in self.start.items()])
        crit = {k: v["criticality"] for k, v in self.start.items()}
        windows = {k: sorted(v["windows"]) for k, v in self.start.items()}
        last_scan = {k: None for k in self.start}
        scanned = {k: [] for k in self.start}
        adv = {}                   # aid -> dict
        open_ = {}                 # (dep, aid) -> dict(opened_day, fix_by, version)

        def holds(dep, a):
            e, p, ranges = adv[a]["eco"], adv[a]["pkg"], adv[a]["ranges"]
            v = m.deps[dep]["run"].get((e, p))
            return v if v is not None and ref.inside(e, v, ranges) else None

        for day, kind, kw in self.events:
            if day > d:
                continue
            if kind == "release":
                m.release(kw["eco"], kw["pkg"], kw["ver"], [(n, {"introduced": a, "fixed": b}) for n, a, b in kw.get("requires", ())])
            elif kind == "advisory":
                adv[kw["aid"]] = {"eco": kw["eco"], "pkg": kw["pkg"], "ranges": kw["ranges"], "sev": kw["sev"], "exploited": None,
                                  "published": day}
                for dep in m.deps:
                    v = holds(dep, kw["aid"])
                    if v is not None:
                        open_[(dep, kw["aid"])] = {"opened_day": day, "fix_by": fix_by(day, kw["sev"]), "version": v}
            elif kind == "exploit":
                adv[kw["aid"]]["exploited"] = day
            elif kind == "scan":
                dep = kw["dep"]
                m.run(dep, kw["running"])
                scanned[dep] = sorted(kw["running"], key=lambda t: (t[0], t[1]))
                last_scan[dep] = day
                for a in adv:
                    v = holds(dep, a)
                    cur = open_.get((dep, a))
                    if v is None:
                        open_.pop((dep, a), None)
                    elif cur is None:
                        open_[(dep, a)] = {"opened_day": day, "fix_by": fix_by(day, adv[a]["sev"]), "version": v}
                    else:
                        cur["version"] = v
            elif kind == "change":
                dep = kw["dep"]
                if kw.get("crit") is not None:
                    crit[dep] = kw["crit"]
                if kw.get("windows") is not None:
                    windows[dep] = sorted(kw["windows"])
        rows, via = [], {dep: m.via(dep) for dep in m.deps}
        for (dep, a), o in sorted(open_.items()):
            e, p = adv[a]["eco"], adv[a]["pkg"]
            ex = adv[a]["exploited"]
            run_text = next(v for (ee, pp, v) in scanned[dep] if (ee, pp) == (e, p))
            rows.append({"deployment_id": dep, "advisory_id": a, "ecosystem": e, "package": p, "version": run_text,
                         "via": via[dep][(e, p)], "opened_day": o["opened_day"], "fix_by": o["fix_by"],
                         "exploited": ex is not None and ex <= d, "overdue": d > o["fix_by"], "accepted_until": None})
        risk = 0
        for r in rows:
            risk += crit[r["deployment_id"]] * adv[r["advisory_id"]]["sev"] * (10 if r["exploited"] else 1) * (5 if r["overdue"] else 1)
        summary = {"day": d, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                   "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        deployments = {dep: {"deployment_id": dep, "team_id": self.team_of[dep], "criticality": crit[dep], "windows": windows[dep],
                             "packages": [{"ecosystem": e, "package": p, "version": v} for e, p, v in scanned[dep]],
                             "last_scan_day": last_scan[dep]} for dep in m.deps}
        return {"rows": rows, "summary": summary, "deployments": deployments}
