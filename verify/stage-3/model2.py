"""An independent model of what a stage-2 plan may and must contain (rules 3 and 4 with slots, yanks, freezes)."""
import ref


class Model2:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"windows": set(d["windows"]), "run": {}, "freezes": []} for d in deps}
        self.releases = {}         # (eco, pkg) -> [texts as released]
        self.yanked = {}           # (eco, pkg) -> [texts yanked]
        self.adv = {}              # aid -> (eco, pkg, ranges)

    # ---- state mirrors ----
    def release(self, eco, pkg, text):
        self.releases.setdefault((eco, pkg), []).append(text)

    def yank(self, eco, pkg, text):
        self.yanked.setdefault((eco, pkg), []).append(text)

    def run(self, dep, running):
        self.deps[dep]["run"] = {(e, p): v for e, p, v in running}

    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.deps[dep]["freezes"])

    def is_yanked(self, eco, pkg, text):
        return any(ref.cmp(eco, text, y) == 0 for y in self.yanked.get((eco, pkg), ()))

    def candidates(self, eco, pkg, running):
        return [v for v in self.releases.get((eco, pkg), ()) if not self.is_yanked(eco, pkg, v) and ref.cmp(eco, v, running) > 0]

    def slots_of(self, ups):
        n, shared = 0, set()
        for u in ups:
            if u["ecosystem"] == "plain":
                n += 1
            else:
                k = (u["ecosystem"], u["package"], ref.cmp_key(u["ecosystem"], u["version"]))
                if k not in shared:
                    shared.add(k)
                    n += 1
        return n

    def violations(self, day, slots, ups):
        bad, seen = [], set()
        for u in ups:
            if sorted(u) != ["deployment_id", "ecosystem", "package", "version"]:
                bad.append(f"bad keys {u}")
                continue
            d, e, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
            if (d, e, p) in seen:
                bad.append(f"two upgrades of {d} {e}/{p}")
            seen.add((d, e, p))
            if d not in self.deps:
                bad.append(f"unknown deployment {d}")
                continue
            if day % 7 not in self.deps[d]["windows"]:
                bad.append(f"{d} outside its windows on day {day}")
            if self.frozen(d, day):
                bad.append(f"{d} is frozen on day {day}")
            run = self.deps[d]["run"].get((e, p))
            if run is None:
                bad.append(f"{d} does not run {e}/{p}")
                continue
            if v not in self.releases.get((e, p), ()):
                bad.append(f"{e}/{p} {v!r} is not a release text")
            elif self.is_yanked(e, p, v):
                bad.append(f"{e}/{p} {v} is yanked")
            elif ref.cmp(e, v, run) <= 0:
                bad.append(f"{d} {e}/{p}: {v} is not newer than {run}")
        used = self.slots_of([u for u in ups if "ecosystem" in u and "version" in u and u.get("ecosystem") in ref_ecos])
        if used > slots:
            bad.append(f"{used} slots used of {slots}")
        if used < slots:
            for d, info in self.deps.items():
                if day % 7 not in info["windows"] or self.frozen(d, day):
                    continue
                for a, (e, p, ranges) in self.adv.items():
                    run = info["run"].get((e, p))
                    if run is None or (d, e, p) in seen or not ref.inside(e, run, ranges):
                        continue
                    if any(not ref.inside(e, v, ranges) for v in self.candidates(e, p, run)):
                        bad.append(f"{used} < {slots} slots but {d} {e}/{p} could still close {a}")
        return bad

    def carry_out(self, ups):
        for u in ups:
            self.deps[u["deployment_id"]]["run"][(u["ecosystem"], u["package"])] = u["version"]

    def scan_list(self, dep):
        return [(e, p, v) for (e, p), v in sorted(self.deps[dep]["run"].items())]


ref_ecos = ("plain", "wren", "heron", "crane")
