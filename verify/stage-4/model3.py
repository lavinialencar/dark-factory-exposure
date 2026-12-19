"""An independent model for stage 3, written from the spec text only: requirements, top-level packages and `via`,
rule 3 on a deployment's combined upgrades, rule 4 over sets of upgrades, and the starting policy."""
import itertools

import ref


class Model3:
    def __init__(self, deps):
        self.deps = {d["deployment_id"]: {"windows": set(d["windows"]), "run": {}, "freezes": []} for d in deps}
        self.releases = {}       # (eco, pkg) -> [(text, requires)]   requires: [(name, [range dict])]
        self.yanked = {}         # (eco, pkg) -> [text]
        self.adv = {}            # aid -> (eco, pkg, ranges)

    # ---- mirrors of what was sent ----
    def release(self, eco, pkg, text, requires=()):
        self.releases.setdefault((eco, pkg), []).append((text, [(n, [r]) for n, r in requires]))

    def yank(self, eco, pkg, text):
        self.yanked.setdefault((eco, pkg), []).append(text)

    def run(self, dep, running):
        self.deps[dep]["run"] = {(e, p): v for e, p, v in running}

    def frozen(self, dep, day):
        return any(a <= day <= b for a, b in self.deps[dep]["freezes"])

    def texts(self, eco, pkg):
        return [t for t, _ in self.releases.get((eco, pkg), ())]

    def is_yanked(self, eco, pkg, text):
        return any(ref.cmp(eco, text, y) == 0 for y in self.yanked.get((eco, pkg), ()))

    def candidates(self, eco, pkg, running):
        return [v for v in self.texts(eco, pkg) if not self.is_yanked(eco, pkg, v) and ref.cmp(eco, v, running) > 0]

    # ---- requirements ----
    def needs(self, eco, pkg, version):
        """What the release `version` is the same version as requires: [(name, ranges)]."""
        for t, r in self.releases.get((eco, pkg), ()):
            if ref.cmp(eco, t, version) == 0:
                return r
        return []

    def top_level(self, run):
        """run: {(eco, pkg): version}. -> (top-level keys, edges)"""
        edges = {k: [(k[0], n) for n, _ in self.needs(k[0], k[1], v) if (k[0], n) in run] for k, v in run.items()}
        required = {b for bs in edges.values() for b in bs}
        return [k for k in run if k not in required], edges

    def via(self, dep):
        run = self.deps[dep]["run"]
        tops, edges = self.top_level(run)
        out = {k: set() for k in run}
        for t in tops:
            seen, stack = set(), [t]
            while stack:
                k = stack.pop()
                if k in seen:
                    continue
                seen.add(k)
                out[k].add(t[1])
                stack.extend(edges[k])
        return {k: sorted(v) for k, v in out.items()}

    def holds(self, eco, version, ranges):
        return version is not None and ref.inside(eco, version, ranges)

    def broken(self, dep, moved):
        """The requirements that rule 3 insists on after `moved` ({(eco,pkg): version}) are carried out on `dep`
        and that do not hold: [(requirer, required)]."""
        run = {**self.deps[dep]["run"], **moved}
        bad = []
        for k, v in sorted(run.items()):
            for n, ranges in self.needs(k[0], k[1], v):
                b = (k[0], n)
                if (k in moved or b in moved) and not self.holds(k[0], run.get(b), ranges):
                    bad.append((k, b))
        return bad

    def rule3_ok(self, dep, moved):
        return not self.broken(dep, moved)

    # ---- slots ----
    @staticmethod
    def slot_keys(ups):
        keys, n = set(), 0
        for u in ups:
            if u["ecosystem"] == "plain":
                n += 1
            else:
                keys.add((u["ecosystem"], u["package"], ref.cmp_key(u["ecosystem"], u["version"])))
        return n + len(keys)

    def slots_of(self, ups):
        return self.slot_keys(ups)

    # ---- exposures ----
    def open_exposures(self, dep):
        """(advisory id, key) pairs open on `dep` with what it runs now."""
        out = []
        for a, (e, p, ranges) in sorted(self.adv.items()):
            v = self.deps[dep]["run"].get((e, p))
            if v is not None and ref.inside(e, v, ranges):
                out.append((a, (e, p)))
        return out

    def closes(self, dep, moved):
        """Advisory ids open on `dep` that carrying out `moved` would close."""
        out = set()
        for a, k in self.open_exposures(dep):
            if k in moved and not ref.inside(k[0], moved[k], self.adv[a][2]):
                out.add(a)
        return out

    def choices(self, dep, skip):
        """{(eco,pkg): [newer non-yanked released versions]} on dep, leaving out packages in `skip`."""
        res = {}
        for k, v in self.deps[dep]["run"].items():
            if k in skip:
                continue
            c = self.candidates(k[0], k[1], v)
            if c:
                res[k] = c
        return res

    def sets_for(self, dep, base, limit=20000):
        """Every non-empty set S of upgrades of `dep` (packages not in `base`) such that base+S satisfies rule 3."""
        ch = self.choices(dep, set(base))
        keys = sorted(ch)
        n = 1
        for k in keys:
            n *= len(ch[k]) + 1
        if n > limit:
            raise ValueError(f"too many combinations ({n})")
        for combo in itertools.product(*[[None] + ch[k] for k in keys]):
            s = {k: v for k, v in zip(keys, combo) if v is not None}
            if not s:
                continue
            if self.rule3_ok(dep, {**base, **s}):
                yield s

    # ---- plan checking ----
    def per_dep(self, ups):
        by = {}
        for u in ups:
            by.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        return by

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
            if v not in self.texts(e, p):
                bad.append(f"{e}/{p} {v!r} is not a release text")
            elif self.is_yanked(e, p, v):
                bad.append(f"{e}/{p} {v} is yanked")
            elif ref.cmp(e, v, run) <= 0:
                bad.append(f"{d} {e}/{p}: {v} is not newer than {run}")
        if bad:
            return bad
        used = self.slot_keys(ups)
        if used > slots:
            bad.append(f"{used} slots used of {slots}")
        by = self.per_dep(ups)
        for d, moved in sorted(by.items()):
            for a, b in self.broken(d, moved):
                bad.append(f"{d}: after the upgrades {a[1]} requires {b[1]} which does not hold")
        if bad or used >= slots:
            return bad
        for d, info in sorted(self.deps.items()):
            if day % 7 not in info["windows"] or self.frozen(d, day):
                continue
            base = by.get(d, {})
            already = self.closes(d, base)
            for s in self.sets_for(d, base):
                new = self.closes(d, {**base, **s}) - already
                if not new:
                    continue
                extra = [{"deployment_id": d, "ecosystem": k[0], "package": k[1], "version": v} for k, v in s.items()]
                if self.slot_keys(ups + extra) <= slots:
                    bad.append(f"{used} < {slots} slots but {d} could also move {s}, closing {sorted(new)}")
                    break
        return bad

    def carry_out(self, ups):
        for u in ups:
            self.deps[u["deployment_id"]]["run"][(u["ecosystem"], u["package"])] = u["version"]

    def scan_list(self, dep):
        return [(e, p, v) for (e, p), v in sorted(self.deps[dep]["run"].items())]

    # ---- the starting policy (spec: A starting policy) ----
    def start_policy(self, day, slots, crit, sev, exposures):
        """-> (plan upgrades, ambiguous). `exposures` as the service lists them (open now); ambiguous is True when a
        step had more than one valid answer that the spec does not order (sets of equal size)."""
        import functools
        cmpk = lambda eco: functools.cmp_to_key(lambda x, y: ref.cmp(eco, x, y))
        ranked = []
        for e in exposures:
            d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
            w = crit[d] * sev[a] * (10 if e["exploited"] else 1) * (5 if day > e["fix_by"] else 1)
            ranked.append((-w, d, a, eco, p))
        ranked.sort()
        plan = []
        ambiguous = False

        def usable(d):
            return day % 7 in self.deps[d]["windows"] and not self.frozen(d, day)

        def moved_of(d):
            return {(u["ecosystem"], u["package"]): u["version"] for u in plan if u["deployment_id"] == d}

        def cost_ok(extra):
            return self.slot_keys(plan + extra) <= slots

        def single(d, a, eco, p):
            k = (eco, p)
            m = moved_of(d)
            if k in m or not usable(d):
                return None
            run = self.deps[d]["run"][k]
            for v in sorted(self.candidates(eco, p, run), key=cmpk(eco)):
                if ref.inside(eco, v, self.adv[a][2]):
                    continue
                up = [{"deployment_id": d, "ecosystem": eco, "package": p, "version": v}]
                if self.rule3_ok(d, {**m, k: v}) and cost_ok(up):
                    return up[0]
            return None
        while True:
            added = False
            for _, d, a, eco, p in ranked:
                u = single(d, a, eco, p)
                if u:
                    plan.append(u)
                    added = True
            if added:
                continue
            for _, d, a, eco, p in ranked:
                if not usable(d):
                    continue
                m = moved_of(d)
                best = None
                for s in self.sets_for(d, m):
                    if (eco, p) not in s or ref.inside(eco, s[(eco, p)], self.adv[a][2]):
                        continue
                    extra = [{"deployment_id": d, "ecosystem": k[0], "package": k[1], "version": v} for k, v in s.items()]
                    if not cost_ok(extra):
                        continue
                    if best is None or len(s) < len(best[0]):
                        best = (s, [extra])
                    elif len(s) == len(best[0]):
                        best[1].append(extra)
                if best:
                    if len(best[1]) > 1:
                        ambiguous = True
                    plan += best[1][0]
                    added = True
                    break
            if not added:
                break
        return sorted(plan, key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"])), ambiguous
