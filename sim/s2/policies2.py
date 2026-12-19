"""Stage-2 plan policies over fake.State. Each returns [(dep, key, version_text)]."""
from fake import fix_by


def _closable(st, dep, aid, day):
    a = st.advs[aid]
    k = a.key
    cur = st.ok(k, st.running[dep][k])
    return any(not a.contains(o) for o, _t in st.targets(k, cur))


def start(st, day, slots):
    """Stage-2 'A starting policy' (L125)."""
    items = []
    for dep in st.dep_order:
        if not st.can_plan(dep, day):
            continue
        for aid in st.open[dep]:
            if _closable(st, dep, aid, day):
                items.append((-st.weight(dep, aid, day), dep, aid))
    items.sort()
    chosen, groups, used = {}, set(), 0
    for _w, dep, aid in items:
        a = st.advs[aid]
        k = a.key
        if (dep, k) in chosen:
            continue
        plain = k.startswith("plain/")
        cur = st.ok(k, st.running[dep][k])
        for o, t in st.targets(k, cur):
            if a.contains(o):
                continue
            if not plain and (k, o) in groups:
                chosen[(dep, k)] = t
                break
            if used < slots:
                used += 1
                if not plain:
                    groups.add((k, o))
                chosen[(dep, k)] = t
                break
    return [(d, k, t) for (d, k), t in chosen.items()]


def _gap(st, dep, day):
    for k in range(1, 31):
        if st.can_plan(dep, day + k):
            return k
    return 30


def wsum(base, expl, fb, d0, h):
    end = d0 + h
    e = end if expl is None else max(d0, min(end, expl))
    o = max(d0, min(end, fb + 1))
    tot = 0
    pts = sorted({d0, e, o, end})
    for i in range(len(pts) - 1):
        a, b = pts[i], pts[i + 1]
        if b <= a:
            continue
        m = base
        if expl is not None and a >= expl:
            m *= 10
        if a > fb:
            m *= 5
        tot += m * (b - a)
    return tot


def make_group(pen=3, bcap=30, riders=False, units_mode="groups", gapcap=7, tie="newest"):
    def policy(st, day, slots):
        if slots <= 0:
            return []
        # pass 1: candidate pairs and their closing versions
        raw = []
        for dep in st.dep_order:
            if not st.can_plan(dep, day) or not st.open[dep]:
                continue
            byk = {}
            for aid in st.open[dep]:
                byk.setdefault(st.advs[aid].key, []).append(aid)
            for k, aids in byk.items():
                cur = st.ok(k, st.running[dep][k])
                S = set(aids)
                vs = []
                for o, t in st.targets(k, cur):
                    ins = st.inside_set(k, o)
                    if S - ins:
                        vs.append((o, t, ins))
                if vs:
                    raw.append((dep, k, S, vs))
        if not raw:
            return []
        if units_mode == "pairs":
            units = len(raw)
        else:
            units = len({k for _d, k, _s, _v in raw if not k.startswith("plain/")}) + \
                sum(1 for _d, k, _s, _v in raw if k.startswith("plain/"))
        B = min(bcap, -(-units // slots))
        # pass 2: nets
        nets = {}      # (dep,k) -> {o: (net, t)}
        for dep, k, S, vs in raw:
            h = max(min(_gap(st, dep, day), gapcap), B)
            crit = st.crit[dep]
            Wc = {aid: wsum(crit * st.advs[aid].sev, st.advs[aid].expl, st.open[dep][aid][1], day, h)
                  for aid in S}
            m = {}
            for o, t, ins in vs:
                net = sum(Wc[a] for a in S - ins)
                for aid in ins - S:
                    a = st.advs[aid]
                    net -= pen * wsum(crit * a.sev, a.expl, fix_by(day, a.sev), day, h)
                m[o] = (net, t)
            nets[(dep, k)] = m
        chosen = {}
        groups = {}    # (k, o) -> text
        used = 0
        unassigned = set(nets)

        def joins(allow_neg=False):
            for pair in sorted(unassigned):
                dep, k = pair
                if k.startswith("plain/"):
                    continue
                best = None
                for o, (net, t) in nets[pair].items():
                    if (k, o) in groups and (net > 0 or allow_neg):
                        if best is None or net > best[0] or (net == best[0] and o > best[1]):
                            best = (net, o, t)
                if best:
                    chosen[pair] = best[2]
                    unassigned.discard(pair)

        while True:
            joins()
            if used >= slots or not unassigned:
                break
            # units: plain pairs and (key, version) groups
            best = None
            pos = {}
            for pair in unassigned:
                dep, k = pair
                if k.startswith("plain/"):
                    bn = max(nets[pair].items(), key=lambda x: (x[1][0], x[0]) if tie == "newest" else (x[1][0], ))
                    cand = (bn[1][0], 1, "p", pair, bn[0], bn[1][1])
                    if best is None or cand[:2] > best[:2]:
                        best = cand
                else:
                    for o, (net, t) in nets[pair].items():
                        u = pos.setdefault((k, o), [0, t, -10 ** 30])
                        if net > 0:
                            u[0] += net
                        u[2] = max(u[2], net)
            for (k, o), (val, t, mx) in pos.items():
                v = val if val > 0 else mx
                cand = (v, 0, "g", k, o, t)
                if best is None or (cand[0], cand[1]) > (best[0], best[1]) or \
                        (cand[0] == best[0] and cand[1] == best[1] and best[2] == "g" and cand[3] == best[3] and o > best[4]):
                    best = cand
            if best is None:
                break
            if best[0] <= 0:
                # only harmful closers remain: join existing groups free first (rule 4)
                n0 = len(unassigned)
                joins(allow_neg=True)
                if len(unassigned) < n0:
                    continue
            used += 1
            if best[2] == "p":
                chosen[best[3]] = best[5]
                unassigned.discard(best[3])
            else:
                groups[(best[3], best[4])] = best[5]
                if best[0] <= 0:
                    # assign the single best-net pair (harmful closer case)
                    cands = [(nets[p][best[4]][0], p) for p in unassigned
                             if p[1] == best[3] and best[4] in nets[p]]
                    p = max(cands)[1]
                    chosen[p] = best[5]
                    unassigned.discard(p)
        if riders and groups:
            for (k, o), t in groups.items():
                for dep in sorted(st.deps_by_key.get(k, ())):
                    if (dep, k) in chosen or not st.can_plan(dep, day):
                        continue
                    if (dep, k) in nets:
                        continue
                    cur = st.ok(k, st.running[dep][k])
                    if cur < o and not st.inside_set(k, o) and o not in st.yanked.get(k, ()):
                        chosen[(dep, k)] = t
        return [(d, k, t) for (d, k), t in chosen.items()]
    return policy


POLICIES = {
    "start": start,
    "grp": make_group(),
    "grp_riders": make_group(riders=True),
    "grp_pairsB": make_group(units_mode="pairs"),
    "grp_pen1": make_group(pen=1),
}


def make_pairs(pen=3, bcap=30):
    """Stage-1 rule (353738b) ported naively: rank (dep, package) pairs by their own best net;
    a version whose group already exists costs no slot."""
    g = make_group(pen=pen, bcap=bcap)

    def policy(st, day, slots):
        if slots <= 0:
            return []
        # reuse group policy internals by calling it with huge slots to get nets? simpler: recompute
        from policies2 import _gap, wsum  # noqa
        raw = []
        for dep in st.dep_order:
            if not st.can_plan(dep, day) or not st.open[dep]:
                continue
            byk = {}
            for aid in st.open[dep]:
                byk.setdefault(st.advs[aid].key, []).append(aid)
            for k, aids in byk.items():
                cur = st.ok(k, st.running[dep][k])
                S = set(aids)
                vs = [(o, t, st.inside_set(k, o)) for o, t in st.targets(k, cur)]
                vs = [x for x in vs if S - x[2]]
                if vs:
                    raw.append((dep, k, S, vs))
        if not raw:
            return []
        B = min(bcap, -(-len(raw) // slots))
        items = []
        for dep, k, S, vs in raw:
            h = max(min(_gap(st, dep, day), 7), B)
            crit = st.crit[dep]
            Wc = {aid: wsum(crit * st.advs[aid].sev, st.advs[aid].expl, st.open[dep][aid][1], day, h) for aid in S}
            best = None
            for o, t, ins in vs:
                net = sum(Wc[a] for a in S - ins)
                for aid in ins - S:
                    a = st.advs[aid]
                    net -= pen * wsum(crit * a.sev, a.expl, fix_by(day, a.sev), day, h)
                if best is None or net >= best[0]:
                    best = (net, o, t)
            items.append((-best[0], dep, k, best[1], best[2]))
        items.sort()
        chosen, groups, used = {}, set(), 0
        for _n, dep, k, o, t in items:
            plain = k.startswith("plain/")
            if not plain and (k, o) in groups:
                chosen[(dep, k)] = t
            elif used < slots:
                used += 1
                if not plain:
                    groups.add((k, o))
                chosen[(dep, k)] = t
        # rule 4: if slots left, every pair is assigned already (loop covers all)
        return [(d, k, t) for (d, k), t in chosen.items()]
    return policy


POLICIES["pairs"] = make_pairs()
POLICIES["grp_riders_b60"] = make_group(riders=True, bcap=60)
POLICIES["grp_riders_g14"] = make_group(riders=True, gapcap=14)
