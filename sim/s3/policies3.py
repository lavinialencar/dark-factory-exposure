"""Stage-3 plan policies over fake3.State. Each returns [(dep, key, text)]."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "s2"))
from fake import fix_by  # noqa
from policies2 import wsum, _gap  # noqa


def slot(dep, key, ok):
    return ("p", dep, key) if key.startswith("plain/") else ("s", key, ok)


class Plan:
    def __init__(self, st, day, slots):
        self.st, self.day, self.slots = st, day, slots
        self.moves = {}     # dep -> {key: (ok, text)}
        self.used = set()

    def dep_moves(self, dep):
        return {k: o for k, (o, _t) in self.moves.get(dep, {}).items()}

    def cost_with(self, dep, extra):
        return len(self.used | {slot(dep, k, o) for k, o in extra.items()})

    def allows(self, dep, extra):
        """Rule 3 for adding `extra` ({key: ok}) to dep's upgrades."""
        if any(k in self.moves.get(dep, {}) for k in extra):
            return False
        if self.cost_with(dep, extra) > self.slots:
            return False
        return self.st.broken(dep, {**self.dep_moves(dep), **extra}) is None

    def add(self, dep, extra_texts):
        m = self.moves.setdefault(dep, {})
        for k, (o, t) in extra_texts.items():
            m[k] = (o, t)
            self.used.add(slot(dep, k, o))

    def upgrades(self):
        return [(d, k, t) for d, m in self.moves.items() for k, (_o, t) in m.items()]


def text_of(st, key, ok):
    for o, t in st.releases.get(key, ()):
        if o == ok:
            return t
    raise KeyError((key, ok))


def search(st, plan, dep, start, limit=None, newest_first=False, slot_check=True):
    """world_3.closing's search: from `start` ({key: ok}), mend the first broken requirement
    by moving the required package into range or the requiring package to any newer
    release, each package at most once; with `limit`, at most that many upgrades."""
    running = st.run_ok(dep)
    done = set(plan.moves.get(dep, {}))
    seen = set()

    def newer(k):
        if k in done or k not in running:
            return []
        vs = [o for o, _t in st.targets(k, running[k])]
        return vs[::-1] if newest_first else vs

    def rec(chosen):
        fs = frozenset(chosen.items())
        if fs in seen:
            return None
        seen.add(fs)
        if limit is not None and len(chosen) > limit:
            return None
        if slot_check and plan.cost_with(dep, chosen) > plan.slots:
            return None
        prob = st.broken(dep, {**plan.dep_moves(dep), **chosen}, running)
        if prob is None:
            return chosen
        holder, d, lo, hi = prob
        opts = [(d, v) for v in newer(d) if d not in chosen and st.holds(d, v, lo, hi)]
        opts += [(holder, v) for v in newer(holder) if holder not in chosen]
        for k, v in opts:
            f = rec({**chosen, k: v})
            if f:
                return f
        return None

    return rec(dict(start))


def fewest(st, plan, dep, key, closers, cap=6, newest_first=False):
    for lim in range(1, cap + 1):
        for v in closers:
            f = search(st, plan, dep, {key: v}, limit=lim, newest_first=newest_first)
            if f:
                return f
    return None


def _items(st, day):
    items = []
    for dep in st.dep_order:
        if not st.can_plan(dep, day):
            continue
        for aid in st.open[dep]:
            a = st.advs[aid]
            cur = st.ok(a.key, st.running[dep][a.key])
            if any(not a.contains(o) for o, _t in st.targets(a.key, cur)):
                items.append((-st.weight(dep, aid, day), dep, aid))
    items.sort()
    return items


def start(st, day, slots):
    """Stage-3 'A starting policy'."""
    plan = Plan(st, day, slots)
    items = _items(st, day)
    while True:
        added = False
        for _w, dep, aid in items:
            a = st.advs[aid]
            k = a.key
            if k in plan.moves.get(dep, {}):
                continue
            cur = st.ok(k, st.running[dep][k])
            for o, t in st.targets(k, cur):
                if not a.contains(o) and plan.allows(dep, {k: o}):
                    plan.add(dep, {k: (o, t)})
                    added = True
                    break
        if added:
            continue
        found = False
        for _w, dep, aid in items:
            a = st.advs[aid]
            k = a.key
            if k in plan.moves.get(dep, {}):
                continue
            cur = st.ok(k, st.running[dep][k])
            closers = [o for o, _t in st.targets(k, cur) if not a.contains(o)]
            f = fewest(st, plan, dep, k, closers)
            if f:
                plan.add(dep, {kk: (o, text_of(st, kk, o)) for kk, o in f.items()})
                found = True
                break
        if not found:
            break
    return plan.upgrades()


def complete_rule4(st, plan, day, items=None):
    """While slots remain, add any set that world_3's rule 4 would find."""
    items = items if items is not None else _items(st, day)
    while len(plan.used) < plan.slots:
        found = False
        for _w, dep, aid in items:
            a = st.advs[aid]
            k = a.key
            if k in plan.moves.get(dep, {}):
                continue
            cur = st.ok(k, st.running[dep][k])
            closers = [o for o, _t in st.targets(k, cur) if not a.contains(o)]
            f = None
            for v in closers:
                f = search(st, plan, dep, {k: v})
                if f:
                    break
            if f:
                plan.add(dep, {kk: (o, text_of(st, kk, o)) for kk, o in f.items()})
                found = True
                break
        if not found:
            break


def make_bundle(pen=3, bcap=30, gapcap=7, ratio=True, cap=4, newest_first=True, deep_versions=3):
    def policy(st, day, slots):
        if slots <= 0:
            return []
        plan = Plan(st, day, slots)
        free = Plan(st, day, 10 ** 9)          # no slot limit, empty plan: for candidate sets
        cands = []                             # (dep, moves{key: ok}, net, sig)
        for dep in st.dep_order:
            if not st.can_plan(dep, day) or not st.open[dep]:
                continue
            byk = {}
            for aid in st.open[dep]:
                byk.setdefault(st.advs[aid].key, set()).add(aid)
            seen = set()
            run = st.run_ok(dep)
            for k, S in byk.items():
                closers = [o for o, _t in st.targets(k, run[k]) if S - st.inside_set(k, o)]
                deep = []
                for o in closers:
                    if st.broken(dep, {k: o}, run) is None:
                        f = {k: o}
                    else:
                        deep.append(o)
                        continue
                    fs = frozenset(f.items())
                    if fs not in seen:
                        seen.add(fs)
                        cands.append([dep, f, None, frozenset(slot(dep, kk, oo) for kk, oo in f.items())])
                if newest_first:
                    deep = deep[::-1]
                for o in deep[:deep_versions]:
                    f = None
                    for lim in range(2, cap + 1):
                        f = search(st, free, dep, {k: o}, limit=lim, newest_first=newest_first,
                                   slot_check=False)
                        if f:
                            break
                    if f:
                        fs = frozenset(f.items())
                        if fs not in seen:
                            seen.add(fs)
                            cands.append([dep, f, None, frozenset(slot(dep, kk, oo) for kk, oo in f.items())])
        if not cands:
            complete_rule4(st, plan, day)
            return plan.upgrades()
        B = min(bcap, -(-len({c[3] for c in cands}) // slots))
        for c in cands:
            dep, f = c[0], c[1]
            h = max(min(_gap(st, dep, day), gapcap), B)
            crit = st.crit[dep]
            net = 0
            for kk, oo in f.items():
                openk = {aid for aid in st.open[dep] if st.advs[aid].key == kk}
                ins = st.inside_set(kk, oo)
                for aid in openk - ins:
                    a = st.advs[aid]
                    net += wsum(crit * a.sev, a.expl, st.open[dep][aid][1], day, h)
                for aid in ins - openk:
                    a = st.advs[aid]
                    net -= pen * wsum(crit * a.sev, a.expl, fix_by(day, a.sev), day, h)
            c[2] = net
        cands.sort(key=lambda c: (-c[2], c[0]))

        def assign(c):
            dep, f = c[0], c[1]
            if plan.allows(dep, f):
                plan.add(dep, {kk: (oo, text_of(st, kk, oo)) for kk, oo in f.items()})
                return True
            return False

        while True:
            # free joins
            for c in cands:
                if c[2] > 0 and not (c[3] - plan.used):
                    assign(c)
            left = slots - len(plan.used)
            if left <= 0:
                break
            units = {}
            for c in cands:
                if c[2] <= 0:
                    continue
                dep, f = c[0], c[1]
                if any(kk in plan.moves.get(dep, {}) for kk in f):
                    continue
                newc = len(c[3] - plan.used)
                if newc == 0 or newc > left:
                    continue
                u = units.setdefault(c[3], [0, newc])
                u[0] += c[2]
            if not units:
                break
            sig, (val, cost) = max(units.items(), key=lambda kv: ((kv[1][0] / kv[1][1]) if ratio else kv[1][0], kv[1][0]))
            took = False
            for c in cands:
                if c[3] == sig and c[2] > 0 and assign(c):
                    took = True
            if not took:
                # nothing could be assigned (conflicts): drop these candidates
                for c in cands:
                    if c[3] == sig:
                        c[2] = 0
        complete_rule4(st, plan, day)
        return plan.upgrades()
    return policy


POLICIES = {
    "start": start,
    "bundle": make_bundle(),
    "bundle_noratio": make_bundle(ratio=False),
    "bundle_d1": make_bundle(deep_versions=1),
    "bundle_d8": make_bundle(deep_versions=8),
}
