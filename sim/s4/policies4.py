"""Stage-4 plan policies over fake4.State. Each returns [(dep, key, text)]."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "s3"))
import policies3 as P3  # noqa
from policies3 import Plan, fewest, text_of  # noqa


def items4(st, day):
    """Stage-3 start's list without exposures accepted on the plan's day (L186)."""
    return [it for it in P3._items(st, day) if not st.accepted(it[1], it[2], day)]


def start(st, day, slots):
    """Stage-4 'A starting policy': stage-3 start over items4."""
    plan = Plan(st, day, slots)
    items = items4(st, day)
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


class _Masked:
    """A view of the state whose open exposures leave out those accepted on `day`."""

    def __init__(self, st, day):
        self._st = st
        self.open = {d: {a: e for a, e in held.items() if not st.accepted(d, a, day)}
                     for d, held in st.open.items()}

    def __getattr__(self, name):
        return getattr(self._st, name)


def make_bundle4(mask_accepted=True, **kw):
    inner = P3.make_bundle(**kw)

    def policy(st, day, slots):
        return inner(_Masked(st, day) if mask_accepted else st, day, slots)
    return policy


POLICIES = {
    "start": start,
    "s3start": P3.start,
    "bundle": P3.make_bundle(),
    "bundle4": make_bundle4(),
}


# ---- stage-4 bundle planner with a per-day value hook ----------------------------------

import math  # noqa: E402
from policies3 import slot, search, complete_rule4  # noqa: E402
from policies2 import _gap  # noqa: E402
from fake import fix_by  # noqa: E402

LATE_FLAG, LATE_MAX = 0.35, 7


def _pmf(k):
    return math.exp(-k / 10) - math.exp(-(k + 1) / 10)


_PX = {}


def p_exploited(a, d, t):
    k = (a.id, a.lik, a.pub, d, t)
    if k not in _PX:
        _PX[k] = _p_exploited(a, d, t)
    return _PX[k]


def _p_exploited(a, d, t):
    """P(exploited by day t | no flag seen by day d) for an unflagged advisory, under
    world_1's model (likelihood per mille, day pub+1+floor(Exp(10))) and stage 4's late
    flags (35%, 1-7 days late)."""
    L = a.lik / 1000
    pub = a.pub
    nf, both = 1.0, 0.0
    for e in range(pub + 1, max(d, t) + 1):
        f = L * _pmf(e - pub - 1)
        if e <= d:
            pend = LATE_FLAG * max(0, min(LATE_MAX, LATE_MAX - (d - e))) / LATE_MAX
            nf -= f * (1 - pend)
            if e <= t:
                both += f * pend
        elif e <= t:
            both += f
    return both / nf if nf > 0 else 0.0


def value(st, dep, aid, fb, day, h, lik=0.0, acc=True):
    """Weight the exposure accrues over [day, day+h) if left open: severity now, accepted
    days 0, x10 once flagged; with `lik`, unflagged advisories count lik * expected x10."""
    a = st.advs[aid]
    base = st.crit[dep] * a.sev
    tot = 0.0
    for t in range(day, day + h):
        if acc and st.accepted(dep, aid, t):
            continue
        if a.expl is not None and a.expl <= t:
            m = 10
        elif lik and a.expl is None:
            m = 1 + 9 * lik * p_exploited(a, day, t)
        else:
            m = 1
        if t > fb:
            m *= 5
        tot += base * m
    return tot


def make_b4(pen=3, bcap=30, gapcap=7, cap=4, deep_versions=3, lik=0.0, tie_newest=False,
            mask=True):
    def policy(st0, day, slots):
        if slots <= 0:
            return []
        st = _Masked(st0, day) if mask else st0
        plan = Plan(st, day, slots)
        free = Plan(st, day, 10 ** 9)
        cands = []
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
                    if st.broken(dep, {k: o}, run) is not None:
                        deep.append(o)
                        continue
                    f = {k: o}
                    fs = frozenset(f.items())
                    if fs not in seen:
                        seen.add(fs)
                        cands.append([dep, f, None, frozenset([slot(dep, k, o)])])
                for o in deep[::-1][:deep_versions]:
                    f = None
                    for lim in range(2, cap + 1):
                        f = search(st, free, dep, {k: o}, limit=lim, newest_first=True,
                                   slot_check=False)
                        if f:
                            break
                    if f:
                        fs = frozenset(f.items())
                        if fs not in seen:
                            seen.add(fs)
                            cands.append([dep, f, None,
                                          frozenset(slot(dep, kk, oo) for kk, oo in f.items())])
        if not cands:
            complete_rule4(st, plan, day)
            return plan.upgrades()
        B = min(bcap, -(-len({c[3] for c in cands}) // slots))
        for c in cands:
            dep, f = c[0], c[1]
            h = max(min(_gap(st, dep, day), gapcap), B)
            net = 0.0
            for kk, oo in f.items():
                openk = {aid for aid in st0.open[dep] if st.advs[aid].key == kk}
                ins = st.inside_set(kk, oo)
                for aid in openk - ins:
                    net += value(st0, dep, aid, st0.open[dep][aid][1], day, h, lik)
                for aid in ins - openk:
                    a = st.advs[aid]
                    net -= pen * value(st0, dep, aid, fix_by(day, a.sev), day, h, lik, acc=False)
            c[2] = net
            c.append(sum([o for o, _t in st.releases.get(kk, ())].index(oo) for kk, oo in f.items()))
        if tie_newest:
            cands.sort(key=lambda c: c[4], reverse=True)
        cands.sort(key=lambda c: (-c[2], c[0]))

        def assign(c):
            dep, f = c[0], c[1]
            if plan.allows(dep, f):
                plan.add(dep, {kk: (oo, text_of(st, kk, oo)) for kk, oo in f.items()})
                return True
            return False

        while True:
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
            sig, (val, cost) = max(units.items(), key=lambda kv: (kv[1][0] / kv[1][1], kv[1][0]))
            took = False
            for c in cands:
                if c[3] == sig and c[2] > 0 and assign(c):
                    took = True
            if not took:
                for c in cands:
                    if c[3] == sig:
                        c[2] = 0
        complete_rule4(st, plan, day)
        return plan.upgrades()
    return policy


POLICIES.update({
    "b4": make_b4(),
    "b4_lik": make_b4(lik=1.0),
    "b4_lik5": make_b4(lik=0.5),
    "b4_nomask": make_b4(mask=False),
    "b4_new": make_b4(tie_newest=True),
    "b4_new_lik": make_b4(tie_newest=True, lik=1.0),
    "b4_new_lik5": make_b4(tie_newest=True, lik=0.5),
    "b4_new_g14": make_b4(tie_newest=True, gapcap=14),
    "b4_new_p2": make_b4(tie_newest=True, pen=2),
})
