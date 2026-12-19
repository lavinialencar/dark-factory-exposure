"""Plan policies. Each takes (world, day, slots) and returns [(dep, pkg, version_tuple)]."""
from core import in_ranges, in_windows, fix_offset


def baseline(world, day, slots):
    """§14 exactly as written."""
    cands = []
    for (dep, aid) in world.open:
        if not in_windows(day, world.windows[dep]):
            continue
        adv = world.advs[aid]
        if world.closable(dep, adv):
            cands.append((-world.weight((dep, aid), day), dep, aid))
    cands.sort()
    plan = {}
    for _, dep, aid in cands:
        if len(plan) >= slots:
            break
        adv = world.advs[aid]
        if (dep, adv.pkg) in plan:
            continue
        cur = world.runs[dep][adv.pkg]
        for v in world.released[adv.pkg]:  # sorted ascending -> oldest first
            if v > cur and not in_ranges(v, adv.ranges):
                plan[(dep, adv.pkg)] = v
                break
    return [(d, p, v) for (d, p), v in plan.items()]


def _gap(day, windows):
    for k in range(1, 8):
        if (day + k) % 7 in windows:
            return k
    return 7


def _wsum(crit, sev, expl, fix_by, d0, h, lik=None, expl_expect=False):
    """Sum of weight over days d0 .. d0+h-1 for an exposure (integer unless expl_expect)."""
    tot = 0
    for t in range(d0, d0 + h):
        w = crit * sev
        if expl is not None and expl <= t:
            w *= 10
        elif expl_expect and lik:
            w = w * (1000 + 9 * lik) / 1000.0
        if t > fix_by:
            w *= 5
        tot += w
    return tot


def make_smart(horizon="gap", version="best_net", tie="oldest", expl_expect=False,
               open_penalty=1.0, hcap=7, bcap=30):
    """Improved policy.

    For every (deployment, package) in window with an open exposure that some released
    newer version would close, pick the version that maximises
        value(v) = sum_{closed} W(a) - open_penalty * sum_{newly opened} W_new(a)
    where W is the exposure's weight summed over the days until the deployment's next
    window (the cost of leaving it to the next chance). Then take the `slots` best pairs.
    Every candidate closes >= 1 open exposure, and pairs are taken until slots or the list
    runs out, so rules 3 and 4 hold by construction.
    """

    def policy(world, day, slots):
        if slots <= 0:
            return []
        by_pair = {}
        for (dep, aid) in world.open:
            if not in_windows(day, world.windows[dep]):
                continue
            pkg = world.advs[aid].pkg
            by_pair.setdefault((dep, pkg), []).append(aid)
        cands = []
        B = 1
        if horizon == "adaptive":
            npairs = len(by_pair)
            B = min(bcap, -(-npairs // slots))
        for (dep, pkg), aids in by_pair.items():
            cur = world.runs[dep][pkg]
            newer = [v for v in world.released.get(pkg, ()) if v > cur]
            if not newer:
                continue
            crit = world.crit[dep]
            if horizon == "gap":
                h = min(_gap(day, world.windows[dep]), hcap)
            elif horizon == "adaptive":
                h = max(min(_gap(day, world.windows[dep]), hcap), B)
            elif horizon == "one":
                h = 1
            else:
                h = int(horizon)
            S = set(aids)
            Wcur = {}
            for aid in aids:
                a = world.advs[aid]
                fb = world.open[(dep, aid)][1]
                Wcur[aid] = _wsum(crit, a.sev, a.expl, fb, day, h, a.lik, expl_expect)
            pkg_advs = world.advs_by_pkg.get(pkg, ())
            best = None
            for v in newer:
                closed = 0.0
                opened = 0.0
                n_closed = 0
                for a in pkg_advs:
                    inside = in_ranges(v, a.ranges)
                    if a.id in S:
                        if not inside:
                            closed += Wcur[a.id]
                            n_closed += 1
                    elif inside:
                        opened += _wsum(crit, a.sev, a.expl, day + fix_offset(a.sev), day, h,
                                        a.lik, expl_expect)
                if n_closed == 0:
                    continue
                val = closed - open_penalty * opened
                if best is None or val > best[0] or (val == best[0] and tie == "newest"):
                    best = (val, v)
            if best is not None:
                cands.append((-best[0], dep, pkg, best[1]))
        cands.sort()
        return [(dep, pkg, v) for _, dep, pkg, v in cands[:slots]]

    return policy


import recommended
import service_port
POLICIES = {
    "service_614b827": service_port.plan,
    "recommended": recommended.plan,
    "baseline": baseline,
    "best_version": make_smart(horizon="one"),
    "best_version_newest": make_smart(horizon="one", tie="newest"),
    "gap": make_smart(horizon="gap"),
    "gap_newest": make_smart(horizon="gap", tie="newest"),
    "gap_expl": make_smart(horizon="gap", expl_expect=True),
    "adaptive": make_smart(horizon="adaptive"),
    "adaptive_pen3": make_smart(horizon="adaptive", open_penalty=3.0),
    "adaptive_b7": make_smart(horizon="adaptive", bcap=7),
    "rec_newest": make_smart(horizon="adaptive", open_penalty=3.0, tie="newest"),
    "rec_expl": make_smart(horizon="adaptive", open_penalty=3.0, expl_expect=True),
    "rec_gap": make_smart(horizon="gap", open_penalty=3.0),
    "rec_pen1": make_smart(horizon="adaptive", open_penalty=1.0),
    "one_pen3": make_smart(horizon="one", open_penalty=3.0),
    "gap_pen3": make_smart(horizon="gap", open_penalty=3.0),
    "gap_cap3": make_smart(horizon="gap", hcap=3),
}
