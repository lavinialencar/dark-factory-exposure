"""Port of stage-1/service/planner.py plan_default (commit 614b827) onto the sim World."""
from core import in_ranges, in_windows, fix_offset


def _gap(day, windows):
    for k in range(1, 8):
        if (day + k) % 7 in windows:
            return k
    return 7


def _cost(a, crit, fix_by, day, horizon):
    base = crit * a.sev
    if a.expl is not None and a.expl <= day:
        mult = 10000
    else:
        mult = 1000 + 9 * a.lik
    return sum(base * mult * (5 if t > fix_by else 1) for t in range(day, day + horizon))


def plan(world, day, slots):
    by_pair = {}
    for (dep, aid) in world.open:
        if in_windows(day, world.windows[dep]):
            by_pair.setdefault((dep, world.advs[aid].pkg), []).append(aid)
    pairs = []
    for (dep, pkg), aids in by_pair.items():
        cur = world.runs[dep][pkg]
        newer = [v for v in world.released.get(pkg, ()) if v > cur]
        horizon = _gap(day, world.windows[dep])
        crit = world.crit[dep]
        open_ids = set(aids)
        cc = {aid: _cost(world.advs[aid], crit, world.open[(dep, aid)][1], day, horizon) for aid in aids}
        best = None
        for v in newer:
            inside = {a.id for a in world.advs_by_pkg[pkg] if in_ranges(v, a.ranges)}
            closed = open_ids - inside
            if not closed:
                continue
            gain = sum(cc[a] for a in closed)
            loss = sum(_cost(world.advs[a], crit, day + fix_offset(world.advs[a].sev), day, horizon)
                       for a in inside - open_ids)
            key = (gain - loss, -len(inside), v)
            if best is None or key > best[0]:
                best = (key, v)
        if best is not None:
            pairs.append((-best[0][0], dep, pkg, best[1]))
    pairs.sort()
    return [(d, p, v) for _, d, p, v in pairs[:slots]]
