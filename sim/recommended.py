"""Recommended plan policy (reference implementation for the service).

Rule, in one paragraph:
  Candidates are (deployment, package) pairs where the deployment's windows include the
  plan's day and it has at least one open exposure on that package. For each pair, look at
  every released version newer than the one it runs that closes at least one of those open
  exposures, and score it
      value(v) = sum of W(a) over open exposures a that v closes
               - 3 * sum of Wnew(a) over advisories a of that package that contain v but
                     are not open on the pair now (exposures v would newly open)
  keeping the highest value (ties: the oldest such version). Rank pairs by that value,
  highest first (ties: deployment_id, then package), and take the first `slots`.
  W(a) is the exposure's §11 weight summed over days d .. d+h-1, with h = max(gap, B):
  gap = days until the deployment's next window day after d (1..7), and
  B = min(30, ceil(#candidate pairs / slots)) - the backlog, i.e. how long a deferred
  pair waits anyway. Wnew uses fix_by = d + offset(severity) for the exposure it opens.
All values are integers. Every candidate closes >= 1 open exposure and pairs are taken
until `slots` or the list ends, so §1 rules 3 and 4 hold by construction.
"""
from core import in_ranges, in_windows, fix_offset

PENALTY = 3
BCAP = 30


def _gap(day, windows):
    for k in range(1, 8):
        if (day + k) % 7 in windows:
            return k
    return 7


def wsum(base, expl, fix_by, d0, h):
    """sum_{t=d0}^{d0+h-1} base * (10 if expl<=t) * (5 if t>fix_by), closed form."""
    end = d0 + h  # exclusive
    # boundaries where a multiplier switches on
    e = end if expl is None else max(d0, min(end, expl))
    o = max(d0, min(end, fix_by + 1))
    tot = 0
    # split [d0,end) at e and o
    pts = sorted({d0, e, o, end})
    for i in range(len(pts) - 1):
        a, b = pts[i], pts[i + 1]
        if b <= a:
            continue
        m = base
        if expl is not None and a >= expl:
            m *= 10
        if a > fix_by:
            m *= 5
        tot += m * (b - a)
    return tot


def plan(world, day, slots):
    if slots <= 0:
        return []
    by_pair = {}
    for (dep, aid) in world.open:
        if in_windows(day, world.windows[dep]):
            by_pair.setdefault((dep, world.advs[aid].pkg), []).append(aid)
    if not by_pair:
        return []
    B = min(BCAP, -(-len(by_pair) // slots))
    mask_cache = {}
    cands = []
    for (dep, pkg), aids in by_pair.items():
        cur = world.runs[dep][pkg]
        rel = world.released.get(pkg, ())
        advs = world.advs_by_pkg[pkg]
        if pkg not in mask_cache:
            idx = {a.id: i for i, a in enumerate(advs)}
            masks = []
            for v in rel:
                m = 0
                for i, a in enumerate(advs):
                    if in_ranges(v, a.ranges):
                        m |= 1 << i
                masks.append(m)
            mask_cache[pkg] = (idx, masks)
        idx, masks = mask_cache[pkg]
        crit = world.crit[dep]
        h = max(_gap(day, world.windows[dep]), B)
        S = 0
        Wc = {}
        for aid in aids:
            i = idx[aid]
            S |= 1 << i
            a = advs[i]
            Wc[i] = wsum(crit * a.sev, a.expl, world.open[(dep, aid)][1], day, h)
        Wn = {}
        best = None
        for j, v in enumerate(rel):
            if not v > cur:
                continue
            m = masks[j]
            closed = S & ~m
            if not closed:
                continue
            val = 0
            x = closed
            while x:
                lb = x & -x
                val += Wc[lb.bit_length() - 1]
                x ^= lb
            x = m & ~S
            while x:
                lb = x & -x
                i = lb.bit_length() - 1
                if i not in Wn:
                    a = advs[i]
                    Wn[i] = wsum(crit * a.sev, a.expl, day + fix_offset(a.sev), day, h)
                val -= PENALTY * Wn[i]
                x ^= lb
            if best is None or val > best[0]:
                best = (val, v)
        if best is not None:
            cands.append((-best[0], dep, pkg, best[1]))
    cands.sort()
    return [(dep, pkg, v) for _, dep, pkg, v in cands[:slots]]
