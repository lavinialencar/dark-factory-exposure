"""Patch-plan policies (spec §1 rules 3-4, §10, §14).

Every policy returns a list of (deployment_id, package, version) that obeys:
  - only deployments whose windows include the day, only packages they run,
    only released versions strictly newer than the one they run (rule 3);
  - at most `slots` upgrades, at most one per (deployment, package) (rule 3);
  - fewer than `slots` only when no further upgrade would close an open exposure (rule 4).

`candidates()` enumerates the (deployment, package) pairs that hold an open exposure
some newer released version would close; both policies take one upgrade per pair, each
closing at least one open exposure, until slots run out, so rule 4 holds by construction.
"""

import os


def candidates(state, day):
    """Yield (dep, package, current version, {advisory_id: Exposure}, newer releases)."""
    for did in state.dep_order:
        dep = state.deployments[did]
        if not dep.in_window(day):
            continue
        opened = state.open[did]
        if not opened:
            continue
        by_pkg = {}
        for aid, exp in opened.items():
            by_pkg.setdefault(exp.package, {})[aid] = exp
        for pkg in sorted(by_pkg):
            cur = dep.packages[pkg]
            newer = state.newer_releases(pkg, cur)
            if newer:
                yield dep, pkg, cur, by_pkg[pkg], newer


def plan_start(state, day, slots):
    """§14 starting policy, exactly."""
    items = []
    for dep, pkg, cur, exps, newer in candidates(state, day):
        for aid, exp in exps.items():
            target = None
            for _vk, v in newer:
                if aid not in state.inside_set(pkg, v):
                    target = v
                    break
            if target is not None:
                items.append((-state.weight(exp, day), dep.deployment_id, aid, pkg, target))
    items.sort()
    chosen = {}
    for _w, did, _aid, pkg, target in items:
        if len(chosen) >= slots:
            break
        if (did, pkg) not in chosen:
            chosen[(did, pkg)] = target
    return chosen


# ---------------------------------------------------------------- default policy

def _gap(dep, day):
    """Days from `day` until this deployment's next window after `day` (1..7)."""
    for k in range(1, 8):
        if dep.in_window(day + k):
            return k
    return 7


def _cost(adv, crit, fix_by, day, horizon):
    """Weight an exposure accrues over [day, day + horizon) if left open (§11).

    The x10 factor counts only once the advisory is flagged exploited: flags come
    later than publication, and guessing them ahead steals slots from known risk.
    """
    end = day + horizon

    def from_(x):  # days t in [day, end) with t >= x
        return min(horizon, max(0, end - max(x, day)))

    ex = from_(adv.exploited_day) if adv.exploited_day is not None else 0
    od = from_(fix_by + 1)
    both = from_(max(adv.exploited_day, fix_by + 1)) if adv.exploited_day is not None else 0
    # w(t) = base * (1 + 9[exploited]) * (1 + 4[overdue])
    return crit * adv.severity * (horizon + 9 * ex + 4 * od + 36 * both)


# Exposures a version would newly open count this many times their weight.
OPEN_PENALTY = 3
# Longest backlog horizon, in days.
BACKLOG_CAP = 30


def plan_default(state, day, slots):
    """Greedy on avoided loss.

    Horizon: a pair not upgraded today waits at least until its next window, and when
    slots bind, about (candidate pairs / slots) days in the queue; h = max(gap, backlog).
    For each pair, pick the newer released version with the largest net benefit: the
    weight its closed exposures would accrue over h, minus OPEN_PENALTY times the weight
    of exposures it would newly open. Ties go to the newest such version. Only versions
    that close at least one open exposure are eligible (rule 4). Pairs are taken by net
    benefit, highest first, ties by deployment_id then package, up to `slots`.
    """
    from state import fix_by_for

    if slots <= 0:
        return {}
    cands = list(candidates(state, day))
    backlog = min(BACKLOG_CAP, -(-len(cands) // slots)) if cands else 1
    pairs = []
    for dep, pkg, cur, exps, newer in cands:
        horizon = max(_gap(dep, day), backlog)
        crit = dep.criticality
        open_ids = set(exps)
        close_cost = {aid: _cost(state.advisories[aid], crit, exp.fix_by, day, horizon)
                      for aid, exp in exps.items()}
        best = None
        for _vk, v in newer:  # oldest first; >= keeps the newest on a tie
            inside = state.inside_set(pkg, v)
            closed = open_ids - inside
            if not closed:
                continue
            net = sum(close_cost[a] for a in closed)
            for a in inside - open_ids:
                adv = state.advisories[a]
                net -= OPEN_PENALTY * _cost(adv, crit, fix_by_for(day, adv.severity), day, horizon)
            if best is None or net >= best[0]:
                best = (net, v)
        if best is not None:
            pairs.append((-best[0], dep.deployment_id, pkg, best[1]))
    pairs.sort()
    return {(did, pkg): v for _n, did, pkg, v in pairs[:slots]}


POLICIES = {"start": plan_start, "default": plan_default}


def make_plan(state, day, slots):
    name = os.environ.get("PLAN_POLICY") or "default"
    policy = POLICIES.get(name, plan_default)
    chosen = policy(state, day, slots)
    return [{"deployment_id": d, "package": p, "version": v}
            for (d, p), v in sorted(chosen.items())]
