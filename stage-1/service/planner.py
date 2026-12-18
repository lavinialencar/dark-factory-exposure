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


def _cost(state, adv, crit, fix_by, day, horizon):
    """Weight an exposure accrues over [day, day + horizon), in thousandths.

    An advisory not yet exploited counts its likelihood (per mille) as the chance that
    the x10 exploited factor applies.
    """
    base = crit * adv.severity
    if adv.exploited_day is not None and adv.exploited_day <= day:
        mult = 10000
    else:
        mult = 1000 + 9 * adv.likelihood
    total = 0
    for t in range(day, day + horizon):
        total += base * mult * (5 if t > fix_by else 1)
    return total


def plan_default(state, day, slots):
    """Greedy on avoided loss.

    For each pair, pick the newer released version with the largest net benefit:
    the weight its closed exposures would accrue until the deployment's next window,
    minus the weight of exposures the new version would open over the same span.
    Only versions that close at least one open exposure are eligible (rule 4).
    Pairs are taken by net benefit, highest first, ties by deployment_id then package.
    """
    from state import fix_by_for

    pairs = []
    for dep, pkg, cur, exps, newer in candidates(state, day):
        horizon = _gap(dep, day)
        crit = dep.criticality
        open_ids = set(exps)
        close_cost = {aid: _cost(state, state.advisories[aid], crit, exp.fix_by, day, horizon)
                      for aid, exp in exps.items()}
        best = None
        for _vk, v in newer:
            inside = state.inside_set(pkg, v)
            closed = open_ids - inside
            if not closed:
                continue
            gain = sum(close_cost[a] for a in closed)
            loss = 0
            for a in inside - open_ids:
                adv = state.advisories[a]
                loss += _cost(state, adv, crit, fix_by_for(day, adv.severity), day, horizon)
            net = gain - loss
            # Ties: fewer exposures left open, then the newer version.
            key = (net, -len(inside), _vk)
            if best is None or key > best[0]:
                best = (key, v)
        if best is not None:
            pairs.append((-best[0][0], dep.deployment_id, pkg, best[1]))
    pairs.sort()
    chosen = {}
    for _n, did, pkg, v in pairs[:slots]:
        chosen[(did, pkg)] = v
    return chosen


POLICIES = {"start": plan_start, "default": plan_default}


def make_plan(state, day, slots):
    name = os.environ.get("PLAN_POLICY") or "default"
    policy = POLICIES.get(name, plan_default)
    chosen = policy(state, day, slots)
    return [{"deployment_id": d, "package": p, "version": v}
            for (d, p), v in sorted(chosen.items())]
