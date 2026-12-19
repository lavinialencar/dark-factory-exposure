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


# ---------------------------------------------------------------- optimizer experiments
def _wsum(base, expl_day, fix_by, d0, h, lik, expl):
    tot = 0
    for t in range(d0, d0 + h):
        w = base
        if expl_day is not None and expl_day <= t:
            w *= 1000 * 10
        elif expl:
            w *= 1000 + 9 * lik
        else:
            w *= 1000
        if t > fix_by:
            w *= 5
        tot += w
    return tot


def make_param(horizon="adaptive", pen=3, tie="oldest", expl=False, bcap=30, hcap=7, fill=None):
    from state import fix_by_for

    def pol(state, day, slots):
        if slots <= 0:
            return {}
        cl = list(candidates(state, day))
        B = 1
        if horizon == "adaptive" and cl:
            B = min(bcap, -(-len(cl) // slots))
        pairs = []
        for dep, pkg, cur, exps, newer in cl:
            g = min(_gap(dep, day), hcap)
            h = 1 if horizon == "one" else (g if horizon == "gap" else max(g, B))
            crit = dep.criticality
            open_ids = set(exps)
            cc = {}
            for aid, exp in exps.items():
                a = state.advisories[aid]
                cc[aid] = _wsum(crit * a.severity, a.exploited_day, exp.fix_by, day, h, a.likelihood, expl)
            best = None
            for _vk, v in newer:
                inside = state.inside_set(pkg, v)
                closed = open_ids - inside
                if not closed:
                    continue
                net = sum(cc[a] for a in closed)
                for a in inside - open_ids:
                    adv = state.advisories[a]
                    net -= pen * _wsum(crit * adv.severity, adv.exploited_day,
                                       fix_by_for(day, adv.severity), day, h, adv.likelihood, expl)
                if best is None or net > best[0] or (tie == "newest" and net == best[0]):
                    best = (net, v)
            if best is not None:
                pairs.append((-best[0], dep.deployment_id, pkg, best[1]))
        pairs.sort()
        chosen = {(d, p): v for _n, d, p, v in pairs[:slots]}
        if fill and len(chosen) < slots:
            extra = []
            for did in state.dep_order:
                dep = state.deployments[did]
                if not dep.in_window(day):
                    continue
                for pkg, cur in dep.packages.items():
                    if (did, pkg) in chosen:
                        continue
                    newer = state.newer_releases(pkg, cur)
                    if not newer:
                        continue
                    cur_in = state.inside_set(pkg, cur)
                    target = None
                    for _vk, v in reversed(newer):
                        if not state.inside_set(pkg, v):
                            target = v
                            break
                    if target is None:
                        continue
                    nadv = len(state.adv_by_pkg.get(pkg, ()))
                    behind = len(newer)
                    if fill == "age":
                        score = dep.criticality * behind
                    elif fill == "pop":
                        score = dep.criticality * behind * (nadv + 1)
                    else:
                        score = dep.criticality * (nadv + 1)
                    extra.append((-score, did, pkg, target))
            extra.sort()
            for _s, did, pkg, v in extra[:slots - len(chosen)]:
                chosen[(did, pkg)] = v
        return chosen
    return pol


POLICIES.update({
    "on": make_param(horizon="one", tie="newest"),
    "rn_pen1": make_param(tie="newest", pen=1),
    "rn_pen10": make_param(tie="newest", pen=10),
    "rn_expl": make_param(tie="newest", expl=True),
    "rn_b90": make_param(tie="newest", bcap=90),
    "rn_fill_age": make_param(tie="newest", fill="age"),
    "rn_fill_pop": make_param(tie="newest", fill="pop"),
    "rn_fill_crit": make_param(tie="newest", fill="crit"),
    "gn": make_param(horizon="gap", tie="newest"),
    "rec": make_param(),
    "rec_expl": make_param(expl=True),
    "rec_newest": make_param(tie="newest"),
    "rec_gap": make_param(horizon="gap"),
    "rec_one": make_param(horizon="one"),
    "rec_pen1": make_param(pen=1),
    "rec_gap_expl_pen1_newest": make_param(horizon="gap", pen=1, tie="newest", expl=True),
})
