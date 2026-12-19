"""Patch-plan policies (stage-1 §1 rules 3-4, §10, §14; stage-2 "Plans", yanks, freezes).

Every policy returns {(deployment_id, pk): (version key, release text)} that obeys:
  - only deployments whose windows include the day and that are not frozen on it,
    only packages they run, only released, not yanked versions strictly newer than
    the one they run (rule 3);
  - at most one upgrade per (deployment, package); the upgrades take at most `slots`
    slots, where upgrades of one wren/heron/crane package to one version share a slot
    and every plain upgrade takes its own (rule 3, stage-2 "Plans");
  - fewer than `slots` slots only when no further upgrade would close an open
    exposure (rule 4).
"""

import heapq
import os

from state import fix_by_for


def slot_of(did, pk, vk):
    """The slot an upgrade takes (stage-2 "Plans")."""
    if pk[0] == "plain":
        return ("plain", did, pk)
    return ("shared", pk, vk)


def candidates(state, day):
    """Yield (dep, pk, current key, {advisory_id: Exposure}, newer releases) for every
    pair with an open exposure on a plannable deployment and a newer allowed release."""
    for did in state.dep_order:
        dep = state.deployments[did]
        opened = state.open[did]
        if not opened or not dep.plannable(day):
            continue
        by_pkg = {}
        for aid, exp in opened.items():
            by_pkg.setdefault(exp.pk, {})[aid] = exp
        for pk in sorted(by_pkg):
            cur = dep.keys[pk]
            newer = state.newer_releases(pk, cur)
            if newer:
                yield dep, pk, cur, by_pkg[pk], newer


def plan_start(state, day, slots):
    """Stage-2 starting policy: §14 with ecosystems, slot counting, freezes and yanks.

    Walk open exposures by weight on the day (highest first; ties by deployment_id,
    then advisory_id). For an exposure whose (deployment, package) has no upgrade yet,
    add one to the oldest allowed version that closes it and keeps the plan within
    `slots` slots; pass over it when there is none, and walk on to the end.
    """
    items = []
    for dep, pk, cur, exps, newer in candidates(state, day):
        for aid, exp in exps.items():
            items.append((-state.weight(exp, day), dep.deployment_id, aid, pk, newer))
    items.sort(key=lambda t: t[:3])
    chosen = {}
    used = set()
    for _w, did, aid, pk, newer in items:
        if (did, pk) in chosen:
            continue
        for vk, text in newer:
            if aid in state.inside_set(pk, vk):
                continue
            slot = slot_of(did, pk, vk)
            if slot in used or len(used) < slots:
                used.add(slot)
                chosen[(did, pk)] = (vk, text)
                break
    return chosen


# ---------------------------------------------------------------- default policy

def _gap(dep, day):
    """Days from `day` until this deployment's next plannable day after `day` (1..30)."""
    for k in range(1, 31):
        if dep.plannable(day + k):
            return k
    return 30


def _cost(adv, crit, fix_by, day, horizon):
    """Weight an exposure accrues over [day, day + horizon) if left open (§11).

    The x10 factor counts only once the advisory is flagged exploited.
    w(t) = crit * severity * (1 + 9[exploited by t]) * (1 + 4[t > fix_by]).
    """
    end = day + horizon

    def from_(x):  # days t in [day, end) with t >= x
        return min(horizon, max(0, end - max(x, day)))

    ex = from_(adv.exploited_day) if adv.exploited_day is not None else 0
    od = from_(fix_by + 1)
    both = from_(max(adv.exploited_day, fix_by + 1)) if adv.exploited_day is not None else 0
    return crit * adv.severity * (horizon + 9 * ex + 4 * od + 36 * both)


# Exposures a version would newly open count this many times their weight.
OPEN_PENALTY = 3
# Longest backlog horizon, in days.
BACKLOG_CAP = 30


def _options(state, day, cands, backlog):
    """For each candidate pair: {version key: (net value, text)} over the versions
    that close at least one of its open exposures."""
    out = []
    for dep, pk, cur, exps, newer in cands:
        horizon = max(_gap(dep, day), backlog)
        crit = dep.criticality
        open_ids = set(exps)
        close_cost = {aid: _cost(state.advisories[aid], crit, exp.fix_by, day, horizon)
                      for aid, exp in exps.items()}
        opts = {}
        for vk, text in newer:
            inside = state.inside_set(pk, vk)
            closed = open_ids - inside
            if not closed:
                continue
            net = sum(close_cost[a] for a in closed)
            for a in inside - open_ids:
                adv = state.advisories[a]
                net -= OPEN_PENALTY * _cost(adv, crit, fix_by_for(day, adv.severity), day, horizon)
            opts[vk] = (net, text)
        if opts:
            out.append((dep.deployment_id, pk, opts))
    return out


def _best(opts):
    """Highest net value; ties go to the newest version."""
    best = None
    for vk, (net, text) in opts.items():
        if best is None or (net, vk) > (best[0], best[1]):
            best = (net, vk, text)
    return best


def plan_default(state, day, slots):
    """Greedy on avoided loss per slot, with shared slots.

    Each pair's options are the versions that close at least one of its open
    exposures, valued by the weight the closed exposures would accrue over a horizon
    (until its next plannable day, or the backlog of pairs per slot if longer) minus
    OPEN_PENALTY times the weight of exposures the version would newly open.

    A slot is a group: one plain pair at its best version, or one (wren/heron/crane
    package, version) with every unassigned pair for which that version has positive
    value. Groups are taken by total value, highest first (lazy greedy), until `slots`
    slots are used or no pair is left; pairs left over then join an already taken
    shared slot of their package when that has positive value for them.

    Rule 4: while slots remain, a group is taken for any unassigned pair, even at no
    or negative value (its best version), so a plan stops short of `slots` only when
    every candidate pair has an upgrade.
    """
    if slots <= 0:
        return {}
    cands = list(candidates(state, day))
    if not cands:
        return {}
    backlog = min(BACKLOG_CAP, -(-len(cands) // slots))
    pairs = _options(state, day, cands, backlog)

    # group id -> list of (pair index, net) for positive-value members
    members = {}
    for i, (did, pk, opts) in enumerate(pairs):
        if pk[0] == "plain":
            net, vk, _t = _best(opts)
            members[("plain", did, pk, vk)] = [(i, net)]
        else:
            for vk, (net, _t) in opts.items():
                if net > 0:
                    members.setdefault(("shared", pk, vk), []).append((i, net))

    assigned = {}  # pair index -> version key
    used = 0
    taken = {}     # pk -> list of version keys with a taken shared slot

    def value(gid):
        mem = members[gid]
        if gid[0] == "plain":
            return mem[0][1] if mem[0][0] not in assigned else None
        live = [n for i, n in mem if i not in assigned]
        return sum(live) if live else None

    heap = []
    for gid in members:
        v = value(gid)
        if v is not None:
            heap.append((-v, gid))
    heapq.heapify(heap)
    while heap and used < slots:
        negv, gid = heapq.heappop(heap)
        v = value(gid)
        if v is None:
            continue
        if -negv != v:
            heapq.heappush(heap, (-v, gid))
            continue
        used += 1
        if gid[0] == "plain":
            assigned[members[gid][0][0]] = gid[3]
        else:
            _s, pk, vk = gid
            for i, _n in members[gid]:
                if i not in assigned:
                    assigned[i] = vk
            taken.setdefault(pk, []).append(vk)

    # Rule 4: slots left over, so every remaining pair gets an upgrade.
    if used < slots:
        rest = [i for i in range(len(pairs)) if i not in assigned]
        rest.sort(key=lambda i: (-_best(pairs[i][2])[0], pairs[i][0], pairs[i][1]))
        for i in rest:
            if i in assigned:
                continue
            did, pk, opts = pairs[i]
            if pk[0] != "plain":
                joined = [(opts[vk][0], vk) for vk in taken.get(pk, ()) if vk in opts]
                if joined:
                    assigned[i] = max(joined)[1]
                    continue
            if used >= slots:
                continue
            net, vk, _t = _best(opts)
            used += 1
            assigned[i] = vk
            if pk[0] != "plain":
                taken.setdefault(pk, []).append(vk)
                # pairs of this package whose options include vk share the new slot
                for j in rest:
                    if j not in assigned and pairs[j][1] == pk and vk in pairs[j][2] \
                            and pairs[j][2][vk][0] > 0:
                        assigned[j] = vk

    # Free riders: join an already taken shared slot when it helps.
    for i, (did, pk, opts) in enumerate(pairs):
        if i in assigned or pk[0] == "plain":
            continue
        joined = [(opts[vk][0], vk) for vk in taken.get(pk, ()) if vk in opts]
        if joined:
            net, vk = max(joined)
            if net > 0:
                assigned[i] = vk

    return {(pairs[i][0], pairs[i][1]): (vk, pairs[i][2][vk][1]) for i, vk in assigned.items()}


POLICIES = {"start": plan_start, "default": plan_default}


def make_plan(state, day, slots):
    name = os.environ.get("PLAN_POLICY") or "default"
    policy = POLICIES.get(name, plan_default)
    chosen = policy(state, day, slots)
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": text}
            for (d, pk), (_vk, text) in sorted(chosen.items())]
