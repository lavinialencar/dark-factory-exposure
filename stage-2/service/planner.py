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


# The horizon counts at most this many days until the next plannable day.
GAP_CAP = 7


def _options(state, day, cands, backlog):
    """For each candidate pair: (deployment_id, pk, {version key: (net value, text)}) over
    the versions that close at least one of its open exposures."""
    out = []
    for dep, pk, cur, exps, newer in cands:
        horizon = max(min(_gap(dep, day), GAP_CAP), backlog)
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


def plan_default(state, day, slots):
    """Greedy on avoided loss per slot, with shared slots (optimizer's measured rule).

    Each pair's options are the versions that close at least one of its open exposures,
    valued by the weight the closed exposures would accrue over a horizon h minus
    OPEN_PENALTY times the weight of exposures the version would newly open;
    h = max(min(gap to the next plannable day, GAP_CAP), backlog), where backlog is
    the number of units (plain pairs, plus distinct wren/heron/crane packages) per slot.

    Loop: every unassigned wren/heron/crane pair joins an already taken slot of its
    package at its best positive value (free); then, while slots remain, take the unit
    of highest value: a plain pair at its best version, or a (package, version) slot
    valued by the positive values of the unassigned pairs it would take. Ties: plain
    before shared, then the newer version. When only units of no positive value remain,
    pairs first join taken slots at any value, then one slot is taken for the single
    best pair. So with slots left, no pair that an upgrade could fix stays unassigned
    (rule 4), and the slots taken never exceed `slots` (rule 3).

    Riders: a deployment that may be planned today, runs the package of a taken shared
    slot at an older version, and has no candidate pair for it, also gets the upgrade
    when the version is inside no known range; it takes no extra slot.
    """
    if slots <= 0:
        return {}
    cands = list(candidates(state, day))
    if not cands:
        return {}
    shared_pkgs = {pk for _d, pk, *_ in cands if pk[0] != "plain"}
    units = len(shared_pkgs) + sum(1 for _d, pk, *_ in cands if pk[0] == "plain")
    backlog = min(BACKLOG_CAP, -(-units // slots))
    pairs = {(did, pk): opts for did, pk, opts in _options(state, day, cands, backlog)}
    order = sorted(pairs)

    chosen = {}    # (did, pk) -> (vk, text)
    groups = {}    # (pk, vk) -> text, the shared slots taken
    by_pkg = {}    # pk -> version keys of taken shared slots
    unassigned = set(pairs)
    used = 0

    # Units. A plain pair's value never changes; a shared slot's value is the sum of the
    # positive values of its unassigned pairs (or, with none positive, the best value
    # among them), which only falls as pairs are assigned, so a lazily re-scored heap
    # yields the exact best unit at each step.
    members = {}   # (pk, vk) -> [(pair, net)]
    pkg_pairs = {} # pk -> wren/heron/crane pairs of that package, in order
    heap = []
    for idx, pair in enumerate(order):
        opts = pairs[pair]
        if pair[1][0] == "plain":
            vk, (net, text) = max(opts.items(), key=lambda kv: (kv[1][0], kv[0]))
            heap.append((-net, 0, idx, pair, vk, text))
        else:
            pkg_pairs.setdefault(pair[1], []).append(pair)
            for vk, (net, _t) in opts.items():
                members.setdefault((pair[1], vk), []).append((pair, net))
    newest_first = {}
    for pk, vk in members:
        newest_first.setdefault(pk, []).append(vk)
    for pk, vks in newest_first.items():
        vks.sort(reverse=True)
        for rank, vk in enumerate(vks):
            text = pairs[members[(pk, vk)][0][0]][vk][1]
            heap.append((None, 1, pk, rank, vk, text))

    def group_value(g):
        total, top = 0, None
        for pair, net in members[g]:
            if pair in unassigned:
                if net > 0:
                    total += net
                if top is None or net > top:
                    top = net
        if top is None:
            return None
        return total if total > 0 else top

    heap = [e if e[0] is not None else (-group_value((e[2], e[4])), 1, e[2], e[3], e[4], e[5])
            for e in heap]
    heapq.heapify(heap)

    def join_package(pk, allow_negative):
        """Unassigned pairs of pk join a taken slot of pk at their best value (no slot)."""
        taken = by_pkg.get(pk, ())
        for pair in pkg_pairs.get(pk, ()):
            if pair not in unassigned:
                continue
            best = None
            for vk in taken:
                opt = pairs[pair].get(vk)
                if opt is not None and (opt[0] > 0 or allow_negative):
                    if best is None or (opt[0], vk) > (best[0], best[1]):
                        best = (opt[0], vk, opt[1])
            if best is not None:
                chosen[pair] = (best[1], best[2])
                unassigned.discard(pair)

    negative = False
    while used < slots and unassigned:
        while heap:
            top = heap[0]
            if top[1] == 0:
                if top[3] in unassigned:
                    break
                heapq.heappop(heap)
                continue
            v = group_value((top[2], top[4]))
            if v is None:
                heapq.heappop(heap)
            elif -top[0] != v:
                heapq.heapreplace(heap, (-v, 1, top[2], top[3], top[4], top[5]))
            else:
                break
        if not heap:
            break
        best = heap[0]
        value = -best[0]
        if value <= 0 and not negative:
            # Only units of no positive value remain: pairs first join taken slots
            # at any value (rule 4), then slots go to single best pairs.
            negative = True
            before = len(unassigned)
            for pk in list(by_pkg):
                join_package(pk, True)
            if len(unassigned) < before:
                continue
        heapq.heappop(heap)
        used += 1
        if best[1] == 0:
            chosen[best[3]] = (best[4], best[5])
            unassigned.discard(best[3])
        else:
            _v, _k, pk, _r, vk, text = best
            groups[(pk, vk)] = text
            by_pkg.setdefault(pk, []).append(vk)
            if value <= 0:
                single = max((net, pair) for pair, net in members[(pk, vk)]
                             if pair in unassigned)[1]
                chosen[single] = (vk, text)
                unassigned.discard(single)
            join_package(pk, negative)

    for (pk, vk), text in sorted(groups.items()):
        if state.inside_set(pk, vk) or (pk, vk) in state.yanked:
            continue
        for did in sorted(state.deps_by_pkg.get(pk, ())):
            if (did, pk) in chosen or (did, pk) in pairs:
                continue
            dep = state.deployments[did]
            if dep.keys[pk] < vk and dep.plannable(day):
                chosen[(did, pk)] = (vk, text)
    return chosen


POLICIES = {"start": plan_start, "default": plan_default}


def make_plan(state, day, slots):
    name = os.environ.get("PLAN_POLICY") or "default"
    policy = POLICIES.get(name, plan_default)
    chosen = policy(state, day, slots)
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": text}
            for (d, pk), (_vk, text) in sorted(chosen.items())]
