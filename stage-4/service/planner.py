"""Patch-plan policies (stage-1 §1 rules 3-4, §10, §14; stage-2 "Plans", yanks, freezes;
stage-3 "Plans": requirements and sets of upgrades).

Every policy builds a plan through `Plan`, which only ever admits upgrades that obey:
  - rule 3: deployments whose windows include the day and that are not frozen on it,
    packages they run, released, not yanked versions strictly newer than the one they
    run, at most one upgrade per (deployment, package), at most `slots` slots (upgrades of
    one wren/heron/crane package to one version share a slot; each plain upgrade takes
    its own), and, once a deployment's upgrades are carried out together, every
    requirement of an upgraded package holds and every requirement on one holds;
  - rule 4: `Plan.complete()` adds, while slots remain, any set of one deployment's
    upgrades that rule 3 allows together and that closes an open exposure, found by an
    exhaustive search (a broken requirement is mended by moving the required package
    into its range or the requiring package to another newer release).
"""

import heapq
import os
import time
from collections import deque

from state import fix_by_for


def inside(vk, lo, hi):
    return (lo is None or vk >= lo) and (hi is None or vk < hi)


def slot_of(did, pk, vk):
    """The slot an upgrade takes (stage-2 "Plans")."""
    if pk[0] == "plain":
        return ("plain", did, pk)
    return ("shared", pk, vk)


# Bounds on the searches, so a plan stays well inside a second at full volume.
# Rule 4's search and the starting policy's fewest-upgrades search are exhaustive: they stop
# only when the plan has run PLAN_SECONDS (checked every CHECK_EVERY nodes), so a long but
# valid set is still found while the plan stays well inside a second.
PLAN_SECONDS = 0.6
CHECK_EVERY = 256
COMPLETE_NODES = 10 ** 7   # a backstop only; the time budget binds first
QUEUE_CAP = 200000         # most nodes waiting in a breadth-first search
MEND_NODES = 500           # per (deployment, package), shared breadth-first search for small valid sets
MEND_SIZE = 4              # most upgrades in a set the default policy values
MEND_NEWEST = 1            # the default policy's set search tries newer versions first (0: oldest)
MEND_TOTAL = 30000         # set-search nodes per plan in the default policy, over all pairs
MEND_TRIES = 6             # set searches per (deployment, package) in the default policy


class Plan:
    """A plan under construction for one day."""

    def __init__(self, state, day, slots):
        self.state, self.day, self.slots = state, day, slots
        self.deadline = time.monotonic() + PLAN_SECONDS
        self.used = set()      # slot keys taken
        self.moved = {}        # did -> {pk: (vk, text)}
        self._rev = {}         # did -> {pk: [packages run that require pk]}
        self._plannable = {}
        # did -> how many times upgrades were added to it. A search's outcome depends only
        # on did's upgrades and on the slots taken. Taking slots never lets a set that did
        # not fit fit later (the slots it would hold together with those taken only grow),
        # so a failure that no search bound caused stays a failure until did's count changes.
        self.ver = {}
        self.cut = False       # whether the last search stopped at a node or size bound

    # ---------------------------------------------------------------- rule 3

    def plannable(self, did):
        p = self._plannable.get(did)
        if p is None:
            p = self._plannable[did] = self.state.deployments[did].plannable(self.day)
        return p

    def rev(self, did):
        r = self._rev.get(did)
        if r is None:
            dep = self.state.deployments[did]
            r = {}
            for pk, vk in dep.keys.items():
                for dpk, _lo, _hi in self.state.requires_of(pk, vk):
                    r.setdefault(dpk, []).append(pk)
            self._rev[did] = r
        return r

    def newer(self, did, pk):
        """Versions rule 3 lets pk move to on did, oldest first (ignoring requirements)."""
        dep = self.state.deployments[did]
        cur = dep.keys.get(pk)
        if cur is None or pk in self.moved.get(did, ()):
            return []
        return self.state.newer_releases(pk, cur)

    def broken(self, did, chosen):
        """The first requirement on or of a moved package that does not hold once did's
        plan upgrades and `chosen` ({pk: vk}) are carried out, as (holder, required pk,
        low, high), or None."""
        state = self.state
        dep = state.deployments[did]
        moved = {pk: v[0] for pk, v in self.moved.get(did, {}).items()}
        moved.update(chosen)
        keys = dep.keys
        for holder, vk in moved.items():
            for dpk, lo, hi in state.requires_of(holder, vk):
                v = moved.get(dpk, keys.get(dpk))
                if v is None or not inside(v, lo, hi):
                    return holder, dpk, lo, hi
        rev = self.rev(did)
        for dpk, vk in moved.items():
            for holder in rev.get(dpk, ()):
                if holder in moved:
                    continue
                for d2, lo, hi in state.requires_of(holder, keys[holder]):
                    if d2 == dpk and not inside(vk, lo, hi):
                        return holder, dpk, lo, hi
        return None

    def new_slots(self, did, chosen):
        return {slot_of(did, pk, vk) for pk, vk in chosen.items()} - self.used

    def fits(self, did, chosen):
        return len(self.used) + len(self.new_slots(did, chosen)) <= self.slots

    def allowed(self, did, chosen):
        """Rule 3 for adding `chosen` ({pk: vk}, each from `newer`) to did's upgrades."""
        return self.plannable(did) and self.fits(did, chosen) and self.broken(did, chosen) is None

    def add(self, did, ups):
        """Add {pk: (vk, text)}; the caller has checked `allowed`."""
        mine = self.moved.setdefault(did, {})
        self.ver[did] = self.ver.get(did, 0) + 1
        for pk, (vk, text) in ups.items():
            mine[pk] = (vk, text)
            self.used.add(slot_of(did, pk, vk))

    def text(self, pk, vk):
        return self.state.release_text[pk][vk]

    # ---------------------------------------------------------------- searches

    def _options_for(self, did, chosen, problem, newest_first=False):
        holder, dpk, lo, hi = problem
        opts = []
        if dpk not in chosen:
            o = [(dpk, vk) for vk, _t in self.newer(did, dpk) if inside(vk, lo, hi)]
            opts += o[::-1] if newest_first else o
        if holder not in chosen:
            o = [(holder, vk) for vk, _t in self.newer(did, holder)]
            opts += o[::-1] if newest_first else o
        return opts

    def closing_set(self, did, pk, targets):
        """Rule 4's search: a set of did's upgrades moving pk to one of `targets` (version
        keys) that rule 3 allows to join the plan, or None. Exhaustive (depth first)."""
        self.cut = False
        if not self.plannable(did):
            return None
        seen = set()
        budget = [COMPLETE_NODES]

        def search(chosen):
            key = frozenset(chosen.items())
            if key in seen:
                return None
            if budget[0] <= 0 or (budget[0] % CHECK_EVERY == 0 and
                                  time.monotonic() > self.deadline):
                self.cut = True
                budget[0] = 0
                return None
            seen.add(key)
            budget[0] -= 1
            if not self.fits(did, chosen):
                return None
            problem = self.broken(did, chosen)
            if problem is None:
                return chosen
            for p, vk in self._options_for(did, chosen, problem):
                found = search({**chosen, p: vk})
                if found:
                    return found
            return None

        for vk in targets:
            found = search({pk: vk})
            if found:
                return found
        return None

    def fewest_set(self, did, pk, targets, max_size=None, nodes=None):
        """A set with the fewest upgrades moving pk to one of `targets` that rule 3 allows
        to join the plan, or None (breadth first; ties: earlier target, then search order)."""
        self.cut = False
        if not self.plannable(did):
            return None
        queue = deque(({pk: vk},) for vk in targets)
        seen = set()
        timed = nodes is None
        budget = COMPLETE_NODES if timed else nodes
        while queue:
            if budget <= 0 or (timed and budget % CHECK_EVERY == 0 and
                               time.monotonic() > self.deadline):
                self.cut = True
                break
            (chosen,) = queue.popleft()
            key = frozenset(chosen.items())
            if key in seen:
                continue
            seen.add(key)
            budget -= 1
            if not self.fits(did, chosen):
                continue
            problem = self.broken(did, chosen)
            if problem is None:
                return chosen
            if max_size is not None and len(chosen) >= max_size:
                self.cut = True
                continue
            # Nodes past the budget could never be visited: do not queue them.
            room = min(budget, QUEUE_CAP) - len(queue)
            for p, vk in self._options_for(did, chosen, problem):
                if room <= 0:
                    self.cut = True
                    break
                queue.append(({**chosen, p: vk},))
                room -= 1
        return None

    def fewest_sets(self, did, pk, roots, max_size, nodes, want):
        """For each version key in `roots`, a fewest-upgrades set moving pk to it that rule 3
        allows, found by one shared breadth-first search with `nodes` nodes in all; stops
        once `want` roots have a set. Returns {vk: set}."""
        out = {}
        if not self.plannable(did):
            return out
        queue = deque((vk, {pk: vk}) for vk in roots)
        seen = set()
        budget = nodes
        while queue and budget > 0 and len(out) < want:
            root, chosen = queue.popleft()
            if root in out:
                continue
            key = frozenset(chosen.items())
            if key in seen:
                continue
            seen.add(key)
            budget -= 1
            if not self.fits(did, chosen):
                continue
            problem = self.broken(did, chosen)
            if problem is None:
                out[root] = chosen
                continue
            if len(chosen) >= max_size:
                continue
            room = budget - len(queue)
            for p, vk in self._options_for(did, chosen, problem, MEND_NEWEST):
                if room <= 0:
                    break
                queue.append((root, {**chosen, p: vk}))
                room -= 1
        self.spent = nodes - budget
        return out

    def complete(self, order=None):
        """Rule 4: while slots remain, add any closing set; `order` lists (did, aid)."""
        state = self.state
        if order is None:
            order = sorted_exposures(state, self.day, self)
        failed = {}    # (did, aid) -> did's count when a search failed for good
        progress = True
        while progress and len(self.used) < self.slots:
            progress = False
            for did, aid in order:
                if len(self.used) >= self.slots:
                    break
                exp = state.open[did].get(aid)
                if exp is None or exp.pk in self.moved.get(did, ()):
                    continue
                if failed.get((did, aid)) == self.ver.get(did, 0):
                    continue
                targets = [vk for vk, _t in self.newer(did, exp.pk)
                           if aid not in state.inside_set(exp.pk, vk)]
                if not targets:
                    continue
                found = self.closing_set(did, exp.pk, targets)
                if found:
                    self.add(did, {p: (vk, self.text(p, vk)) for p, vk in found.items()})
                    progress = True
                elif not self.cut:
                    failed[(did, aid)] = self.ver.get(did, 0)

    def result(self):
        return {(did, pk): v for did, ups in self.moved.items() for pk, v in ups.items()}


def sorted_exposures(state, day, plan):
    """Open exposures on plannable deployments, by weight on the day (highest first),
    then deployment_id, then advisory_id (§14). An exposure accepted on the day is left off:
    rule 4 does not count it and the starting policy passes it over (stage 4)."""
    items = []
    for did in state.dep_order:
        opened = state.open[did]
        if not opened or not plan.plannable(did):
            continue
        for aid, exp in opened.items():
            if state.accepts and state.accepted_until(did, aid, day) is not None:
                continue
            items.append((-state.weight(exp, day), did, aid))
    items.sort()
    return [(did, aid) for _w, did, aid in items]


# ---------------------------------------------------------------- starting policy

def plan_start(state, day, slots):
    """Stage-3 starting policy (§14 as the stage-3 spec changes it).

    Walk the open exposures by weight. For one whose (deployment, package) has no upgrade
    yet, add an upgrade to the oldest version that closes it and that rule 3 allows; pass
    over it when there is none. When a walk adds an upgrade, walk again. When a walk adds
    nothing, take the first exposure on the list that a set of its deployment's upgrades
    allowed by rule 3 together would close, add such a set with the fewest upgrades, and
    walk again. Stop when there is none.
    """
    plan = Plan(state, day, slots)
    order = sorted_exposures(state, day, plan)

    closer_cache = {}

    def closers(did, aid):
        """Versions newer than the one run that close the exposure, oldest first. Only asked
        while the exposure's package has no upgrade, so the answer holds for the plan."""
        c = closer_cache.get((did, aid))
        if c is None:
            exp = state.open[did][aid]
            c = closer_cache[(did, aid)] = [vk for vk, _t in plan.newer(did, exp.pk)
                                            if aid not in state.inside_set(exp.pk, vk)]
        return c

    # Checks known to fail while their deployment's upgrades stay as they were. A walk that
    # adds no upgrade for an exposure adds none for it later while its deployment's
    # upgrades are unchanged: taking slots only narrows what fits, and a full plan's slots
    # stay as they are. Set searches that no search bound cut short likewise.
    dead = {}      # (did, aid) -> did's count
    failed = {}    # (did, aid) -> did's count
    while True:
        added = True
        while added:
            added = False
            moved, ver_of, used = plan.moved, plan.ver, plan.used
            for did, aid in order:
                ver = ver_of.get(did, 0)
                if dead.get((did, aid)) == ver:
                    continue
                exp = state.open[did][aid]
                pk = exp.pk
                if pk in moved.get(did, ()):
                    continue
                full = len(used) >= slots
                for vk in closers(did, aid):
                    if full and slot_of(did, pk, vk) not in used:
                        continue
                    if plan.broken(did, {pk: vk}) is None:
                        plan.add(did, {pk: (vk, plan.text(pk, vk))})
                        added = True
                        break
                else:
                    dead[(did, aid)] = ver
        found = None
        for did, aid in order:
            exp = state.open[did][aid]
            if exp.pk in plan.moved.get(did, ()):
                continue
            if failed.get((did, aid)) == plan.ver.get(did, 0):
                continue
            targets = closers(did, aid)
            if not targets:
                continue
            chosen = plan.fewest_set(did, exp.pk, targets)
            if chosen:
                found = (did, chosen)
                break
            if not plan.cut:
                failed[(did, aid)] = plan.ver.get(did, 0)
        if found is None:
            break
        did, chosen = found
        plan.add(did, {p: (vk, plan.text(p, vk)) for p, vk in chosen.items()})
    return plan.result()


# ---------------------------------------------------------------- default policy

def _gap(dep, day):
    """Days from `day` until this deployment's next plannable day after `day` (1..30)."""
    for k in range(1, 31):
        if dep.plannable(day + k):
            return k
    return 30


def _cost(adv, crit, fix_by, day, horizon, accepted=None):
    """Weight an exposure accrues over [day, day + horizon) if left open (§11).

    The x10 factor counts only once the advisory is flagged exploited.
    w(t) = crit * severity * (1 + 9[exploited by t]) * (1 + 4[t > fix_by]), and 0 on a day
    the pair is accepted: every acceptance starts by the plan's day, so those are the days
    up to `accepted` (the highest `until` covering the plan's day, or None).
    """
    end = day + horizon
    start = day if accepted is None else max(day, accepted + 1)

    def from_(x):  # days t in [start, end) with t >= x
        return max(0, end - max(x, start))

    base = from_(start)
    if base == 0:
        return 0
    ex = from_(adv.exploited_day) if adv.exploited_day is not None else 0
    od = from_(fix_by + 1)
    both = from_(max(adv.exploited_day, fix_by + 1)) if adv.exploited_day is not None else 0
    return crit * adv.severity * (base + 9 * ex + 4 * od + 36 * both)


# Exposures a version would newly open count this many times their weight.
OPEN_PENALTY = 3
# Longest backlog horizon, in days.
BACKLOG_CAP = 30
# The horizon counts at most this many days until the next plannable day.
GAP_CAP = 7
# Options kept per (deployment, package): the best by value.
OPTIONS_PER_PAIR = 4


def plan_default(state, day, slots):
    """Greedy on avoided loss per slot, with shared slots and sets of upgrades.

    Options: for each (deployment, package) with an open exposure and each newer allowed
    version that closes at least one of them, the smallest set of that deployment's
    upgrades containing the move that rule 3 allows (often the move alone). A set's value
    is, for each package it moves, the weight its closed exposures would accrue over a
    horizon h minus OPEN_PENALTY times the weight of exposures it would newly open;
    h = max(min(gap to the next plannable day, GAP_CAP), backlog), where backlog is the
    number of units (plain pairs, plus distinct wren/heron/crane packages) per slot.

    Units are the slot sets of options; a unit's value is, over deployments, the best
    positive value of an option with that slot set, and its cost the slots it still needs.
    Units are taken by value per slot (lazily re-scored), each deployment taking its best
    option of the unit when rule 3 allows it together with its other upgrades; options
    whose slots are all taken join for free. Then rule 4 (`Plan.complete`), then riders:
    deployments running a taken shared slot's package at an older version, with nothing
    open on it, follow when the version is inside no known range and rule 3 allows.
    """
    plan = Plan(state, day, slots)
    if slots <= 0:
        return {}
    pairs = {}   # (did, pk) -> {aid: Exposure}
    for did in state.dep_order:
        opened = state.open[did]
        if not opened or not plan.plannable(did):
            continue
        for aid, exp in opened.items():
            pairs.setdefault((did, exp.pk), {})[aid] = exp
    pairs = {p: e for p, e in pairs.items() if plan.newer(p[0], p[1])}
    if not pairs:
        return {}
    shared = {pk for _d, pk in pairs if pk[0] != "plain"}
    units_n = len(shared) + sum(1 for _d, pk in pairs if pk[0] == "plain")
    backlog = min(BACKLOG_CAP, -(-units_n // slots))

    horizon_of = {}

    def horizon(did):
        h = horizon_of.get(did)
        if h is None:
            h = horizon_of[did] = max(min(_gap(state.deployments[did], day), GAP_CAP), backlog)
        return h

    net_cache = {}

    def net(did, pk, vk):
        key = (did, pk, vk)
        v = net_cache.get(key)
        if v is not None:
            return v
        dep = state.deployments[did]
        crit, h = dep.criticality, horizon(did)
        exps = pairs.get((did, pk), {})
        inside_v = state.inside_set(pk, vk)
        v = 0
        accepts = state.accepts
        for aid, exp in exps.items():
            if aid not in inside_v:
                acc = state.accepted_until(did, aid, day) if accepts else None
                v += _cost(state.advisories[aid], crit, exp.fix_by, day, h, acc)
        for aid in inside_v:
            if aid not in exps:
                adv = state.advisories[aid]
                acc = state.accepted_until(did, aid, day) if accepts else None
                v -= OPEN_PENALTY * _cost(adv, crit, fix_by_for(day, adv.severity), day, h, acc)
        net_cache[key] = v
        return v

    # ---- options
    run_sig, mend_cache = {}, {}
    mend_left = [MEND_TOTAL]
    options = []   # (did, primary pk, {pk: vk}, slot set, value)
    for (did, pk), exps in sorted(pairs.items()):
        # Candidate versions by the value of the move alone (best first, newer on ties);
        # sets are searched for only the best few, so the plan stays bounded.
        cands = []
        for vk, _t in plan.newer(did, pk):
            if not (set(exps) - state.inside_set(pk, vk)):
                continue
            v = net(did, pk, vk)
            if v > 0:
                cands.append((v, vk))
        cands.sort(reverse=True)
        sets = {}
        mend = []
        for _v, vk in cands:
            if len(sets) >= OPTIONS_PER_PAIR:
                break
            if plan.broken(did, {pk: vk}) is None:
                sets[vk] = {pk: vk}
            elif len(mend) < MEND_TRIES:
                mend.append(vk)
        if len(sets) < OPTIONS_PER_PAIR and mend:
            # Nothing is in the plan yet, so the search depends only on what the deployment
            # runs: deployments running the same versions share the answer.
            sig = run_sig.get(did)
            if sig is None:
                sig = run_sig[did] = frozenset(state.deployments[did].keys.items())
            nodes = min(MEND_NODES, mend_left[0])
            key = (pk, tuple(mend), OPTIONS_PER_PAIR - len(sets), nodes, sig)
            got = mend_cache.get(key)
            if got is None and nodes > 0:
                got = mend_cache[key] = plan.fewest_sets(did, pk, mend, MEND_SIZE, nodes,
                                                         OPTIONS_PER_PAIR - len(sets))
                mend_left[0] -= plan.spent
            sets.update(got or {})
        found = [(sum(net(did, p, v) for p, v in chosen.items()), vk, chosen)
                 for vk, chosen in sets.items()]
        found.sort(key=lambda t: (t[0], t[1]), reverse=True)
        for value, _vk, chosen in found[:OPTIONS_PER_PAIR]:
            slots_set = frozenset(slot_of(did, p, v) for p, v in chosen.items())
            options.append((did, pk, chosen, slots_set, value))

    by_unit = {}
    for i, o in enumerate(options):
        if o[4] > 0:
            by_unit.setdefault(o[3], []).append(i)
    units_of_slot = {}
    for unit in by_unit:
        for s in unit:
            units_of_slot.setdefault(s, set()).add(unit)

    def live(o):
        mine = plan.moved.get(o[0], {})
        return o[1] not in mine and not any(p in mine for p in o[2])

    def unit_value(unit):
        best = {}
        for i in by_unit[unit]:
            o = options[i]
            if live(o) and o[4] > best.get(o[0], 0):
                best[o[0]] = o[4]
        return sum(best.values())

    def unit_rank(unit):
        """Tie order: plain before shared, then slot keys (newer versions first)."""
        return (0 if all(s[0] == "plain" for s in unit) else 1,
                tuple(sorted((s[1], s[2]) if s[0] == "plain" else (s[1], _Neg(s[2]))
                             for s in unit)))

    def priority(unit):
        v = unit_value(unit)
        if v <= 0:
            return None
        cost = len(unit - plan.used)
        return v / cost if cost else float("inf")

    def take(unit):
        """Each deployment takes its best live option of the unit that rule 3 allows."""
        per_dep = {}
        for i in by_unit[unit]:
            per_dep.setdefault(options[i][0], []).append(i)
        for did in sorted(per_dep):
            for i in sorted(per_dep[did], key=lambda j: options[j][4], reverse=True):
                o = options[i]
                if o[4] <= 0 or not live(o):
                    continue
                if plan.allowed(did, o[2]):
                    plan.add(did, {p: (v, plan.text(p, v)) for p, v in o[2].items()})
                    break

    heap = []
    for unit in by_unit:
        p = priority(unit)
        if p is not None:
            heap.append((-p, unit_rank(unit), unit))
    heapq.heapify(heap)
    while heap and len(plan.used) < slots:
        negp, rank, unit = heapq.heappop(heap)
        p = priority(unit)
        if p is None:
            continue
        if p != -negp:
            heapq.heappush(heap, (-p, rank, unit))
            continue
        if len(plan.used) + len(unit - plan.used) > slots:
            continue
        before = set(plan.used)
        take(unit)
        # Sorted, so the order (and so the plan) is the same in every process.
        for s in sorted(plan.used - before):
            for other in sorted(units_of_slot.get(s, ()), key=unit_rank):
                q = priority(other)
                if q is not None:
                    if q == float("inf"):
                        take(other)
                    else:
                        heapq.heappush(heap, (-q, unit_rank(other), other))

    # Free riders on options whose slots are all taken.
    for unit, ids in by_unit.items():
        if unit <= plan.used:
            take(unit)

    plan.complete()

    # Riders: follow a taken shared slot when nothing is open on the package there.
    taken = sorted(s for s in plan.used if s[0] == "shared")
    for _s, pk, vk in taken:
        if state.inside_set(pk, vk) or (pk, vk) in state.yanked:
            continue
        for did in sorted(state.deps_by_pkg.get(pk, ())):
            if (did, pk) in pairs or pk in plan.moved.get(did, ()):
                continue
            dep = state.deployments[did]
            if dep.keys[pk] < vk and plan.allowed(did, {pk: vk}):
                plan.add(did, {pk: (vk, plan.text(pk, vk))})
    return plan.result()


class _Neg:
    """Reverses the order of a version key inside a tie-break tuple."""
    __slots__ = ("k",)

    def __init__(self, k):
        self.k = k

    def __lt__(self, other):
        return self.k > other.k

    def __eq__(self, other):
        return self.k == other.k

    def __gt__(self, other):
        return self.k < other.k


POLICIES = {"start": plan_start, "default": plan_default}


def make_plan(state, day, slots):
    name = os.environ.get("PLAN_POLICY") or "default"
    policy = POLICIES.get(name, plan_default)
    chosen = policy(state, day, slots)
    return [{"deployment_id": d, "ecosystem": pk[0], "package": pk[1], "version": text}
            for (d, pk), (_vk, text) in sorted(chosen.items())]
