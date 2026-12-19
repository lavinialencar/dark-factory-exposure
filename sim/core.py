"""Exposure world model and quarter loss, written from spec/stage-1.md only.

Spec lines this implements:
  §1.2  exposed exactly while running the advisory's package at a version inside a range
  §3    version order (numeric per component), range membership, d in windows iff d % 7 in windows
  §8    a scan replaces everything a deployment runs; a change applies from its day on
  §9    exposure opens when §1.2 starts to hold, closes when it stops; reopening is a new
        exposure; fix_by = opened_day + 7/30/90/180 by severity
  §10   an upgrade closes an exposure when no range of the advisory contains its version;
        the team carries out the plan on the plan's day and the scanner reports it
  §11   weight(d) = criticality(d) * severity * (10 if exploited_day <= d else 1)
                                             * (5 if d > fix_by else 1)
        loss = sum over the quarter's days of the weights of the exposures that hold once
        that day's plan has been carried out
All arithmetic is integer.
"""


def parse_version(s):
    a, b, c = s.split(".")
    return (int(a), int(b), int(c))


def fmt_version(v):
    return "%d.%d.%d" % v


def in_range(v, r):
    lo, hi = r
    return (lo is None or v >= lo) and (hi is None or v < hi)


def in_ranges(v, ranges):
    for r in ranges:
        if in_range(v, r):
            return True
    return False


def fix_offset(sev):
    if sev >= 90:
        return 7
    if sev >= 70:
        return 30
    if sev >= 40:
        return 90
    return 180


def in_windows(day, windows):
    return (day % 7) in windows


class Advisory:
    __slots__ = ("id", "pkg", "ranges", "sev", "lik", "pub", "expl")

    def __init__(self, id, pkg, ranges, sev, lik, pub):
        self.id, self.pkg, self.ranges, self.sev, self.lik, self.pub = id, pkg, ranges, sev, lik, pub
        self.expl = None


class World:
    def __init__(self, deployments):
        # deployments: list of (dep_id, team_id, crit, windows)
        self.crit = {}
        self.windows = {}
        self.team = {}
        for d, t, c, w in deployments:
            self.crit[d] = c
            self.windows[d] = frozenset(w)
            self.team[d] = t
        self.runs = {d: {} for d in self.crit}
        self.released = {}  # pkg -> sorted list of version tuples
        self.advs = {}
        self.advs_by_pkg = {}
        self.deps_by_pkg = {}
        self.open = {}  # (dep, adv_id) -> [opened_day, fix_by]
        self.opened_count = 0
        self.day = 0

    # ---- feed -------------------------------------------------------------
    def release(self, pkg, ver):
        lst = self.released.setdefault(pkg, [])
        if ver in lst:
            raise ValueError("already_released")
        lst.append(ver)
        lst.sort()

    def publish(self, adv, day):
        self.advs[adv.id] = adv
        self.advs_by_pkg.setdefault(adv.pkg, []).append(adv)
        for dep in list(self.deps_by_pkg.get(adv.pkg, ())):
            self._refresh_pair(dep, adv, day)

    def exploit(self, adv_id, day):
        a = self.advs[adv_id]
        if a.expl is None:
            a.expl = day

    # ---- ops / scanner ----------------------------------------------------
    def change(self, dep, crit, windows):
        if crit is not None:
            self.crit[dep] = crit
        if windows is not None:
            self.windows[dep] = frozenset(windows)

    def scan(self, dep, packages, day):
        """packages: dict pkg -> version tuple; replaces everything (§8)."""
        old = self.runs[dep]
        for pkg, v in packages.items():
            if v not in self.released.get(pkg, ()):
                raise ValueError("unknown_release %s %s" % (pkg, v))
        touched = set(old) | set(packages)
        self.runs[dep] = dict(packages)
        for pkg in touched:
            s = self.deps_by_pkg.setdefault(pkg, set())
            if pkg in packages:
                s.add(dep)
            else:
                s.discard(dep)
            for adv in self.advs_by_pkg.get(pkg, ()):
                self._refresh_pair(dep, adv, day)

    def set_version(self, dep, pkg, ver, day):
        p = dict(self.runs[dep])
        p[pkg] = ver
        self.scan(dep, p, day)

    def _refresh_pair(self, dep, adv, day):
        v = self.runs[dep].get(adv.pkg)
        holds = v is not None and in_ranges(v, adv.ranges)
        key = (dep, adv.id)
        if holds and key not in self.open:
            self.open[key] = (day, day + fix_offset(adv.sev))
            self.opened_count += 1
        elif not holds and key in self.open:
            del self.open[key]

    # ---- risk -------------------------------------------------------------
    def weight(self, key, d):
        dep, aid = key
        a = self.advs[aid]
        opened, fix_by = self.open[key]
        w = self.crit[dep] * a.sev
        if a.expl is not None and a.expl <= d:
            w *= 10
        if d > fix_by:
            w *= 5
        return w

    def day_loss(self, d):
        return sum(self.weight(k, d) for k in self.open)

    # ---- helpers for policies ---------------------------------------------
    def newer_released(self, pkg, cur):
        return [v for v in self.released.get(pkg, ()) if v > cur]

    def closable(self, dep, adv):
        cur = self.runs[dep].get(adv.pkg)
        for v in self.released.get(adv.pkg, ()):
            if v > cur and not in_ranges(v, adv.ranges):
                return True
        return False


def validate_plan(world, day, slots, upgrades):
    """Rules 3 and 4 of §1 (ledger L3-L6). Returns list of violations."""
    errs = []
    seen = set()
    if len(upgrades) > slots:
        errs.append("more than slots: %d > %d" % (len(upgrades), slots))
    for dep, pkg, ver in upgrades:
        if (dep, pkg) in seen:
            errs.append("two upgrades for %s/%s" % (dep, pkg))
        seen.add((dep, pkg))
        if not in_windows(day, world.windows[dep]):
            errs.append("%s not in window on %d" % (dep, day))
        cur = world.runs[dep].get(pkg)
        if cur is None:
            errs.append("%s does not run %s" % (dep, pkg))
            continue
        if ver not in world.released.get(pkg, ()):
            errs.append("%s %s not released" % (pkg, ver))
        if not ver > cur:
            errs.append("%s/%s %s not newer than %s" % (dep, pkg, ver, cur))
    if len(upgrades) < slots:
        for (dep, aid) in world.open:
            if not in_windows(day, world.windows[dep]):
                continue
            adv = world.advs[aid]
            if (dep, adv.pkg) in seen:
                continue
            if world.closable(dep, adv):
                errs.append("rule 4: %d < %d slots but %s/%s closable" % (len(upgrades), slots, dep, aid))
                break
    return errs
