"""Domain state of the Exposure service.

All state changes go through `apply(op)`, which is deterministic: replaying the
journal of ops rebuilds exactly the same state (spec §2 durability, §13 import).
"""

from bisect import bisect_right

from validate import version_key


def fix_by_for(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


class Advisory:
    __slots__ = ("advisory_id", "package", "ranges_json", "ranges", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, advisory_id, package, ranges, severity, likelihood, published_day):
        self.advisory_id = advisory_id
        self.package = package
        self.ranges_json = ranges
        self.ranges = [
            (None if r["introduced"] is None else version_key(r["introduced"]),
             None if r["fixed"] is None else version_key(r["fixed"]))
            for r in ranges
        ]
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None

    def contains(self, vk):
        for lo, hi in self.ranges:
            if (lo is None or vk >= lo) and (hi is None or vk < hi):
                return True
        return False

    def to_json(self):
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [dict(r) for r in self.ranges_json],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "last_scan_day")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = sorted(windows)
        self.window_set = frozenset(windows)
        self.packages = {}  # package -> version string
        self.last_scan_day = None

    def in_window(self, day):
        return (day % 7) in self.window_set

    def to_json(self):
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [{"package": p, "version": self.packages[p]} for p in sorted(self.packages)],
            "last_scan_day": self.last_scan_day,
        }


class Exposure:
    __slots__ = ("deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by")

    def __init__(self, deployment_id, advisory_id, package, version, opened_day, fix_by):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.package = package
        self.version = version
        self.opened_day = opened_day
        self.fix_by = fix_by


class State:
    def __init__(self):
        self.configured = False
        self.high = 0
        self.tokens = {}          # token -> caller id ("feed", "scanner", "ops", "team:<id>")
        self.caller_token = {}    # caller id -> current token
        self.used_tokens = set()  # every token ever held since the last reset
        self.teams = {}           # team_id -> sorted list of its deployment ids
        self.deployments = {}     # deployment_id -> Deployment
        self.dep_order = []       # all deployment ids, sorted
        self.releases = {}        # package -> sorted list of (version key, version string)
        self.release_set = set()  # (package, version string)
        self.advisories = {}      # advisory_id -> Advisory
        self.adv_by_pkg = {}      # package -> list of advisory ids
        self.deps_by_pkg = {}     # package -> set of deployment ids running it
        self.open = {}            # deployment_id -> {advisory_id: Exposure}
        self.plans = {}           # day -> plan json
        self.idem = {}            # (caller id, key) -> stored response record
        self._inside = {}         # package -> {version string: frozenset(advisory ids containing it)}

    # ------------------------------------------------------------ helpers

    def inside_set(self, package, vstr):
        cache = self._inside.get(package)
        if cache is None:
            cache = self._inside[package] = {}
        s = cache.get(vstr)
        if s is None:
            vk = version_key(vstr)
            s = frozenset(a for a in self.adv_by_pkg.get(package, ())
                          if self.advisories[a].contains(vk))
            cache[vstr] = s
        return s

    def newer_releases(self, package, vstr):
        """Released versions of `package` strictly newer than vstr, oldest first."""
        rel = self.releases.get(package)
        if not rel:
            return []
        i = bisect_right(rel, (version_key(vstr), "￿"))
        return rel[i:]

    def weight(self, exp, day):
        adv = self.advisories[exp.advisory_id]
        w = self.deployments[exp.deployment_id].criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            w *= 10
        if day > exp.fix_by:
            w *= 5
        return w

    def exposure_json(self, exp):
        adv = self.advisories[exp.advisory_id]
        return {
            "deployment_id": exp.deployment_id,
            "advisory_id": exp.advisory_id,
            "package": exp.package,
            "version": exp.version,
            "opened_day": exp.opened_day,
            "fix_by": exp.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.high > exp.fix_by,
        }

    def _sync(self, dep, package, day):
        """Bring dep's exposures on `package` in line with rule 2 as of `day`."""
        opened = self.open[dep.deployment_id]
        vstr = dep.packages.get(package)
        inside = self.inside_set(package, vstr) if vstr is not None else frozenset()
        for aid in self.adv_by_pkg.get(package, ()):
            cur = opened.get(aid)
            if aid in inside:
                if cur is None:
                    adv = self.advisories[aid]
                    opened[aid] = Exposure(dep.deployment_id, aid, package, vstr, day,
                                           fix_by_for(day, adv.severity))
                else:
                    cur.version = vstr
            elif cur is not None:
                del opened[aid]

    # ------------------------------------------------------------ ops

    def apply(self, op):
        kind = op["op"]
        getattr(self, "_op_" + kind)(op)
        if "day" in op and op["day"] > self.high:
            self.high = op["day"]

    def _op_reset(self, op):
        self.__init__()
        self.configured = True
        for t in op["teams"]:
            caller = "team:" + t["team_id"]
            self.teams[t["team_id"]] = []
            self._give(caller, t["token"])
        self._give("feed", op["feed_token"])
        self._give("scanner", op["scanner_token"])
        self._give("ops", op["ops_token"])
        for d in op["deployments"]:
            dep = Deployment(d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
            self.deployments[dep.deployment_id] = dep
            self.open[dep.deployment_id] = {}
            self.teams[d["team_id"]].append(dep.deployment_id)
        for lst in self.teams.values():
            lst.sort()
        self.dep_order = sorted(self.deployments)

    def _give(self, caller, token):
        old = self.caller_token.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.caller_token[caller] = token
        self.used_tokens.add(token)

    def _op_token(self, op):
        self._give(op["caller"], op["token"])

    def _op_release(self, op):
        pkg, v = op["package"], op["version"]
        rel = self.releases.setdefault(pkg, [])
        item = (version_key(v), v)
        rel.insert(bisect_right(rel, item), item)
        self.release_set.add((pkg, v))

    def _op_advisory(self, op):
        adv = Advisory(op["advisory_id"], op["package"], op["ranges"], op["severity"],
                       op["likelihood"], op["day"])
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(adv.package, []).append(adv.advisory_id)
        self._inside.pop(adv.package, None)
        for did in sorted(self.deps_by_pkg.get(adv.package, ())):
            dep = self.deployments[did]
            if adv.contains(version_key(dep.packages[adv.package])):
                self.open[did][adv.advisory_id] = Exposure(
                    did, adv.advisory_id, adv.package, dep.packages[adv.package],
                    op["day"], fix_by_for(op["day"], adv.severity))

    def _op_exploited(self, op):
        self.advisories[op["advisory_id"]].exploited_day = op["day"]

    def _op_scan(self, op):
        dep = self.deployments[op["deployment_id"]]
        old = dep.packages
        new = {p["package"]: p["version"] for p in op["packages"]}
        dep.packages = new
        dep.last_scan_day = op["day"]
        for pkg in set(old) | set(new):
            holders = self.deps_by_pkg.setdefault(pkg, set())
            if pkg in new:
                holders.add(dep.deployment_id)
            else:
                holders.discard(dep.deployment_id)
            if old.get(pkg) != new.get(pkg):
                self._sync(dep, pkg, op["day"])

    def _op_change(self, op):
        dep = self.deployments[op["deployment_id"]]
        if "criticality" in op:
            dep.criticality = op["criticality"]
        if "windows" in op:
            dep.windows = sorted(op["windows"])
            dep.window_set = frozenset(op["windows"])

    def _op_plan(self, op):
        self.plans[op["day"]] = op["plan"]

    # ------------------------------------------------------------ queries

    def summary(self):
        d = self.high
        n = overdue = exploited = risk = 0
        for opened in self.open.values():
            for exp in opened.values():
                n += 1
                adv = self.advisories[exp.advisory_id]
                if d > exp.fix_by:
                    overdue += 1
                if adv.exploited_day is not None:
                    exploited += 1
                risk += self.weight(exp, d)
        return {"day": d, "open_exposures": n, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
