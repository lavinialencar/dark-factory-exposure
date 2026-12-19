"""Domain state of the Exposure service (stage 2).

A package is (ecosystem, name). Versions are held as their text (as the request
wrote it) beside their ecosystem sort key; every comparison and every "same version"
test uses the key (stage-2 "Versions").

All state changes go through `apply(op)`, which is deterministic: replaying the
journal of ops rebuilds exactly the same state. Ops written by the stage-1 service
carry no `ecosystem`; they mean `plain` (stage-2 "Upgrades").
"""

from bisect import bisect_right

import versions

_TOP = "\U0010ffff"  # sorts after any version text


def vkey(eco, text):
    return versions.parse(eco, text)


def fix_by_for(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


class Advisory:
    __slots__ = ("advisory_id", "pk", "ranges_json", "ranges", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, advisory_id, pk, ranges, severity, likelihood, published_day):
        eco = pk[0]
        self.advisory_id = advisory_id
        self.pk = pk
        self.ranges_json = ranges
        self.ranges = [
            (None if r["introduced"] is None else vkey(eco, r["introduced"]),
             None if r["fixed"] is None else vkey(eco, r["fixed"]))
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
            "ecosystem": self.pk[0],
            "package": self.pk[1],
            "ranges": [dict(r) for r in self.ranges_json],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "keys", "last_scan_day", "freezes")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = sorted(windows)
        self.window_set = frozenset(windows)
        self.packages = {}  # pk -> version text, as the latest scan wrote it
        self.keys = {}      # pk -> version key
        self.last_scan_day = None
        self.freezes = []   # (from, until), inclusive

    def frozen(self, day):
        for frm, until in self.freezes:
            if frm <= day <= until:
                return True
        return False

    def plannable(self, day):
        """Rule 3: in its windows and not frozen on `day`."""
        return (day % 7) in self.window_set and not self.frozen(day)

    def to_json(self):
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": [{"ecosystem": pk[0], "package": pk[1], "version": self.packages[pk]}
                         for pk in sorted(self.packages)],
            "last_scan_day": self.last_scan_day,
        }


class Exposure:
    __slots__ = ("deployment_id", "advisory_id", "pk", "version", "opened_day", "fix_by")

    def __init__(self, deployment_id, advisory_id, pk, version, opened_day, fix_by):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.pk = pk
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
        self.releases = {}        # pk -> sorted list of (version key, release text)
        self.release_text = {}    # pk -> {version key: release text}
        self.yanked = set()       # (pk, version key)
        self.advisories = {}      # advisory_id -> Advisory
        self.adv_by_pkg = {}      # pk -> list of advisory ids
        self.deps_by_pkg = {}     # pk -> set of deployment ids running it
        self.open = {}            # deployment_id -> {advisory_id: Exposure}
        self.plans = {}           # day -> plan json
        self.idem = {}            # (caller id, key) -> stored response record
        self._inside = {}         # pk -> {version key: frozenset(advisory ids containing it)}

    # ------------------------------------------------------------ helpers

    def inside_set(self, pk, vk):
        cache = self._inside.get(pk)
        if cache is None:
            cache = self._inside[pk] = {}
        s = cache.get(vk)
        if s is None:
            s = frozenset(a for a in self.adv_by_pkg.get(pk, ())
                          if self.advisories[a].contains(vk))
            cache[vk] = s
        return s

    def released(self, pk, vk):
        """The release text of the same version, or None."""
        return self.release_text.get(pk, {}).get(vk)

    def newer_releases(self, pk, vk):
        """Released, not yanked versions of pk strictly newer than vk, oldest first."""
        rel = self.releases.get(pk)
        if not rel:
            return []
        i = bisect_right(rel, (vk, _TOP))
        if not self.yanked:
            return rel[i:]
        return [r for r in rel[i:] if (pk, r[0]) not in self.yanked]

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
            "ecosystem": exp.pk[0],
            "package": exp.pk[1],
            "version": exp.version,
            "opened_day": exp.opened_day,
            "fix_by": exp.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.high > exp.fix_by,
        }

    def _sync(self, dep, pk, day):
        """Bring dep's exposures on package pk in line with rule 2 as of `day`."""
        opened = self.open[dep.deployment_id]
        text = dep.packages.get(pk)
        inside = self.inside_set(pk, dep.keys[pk]) if text is not None else frozenset()
        for aid in self.adv_by_pkg.get(pk, ()):
            cur = opened.get(aid)
            if aid in inside:
                if cur is None:
                    adv = self.advisories[aid]
                    opened[aid] = Exposure(dep.deployment_id, aid, pk, text, day,
                                           fix_by_for(day, adv.severity))
                else:
                    cur.version = text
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
            self.teams[t["team_id"]] = []
            self._give("team:" + t["team_id"], t["token"])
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
        pk = (op.get("ecosystem", "plain"), op["package"])
        text = op["version"]
        vk = vkey(pk[0], text)
        rel = self.releases.setdefault(pk, [])
        item = (vk, text)
        rel.insert(bisect_right(rel, item), item)
        self.release_text.setdefault(pk, {})[vk] = text

    def _op_yank(self, op):
        pk = (op["ecosystem"], op["package"])
        self.yanked.add((pk, vkey(pk[0], op["version"])))

    def _op_advisory(self, op):
        pk = (op.get("ecosystem", "plain"), op["package"])
        adv = Advisory(op["advisory_id"], pk, op["ranges"], op["severity"],
                       op["likelihood"], op["day"])
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(pk, []).append(adv.advisory_id)
        self._inside.pop(pk, None)
        for did in sorted(self.deps_by_pkg.get(pk, ())):
            dep = self.deployments[did]
            if adv.contains(dep.keys[pk]):
                self.open[did][adv.advisory_id] = Exposure(
                    did, adv.advisory_id, pk, dep.packages[pk],
                    op["day"], fix_by_for(op["day"], adv.severity))

    def _op_exploited(self, op):
        self.advisories[op["advisory_id"]].exploited_day = op["day"]

    def _op_scan(self, op):
        dep = self.deployments[op["deployment_id"]]
        old_text, old_keys = dep.packages, dep.keys
        new_text, new_keys = {}, {}
        for p in op["packages"]:
            pk = (p.get("ecosystem", "plain"), p["package"])
            new_text[pk] = p["version"]
            new_keys[pk] = vkey(pk[0], p["version"])
        dep.packages, dep.keys = new_text, new_keys
        dep.last_scan_day = op["day"]
        for pk in set(old_text) | set(new_text):
            holders = self.deps_by_pkg.setdefault(pk, set())
            if pk in new_text:
                holders.add(dep.deployment_id)
            else:
                holders.discard(dep.deployment_id)
            if old_text.get(pk) != new_text.get(pk) or old_keys.get(pk) != new_keys.get(pk):
                self._sync(dep, pk, op["day"])

    def _op_change(self, op):
        dep = self.deployments[op["deployment_id"]]
        if "criticality" in op:
            dep.criticality = op["criticality"]
        if "windows" in op:
            dep.windows = sorted(op["windows"])
            dep.window_set = frozenset(op["windows"])

    def _op_freeze(self, op):
        self.deployments[op["deployment_id"]].freezes.append((op["from"], op["until"]))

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
