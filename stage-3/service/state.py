"""Domain state of the Exposure service (stage 3).

Stage 3 adds requirements between packages (`requires` on releases), `via` on every
exposure, and the history needed to read the fleet as it stood at the end of any day
(`as_of`): exposures keep the days they opened and closed and every (version, via) they
had; deployments keep every (criticality, windows) and every scan. Requests are accepted
in non-decreasing `day` order, so the end of day d is a prefix of the journal.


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
                 "packages", "keys", "last_scan_day", "freezes", "via", "attr_hist",
                 "scan_hist", "exposures")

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
        self.via = {}       # pk -> tuple of top-level package names reaching it
        self.attr_hist = [(-1, criticality, tuple(self.windows))]  # (day, crit, windows)
        self.scan_hist = []  # (day, packages json)
        self.exposures = []  # every exposure this deployment ever had, in opening order

    def attrs_at(self, day):
        """(criticality, windows) at the end of `day`."""
        i = bisect_right(self.attr_hist, (day, 99, ())) - 1
        return self.attr_hist[i][1], self.attr_hist[i][2]

    def json_at(self, day):
        crit, windows = self.attrs_at(day)
        i = bisect_right([h[0] for h in self.scan_hist], day) - 1
        packages, last = (self.scan_hist[i][1], self.scan_hist[i][0]) if i >= 0 else ([], None)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": crit, "windows": list(windows),
                "packages": [dict(p) for p in packages], "last_scan_day": last}

    def frozen(self, day):
        for frm, until in self.freezes:
            if frm <= day <= until:
                return True
        return False

    def plannable(self, day):
        """Rule 3: in its windows and not frozen on `day`."""
        return (day % 7) in self.window_set and not self.frozen(day)

    def packages_json(self):
        return [{"ecosystem": pk[0], "package": pk[1], "version": self.packages[pk]}
                for pk in sorted(self.packages)]

    def to_json(self):
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": self.packages_json(),
            "last_scan_day": self.last_scan_day,
        }


class Exposure:
    __slots__ = ("deployment_id", "advisory_id", "pk", "version", "via", "opened_day",
                 "fix_by", "closed_day", "hist")

    def __init__(self, deployment_id, advisory_id, pk, version, via, opened_day, fix_by):
        self.deployment_id = deployment_id
        self.advisory_id = advisory_id
        self.pk = pk
        self.version = version
        self.via = via
        self.opened_day = opened_day
        self.fix_by = fix_by
        self.closed_day = None               # the day it stopped holding
        self.hist = [(opened_day, version, via)]

    def set_shown(self, day, version, via):
        if version == self.version and via == self.via:
            return
        self.version, self.via = version, via
        if self.hist[-1][0] == day:
            self.hist[-1] = (day, version, via)
        else:
            self.hist.append((day, version, via))

    def open_at(self, day):
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)

    def shown_at(self, day):
        """(version, via) at the end of `day`."""
        h = self.hist
        i = len(h) - 1
        while h[i][0] > day:
            i -= 1
        return h[i][1], h[i][2]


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
        self.requires = {}        # pk -> {version key: [(required pk, low key, high key)]}
        self.floor = 0            # lowest day `as_of` may name (after an older-stage import)
        self.past_summaries = {}  # day < high -> summary as of that day (never changes)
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
            "via": list(exp.via),
            "opened_day": exp.opened_day,
            "fix_by": exp.fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.high > exp.fix_by,
        }

    def exposure_json_at(self, exp, day):
        adv = self.advisories[exp.advisory_id]
        version, via = exp.shown_at(day)
        return {
            "deployment_id": exp.deployment_id,
            "advisory_id": exp.advisory_id,
            "ecosystem": exp.pk[0],
            "package": exp.pk[1],
            "version": version,
            "via": list(via),
            "opened_day": exp.opened_day,
            "fix_by": exp.fix_by,
            "exploited": adv.exploited_day is not None and adv.exploited_day <= day,
            "overdue": day > exp.fix_by,
        }

    def requires_of(self, pk, vk):
        """What the release of pk that vk is the same version as requires."""
        return self.requires.get(pk, {}).get(vk, ())

    def compute_via(self, dep):
        """Top-level packages reaching each package dep runs (stage-3 "Top-level packages")."""
        edges = {}
        required = set()
        for pk, vk in dep.keys.items():
            out = [d for d, _lo, _hi in self.requires_of(pk, vk) if d in dep.keys]
            edges[pk] = out
            required.update(out)
        via = {pk: set() for pk in dep.keys}
        for top in sorted(set(dep.keys) - required):
            seen, stack = set(), [top]
            while stack:
                pk = stack.pop()
                if pk in seen:
                    continue
                seen.add(pk)
                via[pk].add(top[1])
                stack.extend(edges[pk])
        return {pk: tuple(sorted(names)) for pk, names in via.items()}

    def _sync(self, dep, pk, day):
        """Bring dep's exposures on package pk in line with rule 2 as of `day`."""
        opened = self.open[dep.deployment_id]
        text = dep.packages.get(pk)
        inside = self.inside_set(pk, dep.keys[pk]) if text is not None else frozenset()
        for aid in self.adv_by_pkg.get(pk, ()):
            cur = opened.get(aid)
            if aid in inside:
                if cur is None:
                    self._open(dep, aid, pk, day)
                else:
                    cur.set_shown(day, text, dep.via.get(pk, ()))
            elif cur is not None:
                cur.closed_day = day
                del opened[aid]

    def _open(self, dep, aid, pk, day):
        adv = self.advisories[aid]
        exp = Exposure(dep.deployment_id, aid, pk, dep.packages[pk], dep.via.get(pk, ()),
                       day, fix_by_for(day, adv.severity))
        self.open[dep.deployment_id][aid] = exp
        dep.exposures.append(exp)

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
        reqs = []
        for r in op.get("requires", ()):
            rng = r["range"]
            reqs.append(((pk[0], r["package"]),
                         None if rng["introduced"] is None else vkey(pk[0], rng["introduced"]),
                         None if rng["fixed"] is None else vkey(pk[0], rng["fixed"])))
        self.requires.setdefault(pk, {})[vk] = reqs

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
                self._open(dep, adv.advisory_id, pk, op["day"])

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
        dep.via = self.compute_via(dep)
        dep.scan_hist.append((op["day"], dep.packages_json()))
        for exp in self.open[dep.deployment_id].values():
            if exp.pk in new_text:
                exp.set_shown(op["day"], new_text[exp.pk], dep.via[exp.pk])
        for pk in sorted(set(old_text) | set(new_text)):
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
        entry = (op["day"], dep.criticality, tuple(dep.windows))
        if dep.attr_hist[-1][0] == op["day"]:
            dep.attr_hist[-1] = entry
        else:
            dep.attr_hist.append(entry)

    def _op_freeze(self, op):
        self.deployments[op["deployment_id"]].freezes.append((op["from"], op["until"]))

    def _op_plan(self, op):
        self.plans[op["day"]] = op["plan"]

    def _op_floor(self, op):
        self.floor = max(self.floor, op["value"])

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

    def summary_at(self, d):
        """The summary as of the end of day d (stage-3 "Reading the past")."""
        n = overdue = exploited = risk = 0
        for did in self.dep_order:
            dep = self.deployments[did]
            crit = dep.attrs_at(d)[0]
            for exp in dep.exposures:
                if not exp.open_at(d):
                    continue
                n += 1
                adv = self.advisories[exp.advisory_id]
                w = crit * adv.severity
                if adv.exploited_day is not None and adv.exploited_day <= d:
                    exploited += 1
                    w *= 10
                if d > exp.fix_by:
                    overdue += 1
                    w *= 5
                risk += w
        return {"day": d, "open_exposures": n, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
