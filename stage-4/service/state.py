"""Domain state of the Exposure service (stage 4).

Stage 4 restates rule 2 by moment: a moment is (day, accept order). What a deployment runs
at a moment is what its last scan up to that moment reported; an advisory has, at a moment,
the ranges and severity of its last amendment up to it (or those it was published with) and
covers nothing before its publication or from its withdrawal on. A scan may arrive up to 14
days late and so rewrite the days it covers; every other request still comes in day order,
so it is always the latest moment.

Every accepted op with a `day` gets the next sequence number (`seq`), its accept order.

Exposures are kept per (deployment, advisory) pair as intervals of moments, each with the
day it opened, the day it closed (or None) and every (version, via) it showed, by day.
Ops at the latest moment update them incrementally, as in stage 3. A late scan works the
intervals of the pairs whose package it changes out again from the full timelines of the
deployment's scans and the advisory's revisions (`pair_intervals`).

`known` reads (stage-4 "Reading what was known") see only the ops accepted before the cut:
the first op with a day greater than `known`. Only a late scan accepted after the cut can
change a day up to `known` (every other op after it is dated after `known`, and a late
flag after it is hidden by its seq), so such reads work out again just the deployments
that have one.

A package is (ecosystem, name). Versions are held as their text beside their ecosystem
sort key; every comparison and every "same version" test uses the key.

All state changes go through `apply(op)`, which is deterministic: replaying the journal
rebuilds exactly the same state. Ops written by the stage-1 service carry no `ecosystem`;
they mean `plain`.
"""

from bisect import bisect_left, bisect_right, insort

import versions

_TOP = "\U0010ffff"  # sorts after any version text
LATE_DAYS = 14       # how far below the highest accepted day a scan may be dated


_KEYS = {}   # (ecosystem, text) -> key; only texts of accepted ops come here


def vkey(eco, text):
    k = _KEYS.get((eco, text))
    if k is None:
        k = _KEYS[(eco, text)] = versions.parse(eco, text)
    return k


_VIA = {}    # requirements between packages run -> via of the packages on them


def _reach(edges):
    """{pk: sorted names of the top-level packages reaching it} for the packages on `edges`
    ({pk: packages run that it requires})."""
    required = {d for out in edges.values() for d in out}
    nodes = set(edges) | required
    via = {pk: set() for pk in nodes}
    for top in sorted(nodes - required):
        seen, stack = set(), [top]
        while stack:
            pk = stack.pop()
            if pk in seen:
                continue
            seen.add(pk)
            via[pk].add(top[1])
            stack.extend(edges.get(pk, ()))
    return {pk: tuple(sorted(names)) for pk, names in via.items()}


_ALONE = {}  # name -> (name,): the via of a package nothing run requires and that requires
             # nothing run, shared


def fix_by_for(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def parse_ranges(eco, ranges):
    return [(None if r["introduced"] is None else vkey(eco, r["introduced"]),
             None if r["fixed"] is None else vkey(eco, r["fixed"]))
            for r in ranges]


def _moment(event):
    return event[0], event[1]


def in_ranges(vk, ranges):
    for lo, hi in ranges:
        if (lo is None or vk >= lo) and (hi is None or vk < hi):
            return True
    return False


class Advisory:
    __slots__ = ("advisory_id", "pk", "ranges_json", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day", "flag_seq", "amended_day",
                 "withdrawn_day", "withdrawn_seq", "hist", "hist_days")

    def __init__(self, advisory_id, pk, ranges, severity, likelihood, published_day, seq):
        self.advisory_id = advisory_id
        self.pk = pk
        self.ranges_json = ranges
        self.ranges = parse_ranges(pk[0], ranges)
        self.severity = severity
        self.likelihood = likelihood
        self.published_day = published_day
        self.exploited_day = None
        self.flag_seq = None
        self.amended_day = None
        self.withdrawn_day = None
        self.withdrawn_seq = None
        self.hist = [(published_day, seq, self.ranges, severity)]  # by moment
        self.hist_days = [published_day]

    def contains(self, vk):
        """Whether the advisory covers vk now."""
        return self.withdrawn_day is None and in_ranges(vk, self.ranges)

    def severity_at(self, day):
        """The severity at the end of `day` (amendments come in day order)."""
        i = bisect_right(self.hist_days, day) - 1
        return self.hist[max(i, 0)][3]

    def ranges_at(self, day):
        """The ranges at the end of `day`, or None if it covers nothing then (not yet
        published, or withdrawn). Every revision up to a day comes before any op dated
        later, so this holds as known at any `known` from `day` on too."""
        if day < self.published_day or (self.withdrawn_day is not None and
                                         self.withdrawn_day <= day):
            return None
        return self.hist[bisect_right(self.hist_days, day) - 1][2]

    def exploited_at(self, day, cut=None):
        """Whether it counts as exploited on `day`, as known before op `cut`."""
        return (self.exploited_day is not None and self.exploited_day <= day and
                (cut is None or self.flag_seq < cut))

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
            "amended_day": self.amended_day,
            "withdrawn_day": self.withdrawn_day,
        }


class Scan:
    __slots__ = ("day", "seq", "text", "keys", "via")

    def __init__(self, day, seq, text, keys, via):
        self.day, self.seq, self.text, self.keys, self.via = day, seq, text, keys, via

    def packages_json(self):
        return [{"ecosystem": pk[0], "package": pk[1], "version": self.text[pk]}
                for pk in sorted(self.text)]


_NO_SCAN = Scan(-1, -1, {}, {}, {})


class Deployment:
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "window_set",
                 "packages", "keys", "via", "last_scan_day", "freezes", "attr_hist",
                 "scans", "scan_moments", "exposures")

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.criticality = criticality
        self.windows = sorted(windows)
        self.window_set = frozenset(windows)
        self.packages = {}  # pk -> version text, as the last scan (by moment) wrote it
        self.keys = {}      # pk -> version key
        self.via = {}       # pk -> tuple of top-level package names reaching it
        self.last_scan_day = None
        self.freezes = []   # (from, until), inclusive
        self.attr_hist = [(-1, criticality, tuple(self.windows))]  # (day, crit, windows)
        self.scans = []         # Scan, by moment
        self.scan_moments = []  # (day, seq) of each scan, by moment
        self.exposures = {}     # advisory_id -> its exposures (intervals), in opening order

    def attrs_at(self, day):
        """(criticality, windows) at the end of `day`."""
        i = bisect_right(self.attr_hist, (day, 99, ())) - 1
        return self.attr_hist[i][1], self.attr_hist[i][2]

    def scan_at(self, day, cut=None):
        """The last scan up to the end of `day` (as known before op `cut`), or None."""
        i = bisect_right(self.scan_moments, (day, float("inf"))) - 1
        while i >= 0 and cut is not None and self.scans[i].seq >= cut:
            i -= 1
        return self.scans[i] if i >= 0 else None

    def json_at(self, day):
        crit, windows = self.attrs_at(day)
        scan = self.scan_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": crit, "windows": list(windows),
                "packages": scan.packages_json() if scan else [],
                "last_scan_day": scan.day if scan else None}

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
    """One interval during which rule 2 held for a (deployment, advisory) pair."""
    __slots__ = ("deployment_id", "advisory_id", "adv", "pk", "version", "via",
                 "opened_day", "closed_day", "hist")

    def __init__(self, deployment_id, adv, version, via, opened_day):
        self.deployment_id = deployment_id
        self.advisory_id = adv.advisory_id
        self.adv = adv
        self.pk = adv.pk
        self.version = version
        self.via = via
        self.opened_day = opened_day
        self.closed_day = None               # the day it stopped holding
        self.hist = [(opened_day, version, via)]

    @property
    def fix_by(self):
        """Rule 5 (stage 4) on the highest accepted day: the advisory's current severity."""
        return fix_by_for(self.opened_day, self.adv.severity)

    def fix_by_at(self, day):
        return fix_by_for(self.opened_day, self.adv.severity_at(day))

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
        self.seq = 0              # accept order of the next op with a day
        self.high_seqs = []       # seq of each op that raised the highest accepted day
        self.high_days = []       # the highest accepted day it raised it to
        self.tokens = {}          # token -> caller id ("feed", "scanner", "ops", "team:<id>")
        self.caller_token = {}    # caller id -> current token
        self.used_tokens = set()  # every token ever held since the last reset
        self.teams = {}           # team_id -> sorted list of its deployment ids
        self.deployments = {}     # deployment_id -> Deployment
        self.dep_order = []       # all deployment ids, sorted
        self.releases = {}        # pk -> sorted list of (version key, release text)
        self.release_text = {}    # pk -> {version key: release text}
        self.release_day = {}     # pk -> {version key: day released}
        self.requires = {}        # pk -> {version key: [(required pk, low key, high key)]}
        self.floor = 0            # lowest day `as_of` may name (after a stage-1/2 import)
        self.late_floor = 0       # lowest day a scan or `known` may name (after an import)
        self.contrib = {}         # op day < high -> {deployment_id: its part of that day's
                                  # summary, as known now}; see summary_at
        self.op_days = []         # sorted distinct days of accepted ops: the only days whose
        self.op_day_set = set()   # parts are kept, so the cost never follows the day numbers
        self.warm = False         # work out each day's parts when it becomes past (live)
        self.flags = []           # (seq, advisory_id) of every exploit flag, by seq
        self.known_summaries = {}  # (day, known < high) -> summary (never changes)
        self.yanked = set()       # (pk, version key)
        self.advisories = {}      # advisory_id -> Advisory
        self.adv_by_pkg = {}      # pk -> list of advisory ids (withdrawn ones too)
        self.deps_by_pkg = {}     # pk -> set of deployment ids running it now
        self.open = {}            # deployment_id -> {advisory_id: Exposure} holding now
        self.accepts = {}         # (deployment_id, advisory_id) -> [(from, until, seq)]
        self.late_scans = []      # (seq, day, deployment_id, packages it changed), by seq
        self.plans = {}           # day -> plan json
        self.idem = {}            # (caller id, key) -> stored response record
        self._inside = {}         # pk -> {version key: frozenset(advisory ids containing it)}

    # ------------------------------------------------------------ helpers

    def inside_set(self, pk, vk):
        """Advisories covering vk of pk now."""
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

    def accepted_until(self, did, aid, day, cut=None):
        """The highest `until` among the acceptances of the pair covering `day`, or None."""
        best = None
        for frm, until, seq in self.accepts.get((did, aid), ()):
            if frm <= day <= until and (cut is None or seq < cut) and \
                    (best is None or until > best):
                best = until
        return best

    def cut_for(self, known):
        """Seq of the first op accepted with a day greater than `known` (None: no such op)."""
        i = bisect_right(self.high_days, known)
        return self.high_seqs[i] if i < len(self.high_seqs) else None

    def weight(self, exp, day):
        """§11 weight on `day` (the highest accepted day or a plan's day), now."""
        if self.accepts and self.accepted_until(exp.deployment_id, exp.advisory_id, day) \
                is not None:
            return 0
        adv = exp.adv
        w = self.deployments[exp.deployment_id].criticality * adv.severity
        if adv.exploited_day is not None and adv.exploited_day <= day:
            w *= 10
        if day > exp.fix_by:
            w *= 5
        return w

    def exposure_json(self, exp):
        adv = exp.adv
        fix_by = exp.fix_by
        until = self.accepted_until(exp.deployment_id, exp.advisory_id, self.high)
        return {
            "deployment_id": exp.deployment_id,
            "advisory_id": exp.advisory_id,
            "ecosystem": exp.pk[0],
            "package": exp.pk[1],
            "version": exp.version,
            "via": list(exp.via),
            "opened_day": exp.opened_day,
            "fix_by": fix_by,
            "exploited": adv.exploited_day is not None,
            "overdue": self.high > fix_by and until is None,
            "accepted_until": until,
        }

    def exposure_json_at(self, exp, day, cut=None):
        adv = exp.adv
        version, via = exp.shown_at(day)
        fix_by = exp.fix_by_at(day)
        until = self.accepted_until(exp.deployment_id, exp.advisory_id, day, cut)
        return {
            "deployment_id": exp.deployment_id,
            "advisory_id": exp.advisory_id,
            "ecosystem": exp.pk[0],
            "package": exp.pk[1],
            "version": version,
            "via": list(via),
            "opened_day": exp.opened_day,
            "fix_by": fix_by,
            "exploited": adv.exploited_at(day, cut),
            "overdue": day > fix_by and until is None,
            "accepted_until": until,
        }

    def requires_of(self, pk, vk):
        """What the release of pk that vk is the same version as requires."""
        return self.requires.get(pk, {}).get(vk, ())

    def compute_via(self, keys):
        """Top-level packages reaching each package run (stage-3 "Top-level packages").

        Only packages on a requirement between packages run can be reached from another;
        every other one is reached from itself alone. The part with requirements depends
        only on those requirements, so it is worked out once per distinct set of them."""
        edges = []
        for pk, vk in keys.items():
            reqs = self.requires_of(pk, vk)
            if reqs:
                out = tuple(sorted(d for d, _lo, _hi in reqs if d in keys))
                if out:
                    edges.append((pk, out))
        out = {}
        for pk in keys:
            t = _ALONE.get(pk[1])
            if t is None:
                t = _ALONE[pk[1]] = (pk[1],)
            out[pk] = t
        if edges:
            edges.sort()
            sig = tuple(edges)
            sub = _VIA.get(sig)
            if sub is None:
                sub = _VIA[sig] = _reach(dict(edges))
            out.update(sub)
        return out

    # ------------------------------------------------------------ exposures by moment

    @staticmethod
    def scan_events(scans):
        return [(s.day, s.seq, 0, s) for s in scans]

    def pair_intervals(self, dep, adv, scan_events):
        """Every exposure of dep to adv, worked out moment by moment from `scan_events`
        (`scan_events(scans)`, scans by moment) and the advisory's publication, amendments
        and withdrawal."""
        pk = adv.pk
        events = [(h[0], h[1], 1, h[2]) for h in adv.hist]
        if adv.withdrawn_seq is not None:
            events.append((adv.withdrawn_day, adv.withdrawn_seq, 2, None))
        events.extend(scan_events)
        events.sort(key=_moment)
        ranges = None
        run = None
        cur = None
        out = []
        for day, _seq, kind, x in events:
            if kind == 0:
                run = x
            elif kind == 1:
                ranges = x
            else:
                ranges = None
                if cur is not None:
                    cur.closed_day = day
                    cur = None
                break   # a withdrawn advisory covers nothing from then on
            text = run.text.get(pk) if run is not None else None
            if text is not None and ranges is not None and in_ranges(run.keys[pk], ranges):
                via = run.via.get(pk, ())
                if cur is None:
                    cur = Exposure(dep.deployment_id, adv, text, via, day)
                    out.append(cur)
                else:
                    cur.set_shown(day, text, via)
            elif cur is not None:
                cur.closed_day = day
                cur = None
        return out

    def _redo_pair(self, dep, aid, events):
        adv = self.advisories[aid]
        did = dep.deployment_id
        made = self.pair_intervals(dep, adv, events)
        if made:
            dep.exposures[aid] = made
        else:
            dep.exposures.pop(aid, None)
        if made and made[-1].closed_day is None:
            self.open[did][aid] = made[-1]
        else:
            self.open[did].pop(aid, None)

    def exposures_at(self, did, day, cut=None, late=None):
        """{advisory_id: Exposure} of did open at the end of `day`, as known before op
        `cut` (None: as known now). `late`: `late_deps(cut, day)`, if already worked out."""
        dep = self.deployments[did]
        if cut is not None and late is None:
            late = self.late_deps(cut, day)
        touched = late.get(did) if cut is not None else None
        out = {}
        for aid, lst in dep.exposures.items():
            if touched and lst[0].pk in touched:
                continue
            for e in reversed(lst):
                if e.open_at(day):
                    out[aid] = e
                    break
                if e.opened_day <= day:
                    break
        if touched:
            # Taking the late scans accepted from `cut` on away again, latest first, gives
            # back the timelines as they were before each was inserted; each changed only
            # the packages it changed then, so only the pairs on those are worked out again.
            run = dep.scan_at(day, cut)
            events = None
            for pk in sorted(touched):
                if run is None or pk not in run.text:
                    continue
                vk = run.keys[pk]
                for aid in self.adv_by_pkg.get(pk, ()):
                    adv = self.advisories[aid]
                    ranges = adv.ranges_at(day)
                    if ranges is None or not in_ranges(vk, ranges):
                        continue   # rule 2 does not hold at the end of the day
                    if events is None:
                        events = self.scan_events(s for s in dep.scans
                                                  if s.seq < cut and s.day <= day)
                    for e in self.pair_intervals(dep, adv, events):
                        if e.open_at(day):
                            out[aid] = e
        return out

    def late_deps(self, cut, day):
        """{deployment_id: packages} changed by late scans dated up to `day` and accepted at
        or after op `cut`."""
        out = {}
        for _s, d, other, pks in self.late_scans[bisect_left(self.late_scans, (cut,)):]:
            if d <= day and pks:
                out.setdefault(other, set()).update(pks)
        return out

    # ------------------------------------------------------------ incremental (latest moment)

    def _sync(self, dep, pk, day):
        """Bring dep's exposures on package pk in line with rule 2 now (latest moment)."""
        opened = self.open[dep.deployment_id]
        text = dep.packages.get(pk)
        inside = self.inside_set(pk, dep.keys[pk]) if text is not None else frozenset()
        for aid in self.adv_by_pkg.get(pk, ()):
            cur = opened.get(aid)
            if aid in inside:
                if cur is None:
                    self._open(dep, aid, day)
                else:
                    cur.set_shown(day, text, dep.via.get(pk, ()))
            elif cur is not None:
                cur.closed_day = day
                del opened[aid]

    def _open(self, dep, aid, day):
        adv = self.advisories[aid]
        exp = Exposure(dep.deployment_id, adv, dep.packages[adv.pk], dep.via.get(adv.pk, ()),
                       day)
        self.open[dep.deployment_id][aid] = exp
        dep.exposures.setdefault(aid, []).append(exp)

    # ------------------------------------------------------------ ops

    def apply(self, op):
        kind = op["op"]
        if "day" in op:
            self.cur_seq = self.seq
            self.seq += 1
        getattr(self, "_op_" + kind)(op)
        if "day" in op and op["day"] not in self.op_day_set:
            self.op_day_set.add(op["day"])
            insort(self.op_days, op["day"])
        if "day" in op and op["day"] > self.high:
            was = self.high
            self.high = op["day"]
            self.high_seqs.append(self.cur_seq)
            self.high_days.append(op["day"])
            if self.warm:
                # The days just passed are now final except for late scans and flags, which
                # drop only the parts they change: work them out now, so reading the past
                # stays cheap however many reads come at once.
                for d in self.past_op_days(max(was, self.floor), self.high):
                    self.summary_at(d)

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
        self.release_day.setdefault(pk, {})[vk] = op["day"]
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
                       op["likelihood"], op["day"], self.cur_seq)
        self.advisories[adv.advisory_id] = adv
        self.adv_by_pkg.setdefault(pk, []).append(adv.advisory_id)
        self._inside.pop(pk, None)
        for did in sorted(self.deps_by_pkg.get(pk, ())):
            dep = self.deployments[did]
            if adv.contains(dep.keys[pk]):
                self._open(dep, adv.advisory_id, op["day"])

    def _op_amend(self, op):
        adv = self.advisories[op["advisory_id"]]
        day = op["day"]
        if "ranges" in op:
            adv.ranges_json = op["ranges"]
            adv.ranges = parse_ranges(adv.pk[0], op["ranges"])
        if "severity" in op:
            adv.severity = op["severity"]
        adv.amended_day = day
        adv.hist.append((day, self.cur_seq, adv.ranges, adv.severity))
        adv.hist_days.append(day)
        if "ranges" not in op:
            return
        pk = adv.pk
        self._inside.pop(pk, None)
        for did in sorted(self.deps_by_pkg.get(pk, ())):
            dep = self.deployments[did]
            cur = self.open[did].get(adv.advisory_id)
            if adv.contains(dep.keys[pk]):
                if cur is None:
                    self._open(dep, adv.advisory_id, day)
            elif cur is not None:
                cur.closed_day = day
                del self.open[did][adv.advisory_id]

    def _op_withdraw(self, op):
        adv = self.advisories[op["advisory_id"]]
        adv.withdrawn_day = op["day"]
        adv.withdrawn_seq = self.cur_seq
        self._inside.pop(adv.pk, None)
        for did in sorted(self.deps_by_pkg.get(adv.pk, ())):
            cur = self.open[did].pop(adv.advisory_id, None)
            if cur is not None:
                cur.closed_day = op["day"]

    def _op_exploited(self, op):
        adv = self.advisories[op["advisory_id"]]
        adv.exploited_day = op.get("since", op["day"])
        adv.flag_seq = self.cur_seq
        self.flags.append((self.cur_seq, adv.advisory_id))
        # A flag dated back changes the past days' parts of the deployments exposed to it.
        exposed = [did for did in self.dep_order
                   if adv.advisory_id in self.deployments[did].exposures]
        for d in self.past_op_days(adv.exploited_day, self.high):
            part = self.contrib.get(d)
            if part:
                for did in exposed:
                    part.pop(did, None)

    def _op_accept(self, op):
        self.accepts.setdefault((op["deployment_id"], op["advisory_id"]), []).append(
            (op["day"], op["until"], self.cur_seq))

    def _op_scan(self, op):
        dep = self.deployments[op["deployment_id"]]
        day = op["day"]
        new_text, new_keys = {}, {}
        for p in op["packages"]:
            pk = (p.get("ecosystem", "plain"), p["package"])
            new_text[pk] = p["version"]
            new_keys[pk] = vkey(pk[0], p["version"])
        scan = Scan(day, self.cur_seq, new_text, new_keys, self.compute_via(new_keys))
        if day >= self.high:
            self._scan_now(dep, scan)
        else:
            self._scan_late(dep, scan)

    def _set_current(self, dep, scan):
        """Make `scan` what dep runs now; returns the packages whose run changed."""
        old_text = dep.packages
        dep.packages, dep.keys, dep.via = scan.text, scan.keys, scan.via
        if old_text == scan.text:
            return []
        changed = []
        # The same text in the same ecosystem is the same key, so text tells what changed.
        for pk in sorted(set(old_text) | set(scan.text)):
            if old_text.get(pk) != scan.text.get(pk):
                changed.append(pk)
                holders = self.deps_by_pkg.setdefault(pk, set())
                if pk in scan.text:
                    holders.add(dep.deployment_id)
                else:
                    holders.discard(dep.deployment_id)
        return changed

    def _scan_now(self, dep, scan):
        """A scan at the latest moment (stage 3's way)."""
        dep.scans.append(scan)
        dep.scan_moments.append((scan.day, scan.seq))
        dep.last_scan_day = scan.day
        for exp in self.open[dep.deployment_id].values():
            if exp.pk in scan.text:
                exp.set_shown(scan.day, scan.text[exp.pk], scan.via[exp.pk])
        for pk in self._set_current(dep, scan):
            self._sync(dep, pk, scan.day)

    def _scan_late(self, dep, scan):
        """A scan dated before the highest accepted day: it changes what dep runs from its
        moment until dep's next scan, so the pairs on the packages it changes are worked
        out again."""
        moment = (scan.day, scan.seq)
        i = bisect_right(dep.scan_moments, moment)
        prev = dep.scans[i - 1] if i > 0 else _NO_SCAN
        dep.scans.insert(i, scan)
        dep.scan_moments.insert(i, moment)
        dep.last_scan_day = dep.scans[-1].day
        if i == len(dep.scans) - 1:
            self._set_current(dep, scan)
        changed = []
        events = None
        for pk in sorted(set(prev.text) | set(scan.text)):
            if prev.text.get(pk) != scan.text.get(pk) or \
                    prev.keys.get(pk) != scan.keys.get(pk) or \
                    prev.via.get(pk) != scan.via.get(pk):
                changed.append(pk)
                if events is None:
                    events = self.scan_events(dep.scans)
                for aid in self.adv_by_pkg.get(pk, ()):
                    self._redo_pair(dep, aid, events)
        self.late_scans.append((scan.seq, scan.day, dep.deployment_id, tuple(changed)))
        if changed:
            for d in self.past_op_days(scan.day, self.high):
                part = self.contrib.get(d)
                if part:
                    part.pop(dep.deployment_id, None)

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

    def _op_late_floor(self, op):
        self.late_floor = max(self.late_floor, op["value"])

    # ------------------------------------------------------------ queries

    def summary(self):
        d = self.high
        n = overdue = exploited = risk = 0
        for opened in self.open.values():
            for exp in opened.values():
                n += 1
                adv = exp.adv
                if adv.exploited_day is not None:
                    exploited += 1
                if self.accepts and \
                        self.accepted_until(exp.deployment_id, exp.advisory_id, d) is not None:
                    continue
                w = self.deployments[exp.deployment_id].criticality * adv.severity
                if adv.exploited_day is not None and adv.exploited_day <= d:
                    w *= 10
                if d > exp.fix_by:
                    overdue += 1
                    w *= 5
                risk += w
        return {"day": d, "open_exposures": n, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def summary_at(self, d, cut=None):
        """The summary as of the end of day d, as known now or before op `cut`.

        It is the sum of each deployment's part. A past day's parts as known now are kept
        (`contrib`); a late scan drops its deployment's parts from its day on and a flag the
        parts of the deployments exposed to it from `since` on. As known before `cut`, a
        part differs from the one known now only for a deployment with a late scan
        accepted from `cut` on (dated up to d), or exposed to an advisory flagged from `cut`
        on: those are worked out again."""
        n = overdue = exploited = risk = 0
        late, flagged = {}, ()
        if cut is not None:
            late = self.late_deps(cut, d)
            flagged = [aid for _s, aid in self.flags[bisect_left(self.flags, (cut,)):]
                       if self.advisories[aid].exploited_day <= d]
        parts = None
        if d < self.high and d in self.op_day_set:
            parts = self.contrib.get(d)
            if parts is None:
                parts = self.contrib[d] = {}
        for did in self.dep_order:
            dep = self.deployments[did]
            if cut is not None and (did in late or
                                    any(aid in dep.exposures for aid in flagged)):
                part = self._part(dep, d, self.exposures_at(did, d, cut, late).values(), cut)
            else:
                part = parts.get(did) if parts is not None else None
                if part is None:
                    part = self._part(dep, d, self.exposures_at(did, d).values(), None)
                    if parts is not None:
                        parts[did] = part
            n += part[0]
            overdue += part[1]
            exploited += part[2]
            risk += part[3]
        return {"day": d, "open_exposures": n, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def past_op_days(self, lo, hi):
        """The op days in [lo, hi), in order."""
        return self.op_days[bisect_left(self.op_days, lo):bisect_left(self.op_days, hi)]

    def warm_dep(self, did):
        """Work out dep's summary parts for every past day (from the as_of floor) in one
        sweep over its exposures: what summary_at keeps, at a fraction of the cost of
        doing it day by day."""
        lo, hi = self.floor, self.high
        days = self.past_op_days(lo, hi)
        if not days:
            return
        dep = self.deployments[did]
        size = len(days)
        crit = [dep.attrs_at(d)[0] for d in days]
        n = [0] * size
        ov = [0] * size
        ex = [0] * size
        risk = [0] * size
        for aid, lst in dep.exposures.items():
            adv = lst[0].adv
            accs = self.accepts.get((did, aid))
            exd = adv.exploited_day
            sev = None
            for e in lst:
                a = bisect_left(days, max(e.opened_day, lo))
                b = size if e.closed_day is None else bisect_left(days, min(e.closed_day, hi))
                if a >= b:
                    continue
                if sev is None:
                    sev = [adv.severity_at(d) for d in days]
                for i in range(a, b):
                    d = days[i]
                    n[i] += 1
                    hit = exd is not None and exd <= d
                    if hit:
                        ex[i] += 1
                    if accs and self.accepted_until(did, aid, d) is not None:
                        continue
                    w = crit[i] * sev[i]
                    if hit:
                        w *= 10
                    if d > fix_by_for(e.opened_day, sev[i]):
                        ov[i] += 1
                        w *= 5
                    risk[i] += w
        for i, d in enumerate(days):
            parts = self.contrib.get(d)
            if parts is None:
                parts = self.contrib[d] = {}
            parts[did] = (n[i], ov[i], ex[i], risk[i])

    def _part(self, dep, d, exps, cut):
        """(open, overdue, exploited, risk) of dep's exposures `exps` open at the end of d."""
        n = overdue = exploited = risk = 0
        crit = dep.attrs_at(d)[0]
        did = dep.deployment_id
        for exp in exps:
            n += 1
            adv = exp.adv
            ex = adv.exploited_at(d, cut)
            if ex:
                exploited += 1
            if self.accepts and self.accepted_until(did, exp.advisory_id, d, cut) is not None:
                continue
            w = crit * adv.severity_at(d)
            if ex:
                w *= 10
            if d > exp.fix_by_at(d):
                overdue += 1
                w *= 5
            risk += w
        return n, overdue, exploited, risk
