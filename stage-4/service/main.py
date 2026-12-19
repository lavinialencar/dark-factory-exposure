"""Exposure service, stage 4: HTTP API and dashboard (stdlib only).

Start: python3 -u main.py   (env PORT, default 8080; DATA_DIR, default /data;
                              PLAN_POLICY=start selects the §14 starting policy)
"""

import gc
import hashlib
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import validate as V  # noqa: E402
from planner import make_plan  # noqa: E402
from state import LATE_DAYS, State, vkey  # noqa: E402
import versions  # noqa: E402
from store import Journal  # noqa: E402

EXPORT_FORMAT = "exposure-service-export/4"
EXPORT_SALT = b"exposure-service-export/4:9d06b3e81f2c"
# Documents exported by the stage-3 service (stage-4 "Upgrades").
STAGE3_FORMAT = "exposure-service-export/3"
STAGE3_SALT = b"exposure-service-export/3:5be2f90d1a47"
# Documents exported by the stage-2 service (stage-3 "Upgrades").
STAGE2_FORMAT = "exposure-service-export/2"
STAGE2_SALT = b"exposure-service-export/2:c41d8e07a96f"
# Documents exported by the stage-1 service (stage-2 "Upgrades").
STAGE1_FORMAT = "exposure-service-export/1"
STAGE1_SALT = b"exposure-service-export/1:7f3c9a1e5b2d"
IMPORT_SALTS = {EXPORT_FORMAT: EXPORT_SALT, STAGE3_FORMAT: STAGE3_SALT,
                STAGE2_FORMAT: STAGE2_SALT, STAGE1_FORMAT: STAGE1_SALT}

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
                ".png": "image/png", ".ico": "image/x-icon"}


def settle():
    """The state is millions of long-lived objects. A full garbage collection walks all of
    them and can land on any request, so whatever survives a state change is moved out of
    the collector's sight (gc.freeze; reference counting still frees it when it goes).
    Cyclic garbage frozen this way would never be freed, and a plan's closures form cycles
    that hold the whole state, so it is collected first: that walks only the objects made
    since the last freeze."""
    gc.collect()
    gc.freeze()


class Reply(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


class Raw:
    """A non-JSON response body."""
    def __init__(self, data, ctype):
        self.data, self.ctype = data, ctype


def err(status, code, message):
    return status, {"error": {"code": code, "message": message}}


# Route table: (method, pattern) -> (handler name, allowed caller kinds, idempotent POST?)
# Pattern segments starting with "{" are ids.
ROUTES = [
    ("POST", ("releases",), "release", ("feed",), True),
    ("POST", ("advisories",), "advisory", ("feed",), True),
    ("GET", ("advisories", "{a}"), "get_advisory", ("ops",), False),
    ("POST", ("advisories", "{a}", "exploited"), "exploited", ("feed",), True),
    ("POST", ("advisories", "{a}", "amendments"), "amend", ("feed",), True),
    ("POST", ("advisories", "{a}", "withdrawal"), "withdraw", ("feed",), True),
    ("POST", ("acceptances",), "accept", ("team", "ops"), True),
    ("GET", ("deployments", "{d}"), "get_deployment", ("team", "ops"), False),
    ("POST", ("deployments", "{d}", "scans"), "scan", ("scanner",), True),
    ("POST", ("deployments", "{d}", "changes"), "change", ("ops",), True),
    ("GET", ("exposures",), "exposures", ("team", "ops"), False),
    ("POST", ("plans",), "plan", ("ops",), True),
    ("POST", ("tokens",), "token", ("ops",), True),
    ("GET", ("summary",), "summary", ("ops",), False),
    ("POST", ("yanks",), "yank", ("feed",), True),
    ("POST", ("freezes",), "freeze", ("team", "ops"), True),
]
OPEN_ROUTES = {
    ("GET", ("health",)): "health",
    ("POST", ("_test", "reset")): "reset",
    ("GET", ("_test", "export")): "export",
    ("POST", ("_test", "import")): "import_",
}


def match(segs, pattern):
    if len(segs) != len(pattern):
        return None
    ids = {}
    for s, p in zip(segs, pattern):
        if p.startswith("{"):
            ids[p[1:-1]] = s
        elif s != p:
            return None
    return ids


class Service:
    def __init__(self, data_dir):
        self.lock = threading.Lock()
        self.journal = Journal(data_dir)
        self.records = self.journal.load()
        self.state = State()
        gc.disable()   # replay builds only long-lived objects; collecting finds nothing
        try:
            for r in self.records:
                self._replay(self.state, r)
        finally:
            gc.enable()
        self.state.warm = True
        # Before serving (start has a minute): every past day's summary parts.
        for did in self.state.dep_order:
            self.state.warm_dep(did)
        settle()

    def _warm_past(self, st, until=None):
        """After a replay, work out the past days' summary parts in the background, one
        deployment at a time under the lock, so reads of the past soon cost little. Stops
        when the state is replaced (reset, import)."""
        todo = list(st.dep_order)
        # In the request itself while it is young (an import may take 10 s; reads right
        # after it then find every part ready), the rest in the background.
        while todo and until is not None and time.monotonic() < until:
            st.warm_dep(todo.pop(0))
        if not todo:
            return

        def run():
            for did in todo:
                with self.lock:
                    if self.state is not st:
                        return
                    st.warm_dep(did)
                # A released lock is not handed over: let waiting requests take it first.
                time.sleep(0.002)
            with self.lock:
                if self.state is st:
                    settle()
        threading.Thread(target=run, daemon=True).start()

    @staticmethod
    def _replay(st, r):
        if "op" in r:
            st.apply(r["op"])
        if "idem" in r:
            i = r["idem"]
            st.idem[(i["c"], i["k"])] = i

    def _commit(self, record):
        self.journal.append(record)
        self.records.append(record)

    # ------------------------------------------------------------ dispatch

    def handle(self, method, target, headers, raw):
        path, _, query = target.partition("?")
        segs = [unquote(s) for s in path.split("/")[1:]]
        if segs == [""]:
            segs = []
        if method in ("GET", "HEAD") and (segs == ["dashboard"] or
                                          (len(segs) == 2 and segs[0] == "static")):
            return self.static("dashboard.html" if segs == ["dashboard"] else segs[1])
        if segs == ["dashboard"]:
            return err(405, "method_not_allowed", "method not allowed on this path")
        name = OPEN_ROUTES.get((method, tuple(segs)))
        if name is not None:
            with self.lock:
                try:
                    return getattr(self, "h_" + name)(raw)
                finally:
                    # An import collected before its replay (whose objects all live on).
                    if name == "import_":
                        gc.freeze()
                    else:
                        settle()
        if any(match(segs, p) is not None for _m, p, *_ in ROUTES) or \
                any(k[1] == tuple(segs) for k in OPEN_ROUTES):
            route = None
            for r in ROUTES:
                if r[0] == method and match(segs, r[1]) is not None:
                    route = r
                    break
            if route is None:
                return err(405, "method_not_allowed", "method not allowed on this path")
        else:
            return err(404, "not_found", "no such route")
        _m, pattern, name, kinds, idem = route
        ids = match(segs, pattern)
        with self.lock:
            try:
                return self._run(name, kinds, idem, ids, path, query, headers, raw)
            except Reply as e:
                return err(e.status, e.code, e.message)
            finally:
                if idem:
                    settle()

    def _run(self, name, kinds, idem, ids, path, query, headers, raw):
        st = self.state
        # 1. token
        auth = headers.get("Authorization")
        caller = None
        if auth:
            scheme, _, tok = auth.partition(" ")
            if scheme.lower() == "bearer" and tok:
                caller = st.tokens.get(tok)
        if caller is None:
            raise Reply(401, "unauthenticated", "missing or unknown token")
        # 2. what the caller may do
        kind = "team" if caller.startswith("team:") else caller
        if kind not in kinds:
            raise Reply(403, "forbidden", "this caller may not make this call")
        # 3. ids in the path
        if "a" in ids and ids["a"] not in st.advisories:
            raise Reply(404, "not_found", "unknown advisory")
        if "d" in ids:
            dep = st.deployments.get(ids["d"])
            if dep is None or (kind == "team" and caller != "team:" + dep.team_id):
                raise Reply(404, "not_found", "unknown deployment")
        if not idem:
            return getattr(self, "q_" + name)(st, caller, kind, ids, query)
        # 4. the body (and the Idempotency-Key header)
        try:
            body = V.parse_json(raw)
            if name == "amend":   # ranges in the advisory's ecosystem
                args = V.amend_body(body, st.advisories[ids["a"]].pk[0])
            else:
                args = getattr(V, name + "_body")(body)
        except V.Invalid as e:
            raise Reply(422, "validation_failed", str(e))
        key = headers.get("Idempotency-Key")
        if key is None or not (1 <= len(key) <= 200):
            raise Reply(422, "validation_failed", "Idempotency-Key header of 1 to 200 characters is required")
        # 5. a repeated key
        canon = V.canonical(body)
        prev = st.idem.get((caller, key))
        if prev is not None:
            if prev["p"] == path and prev["b"] == canon:
                return prev["s"], prev["r"]
            raise Reply(409, "idempotency_key_reuse", "this key was used for a different request")
        # 6. stale_time, then 7. the state the request needs
        op = None
        lowest = st.high
        if name == "scan":   # stage-4 "Late scans"; never before an imported document's day
            lowest = max(st.high - LATE_DAYS, st.late_floor)
        if args["day"] < lowest:
            status, resp = err(409, "stale_time", "day is lower than the highest accepted day")
        else:
            try:
                status, resp, op = getattr(self, "m_" + name)(st, caller, ids, args)
            except Reply as e:
                status, resp = err(e.status, e.code, e.message)
        record = {"idem": {"c": caller, "k": key, "p": path, "b": canon, "s": status, "r": resp}}
        if op is not None:
            record["op"] = op
        st.idem[(caller, key)] = record["idem"]
        self._commit(record)
        return status, resp

    # ------------------------------------------------------------ open routes

    def static(self, name):
        """Files of the dashboard page (stage-2 "Dashboard"); flat names only."""
        ext = os.path.splitext(name)[1].lower()
        if "/" in name or "\\" in name or name.startswith(".") or ext not in STATIC_TYPES:
            return err(404, "not_found", "no such file")
        try:
            with open(os.path.join(STATIC_DIR, name), "rb") as f:
                return 200, Raw(f.read(), STATIC_TYPES[ext])
        except OSError:
            return err(404, "not_found", "no such file")

    def h_health(self, raw):
        return 200, {"status": "ok"}

    def h_reset(self, raw):
        try:
            args = V.reset_body(V.parse_json(raw))
        except V.Invalid as e:
            return err(422, "validation_failed", str(e))
        op = dict(args, op="reset")
        st = State()
        st.apply(op)
        st.warm = True
        records = [{"op": op}]
        self.journal.replace(records)
        self.records = records
        self.state = st
        return 204, None

    @staticmethod
    def _checksum(records, salt=EXPORT_SALT):
        return hashlib.sha256(salt + V.canonical(records).encode("ascii")).hexdigest()

    def h_export(self, raw):
        return 200, {"format": EXPORT_FORMAT, "records": self.records,
                     "checksum": self._checksum(self.records)}

    def h_import_(self, raw):
        began = time.monotonic()
        gc.collect()   # garbage made since the last settle(), before the replay is frozen
        try:
            doc = V.parse_json(raw)
            V.obj(doc, ("format", "records", "checksum"))
            salt = IMPORT_SALTS.get(doc["format"]) if type(doc["format"]) is str else None
            if salt is None or type(doc["records"]) is not list:
                raise V.Invalid("not an export of this service")
            if type(doc["checksum"]) is not str or \
                    doc["checksum"] != self._checksum(doc["records"], salt):
                raise V.Invalid("export document checksum does not match")
            st = State()
            gc.disable()   # as at start: the replay builds only long-lived objects
            try:
                for r in doc["records"]:
                    self._replay(st, r)
            finally:
                gc.enable()
        except V.Invalid as e:
            return err(422, "validation_failed", str(e))
        except Exception:  # a document we did not produce
            return err(422, "validation_failed", "not an export of this service")
        st.warm = True
        records = doc["records"]
        extra = []
        if doc["format"] in (STAGE2_FORMAT, STAGE1_FORMAT):
            # Its history is not read back (L148, L149).
            extra.append({"op": {"op": "floor", "value": st.high}})
        if doc["format"] != EXPORT_FORMAT:
            # An older stage's document has no history to rewrite: no scan dated before its
            # highest day, and `known` from that day on (L183, L184).
            extra.append({"op": {"op": "late_floor", "value": st.high}})
        for r in extra:
            st.apply(r["op"])
        records = records + extra
        self.journal.replace(records)
        self.records = records
        self.state = st
        self._warm_past(st, began + IMPORT_WARM_SECONDS)
        return 204, None

    # ------------------------------------------------------------ reads

    def q_get_advisory(self, st, caller, kind, ids, query):
        self._no_known(query)
        return 200, {"advisory": st.advisories[ids["a"]].to_json()}

    @staticmethod
    def _query(query, allowed):
        """Query parameters; with `allowed`, any other name is 422. Repeats are 422."""
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            raise Reply(422, "validation_failed", "bad query string")
        params = {}
        for k, v in pairs:
            if allowed is not None and k not in allowed:
                raise Reply(422, "validation_failed", "unknown query parameter %r" % k)
            if k in params:
                raise Reply(422, "validation_failed", "query parameter %r repeated" % k)
            params[k] = v
        return params

    @staticmethod
    def _no_known(query):
        """`known` is read only by /exposures and /summary (L173)."""
        if any(k == "known" for k, _v in parse_qsl(query, keep_blank_values=True)):
            raise Reply(422, "validation_failed", "unknown query parameter 'known'")

    @staticmethod
    def _known(st, params, as_of):
        """`known` (stage-4 "Reading what was known"): with `as_of`, a day from `as_of` (and
        an imported document's highest day) to the highest accepted day. Returns the cut:
        the seq of the first op accepted with a later day, or None when that is no op."""
        if "known" not in params:
            return None
        s = params["known"]
        if as_of is None or not (s.isascii() and s.isdigit()) or \
                not (max(as_of, st.late_floor) <= int(s) <= st.high):
            raise Reply(422, "validation_failed",
                        "known needs as_of and must be a day from as_of (and %d) to %d"
                        % (st.late_floor, st.high))
        return st.cut_for(int(s))

    @staticmethod
    def _as_of(st, params):
        """`as_of` (stage-3 "Reading the past"): a day from the floor to the highest accepted."""
        if "as_of" not in params:
            return None
        s = params["as_of"]
        if not (s.isascii() and s.isdigit()) or not (st.floor <= int(s) <= st.high):
            raise Reply(422, "validation_failed",
                        "as_of must be a day from %d to %d" % (st.floor, st.high))
        return int(s)

    def q_get_deployment(self, st, caller, kind, ids, query):
        self._no_known(query)
        d = self._as_of(st, self._query(query, None))
        dep = st.deployments[ids["d"]]
        if d is None or d == st.high:
            return 200, {"deployment": dep.to_json()}
        return 200, {"deployment": dep.json_at(d)}

    def q_summary(self, st, caller, kind, ids, query):
        params = self._query(query, None)
        d = self._as_of(st, params)
        cut = self._known(st, params, d)
        if cut is not None:
            key = (d, int(params["known"]))
            cached = st.known_summaries.get(key)
            if cached is None:
                cached = st.known_summaries[key] = st.summary_at(d, cut)
            return 200, dict(cached)
        if d is None or d == st.high:
            return 200, st.summary()
        return 200, st.summary_at(d)

    def q_exposures(self, st, caller, kind, ids, query):
        params = self._query(query, ("deployment_id", "limit", "after", "ecosystem", "as_of",
                                     "known"))
        limit = 100
        if "limit" in params:
            s = params["limit"]
            if not (s.isascii() and s.isdigit()) or not (1 <= int(s) <= 500):
                raise Reply(422, "validation_failed", "limit must be an integer from 1 to 500")
            limit = int(s)
        eco = None
        if "ecosystem" in params:
            eco = params["ecosystem"]
            if eco not in versions.ECOSYSTEMS:
                raise Reply(422, "validation_failed", "ecosystem must be plain, wren, heron or crane")
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not all(V.is_id(p) for p in parts):
                raise Reply(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        as_of = self._as_of(st, params)
        cut = self._known(st, params, as_of)
        if as_of == st.high and cut is None:
            as_of = None
        if "deployment_id" in params:
            did = params["deployment_id"]
            dep = st.deployments.get(did)
            if dep is None or (kind == "team" and caller != "team:" + dep.team_id):
                raise Reply(404, "not_found", "unknown deployment")
            dep_ids = [did]
        elif kind == "team":
            dep_ids = st.teams.get(caller[5:], [])
        else:
            dep_ids = st.dep_order
        late = st.late_deps(cut, as_of) if cut is not None else None
        out = []
        more = False
        for did in dep_ids:
            if after is not None and did < after[0]:
                continue
            if as_of is None:
                opened = st.open[did]
            else:
                opened = st.exposures_at(did, as_of, cut, late)
            if not opened:
                continue
            for aid in sorted(opened):
                if after is not None and (did, aid) <= after:
                    continue
                if eco is not None and opened[aid].pk[0] != eco:
                    continue
                if len(out) == limit:
                    more = True
                    break
                out.append(st.exposure_json(opened[aid]) if as_of is None
                           else st.exposure_json_at(opened[aid], as_of, cut))
            if more:
                break
        return 200, {"exposures": out, "has_more": more}

    # ------------------------------------------------------------ writes
    # Each returns (status, response, op); the op has already been applied.

    def m_release(self, st, caller, ids, a):
        pk = (a["ecosystem"], a["package"])
        if st.released(pk, vkey(pk[0], a["version"])) is not None:
            raise Reply(409, "already_released", "this package version is already released")
        op = dict(a, op="release")
        st.apply(op)
        return 201, {"release": {"ecosystem": a["ecosystem"], "package": a["package"],
                                 "version": a["version"], "day": a["day"],
                                 "requires": [{"package": r["package"],
                                               "range": dict(r["range"])}
                                              for r in a["requires"]]}}, op

    def m_yank(self, st, caller, ids, a):
        pk = (a["ecosystem"], a["package"])
        vk = vkey(pk[0], a["version"])
        text = st.released(pk, vk)
        if text is None:
            raise Reply(409, "unknown_release", "this version has not been released")
        if (pk, vk) in st.yanked:
            raise Reply(409, "already_yanked", "this release is already yanked")
        op = {"op": "yank", "ecosystem": pk[0], "package": pk[1], "version": text, "day": a["day"]}
        st.apply(op)
        return 200, {"yank": {"ecosystem": pk[0], "package": pk[1], "version": text,
                              "day": a["day"]}}, op

    def m_freeze(self, st, caller, ids, a):
        dep = st.deployments.get(a["deployment_id"])
        if dep is None or (caller.startswith("team:") and caller != "team:" + dep.team_id):
            raise Reply(404, "not_found", "unknown deployment")
        op = dict(a, op="freeze")
        st.apply(op)
        return 201, {"freeze": {"deployment_id": a["deployment_id"], "from": a["from"],
                                "until": a["until"], "day": a["day"]}}, op

    def m_advisory(self, st, caller, ids, a):
        if a["advisory_id"] in st.advisories:
            raise Reply(409, "already_exists", "advisory_id already exists")
        op = dict(a, op="advisory")
        st.apply(op)
        return 201, {"advisory": st.advisories[a["advisory_id"]].to_json()}, op

    @staticmethod
    def _not_withdrawn(adv):
        if adv.withdrawn_day is not None:
            raise Reply(409, "withdrawn", "this advisory has been withdrawn")

    def m_exploited(self, st, caller, ids, a):
        adv = st.advisories[ids["a"]]
        self._not_withdrawn(adv)
        if adv.exploited_day is not None:
            raise Reply(409, "already_exploited", "advisory already flagged exploited")
        if "since" in a and a["since"] < adv.published_day:
            raise Reply(409, "before_publication", "since is before the advisory was published")
        op = {"op": "exploited", "advisory_id": adv.advisory_id, "day": a["day"]}
        if "since" in a:
            op["since"] = a["since"]
        st.apply(op)
        return 200, {"advisory": adv.to_json()}, op

    def m_amend(self, st, caller, ids, a):
        adv = st.advisories[ids["a"]]
        self._not_withdrawn(adv)
        op = dict(a, op="amend", advisory_id=adv.advisory_id)
        st.apply(op)
        return 200, {"advisory": adv.to_json()}, op

    def m_withdraw(self, st, caller, ids, a):
        adv = st.advisories[ids["a"]]
        self._not_withdrawn(adv)
        op = {"op": "withdraw", "advisory_id": adv.advisory_id, "day": a["day"]}
        st.apply(op)
        return 200, {"advisory": adv.to_json()}, op

    def m_accept(self, st, caller, ids, a):
        dep = st.deployments.get(a["deployment_id"])
        if dep is None or (caller.startswith("team:") and caller != "team:" + dep.team_id):
            raise Reply(404, "not_found", "unknown deployment")
        if a["advisory_id"] not in st.open[dep.deployment_id]:
            raise Reply(409, "not_exposed", "the deployment has no open exposure to this advisory")
        op = dict(a, op="accept")
        st.apply(op)
        return 201, {"acceptance": {"deployment_id": a["deployment_id"],
                                    "advisory_id": a["advisory_id"],
                                    "from": a["day"], "until": a["until"]}}, op

    def m_scan(self, st, caller, ids, a):
        for p in a["packages"]:
            pk = (p["ecosystem"], p["package"])
            vk = vkey(p["ecosystem"], p["version"])
            # Nothing runs a release before it exists, so a late scan cannot name one (L170).
            if st.released(pk, vk) is None or st.release_day[pk][vk] > a["day"]:
                raise Reply(409, "unknown_release",
                            "%s %s has not been released" % (p["package"], p["version"]))
        op = {"op": "scan", "deployment_id": ids["d"], "packages": a["packages"], "day": a["day"]}
        st.apply(op)
        return 200, {"deployment": st.deployments[ids["d"]].to_json()}, op

    def m_change(self, st, caller, ids, a):
        op = dict(a, op="change", deployment_id=ids["d"])
        st.apply(op)
        return 200, {"deployment": st.deployments[ids["d"]].to_json()}, op

    def m_token(self, st, caller, ids, a):
        if "team_id" in a:
            if a["team_id"] not in st.teams:
                raise Reply(404, "not_found", "unknown team")
            target = "team:" + a["team_id"]
            shown = {"team_id": a["team_id"], "day": a["day"]}
        else:
            target = a["role"]
            shown = {"role": a["role"], "day": a["day"]}
        if a["token"] in st.used_tokens:
            raise Reply(409, "token_taken", "this token is or was held by a caller")
        op = {"op": "token", "caller": target, "token": a["token"], "day": a["day"]}
        st.apply(op)
        return 200, {"token": shown}, op

    def m_plan(self, st, caller, ids, a):
        if a["day"] in st.plans:
            raise Reply(409, "already_planned", "this day already has a plan")
        t0, c0 = time.monotonic(), time.process_time()
        plan = {"day": a["day"], "slots": a["slots"], "upgrades": make_plan(st, a["day"], a["slots"])}
        if SLOW_LOG is not None:
            sys.stderr.write("plan day %d slots %d: %.3fs wall %.3fs cpu\n" % (
                a["day"], a["slots"], time.monotonic() - t0, time.process_time() - c0))
        op = {"op": "plan", "day": a["day"], "plan": plan}
        st.apply(op)
        return 201, {"plan": plan}, op


SERVICE = None
IMPORT_WARM_SECONDS = 6.0   # an import works out past summary parts until this old
SLOW_LOG = float(os.environ["SLOW_LOG"]) if os.environ.get("SLOW_LOG") else None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def _body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                size = int(line.split(b";")[0], 16)
                if size == 0:
                    while self.rfile.readline().strip():
                        pass
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n > 0 else b""

    def _serve(self):
        try:
            raw = self._body()
        except (ValueError, OSError):
            status, obj = err(422, "validation_failed", "unreadable request body")
            self.close_connection = True
        else:
            try:
                t0 = time.monotonic()
                status, obj = SERVICE.handle(self.command, self.path, self.headers, raw)
                if SLOW_LOG is not None and time.monotonic() - t0 > SLOW_LOG:
                    sys.stderr.write("slow %.3fs %s %s %d\n" % (time.monotonic() - t0, self.command,
                                                                 self.path, status))
            except Exception as e:  # never leak a stack trace
                sys.stderr.write("internal error: %r\n" % (e,))
                status, obj = err(500, "internal", "internal error")
        ctype = None
        if obj is None:
            data = b""
        elif isinstance(obj, Raw):
            data, ctype = obj.data, obj.ctype
        else:
            data, ctype = json.dumps(obj, separators=(",", ":")).encode("utf-8"), "application/json"
        self.send_response(status)
        if ctype is not None:
            self.send_header("Content-Type", ctype)
        if isinstance(obj, Raw):
            self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        # Headers and body leave in one send (L189): split sends meet the client's delayed
        # ACK under Nagle's algorithm and cost ~40 ms on a kept-alive connection.
        self._headers_buffer.append(b"\r\n")
        if data and self.command != "HEAD":
            self._headers_buffer.append(data)
        self.flush_headers()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _serve


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


def main():
    global SERVICE
    port = int(os.environ.get("PORT") or 8080)
    data_dir = os.environ.get("DATA_DIR") or "/data"
    SERVICE = Service(data_dir)
    httpd = Server(("0.0.0.0", port), Handler)
    sys.stderr.write("exposure listening on %d (data %s, policy %s)\n"
                     % (port, data_dir, os.environ.get("PLAN_POLICY") or "default"))
    httpd.serve_forever()


if __name__ == "__main__":
    main()
