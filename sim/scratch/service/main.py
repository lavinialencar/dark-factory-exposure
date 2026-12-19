"""Exposure service, stage 1: HTTP API (stdlib only).

Start: python3 -u main.py   (env PORT, default 8080; DATA_DIR, default /data;
                              PLAN_POLICY=start selects the §14 starting policy)
"""

import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import validate as V  # noqa: E402
from planner import make_plan  # noqa: E402
from state import State  # noqa: E402
from store import Journal  # noqa: E402

EXPORT_FORMAT = "exposure-service-export/1"
EXPORT_SALT = b"exposure-service-export/1:7f3c9a1e5b2d"


class Reply(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def err(status, code, message):
    return status, {"error": {"code": code, "message": message}}


# Route table: (method, pattern) -> (handler name, allowed caller kinds, idempotent POST?)
# Pattern segments starting with "{" are ids.
ROUTES = [
    ("POST", ("releases",), "release", ("feed",), True),
    ("POST", ("advisories",), "advisory", ("feed",), True),
    ("GET", ("advisories", "{a}"), "get_advisory", ("ops",), False),
    ("POST", ("advisories", "{a}", "exploited"), "exploited", ("feed",), True),
    ("GET", ("deployments", "{d}"), "get_deployment", ("team", "ops"), False),
    ("POST", ("deployments", "{d}", "scans"), "scan", ("scanner",), True),
    ("POST", ("deployments", "{d}", "changes"), "change", ("ops",), True),
    ("GET", ("exposures",), "exposures", ("team", "ops"), False),
    ("POST", ("plans",), "plan", ("ops",), True),
    ("POST", ("tokens",), "token", ("ops",), True),
    ("GET", ("summary",), "summary", ("ops",), False),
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
        for r in self.records:
            self._replay(self.state, r)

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
        name = OPEN_ROUTES.get((method, tuple(segs)))
        if name is not None:
            with self.lock:
                return getattr(self, "h_" + name)(raw)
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
        if args["day"] < st.high:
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
        records = [{"op": op}]
        self.journal.replace(records)
        self.records = records
        self.state = st
        return 204, None

    def _checksum(self, records):
        return hashlib.sha256(EXPORT_SALT + V.canonical(records).encode("ascii")).hexdigest()

    def h_export(self, raw):
        return 200, {"format": EXPORT_FORMAT, "records": self.records,
                     "checksum": self._checksum(self.records)}

    def h_import_(self, raw):
        try:
            doc = V.parse_json(raw)
            V.obj(doc, ("format", "records", "checksum"))
            if doc["format"] != EXPORT_FORMAT or type(doc["records"]) is not list:
                raise V.Invalid("not an export of this service")
            if type(doc["checksum"]) is not str or doc["checksum"] != self._checksum(doc["records"]):
                raise V.Invalid("export document checksum does not match")
            st = State()
            for r in doc["records"]:
                self._replay(st, r)
        except V.Invalid as e:
            return err(422, "validation_failed", str(e))
        except Exception:  # a document we did not produce
            return err(422, "validation_failed", "not an export of this service")
        records = doc["records"]
        self.journal.replace(records)
        self.records = records
        self.state = st
        return 204, None

    # ------------------------------------------------------------ reads

    def q_get_advisory(self, st, caller, kind, ids, query):
        return 200, {"advisory": st.advisories[ids["a"]].to_json()}

    def q_get_deployment(self, st, caller, kind, ids, query):
        return 200, {"deployment": st.deployments[ids["d"]].to_json()}

    def q_summary(self, st, caller, kind, ids, query):
        return 200, st.summary()

    def q_exposures(self, st, caller, kind, ids, query):
        try:
            pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            raise Reply(422, "validation_failed", "bad query string")
        params = {}
        for k, v in pairs:
            if k not in ("deployment_id", "limit", "after"):
                raise Reply(422, "validation_failed", "unknown query parameter %r" % k)
            if k in params:
                raise Reply(422, "validation_failed", "query parameter %r repeated" % k)
            params[k] = v
        limit = 100
        if "limit" in params:
            s = params["limit"]
            if not (s.isascii() and s.isdigit()) or not (1 <= int(s) <= 500):
                raise Reply(422, "validation_failed", "limit must be an integer from 1 to 500")
            limit = int(s)
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not all(V.is_id(p) for p in parts):
                raise Reply(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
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
        out = []
        more = False
        for did in dep_ids:
            if after is not None and did < after[0]:
                continue
            opened = st.open[did]
            if not opened:
                continue
            for aid in sorted(opened):
                if after is not None and (did, aid) <= after:
                    continue
                if len(out) == limit:
                    more = True
                    break
                out.append(st.exposure_json(opened[aid]))
            if more:
                break
        return 200, {"exposures": out, "has_more": more}

    # ------------------------------------------------------------ writes
    # Each returns (status, response, op); the op has already been applied.

    def m_release(self, st, caller, ids, a):
        if (a["package"], a["version"]) in st.release_set:
            raise Reply(409, "already_released", "this package version is already released")
        op = {"op": "release", "package": a["package"], "version": a["version"], "day": a["day"]}
        st.apply(op)
        return 201, {"release": {"package": a["package"], "version": a["version"], "day": a["day"]}}, op

    def m_advisory(self, st, caller, ids, a):
        if a["advisory_id"] in st.advisories:
            raise Reply(409, "already_exists", "advisory_id already exists")
        op = dict(a, op="advisory")
        st.apply(op)
        return 201, {"advisory": st.advisories[a["advisory_id"]].to_json()}, op

    def m_exploited(self, st, caller, ids, a):
        adv = st.advisories[ids["a"]]
        if adv.exploited_day is not None:
            raise Reply(409, "already_exploited", "advisory already flagged exploited")
        op = {"op": "exploited", "advisory_id": adv.advisory_id, "day": a["day"]}
        st.apply(op)
        return 200, {"advisory": adv.to_json()}, op

    def m_scan(self, st, caller, ids, a):
        for p in a["packages"]:
            if (p["package"], p["version"]) not in st.release_set:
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
        plan = {"day": a["day"], "slots": a["slots"], "upgrades": make_plan(st, a["day"], a["slots"])}
        op = {"op": "plan", "day": a["day"], "plan": plan}
        st.apply(op)
        return 201, {"plan": plan}, op


SERVICE = None
SLOW_LOG = float(os.environ["SLOW_LOG"]) if os.environ.get("SLOW_LOG") else None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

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
        if obj is None:
            data = b""
        else:
            data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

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
