"""Black-box helpers for the Exposure stage-1 suite. HTTP only: nothing here reads the service's code.

Environment:
  EXPOSURE_BASE_URL   where the service listens (default http://127.0.0.1:18080)
  EXPOSURE_CONTAINER  docker container name; tests that restart/kill it need this (run.py sets it)
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import threading
import time
import unittest
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor

BASE = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:18080")
CONTAINER = os.environ.get("EXPOSURE_CONTAINER", "")
_u = urllib.parse.urlparse(BASE)
HOST, PORT = _u.hostname, _u.port or 80

FEED, SCAN, OPS = "tok-feed", "tok-scan", "tok-ops"
T1, T2 = "tok-t1", "tok-t2"
AUTO = object()          # idempotency key: generate a fresh one
NOKEY = None             # idempotency key: send none


import contextlib


@contextlib.contextmanager
def target(url):
    """Point every call at another service (e.g. the PLAN_POLICY=start baseline) inside the block."""
    global HOST, PORT
    u = urllib.parse.urlparse(url)
    old = (HOST, PORT)
    HOST, PORT = u.hostname, u.port or 80
    try:
        yield
    finally:
        HOST, PORT = old


def uid() -> str:
    return uuid.uuid4().hex


def _strip(node, plain):
    """Stage-4 records carry `accepted_until` on exposures and `amended_day`/`withdrawn_day` on advisories, null when unused (stripped
    here for the older tests). Stage-3 records carry `requires` on releases and `via` on exposures; stage-2 records carry "ecosystem" beside
    every package. The older tests predate them: they see the same records without `via`, without an empty `requires`
    and (for `.json`) without `"ecosystem": "plain"`. `Resp.full` keeps the document as sent."""
    if isinstance(node, dict):
        return {k: _strip(v, plain) for k, v in node.items()
                if not (k == "via" or (k == "requires" and v == []) or (plain and k == "ecosystem" and v == "plain")
                        or (k in ("accepted_until", "amended_day", "withdrawn_day") and v is None))}
    if isinstance(node, list):
        return [_strip(v, plain) for v in node]
    return node


class Resp:
    def __init__(self, status, text, headers, elapsed, normalise=True):
        self.status, self.text, self.headers, self.elapsed = status, text, headers, elapsed
        try:
            self.full = json.loads(text) if text else None
        except ValueError:
            self.full = None
        if normalise:
            self.raw, self.json = _strip(self.full, False), _strip(self.full, True)
        else:
            self.raw = self.json = self.full

    @property
    def code(self):
        e = (self.json or {}).get("error") if isinstance(self.json, dict) else None
        return e.get("code") if isinstance(e, dict) else None

    def __repr__(self):
        return f"<{self.status} {self.text[:300]}>"


def call(method, path, token=None, body=None, key=AUTO, headers=None, raw=None, timeout=5.0,
         auth=None):
    """One HTTP request on a fresh connection. `body` is JSON-encoded; `raw` sends bytes as is.
    POSTs get a fresh Idempotency-Key unless key is NOKEY or a string."""
    h = dict(headers or {})
    if auth is not None:
        h["Authorization"] = auth
    elif token is not None:
        h["Authorization"] = f"Bearer {token}"
    if method == "POST" and key is not NOKEY and "Idempotency-Key" not in h:
        h["Idempotency-Key"] = uid() if key is AUTO else key
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    t0 = time.monotonic()
    c = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        return Resp(r.status, text, dict(r.getheaders()), time.monotonic() - t0, normalise=not path.startswith("/_test/"))
    finally:
        c.close()


def get(path, token=None, **kw):
    return call("GET", path, token, **kw)


def post(path, token, body, **kw):
    return call("POST", path, token, body, **kw)


# ---------- fixtures -------------------------------------------------------------------------

def fleet(**over):
    body = {
        "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
    }
    body.update(over)
    return body


def reset(body=None, timeout=10.0):
    r = call("POST", "/_test/reset", body=fleet() if body is None else body, key=NOKEY, timeout=timeout)
    return r


def release(pkg, ver, day=0, **kw):
    return post("/releases", kw.pop("token", FEED), {"package": pkg, "version": ver, "day": day}, **kw)


def advisory(aid, pkg, ranges, sev=50, lik=100, day=0, **kw):
    return post("/advisories", kw.pop("token", FEED),
                {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                 "likelihood": lik, "day": day}, **kw)


def rng(introduced, fixed):
    return {"introduced": introduced, "fixed": fixed}


def pk(**running):
    return [{"package": p.replace("_", "-"), "version": v} for p, v in sorted(running.items())]


def scan(dep, packages, day=0, **kw):
    return post(f"/deployments/{dep}/scans", kw.pop("token", SCAN), {"day": day, "packages": packages}, **kw)


def exploited(aid, day=0, **kw):
    return post(f"/advisories/{aid}/exploited", kw.pop("token", FEED), {"day": day}, **kw)


def plan(day, slots, **kw):
    return post("/plans", kw.pop("token", OPS), {"day": day, "slots": slots}, **kw)


def change(dep, day, **fields):
    return post(f"/deployments/{dep}/changes", OPS, {"day": day, **fields})


def exposures(token=OPS, **params):
    q = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items())
    return get("/exposures" + ("?" + q if q else ""), token)


def all_exposures(token=OPS, **params):
    r = exposures(token, **params)
    assert r.status == 200, r
    return r.json["exposures"]


def summary():
    r = get("/summary", OPS)
    assert r.status == 200, r
    return r.json


def deployment(dep, token=OPS):
    return get(f"/deployments/{dep}", token)


def ok(r, status, code=None):
    assert r.status == status and (code is None or r.code == code), f"want {status} {code or ''}, got {r!r}"
    return r


# ---------- stage 2: ecosystems, yanks, freezes -------------------------------------------------

ECOS = ("plain", "wren", "heron", "crane")


def _e(eco, d):
    """Add "ecosystem" to a body unless eco is None (then the key is left out, meaning plain)."""
    return d if eco is None else {"ecosystem": eco, **d}


def releasee(eco, pkg, ver, day=0, **kw):
    return post("/releases", kw.pop("token", FEED), _e(eco, {"package": pkg, "version": ver, "day": day}), **kw)


def advisorye(aid, eco, pkg, ranges, sev=50, lik=100, day=0, **kw):
    return post("/advisories", kw.pop("token", FEED),
                _e(eco, {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
                         "likelihood": lik, "day": day}), **kw)


def scane(dep, running, day=0, **kw):
    """running: list of (eco, pkg, version) triples; eco None leaves the key out."""
    pkgs = [_e(e, {"package": p, "version": v}) for e, p, v in running]
    return post(f"/deployments/{dep}/scans", kw.pop("token", SCAN), {"day": day, "packages": pkgs}, **kw)


def yank(eco, pkg, ver, day=0, **kw):
    return post("/yanks", kw.pop("token", FEED), _e(eco, {"package": pkg, "version": ver, "day": day}), **kw)


def freeze(dep, frm, until, day=0, **kw):
    return post("/freezes", kw.pop("token", OPS), {"deployment_id": dep, "from": frm, "until": until, "day": day}, **kw)


def upgrades(resp):
    return resp.raw["plan"]["upgrades"]


def exposures_raw(token=OPS, **params):
    r = exposures(token, **params)
    assert r.status == 200, r
    return r.raw["exposures"]


# ---------- stage 3: requirements, via, as_of -----------------------------------------------------

def req(pkg, introduced=None, fixed=None):
    return {"package": pkg, "range": {"introduced": introduced, "fixed": fixed}}


def releasew(eco, pkg, ver, requires=None, day=0, **kw):
    """A release with requirements: requires is a list of (package, introduced, fixed) or ready-made dicts;
    None leaves the key out."""
    body = _e(eco, {"package": pkg, "version": ver, "day": day})
    if requires is not None:
        body["requires"] = [r if isinstance(r, dict) else req(*r) for r in requires]
    return post("/releases", kw.pop("token", FEED), body, **kw)


def full_exposures(token=OPS, **params):
    """Every exposure row as sent (via included), all pages."""
    out, after = [], None
    while True:
        q = {"limit": 500, **params, **({"after": after} if after else {})}
        r = exposures(token, **q)
        assert r.status == 200, r
        out += r.full["exposures"]
        if not r.full["has_more"]:
            return out
        after = f'{out[-1]["deployment_id"]}/{out[-1]["advisory_id"]}'


def as_of(day, **params):
    return full_exposures(as_of=day, **params)


def summary_at(day, token=OPS):
    return get(f"/summary?as_of={day}", token)


def deployment_at(dep, day, token=OPS):
    return get(f"/deployments/{dep}?as_of={day}", token)


def seed_basic(day=0):
    """libz 1.0.0 1.1.0 1.2.0 1.3.0 released; A1 covers [1.0.0,1.2.0); d1 runs libz 1.0.0 -> one exposure."""
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        ok(release("libz", v, day), 201)
    ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 75, 100, day), 201)
    ok(scan("d1", pk(libz="1.0.0"), day), 200)


# ---------- concurrency helper -----------------------------------------------------------------

def parallel(thunks, workers=50):
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(t) for t in thunks]
        return [f.result() for f in futs]


# ---------- container control --------------------------------------------------------------

def _docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def wait_healthy(limit=60.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        try:
            if call("GET", "/health", timeout=2).status == 200:
                return time.monotonic() - t0
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"no healthy /health within {limit:.0f}s")


def kill_and_start():
    """SIGKILL the container (no shutdown), start it again, wait for health. Returns seconds."""
    if not CONTAINER:
        raise unittest.SkipTest("EXPOSURE_CONTAINER not set")
    _docker("kill", CONTAINER)
    _docker("start", CONTAINER)
    return wait_healthy()


def graceful_restart():
    if not CONTAINER:
        raise unittest.SkipTest("EXPOSURE_CONTAINER not set")
    _docker("restart", CONTAINER)
    return wait_healthy()


# ---------- base test case --------------------------------------------------------------

class T(unittest.TestCase):
    RESET = True

    def setUp(self):
        if self.RESET:
            ok(reset(), 204)

    # compact assertions
    def s(self, r, status, code=None):
        self.assertTrue(r.status == status and (code is None or r.code == code),
                        f"want {status} {code or ''}, got {r!r}")
        return r


# ---------- stage 4: amendments, withdrawals, since, known, acceptances ---------------------------------------

def amend(aid, day, token=FEED, **fields):
    key = fields.pop("key", AUTO)
    return post(f"/advisories/{aid}/amendments", token, {"day": day, **fields}, key=key)


def withdraw(aid, day, token=FEED, **kw):
    key = kw.pop("key", AUTO)
    return post(f"/advisories/{aid}/withdrawal", token, {"day": day, **kw}, key=key)


def flag(aid, day, since=None, token=FEED, **kw):
    key = kw.pop("key", AUTO)
    body = {"day": day, **({} if since is None else {"since": since})}
    return post(f"/advisories/{aid}/exploited", token, body, key=key)


def accept(dep, aid, until, day, token=OPS, **kw):
    key = kw.pop("key", AUTO)
    return post("/acceptances", token, {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day, **kw}, key=key)


def advisory_get(aid, token=OPS):
    return get(f"/advisories/{aid}", token)


def known_exposures(as_of_day, known_day, token=OPS, **params):
    return full_exposures(token, as_of=as_of_day, known=known_day, **params)


def summary_known(as_of_day, known_day, token=OPS):
    return get(f"/summary?as_of={as_of_day}&known={known_day}", token)


def curl_batch(reqs, timeout=30):
    """Fifty (or any number of) GETs in flight as separate curl processes, so the client's own interpreter does not add to the
    time: reqs = [(path, token)], returns [(status, seconds as curl measured it)]."""
    procs = []
    for path, tok in reqs:
        procs.append(subprocess.Popen(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "-m", str(timeout),
                                       "-H", f"Authorization: Bearer {tok}", f"http://{HOST}:{PORT}{path}"],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True))
    out = []
    for p in procs:
        text, _ = p.communicate()
        code, secs = (text.split() + ["0", "0"])[:2]
        out.append((int(code), float(secs)))
    return out
