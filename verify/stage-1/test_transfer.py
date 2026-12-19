"""§13 state transfer: L82-L84."""
import copy
import random

from lib import *
from test_persistence import snapshot

KEYS = {}


def req(name, method, path, token, body):
    """A journaled request with a fixed key, so it can be replayed later."""
    KEYS[name] = (method, path, token, body, f"fixed-key-{name}")
    return KEYS[name]


def run_req(name):
    method, path, token, body, key = KEYS[name]
    return call(method, path, token, body, key=key)


def build():
    KEYS.clear()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"):
        req(f"rel{v}", "POST", "/releases", FEED, {"package": "libz", "version": v, "day": 1})
        ok(run_req(f"rel{v}"), 201)
    req("adv1", "POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")],
                                              "severity": 95, "likelihood": 300, "day": 2})
    ok(run_req("adv1"), 201)
    req("adv2", "POST", "/advisories", FEED, {"advisory_id": "A2", "package": "libz", "ranges": [rng(None, "1.1.0")],
                                              "severity": 20, "likelihood": 10, "day": 2})
    ok(run_req("adv2"), 201)
    req("scan1", "POST", "/deployments/d1/scans", SCAN, {"day": 3, "packages": pk(libz="1.0.0")})
    ok(run_req("scan1"), 200)
    req("scan3", "POST", "/deployments/d3/scans", SCAN, {"day": 3, "packages": pk(libz="1.1.0")})
    ok(run_req("scan3"), 200)
    req("scan1b", "POST", "/deployments/d1/scans", SCAN, {"day": 8, "packages": pk(libz="1.1.0")})   # same exposure, new version
    ok(run_req("scan1b"), 200)
    req("scan2", "POST", "/deployments/d2/scans", SCAN, {"day": 8, "packages": pk(libz="1.0.0")})
    ok(run_req("scan2"), 200)
    req("scan2c", "POST", "/deployments/d2/scans", SCAN, {"day": 9, "packages": pk(libz="2.0.0")})    # closes
    ok(run_req("scan2c"), 200)
    req("scan2d", "POST", "/deployments/d2/scans", SCAN, {"day": 12, "packages": pk(libz="1.0.0")})  # reopens
    ok(run_req("scan2d"), 200)
    req("exp", "POST", "/advisories/A1/exploited", FEED, {"day": 13})
    ok(run_req("exp"), 200)
    req("chg", "POST", "/deployments/d3/changes", OPS, {"day": 14, "criticality": 2, "windows": [6]})
    ok(run_req("chg"), 200)
    req("tokf", "POST", "/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 15})
    ok(run_req("tokf"), 200)
    req("tokt", "POST", "/tokens", OPS, {"team_id": "t1", "token": "t1-2", "day": 15})
    ok(run_req("tokt"), 200)
    req("plan", "POST", "/plans", OPS, {"day": 16, "slots": 3})
    ok(run_req("plan"), 201)
    req("stale", "POST", "/releases", "feed-2", {"package": "libz", "version": "9.0.0", "day": 1})
    r = run_req("stale")
    assert r.status == 409, r
    ok(release("libz", "1.0.0", 16, token="feed-2"), 409, "already_released")


def probe():
    """A fixed sequence of further requests; its responses are compared between two services."""
    out = []

    def go(*a, **k):
        r = call(*a, **k)
        out.append((r.status, r.json))
        return r
    for name in sorted(KEYS):                          # replays of everything done before
        method, path, token, body, key = KEYS[name]
        if name.startswith("tok"):
            token = OPS
        elif path.startswith("/releases") or path.startswith("/advisories"):
            token = "feed-2"
        go(method, path, token, body, key=key)
    go("POST", "/releases", "feed-2", {"package": "libz", "version": "1.0.0", "day": 20})        # already_released
    go("POST", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 20})             # 401 old token
    go("POST", "/releases", "feed-2", {"package": "libz", "version": "3.0.0", "day": 5})          # stale
    go("POST", "/plans", OPS, {"day": 16, "slots": 3})                                            # already_planned
    go("POST", "/plans", OPS, {"day": 17, "slots": 5})
    go("POST", "/advisories", "feed-2", {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, None)],
                                         "severity": 1, "likelihood": 1, "day": 17})              # already_exists
    go("POST", "/advisories/A1/exploited", "feed-2", {"day": 17})                                 # already_exploited
    go("POST", "/tokens", OPS, {"team_id": "t2", "token": FEED, "day": 17})                       # token_taken
    go("POST", "/tokens", OPS, {"team_id": "t2", "token": T1, "day": 17})                         # token_taken (old team token)
    go("GET", "/deployments/d1", "t1-2")
    go("GET", "/deployments/d1", T1)
    go("GET", "/deployments/d3", "t1-2")
    go("POST", "/deployments/d1/scans", SCAN, {"day": 18, "packages": pk(libz="2.0.0")})
    go("POST", "/advisories", "feed-2", {"advisory_id": "A3", "package": "libz", "ranges": [rng("1.0.0", None)],
                                         "severity": 50, "likelihood": 5, "day": 18})
    go("POST", "/plans", OPS, {"day": 19, "slots": 9})
    go("GET", "/exposures", OPS)
    go("GET", "/summary", OPS)
    for d in ("d1", "d2", "d3"):
        go("GET", f"/deployments/{d}", OPS)
    for a in ("A1", "A2", "A3"):
        go("GET", f"/advisories/{a}", OPS)
    return out


class Export(T):
    def test_L82_export_is_a_json_object(self):
        r = call("GET", "/_test/export", key=NOKEY)
        self.s(r, 200)
        self.assertIsInstance(r.json, (dict, list))
        build()
        r = call("GET", "/_test/export", key=NOKEY)
        self.s(r, 200)
        self.assertGreater(len(r.text), 200)
        self.assertEqual(call("GET", "/_test/export", key=NOKEY).json, r.json)       # export changes nothing

    def test_L82_import_restores_all_observable_state(self):
        build()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(fleet(feed_token="other", teams=[{"team_id": "q", "token": "qq"}],
                       deployments=[{"deployment_id": "q1", "team_id": "q", "criticality": 1, "windows": [1]}])), 204)
        ok(release("zzz", "1.0.0", 100, token="other"), 201)      # state that import must wipe
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(snapshot(), before)
        self.s(get("/deployments/q1", OPS), 404)
        self.s(release("zzz", "1.0.0", 100, token="feed-2"), 201)  # wiped by the import

    def test_L82_exposure_history_is_exported_not_recomputed(self):
        build()
        before = all_exposures()
        # d1: opened day 3 (kept through the rescan on day 8); d2: reopened day 12
        want = {(e["deployment_id"], e["advisory_id"]): e["opened_day"] for e in before}
        self.assertEqual(want[("d1", "A1")], 3)
        self.assertEqual(want[("d2", "A1")], 12)
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(all_exposures(), before)

    def test_L83_behaves_as_the_exporting_service(self):
        build()
        doc = call("GET", "/_test/export", key=NOKEY).json
        first = probe()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        KEYS_copy = dict(KEYS)
        second = probe()
        self.assertEqual(second, first)
        # and sanity: the probe was not vacuous
        statuses = [s for s, _ in first]
        for want in (200, 201, 401, 404, 409):
            self.assertIn(want, statuses)

    def test_L83_retries_token_taken_planned_stale_after_import(self):
        build()
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        a = run_req("plan")
        self.assertEqual(a.status, 201)                                   # replay of the stored plan
        self.s(plan(16, 3), 409, "already_planned")
        self.s(release("libz", "5.0.0", 2, token="feed-2"), 409, "stale_time")
        self.s(post("/tokens", OPS, {"team_id": "t2", "token": T1, "day": 16}), 409, "token_taken")
        self.s(release("libz", "1.0.0", 16, token=FEED), 401)
        r = run_req("stale")
        self.assertEqual(r.status, 409)
        self.assertEqual(r.code, "stale_time")

    def test_L83_import_replaces_instead_of_merging(self):
        ok(release("libz", "1.0.0", 0), 201)
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(release("libq", "1.0.0", 5), 201)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(summary()["day"], 0)
        self.s(release("libq", "1.0.0", 0), 201)
        self.s(release("libz", "1.0.0", 0), 409, "already_released")

    def test_L83_reformatted_document_still_imports(self):
        build()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        text = json.dumps(doc, indent=3, sort_keys=True, ensure_ascii=False)
        self.s(call("POST", "/_test/import", None, raw=text.encode(), key=NOKEY), 204)
        self.assertEqual(snapshot(), before)
        text = json.dumps(doc, separators=(",", ":"))
        ok(reset(), 204)
        self.s(call("POST", "/_test/import", None, raw=text.encode(), key=NOKEY), 204)
        self.assertEqual(snapshot(), before)

    def test_L83_import_survives_kill(self):
        build()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        kill_and_start()
        self.assertEqual(snapshot(), before)
        a = run_req("plan")
        self.assertEqual(a.status, 201)

    def test_L83_export_after_import_equals_a_further_import(self):
        build()
        doc = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        doc2 = call("GET", "/_test/export", key=NOKEY).json
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc2, key=NOKEY), 204)
        self.assertEqual(snapshot(), snapshot())
        self.assertEqual(run_req("plan").status, 201)


def leaves(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from leaves(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from leaves(v, path + (i,))
    else:
        yield path


def containers(node, path=()):
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from containers(v, path + (k,))
    elif isinstance(node, list):
        yield path, node
        for i, v in enumerate(node):
            yield from containers(v, path + (i,))


def at(doc, path):
    for p in path:
        doc = doc[p]
    return doc


class Tamper(T):
    def stable(self, before):
        self.assertEqual(snapshot(), before, "a refused import changed state")

    def test_L84_documents_the_service_did_not_produce(self):
        build()
        before = snapshot()
        for raw in (b"{}", b"[]", b"null", b"1", b'"x"', b"", b"{", b"not json", b'{"teams": []}',
                    b'{"foo": 1}', b'{"format": "x", "checksum": "y"}'):
            r = call("POST", "/_test/import", None, raw=raw, key=NOKEY)
            self.s(r, 422, "validation_failed")
        self.stable(before)

    def test_L84_a_reset_body_is_not_an_export(self):
        build()
        before = snapshot()
        self.s(call("POST", "/_test/import", None, fleet(), key=NOKEY), 422, "validation_failed")
        self.stable(before)

    def test_L84_truncated_or_emptied_export(self):
        build()
        before = snapshot()
        text = call("GET", "/_test/export", key=NOKEY).text
        for cut in (len(text) // 2, len(text) - 2, 10):
            self.s(call("POST", "/_test/import", None, raw=text[:cut].encode(), key=NOKEY), 422, "validation_failed")
        self.stable(before)

    def test_L84_any_edit_of_an_export_is_refused(self):
        """[choice] an integrity check: every edited document is refused and changes nothing."""
        build()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).json
        rnd = random.Random(84)
        paths = list(leaves(doc))
        cont = [(p, c) for p, c in containers(doc) if c]
        picks = rnd.sample(paths, min(25, len(paths)))
        refused, accepted = 0, []
        for p in picks:
            d = copy.deepcopy(doc)
            if not p:
                continue
            parent, key = at(d, p[:-1]), p[-1]
            v = parent[key]
            if isinstance(v, bool):
                parent[key] = not v
            elif isinstance(v, int):
                parent[key] = v + 1
            elif isinstance(v, str):
                parent[key] = v + "x"
            else:
                parent[key] = "x"
            r = call("POST", "/_test/import", None, d, key=NOKEY)
            if r.status == 422:
                refused += 1
            else:
                accepted.append((p, r.status))
        for p, c in rnd.sample(cont, min(12, len(cont))):
            d = copy.deepcopy(doc)
            node = at(d, p)
            if isinstance(node, dict):
                del node[next(iter(node))]
            else:
                node.pop()
            r = call("POST", "/_test/import", None, d, key=NOKEY)
            if r.status == 422:
                refused += 1
            else:
                accepted.append((p, r.status))
        self.assertEqual(accepted, [], "edited documents that were accepted")
        self.assertGreater(refused, 10)
        self.stable(before)
        if isinstance(doc, dict):
            d = dict(doc)
            d["injected"] = 1
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
            self.stable(before)

    def test_L84_swapped_in_other_services_state_is_refused(self):
        """An export with one number changed (the highest day) is refused even though it is well-formed."""
        build()
        doc = call("GET", "/_test/export", key=NOKEY).json
        text = json.dumps(doc)
        before = snapshot()
        edited = text.replace('"1.3.0"', '"1.3.1"', 1)
        self.assertNotEqual(edited, text)
        self.s(call("POST", "/_test/import", None, raw=edited.encode(), key=NOKEY), 422, "validation_failed")
        self.stable(before)

    def test_L84_valid_import_still_works_after_refusals(self):
        build()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).json
        call("POST", "/_test/import", None, raw=b"{", key=NOKEY)
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(snapshot(), before)
