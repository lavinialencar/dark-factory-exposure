"""Stage 2 state transfer: L113-L115. An export of the frozen stage-1 service (image built from tag stage-1-final) is
imported into this service; and the stage-2 export round trip, with yanks and freezes."""
import copy
import random
import subprocess

from lib import *
import test_transfer as t1
from test_persistence import snapshot

S1_IMAGE = os.environ.get("EXPOSURE_S1_IMAGE", "")
S1_PORT = 18490
S1_NAME = "exposure-verify3-s1"
S1_URL = f"http://127.0.0.1:{S1_PORT}"


def docker(*a, timeout=120):
    return subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)


def start_s1():
    docker("rm", "-f", S1_NAME)
    r = docker("run", "-d", "--name", S1_NAME, "-p", f"{S1_PORT}:{S1_PORT}", "-e", f"PORT={S1_PORT}", S1_IMAGE)
    if r.returncode:
        raise AssertionError(r.stderr)
    deadline = time.monotonic() + 60
    with target(S1_URL):
        while time.monotonic() < deadline:
            try:
                if call("GET", "/health", timeout=2).status == 200:
                    return
            except OSError:
                time.sleep(0.3)
    raise AssertionError("stage-1 image did not become healthy")


def stop_s1():
    docker("rm", "-f", S1_NAME)


def replay(name):
    """The request that was made, with the credentials that are valid after the quarter (OPS for token calls, feed-2 for the feed)."""
    method, path, token, body, key = t1.KEYS[name]
    if name.startswith("tok"):
        token = OPS
    elif path.startswith("/releases") or path.startswith("/advisories"):
        token = "feed-2"
    return call(method, path, token, body, key=key)


def comparable(item):
    """(status, json) with plans reduced to what two different planners must agree on."""
    status, js = item
    if isinstance(js, dict) and "plan" in js:
        return status, {"plan": {"day": js["plan"]["day"], "slots": js["plan"]["slots"]}}
    return status, js


def wire(r):
    return r.status, r.json


@unittest.skipUnless(S1_IMAGE, "EXPOSURE_S1_IMAGE not set (run.py builds it from tag stage-1-final)")
class FromStage1(T):
    RESET = False

    def setUp(self):
        stop_s1()

    def tearDown(self):
        stop_s1()

    def make_export(self):
        """Run the stage-1 quarter on the frozen service; return (document, replies, snapshot, probe responses)."""
        start_s1()
        with target(S1_URL):
            ok(reset(), 204)
            t1.build()
            replies = {name: replay(name) for name in sorted(t1.KEYS)}
            doc = call("GET", "/_test/export", key=NOKEY).raw
            snap = snapshot()
            texts = {n: (r.status, r.text) for n, r in replies.items()}
            probe_s1 = t1.probe()
        stop_s1()
        return doc, texts, snap, probe_s1

    def test_L113_stage1_export_imports_and_the_quarter_continues(self):
        doc, texts, snap, probe_s1 = self.make_export()
        ok(reset(fleet(feed_token="other")), 204)
        ok(release("zz", "1.0.0", 77, token="other"), 201)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(snapshot(), snap)                                 # every record, as the stage-1 service showed it
        probe_s2 = t1.probe()
        self.assertEqual(len(probe_s1), len(probe_s2))
        for i, (a, b) in enumerate(zip(probe_s1, probe_s2)):
            self.assertEqual(comparable(wire_item(b)), comparable(wire_item(a)), f"probe request #{i}")
        self.s(get("/health"), 200)

    def test_L113_exposures_and_ids_after_import_are_plain(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        es = exposures_raw()
        self.assertTrue(es)
        self.assertTrue(all(e["ecosystem"] == "plain" for e in es))
        d = deployment("d1").raw["deployment"]
        self.assertTrue(all(p["ecosystem"] == "plain" for p in d["packages"]))
        self.assertEqual([e["opened_day"] for e in es if (e["deployment_id"], e["advisory_id"]) == ("d1", "A1")], [3])
        self.assertEqual([e["opened_day"] for e in es if (e["deployment_id"], e["advisory_id"]) == ("d2", "A1")], [12])
        # a stage-2 feature works on imported plain packages
        ok(freeze("d1", 30, 40, 30, token=OPS), 201)
        ok(yank(None, "libz", "2.0.0", 30, token="feed-2"), 200)

    def test_L114_stored_responses_repeat_exactly(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        for name, (status, text) in sorted(texts.items()):
            again = replay(name)
            self.assertEqual(again.status, status, name)
            self.assertEqual(json.loads(text), json.loads(again.text), f"{name}: the response is the stored one, as written")
            self.assertNotIn("ecosystem", again.text, f"{name}: a stage-1 response gains no ecosystem fields")
            self.assertEqual(again.text, text, f"{name}: byte for byte")

    def test_L114_stored_refusals_repeat(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        method, path, token, body, key = t1.KEYS["stale"]
        again = call(method, path, "feed-2", body, key=key)
        self.assertEqual((again.status, again.code), (409, "stale_time"))
        self.assertEqual(again.text, texts["stale"][1])
        # the same key with another body is still a reuse
        self.s(call("POST", "/releases", "feed-2", {"package": "libz", "version": "9.9.9", "day": 99}, key=key), 409, "idempotency_key_reuse")

    def test_L113_the_continued_quarter_follows_the_rules(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.s(release("libz", "1.0.0", 16, token="feed-2"), 409, "already_released")
        self.s(release("libz", "8.0.0", 3, token="feed-2"), 409, "stale_time")
        self.s(plan(16, 3), 409, "already_planned")
        self.s(post("/tokens", OPS, {"team_id": "t2", "token": FEED, "day": 16}), 409, "token_taken")
        self.s(release("libz", "1.0.0", 16, token=FEED), 401)
        self.assertEqual(summary()["day"], 16)
        r = ok(release("libz", "8.0.0", 16, token="feed-2"), 201)
        self.assertEqual(r.raw["release"]["ecosystem"], "plain")
        ok(releasee("heron", "libz", "9.0", 17, token="feed-2"), 201)
        ok(plan(17, 3), 201)

    def test_L149_as_of_has_the_same_floor_after_a_stage1_import(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        h = summary()["day"]
        self.assertEqual(h, 16)
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for d in (0, 1, 8, 15):
                self.s(get(f"{path}?as_of={d}", OPS), 422, "validation_failed")
            self.s(get(f"{path}?as_of=16", OPS), 200)
            self.s(get(f"{path}?as_of=17", OPS), 422, "validation_failed")
        self.assertEqual(full_exposures(as_of=16), full_exposures())
        self.assertEqual(summary_at(16).full, get("/summary", OPS).full)
        ok(release("libz", "8.8.8", 20, token="feed-2"), 201)
        self.s(get("/summary?as_of=15", OPS), 422, "validation_failed")
        self.assertEqual(summary_at(19).full["day"], 19)
        self.assertEqual(full_exposures(as_of=16), full_exposures(as_of=19))

    def test_L115_edited_or_foreign_documents_are_refused_after_a_stage1_import(self):
        doc, texts, snap, _ = self.make_export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        before = snapshot()
        rnd = random.Random(115)
        leaves = list(t1.leaves(doc))
        refused = 0
        for p in rnd.sample(leaves, min(20, len(leaves))):
            d = copy.deepcopy(doc)
            parent, key = t1.at(d, p[:-1]), p[-1]
            v = parent[key]
            parent[key] = (not v) if isinstance(v, bool) else v + 1 if isinstance(v, int) else v + "x" if isinstance(v, str) else "x"
            r = call("POST", "/_test/import", None, d, key=NOKEY)
            self.assertEqual(r.status, 422, f"edited at {p}")
            refused += 1
        for raw in (b"{}", b"[]", b'{"teams":[]}', b"null", b"{"):
            self.s(call("POST", "/_test/import", None, raw=raw, key=NOKEY), 422)
        self.assertEqual(snapshot(), before)


def wire_item(r):
    return r


class RoundTrip(T):
    def build2(self):
        ok(releasee("wren", "libz", "1.0.0", 1), 201)
        ok(releasee("wren", "libz", "1.1.0", 1), 201)
        ok(releasee("wren", "libz", "1.2.0", 1), 201)
        ok(releasee("heron", "libz", "2.0", 1), 201)
        ok(releasee("heron", "libz", "2.1", 1), 201)
        ok(releasee("crane", "libz", "1.0-1", 1), 201)
        ok(releasee("crane", "libz", "1.0-2", 1), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")], 95, 400, 2), 201)
        ok(advisorye("A2", "heron", "libz", [rng("2.0.0", "2.1")], 50, 100, 2), 201)
        ok(advisorye("A3", "crane", "libz", [rng("1.0", "1.0-2")], 75, 100, 2), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0"), ("heron", "libz", "2.0")], 3), 200)
        ok(scane("d2", [("crane", "libz", "1.0-1"), ("wren", "libz", "1.0.0")], 3), 200)
        ok(scane("d3", [("heron", "libz", "2.0.0.0")], 4), 200)
        ok(exploited("A1", 5), 200)
        ok(yank("wren", "libz", "1.1.0", 6), 200)
        ok(freeze("d1", 14, 17, 6), 201)
        ok(freeze("d2", 7, 7, 6, token=T1), 201)
        ok(change("d3", 7, criticality=2, windows=[0, 1, 2]), 200)
        ok(post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 7}), 200)
        ok(plan(7, 3), 201)

    def probe2(self):
        out = []

        def go(*a, **k):
            r = call(*a, **k)
            out.append((r.status, r.raw))
        go("POST", "/yanks", "feed-2", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 12})     # already_yanked
        go("POST", "/yanks", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 12})          # 401
        go("POST", "/releases", "feed-2", {"ecosystem": "wren", "package": "libz", "version": "1.0.0+x", "day": 12})  # already_released
        go("POST", "/plans", OPS, {"day": 11, "slots": 3})                      # already_planned
        for day in (12, 14, 15, 17, 21, 22):
            go("POST", "/plans", OPS, {"day": day, "slots": 5})
        go("GET", "/exposures", OPS)
        go("GET", "/exposures?ecosystem=wren", OPS)
        go("GET", "/summary", OPS)
        for d in ("d1", "d2", "d3"):
            go("GET", f"/deployments/{d}", OPS)
        go("POST", "/freezes", T1, {"deployment_id": "d1", "from": 25, "until": 26, "day": 22})
        go("POST", "/freezes", T2, {"deployment_id": "d1", "from": 25, "until": 26, "day": 22})
        go("POST", "/tokens", OPS, {"team_id": "t1", "token": FEED, "day": 22})
        return out

    def test_L115_stage2_round_trip_is_exact(self):
        self.build2()
        before = snapshot()
        keyed = []
        for i, (path, tok, body) in enumerate([
                ("/freezes", OPS, {"deployment_id": "d3", "from": 20, "until": 21, "day": 11}),
                ("/yanks", "feed-2", {"ecosystem": "crane", "package": "libz", "version": "1.0-2", "day": 11}),
                ("/plans", OPS, {"day": 11, "slots": 2}),
                ("/yanks", "feed-2", {"ecosystem": "crane", "package": "libz", "version": "9", "day": 11})]):
            k = uid()
            r = call("POST", path, tok, body, key=k)
            keyed.append((path, tok, body, k, r.status, r.raw))
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).raw
        first = self.probe2()
        ok(reset(fleet(feed_token="zz")), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(snapshot(), before)
        for path, tok, body, k, status, raw in keyed:
            again = call("POST", path, tok, body, key=k)
            self.assertEqual((again.status, again.raw), (status, raw), path)
        # the quarter continues exactly as on the exporting service
        second = self.probe2()
        self.assertEqual(second, first)

    def test_L115_round_trip_after_kill(self):
        self.build2()
        doc = call("GET", "/_test/export", key=NOKEY).raw
        before = snapshot()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        kill_and_start()
        self.assertEqual(snapshot(), before)
        self.s(yank("wren", "libz", "1.1.0", 7, token="feed-2"), 409, "already_yanked")
        self.s(freeze("d1", 8, 9, 7), 201)

    def test_L115_edited_stage2_exports_are_refused(self):
        self.build2()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).raw
        rnd = random.Random(1150)
        leaves = list(t1.leaves(doc))
        for p in rnd.sample(leaves, min(25, len(leaves))):
            d = copy.deepcopy(doc)
            parent, key = t1.at(d, p[:-1]), p[-1]
            v = parent[key]
            parent[key] = (not v) if isinstance(v, bool) else v + 1 if isinstance(v, int) else v + "x" if isinstance(v, str) else "x"
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        conts = [(p, c) for p, c in t1.containers(doc) if c]
        for p, c in rnd.sample(conts, min(12, len(conts))):
            d = copy.deepcopy(doc)
            node = t1.at(d, p)
            if isinstance(node, dict):
                del node[next(iter(node))]
            else:
                node.pop()
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        for raw in (b"{}", b"[]", b"null", b"{", b'{"format": 1}'):
            self.s(call("POST", "/_test/import", None, raw=raw, key=NOKEY), 422)
        self.assertEqual(snapshot(), before)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        self.assertEqual(snapshot(), before)

    def test_L115_reformatted_document_imports(self):
        self.build2()
        before = snapshot()
        doc = call("GET", "/_test/export", key=NOKEY).raw
        ok(reset(), 204)
        self.s(call("POST", "/_test/import", None, raw=json.dumps(doc, indent=2, sort_keys=True).encode(), key=NOKEY), 204)
        self.assertEqual(snapshot(), before)
