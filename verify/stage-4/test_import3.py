"""Stage 3 state transfer: L147-L150. An export of the frozen stage-2 service (image built from tag stage-2-final) is
imported here; as_of has a floor after an import; a stage-3 export keeps the whole history."""
import copy
import random
import subprocess

from lib import *
import test_transfer as t1
from test_asof import Played, random_history
from test_upgrade import RoundTrip, comparable, docker
from test_persistence import snapshot
from test_requires import rel_body, put, entry

S2_IMAGE = os.environ.get("EXPOSURE_S2_IMAGE", "")
S2_PORT = 18491
S2_NAME = "exposure-verify3-s2"
S2_URL = f"http://127.0.0.1:{S2_PORT}"


def start_s2():
    docker("rm", "-f", S2_NAME)
    r = docker("run", "-d", "--name", S2_NAME, "-p", f"{S2_PORT}:{S2_PORT}", "-e", f"PORT={S2_PORT}", S2_IMAGE)
    if r.returncode:
        raise AssertionError(r.stderr)
    deadline = time.monotonic() + 60
    with target(S2_URL):
        while time.monotonic() < deadline:
            try:
                if call("GET", "/health", timeout=2).status == 200:
                    return
            except OSError:
                time.sleep(0.3)
    raise AssertionError("stage-2 image did not become healthy")


def stop_s2():
    docker("rm", "-f", S2_NAME)


def highest_day():
    return get("/summary", OPS).full["day"]


@unittest.skipUnless(S2_IMAGE, "EXPOSURE_S2_IMAGE not set (run.py builds it from tag stage-2-final)")
class FromStage2(T):
    RESET = False

    def setUp(self):
        stop_s2()

    def tearDown(self):
        stop_s2()

    KEYED = [("/freezes", OPS, {"deployment_id": "d3", "from": 20, "until": 21, "day": 11}),
             ("/yanks", "feed-2", {"ecosystem": "crane", "package": "libz", "version": "1.0-2", "day": 11}),
             ("/plans", OPS, {"day": 11, "slots": 2}),
             ("/yanks", "feed-2", {"ecosystem": "crane", "package": "libz", "version": "9", "day": 11}),
             ("/releases", "feed-2", {"ecosystem": "wren", "package": "libz", "version": "1.3.0", "day": 11}),
             ("/releases", "feed-2", {"ecosystem": "wren", "package": "libz", "version": "1.3.0+x", "day": 11}),
             ("/advisories", "feed-2", {"advisory_id": "A9", "ecosystem": "wren", "package": "libz",
                                         "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 10, "likelihood": 5, "day": 11})]

    def make_export(self):
        start_s2()
        with target(S2_URL):
            ok(reset(), 204)
            RoundTrip.build2(None)
            keyed = []
            for path, tok, body in self.KEYED:
                k = uid()
                r = call("POST", path, tok, body, key=k)
                keyed.append((path, tok, body, k, r.status, r.text))
            doc = call("GET", "/_test/export", key=NOKEY).full
            snap = snapshot()
            h = highest_day()
            probe = RoundTrip.probe2(None)
        stop_s2()
        return doc, keyed, snap, h, probe

    def import_it(self, doc):
        ok(reset(fleet(feed_token="other")), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)

    def test_L147_stage2_export_is_accepted_and_the_state_is_the_same(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        self.assertEqual(snapshot(), snap)
        self.assertEqual(highest_day(), 11)

    def test_L147_earlier_responses_repeat_exactly_in_the_stage2_shape(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        for path, tok, body, k, status, text in keyed:
            again = call("POST", path, tok, body, key=k)
            self.assertEqual(again.status, status, path)
            self.assertEqual(again.text, text, f"{path}: byte for byte")
        rel = [t for p, _, _, _, s, t in keyed if p == "/releases"][0]
        self.assertNotIn("requires", rel)                        # the stage-2 shape has no requires
        # the same key with another body is still a reuse
        path, tok, body, k, status, text = keyed[4]
        self.s(call("POST", path, tok, {**body, "version": "1.9.9"}, key=k), 409, "idempotency_key_reuse")

    def test_L147_releases_require_nothing_and_ecosystems_are_kept(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        self.s(put(rel_body("wren", "libz", "1.0.0", [entry("heron-lib")], day=12), token="feed-2"), 409, "already_released")
        es = full_exposures()
        self.assertTrue(es)
        self.assertEqual({e["ecosystem"] for e in es} <= {"wren", "heron", "crane"}, True)
        for e in es:
            self.assertEqual(e["via"], [e["package"]], e)         # nothing requires anything
        d = get("/deployments/d1", OPS).full["deployment"]
        self.assertEqual({p["ecosystem"] for p in d["packages"]}, {"wren", "heron"})

    def test_L147_the_quarter_continues(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        for i, (a, b) in enumerate(zip(probe, RoundTrip.probe2(None))):
            self.assertEqual(comparable(b), comparable(a), f"probe request #{i}")
        ok(post("/releases", "feed-2", {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 30,
                                         "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}]}), 201)
        ok(scane("d1", [("wren", "app", "1.0.0"), ("wren", "libz", "1.0.0")], 31), 200)
        self.assertIn(["app"], [e["via"] for e in full_exposures() if e["deployment_id"] == "d1" and e["package"] == "libz"])

    def test_L147_yanks_and_freezes_still_bind_plans(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        for day in (12, 13, 14, 15, 16):
            ups = upgrades(ok(plan(day, 20), 201))
            self.assertNotIn(("wren", "libz", "1.1.0"), [(u["ecosystem"], u["package"], u["version"]) for u in ups])
            if 14 <= day <= 17:
                self.assertNotIn("d1", [u["deployment_id"] for u in ups])
            self.assertNotIn(("crane", "1.0-2"), [(u["ecosystem"], u["version"]) for u in ups])

    def test_L148_as_of_below_the_highest_recorded_day_is_refused(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        self.assertEqual(h, 11)
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for d in (0, 1, 5, 10):
                self.s(get(f"{path}?as_of={d}", OPS), 422, "validation_failed")
            self.s(get(f"{path}?as_of=11", OPS), 200)
            self.s(get(f"{path}?as_of=12", OPS), 422, "validation_failed")
        self.s(get("/exposures?as_of=10", T1), 422, "validation_failed")

    def test_L148_as_of_the_recorded_day_is_the_imported_state(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        now = (full_exposures(), get("/summary", OPS).full, get("/deployments/d1", OPS).full)
        ok(releasee("wren", "tick", "1.0.0", 20, token="feed-2"), 201)
        ok(scane("d3", [("wren", "libz", "1.0.0")], 21), 200)
        self.assertEqual(full_exposures(as_of=11), now[0])
        self.assertEqual(summary_at(11).full, now[1])
        self.assertEqual(deployment_at("d1", 11).full, now[2])
        self.s(get("/summary?as_of=10", OPS), 422, "validation_failed")      # the floor stays
        self.s(get("/summary?as_of=15", OPS), 200)
        self.assertEqual(full_exposures(as_of=15), now[0])
        self.assertEqual(summary_at(15).full["day"], 15)

    def test_L148_requests_on_the_floor_day_after_the_import_are_part_of_that_day(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        ok(scane("d3", [], 11), 200)
        self.assertEqual(deployment_at("d3", 11).full["deployment"]["packages"], [])
        self.assertEqual(deployment_at("d3", 11).full["deployment"]["last_scan_day"], 11)

    def test_L150_edited_stage2_documents_are_refused(self):
        doc, keyed, snap, h, probe = self.make_export()
        self.import_it(doc)
        before = snapshot()
        rnd = random.Random(1500)
        leaves = list(t1.leaves(doc))
        for p in rnd.sample(leaves, min(25, len(leaves))):
            d = copy.deepcopy(doc)
            parent, key = t1.at(d, p[:-1]), p[-1]
            v = parent[key]
            parent[key] = (not v) if isinstance(v, bool) else v + 1 if isinstance(v, int) else v + "x" if isinstance(v, str) else "x"
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        self.assertEqual(snapshot(), before)
        self.assertEqual(highest_day(), 11)


class RoundTrip3(Played):
    """A stage-3 export keeps the full history."""

    def setUp(self):
        self.start()

    def history(self, seed=1500):
        rnd = random.Random(seed)
        random_history(rnd, self, days=12)

    def every_read(self):
        out = {"now": (full_exposures(), get("/summary", OPS).full)}
        for d in range(self.h.highest + 1):
            out[d] = (full_exposures(OPS, as_of=d), summary_at(d).full,
                      [deployment_at(x, d).full for x in ("d1", "d2", "d3")],
                      full_exposures(T1, as_of=d))
        return out

    def test_L150_as_of_answers_the_same_after_import(self):
        for seed in (1500, 1501, 1502):
            self.start()
            self.history(seed)
            before = self.every_read()
            doc = call("GET", "/_test/export", key=NOKEY).full
            ok(reset(fleet(feed_token="other")), 204)
            ok(releasee("wren", "libz", "1.0.0", 5, token="other"), 201)
            self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
            self.assertEqual(self.every_read(), before, f"seed {seed}")
            self.check_all()

    def test_L150_history_survives_a_kill(self):
        self.history(1503)
        before = self.every_read()
        kill_and_start()
        self.assertEqual(self.every_read(), before)
        doc = call("GET", "/_test/export", key=NOKEY).full
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        kill_and_start()
        self.assertEqual(self.every_read(), before)

    def test_L150_the_quarter_continues_after_import(self):
        self.history(1504)
        doc = call("GET", "/_test/export", key=NOKEY).full
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        top = self.h.highest
        self.rel("wren", "late", "1.0.0", day=top + 2)
        self.adv("ALATE", "wren", "late", [rng(None, None)], 60, day=top + 2)
        self.scan_("d1", [("wren", "late", "1.0.0")], top + 3)
        self.rel("wren", "tock", "1.0.0", day=top + 5)
        self.check_all()

    def test_L150_edited_documents_are_refused_and_change_nothing(self):
        self.history(1505)
        doc = call("GET", "/_test/export", key=NOKEY).full
        before = self.every_read()
        rnd = random.Random(1505)
        leaves = list(t1.leaves(doc))
        for p in rnd.sample(leaves, min(40, len(leaves))):
            d = copy.deepcopy(doc)
            parent, key = t1.at(d, p[:-1]), p[-1]
            v = parent[key]
            parent[key] = (not v) if isinstance(v, bool) else v + 1 if isinstance(v, int) else v + "x" if isinstance(v, str) else "x"
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        conts = [(p, c) for p, c in t1.containers(doc) if c]
        for p, c in rnd.sample(conts, min(20, len(conts))):
            d = copy.deepcopy(doc)
            node = t1.at(d, p)
            if isinstance(node, dict):
                del node[next(iter(node))]
            else:
                node.pop()
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        for raw in (b"{}", b"[]", b"null", b"{", b'{"format": 3}', b'"x"', b"1"):
            self.s(call("POST", "/_test/import", None, raw=raw, key=NOKEY), 422)
        self.assertEqual(self.every_read(), before)

    def test_L150_a_stage3_document_with_history_removed_is_refused(self):
        self.history(1506)
        doc = call("GET", "/_test/export", key=NOKEY).full
        before = self.every_read()
        text = json.dumps(doc)
        # truncating the document, or dropping its last top-level key, must not be accepted
        self.s(call("POST", "/_test/import", None, raw=text[: len(text) // 2].encode(), key=NOKEY), 422)
        if isinstance(doc, dict) and len(doc) > 1:
            d = dict(doc)
            d.pop(list(d)[-1])
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        self.assertEqual(self.every_read(), before)
