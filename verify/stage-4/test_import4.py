"""Stage 4 state transfer: L182-L185. Exports of the frozen stage-3 (and stage-2, stage-1) services are imported here: no
history to rewrite, so scans and known have floors; and the exact stage-4 round trip, with amendments, withdrawals, late flags,
late scans, acceptances, accept order, keys."""
import copy
import random
import subprocess

from lib import *
import test_transfer as t1
import test_upgrade as u1
import test_import3 as i3
from test_asof import Played, random_history
from test_persistence import snapshot
from played4 import Played4, random_history4

S3_IMAGE = os.environ.get("EXPOSURE_S3_IMAGE", "")
S3_PORT = 18492
S3_NAME = "exposure-verify4-s3"
S3_URL = f"http://127.0.0.1:{S3_PORT}"


def start_s3():
    u1.docker("rm", "-f", S3_NAME)
    r = u1.docker("run", "-d", "--name", S3_NAME, "-p", f"{S3_PORT}:{S3_PORT}", "-e", f"PORT={S3_PORT}", S3_IMAGE)
    if r.returncode:
        raise AssertionError(r.stderr)
    deadline = time.monotonic() + 60
    with target(S3_URL):
        while time.monotonic() < deadline:
            try:
                if call("GET", "/health", timeout=2).status == 200:
                    return
            except OSError:
                time.sleep(0.3)
    raise AssertionError("stage-3 image did not become healthy")


def stop_s3():
    u1.docker("rm", "-f", S3_NAME)


def highest_day():
    return get("/summary", OPS).full["day"]


def drop_null_accepted(node):
    """The stage-3 shape has no accepted_until: compare stage-4 rows without the null one."""
    if isinstance(node, dict):
        return {k: drop_null_accepted(v) for k, v in node.items() if not (k == "accepted_until" and v is None)}
    if isinstance(node, list):
        return [drop_null_accepted(v) for v in node]
    if isinstance(node, tuple):
        return tuple(drop_null_accepted(v) for v in node)
    return node


def edit_one(d, rnd, leaves):
    p = rnd.choice(leaves)
    parent, key = t1.at(d, p[:-1]), p[-1]
    v = parent[key]
    parent[key] = (not v) if isinstance(v, bool) else v + 1 if isinstance(v, int) else v + "x" if isinstance(v, str) else "x"


class Floors:
    """After an import of a history without amendments: scans and known have the floor of the document's highest day."""

    def floors(self, h):
        d = "d1"
        for back in (1, 2, 5, 14, 15, 30):
            if h - back >= 0:
                self.s(scane(d, [], h - back), 409, "stale_time")
        for k in range(0, h):
            self.s(get(f"/exposures?as_of={k}&known={k}", OPS), 422, "validation_failed")
            self.s(get(f"/summary?as_of={k}&known={k}", OPS), 422, "validation_failed")
        self.s(get(f"/exposures?as_of={h}&known={h}", OPS), 200)
        self.s(get(f"/summary?as_of={h}&known={h}", OPS), 200)
        self.s(get(f"/exposures?as_of={h}&known={h + 1}", OPS), 422, "validation_failed")      # known above the highest
        self.s(get(f"/exposures?known={h}", OPS), 422, "validation_failed")                    # known needs as_of
        self.s(get(f"/deployments/d1?as_of={h}&known={h}", OPS), 422, "validation_failed")      # other endpoints refuse known
        self.s(scane(d, [], h), 200)                                                             # the floor day itself is open

    def after_floor(self, h, feed=FEED, as_of_floor=False):
        """The quarter then behaves as stage 4: late scans against the new highest day, amendments, known. `as_of_floor`: after a
        stage-1 or stage-2 import as_of keeps its floor (L148, L149); after a stage-3 import the imported history can be read."""
        ok(release("zq", "1.0.0", h + 3, token=feed), 201)
        ok(advisory("AZQ", "zq", [rng(None, None)], 80, 100, h + 3, token=feed), 201)
        ok(scane("d1", [(None, "zq", "1.0.0")], h + 3), 200)
        self.s(scane("d3", [], h + 2), 200)                       # 1 day late is fine now
        self.s(scane("d3", [], h - 1), 409, "stale_time")          # but never below the imported floor
        ok(amend("AZQ", h + 4, severity=10, token=feed), 200)
        ok(accept("d1", "AZQ", h + 20, h + 4), 201)
        self.s(get(f"/exposures?as_of={h + 4}&known={h + 4}", OPS), 200)
        self.s(get(f"/exposures?as_of={h}&known={h + 3}", OPS), 200)
        self.s(get(f"/exposures?as_of={h - 1}&known={h + 3}", OPS), 422 if as_of_floor else 200, "validation_failed" if as_of_floor else None)


@unittest.skipUnless(S3_IMAGE, "EXPOSURE_S3_IMAGE not set (run.py builds it from tag stage-3-final)")
class FromStage3(Floors, T):
    RESET = False

    def setUp(self):
        stop_s3()

    def tearDown(self):
        stop_s3()

    def history(self, seed, days=12):
        rnd = random.Random(seed)
        p = Played()
        p.s = self.s
        p.assertEqual = self.assertEqual
        p.assertIn = self.assertIn
        p.start()
        random_history(rnd, p, days=days)
        return p

    KEYED = i3.FromStage2.KEYED

    def make_export(self, seed=1820):
        start_s3()
        with target(S3_URL):
            ok(reset(), 204)
            p = self.history(seed)
            keyed = []
            # keyed requests whose responses must repeat exactly
            top = highest_day()
            k1, k2, k3 = uid(), uid(), uid()
            reqs = [("/releases", FEED, {"package": "keyedpkg", "version": "1.0.0", "day": top + 1}, k1),
                    ("/plans", OPS, {"day": top + 1, "slots": 2}, k2),
                    ("/deployments/d2/scans", SCAN, {"day": top + 1, "packages": []}, k3),
                    ("/deployments/d2/scans", SCAN, {"day": top - 1 if top else 0, "packages": []}, uid())]
            for path, tok, body, k in reqs:
                r = call("POST", path, tok, body, key=k)
                keyed.append((path, tok, body, k, r.status, r.text))
            doc = call("GET", "/_test/export", key=NOKEY).full
            h = highest_day()
            snap = self.every_read(h)
        stop_s3()
        return doc, keyed, snap, h

    def every_read(self, h):
        out = {"now": (full_exposures(), get("/summary", OPS).full)}
        for d in range(h + 1):
            out[d] = (full_exposures(OPS, as_of=d), summary_at(d).full,
                      [deployment_at(x, d).full for x in ("d1", "d2", "d3")], full_exposures(T1, as_of=d))
        return out

    def import_it(self, doc):
        ok(reset(fleet(feed_token="other")), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)

    def test_L182_stage3_export_is_accepted_and_history_reads_the_same(self):
        for seed in (1820, 1821):
            doc, keyed, snap, h = self.make_export(seed)
            self.import_it(doc)
            self.assertEqual(drop_null_accepted(self.every_read(h)), snap, f"seed {seed}")
            self.assertEqual(highest_day(), h)

    def test_L182_nothing_is_amended_withdrawn_or_accepted(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        for a in ("A0", "A1", "A2", "A3", "A4", "A5"):
            r = advisory_get(a)
            if r.status == 200:
                adv = r.full["advisory"] if "advisory" in r.full else r.full
                self.assertIsNone(adv.get("amended_day"), a)
                self.assertIsNone(adv.get("withdrawn_day"), a)
        for e in full_exposures():
            self.assertIsNone(e["accepted_until"])           # stage-4 rows always carry it, null here
        self.assertTrue(full_exposures())

    def test_L182_earlier_responses_repeat_in_the_stage3_shape(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        for path, tok, body, k, status, text in keyed:
            again = call("POST", path, tok, body, key=k)
            self.assertEqual(again.status, status, path)
            self.assertEqual(again.text, text, f"{path}: byte for byte")
        path, tok, body, k, status, text = keyed[0]
        self.s(call("POST", path, tok, {**body, "version": "1.9.9"}, key=k), 409, "idempotency_key_reuse")

    def test_L182_the_quarter_continues_with_stage4_requests(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        ok(release("libz", "9.9.9", h + 1), 201)
        ok(advisory("ANEW", "libz", [rng(None, "9.9.9")], 70, 100, h + 1), 201)
        ok(scane("d1", [(None, "libz", "9.9.9")], h + 2), 200)
        ok(amend("ANEW", h + 2, ranges=[rng(None, None)]), 200)
        ok(flag("ANEW", h + 3, since=h + 1), 200)
        self.assertEqual([e["advisory_id"] for e in full_exposures() if e["deployment_id"] == "d1" and e["advisory_id"] == "ANEW"], ["ANEW"])
        ok(accept("d1", "ANEW", h + 30, h + 3), 201)
        row = [e for e in full_exposures() if e["advisory_id"] == "ANEW" and e["deployment_id"] == "d1"][0]
        self.assertEqual(row["accepted_until"], h + 30)
        ok(withdraw("ANEW", h + 4), 200)
        self.assertEqual([e for e in full_exposures() if e["advisory_id"] == "ANEW"], [])

    def test_L183_scan_and_known_floors_after_a_stage3_import(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        self.floors(h)
        self.after_floor(h, as_of_floor=False)

    def test_L183_as_of_reads_of_the_imported_history_stay_allowed(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        for d in range(h + 1):
            self.s(get(f"/exposures?as_of={d}", OPS), 200)
            self.s(get(f"/summary?as_of={d}", OPS), 200)
        self.s(get(f"/exposures?as_of={h + 1}", OPS), 422, "validation_failed")

    def test_L183_the_floor_survives_a_kill(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        kill_and_start()
        self.floors(h)

    def test_L185_stage3_documents_still_import_when_edited_they_do_not(self):
        doc, keyed, snap, h = self.make_export()
        self.import_it(doc)
        before = self.every_read(h)
        parsed = doc
        leaves = list(t1.leaves(parsed))
        rnd = random.Random(1850)
        for _ in range(25):
            d = copy.deepcopy(parsed)
            edit_one(d, rnd, leaves)
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        self.assertEqual(self.every_read(h), before)


class FromOlder(Floors, T):
    """Stage-1 and stage-2 documents: the same scan and known floors, besides the as_of floor."""
    RESET = False

    def setUp(self):
        u1.stop_s1()
        i3.stop_s2()

    def tearDown(self):
        u1.stop_s1()
        i3.stop_s2()

    @unittest.skipUnless(u1.S1_IMAGE, "EXPOSURE_S1_IMAGE not set")
    def test_L184_stage1_import_has_the_scan_and_known_floors(self):
        h = self._s1()
        self.assertEqual(h, 16)
        self.floors(h)
        self.after_floor(h, feed="feed-2", as_of_floor=True)

    @unittest.skipUnless(i3.S2_IMAGE, "EXPOSURE_S2_IMAGE not set")
    def test_L184_stage2_import_has_the_scan_and_known_floors(self):
        h = self._s2()
        self.assertGreaterEqual(h, 7)
        self.floors(h)
        self.after_floor(h, feed="feed-2", as_of_floor=True)

    @unittest.skipUnless(u1.S1_IMAGE, "EXPOSURE_S1_IMAGE not set")
    def test_L184_stage1_import_keeps_the_as_of_floor(self):
        h = self._s1()
        for d in (0, 5, h - 1):
            self.s(get(f"/summary?as_of={d}", OPS), 422, "validation_failed")
        self.s(get(f"/summary?as_of={h}", OPS), 200)

    @unittest.skipUnless(i3.S2_IMAGE, "EXPOSURE_S2_IMAGE not set")
    def test_L184_stage2_import_keeps_the_as_of_floor(self):
        h = self._s2()
        for d in (0, 5, h - 1):
            self.s(get(f"/summary?as_of={d}", OPS), 422, "validation_failed")
        self.s(get(f"/summary?as_of={h}", OPS), 200)

    def _s1(self):
        u1.start_s1()
        with target(u1.S1_URL):
            ok(reset(), 204)
            t1.build()
            doc = call("GET", "/_test/export", key=NOKEY).full
        u1.stop_s1()
        ok(reset(), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        return highest_day()

    def _s2(self):
        i3.start_s2()
        with target(i3.S2_URL):
            ok(reset(), 204)
            u1.RoundTrip.build2(None)
            doc = call("GET", "/_test/export", key=NOKEY).full
        i3.stop_s2()
        ok(reset(), 204)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        return highest_day()


class RoundTrip4(Played4):
    """The stage-4 export carries everything: amendments, withdrawals, late flags and scans, acceptances and their order."""

    def setUp(self):
        self.start()

    def advisories_state(self):
        return {a: advisory_get(a).full for a in sorted(self.published)}

    def every_read(self):
        top = self.h.highest
        out = {"now": (full_exposures(), get("/summary", OPS).full, self.advisories_state())}
        for d in range(top + 1):
            out[d] = (full_exposures(OPS, as_of=d), summary_at(d).full,
                      [deployment_at(x, d).full for x in ("d1", "d2", "d3")], full_exposures(T1, as_of=d), full_exposures(T2, as_of=d))
            for k in sorted({d, min(top, d + 3), top}):
                out[(d, k)] = (full_exposures(OPS, as_of=d, known=k), summary_known(d, k).full)
        return out

    def history(self, seed, steps=70):
        random_history4(random.Random(seed), self, days=14, steps=steps)

    def export(self):
        return call("GET", "/_test/export", key=NOKEY).full

    def import_(self, doc):
        ok(reset(fleet(feed_token="other")), 204)
        ok(release("zz", "1.0.0", 3, token="other"), 201)
        self.s(call("POST", "/_test/import", None, doc, key=NOKEY), 204)

    def test_L185_known_and_as_of_reads_are_identical_after_import(self):
        for seed in (1850, 1851, 1852, 1853):
            self.start()
            self.history(seed)
            before = self.every_read()
            self.import_(self.export())
            self.assertEqual(self.every_read(), before, f"seed {seed}")
            self.check_all(known_days=[self.h.highest])

    def test_L185_export_of_an_import_is_the_same_document(self):
        self.history(1854)
        doc = self.export()
        self.import_(doc)
        self.assertEqual(self.export(), doc)

    def scenario(self):
        self.rel(None, "libz", "1.0.0", day=1)
        self.rel(None, "libz", "1.1.0", day=1)
        self.adv("A1", None, "libz", [rng(None, "1.1.0")], 90, day=2)
        self.scan_("d1", [(None, "libz", "1.0.0")], 3)
        self.scan_("d2", [(None, "libz", "1.0.0")], 8)
        self.scan_("d1", [(None, "libz", "1.1.0")], 5)            # a late scan rewrites past days
        self.amend_("A1", 9, sev=40)
        self.flag_("A1", 10, since=4)                             # a late flag
        self.accept_("d2", "A1", 20, 10)
        self.adv("A2", None, "libz", [rng(None, None)], 30, day=11)
        self.withdraw_("A2", 12)
        self.rel(None, "libz", "1.2.0", day=20)

    def test_L185_late_scans_amendments_withdrawals_and_acceptances_round_trip(self):
        self.scenario()
        before = self.every_read()
        self.import_(self.export())
        self.assertEqual(self.every_read(), before)
        self.check_all()
        self.s(amend("A2", 21, severity=5), 409, "withdrawn")
        self.s(flag("A2", 21), 409, "withdrawn")

    def test_L185_import_floors_follow_the_imported_history(self):
        self.scenario()
        self.import_(self.export())
        # highest day is 20: a scan 14 behind is allowed, 15 behind is stale, as before the export
        self.s(scane("d3", [], 6), 200)
        self.s(scane("d3", [], 5), 409, "stale_time")
        self.s(get("/exposures?as_of=20&known=20", OPS), 200)
        self.s(get("/exposures?as_of=20&known=21", OPS), 422, "validation_failed")
        self.s(amend("A1", 19, severity=1), 409, "stale_time")

    def test_L185_the_accept_order_decides_known_reads_after_import(self):
        # known=k means: as if only requests accepted before the first request dated after k existed
        self.rel(None, "libz", "1.0.0", day=1)
        self.adv("A1", None, "libz", [rng(None, None)], 80, day=1)
        self.scan_("d1", [(None, "libz", "1.0.0")], 2)
        self.scan_("d2", [(None, "libz", "1.0.0")], 10)           # accepted 4th: day 10
        self.scan_("d3", [(None, "libz", "1.0.0")], 4)            # late, accepted after day 10
        self.accept_("d1", "A1", 30, 10)                          # accepted after the scans above
        before = self.every_read()
        self.import_(self.export())
        self.assertEqual(self.every_read(), before)
        for k in (2, 4, 5, 9, 10):
            for d in sorted({0, max(0, k - 2), k}):
                self.check_day(d, k)

    def test_L185_keys_survive_the_round_trip(self):
        self.scenario()
        sent = []
        for path, tok, body in (("/advisories/A1/amendments", FEED, {"day": 21, "severity": 20}),
                                ("/acceptances", OPS, {"deployment_id": "d2", "advisory_id": "A1", "until": 40, "day": 21}),
                                ("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "NOPE", "until": 40, "day": 21}),
                                ("/advisories/A1/withdrawal", FEED, {"day": 22}),
                                ("/advisories/A1/withdrawal", FEED, {"day": 23}),
                                ("/deployments/d3/scans", SCAN, {"day": 15, "packages": []}),
                                ("/deployments/d3/scans", SCAN, {"day": 1, "packages": []})):
            k = uid()
            r = call("POST", path, tok, body, key=k)
            sent.append((path, tok, body, k, r.status, r.text))
        self.assertIn(409, [s[4] for s in sent])
        self.assertIn(201, [s[4] for s in sent])
        self.import_(self.export())
        for path, tok, body, k, status, text in sent:
            again = call("POST", path, tok, body, key=k)
            self.assertEqual((again.status, again.text), (status, text), path)
        self.s(call("POST", sent[0][0], sent[0][1], {**sent[0][2], "severity": 21}, key=sent[0][3]), 409, "idempotency_key_reuse")

    def test_L185_round_trip_after_a_kill(self):
        self.history(1855)
        before = self.every_read()
        kill_and_start()
        self.assertEqual(self.every_read(), before)
        doc = self.export()
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        kill_and_start()
        self.assertEqual(self.every_read(), before)

    def test_L185_the_quarter_continues_after_import(self):
        self.history(1856)
        self.import_(self.export())
        top = self.h.highest
        self.rel("wren", "late", "1.0.0", day=top + 2)
        self.adv("ALATE", "wren", "late", [rng(None, None)], 60, day=top + 2)
        self.scan_("d1", [("wren", "late", "1.0.0")], top + 3)
        self.amend_("ALATE", top + 4, sev=90)
        self.flag_("ALATE", top + 5, since=top + 3)
        self.accept_("d1", "ALATE", top + 9, top + 5)
        self.rel("wren", "tock", "1.0.0", day=top + 6)
        self.check_all(days=range(max(0, top - 2), self.h.highest + 1), known_days=[top, top + 3, self.h.highest])

    def test_L185_import_of_own_export_is_repeatable(self):
        self.history(1857)
        doc = self.export()
        for _ in range(2):
            self.import_(doc)
            doc = self.export()

    def test_L185_edited_or_foreign_documents_are_refused_and_change_nothing(self):
        self.history(1858)
        doc = self.export()
        before = self.every_read()
        parsed = doc
        rnd = random.Random(1858)
        leaves = list(t1.leaves(parsed))
        for _ in range(40):
            d = copy.deepcopy(parsed)
            edit_one(d, rnd, leaves)
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        conts = [(p, c) for p, c in t1.containers(parsed) if c]
        for p, c in rnd.sample(conts, min(25, len(conts))):
            d = copy.deepcopy(parsed)
            node = t1.at(d, p)
            if isinstance(node, dict):
                del node[next(iter(node))]
            else:
                node.pop()
            self.s(call("POST", "/_test/import", None, d, key=NOKEY), 422, "validation_failed")
        for raw in (b"{}", b"[]", b"null", b"{", b'{"format": 4}', b'"x"', b"1", json.dumps(doc).encode()[: len(json.dumps(doc)) // 2]):
            self.s(call("POST", "/_test/import", None, raw=raw, key=NOKEY), 422)
        self.assertEqual(self.every_read(), before)
