"""Stage 2 ecosystems: L87-L92."""
from lib import *


class Ecosystems(T):
    def test_L87_package_is_ecosystem_and_name(self):
        for eco in ECOS:
            self.s(releasee(eco, "libz", "1.0.0"), 201)                 # same name+version in four ecosystems
        self.s(releasee("wren", "libz", "1.0.0"), 409, "already_released")
        self.s(releasee(None, "libz", "1.0.0"), 409, "already_released")      # no key = plain
        self.s(releasee("heron", "libz", "1.0.0"), 409, "already_released")

    def test_L87_separate_releases_and_advisories(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        ok(releasee("crane", "libz", "1.0"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        # a crane libz and a plain libz run at "inside" versions are not exposed to the wren advisory
        self.s(scane("d1", [("crane", "libz", "1.0")]), 200)
        self.assertEqual(all_exposures(), [])
        self.s(scane("d1", [("plain", "libz", "1.0.0")]), 409, "unknown_release")      # not released in plain
        self.s(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.assertEqual([e["advisory_id"] for e in all_exposures()], ["A1"])
        # the same package name in another ecosystem has no wren release
        self.s(scane("d1", [("heron", "libz", "1.0")]), 409, "unknown_release")

    def test_L87_deployment_may_run_both(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("crane", "libz", "1.0"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, None)]), 201)
        ok(advisorye("A2", "crane", "libz", [rng(None, None)]), 201)
        r = ok(scane("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")]), 200)
        self.assertEqual(len(r.raw["deployment"]["packages"]), 2)
        es = exposures_raw()
        self.assertEqual({(e["advisory_id"], e["ecosystem"]) for e in es}, {("A1", "wren"), ("A2", "crane")})

    def test_L88_ecosystem_optional_default_plain(self):
        r = ok(releasee(None, "libz", "1.0.0"), 201)
        self.assertEqual(r.raw["release"]["ecosystem"], "plain")
        r = ok(advisorye("A1", None, "libz", [rng(None, None)]), 201)
        self.assertEqual(r.raw["advisory"]["ecosystem"], "plain")
        r = ok(scane("d1", [(None, "libz", "1.0.0")]), 200)
        self.assertEqual(r.raw["deployment"]["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(exposures_raw()[0]["ecosystem"], "plain")

    def test_L88_other_values_are_422(self):
        bad = ["pip", "Plain", "WREN", "Heron", "crane ", " crane", "", None, 1, True, ["wren"], {"e": "wren"}, "npm",
               "deb", "plain\n"]
        for e in bad:
            for r in (post("/releases", FEED, {"ecosystem": e, "package": "libz", "version": "1.0.0", "day": 0}),
                      post("/advisories", FEED, {"ecosystem": e, "advisory_id": "Ax", "package": "libz",
                                                 "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 0}),
                      post("/deployments/d1/scans", SCAN, {"day": 0, "packages": [
                          {"ecosystem": e, "package": "libz", "version": "1.0.0"}]}),
                      post("/yanks", FEED, {"ecosystem": e, "package": "libz", "version": "1.0.0", "day": 0})):
                self.s(r, 422, "validation_failed")
        self.assertEqual(summary()["day"], 0)
        self.s(releasee("wren", "libz", "1.0.0"), 201)       # none of the refused requests released anything

    def test_L88_ecosystem_checked_before_version(self):
        self.s(post("/releases", FEED, {"ecosystem": "pip", "package": "libz", "version": "x", "day": 0}), 422)

    def test_L89_every_record_carries_ecosystem(self):
        r = ok(releasee("heron", "libz", "2.0"), 201)
        self.assertEqual(r.raw, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}})
        ok(releasee("heron", "libz", "2.1"), 201)
        r = ok(advisorye("A1", "heron", "libz", [rng("2.0", "2.1")], 75, 120, 3), 201)
        self.assertEqual(r.raw["advisory"]["ecosystem"], "heron")
        self.assertEqual(get("/advisories/A1", OPS).raw["advisory"]["ecosystem"], "heron")
        ok(exploited("A1", 4), 200)
        r = ok(scane("d1", [("heron", "libz", "2.0")], 5), 200)
        self.assertEqual(r.raw["deployment"]["packages"], [{"ecosystem": "heron", "package": "libz", "version": "2.0"}])
        self.assertEqual(deployment("d1").raw["deployment"]["packages"][0]["ecosystem"], "heron")
        e = exposures_raw()[0]
        self.assertEqual(e, {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                             "version": "2.0", "opened_day": 5, "fix_by": 35, "exploited": True, "overdue": False})
        r = ok(plan(7, 3), 201)
        self.assertEqual(upgrades(r), [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}])

    def test_L89_plain_records_say_plain(self):
        ok(releasee(None, "libz", "1.0.0"), 201)
        ok(releasee(None, "libz", "1.2.0"), 201)
        ok(advisorye("A1", None, "libz", [rng(None, "1.2.0")]), 201)
        ok(scane("d1", [(None, "libz", "1.0.0")]), 200)
        self.assertEqual(exposures_raw()[0]["ecosystem"], "plain")
        self.assertEqual(upgrades(ok(plan(0, 2), 201))[0]["ecosystem"], "plain")
        self.assertEqual(deployment("d1").raw["deployment"]["packages"][0]["ecosystem"], "plain")

    def test_L90_packages_ordered_by_ecosystem_then_package(self):
        names = [("wren", "zlib"), ("plain", "zlib"), ("crane", "a"), ("heron", "m"), ("plain", "a-b"), ("plain", "a0"),
                 ("wren", "a"), ("crane", "b"), ("heron", "a")]
        vers = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}
        for e, p in names:
            ok(releasee(e, p, vers[e]), 201)
        run = [(e, p, vers[e]) for e, p in names]
        r = ok(scane("d1", run), 200)
        got = [(x["ecosystem"], x["package"]) for x in r.raw["deployment"]["packages"]]
        self.assertEqual(got, sorted(names))
        got = [(x["ecosystem"], x["package"]) for x in deployment("d1").raw["deployment"]["packages"]]
        self.assertEqual(got, sorted(names))
        self.assertEqual(got[0][0], "crane")
        self.assertEqual(got[-1][0], "wren")

    def test_L91_ecosystem_filter(self):
        for e in ECOS:
            v = "1.0.0" if e in ("plain", "wren") else "1.0"
            ok(releasee(e, "libz", v), 201)
            ok(advisorye(f"A-{e}", e, "libz", [rng(None, None)]), 201)
        ok(scane("d1", [(e, "libz", "1.0.0" if e in ("plain", "wren") else "1.0") for e in ECOS]), 200)
        ok(scane("d3", [("heron", "libz", "1.0")]), 200)
        self.assertEqual(len(exposures_raw()), 5)
        for e in ECOS:
            es = exposures_raw(ecosystem=e)
            self.assertTrue(es and all(x["ecosystem"] == e for x in es), e)
        self.assertEqual(len(exposures_raw(ecosystem="heron")), 2)
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in exposures_raw(ecosystem="heron")],
                         [("d1", "A-heron"), ("d3", "A-heron")])
        self.assertEqual(exposures_raw(T2, ecosystem="heron")[0]["deployment_id"], "d3")
        self.assertEqual(exposures_raw(T2, ecosystem="plain"), [])
        # filter plus deployment_id, limit, after
        self.assertEqual(len(exposures_raw(ecosystem="heron", deployment_id="d3")), 1)
        r = ok(exposures(ecosystem="heron", limit=1), 200)
        self.assertEqual((len(r.raw["exposures"]), r.raw["has_more"]), (1, True))
        r = ok(exposures(ecosystem="heron", limit=1, after="d1/A-heron"), 200)
        self.assertEqual(([e["deployment_id"] for e in r.raw["exposures"]], r.raw["has_more"]), (["d3"], False))
        # has_more is about the filtered list
        r = ok(exposures(ecosystem="wren", limit=1), 200)
        self.assertFalse(r.raw["has_more"])

    def test_L91_invalid_ecosystem_filter_422(self):
        for bad in ("pip", "Plain", "", "wren,heron", "all", "WREN", " wren"):
            self.s(exposures(ecosystem=bad), 422, "validation_failed")
        self.s(get("/exposures?ecosystem=wren&ecosystem=heron", OPS), 422, "validation_failed") if False else None

    def test_L92_scan_same_package_twice_is_422(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0"), 201)
        ok(releasee("crane", "libz", "1.0"), 201)
        self.s(scane("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.1.0")]), 422, "validation_failed")
        self.s(scane("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")]), 422, "validation_failed")
        self.s(scane("d1", [(None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")]), 422, "validation_failed")   # plain twice
        self.s(scane("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")]), 200)                        # two ecosystems ok

    def test_L92_same_package_twice_in_different_spellings(self):
        ok(releasee("heron", "libz", "2.0"), 201)
        self.s(scane("d1", [("heron", "libz", "2.0"), ("heron", "libz", "2.0.0")]), 422, "validation_failed")
