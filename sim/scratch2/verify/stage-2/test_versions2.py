"""Stage 2 versions: L93-L103. Order is observed through exposures: for every version v of a chain there are
advisories fixed at v and introduced at v; a deployment scanned at each version must be exposed to exactly the
advisories the ascending order predicts."""
import ref
from tables import CHAINS, EQUAL, INVALID, VALID_ODD, long_valid
from lib import *


def vers_ok_text(t):
    return json.dumps(t)


class Chain(T):
    def observe(self, eco, chain):
        pkg = "libz"
        for v in chain:
            ok(releasee(eco, pkg, v), 201)
        for i, v in enumerate(chain):
            ok(advisorye(f"F{i:02}", eco, pkg, [rng(None, v)]), 201)       # exposed to F_i iff version < v_i
            ok(advisorye(f"I{i:02}", eco, pkg, [rng(v, None)]), 201)       # exposed to I_i iff version >= v_i
        for j, v in enumerate(chain):
            ok(scane("d3", [(eco, pkg, v)]), 200)
            got = {e["advisory_id"] for e in exposures_raw()}
            want = {f"F{i:02}" for i in range(len(chain)) if j < i} | {f"I{i:02}" for i in range(len(chain)) if j >= i}
            self.assertEqual(got, want, f"{eco}: running {v!r} (position {j}): extra {sorted(got - want)}, missing {sorted(want - got)}")

    def test_L96_L97_plain_order(self):
        self.observe("plain", CHAINS["plain"])

    def test_L98_L99_wren_order(self):
        self.observe("wren", CHAINS["wren"])

    def test_L100_L101_heron_order(self):
        self.observe("heron", CHAINS["heron"])

    def test_L102_L103_crane_order(self):
        self.observe("crane", CHAINS["crane"])

    def test_L97_chains_agree_with_the_reference(self):
        """The tables themselves: ascending by the spec's rules, as written in ref.py."""
        for eco, chain in CHAINS.items():
            for a, b in zip(chain, chain[1:]):
                self.assertEqual(ref.cmp(eco, a, b), -1, (eco, a, b))


class Equal(T):
    def run_group(self, eco, group):
        ok(releasee(eco, "libz", group[0]), 201)
        for other in group[1:]:
            self.s(releasee(eco, "libz", other), 409, "already_released")          # same version, different text
        for k, v in enumerate(group):
            ok(advisorye(f"F{k}", eco, "libz", [rng(None, v)]), 201)               # nobody is older than any spelling
            ok(advisorye(f"I{k}", eco, "libz", [rng(v, None)]), 201)               # everybody is at least as new
        for v in group:
            r = ok(scane("d1", [(eco, "libz", v)]), 200)                           # accepted: equal to a released version
            self.assertEqual(r.raw["deployment"]["packages"][0]["version"], v)     # L95: as the scan wrote it
            self.assertEqual({e["advisory_id"] for e in exposures_raw()}, {f"I{k}" for k in range(len(group))}, (eco, v))
            self.assertEqual(exposures_raw()[0]["version"], v)

    def test_L94_wren_same_version_other_text(self):
        for n, g in enumerate(EQUAL["wren"]):
            ok(reset(), 204)
            self.run_group("wren", g)

    def test_L94_heron_same_version_other_text(self):
        for g in EQUAL["heron"]:
            ok(reset(), 204)
            self.run_group("heron", g)

    def test_L94_crane_same_version_other_text(self):
        for g in EQUAL["crane"]:
            ok(reset(), 204)
            self.run_group("crane", g)

    def test_L94_same_text_in_other_ecosystem_is_not_the_same_version(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        self.s(releasee("plain", "libz", "1.0.0"), 201)
        self.s(releasee("crane", "libz", "1.0.0"), 201)       # valid crane text, a different package

    def test_L94_range_bounds_that_are_the_same_version_are_422(self):
        for eco, a, b in (("heron", "2.0", "2.0.0"), ("heron", "1!0", "1!0.0.0"), ("wren", "1.0.0", "1.0.0+x"),
                          ("crane", "1.0", "1.0-0"), ("crane", "1.0", "0:1.00"), ("wren", "1.0.0-rc.1", "1.0.0-rc.1+b")):
            self.s(advisorye("X", eco, "libz", [rng(a, b)]), 422, "validation_failed")
            self.s(advisorye("X", eco, "libz", [rng(b, a)]), 422, "validation_failed")
        self.s(advisorye("X", "heron", "libz", [rng("2.0.0", "2.0.0.1")]), 201)

    def test_L94_unknown_release_only_without_an_equal_version(self):
        ok(releasee("heron", "libz", "2.0"), 201)
        self.s(scane("d1", [("heron", "libz", "2.0.0.0")]), 200)
        self.s(scane("d1", [("heron", "libz", "2.0.1")]), 409, "unknown_release")
        self.s(scane("d1", [("heron", "libz", "2.0.post0")]), 409, "unknown_release")

    def test_L94_range_membership_uses_the_order_not_the_text(self):
        ok(releasee("heron", "libz", "1.9"), 201)
        ok(releasee("heron", "libz", "1.10"), 201)
        ok(advisorye("A1", "heron", "libz", [rng("1.10.0", "2.0")]), 201)
        ok(scane("d1", [("heron", "libz", "1.9")]), 200)
        self.assertEqual(exposures_raw(), [])
        ok(scane("d1", [("heron", "libz", "1.10")]), 200)
        self.assertEqual(len(exposures_raw()), 1)

    def test_L95_texts_are_kept_as_given(self):
        ok(releasee("heron", "libz", "2.0.0"), 201)
        ok(releasee("heron", "libz", "2.1.0.0"), 201)
        r = ok(advisorye("A1", "heron", "libz", [rng("2", "2.1")], 50, 5), 201)
        self.assertEqual(r.raw["advisory"]["ranges"], [rng("2", "2.1")])
        self.assertEqual(get("/advisories/A1", OPS).raw["advisory"]["ranges"], [rng("2", "2.1")])
        r = ok(scane("d1", [("heron", "libz", "2")]), 200)
        self.assertEqual(r.raw["deployment"]["packages"][0]["version"], "2")
        self.assertEqual(exposures_raw()[0]["version"], "2")
        up = upgrades(ok(plan(0, 2), 201))
        self.assertEqual(up, [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1.0.0"}])
        # a later scan rewrites the text
        ok(scane("d1", [("heron", "libz", "2.0.0")]), 200)
        self.assertEqual(exposures_raw()[0]["version"], "2.0.0")
        self.assertEqual(deployment("d1").raw["deployment"]["packages"][0]["version"], "2.0.0")

    def test_L95_release_response_as_released(self):
        r = ok(releasee("crane", "libz", "01.0-00"), 201)
        self.assertEqual(r.raw["release"]["version"], "01.0-00")

    def test_L95_upgrade_names_the_release_text_not_the_scan_text(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(releasee("wren", "libz", "1.1.0+build.5"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        ok(scane("d1", [("wren", "libz", "1.0.0")]), 200)
        self.assertEqual(upgrades(ok(plan(0, 1), 201))[0]["version"], "1.1.0+build.5")


class Syntax(T):
    def test_L93_invalid_versions_in_release_scan_range_yank(self):
        for eco, bad in INVALID.items():
            ok(releasee(eco, "libz", "1.0.0" if eco in ("plain", "wren") else "1.0"), 201)
            for v in bad:
                self.s(releasee(eco, "libz", v), 422, "validation_failed")
                self.s(scane("d1", [(eco, "libz", v)]), 422, "validation_failed")
                self.s(advisorye("X", eco, "libz", [rng(v, None)]), 422, "validation_failed")
                self.s(advisorye("X", eco, "libz", [rng(None, v)]), 422, "validation_failed")
                self.s(yank(eco, "libz", v), 422, "validation_failed")
        self.assertEqual(summary()["day"], 0)

    def test_L93_valid_odd_versions_accepted(self):
        for eco, good in VALID_ODD.items():
            for v in dict.fromkeys(good):
                r = releasee(eco, "libq", v)
                self.assertIn(r.status, (201, 409), f"{eco} {v!r}: {r!r}")     # 409: two spellings of one version in the list
                self.assertNotEqual(r.status, 422, f"{eco} {v!r} must be a valid version")

    def test_L93_non_string_versions(self):
        for eco in ECOS:
            for v in (None, 1, 1.5, True, [], {}, ["1.0.0"]):
                self.s(post("/releases", FEED, {"ecosystem": eco, "package": "libz", "version": v, "day": 0}), 422)
                self.s(post("/advisories", FEED, {"ecosystem": eco, "advisory_id": f"A{eco}{type(v).__name__}", "package": "libz", "severity": 1,
                                                  "likelihood": 1, "day": 0, "ranges": [{"introduced": v, "fixed": None}]}),
                       422 if v is not None else 201)

    def test_L93_64_character_limit(self):
        for eco in ("wren", "heron", "crane"):
            good, long_ = long_valid(eco)
            self.assertEqual((len(good), len(long_)), (64, 65))
            self.s(releasee(eco, "libz", good), 201)
            self.s(releasee(eco, "libz", long_), 422, "validation_failed")
            self.s(scane("d1", [(eco, "libz", long_)]), 422, "validation_failed")
            self.s(advisorye("L" + eco, eco, "libz", [rng(None, long_)]), 422, "validation_failed")
            self.s(advisorye("M" + eco, eco, "libz", [rng(good, None)]), 201)
            self.s(yank(eco, "libz", long_), 422, "validation_failed")
            self.s(scane("d1", [(eco, "libz", good)]), 200)

    def test_L93_range_bounds_are_parsed_in_the_advisorys_ecosystem(self):
        # text valid in another ecosystem only
        cases = [("heron", "1.0.0-rc.1"), ("heron", "1.0.0+b"), ("plain", "1.0"), ("plain", "1.0.0-rc.1"), ("wren", "1.0"),
                 ("wren", "1.0rc1"), ("crane", "1.0_1"), ("heron", "1.0-1"), ("wren", "2:1.0.0")]
        for eco, v in cases:
            self.s(advisorye("X", eco, "libz", [rng(v, None)]), 422, "validation_failed")
        self.s(advisorye("X", "heron", "libz", [rng("1.0rc1", "1.0")]), 201)
        self.s(advisorye("Y", "wren", "libz", [rng("1.0.0-rc.1", "1.0.0")]), 201)
        self.s(advisorye("Z", "crane", "libz", [rng("1:1.0", "2:1.0-1")]), 201)
        self.s(advisorye("W", "plain", "libz", [rng("1.0.0", "1.0.1")]), 201)

    def test_L93_scan_version_is_parsed_in_the_entrys_ecosystem(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        self.s(scane("d1", [("heron", "libz", "1.0.0-rc.1")]), 422, "validation_failed")
        self.s(scane("d1", [("plain", "libz", "1.0.0-rc.1")]), 422, "validation_failed")
        self.s(scane("d1", [("wren", "libz", "1.0.0-rc.1")]), 409, "unknown_release")     # valid wren, not released

    def test_L96_numbers_nine_digits_no_leading_zero(self):
        for eco, good, bad in (("plain", "999999999.0.0", "1000000000.0.0"), ("plain", "0.0.0", "00.0.0"),
                               ("wren", "999999999.0.0-999999999", "1.0.0-1000000000"), ("wren", "0.0.0-0", "1.0.0-00"),
                               ("heron", "999999999!1", "1000000000!1"), ("heron", "1.0a999999999", "1.0a1000000000"),
                               ("heron", "0!1", "00!1"), ("crane", "999999999:1", "1000000000:1"), ("crane", "0:2", "00:2"),
                               ("crane", "000000001", "0000000001"), ("crane", "1.0-000000001", "1.0-0000000001")):
            self.s(releasee(eco, "libz", good), 201)
            self.s(releasee(eco, "libz", bad), 422, "validation_failed")

    def test_L98_wren_syntax_details(self):
        self.s(releasee("wren", "libz", "1.0.0-0a"), 201)             # alphanumeric, not numeric: leading digit ok
        self.s(releasee("wren", "libz", "1.0.0-00a"), 201)
        self.s(releasee("wren", "libz", "1.0.0+001"), 201)            # build identifiers may have leading zeros
        self.s(releasee("wren", "libz", "1.0.0-01"), 422, "validation_failed")   # numeric, leading zero
        self.s(releasee("wren", "libz", "1.0.0-a.01"), 422, "validation_failed")
        self.s(releasee("wren", "libz", "1.0.0-a_b"), 422, "validation_failed")

    def test_L100_heron_syntax_details(self):
        for v in ("2.0.0.0.0", "0!1", "1.0.dev0", "1.0.post0", "1.0a0", "1.0b0", "1.0rc0"):
            self.s(releasee("heron", "libz", v), 201)
        for v in ("1.0.0.0.0.0", "1.0.dev", "1.0.rc1", "1.0.a1", "1.0RC1", "1.0.Post1", "1.0c1", "1.0.post1.dev1"):
            self.s(releasee("heron", "libz", v), 422, "validation_failed")

    def test_L102_crane_syntax_details(self):
        for v in ("0", "1~", "1-1", "2:0.9~rc1-1", "1.10+dfsg.1", "000000001", "1a2b3c"):
            self.s(releasee("crane", "libz", v), 201)
        for v in ("a1", ".1", "1.0-", "1-1-1", "1:1:1", "1.0_", "1.0 ", "", "1.0:2"):
            self.s(releasee("crane", "libz", v), 422, "validation_failed")
