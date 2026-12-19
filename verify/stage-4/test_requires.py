"""Stage 3 requirements on releases: L128-L132."""
import copy

import ref
from tables import CHAINS, EQUAL, INVALID
from lib import *


def rel_body(eco, pkg, ver, requires=None, day=0, **extra):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = requires
    b.update(extra)
    return b


def put(body, token=FEED, **kw):
    return post("/releases", token, body, **kw)


def entry(pkg="libz", i=None, f=None):
    return {"package": pkg, "range": {"introduced": i, "fixed": f}}


class Requires(T):
    def chk(self, r, status, why):
        self.assertEqual(r.status, status, f"{why}: {r!r}")
        if status == 422:
            self.assertEqual(r.code, "validation_failed", why)

    # ---------------------------------------------------------------- L128: shape
    def test_L128_a_release_may_carry_requires(self):
        for eco in ECOS:
            lo, hi = CHAINS[eco][2], CHAINS[eco][5]
            r = ok(put(rel_body(eco, "app", CHAINS[eco][0], [entry("libz", lo, hi)])), 201)
            self.assertEqual(r.full["release"]["requires"], [entry("libz", lo, hi)], eco)

    def test_L128_zero_to_ten_entries(self):
        ok(put(rel_body("wren", "app", "1.0.0", [])), 201)
        names = [f"lib{i}" for i in range(10)]
        ok(put(rel_body("wren", "app", "1.1.0", [entry(n, "1.0.0", "2.0.0") for n in names])), 201)
        eleven = [entry(f"lib{i}") for i in range(11)]
        self.s(put(rel_body("wren", "app", "1.2.0", eleven)), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "1.2.0", eleven[:10])), 201)
        self.s(put(rel_body("wren", "app", "1.3.0", eleven[:10] + [entry("zzz")])), 422, "validation_failed")

    def test_L128_wrong_types_are_422(self):
        good = entry()
        for bad in ("x", 1, True, {"package": "libz", "range": {"introduced": None, "fixed": None}},
                    [None], ["libz"], [1], [[]], [good, None], [True], 0, False, "", {}):
            self.s(put(rel_body("wren", "app", "1.0.0", bad)), 422, "validation_failed")
        self.s(put({"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": None}), 422, "validation_failed")

    def test_L128_entry_fields(self):
        base = entry("libz", "1.0.0", "2.0.0")
        cases = [
            {"package": "libz"},                                                       # no range
            {"range": base["range"]},                                                  # no package
            {**base, "ecosystem": "wren"},                                             # unknown field
            {**base, "extra": 1},
            {"package": 5, "range": base["range"]},
            {"package": None, "range": base["range"]},
            {"package": "libz", "range": None},
            {"package": "libz", "range": []},
            {"package": "libz", "range": "1.0.0"},
            {"package": "libz", "range": {"introduced": "1.0.0"}},                     # a range missing a key (L21)
            {"package": "libz", "range": {"fixed": "2.0.0"}},
            {"package": "libz", "range": {}},
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0", "x": 1}},
            {"package": "libz", "range": {"introduced": 1, "fixed": None}},
            {"package": "libz", "range": {"introduced": None, "fixed": 2}},
            {"package": "libz", "range": {"introduced": True, "fixed": None}},
            {"package": "libz", "range": {"introduced": ["1.0.0"], "fixed": None}},
        ]
        for c in cases:
            self.s(put(rel_body("wren", "app", "1.0.0", [c])), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "1.0.0", [base])), 201)

    def test_L128_package_names_follow_L23(self):
        for bad in ("", "Libz", "-libz", "lib z", "lib_z", "a" * 65, "libz\n", "libé", " libz"):
            self.s(put(rel_body("wren", "app", "1.0.0", [entry(bad)])), 422, "validation_failed")
        for good in ("0", "a" * 64, "z-z", "9lib"):
            self.s(put(rel_body("wren", "app", f"1.{len(good)}.0", [entry(good)])), 201)

    def test_L128_bounds_are_versions_of_the_ecosystem(self):
        for eco in ECOS:
            for bad in INVALID[eco][:8]:
                self.chk(put(rel_body(eco, "app", CHAINS[eco][0], [entry("libz", bad, None)])), 422, f"{eco} introduced {bad!r}")
                self.chk(put(rel_body(eco, "app", CHAINS[eco][0], [entry("libz", None, bad)])), 422, f"{eco} fixed {bad!r}")
        # valid in heron but not in plain, and the other way round
        self.s(put(rel_body("plain", "app", "1.0.0", [entry("libz", "1.0", None)])), 422, "validation_failed")
        self.s(put(rel_body("heron", "app", "1.0", [entry("libz", "1.0", None)])), 201)
        self.s(put(rel_body("heron", "app2", "1.0", [entry("libz", "1.0.0-rc.1", None)])), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0-rc.1", None)])), 201)
        self.s(put(rel_body("crane", "app", "1.0", [entry("libz", "1:2.0", "1:3.0")])), 201)
        self.s(put(rel_body("wren", "app3", "1.0.0", [entry("libz", "1" * 10 + ".0.0", None)])), 422, "validation_failed")
        self.s(put(rel_body("wren", "app4", "1.0.0", [entry("libz", "9" * 9 + ".0.0", None)])), 201)
        long = "1.0.0-" + "a" * 59                                                       # 65 characters
        self.s(put(rel_body("wren", "app5", "1.0.0", [entry("libz", long, None)])), 422, "validation_failed")
        self.s(put(rel_body("wren", "app5", "1.0.0", [entry("libz", long[:-1], None)])), 201)

    def test_L128_introduced_strictly_older_than_fixed_in_the_ecosystems_order(self):
        for eco in ECOS:
            c = CHAINS[eco]
            i = 0
            for lo, hi in ((c[1], c[2]), (c[3], c[8] if len(c) > 8 else c[-1]), (c[0], c[-1])):
                i += 1
                self.chk(put(rel_body(eco, f"p{i}", c[0], [entry("libz", lo, hi)])), 201, f"{eco} {lo!r}<{hi!r}")
            self.chk(put(rel_body(eco, "pr", c[0], [entry("libz", c[3], c[2])])), 422, f"{eco} reversed")
            self.chk(put(rel_body(eco, "pe", c[0], [entry("libz", c[3], c[3])])), 422, f"{eco} equal")
            for group in EQUAL[eco]:
                for a in group:
                    for b in group:
                        if a != b:
                            self.chk(put(rel_body(eco, "pq", c[0], [entry("libz", a, b)])), 422,
                                     f"{eco}: {a!r} and {b!r} are the same version")
        # numeric order, not text order
        self.s(put(rel_body("plain", "pn", "1.0.0", [entry("libz", "1.9.0", "1.10.0")])), 201)
        self.s(put(rel_body("plain", "pn2", "1.0.0", [entry("libz", "1.10.0", "1.9.0")])), 422, "validation_failed")

    def test_L128_both_null_is_a_range(self):
        r = ok(put(rel_body("wren", "app", "1.0.0", [entry("libz")])), 201)
        self.assertEqual(r.full["release"]["requires"], [entry("libz")])

    def test_L128_validation_comes_before_stale_time_and_already_released(self):
        ok(put(rel_body("wren", "app", "1.0.0", [], day=5)), 201)
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("libz", "2.0.0", "1.0.0")], day=1)), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "1.0.0", [{"package": "libz"}], day=5)), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "2.0.0", [entry()], day=1)), 409, "stale_time")
        self.assertEqual(get("/exposures", OPS).status, 200)

    def test_L128_a_refused_release_changes_nothing(self):
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("app")])), 422)
        ok(put(rel_body("wren", "app", "1.0.0", [])), 201)                                  # it was not released

    def test_L128_ranges_are_checked_in_the_releases_ecosystem(self):
        self.s(put(rel_body(None, "app", "1.0.0", [entry("libz", "1.0.0-rc.1", "1.0.0")])), 422, "validation_failed")
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0-rc.1", "1.0.0")])), 201)
        self.s(put(rel_body("heron", "app", "2.0", [entry("libz", "2.0", "2.0.0")])), 422, "validation_failed")
        self.s(put(rel_body("heron", "app", "2.1", [entry("libz", "2.0", "2.0.0.1")])), 201)

    # ---------------------------------------------------------------- L129
    def test_L129_not_its_own_package(self):
        for eco in ECOS:
            v = CHAINS[eco][0]
            self.s(put(rel_body(eco, "app", v, [entry("app")])), 422, "validation_failed")
            self.s(put(rel_body(eco, "app", v, [entry("libz"), entry("app", None, None)])), 422, "validation_failed")
            self.s(put(rel_body(eco, "app", v, [entry("libz")])), 201)
            self.s(put(rel_body(eco, "app", CHAINS[eco][1], [entry("app2")])), 201)

    def test_L129_at_most_once_per_release(self):
        for eco in ECOS:
            v = CHAINS[eco][0]
            self.s(put(rel_body(eco, "app", v, [entry("libz"), entry("libz")])), 422, "validation_failed")
            self.s(put(rel_body(eco, "app", v, [entry("libz", CHAINS[eco][0], CHAINS[eco][2]),
                                                 entry("libz", CHAINS[eco][3], CHAINS[eco][4])])), 422, "validation_failed")
            self.s(put(rel_body(eco, "app", v, [entry("libz"), entry("liby")])), 201)

    def test_L129_named_package_need_not_be_released(self):
        r = ok(put(rel_body("wren", "app", "1.0.0", [entry("never-released", "1.0.0", None)])), 201)
        self.assertEqual(r.full["release"]["requires"][0]["package"], "never-released")
        self.s(scane("d1", [("wren", "app", "1.0.0")]), 200)

    def test_L129_the_package_is_of_the_releases_ecosystem(self):
        ok(releasee("heron", "libz", "1.0"), 201)
        ok(put(rel_body("wren", "app", "1.0.0", [entry("libz")])), 201)
        ok(advisorye("A1", "heron", "libz", [rng(None, None)]), 201)
        ok(scane("d1", [("wren", "app", "1.0.0"), ("heron", "libz", "1.0")]), 200)
        e = full_exposures()
        self.assertEqual([(x["ecosystem"], x["package"], x["via"]) for x in e], [("heron", "libz", ["libz"])])

    # ---------------------------------------------------------------- L130
    def test_L130_release_record_always_shows_requires(self):
        r = ok(put(rel_body("wren", "a", "1.0.0")), 201)
        self.assertEqual(r.full["release"]["requires"], [])
        r = ok(put(rel_body("wren", "b", "1.0.0", [])), 201)
        self.assertEqual(r.full["release"]["requires"], [])
        r = ok(put(rel_body(None, "c", "1.0.0")), 201)
        self.assertEqual(r.full["release"], {"ecosystem": "plain", "package": "c", "version": "1.0.0", "day": 0, "requires": []})

    def test_L130_ranges_as_given_and_text_as_written(self):
        want = [entry("zlib", "1.0.0", None), entry("liba", None, "2.0.0"), entry("libm", "1.0.0", "1.0.1")]
        r = ok(put(rel_body("wren", "app", "1.0.0+b1", want)), 201)
        self.assertEqual(r.full["release"]["requires"], want)                               # order and text kept
        self.assertEqual(r.full["release"]["version"], "1.0.0+b1")
        w = [entry("libz", "2.0", None), entry("liby", None, "2.0.0.1")]
        r = ok(put(rel_body("heron", "app", "1.0", w)), 201)
        self.assertEqual(r.full["release"]["requires"], w)
        w = [entry("libz", "0:1.0", "1.01")]
        r = ok(put(rel_body("crane", "app", "1.0", w)), 201)
        self.assertEqual(r.full["release"]["requires"], w)

    def test_L130_the_record_repeats_exactly_on_a_retry(self):
        key = uid()
        body = rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0", "2.0.0")], day=2)
        a = ok(call("POST", "/releases", FEED, body, key=key), 201)
        b = ok(call("POST", "/releases", FEED, dict(reversed(list(body.items()))), key=key), 201)
        self.assertEqual(a.text, b.text)
        self.assertEqual(b.full["release"]["requires"], [entry("libz", "1.0.0", "2.0.0")])

    def test_L130_requires_is_kept_in_the_export(self):
        want = [entry("zlib-x", "1.0.0", "1.2.0")]
        ok(put(rel_body("wren", "app", "1.0.0", want)), 201)
        ex = call("GET", "/_test/export", key=NOKEY)
        self.s(ex, 200)
        self.assertIn("zlib-x", ex.text)

    # ---------------------------------------------------------------- L131
    def test_L131_requirement_is_what_the_run_release_lists(self):
        for v in ("1.0.0", "1.5.0"):
            ok(releasee("wren", "libz", v), 201)
        ok(put(rel_body("wren", "api", "1.0.0", [entry("libz", "1.0.0", "2.0.0")])), 201)
        ok(put(rel_body("wren", "api", "1.1.0", [])), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, None)]), 201)
        ok(scane("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
        self.assertEqual([e["via"] for e in full_exposures()], [["api"]])
        ok(scane("d1", [("wren", "api", "1.1.0"), ("wren", "libz", "1.0.0")]), 200)
        self.assertEqual([e["via"] for e in full_exposures()], [["libz"]])

    def test_L131_the_same_version_rule_finds_the_release(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(put(rel_body("wren", "api", "1.0.0+build1", [entry("libz")])), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, None)]), 201)
        ok(scane("d1", [("wren", "api", "1.0.0+other"), ("wren", "libz", "1.0.0")]), 200)
        self.assertEqual([e["via"] for e in full_exposures()], [["api"]])
        ok(releasee("heron", "libz", "1.0"), 201)
        ok(put(rel_body("heron", "api", "2.0", [entry("libz", "1.0", None)])), 201)
        ok(advisorye("A2", "heron", "libz", [rng(None, None)]), 201)
        ok(scane("d2", [("heron", "api", "2.0.0.0"), ("heron", "libz", "1.0")]), 200)
        self.assertEqual([(e["deployment_id"], e["via"]) for e in full_exposures() if e["advisory_id"] == "A2"], [("d2", ["api"])])

    def test_L131_a_requirement_need_not_hold_to_be_an_edge(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(put(rel_body("wren", "api", "1.0.0", [entry("libz", "5.0.0", None)])), 201)           # libz 1.0.0 is outside
        ok(advisorye("A1", "wren", "libz", [rng(None, None)]), 201)
        ok(scane("d1", [("wren", "api", "1.0.0"), ("wren", "libz", "1.0.0")]), 200)
        self.assertEqual([e["via"] for e in full_exposures()], [["api"]])

    # ---------------------------------------------------------------- L132
    def test_L132_other_requires_for_an_equal_version_is_already_released(self):
        ok(put(rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0", None)])), 201)
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0", "2.0.0")])), 409, "already_released")
        self.s(put(rel_body("wren", "app", "1.0.0", [])), 409, "already_released")
        self.s(put(rel_body("wren", "app", "1.0.0")), 409, "already_released")
        self.s(put(rel_body("wren", "app", "1.0.0+x", [entry("other")])), 409, "already_released")
        self.s(put(rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0", None)])), 409, "already_released")
        ok(put(rel_body("wren", "app", "1.0.1", [entry("libz", "1.0.0", None)])), 201)
        ok(put(rel_body("heron", "app", "1.0", [])), 201)
        self.s(put(rel_body("heron", "app", "1.0.0", [entry("libz")])), 409, "already_released")

    def test_L132_requires_is_part_of_the_idempotency_body(self):
        key = uid()
        a = rel_body("wren", "app", "1.0.0", [entry("libz", "1.0.0", None)])
        ok(call("POST", "/releases", FEED, a, key=key), 201)
        b = copy.deepcopy(a)
        b["requires"] = [entry("libz", "1.0.0", "2.0.0")]
        self.s(call("POST", "/releases", FEED, b, key=key), 409, "idempotency_key_reuse")
        c = copy.deepcopy(a)
        c["requires"] = []
        self.s(call("POST", "/releases", FEED, c, key=key), 409, "idempotency_key_reuse")
        self.s(call("POST", "/releases", FEED, a, key=key), 201)

    def test_L132_a_stored_refusal_repeats_with_requires(self):
        key = uid()
        ok(put(rel_body("wren", "app", "1.0.0", [])), 201)
        body = rel_body("wren", "app", "1.0.0", [entry("libz")])
        a = self.s(call("POST", "/releases", FEED, body, key=key), 409, "already_released")
        b = self.s(call("POST", "/releases", FEED, body, key=key), 409, "already_released")
        self.assertEqual(a.text, b.text)
