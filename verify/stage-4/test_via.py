"""Stage 3 top-level packages and `via`: L133-L135."""
import random

from model3 import Model3
from lib import *
from test_requires import rel_body, put, entry


def wren_scan(dep, running, day=0):
    return scane(dep, [("wren", p, v) for p, v in sorted(running.items())], day)


def seed_graph(spec, versions=("1.0.0",)):
    """spec: {package: [required packages]}; every package has one release per `versions`, requiring `spec[p]` in
    any version. An advisory covering everything makes every package an exposure."""
    for p, needs in spec.items():
        for v in versions:
            ok(put(rel_body("wren", p, v, [entry(n) for n in needs])), 201)
    ok(advisorye("A1", "wren", "dummy-never", [rng(None, None)]), 201)


def advise_all(pkgs):
    for i, p in enumerate(sorted(pkgs)):
        ok(advisorye(f"A-{i:02}", "wren", p, [rng(None, None)]), 201)


def via_of(dep=None, **params):
    return {e["package"]: e["via"] for e in full_exposures(**({"deployment_id": dep} if dep else {}), **params)}


class Via(T):
    def test_L134_spec_shape(self):
        for v in ("1.0.0", "1.1.0"):
            ok(releasee("wren", "libz", v), 201)
        ok(put(rel_body("wren", "api", "1.0.0", [entry("libz", "1.0.0", "2.0.0")])), 201)
        ok(put(rel_body("wren", "worker", "1.0.0", [entry("libz", "1.0.0", None)])), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, "1.1.0")]), 201)
        ok(wren_scan("d3", {"api": "1.0.0", "worker": "1.0.0", "libz": "1.0.0"}), 200)
        es = full_exposures()
        self.assertEqual(len(es), 1)
        e = es[0]
        self.assertEqual(list(e).count("via"), 1)
        self.assertEqual((e["deployment_id"], e["advisory_id"], e["ecosystem"], e["package"], e["version"], e["via"]),
                         ("d3", "A1", "wren", "libz", "1.0.0", ["api", "worker"]))
        self.assertEqual(sorted(e), sorted(["deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
                                            "opened_day", "fix_by", "exploited", "overdue", "accepted_until"]))

    def test_L134_top_level_package_reaches_itself(self):
        ok(releasee("wren", "libz", "1.0.0"), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, None)]), 201)
        ok(wren_scan("d1", {"libz": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"libz": ["libz"]})

    def test_L134_no_requirements_means_every_package_is_its_own_top(self):
        seed_graph({"a": [], "b": [], "c": []})
        advise_all(["a", "b", "c"])
        ok(wren_scan("d1", {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"a": ["a"], "b": ["b"], "c": ["c"]})

    def test_L134_diamond_and_depth(self):
        seed_graph({"top": ["left", "right"], "left": ["base"], "right": ["base"], "base": ["deep"], "deep": []})
        advise_all(["top", "left", "right", "base", "deep"])
        ok(wren_scan("d1", {p: "1.0.0" for p in ("top", "left", "right", "base", "deep")}), 200)
        self.assertEqual(via_of(), {"top": ["top"], "left": ["top"], "right": ["top"], "base": ["top"], "deep": ["top"]})

    def test_L134_several_tops_in_package_order_without_repeats(self):
        names = ["9app", "a-app", "a0app", "aapp", "b"]
        spec = {n: ["lib"] for n in names}
        spec["lib"] = ["core"]
        spec["core"] = []
        seed_graph(spec)
        advise_all(["lib", "core"])
        ok(wren_scan("d1", {**{n: "1.0.0" for n in names}, "lib": "1.0.0", "core": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"lib": sorted(names), "core": sorted(names)})
        self.assertEqual(via_of()["lib"], ["9app", "a-app", "a0app", "aapp", "b"])     # code points: digits, '-', then letters

    def test_L134_only_edges_between_run_packages(self):
        seed_graph({"app": ["lib", "missing"], "lib": []})
        advise_all(["app", "lib"])
        ok(wren_scan("d1", {"app": "1.0.0", "lib": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"app": ["app"], "lib": ["app"]})
        ok(wren_scan("d1", {"lib": "1.0.0"}), 200)                       # app is no longer run: lib is top-level
        self.assertEqual(via_of(), {"lib": ["lib"]})

    def test_L133_a_requirement_that_does_not_hold_still_makes_it_required(self):
        ok(releasee("wren", "lib", "1.0.0"), 201)
        ok(put(rel_body("wren", "app", "1.0.0", [entry("lib", "7.0.0", None)])), 201)
        advise_all(["lib", "app"])
        ok(wren_scan("d1", {"app": "1.0.0", "lib": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"app": ["app"], "lib": ["app"]})

    def test_L133_a_cycle_has_no_top_level(self):
        seed_graph({"a": ["b"], "b": ["a"]})
        advise_all(["a", "b"])
        ok(wren_scan("d1", {"a": "1.0.0", "b": "1.0.0"}), 200)
        self.assertEqual(via_of(), {"a": [], "b": []})

    def test_L134_a_cycle_reached_from_a_top(self):
        seed_graph({"a": ["b"], "b": ["c"], "c": ["a"], "app": ["a"]})
        advise_all(["a", "b", "c", "app"])
        ok(wren_scan("d1", {p: "1.0.0" for p in ("a", "b", "c", "app")}), 200)
        self.assertEqual(via_of(), {"a": ["app"], "b": ["app"], "c": ["app"], "app": ["app"]})
        ok(wren_scan("d2", {p: "1.0.0" for p in ("a", "b", "c")}), 200)
        self.assertEqual(via_of("d2"), {"a": [], "b": [], "c": []})

    def test_L134_edges_follow_the_release_that_is_run(self):
        ok(put(rel_body("wren", "lib", "1.0.0")), 201)
        ok(put(rel_body("wren", "app", "1.0.0", [entry("lib")])), 201)
        ok(put(rel_body("wren", "app", "2.0.0", [])), 201)
        advise_all(["lib"])
        ok(wren_scan("d1", {"app": "1.0.0", "lib": "1.0.0"}), 200)
        ok(wren_scan("d2", {"app": "2.0.0", "lib": "1.0.0"}), 200)
        self.assertEqual({(e["deployment_id"], tuple(e["via"])) for e in full_exposures()}, {("d1", ("app",)), ("d2", ("lib",))})

    def test_L134_ecosystems_do_not_mix(self):
        ok(releasee("wren", "lib", "1.0.0"), 201)
        ok(releasee("crane", "lib", "1.0"), 201)
        ok(put(rel_body("wren", "app", "1.0.0", [entry("lib")])), 201)
        ok(advisorye("A1", "wren", "lib", [rng(None, None)]), 201)
        ok(advisorye("A2", "crane", "lib", [rng(None, None)]), 201)
        ok(scane("d1", [("wren", "app", "1.0.0"), ("wren", "lib", "1.0.0"), ("crane", "lib", "1.0")]), 200)
        self.assertEqual({(e["ecosystem"], e["advisory_id"], tuple(e["via"])) for e in full_exposures()},
                         {("wren", "A1", ("app",)), ("crane", "A2", ("lib",))})

    def test_L134_empty_when_none_reaches(self):
        self.test_L133_a_cycle_has_no_top_level()
        for e in full_exposures():
            self.assertIsInstance(e["via"], list)
            self.assertEqual(e["via"], [])

    def test_L134_random_graphs_against_the_model(self):
        for seed in range(25):
            rnd = random.Random(1340 + seed)
            self.setUp() if seed else None
            names = [f"p{i}" for i in range(rnd.randint(3, 7))]
            m = Model3([{"deployment_id": d, "windows": [0]} for d in ("d1", "d2", "d3")])
            for p in names:
                for v in ("1.0.0", "1.1.0"):
                    needs = [(n, "1.0.0" if rnd.random() < 0.5 else None, None) for n in rnd.sample(names, rnd.randint(0, 3)) if n != p]
                    ok(put(rel_body("wren", p, v, [entry(*n) for n in needs])), 201)
                    m.release("wren", p, v, [(n, {"introduced": a, "fixed": b}) for n, a, b in needs])
            for i, p in enumerate(names):
                ok(advisorye(f"A{i}", "wren", p, [rng(None, None)]), 201)
            for d in ("d1", "d2", "d3"):
                run = {p: rnd.choice(("1.0.0", "1.1.0")) for p in names if rnd.random() < 0.7}
                ok(wren_scan(d, run), 200)
                m.run(d, [("wren", p, v) for p, v in run.items()])
            want = {(d, k[1]): v for d in ("d1", "d2", "d3") for k, v in m.via(d).items()}
            got = {(e["deployment_id"], e["package"]): e["via"] for e in full_exposures()}
            self.assertEqual(got, want, f"seed {seed}")

    # ------------------------------------------------------------------- L135
    def test_L135_via_for_team_and_ops_filters_and_pages(self):
        seed_graph({"app": ["lib"], "lib": []})
        advise_all(["lib"])
        for d in ("d1", "d2", "d3"):
            ok(wren_scan(d, {"app": "1.0.0", "lib": "1.0.0"}), 200)
        for token, n in ((OPS, 3), (T1, 2), (T2, 1)):
            es = full_exposures(token)
            self.assertEqual(len(es), n)
            self.assertTrue(all(e["via"] == ["app"] for e in es))
        self.assertEqual(full_exposures(OPS, deployment_id="d2")[0]["via"], ["app"])
        self.assertEqual(full_exposures(OPS, ecosystem="wren")[0]["via"], ["app"])
        r = exposures(OPS, limit=1)
        self.assertEqual(r.full["exposures"][0]["via"], ["app"])
        r = exposures(OPS, limit=1, after="d1/A-00")
        self.assertEqual(r.full["exposures"][0]["via"], ["app"])

    def test_L135_via_follows_the_latest_scan_without_touching_the_exposure(self):
        seed_graph({"app": ["lib"], "lib": [], "cli": ["lib"]})
        advise_all(["lib"])
        ok(wren_scan("d1", {"app": "1.0.0", "lib": "1.0.0"}, 2), 200)
        e0 = full_exposures()[0]
        self.assertEqual((e0["via"], e0["opened_day"]), (["app"], 2))
        ok(wren_scan("d1", {"app": "1.0.0", "cli": "1.0.0", "lib": "1.0.0"}, 5), 200)
        e1 = full_exposures()[0]
        self.assertEqual(e1["via"], ["app", "cli"])
        self.assertEqual((e1["opened_day"], e1["fix_by"]), (e0["opened_day"], e0["fix_by"]))
        ok(wren_scan("d1", {"lib": "1.0.0"}, 6), 200)
        e2 = full_exposures()[0]
        self.assertEqual((e2["via"], e2["opened_day"], e2["fix_by"]), (["lib"], e0["opened_day"], e0["fix_by"]))

    def test_L135_via_when_an_exposure_is_exploited_or_overdue(self):
        seed_graph({"app": ["lib"], "lib": []})
        advise_all(["lib"])
        ok(wren_scan("d1", {"app": "1.0.0", "lib": "1.0.0"}), 200)
        ok(exploited("A-00", 3), 200)
        ok(releasee("wren", "tick", "1.0.0", 400), 201)
        e = full_exposures()[0]
        self.assertEqual((e["via"], e["exploited"], e["overdue"]), (["app"], True, True))

    def test_L135_the_dashboard_still_gets_the_same_records_without_a_token_for_via(self):
        # records seen by a team token carry via too, only for its own deployments
        seed_graph({"app": ["lib"], "lib": []})
        advise_all(["lib"])
        ok(wren_scan("d3", {"app": "1.0.0", "lib": "1.0.0"}), 200)
        self.assertEqual(full_exposures(T1), [])
        self.assertEqual(full_exposures(T2)[0]["via"], ["app"])
