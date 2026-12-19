"""§6-§8 releases, advisories, scans, deployments, changes: L1, L44-L57, L70."""
from lib import *


class Releases(T):
    def test_L44_release_response(self):
        r = ok(release("libz", "1.2.0", 3), 201)
        self.assertEqual(r.json, {"release": {"package": "libz", "version": "1.2.0", "day": 3}})

    def test_L45_duplicate_release_409(self):
        ok(release("libz", "1.2.0", 0), 201)
        r = release("libz", "1.2.0", 0)
        self.s(r, 409, "already_released")
        self.s(release("libz", "1.2.0", 9), 409, "already_released")           # later day, same pair
        self.assertEqual(summary()["day"], 0)                                   # refusal did not move the day
        self.s(release("libz", "1.2.1", 0), 201)                                # other version
        self.s(release("libq", "1.2.0", 0), 201)                                # other package

    def test_L45_package_exists_once_released(self):
        # a scan can only name released versions; releasing a package makes it scannable
        self.s(scan("d1", pk(libz="1.0.0")), 409, "unknown_release")
        ok(release("libz", "1.0.0"), 201)
        self.s(scan("d1", pk(libz="1.0.0")), 200)


class Advisories(T):
    def test_L46_validation(self):
        base = {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, None)], "severity": 5,
                "likelihood": 5, "day": 0}
        bads = [
            {"severity": -1}, {"severity": 101}, {"severity": 50.5}, {"severity": "5"}, {"severity": True},
            {"severity": None}, {"likelihood": -1}, {"likelihood": 1001}, {"likelihood": 1.5}, {"likelihood": "1"},
            {"likelihood": True}, {"likelihood": None}, {"package": 1}, {"package": "Bad"}, {"ranges": []},
        ]
        for bad in bads:
            self.s(post("/advisories", FEED, {**base, **bad}), 422, "validation_failed")
        for missing in ("advisory_id", "package", "ranges", "severity", "likelihood", "day"):
            b = {k: v for k, v in base.items() if k != missing}
            self.s(post("/advisories", FEED, b), 422, "validation_failed")
        for ok_sev, ok_lik in ((0, 0), (100, 1000), (0, 1000), (100, 0), (40, 500)):
            self.s(advisory(f"S{ok_sev}-{ok_lik}", "libz", [rng(None, None)], ok_sev, ok_lik), 201)

    def test_L46_package_need_not_be_released(self):
        self.s(advisory("A1", "never-released", [rng("1.0.0", "2.0.0")]), 201)

    def test_L47_duplicate_advisory(self):
        ok(advisory("A1", "libz", [rng(None, None)], 10, 10), 201)
        self.s(advisory("A1", "libz", [rng(None, None)], 10, 10), 409, "already_exists")
        self.s(advisory("A1", "other", [rng("1.0.0", "2.0.0")], 99, 99), 409, "already_exists")
        r = get("/advisories/A1", OPS).json["advisory"]
        self.assertEqual((r["package"], r["severity"]), ("libz", 10))      # original untouched

    def test_L48_response_shape(self):
        ranges = [rng("1.0.0", "1.2.0"), rng(None, "0.5.0"), rng("3.0.0", None)]
        r = ok(advisory("A1", "libz", ranges, 75, 120, 3), 201)
        self.assertEqual(r.json, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": ranges,
                                               "severity": 75, "likelihood": 120, "published_day": 3,
                                               "exploited_day": None}})

    def test_L49_publication_opens_exposures_that_day(self):
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            ok(release("libz", v, 0), 201)
        ok(release("libq", "1.0.0", 0), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)
        ok(scan("d2", pk(libz="2.0.0")), 200)
        ok(scan("d3", pk(libq="1.0.0", libz="1.5.0")), 200)
        self.assertEqual(all_exposures(), [])
        ok(advisory("A1", "libz", [rng("1.0.0", "2.0.0")], 95, 10, 6), 201)
        e = all_exposures()
        self.assertEqual([(x["deployment_id"], x["advisory_id"], x["package"], x["version"], x["opened_day"], x["fix_by"])
                          for x in e],
                         [("d1", "A1", "libz", "1.0.0", 6, 13), ("d3", "A1", "libz", "1.5.0", 6, 13)])

    def test_L50_exploited(self):
        ok(advisory("A1", "libz", [rng(None, None)], 10, 10, 2), 201)
        r = ok(exploited("A1", 9), 200)
        self.assertEqual(r.json["advisory"], {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, None)],
                                              "severity": 10, "likelihood": 10, "published_day": 2,
                                              "exploited_day": 9})
        self.s(exploited("A1", 12), 409, "already_exploited")
        self.s(exploited("A1", 9), 409, "already_exploited")
        self.assertEqual(get("/advisories/A1", OPS).json["advisory"]["exploited_day"], 9)
        self.s(exploited("nope", 12), 404, "not_found")

    def test_L50_exploited_flag_reaches_open_exposures(self):
        seed_basic()
        self.assertFalse(all_exposures()[0]["exploited"])
        ok(exploited("A1", 2), 200)
        self.assertTrue(all_exposures()[0]["exploited"])
        self.assertEqual(summary()["exploited_open"], 1)

    def test_L51_get_advisory(self):
        ok(advisory("A1", "libz", [rng("1.0.0", None)], 40, 7, 1), 201)
        r = ok(get("/advisories/A1", OPS), 200)
        self.assertEqual(r.json["advisory"]["advisory_id"], "A1")
        self.assertEqual(r.json["advisory"]["published_day"], 1)
        self.assertEqual(sorted(r.json), ["advisory"])
        self.s(get("/advisories/nope", OPS), 404, "not_found")


class Scans(T):
    def test_L52_scan_replaces_everything(self):
        for p, v in (("liba", "1.0.0"), ("libb", "1.0.0"), ("libc", "1.0.0")):
            ok(release(p, v), 201)
        r = ok(scan("d1", pk(liba="1.0.0", libb="1.0.0"), 2), 200)
        self.assertEqual(r.json["deployment"]["packages"], pk(liba="1.0.0", libb="1.0.0"))
        r = ok(scan("d1", pk(libc="1.0.0"), 3), 200)
        self.assertEqual(r.json["deployment"]["packages"], pk(libc="1.0.0"))
        self.assertEqual(deployment("d1").json["deployment"]["packages"], pk(libc="1.0.0"))
        r = ok(scan("d1", [], 4), 200)
        self.assertEqual(r.json["deployment"]["packages"], [])
        self.assertEqual(r.json["deployment"]["last_scan_day"], 4)
        self.assertEqual(deployment("d1").json["deployment"]["packages"], [])

    def test_L52_response_is_the_deployment(self):
        ok(release("libz", "1.0.0"), 201)
        r = ok(scan("d1", pk(libz="1.0.0"), 4), 200)
        self.assertEqual(r.json, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                                 "windows": [0, 3], "packages": pk(libz="1.0.0"),
                                                 "last_scan_day": 4}})

    def test_L53_duplicate_package_422(self):
        ok(release("libz", "1.0.0"), 201)
        ok(release("libz", "1.1.0"), 201)
        for pkgs in ([{"package": "libz", "version": "1.0.0"}] * 2,
                     [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.1.0"}]):
            self.s(scan("d1", pkgs), 422, "validation_failed")
        self.s(scan("d1", [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "9.9.9"}]),
               422, "validation_failed")        # 422 body check before the unknown_release state check
        self.assertIsNone(deployment("d1").json["deployment"]["last_scan_day"])

    def test_L53_unknown_release_409_changes_nothing(self):
        ok(release("libz", "1.0.0"), 201)
        ok(scan("d1", pk(libz="1.0.0"), 1), 200)
        self.s(scan("d1", pk(libz="1.0.0", libq="1.0.0"), 2), 409, "unknown_release")       # package never released
        self.s(scan("d1", pk(libz="1.7.0"), 2), 409, "unknown_release")                    # version never released
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), (pk(libz="1.0.0"), 1))
        self.assertEqual(summary()["day"], 1)

    def test_L53_bad_scan_shapes(self):
        ok(release("libz", "1.0.0"), 201)
        for pkgs in ("x", None, {"package": "libz", "version": "1.0.0"}, [None], ["libz"], [{"package": "libz"}],
                     [{"version": "1.0.0"}]):
            self.s(post("/deployments/d1/scans", SCAN, {"day": 0, "packages": pkgs}), 422, "validation_failed")
        self.s(post("/deployments/d1/scans", SCAN, {"day": 0}), 422, "validation_failed")

    def test_L54_deployment_record(self):
        r = ok(deployment("d1"), 200)
        self.assertEqual(r.json, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                                 "windows": [0, 3], "packages": [], "last_scan_day": None}})
        self.assertEqual(deployment("d1", T1).json, r.json)

    def test_L54_packages_in_package_order(self):
        names = ["zlib", "a-b", "a0", "libz", "alpha", "0lib", "a"]
        for n in names:
            ok(release(n, "1.0.0"), 201)
        ok(scan("d1", [{"package": n, "version": "1.0.0"} for n in names]), 200)       # sent unordered
        got = [p["package"] for p in deployment("d1").json["deployment"]["packages"]]
        self.assertEqual(got, sorted(names))

    def test_L1_what_runs_is_the_last_scan(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")]), 201)
        ok(scan("d1", pk(libz="1.0.0"), 0), 200)
        before = deployment("d1").json
        ok(plan(0, 5), 201)                                            # plan
        ok(release("libz", "1.3.0", 0), 201)                           # release
        ok(advisory("A2", "libz", [rng(None, None)], day=0), 201)      # advisory
        ok(exploited("A1", 0), 200)                                    # exploit
        ok(change("d1", 0, criticality=4, windows=[2]), 200)           # change
        ok(post("/tokens", OPS, {"team_id": "t1", "token": "n", "day": 0}), 200)
        after = deployment("d1").json["deployment"]
        self.assertEqual(after["packages"], before["deployment"]["packages"])
        self.assertEqual(after["last_scan_day"], 0)
        ok(scan("d1", pk(libz="1.1.0"), 1), 200)
        self.assertEqual(deployment("d1").json["deployment"]["packages"], pk(libz="1.1.0"))

    def test_L70_plan_changes_nothing_a_deployment_runs(self):
        seed_basic()
        before = (deployment("d1").json, all_exposures(), summary())
        r = ok(plan(0, 10), 201)
        self.assertTrue(r.json["plan"]["upgrades"])
        self.assertEqual((deployment("d1").json, all_exposures(), summary()), before)
        ok(scan("d1", pk(libz=r.json["plan"]["upgrades"][0]["version"]), 1), 200)      # only the scan changes it
        self.assertEqual(all_exposures(), [])

    def test_L1_scan_of_other_deployment_is_independent(self):
        ok(release("libz", "1.0.0"), 201)
        ok(scan("d1", pk(libz="1.0.0"), 1), 200)
        ok(scan("d2", [], 2), 200)
        self.assertEqual(deployment("d1").json["deployment"]["packages"], pk(libz="1.0.0"))


class Changes(T):
    def test_L55_validation(self):
        bads = [{}, {"criticality": 0}, {"criticality": 6}, {"criticality": "3"}, {"criticality": 3.5},
                {"criticality": True}, {"criticality": None}, {"windows": []}, {"windows": [7]}, {"windows": [-1]},
                {"windows": [1, 1]}, {"windows": ["1"]}, {"windows": [1.5]}, {"windows": 3}, {"windows": None},
                {"windows": [True]}, {"criticality": 2, "windows": []}, {"criticality": 9, "windows": [1]}]
        for bad in bads:
            self.s(post("/deployments/d1/changes", OPS, {"day": 0, **bad}), 422, "validation_failed")
        self.s(post("/deployments/nope/changes", OPS, {"day": 0, "criticality": 2}), 404, "not_found")
        d = deployment("d1").json["deployment"]
        self.assertEqual((d["criticality"], d["windows"]), (3, [0, 3]))

    def test_L55_response_and_partial_updates(self):
        r = ok(change("d1", 1, criticality=5), 200)
        self.assertEqual(r.json, {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 5,
                                                 "windows": [0, 3], "packages": [], "last_scan_day": None}})
        r = ok(change("d1", 2, windows=[6]), 200)
        self.assertEqual((r.json["deployment"]["criticality"], r.json["deployment"]["windows"]), (5, [6]))
        r = ok(change("d1", 3, windows=[1, 2], criticality=1), 200)
        self.assertEqual((r.json["deployment"]["criticality"], r.json["deployment"]["windows"]), (1, [1, 2]))
        d = deployment("d1", T1).json["deployment"]
        self.assertEqual((d["criticality"], d["windows"]), (1, [1, 2]))

    def test_L57_windows_ascending(self):
        body = fleet(deployments=[{"deployment_id": "w", "team_id": "t1", "criticality": 1, "windows": [5, 0, 3]}])
        ok(reset(body), 204)
        self.assertEqual(deployment("w").json["deployment"]["windows"], [0, 3, 5])
        r = ok(change("w", 0, windows=[6, 1, 4]), 200)
        self.assertEqual(r.json["deployment"]["windows"], [1, 4, 6])
        self.assertEqual(deployment("w").json["deployment"]["windows"], [1, 4, 6])

    def test_L56_new_values_from_change_day(self):
        ok(release("libz", "1.0.0"), 201)
        ok(release("libz", "1.2.0"), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], 50, 10), 201)
        ok(scan("d1", pk(libz="1.0.0"), 0), 200)
        self.assertEqual(summary()["risk"], 3 * 50)
        ok(change("d1", 1, criticality=5), 200)
        self.assertEqual(summary()["risk"], 5 * 50)
        ok(change("d1", 2, criticality=1), 200)
        self.assertEqual(summary()["risk"], 1 * 50)

    def test_L56_change_does_not_move_fix_by(self):
        seed_basic()
        before = all_exposures()
        ok(change("d1", 5, criticality=5, windows=[5]), 200)
        self.assertEqual([(e["opened_day"], e["fix_by"]) for e in all_exposures()],
                         [(e["opened_day"], e["fix_by"]) for e in before])

    def test_L56_plans_use_the_windows_after_the_change(self):
        seed_basic()
        ok(change("d1", 4, windows=[4]), 200)
        self.assertEqual(ok(plan(4, 3), 201).json["plan"]["upgrades"] and True, True)     # day 4 is now a window
        ok(change("d1", 8, windows=[2]), 200)
        self.assertEqual(ok(plan(8, 3), 201).json["plan"]["upgrades"], [])                 # 8 mod 7 = 1
        self.assertTrue(ok(plan(9, 3), 201).json["plan"]["upgrades"])                      # 9 mod 7 = 2

    def test_L56_change_day_equal_to_plan_day(self):
        seed_basic()
        ok(change("d1", 1, windows=[1]), 200)                        # was {0,3}: day 1 now in
        self.assertTrue(ok(plan(1, 3), 201).json["plan"]["upgrades"])
