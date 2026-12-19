"""§9 exposures, §11 weights and summary: L2, L58-L66, L72, L73."""
from lib import *


def row(e):
    return (e["deployment_id"], e["advisory_id"], e["version"], e["opened_day"], e["fix_by"])


class Lifecycle(T):
    def test_L2_exposed_exactly_while_inside_a_range(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")]), 201)
        steps = [("1.0.0", 1), ("1.1.0", 1), ("1.2.0", 0), ("1.0.0", 1), ("1.2.0", 0)]
        for day, (v, n) in enumerate(steps):
            ok(scan("d1", pk(libz=v), day), 200)
            self.assertEqual(len(all_exposures()), n, (day, v))

    def test_L2_other_package_does_not_expose(self):
        ok(release("libz", "1.0.0"), 201)
        ok(release("libq", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        ok(scan("d1", pk(libq="1.0.0")), 200)
        self.assertEqual(all_exposures(), [])
        ok(scan("d1", pk(libq="1.0.0", libz="1.0.0")), 200)
        self.assertEqual(len(all_exposures()), 1)

    def test_L58_opens_on_scan_day_closes_on_leaving(self):
        for v in ("1.0.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=75, day=0), 201)
        ok(scan("d1", pk(libz="1.2.0"), 1), 200)
        self.assertEqual(all_exposures(), [])
        ok(scan("d1", pk(libz="1.0.0"), 5), 200)
        self.assertEqual([row(e) for e in all_exposures()], [("d1", "A1", "1.0.0", 5, 35)])
        ok(scan("d1", pk(libz="1.2.0"), 9), 200)
        self.assertEqual(all_exposures(), [])

    def test_L58_reopened_exposure_is_new(self):
        for v in ("1.0.0", "1.2.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0")], sev=95), 201)
        ok(scan("d1", pk(libz="1.0.0"), 2), 200)
        self.assertEqual([row(e) for e in all_exposures()], [("d1", "A1", "1.0.0", 2, 9)])
        ok(scan("d1", pk(libz="1.2.0"), 3), 200)
        ok(scan("d1", pk(libz="1.0.0"), 20), 200)
        self.assertEqual([row(e) for e in all_exposures()], [("d1", "A1", "1.0.0", 20, 27)])

    def test_L58_removing_package_or_empty_scan_closes(self):
        ok(release("libz", "1.0.0"), 201)
        ok(release("libq", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        ok(advisory("A2", "libq", [rng(None, None)]), 201)
        ok(scan("d1", pk(libz="1.0.0", libq="1.0.0")), 200)
        self.assertEqual(len(all_exposures()), 2)
        ok(scan("d1", pk(libq="1.0.0")), 200)
        self.assertEqual([e["advisory_id"] for e in all_exposures()], ["A2"])
        ok(scan("d1", []), 200)
        self.assertEqual(all_exposures(), [])
        self.assertEqual(summary()["open_exposures"], 0)

    def test_L58_publication_after_scan_opens_on_publication_day(self):
        ok(release("libz", "1.0.0"), 201)
        ok(scan("d1", pk(libz="1.0.0"), 3), 200)
        ok(advisory("A1", "libz", [rng(None, None)], sev=10, day=11), 201)
        self.assertEqual([row(e) for e in all_exposures()], [("d1", "A1", "1.0.0", 11, 191)])

    def test_L58_one_exposure_per_deployment_and_advisory(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", None), rng(None, "5.0.0")]), 201)    # overlapping ranges
        ok(scan("d1", pk(libz="1.0.0")), 200)
        ok(scan("d1", pk(libz="1.0.0")), 200)         # a repeat scan with the same content
        self.assertEqual(len(all_exposures()), 1)

    def test_L59_moving_inside_the_ranges_keeps_the_exposure(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "3.0.0"):
            ok(release("libz", v), 201)
        ok(advisory("A1", "libz", [rng("1.0.0", "1.2.0"), rng("3.0.0", None)], sev=95), 201)
        ok(scan("d1", pk(libz="1.0.0"), 2), 200)
        ok(scan("d1", pk(libz="1.1.0"), 4), 200)
        e = all_exposures()
        self.assertEqual([row(x) for x in e], [("d1", "A1", "1.1.0", 2, 9)])
        ok(scan("d1", pk(libz="3.0.0"), 6), 200)             # the other range of the same advisory
        self.assertEqual([row(x) for x in all_exposures()], [("d1", "A1", "3.0.0", 2, 9)])

    def test_L59_unchanged_scan_keeps_opened_day(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=10), 201)
        ok(scan("d1", pk(libz="1.0.0"), 1), 200)
        ok(scan("d1", pk(libz="1.0.0"), 50), 200)
        self.assertEqual([row(e) for e in all_exposures()], [("d1", "A1", "1.0.0", 1, 181)])

    def test_L7_fix_by_never_changes(self):
        seed_basic(day=0)
        base = [row(e) for e in all_exposures()]
        ok(exploited("A1", 1), 200)
        ok(change("d1", 2, criticality=5), 200)
        ok(release("libz", "1.4.0", 3), 201)
        ok(scan("d1", pk(libz="1.1.0"), 4), 200)          # still inside
        ok(advisory("A2", "libz", [rng(None, None)], sev=100, day=5), 201)
        got = [row(e) for e in all_exposures() if e["advisory_id"] == "A1"]
        self.assertEqual(got, [("d1", "A1", "1.1.0", 0, 30)])
        self.assertNotEqual(base, [])

    def test_L60_fields(self):
        seed_basic(day=4)
        e = all_exposures()
        self.assertEqual(e, [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
                              "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False}])

    def test_L61_fix_by_bands(self):
        ok(release("libz", "1.0.0"), 201)
        cases = {0: 180, 39: 180, 40: 90, 69: 90, 70: 30, 89: 30, 90: 7, 100: 7}
        for i, sev in enumerate(cases):
            ok(advisory(f"A{i}", "libz", [rng(None, None)], sev=sev, day=0), 201)
        ok(scan("d1", pk(libz="1.0.0"), 3), 200)
        got = {e["advisory_id"]: e["fix_by"] - e["opened_day"] for e in all_exposures()}
        for i, (sev, days) in enumerate(cases.items()):
            self.assertEqual(got[f"A{i}"], days, f"severity {sev}")
        self.assertTrue(all(e["opened_day"] == 3 for e in all_exposures()))

    def test_L62_exploited_and_overdue(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=95, day=0), 201)      # fix_by 7
        ok(scan("d1", pk(libz="1.0.0"), 0), 200)
        for day, overdue in ((0, False), (6, False), (7, False), (8, True), (30, True)):
            ok(release("libq", f"1.{day}.0", day), 201)                         # moves the highest day
            e = all_exposures()[0]
            self.assertEqual((e["overdue"], e["exploited"]), (overdue, False), day)
            self.assertEqual(summary()["overdue"], 1 if overdue else 0, day)
        ok(exploited("A1", 30), 200)
        e = all_exposures()[0]
        self.assertTrue(e["exploited"] and e["overdue"])

    def test_L62_overdue_uses_highest_accepted_day_not_a_refused_one(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=95, day=0), 201)
        ok(scan("d1", pk(libz="1.0.0"), 0), 200)
        self.s(release("libz", "1.0.0", 500), 409, "already_released")
        self.assertFalse(all_exposures()[0]["overdue"])
        self.assertEqual(summary()["day"], 0)

    def test_L62_exploited_flag_per_advisory(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)]), 201)
        ok(advisory("A2", "libz", [rng(None, None)]), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)
        ok(exploited("A2", 0), 200)
        self.assertEqual({e["advisory_id"]: e["exploited"] for e in all_exposures()}, {"A1": False, "A2": True})
        self.assertEqual(summary()["exploited_open"], 1)


class Listing(T):
    def many(self, n_dep=3, n_adv=3):
        deps = [{"deployment_id": f"d{i:03}", "team_id": "t1" if i % 2 else "t2", "criticality": 1, "windows": [0]}
                for i in range(n_dep)]
        ok(reset(fleet(deployments=deps)), 204)
        ok(release("libz", "1.0.0"), 201)
        for a in range(n_adv):
            ok(advisory(f"A{a:03}", "libz", [rng(None, None)]), 201)
        for d in deps:
            ok(scan(d["deployment_id"], pk(libz="1.0.0")), 200)
        return deps

    def test_L63_empty_and_shape(self):
        r = ok(exposures(), 200)
        self.assertEqual(r.json, {"exposures": [], "has_more": False})

    def test_L63_ordering_and_team_scoping(self):
        self.many(5, 3)
        ops = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures()]
        self.assertEqual(ops, sorted(ops))
        self.assertEqual(len(ops), 15)
        t1 = {e["deployment_id"] for e in all_exposures(T1)}
        t2 = {e["deployment_id"] for e in all_exposures(T2)}
        self.assertEqual(t1, {"d001", "d003"})
        self.assertEqual(t2, {"d000", "d002", "d004"})
        self.assertEqual(len(all_exposures(T1)), 6)

    def test_L63_only_open_exposures(self):
        self.many(2, 2)
        ok(scan("d000", [], 1), 200)
        self.assertEqual({e["deployment_id"] for e in all_exposures()}, {"d001"})

    def test_L64_limit_validation(self):
        self.many(2, 2)
        for bad in (0, 501, -1, "abc", "1.5", "", "1e1", "0x10", "9999999999999999999"):
            self.s(exposures(limit=bad), 422, "validation_failed")
        self.s(exposures(limit=1), 200)
        self.s(exposures(limit=500), 200)
        self.assertEqual(len(all_exposures(limit=3)), 3)

    def test_L64_after_validation(self):
        self.many(2, 2)
        for bad in ("d000", "d000/", "/A000", "d000/A000/x", "d 000/A000", "d000//A000", "", "/", "é/A000",
                    "d000/" + "A" * 65, "x" * 65 + "/A000"):
            self.s(exposures(after=bad), 422, "validation_failed")
        self.s(exposures(after="d000/A000"), 200)

    def test_L64_after_continues_strictly_after_even_if_missing(self):
        self.many(3, 3)
        full = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures()]
        got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(after="d000/A001")]
        self.assertEqual(got, full[2:])
        got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(after="d000/A001x")]    # no such key
        self.assertEqual(got, full[2:])
        got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(after="d0005/A000")]    # no such deployment
        self.assertEqual(got, [x for x in full if x > ("d0005", "A000")])
        self.assertEqual(all_exposures(after="zzz/zzz"), [])
        self.assertEqual(len(all_exposures(after="/".join(["0", "0"]))), 9)
        got = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(after="d000/A002")]
        self.assertEqual(got, full[3:])

    def test_L64_deployment_filter(self):
        self.many(3, 2)
        self.assertEqual({e["deployment_id"] for e in all_exposures(deployment_id="d001")}, {"d001"})
        self.assertEqual(len(all_exposures(deployment_id="d001")), 2)
        self.s(exposures(deployment_id="nope"), 404, "not_found")
        self.s(exposures(T1, deployment_id="d000"), 404, "not_found")
        self.assertEqual(len(all_exposures(T1, deployment_id="d001")), 2)
        both = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures(deployment_id="d001", after="d001/A000")]
        self.assertEqual(both, [("d001", "A001")])
        ok(scan("d002", [], 1), 200)
        self.assertEqual(all_exposures(deployment_id="d002"), [])         # known deployment, no exposures

    def test_L64_default_limit_is_100(self):
        self.many(105, 1)
        r = ok(exposures(), 200)
        self.assertEqual(len(r.json["exposures"]), 100)
        self.assertTrue(r.json["has_more"])
        r = ok(exposures(after="d099/A000"), 200)
        self.assertEqual(len(r.json["exposures"]), 5)
        self.assertFalse(r.json["has_more"])
        self.assertEqual(len(ok(exposures(limit=500), 200).json["exposures"]), 105)

    def test_L65_pagination_walk_and_has_more(self):
        self.many(4, 3)             # 12 exposures
        full = [(e["deployment_id"], e["advisory_id"]) for e in all_exposures()]
        for limit in (1, 2, 5, 11, 12, 13):
            seen, after, pages = [], None, 0
            while True:
                r = ok(exposures(limit=limit, **({"after": after} if after else {})), 200)
                es = r.json["exposures"]
                seen += [(e["deployment_id"], e["advisory_id"]) for e in es]
                pages += 1
                self.assertLessEqual(len(es), limit)
                if not r.json["has_more"]:
                    break
                self.assertEqual(len(es), limit)
                after = f'{es[-1]["deployment_id"]}/{es[-1]["advisory_id"]}'
                self.assertLess(pages, 30)
            self.assertEqual(seen, full, limit)
        # exactly equal to the remaining count: no more
        r = ok(exposures(limit=12), 200)
        self.assertFalse(r.json["has_more"])
        r = ok(exposures(limit=11), 200)
        self.assertTrue(r.json["has_more"])
        r = ok(exposures(limit=2, after="d003/A001"), 200)
        self.assertEqual(len(r.json["exposures"]), 1)
        self.assertFalse(r.json["has_more"])

    def test_L65_team_pagination_only_own(self):
        self.many(6, 2)
        seen, after = [], None
        while True:
            r = ok(exposures(T1, limit=2, **({"after": after} if after else {})), 200)
            seen += [e["deployment_id"] for e in r.json["exposures"]]
            if not r.json["has_more"]:
                break
            e = r.json["exposures"][-1]
            after = f'{e["deployment_id"]}/{e["advisory_id"]}'
        self.assertEqual(seen, ["d001", "d001", "d003", "d003", "d005", "d005"])

    def test_L66_unknown_query_parameter_422(self):
        self.s(get("/exposures?foo=1", OPS), 422, "validation_failed")
        self.s(get("/exposures?limit=5&bar=2", OPS), 422, "validation_failed")
        self.s(get("/exposures?Limit=5", OPS), 422, "validation_failed")
        self.s(get("/exposures?deployment=d1", OPS), 422, "validation_failed")


class Risk(T):
    def test_L73_summary_empty(self):
        self.assertEqual(summary(), {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_L72_weight_factors(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=90, day=0), 201)       # fix_by 7
        ok(scan("d1", pk(libz="1.0.0"), 0), 200)                                 # crit 3
        self.assertEqual(summary()["risk"], 3 * 90)
        ok(exploited("A1", 2), 200)                                              # exploited_day 2 <= day 2
        self.assertEqual(summary()["risk"], 3 * 90 * 10)
        ok(release("libq", "1.0.0", 7), 201)                                     # day 7: not past fix_by
        self.assertEqual(summary()["risk"], 3 * 90 * 10)
        ok(release("libq", "1.1.0", 8), 201)                                     # day 8 > fix_by 7: x5
        s = summary()
        self.assertEqual((s["risk"], s["overdue"], s["exploited_open"], s["open_exposures"]), (3 * 90 * 10 * 5, 1, 1, 1))

    def test_L72_overdue_without_exploit(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=100, day=0), 201)
        ok(scan("d3", pk(libz="1.0.0"), 0), 200)                                 # crit 5
        ok(release("libq", "1.0.0", 9), 201)
        s = summary()
        self.assertEqual((s["risk"], s["overdue"], s["exploited_open"]), (5 * 100 * 5, 1, 0))

    def test_L72_sums_over_open_exposures(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=10), 201)
        ok(advisory("A2", "libz", [rng(None, None)], sev=20), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)         # crit 3
        ok(scan("d2", pk(libz="1.0.0")), 200)         # crit 2
        ok(scan("d3", pk(libz="1.0.0")), 200)         # crit 5
        s = summary()
        self.assertEqual((s["open_exposures"], s["risk"]), (6, (3 + 2 + 5) * (10 + 20)))

    def test_L72_criticality_on_the_day(self):
        ok(release("libz", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=40), 201)
        ok(scan("d1", pk(libz="1.0.0")), 200)
        ok(change("d1", 3, criticality=1), 200)
        self.assertEqual(summary()["risk"], 40)

    def test_L73_summary_counts(self):
        ok(release("libz", "1.0.0"), 201)
        ok(release("libq", "1.0.0"), 201)
        ok(advisory("A1", "libz", [rng(None, None)], sev=95), 201)       # fix_by 7
        ok(advisory("A2", "libq", [rng(None, None)], sev=10), 201)       # fix_by 180
        ok(advisory("A3", "libq", [rng(None, None)], sev=10), 201)
        ok(scan("d1", pk(libz="1.0.0", libq="1.0.0")), 200)
        ok(scan("d3", pk(libz="1.0.0")), 200)
        ok(exploited("A2", 1), 200)
        ok(release("libx", "1.0.0", 20), 201)
        s = summary()
        # d1: A1 overdue (3*95*5), A2 exploited (3*10*10), A3 (3*10); d3: A1 overdue (5*95*5)
        self.assertEqual(s, {"day": 20, "open_exposures": 4, "overdue": 2, "exploited_open": 1,
                             "risk": 3 * 95 * 5 + 3 * 10 * 10 + 3 * 10 + 5 * 95 * 5})

    def test_L73_summary_only_open_exposures_count(self):
        seed_basic()
        ok(scan("d1", pk(libz="1.2.0"), 1), 200)
        self.assertEqual(summary(), {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

    def test_L73_exploited_open_counts_flag_not_day(self):
        seed_basic()
        ok(exploited("A1", 3), 200)
        self.assertEqual(summary()["exploited_open"], 1)
        self.assertEqual(summary()["day"], 3)
