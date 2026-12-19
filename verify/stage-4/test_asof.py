"""Stage 3 reading the past: L140-L146."""
import random

import ref
from replay import Replay
from tables import CHAINS, EQUAL
from lib import *
from test_requires import rel_body, put, entry

DEPS = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}]
TEAMS = {"t1": T1, "t2": T2}


class Played(T):
    """Drives the service and keeps the replay model beside it."""
    RESET = False

    def start(self, deps=None):
        self.deps = deps or [dict(d) for d in DEPS]
        ok(reset(fleet(deployments=self.deps)), 204)
        self.h = Replay(self.deps, TEAMS)

    def rel(self, eco, pkg, ver, requires=(), day=0):
        ok(put(rel_body(eco, pkg, ver, [entry(*r) for r in requires], day)), 201)
        self.h.add(day, "release", eco=eco or "plain", pkg=pkg, ver=ver, requires=list(requires))

    def adv(self, aid, eco, pkg, ranges, sev=50, day=0, lik=100):
        ok(advisorye(aid, eco, pkg, ranges, sev, lik, day), 201)
        self.h.add(day, "advisory", aid=aid, eco=eco or "plain", pkg=pkg, ranges=ranges, sev=sev)

    def expl(self, aid, day):
        ok(exploited(aid, day), 200)
        self.h.add(day, "exploit", aid=aid)

    def scan_(self, dep, running, day):
        ok(scane(dep, running, day), 200)
        self.h.add(day, "scan", dep=dep, running=[(e or "plain", p, v) for e, p, v in running])

    def change_(self, dep, day, crit=None, windows=None):
        f = {}
        if crit is not None:
            f["criticality"] = crit
        if windows is not None:
            f["windows"] = windows
        ok(change(dep, day, **f), 200)
        self.h.add(day, "change", dep=dep, crit=crit, windows=windows)

    # ---------------------------------------------------------------- comparison
    def check_day(self, d, limit=500):
        want = self.h.at(d)
        got = full_exposures(OPS, as_of=d, limit=limit)
        self.assertEqual(got, want["rows"], f"exposures as_of={d}")
        r = summary_at(d)
        self.s(r, 200)
        self.assertEqual(r.full, want["summary"], f"summary as_of={d}")
        for dep in self.h.start:
            r = deployment_at(dep, d)
            self.s(r, 200)
            self.assertEqual(r.full["deployment"], want["deployments"][dep], f"deployment {dep} as_of={d}")
        return want

    def check_all(self, limit=500, days=None):
        for d in (range(self.h.highest + 1) if days is None else days):
            self.check_day(d, limit)
        # as of the highest day is the present
        top = self.h.highest
        self.assertEqual(full_exposures(OPS, as_of=top), full_exposures(OPS))
        cur = get("/summary", OPS).full
        self.assertEqual(summary_at(top).full, cur)
        for dep in self.h.start:
            self.assertEqual(deployment_at(dep, top).full, get(f"/deployments/{dep}", OPS).full)


class Validation(Played):
    def setUp(self):
        self.start()

    def bad(self, value, path="/exposures", token=OPS):
        r = get(f"{path}?as_of={urllib.parse.quote(str(value), safe='')}", token)
        self.s(r, 422, "validation_failed")

    def test_L140_values_that_are_not_a_day(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        for v in ("abc", "", "-1", "1.5", "1.0", "+1", " 1", "1 ", "0x1", "1e1", "null", "true", "١", "9" * 30, "1,2", "[1]",
                  "--1"):
            for path in ("/exposures", "/summary", "/deployments/d1"):
                self.bad(v, path)

    def test_L140_zero_and_the_highest_accepted_day_are_valid(self):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            self.s(get(f"{path}?as_of=0", OPS), 200)
            self.bad(1, path)
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        for path in ("/exposures", "/summary", "/deployments/d1"):
            for d in (0, 1, 4, 5):
                self.s(get(f"{path}?as_of={d}", OPS), 200)
            for d in (6, 7, 100, 2 ** 31, 10 ** 9):
                self.bad(d, path)

    def test_L140_the_highest_day_rises_only_with_accepted_requests(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        self.s(release("libz", "1.0.0", 9), 201)
        self.s(release("libz", "1.0.0", 20), 409, "already_released")        # refused: day 20 is not accepted
        self.bad(20)
        self.s(get("/exposures?as_of=9", OPS), 200)
        self.s(post("/releases", FEED, {"package": "x", "version": "1.0.0", "day": 30, "requires": "bad"}), 422)
        self.bad(30)
        self.s(release("libz", "1.0.1", 3), 409, "stale_time")
        self.bad(10)
        self.s(post("/plans", OPS, {"day": 12, "slots": 1}), 201)               # a plan is a request with a day
        self.s(get("/summary?as_of=12", OPS), 200)
        self.bad(13, "/summary")

    def test_L140_after_a_reset_the_highest_day_is_zero_again(self):
        ok(releasee("wren", "libz", "1.0.0", 8), 201)
        self.s(get("/summary?as_of=8", OPS), 200)
        ok(reset(), 204)
        self.s(get("/summary?as_of=0", OPS), 200)
        self.bad(1, "/summary")

    def test_L140_other_errors_come_first(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        self.s(get("/summary?as_of=2"), 401)
        self.s(get("/summary?as_of=bad", T1), 403)
        self.s(get("/summary?as_of=bad", FEED), 403)
        self.s(get("/exposures?as_of=bad", FEED), 403)
        self.s(get("/exposures?as_of=bad"), 401)
        self.s(get("/exposures?as_of=bad", "nope"), 401)
        self.s(get("/deployments/d3?as_of=bad", T1), 404)                  # not its team's: 404 before the body-ish checks
        self.s(get("/deployments/nope?as_of=bad", OPS), 404)
        self.s(get("/exposures?deployment_id=nope&as_of=2", OPS), 404)
        self.s(get("/exposures?deployment_id=d3&as_of=2", T1), 404)

    def test_L140_checked_after_limit_and_after(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        for q in ("limit=0&as_of=bad", "limit=501&as_of=bad", "limit=x&as_of=2", "after=nope&as_of=bad", "after=a/b/c&as_of=2",
                  "as_of=bad&limit=0", "as_of=2&after=x", "limit=0&as_of=2", "limit=1&after=d1/A1&as_of=bad"):
            self.s(get(f"/exposures?{q}", OPS), 422, "validation_failed")
        self.s(get("/exposures?limit=1&after=d1/A1&as_of=2", OPS), 200)
        self.s(get("/exposures?limit=500&as_of=0", OPS), 200)

    def test_L140_unknown_parameters_are_still_refused_with_as_of(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        self.s(get("/exposures?as_of=2&x=1", OPS), 422, "validation_failed")
        self.s(get("/exposures?as_of=2&known=x", OPS), 422, "validation_failed")
        self.s(get("/deployments/d1?as_of=2&known=2", OPS), 422, "validation_failed")     # known: /exposures and /summary only (L173)

    def test_L144_deployment_as_of_validation_and_ids(self):
        ok(releasee("wren", "libz", "1.0.0", 5), 201)
        self.s(get("/deployments/d1?as_of=3", T1), 200)
        self.s(get("/deployments/d3?as_of=3", T1), 404)
        self.s(get("/deployments/nope?as_of=3", OPS), 404)
        self.s(get("/deployments/d1?as_of=6", OPS), 422, "validation_failed")
        self.s(get("/deployments/d1?as_of=x", T1), 422, "validation_failed")

    def test_L145_as_of_never_hides_a_deployment(self):
        ok(releasee("wren", "libz", "1.0.0", 6), 201)
        for d in range(7):
            for dep in ("d1", "d2", "d3"):
                r = self.s(deployment_at(dep, d), 200)
                self.assertEqual(r.full["deployment"]["deployment_id"], dep)
                self.assertIsNone(r.full["deployment"]["last_scan_day"])
                self.assertEqual(r.full["deployment"]["packages"], [])
        self.assertEqual(deployment_at("d1", 0).full["deployment"]["criticality"], 3)

    def test_L143_team_visibility_with_as_of(self):
        ok(releasee("wren", "libz", "1.0.0", 0), 201)
        ok(advisorye("A1", "wren", "libz", [rng(None, None)], 50, 100, 0), 201)
        for d in ("d1", "d2", "d3"):
            ok(scane(d, [("wren", "libz", "1.0.0")], 1), 200)
        self.assertEqual([e["deployment_id"] for e in full_exposures(T1, as_of=1)], ["d1", "d2"])
        self.assertEqual([e["deployment_id"] for e in full_exposures(T2, as_of=1)], ["d3"])
        self.assertEqual([e["deployment_id"] for e in full_exposures(OPS, as_of=1)], ["d1", "d2", "d3"])
        self.assertEqual(full_exposures(T1, as_of=0), [])
        self.s(get("/exposures?deployment_id=d3&as_of=1", T1), 404)
        self.s(get("/exposures?deployment_id=nope&as_of=1", OPS), 404)
        self.assertEqual([e["deployment_id"] for e in full_exposures(OPS, as_of=1, deployment_id="d2")], ["d2"])


class Semantics(Played):
    def setUp(self):
        self.start()

    def test_L141_a_scripted_quarter(self):
        self.rel("wren", "libz", "1.0.0", day=1)
        self.rel("wren", "libz", "1.1.0", day=1)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 1)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], sev=95, day=2)            # fix_by 9
        self.expl("A1", 4)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 6)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 8)                              # reopened: opened_day 8, fix_by 15
        self.rel("wren", "tick", "1.0.0", day=20)
        got = {d: [(e["opened_day"], e["fix_by"], e["exploited"], e["overdue"]) for e in as_of(d)] for d in range(21)}
        self.assertEqual(got[0], [])
        self.assertEqual(got[1], [])
        self.assertEqual(got[2], [(2, 9, False, False)])
        self.assertEqual(got[3], [(2, 9, False, False)])
        self.assertEqual(got[4], [(2, 9, True, False)])
        self.assertEqual(got[5], [(2, 9, True, False)])
        self.assertEqual(got[6], [])
        self.assertEqual(got[7], [])
        self.assertEqual(got[8], [(8, 15, True, False)])
        self.assertEqual(got[15], [(8, 15, True, False)])
        self.assertEqual(got[16], [(8, 15, True, True)])
        self.assertEqual(got[20], [(8, 15, True, True)])
        self.check_all()

    def test_L141_version_and_via_as_they_were(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("wren", "libz", "1.1.0")
        self.rel("wren", "libz", "1.2.0")
        self.rel("wren", "api", "1.0.0", [("libz", None, None)])
        self.adv("A1", "wren", "libz", [rng(None, "1.2.0")], 60, day=1)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)
        self.scan_("d1", [("wren", "libz", "1.1.0"), ("wren", "api", "1.0.0")], 5)       # still inside: same exposure
        self.scan_("d1", [("wren", "libz", "1.1.0")], 9)
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in as_of(2)], [("1.0.0", ["libz"], 2)])
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in as_of(4)], [("1.0.0", ["libz"], 2)])
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in as_of(5)], [("1.1.0", ["api"], 2)])
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in as_of(8)], [("1.1.0", ["api"], 2)])
        self.assertEqual([(e["version"], e["via"], e["opened_day"]) for e in as_of(9)], [("1.1.0", ["libz"], 2)])
        self.check_all()

    def test_L141_the_version_text_is_the_one_the_scan_wrote(self):
        self.rel("wren", "libz", "1.0.0+a")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 60)
        self.scan_("d1", [("wren", "libz", "1.0.0+b")], 1)
        self.scan_("d1", [("wren", "libz", "1.0.0+c")], 3)
        self.assertEqual([e["version"] for e in as_of(1)], ["1.0.0+b"])
        self.assertEqual([e["version"] for e in as_of(2)], ["1.0.0+b"])
        self.assertEqual([e["version"] for e in as_of(3)], ["1.0.0+c"])

    def test_L141_nothing_after_as_of_shows(self):
        self.rel("wren", "libz", "1.0.0", day=1)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 1)
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 60, day=4)
        self.adv("A2", "wren", "libz", [rng(None, "1.1.0")], 60, day=6)
        self.expl("A2", 7)
        self.assertEqual([e["advisory_id"] for e in as_of(3)], [])
        self.assertEqual([e["advisory_id"] for e in as_of(4)], ["A1"])
        self.assertEqual([(e["advisory_id"], e["exploited"]) for e in as_of(6)], [("A1", False), ("A2", False)])
        self.assertEqual([(e["advisory_id"], e["exploited"]) for e in as_of(7)], [("A1", False), ("A2", True)])
        self.assertEqual([(e["advisory_id"], e["exploited"]) for e in as_of(7)], [("A1", False), ("A2", True)])
        self.check_all()

    def test_L141_overdue_is_as_of_greater_than_fix_by(self):
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "wren", "libz", [rng(None, "2.0.0")], 95, day=0)               # fix_by 7
        self.scan_("d1", [("wren", "libz", "1.0.0")], 0)
        self.rel("wren", "tick", "1.0.0", day=10)
        self.assertEqual([as_of(d)[0]["overdue"] for d in range(11)], [False] * 8 + [True] * 3)
        self.assertFalse(full_exposures(OPS, as_of=7)[0]["overdue"])
        self.assertTrue(full_exposures(OPS, as_of=8)[0]["overdue"])
        self.assertTrue(full_exposures(OPS)[0]["overdue"])

    def test_L141_exploited_day_is_inclusive_and_exploit_changes_nothing_before(self):
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "wren", "libz", [rng(None, None)], 40)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 0)
        self.expl("A1", 3)
        self.rel("wren", "tick", "1.0.0", day=5)
        self.assertEqual([as_of(d)[0]["exploited"] for d in range(6)], [False, False, False, True, True, True])
        self.assertEqual([summary_at(d).full["exploited_open"] for d in range(6)], [0, 0, 0, 1, 1, 1])
        self.assertEqual([summary_at(d).full["risk"] for d in range(6)], [120, 120, 120, 1200, 1200, 1200])

    def test_L142_summary_weights_use_the_criticality_of_that_day(self):
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "wren", "libz", [rng(None, None)], 100, day=0)                  # fix_by 7
        self.scan_("d1", [("wren", "libz", "1.0.0")], 0)                                # crit 3
        self.change_("d1", 3, crit=5)
        self.change_("d1", 6, crit=1)
        self.rel("wren", "tick", "1.0.0", day=9)
        got = {d: summary_at(d).full for d in range(10)}
        self.assertEqual({d: g["risk"] for d, g in got.items()},
                         {d: (300 if d < 3 else 500 if d < 6 else 100) * (5 if d > 7 else 1) for d in range(10)})
        self.assertTrue(all(g["day"] == d for d, g in got.items()))
        self.assertEqual([got[d]["overdue"] for d in range(10)], [0] * 8 + [1, 1])
        self.check_all()

    def test_L142_summary_counts(self):
        for p in ("a", "b", "c"):
            self.rel("wren", p, "1.0.0")
        self.adv("A1", "wren", "a", [rng(None, None)], 95, day=1)
        self.adv("A2", "wren", "b", [rng(None, None)], 10, day=2)
        self.adv("A3", "wren", "c", [rng(None, None)], 50, day=3)
        for d in ("d1", "d2", "d3"):
            self.scan_(d, [("wren", "a", "1.0.0"), ("wren", "b", "1.0.0"), ("wren", "c", "1.0.0")], 4)
        self.expl("A2", 5)
        self.rel("wren", "tick", "1.0.0", day=12)
        s = {d: summary_at(d).full for d in range(13)}
        self.assertEqual([s[d]["open_exposures"] for d in range(13)], [0, 0, 0, 0] + [9] * 9)
        self.assertEqual([s[d]["exploited_open"] for d in range(13)], [0] * 5 + [3] * 8)
        self.assertEqual([s[d]["overdue"] for d in range(13)], [0] * 12 + [3])
        self.assertEqual(summary_at(12).full, get("/summary", OPS).full)
        self.check_all()

    def test_L143_other_parameters_with_as_of(self):
        self.rel("wren", "a", "1.0.0")
        self.rel("heron", "a", "1.0")
        self.rel("wren", "b", "1.0.0")
        for i, (e, p) in enumerate((("wren", "a"), ("heron", "a"), ("wren", "b"))):
            self.adv(f"A{i}", e, p, [rng(None, None)], 50, day=1)
        for d in ("d1", "d2", "d3"):
            self.scan_(d, [("wren", "a", "1.0.0"), ("heron", "a", "1.0"), ("wren", "b", "1.0.0")], 2)
        self.rel("wren", "tick", "1.0.0", day=3)
        everything = as_of(2)
        self.assertEqual(len(everything), 9)
        self.assertEqual(as_of(2, ecosystem="heron"), [e for e in everything if e["ecosystem"] == "heron"])
        self.assertEqual(as_of(2, deployment_id="d2"), [e for e in everything if e["deployment_id"] == "d2"])
        self.assertEqual(as_of(2, ecosystem="wren", deployment_id="d1"),
                         [e for e in everything if e["deployment_id"] == "d1" and e["ecosystem"] == "wren"])
        self.assertEqual(as_of(1), [])
        # paging walks the same list
        seen, after = [], None
        while True:
            q = {"as_of": 2, "limit": 2, **({"after": after} if after else {})}
            r = exposures(OPS, **q)
            self.s(r, 200)
            seen += r.full["exposures"]
            self.assertEqual(len(r.full["exposures"]) <= 2, True)
            if not r.full["has_more"]:
                break
            after = f'{seen[-1]["deployment_id"]}/{seen[-1]["advisory_id"]}'
        self.assertEqual(seen, everything)
        # after is strict even when that key is not open as of that day
        r = exposures(OPS, as_of=2, after="d1/ZZZ", limit=100)
        self.assertEqual([x["deployment_id"] for x in r.full["exposures"]][0], "d2")
        self.s(exposures(OPS, as_of=2, ecosystem="nope"), 422, "validation_failed")

    def test_L144_deployment_as_it_stood(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("heron", "libz", "1.0")
        self.scan_("d1", [("wren", "libz", "1.0.0")], 2)
        self.change_("d1", 3, windows=[5, 2])
        self.change_("d1", 4, crit=1)
        self.scan_("d1", [("heron", "libz", "1.0"), ("wren", "libz", "1.0.0")], 6)
        self.rel("wren", "tick", "1.0.0", day=8)
        d = lambda x: deployment_at("d1", x).full["deployment"]
        self.assertEqual((d(0)["criticality"], d(0)["windows"], d(0)["packages"], d(0)["last_scan_day"]), (3, [0, 3], [], None))
        self.assertEqual((d(1)["last_scan_day"], d(1)["packages"]), (None, []))
        self.assertEqual((d(2)["last_scan_day"], d(2)["packages"]), (2, [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]))
        self.assertEqual((d(3)["windows"], d(3)["criticality"], d(3)["last_scan_day"]), ([2, 5], 3, 2))
        self.assertEqual((d(4)["windows"], d(4)["criticality"]), ([2, 5], 1))
        self.assertEqual((d(5)["last_scan_day"], len(d(5)["packages"])), (2, 1))
        self.assertEqual([p["ecosystem"] for p in d(6)["packages"]], ["heron", "wren"])
        self.assertEqual(d(6)["last_scan_day"], 6)
        self.assertEqual(d(8), get("/deployments/d1", OPS).full["deployment"])
        self.assertEqual(sorted(d(2)), ["criticality", "deployment_id", "last_scan_day", "packages", "team_id", "windows"])
        self.assertEqual(d(2)["team_id"], "t1")
        # a team reads its own deployment as it stood too
        self.assertEqual(get("/deployments/d1?as_of=3", T1).full["deployment"], d(3))

    def test_L144_an_empty_scan_is_a_scan(self):
        self.rel("wren", "libz", "1.0.0")
        self.scan_("d1", [("wren", "libz", "1.0.0")], 1)
        self.scan_("d1", [], 3)
        self.rel("wren", "tick", "1.0.0", day=5)
        self.assertEqual(deployment_at("d1", 2).full["deployment"]["packages"][0]["package"], "libz")
        d = deployment_at("d1", 3).full["deployment"]
        self.assertEqual((d["packages"], d["last_scan_day"]), ([], 3))
        self.check_all()

    def test_L141_changes_on_the_same_day_all_count(self):
        self.rel("wren", "libz", "1.0.0")
        self.adv("A1", "wren", "libz", [rng(None, None)], 80)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 1)
        self.change_("d2", 1, crit=4)
        self.change_("d2", 1, windows=[6])
        self.scan_("d2", [], 1)
        self.scan_("d2", [("wren", "libz", "1.0.0")], 1)                              # same day: closed and opened again
        self.rel("wren", "tick", "1.0.0", day=2)
        self.assertEqual([(e["opened_day"]) for e in as_of(1)], [1])
        self.assertEqual(deployment_at("d2", 1).full["deployment"]["windows"], [6])
        self.assertEqual(summary_at(1).full["risk"], 4 * 80)
        self.check_all()

    def test_L141_a_closed_exposure_is_not_listed_and_history_before_it_is(self):
        self.rel("wren", "libz", "1.0.0")
        self.rel("wren", "libz", "1.1.0")
        self.adv("A1", "wren", "libz", [rng(None, "1.1.0")], 80)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 1)
        self.scan_("d1", [("wren", "libz", "1.1.0")], 2)
        self.assertEqual(len(as_of(1)), 1)
        self.assertEqual(as_of(2), [])
        self.assertEqual(full_exposures(OPS), [])
        self.assertEqual(len(full_exposures(OPS, as_of=1)), 1)
        self.assertEqual(summary_at(1).full["open_exposures"], 1)
        self.assertEqual(summary_at(2).full["open_exposures"], 0)
        self.assertEqual(summary_at(2).full["risk"], 0)

    def test_L141_a_stale_or_refused_request_is_not_part_of_the_history(self):
        self.rel("wren", "libz", "1.0.0", day=3)
        self.adv("A1", "wren", "libz", [rng(None, None)], 80, day=3)
        self.scan_("d1", [("wren", "libz", "1.0.0")], 3)
        self.rel("wren", "tick20", "1.0.0", day=20)
        self.s(scane("d1", [], 5), 409, "stale_time")                      # 15 below the highest day
        self.s(scane("d1", [("wren", "libz", "9.9.9")], 6), 409, "unknown_release")
        self.s(post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 1}), 409, "stale_time")
        self.assertEqual(len(as_of(3)), 1)
        self.assertEqual(len(as_of(4)), 1)
        self.assertEqual(deployment_at("d1", 5).full["deployment"]["criticality"], 3)
        self.check_all()


def random_history(rnd, h, days=14):
    """Plays a random valid history through h (a Played)."""
    pk = {}                                                       # (eco, pkg) -> released texts
    names = {"plain": ["libz", "libq"], "wren": ["libz", "app", "api"], "heron": ["libz", "app"], "crane": ["libz"]}
    advs = []
    aid = 0
    day = 0
    for _ in range(rnd.randint(25, 60)):
        day = min(days, day + rnd.choice((0, 0, 0, 1, 1, 2)))
        kind = rnd.choice(("release", "release", "release", "advisory", "scan", "scan", "scan", "exploit", "change"))
        if kind == "release" or not pk:
            e = rnd.choice(list(names))
            p = rnd.choice(names[e])
            chain = CHAINS[e]
            t = rnd.choice(chain)
            if any(ref.cmp(e, t, x) == 0 for x in pk.get((e, p), ())):
                continue
            needs = []
            if rnd.random() < 0.5:
                others = [n for n in names[e] if n != p]
                for n in rnd.sample(others, rnd.randint(0, min(2, len(others)))):
                    needs.append((n, None, None) if rnd.random() < 0.5 else (n, chain[0], None))
            h.rel(None if e == "plain" else e, p, t, needs, day)
            pk.setdefault((e, p), []).append(t)
        elif kind == "advisory":
            e, p = rnd.choice(sorted(pk))
            texts = sorted(pk[(e, p)], key=lambda t: ref.cmp_key(e, t))
            lo = rnd.choice([None] + texts[:-1])
            fixed_choices = [t for t in texts if lo is None or ref.cmp(e, t, lo) > 0]
            hi = rnd.choice([None] + fixed_choices) if fixed_choices else None
            h.adv(f"A{aid}", None if e == "plain" else e, p, [rng(lo, hi)], rnd.choice((5, 30, 50, 75, 95, 100)), day)
            advs.append(f"A{aid}")
            aid += 1
        elif kind == "scan":
            dep = rnd.choice(["d1", "d2", "d3"])
            run = []
            for (e, p), texts in sorted(pk.items()):
                if rnd.random() < 0.6:
                    t = rnd.choice(texts)
                    for g in EQUAL[e]:
                        if t in g and rnd.random() < 0.5:
                            t = rnd.choice(g)
                    if any(ref.cmp(e, t, x) == 0 for x in texts):
                        run.append((None if e == "plain" else e, p, t))
            h.scan_(dep, run, day)
        elif kind == "exploit" and advs:
            a = advs.pop(rnd.randrange(len(advs)))
            h.expl(a, day)
        elif kind == "change":
            dep = rnd.choice(["d1", "d2", "d3"])
            if rnd.random() < 0.5:
                h.change_(dep, day, crit=rnd.randint(1, 5))
            else:
                h.change_(dep, day, windows=sorted(rnd.sample(range(7), rnd.randint(1, 7))))


class Random(Played):
    def test_L141_L142_L144_random_histories_on_every_day(self):
        for seed in range(12):
            rnd = random.Random(1410 + seed)
            self.start()
            random_history(rnd, self)
            self.check_all(limit=rnd.choice((1, 2, 3, 7, 500)))
