"""Determinism across process starts: L14 (a restart must not change behaviour), L83 and L185 (after an import the service
behaves as the exporting one would have). A planner whose order of candidates, riders or ties depends on the process's hash
seed gives a different plan after a restart or in a fresh process holding the same state. Each case compares the plans
of the exporter, of two FRESH processes (new containers) that imported the export, and of the exporter restarted."""
import random

from lib import *
from played4 import Played4, random_history4
from test_upgrade import docker

IMAGE = os.environ.get("EXPOSURE_IMAGE", "")
PORTS = (18493, 18494)


def fresh(port, seed=None):
    name = f"exposure-verify4-det{port}"
    docker("rm", "-f", name)
    r = docker("run", "-d", "--name", name, "--cpus", "2", "--memory", "3g", "-p", f"{port}:{port}", "-e", f"PORT={port}",
               *(["-e", f"PYTHONHASHSEED={seed}"] if seed is not None else []), IMAGE)
    if r.returncode:
        raise AssertionError(r.stderr)
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 60
    with target(url):
        while time.monotonic() < deadline:
            try:
                if call("GET", "/health", timeout=2).status == 200:
                    return name, url
            except OSError:
                time.sleep(0.3)
    raise AssertionError("fresh container did not become healthy")


def plans(top, slot_list=(3, 2, 20, 7)):
    """The plans of the next days, as responses (status, body)."""
    out = []
    for i, slots in enumerate(slot_list):
        r = plan(top + 1 + i, slots)
        out.append((r.status, r.json))
    return out


@unittest.skipUnless(IMAGE and os.environ.get("EXPOSURE_CONTAINER"), "needs EXPOSURE_IMAGE and EXPOSURE_CONTAINER (run.py sets them)")
class Determinism(Played4):
    def tie_world(self):
        """Many deployments running identical bundles under equal advisories: every order is a tie the planner must break
        the same way each time."""
        deps = [{"deployment_id": f"d{i:03}", "team_id": "t1" if i % 2 else "t2", "criticality": 1 + i % 3,
                 "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(24)]
        self.start(deps=deps)
        for lib in range(6):
            L, A, W = f"lib{lib}", f"api{lib}", f"wrk{lib}"
            for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
                self.rel("wren", L, v)
            self.rel("wren", A, "1.0.0", [(L, None, "1.1.0")])
            self.rel("wren", W, "1.0.0", [(L, None, "1.1.0")])
            self.rel("wren", A, "2.0.0", [(L, "1.1.0", None)])
            self.rel("wren", W, "2.0.0", [(L, "1.1.0", "2.0.0")])
            self.adv(f"A{lib}", "wren", L, [rng(None, "1.1.0")], 60)
        for i, d in enumerate(deps):
            self.scan_(d["deployment_id"], [("wren", f"{k}{n}", "1.0.0") for n in range(6) for k in ("lib", "api", "wrk")], 1)
        return 2

    SEEDS = (1, 2)          # the two importing containers get different hash seeds, whatever the Dockerfile sets

    def compare(self, top, doc, label, seeds=None):
        """`doc` is the export of the exporter, which has not planned yet."""
        mine = self.plans_local(top)
        names = []
        try:
            for i, port in enumerate(PORTS):
                name, url = fresh(port, (seeds or self.SEEDS)[i] if seeds != "default" else None)
                names.append(name)
                with target(url):
                    ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
                    theirs = plans(top)
                self.assertEqual(theirs, mine, f"{label}: fresh process {i + 1} planned differently from the exporter")
        finally:
            for n in names:
                docker("rm", "-f", n)
        # the exporter itself, restarted and holding the same state
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        kill_and_start()
        self.assertEqual(plans(top), mine, f"{label}: the restarted exporter planned differently")

    def plans_local(self, top):
        return plans(top)

    def test_L83_L185_tie_heavy_world_under_different_hash_seeds(self):
        top = self.tie_world()
        doc = call("GET", "/_test/export", key=NOKEY).full
        self.compare(top, doc, "tie world, PYTHONHASHSEED 1 and 2")

    def test_L83_L185_tie_heavy_world_with_the_images_default_seed(self):
        top = self.tie_world()
        doc = call("GET", "/_test/export", key=NOKEY).full
        self.compare(top, doc, "tie world, image default", seeds="default")

    def test_L83_L185_tie_heavy_world_under_random_hash_seeds(self):
        top = self.tie_world()
        doc = call("GET", "/_test/export", key=NOKEY).full
        self.compare(top, doc, "tie world, PYTHONHASHSEED random", seeds=("random", "random"))

    def test_L83_L185_random_histories(self):
        for seed in (2100, 2101, 2102):
            self.start()
            random_history4(random.Random(seed), self, days=14, steps=70)
            doc = call("GET", "/_test/export", key=NOKEY).full
            self.compare(self.h.highest, doc, f"seed {seed}", seeds=(seed % 97 + 3, seed % 89 + 7))

    def test_L14_a_restart_between_plans_changes_nothing(self):
        """plan, kill, plan, kill, plan gives what plan, plan, plan gives in a process that never restarted."""
        top = self.tie_world()
        doc = call("GET", "/_test/export", key=NOKEY).full
        straight = plans(top)
        ok(reset(), 204)
        ok(call("POST", "/_test/import", None, doc, key=NOKEY), 204)
        got = []
        for i, slots in enumerate((3, 2, 20, 7)):
            if i:
                kill_and_start()
            r = plan(top + 1 + i, slots)
            got.append((r.status, r.json))
        self.assertEqual(got, straight)


try:
    from test_world4 import play, sim
except Exception:
    sim = None


@unittest.skipUnless(IMAGE and sim is not None, "needs EXPOSURE_IMAGE and the kit's world_4")
class WorldDeterminism(T):
    """The kit's own simulator, same quarter, two fresh processes with different PYTHONHASHSEEDs: the losses and every
    response the simulator saw must be identical, or the plans differed."""
    RESET = False

    def one(self, port, hash_seed, seed, profile):
        name, url = fresh(port, hash_seed)
        try:
            return play(url, seed, profile, None)
        finally:
            docker("rm", "-f", name)

    def check(self, profile, seed, seeds=(1, 2)):
        a = self.one(PORTS[0], seeds[0], seed, profile)
        b = self.one(PORTS[1], seeds[1], seed, profile)
        print(f"world_4 {profile} seed {seed}: hash seed {seeds[0]} loss {a['loss']}, hash seed {seeds[1]} loss {b['loss']}")
        self.assertEqual((a["loss"], a["days"], a["calls"]), (b["loss"], b["days"], b["calls"]),
                         f"{profile} seed {seed}: the same quarter played against two processes with PYTHONHASHSEED "
                         f"{seeds[0]} and {seeds[1]} ended differently")

    def test_L14_L83_L185_world4_standard_seed2_under_different_hash_seeds(self):
        self.check("standard", 2)

    def test_L14_L83_L185_world4_shared_seed5_under_different_hash_seeds(self):
        self.check("shared", 5)

    @unittest.skipIf(os.environ.get("EXPOSURE_FAST") == "1", "--fast")
    @unittest.skipIf(os.environ.get("EXPOSURE_FAST") == "1", "--fast")
    def test_L14_L83_L185_world4_interrupted_seed3_under_different_hash_seeds(self):
        self.check("interrupted", 3, seeds=(4, 99))

    def test_L14_L83_L185_world4_staggered_seed2_under_different_hash_seeds(self):
        self.check("staggered", 2, seeds=(3, 777))

    @unittest.skipIf(os.environ.get("EXPOSURE_FAST") == "1", "--fast")
    def test_L14_L83_L185_world4_standard_seed2_under_random_hash_seeds(self):
        self.check("standard", 2, seeds=("random", "random"))
