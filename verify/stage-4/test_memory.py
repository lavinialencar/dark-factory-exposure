"""L12/L13/L188 memory: the container's memory stays well under its 3 GiB limit, and does not grow from one quarter to the next,
across repeated reset -> quarter -> export -> import cycles in one container (the leak found on 3302425: cyclic garbage frozen
into the permanent generation after every write); and one request with a very large day (L15) does not cost time or memory in
proportion to that day."""
import re
import subprocess
import threading

from lib import *

try:
    from test_world4 import play, sim
except Exception:
    sim = None

GIB = 1024 ** 3
UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": GIB, "kB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}


def mem_bytes():
    """The container's current memory use as docker reports it, or None."""
    if not CONTAINER:
        return None
    r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", CONTAINER], capture_output=True, text=True, timeout=60)
    m = re.match(r"\s*([\d.]+)\s*([A-Za-z]+)", r.stdout)
    return int(float(m.group(1)) * UNITS[m.group(2)]) if m else None


class Sampler(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.peak, self.stop_ = 0, False

    def run(self):
        while not self.stop_:
            try:
                m = mem_bytes()
                self.peak = max(self.peak, m or 0)
            except Exception:
                pass
            time.sleep(2)


@unittest.skipUnless(CONTAINER, "needs EXPOSURE_CONTAINER (docker stats)")
class Memory(T):
    RESET = False

    def test_L12_L188_memory_across_repeated_quarters_with_imports(self):
        if sim is None:
            self.skipTest("kit world_4 not importable")
        sampler = Sampler()
        sampler.start()
        after = []
        try:
            for cycle in range(6):
                play(BASE, 40 + cycle, ("standard", "shared", "staggered", "interrupted")[cycle % 4], None,
                     deployments=80, teams=6, packages=30, advisories=120, days=45)
                doc = call("GET", "/_test/export", key=NOKEY, timeout=120).full
                ok(reset(), 204)
                self.s(call("POST", "/_test/import", None, doc, key=NOKEY, timeout=300), 204)
                time.sleep(3)
                after.append(mem_bytes())
                print(f"memory cycle {cycle}: {after[-1] / 1024 ** 2:.0f} MiB after the import", flush=True)
        finally:
            sampler.stop_ = True
        print(f"memory: peak {sampler.peak / 1024 ** 2:.0f} MiB, after each cycle {[round(a / 1024 ** 2) for a in after]}", flush=True)
        self.assertLess(sampler.peak, 2 * GIB, "peak memory")
        # a leak adds a quarter's worth every cycle: the last cycle may not hold much more than the second
        self.assertLess(after[-1] - after[1], 400 * 1024 ** 2, f"memory grows from cycle to cycle: {after}")

    def test_L15_L13_a_very_large_day_costs_neither_time_nor_memory(self):
        ok(reset(), 204)
        before = mem_bytes()
        for i, d in enumerate((100_000, 1_000_000, 5_000_000, 10 ** 12)):
            r = release("libz", f"1.{i}.0", d, timeout=30)
            self.s(r, 201)
            self.assertLess(r.elapsed, 1.0, f"a release dated day {d} took {r.elapsed:.1f} s")
        r = scane("d1", [], 10 ** 12, timeout=30)
        self.s(r, 200)
        self.assertLess(r.elapsed, 1.0)
        for path in ("/summary", "/exposures", "/summary?as_of=3", f"/exposures?as_of={10 ** 12}"):
            r = get(path, OPS, timeout=30)
            self.assertLess(r.elapsed, 1.0, path)
        after = mem_bytes()
        self.assertLess(after - before, 200 * 1024 ** 2, f"memory grew from {before} to {after} for four requests")
        kill_and_start()                                 # and a restart replays them in the same way
        self.s(get("/summary", OPS), 200)
        self.assertLess(mem_bytes(), 1 * GIB)
