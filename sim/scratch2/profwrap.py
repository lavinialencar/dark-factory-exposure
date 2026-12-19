import cProfile, pstats, signal, sys, os, runpy, time, threading
svc = sys.argv[1]
sys.path.insert(0, svc)
import planner
prof = cProfile.Profile()
times = []
orig = planner.plan_default
def wrapped(state, day, slots):
    t = time.perf_counter()
    prof.enable()
    try:
        return orig(state, day, slots)
    finally:
        prof.disable()
        times.append((day, round(time.perf_counter() - t, 3)))
planner.POLICIES["default"] = wrapped
def dump(*_):
    with open(os.environ.get("PROF_OUT", "prof.txt"), "w") as f:
        f.write("plan times %s\n" % times)
        pstats.Stats(prof, stream=f).sort_stats("cumulative").print_stats(35)
    os._exit(0)
signal.signal(signal.SIGTERM, dump)
sys.argv = [os.path.join(svc, "main.py")]
runpy.run_path(os.path.join(svc, "main.py"), run_name="__main__")
