import cProfile, pstats, sys, time
import fake3, policies3
pol = policies3.POLICIES[sys.argv[1]]
times = []
prof = cProfile.Profile()
def wrapped(st, day, slots):
    t = time.perf_counter(); prof.enable()
    try: return pol(st, day, slots)
    finally:
        prof.disable(); times.append((round(time.perf_counter() - t, 3), day))
print(fake3.play(int(sys.argv[3]), wrapped, sys.argv[2]))
print(sorted(times)[-5:])
pstats.Stats(prof).sort_stats("cumulative").print_stats(14)
