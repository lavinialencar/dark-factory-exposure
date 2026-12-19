"""fullvol.py service_dir profile seed port [policy]: play the largest world_4 quarter of
`profile` over HTTP (limit 30 s, no audit) and print the slowest /plans and slowest other
request, the loss and the 1-minute load before and after."""
import sys, time, os, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.argv.append("--stage=4")
import world_run as WR  # noqa
W4 = WR.W

svc, prof, seed, port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
policy = sys.argv[5] if len(sys.argv) > 5 and not sys.argv[5].startswith("--") else "default"


class Timed(W4.Http):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.worst = {}

    def _timed(self, method, path, **kw):
        t = time.monotonic()
        r = super()._timed(method, path, **kw)
        kind = "plans" if path == "/plans" else "other"
        dt = time.monotonic() - t
        if dt > self.worst.get(kind, (0, None))[0]:
            self.worst[kind] = (dt, path)
        return r


load0 = os.getloadavg()[0]
p, url = WR.start_service(svc, port, policy)
try:
    h = Timed(url, limit=30)
    q = W4.make_quarter(seed, profile=prof, **W4.largest(prof))
    t = time.monotonic()
    w = W4.World(q, h, 4)
    w.play()
    print("%s seed %d %s: loss %d, slowest plan %.3fs, slowest other %.3fs (%s), %d calls, "
          "%.0fs, load %.1f -> %.1f" % (prof, seed, policy, w.result.loss, h.worst["plans"][0],
                                       h.worst["other"][0], h.worst["other"][1], h.calls,
                                       time.monotonic() - t, load0, os.getloadavg()[0]), flush=True)
finally:
    p.terminate()
    p.wait()
