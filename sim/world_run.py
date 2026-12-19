"""Play the judges' world_1 quarters against a local copy of the service, per plan policy.

usage: kit/.venv/bin/python sim/world_run.py [--stage=2] --service stage-1/service --policies start,default \
          --seeds 0-9 [--port 18100] [--profile-sizes default|largest]

For each policy it starts `python3 main.py` (PLAN_POLICY=<policy>, fresh DATA_DIR), plays each
seed's quarter with world_1.World(...).play(), runs world_1.audit, and records loss, slowest
request and errors. Prints loss per seed and quarter_score(loss, start_loss) with the
`start` policy as start_loss (held.py's formula).
"""
import argparse, json, os, subprocess, sys, tempfile, time, pathlib
from concurrent.futures import ThreadPoolExecutor

KIT = pathlib.Path(__file__).resolve().parents[3] / "kit" / "challenges" / "exposure" / "test"
sys.path.insert(0, str(KIT))
import importlib  # noqa: E402
W = importlib.import_module('world_%s' % next((a.split('=')[1] for a in sys.argv if a.startswith('--stage=')), '1'))
import httpx  # noqa: E402


def quarter_score(loss, start_loss):
    return round(100 * min(1.0, max(0.0, (start_loss - loss) / start_loss)), 1)


def start_service(service_dir, port, policy, extra_env=None):
    data = tempfile.mkdtemp(prefix="exp-sim-")
    env = dict(os.environ, PORT=str(port), DATA_DIR=data, PLAN_POLICY=policy, **(extra_env or {}))
    p = subprocess.Popen([sys.executable if False else "python3", "-u", "main.py"], cwd=service_dir,
                         env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = "http://127.0.0.1:%d" % port
    for _ in range(300):
        try:
            if httpx.get(url + "/health", timeout=0.5).status_code == 200:
                return p, url
        except Exception:
            pass
        time.sleep(0.1)
    p.kill()
    raise RuntimeError("service did not start")


LIMIT = 1.0


def play(url, seed, sizes):
    q = W.make_quarter(seed, **sizes)
    svc = W.Http(url, limit=LIMIT)
    out = {"seed": seed}
    t0 = time.monotonic()
    try:
        w = W.World(q, svc, int(W.__name__.split('_')[1]))
        w.play()
        W.audit(w)
        out["loss"] = w.result.loss
    except Exception as e:
        out["loss"] = None
        out["broke"] = ("%s: %s" % (type(e).__name__, e))[:300]
    out["slowest"] = round(svc.slowest, 3)
    out["calls"] = svc.calls
    out["secs"] = round(time.monotonic() - t0, 1)
    svc.close()
    return out


def run_policy(service_dir, port, policy, seeds, sizes):
    p, url = start_service(service_dir, port, policy)
    try:
        return [play(url, s, sizes) for s in seeds]
    finally:
        p.terminate()
        p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--service", required=True)
    ap.add_argument("--policies", default="start,default")
    ap.add_argument("--seeds", default="0-4")
    ap.add_argument("--port", type=int, default=18100)
    ap.add_argument("--sizes", default="default")
    ap.add_argument("--out")
    ap.add_argument("--stage", default="1")
    ap.add_argument("--profile")
    ap.add_argument("--limit", type=float, default=1.0, help="request limit; >1 only on a loaded machine, for loss only")
    a = ap.parse_args()
    global LIMIT
    LIMIT = a.limit
    lo, _, hi = a.seeds.partition("-")
    seeds = list(range(int(lo), int(hi or lo) + 1))
    sizes = (W.largest(a.profile) if a.profile else W.largest()) if a.sizes == "largest" else {}
    if a.profile:
        sizes["profile"] = a.profile
    pols = a.policies.split(",")
    with ThreadPoolExecutor(len(pols)) as ex:
        futs = {pol: ex.submit(run_policy, a.service, a.port + i, pol, seeds, sizes)
                for i, pol in enumerate(pols)}
        res = {pol: f.result() for pol, f in futs.items()}
    base = pols[0]
    print("seed " + "".join("%22s" % p for p in pols))
    scores = {p: [] for p in pols}
    for i, s in enumerate(seeds):
        row = "%4d " % s
        bl = res[base][i]["loss"]
        for p in pols:
            r = res[p][i]
            if r["loss"] is None:
                row += "%22s" % ("BROKE")
                scores[p].append(0.0)
            else:
                sc = quarter_score(r["loss"], bl) if bl else 0.0
                scores[p].append(sc)
                row += "%22s" % ("%d (%.1f) %.2fs" % (r["loss"], sc, r["slowest"]))
        print(row)
    print("mean " + "".join("%22.2f" % (sum(v) / len(v)) for v in scores.values()))
    for p in pols:
        for r in res[p]:
            if r.get("broke"):
                print(p, r["seed"], r["broke"])
    if a.out:
        json.dump(res, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
