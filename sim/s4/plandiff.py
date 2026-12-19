"""plandiff.py service_dir profile seed port: first day the service's start plan differs
from policies4.start in the fake (both played by world_4 on the same quarter)."""
import sys, json, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import fake4, policies4
import world_run as WR  # noqa  (imports world_1 by default; we use W4 directly)
W4 = fake4.W4

svc_dir, prof, seed, port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

def plans_of(service):
    got = {}
    orig = service.post
    def post(path, token, body, key):
        st, ans = orig(path, token, body, key)
        if path == "/plans":
            got[body["day"]] = sorted((u["deployment_id"], u.get("ecosystem", "plain"), u["package"], u["version"]) for u in ans["plan"]["upgrades"])
        return st, ans
    service.post = post
    return got

p, url = WR.start_service(svc_dir, port, "start")
try:
    h = W4.Http(url, limit=30)
    a = plans_of(h)
    w = fake4.FakeWorld(W4.make_quarter(seed, profile=prof), h, 4)
    w.play()
    print("http loss", w.result.loss)
finally:
    p.terminate(); p.wait()
f = fake4.FakeService(policies4.start)
b = plans_of(f)
w2 = fake4.FakeWorld(W4.make_quarter(seed, profile=prof), f, 4)
w2.play()
print("fake loss", w2.result.loss)
for d in sorted(a):
    if a[d] != b.get(d):
        print("first diff day", d)
        print("http only", [x for x in a[d] if x not in b[d]])
        print("fake only", [x for x in b[d] if x not in a[d]])
        break
