import sys, pathlib
sys.path.insert(0, "/Users/lavinialencar/Developer/dark-factory/kit/challenges/exposure/test")
sys.path.insert(0, "sim")
import world_1 as W
from world_run import start_service

class A(W.World):
    def step(self):
        events = self.quarter["days"][self.day]
        self.publish(events); self.change(events.get("changes", ())); self.rotate(events.get("tokens", ()))
        for change in events["deploys"]:
            running = self.truth[change["deployment_id"]]
            for package, v in change["packages"].items():
                if v is None: running.pop(package, None)
                else: running[package] = v
        self.report(); self.plan(events["slots"])
        held = [(d, a) for d, running in self.truth.items() for a in self.holding(d, running)]
        self.began = {pair: self.began.get(pair, self.day) for pair in held}
        for d, a in held:
            w = self.risk(self.day, [(d, a, self.due(a, self.began[(d, a)], self.day))], truth=True)
            pkg = self.advisories[a]["package"]; cur = self.truth[d][pkg]
            closable = any(self.older(pkg, cur, v) and not self.covered(pkg, v, self.advisories[a]["ranges"]) for v in self.targets(pkg))
            cat = "nofix" if not closable else ("window" if not self.windowed(d) else "slots")
            self.cat[cat] = self.cat.get(cat, 0) + w
            if self.day > self.due(a, self.began[(d, a)], self.day): self.cat["overdue_part"] = self.cat.get("overdue_part",0)+w
            ex = self.advisories[a]["exploited_day"]
            if ex is not None and ex <= self.day: self.cat["exploited_part"] = self.cat.get("exploited_part",0)+w
        self.used = getattr(self, "used", 0)
        self.result.loss += 0
        self.day += 1; self.result.days = self.day
        return not self.finished()

pol = sys.argv[1]; seeds = [int(x) for x in sys.argv[2].split(",")]; port = int(sys.argv[3])
p, url = start_service("sim/scratch/service", port, pol)
try:
    for s in seeds:
        w = A.__new__(A); w.cat = {}
        A.__init__(w, W.make_quarter(s), W.Http(url), 1)
        w.play()
        tot = sum(v for k, v in w.cat.items() if not k.endswith("_part"))
        print(pol, s, tot, {k: round(v / tot, 3) for k, v in sorted(w.cat.items())})
finally:
    p.terminate()
