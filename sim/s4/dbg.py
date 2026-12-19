import sys
import fake4, policies4
W4 = fake4.W4
DEP, AID, STOP = sys.argv[3], sys.argv[4], int(sys.argv[5])
class Dbg(fake4.FakeWorld):
    def send(self, path, token, body, *e):
        if DEP in path or AID in path or body.get("advisory_id") == AID:
            pk = None
            if "packages" in body:
                a = self.advisories.get(AID)
                pk = [p for p in body["packages"] if a and p["package"] == a["package"] and p.get("ecosystem", "plain") == a.get("ecosystem", "plain")]
            print("day", self.day, path, {k: v for k, v in body.items() if k != "packages"}, pk)
        return super().send(path, token, body, *e)
    def compare(self):
        if self.day >= STOP: raise SystemExit
f = fake4.FakeService(policies4.start)
w = Dbg(W4.make_quarter(int(sys.argv[2]), profile=sys.argv[1]), f, 4)
w.play()
