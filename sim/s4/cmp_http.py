"""cmp_http.py base_prefix variant_prefix...: score each variant's default losses against the
start losses in <base_prefix>_<profile>.json (world_run --out files)."""
import sys, json, os
base = sys.argv[1]
for prof in ("standard", "shared", "staggered", "interrupted"):
    b = json.load(open("%s_%s.json" % (base, prof)))
    start = {r["seed"]: r["loss"] for r in b["start"]}
    cols = [("default", {r["seed"]: r for r in b["default"]})]
    for v in sys.argv[2:]:
        f = "%s_%s.json" % (v, prof)
        if os.path.exists(f):
            cols.append((v, {r["seed"]: r for r in json.load(open(f))["default"]}))
    line = prof.ljust(12)
    for name, rs in cols:
        sc = [round(100 * max(0, min(1, (start[s] - r["loss"]) / start[s])), 1) if r["loss"] else 0
              for s, r in sorted(rs.items())]
        broke = sum(1 for r in rs.values() if r.get("broke"))
        slow = max(r["slowest"] for r in rs.values())
        line += "  %s %.2f (n=%d, broke %d, slowest %.2fs)" % (name, sum(sc) / len(sc), len(sc), broke, slow)
    print(line)
