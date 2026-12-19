"""Seeded scenario generator.

A scenario is policy-independent: every event is fixed in advance, and the only thing a
policy changes is which upgrades its plans make. Assumptions the spec leaves open (they
are sim modelling choices, not service rules):
  * an advisory with likelihood L is flagged exploited with probability L/1000, at a
    random day after publication;
  * teams also deploy on their own (§8): a deployment switches one package to another
    released version, usually the newest, sometimes an older one (rollback);
  * ops asks for one plan every day; `slots` varies by day.

Event order inside a day: releases, advisories, exploited flags, changes, own deploys
(scanned), plan, plan carried out (scanned), then that day's loss is counted (§11).
"""
import random

PROFILES = {
    # name: overrides on top of DEFAULT
    "default": {},
    "scarce": {"slots": (1, 4)},
    "plenty": {"slots": (40, 80)},
    "weekly": {"windows_mode": "mixed_extreme"},
    "thrash": {"chain_frac": 0.6},
    "exploity": {"lik": (300, 1000), "sev": (60, 100)},
    "drift": {"selfdeploy_p": 0.08, "old_deploy_frac": 0.5},
    "unfixed": {"future_fix_frac": 0.6},
    "backport": {"backport_frac": 0.5, "multi_range_frac": 0.6},
    "changes": {"changes": 60},
    "zero_slots": {"slots": (0, 0)},
    "full": {"deps": 300, "pkgs": 100, "pkgs_per_dep": 30, "releases": 3000,
             "advisories": 600, "days": 180, "slots": (10, 40), "teams": 20},
}

DEFAULT = {
    "teams": 8, "deps": 60, "pkgs": 30, "pkgs_per_dep": 8, "releases": 600,
    "init_release_frac": 0.5, "advisories": 120, "days": 90, "slots": (3, 12),
    "windows_mode": "random", "chain_frac": 0.15, "lik": (0, 1000), "sev": (0, 100),
    "selfdeploy_p": 0.02, "old_deploy_frac": 0.2, "future_fix_frac": 0.2,
    "backport_frac": 0.2, "multi_range_frac": 0.2, "changes": 6,
    "zero_slot_day_frac": 0.05,
}


def _version_stream(rng, n, backport_frac):
    """n distinct versions in release order (main line plus backports)."""
    major, minor, patch = 1, 0, 0
    out = [(1, 0, 0)]
    heads = {(1, 0): 0}  # (major, minor) -> highest patch released
    seen = {(1, 0, 0)}
    while len(out) < n:
        r = rng.random()
        older = [k for k in heads if k != (major, minor)]
        if older and r < backport_frac:
            k = max(older) if rng.random() < 0.7 else rng.choice(older)
            heads[k] += 1
            v = (k[0], k[1], heads[k])
        else:
            r2 = rng.random()
            if r2 < 0.05:
                major, minor, patch = major + 1, 0, 0
            elif r2 < 0.3:
                minor, patch = minor + 1, 0
            else:
                patch += 1
            heads[(major, minor)] = patch
            v = (major, minor, patch)
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _windows(rng, mode):
    if mode == "mixed_extreme":
        r = rng.random()
        if r < 0.4:
            return [rng.randrange(7)]
        if r < 0.7:
            return list(range(7))
        return rng.sample(range(7), rng.randint(2, 4))
    return rng.sample(range(7), rng.randint(1, 4))


def generate(seed, profile="default", **kw):
    p = dict(DEFAULT)
    p.update(PROFILES[profile])
    p.update(kw)
    rng = random.Random("%s:%s" % (profile, seed))
    D = p["days"]
    days = [{"releases": [], "advisories": [], "exploits": [], "changes": [],
             "scans": [], "slots": 0} for _ in range(D)]

    pkgs = ["pkg-%02d" % i for i in range(p["pkgs"])]
    per_pkg = max(2, p["releases"] // p["pkgs"])
    streams = {}
    rel_day = {}
    for pk in pkgs:
        vs = _version_stream(rng, per_pkg, p["backport_frac"])
        streams[pk] = vs
        n0 = max(1, int(len(vs) * p["init_release_frac"]))
        later = sorted(rng.randrange(1, D) for _ in range(len(vs) - n0))
        for i, v in enumerate(vs):
            d = 0 if i < n0 else later[i - n0]
            rel_day[(pk, v)] = d
            days[d]["releases"].append((pk, v))

    def released_by(pk, d):
        return [v for v in streams[pk] if rel_day[(pk, v)] <= d]

    teams = ["team-%02d" % i for i in range(p["teams"])]
    deps = []
    for i in range(p["deps"]):
        deps.append(("dep-%03d" % i, rng.choice(teams), rng.randint(1, 5),
                     sorted(_windows(rng, p["windows_mode"]))))

    # initial scans on day 0
    dep_pkgs = {}
    for dep, _, _, _ in deps:
        chosen = rng.sample(pkgs, min(p["pkgs_per_dep"], len(pkgs)))
        scan = {}
        for pk in chosen:
            avail = sorted(released_by(pk, 0))
            # bias towards older versions so there is something to patch
            idx = int(len(avail) * (rng.random() ** 1.5))
            scan[pk] = avail[min(idx, len(avail) - 1)]
        dep_pkgs[dep] = scan
        days[0]["scans"].append((dep, dict(scan)))

    # own deploys
    for d in range(1, D):
        for dep, _, _, _ in deps:
            if rng.random() < p["selfdeploy_p"]:
                pk = rng.choice(sorted(dep_pkgs[dep]))
                avail = sorted(released_by(pk, d))
                if rng.random() < p["old_deploy_frac"]:
                    v = rng.choice(avail)
                else:
                    v = avail[-1]
                days[d]["scans"].append((dep, ("set", pk, v)))

    # advisories
    nadv = p["advisories"]
    for i in range(nadv):
        pk = rng.choice(pkgs)
        pub = 0 if rng.random() < 0.25 else rng.randrange(D)
        order = sorted(streams[pk])
        n = len(order)
        rels_by_pub = sorted(released_by(pk, pub))
        ranges = []
        if rng.random() < p["chain_frac"]:
            # adjacent ranges across several advisories of one package: closing one
            # with the oldest fix lands inside the next (adversarial for §14)
            k = rng.randint(2, 4)
            lo = rng.randrange(0, max(1, n // 2))
            cuts = sorted(rng.sample(range(lo + 1, n), min(k, n - lo - 1)))
            bounds = [lo] + cuts
            for j in range(len(bounds) - 1):
                aid = "ADV-%04d-%d" % (i, j)
                rr = [(order[bounds[j]], order[bounds[j + 1]])]
                days[pub]["advisories"].append(_adv(rng, aid, pk, rr, p, pub, D, days))
            continue
        nr = 1
        if rng.random() < p["multi_range_frac"]:
            nr = rng.randint(2, 3)
        cut_pts = set()
        # the main fix: an index into the full stream; future_fix -> not yet released
        if rng.random() < p["future_fix_frac"]:
            future = [v for v in order if v not in rels_by_pub]
            hi = order.index(rng.choice(future)) if future else None
        else:
            known = [order.index(v) for v in rels_by_pub]
            hi = rng.choice(known[len(known) // 3:] or known) if known else None
        if hi is None or hi == 0 or rng.random() < 0.05:
            hi_v = None
            hi = n
        else:
            hi_v = order[hi]
        lo = rng.randrange(0, max(1, hi))
        lo_v = None if rng.random() < 0.3 else order[lo]
        if nr == 1 or hi - lo < 4:
            ranges = [(lo_v, hi_v)]
        else:
            inner = sorted(rng.sample(range(lo + 1, hi), min(2 * (nr - 1), hi - lo - 1)))
            if len(inner) % 2:
                inner = inner[:-1]
            pts = [lo] + inner + [hi]
            for j in range(0, len(pts), 2):
                a = order[pts[j]] if (j > 0 or lo_v is not None) else None
                b = order[pts[j + 1]] if pts[j + 1] < n else None
                if a is not None and b is not None and not a < b:
                    continue
                ranges.append((a, b))
            if not ranges:
                ranges = [(lo_v, hi_v)]
        days[pub]["advisories"].append(_adv(rng, "ADV-%04d" % i, pk, ranges, p, pub, D, days))

    # changes
    for _ in range(p["changes"]):
        d = rng.randrange(1, D)
        dep = rng.choice(deps)[0]
        crit = rng.randint(1, 5) if rng.random() < 0.6 else None
        win = sorted(_windows(rng, p["windows_mode"])) if (crit is None or rng.random() < 0.4) else None
        days[d]["changes"].append((dep, crit, win))

    lo, hi = p["slots"]
    for d in range(D):
        days[d]["slots"] = 0 if (hi > 0 and rng.random() < p["zero_slot_day_frac"]) else rng.randint(lo, hi)

    return {"seed": seed, "profile": profile, "deployments": deps, "days": days}


def _adv(rng, aid, pk, ranges, p, pub, D, days):
    sev = rng.randint(*p["sev"])
    lik = rng.randint(*p["lik"])
    if rng.random() < lik / 1000.0:
        ed = pub + int(rng.expovariate(1 / 12.0))
        if ed < D:
            days[ed]["exploits"].append(aid)
    return (aid, pk, ranges, sev, lik)
