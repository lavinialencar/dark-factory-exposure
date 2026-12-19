"""Input validation for the Exposure service (spec §3, §4)."""

import json
import re

import versions

_VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class Invalid(Exception):
    """A request that is 422 validation_failed."""


def _no_dup_pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        seen = set()
        for k, _v in pairs:
            if k in seen:
                raise Invalid("duplicate key %r" % k)
            seen.add(k)
    return out


def _bad_constant(name):
    raise Invalid("invalid JSON constant %s" % name)


def parse_json(raw):
    """Parse a request body. Malformed JSON, duplicate keys and NaN/Infinity are invalid."""
    if not raw:
        raise Invalid("request body is required")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("request body is not UTF-8")
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_bad_constant)
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("request body is not valid JSON")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def is_int(v):
    return type(v) is int


def is_version(v):
    return type(v) is str and _VERSION_RE.fullmatch(v) is not None


def version_key(v):
    a, b, c = v.split(".")
    return (int(a), int(b), int(c))


def is_package(v):
    return type(v) is str and _PACKAGE_RE.fullmatch(v) is not None


def is_id(v):
    return type(v) is str and _ID_RE.fullmatch(v) is not None


def obj(v, required, optional=(), where="body"):
    """v must be an object holding every required key, only allowed keys."""
    if type(v) is not dict:
        raise Invalid("%s must be an object" % where)
    allowed = set(required) | set(optional)
    for k in v:
        if k not in allowed:
            raise Invalid("%s has unknown field %r" % (where, k))
    for k in required:
        if k not in v:
            raise Invalid("%s is missing field %r" % (where, k))
    return v


def int_range(v, lo, hi, name):
    if not is_int(v) or v < lo or (hi is not None and v > hi):
        if hi is None:
            raise Invalid("%s must be an integer >= %d" % (name, lo))
        raise Invalid("%s must be an integer from %d to %d" % (name, lo, hi))
    return v


def day(v):
    return int_range(v, 0, None, "day")


def version(v, name="version", eco="plain"):
    """Validate version text in ecosystem `eco`; returns the text."""
    if versions.parse(eco, v) is None:
        raise Invalid("%s must be a %s version of at most 64 characters" % (name, eco))
    return v


def ecosystem(b):
    """The optional `ecosystem` field of b; absent means plain."""
    if "ecosystem" not in b:
        return "plain"
    e = b["ecosystem"]
    if type(e) is not str or e not in versions.ECOSYSTEMS:
        raise Invalid("ecosystem must be one of plain, wren, heron, crane")
    return e


def package(v):
    if not is_package(v):
        raise Invalid("package must match ^[a-z0-9][a-z0-9-]{0,63}$")
    return v


def ident(v, name):
    if not is_id(v):
        raise Invalid("%s must match ^[A-Za-z0-9_.:-]{1,64}$" % name)
    return v


def nonempty_str(v, name):
    if type(v) is not str or v == "":
        raise Invalid("%s must be a non-empty string" % name)
    return v


def criticality(v):
    return int_range(v, 1, 5, "criticality")


def windows(v):
    if type(v) is not list or not v:
        raise Invalid("windows must be a non-empty list")
    seen = set()
    for w in v:
        int_range(w, 0, 6, "window")
        if w in seen:
            raise Invalid("windows must be distinct")
        seen.add(w)
    return sorted(v)


def ranges(v, eco="plain"):
    if type(v) is not list or not (1 <= len(v) <= 10):
        raise Invalid("ranges must hold 1 to 10 ranges")
    out = []
    for r in v:
        obj(r, ("introduced", "fixed"), where="range")
        lo, hi = r["introduced"], r["fixed"]
        if lo is not None:
            version(lo, "introduced", eco)
        if hi is not None:
            version(hi, "fixed", eco)
        if lo is not None and hi is not None and \
                not versions.parse(eco, lo) < versions.parse(eco, hi):
            raise Invalid("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
    return out


# ---------------------------------------------------------------- bodies

def reset_body(b):
    obj(b, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = set()

    def tok(v, name):
        nonempty_str(v, name)
        if v in tokens:
            raise Invalid("tokens must be unique")
        tokens.add(v)

    if type(b["teams"]) is not list:
        raise Invalid("teams must be a list")
    if type(b["deployments"]) is not list:
        raise Invalid("deployments must be a list")
    teams = {}
    for t in b["teams"]:
        obj(t, ("team_id", "token"), where="team")
        ident(t["team_id"], "team_id")
        if t["team_id"] in teams:
            raise Invalid("team_id must be unique")
        tok(t["token"], "token")
        teams[t["team_id"]] = t["token"]
    for name in ("feed_token", "scanner_token", "ops_token"):
        tok(b[name], name)
    deps = {}
    for d in b["deployments"]:
        obj(d, ("deployment_id", "team_id", "criticality", "windows"), where="deployment")
        ident(d["deployment_id"], "deployment_id")
        if d["deployment_id"] in deps:
            raise Invalid("deployment_id must be unique")
        ident(d["team_id"], "team_id")
        if d["team_id"] not in teams:
            raise Invalid("deployment team_id must be a listed team")
        deps[d["deployment_id"]] = {
            "team_id": d["team_id"],
            "criticality": criticality(d["criticality"]),
            "windows": windows(d["windows"]),
        }
    return {
        "teams": [{"team_id": k, "token": v} for k, v in teams.items()],
        "deployments": [dict(deployment_id=k, **v) for k, v in deps.items()],
        "feed_token": b["feed_token"],
        "scanner_token": b["scanner_token"],
        "ops_token": b["ops_token"],
    }


def single_range(r, eco, where="range"):
    """One range {introduced, fixed} in ecosystem `eco` (§3, stage-2 "Versions")."""
    return ranges([r], eco)[0] if type(r) is dict else obj(r, (), where=where)


def requires(v, eco, own):
    """A release's `requires` (stage 3): up to 10 {package, range}, other packages, once each."""
    if type(v) is not list or len(v) > 10:
        raise Invalid("requires must be a list of at most 10 requirements")
    out, seen = [], set()
    for r in v:
        obj(r, ("package", "range"), where="requirement")
        name = package(r["package"])
        if name == own:
            raise Invalid("a release cannot require its own package")
        if name in seen:
            raise Invalid("a package may be required at most once per release")
        seen.add(name)
        out.append({"package": name, "range": single_range(r["range"], eco)})
    return out


def release_body(b):
    obj(b, ("package", "version", "day"), ("ecosystem", "requires"))
    eco = ecosystem(b)
    name = package(b["package"])
    out = {"ecosystem": eco, "package": name,
           "version": version(b["version"], eco=eco), "day": day(b["day"])}
    out["requires"] = requires(b["requires"], eco, name) if "requires" in b else []
    return out


def yank_body(b):
    obj(b, ("package", "version", "day"), ("ecosystem",))
    eco = ecosystem(b)
    return {"ecosystem": eco, "package": package(b["package"]),
            "version": version(b["version"], eco=eco), "day": day(b["day"])}


def advisory_body(b):
    obj(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
    eco = ecosystem(b)
    return {
        "advisory_id": ident(b["advisory_id"], "advisory_id"),
        "ecosystem": eco,
        "package": package(b["package"]),
        "ranges": ranges(b["ranges"], eco),
        "severity": int_range(b["severity"], 0, 100, "severity"),
        "likelihood": int_range(b["likelihood"], 0, 1000, "likelihood"),
        "day": day(b["day"]),
    }


def freeze_body(b):
    obj(b, ("deployment_id", "from", "until", "day"))
    d = day(b["day"])
    frm = int_range(b["from"], d, None, "from")
    until = int_range(b["until"], frm, None, "until")
    return {"deployment_id": ident(b["deployment_id"], "deployment_id"),
            "from": frm, "until": until, "day": d}


def exploited_body(b):
    """A flag (§7), optionally with `since`: 0 to the flag's day (stage-4 "Exploits found late")."""
    obj(b, ("day",), ("since",))
    out = {"day": day(b["day"])}
    if "since" in b:
        out["since"] = int_range(b["since"], 0, out["day"], "since")
    return out


def amend_body(b, eco):
    """An amendment: day and at least one of ranges (in the advisory's ecosystem) and
    severity, each as in §7 (stage-4 "Amendments and withdrawals")."""
    obj(b, ("day",), ("ranges", "severity"))
    if "ranges" not in b and "severity" not in b:
        raise Invalid("an amendment needs ranges or severity")
    out = {"day": day(b["day"])}
    if "ranges" in b:
        out["ranges"] = ranges(b["ranges"], eco)
    if "severity" in b:
        out["severity"] = int_range(b["severity"], 0, 100, "severity")
    return out


def withdraw_body(b):
    obj(b, ("day",))
    return {"day": day(b["day"])}


def accept_body(b):
    """An acceptance (stage-4 "Accepted risk"): until is a day, at least `day`."""
    obj(b, ("deployment_id", "advisory_id", "until", "day"))
    d = day(b["day"])
    return {"deployment_id": ident(b["deployment_id"], "deployment_id"),
            "advisory_id": ident(b["advisory_id"], "advisory_id"),
            "until": int_range(b["until"], d, None, "until"), "day": d}


def scan_body(b):
    obj(b, ("day", "packages"))
    pk = b["packages"]
    if type(pk) is not list:
        raise Invalid("packages must be a list")
    seen = set()
    out = []
    for p in pk:
        obj(p, ("package", "version"), ("ecosystem",), where="package entry")
        eco = ecosystem(p)
        package(p["package"])
        version(p["version"], eco=eco)
        if (eco, p["package"]) in seen:
            raise Invalid("package listed twice")
        seen.add((eco, p["package"]))
        out.append({"ecosystem": eco, "package": p["package"], "version": p["version"]})
    return {"day": day(b["day"]), "packages": out}


def change_body(b):
    obj(b, ("day",), ("criticality", "windows"))
    if "criticality" not in b and "windows" not in b:
        raise Invalid("a change needs criticality or windows")
    out = {"day": day(b["day"])}
    if "criticality" in b:
        out["criticality"] = criticality(b["criticality"])
    if "windows" in b:
        out["windows"] = windows(b["windows"])
    return out


def token_body(b):
    if type(b) is not dict:
        raise Invalid("body must be an object")
    has_role, has_team = "role" in b, "team_id" in b
    if has_role == has_team:
        raise Invalid("name exactly one of role and team_id")
    if has_role:
        obj(b, ("token", "day", "role"))
        if b["role"] not in ("feed", "scanner") or type(b["role"]) is not str:
            raise Invalid("role must be feed or scanner")
        target = {"role": b["role"]}
    else:
        obj(b, ("token", "day", "team_id"))
        target = {"team_id": ident(b["team_id"], "team_id")}
    return dict(target, token=nonempty_str(b["token"], "token"), day=day(b["day"]))


def plan_body(b):
    obj(b, ("day", "slots"))
    return {"day": day(b["day"]), "slots": int_range(b["slots"], 0, 1000, "slots")}
