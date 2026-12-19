"""Reference parsers/comparators for the four ecosystems, written from the stage-2 spec text only.
Used to check the verifier's own tables and to build expected answers; never by the service."""
import re

N = r"(?:0|[1-9][0-9]{0,8})"            # a number: <= 9 digits, no leading zero
MAXLEN = 64


def plain_key(t):
    m = re.fullmatch(rf"({N})\.({N})\.({N})", t)
    if not m:
        raise ValueError(t)
    return tuple(int(x) for x in m.groups())


def wren_key(t):
    m = re.fullmatch(rf"({N})\.({N})\.({N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", t)
    if not m:
        raise ValueError(t)
    core = tuple(int(x) for x in m.groups()[:3])
    pre = m.group(4)
    if pre is None:
        return (core, 1, ())
    ids = []
    for ident in pre.split("."):
        if re.fullmatch(r"[0-9]+", ident):
            if not re.fullmatch(N, ident):
                raise ValueError(t)
            ids.append((1, int(ident), ""))          # numeric: newer than any alphanumeric identifier
        else:
            ids.append((0, 0, ident))
    return (core, 0, tuple(ids))                     # a prefix is older: tuple comparison does that


HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def heron_key(t):
    m = re.fullmatch(rf"(?:({N})!)?({N}(?:\.{N}){{0,4}})(?:(a|b|rc)({N})|\.(post|dev)({N}))?", t)
    if not m:
        raise ValueError(t)
    epoch = int(m.group(1) or 0)
    rel = [int(x) for x in m.group(2).split(".")]
    rel = rel + [0] * (5 - len(rel))
    kind, num = (m.group(3), m.group(4)) if m.group(3) else (m.group(5), m.group(6))
    return (epoch, tuple(rel), HERON_RANK[kind], int(num) if num is not None else 0)


def _crane_runs(text):
    runs = []
    i = 0
    while i < len(text):
        j = i
        while j < len(text) and not text[j].isdigit():
            j += 1
        k = j
        while k < len(text) and text[k].isdigit():
            k += 1
        runs.append((text[i:j], int(text[j:k]) if k > j else 0))
        i = k
    return runs


def _crane_cmp_nondigit(a, b):
    def w(c):                                        # ~ < end < letters < . < +
        if c is None:
            return 0
        if c == "~":
            return -1
        if c == ".":
            return 1000
        if c == "+":
            return 1001
        return 100 + ord(c)
    for i in range(max(len(a), len(b))):
        x = w(a[i] if i < len(a) else None)
        y = w(b[i] if i < len(b) else None)
        if x != y:
            return -1 if x < y else 1
    return 0


def _crane_cmp_part(a, b):
    ra, rb = _crane_runs(a), _crane_runs(b)
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", 0)
        nb, db = rb[i] if i < len(rb) else ("", 0)
        c = _crane_cmp_nondigit(na, nb)
        if c:
            return c
        if da != db:
            return -1 if da < db else 1
    return 0


def crane_parse(t):
    m = re.fullmatch(rf"(?:({N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?", t)
    if not m or re.search(r"[0-9]{10}", t):
        raise ValueError(t)
    return int(m.group(1) or 0), m.group(2), m.group(3) or "0"


def crane_cmp(a, b):
    ea, ua, ra = crane_parse(a)
    eb, ub, rb = crane_parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _crane_cmp_part(ua, ub) or _crane_cmp_part(ra, rb)


def cmp(eco, a, b):
    """-1, 0, 1. Raises ValueError for text that is not a version of eco (or is too long)."""
    for x in (a, b):
        if len(x) > MAXLEN or not x.isascii():
            raise ValueError(x)
    if eco == "crane":
        return crane_cmp(a, b)
    key = {"plain": plain_key, "wren": wren_key, "heron": heron_key}[eco]
    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def valid(eco, t):
    try:
        cmp(eco, t, t)
        return True
    except (ValueError, TypeError):
        return False


def inside(eco, v, ranges):
    return any((r["introduced"] is None or cmp(eco, v, r["introduced"]) >= 0)
               and (r["fixed"] is None or cmp(eco, v, r["fixed"]) < 0) for r in ranges)


def cmp_key(eco, t):
    """A hashable key that is equal exactly for equal versions."""
    if eco == "crane":
        e, u, r = crane_parse(t)
        return ("crane", e, _norm_runs(u), _norm_runs(r))
    return (eco, {"plain": plain_key, "wren": wren_key, "heron": heron_key}[eco](t))


def _norm_runs(part):
    runs = _crane_runs(part)
    while runs and runs[-1] == ("", 0):
        runs.pop()
    return tuple(runs)
