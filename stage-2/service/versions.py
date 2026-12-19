"""Versions per ecosystem (stage-2 "Ecosystems" and "Versions").

`parse(ecosystem, text)` returns a sort key, or None when `text` is not a version
of that ecosystem. Two versions are the same version exactly when their keys are
equal, and one is older than the other exactly when its key is smaller. Keys are
only ever compared within one ecosystem.
"""

import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"

_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_NUM, _NUM, _NUM))

_WREN_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?"
                   % (_NUM, _NUM, _NUM, _WREN_IDENT, _WREN_IDENT, _WREN_IDENT, _WREN_IDENT))
_NUMBER = re.compile(_NUM)
_DIGITS = re.compile(r"[0-9]+")

_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_NUM, _NUM, _NUM, _NUM, _NUM))
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

_CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % _NUM)
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
# A crane part of at most 64 characters has at most 33 (non-digit, digit) run pairs;
# every part is padded to this many pairs with empty runs, which compare as absent ones.
_CRANE_PAIRS = 34


def _plain(text):
    m = _PLAIN.fullmatch(text)
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _wren(text):
    m = _WREN.fullmatch(text)
    if m is None:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return core + (1, ())
    idents = []
    for ident in pre.split("."):
        if _DIGITS.fullmatch(ident):
            if not _NUMBER.fullmatch(ident):
                return None
            idents.append((1, int(ident)))      # numeric: newer than any alphanumeric
        else:
            idents.append((0, ident))
    # A shorter pre-release that is a prefix of a longer one is older: tuple order.
    return core + (0, tuple(idents))


def _heron(text):
    m = _HERON.fullmatch(text)
    if m is None:
        return None
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = [int(x) for x in m.group(2).split(".")]
    release += [0] * (5 - len(release))
    if m.group(3) is not None:
        kind, n = m.group(3), int(m.group(4))
    elif m.group(5) is not None:
        kind, n = m.group(5), int(m.group(6))
    else:
        kind, n = None, 0
    return (epoch, tuple(release), _HERON_RANK[kind], n)


def _char_weight(c):
    if c == "~":
        return 0
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return 10 + ord(c)  # letters, as strings (code point order)


_END_OF_RUN = 1


def _crane_part(part):
    """Key of an upstream part or a revision, or None if a digit run is too long."""
    pairs = []
    pos = 0
    while pos < len(part):
        m = _CRANE_RUNS.match(part, pos)
        nd, dg = m.group(1), m.group(2)
        if len(dg) > 9:
            return None
        pairs.append(tuple(_char_weight(c) for c in nd) + (_END_OF_RUN,))
        pairs.append(int(dg) if dg else 0)
        pos = m.end()
    while len(pairs) < 2 * _CRANE_PAIRS:
        pairs.append((_END_OF_RUN,))
        pairs.append(0)
    return tuple(pairs)


def _crane(text):
    m = _CRANE.fullmatch(text)
    if m is None:
        return None
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    upstream = _crane_part(m.group(2))
    revision = _crane_part(m.group(3) if m.group(3) is not None else "0")
    if upstream is None or revision is None:
        return None
    return (epoch, upstream, revision)


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(ecosystem, text):
    if type(text) is not str or len(text) > MAX_LEN or not text.isascii():
        return None
    return _PARSERS[ecosystem](text)
