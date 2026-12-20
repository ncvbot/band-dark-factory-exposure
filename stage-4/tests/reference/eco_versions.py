"""Version grammars and orders of the four ecosystems of Exposure stage 2 (plain, wren, heron, crane).

`parse(eco, text)` -> opaque key or None when `text` is not a version of `eco` (or is longer
than 64 characters).  `cmp(eco, a_key, b_key)` -> -1/0/1.  Written from the stage-2 text only.
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (N, N, N))
_NUM = re.compile(N)
_IDENT = re.compile(r"[0-9A-Za-z-]+")
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?" % (N, N, N, N, N))
_CRANE_CHARS = re.compile(r"[0-9A-Za-z.+~]+")


def _plain(t):
    m = _PLAIN.fullmatch(t)
    return tuple(int(g) for g in m.groups()) if m else None


def _wren(t):
    core, plus, build = t.partition("+")
    if plus:
        if not build:
            return None
        for ident in build.split("."):
            if not _IDENT.fullmatch(ident):
                return None
    nums, dash, pre = core.partition("-")
    parts = nums.split(".")
    if len(parts) != 3 or not all(_NUM.fullmatch(p) for p in parts):
        return None
    major = tuple(int(p) for p in parts)
    if not dash:
        return (major, (1,))                       # no pre-release: newer than any pre-release
    if pre == "":
        return None
    keys = []
    for ident in pre.split("."):
        if not _IDENT.fullmatch(ident):
            return None
        if ident.isdigit() and ident.isascii():
            if not _NUM.fullmatch(ident):
                return None                        # numeric identifier must be a number
            keys.append((1, int(ident), ""))       # numeric: newer than any alphanumeric
        else:
            keys.append((0, 0, ident))
    return (major, (0, tuple(keys)))


_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron(t):
    m = _HERON.fullmatch(t)
    if not m:
        return None
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    rel = [int(x) for x in m.group(2).split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()                                   # zero padding: 2.0 == 2.0.0
    if m.group(3):
        suf = (_SUFFIX_RANK[m.group(3)], int(m.group(4)))
    elif m.group(5):
        suf = (_SUFFIX_RANK[m.group(5)], int(m.group(6)))
    else:
        suf = (_SUFFIX_RANK[None], 0)
    return (epoch, tuple(rel), suf)


def _runs(s):
    """alternating runs: non-digit run (maybe empty), digit run (maybe empty), ... to the end"""
    out, i, n = [], 0, len(s)
    while i < n:
        j = i
        while j < n and not s[j].isdigit():
            j += 1
        k = j
        while k < n and s[k].isdigit():
            k += 1
        out.append((s[i:j], s[j:k]))
        i = k
    return out


def _nd_key(run):
    ks = []
    for c in run:
        if c == "~":
            ks.append(-1)
        elif c.isalpha():
            ks.append(ord(c))                       # letters compare as strings
        elif c == ".":
            ks.append(1000)
        else:                                       # '+'
            ks.append(2000)
    ks.append(0)                                    # end of a run: older than letters, newer than '~'
    return tuple(ks)


def _part(s):
    pairs = []
    for nd, d in _runs(s):
        if len(d) > 9:
            return None
        pairs.append((_nd_key(nd), int(d) if d else 0))
    while pairs and pairs[-1] == ((0,), 0):
        pairs.pop()                                 # trailing empty runs compare equal to nothing
    return tuple(pairs)


def _crane(t):
    epoch = 0
    rest = t
    if ":" in t:
        e, _, rest = t.partition(":")
        if not _NUM.fullmatch(e):
            return None
        epoch = int(e)
    up, dash, rev = rest.partition("-")
    if not up or not up[0].isdigit() or not _CRANE_CHARS.fullmatch(up):
        return None
    if dash:
        if not rev or not _CRANE_CHARS.fullmatch(rev):
            return None
    else:
        rev = "0"
    pu, pr = _part(up), _part(rev)
    if pu is None or pr is None:
        return None
    return (epoch, pu, pr)


def parse(eco, text):
    if not isinstance(text, str) or len(text) > 64 or eco not in ECOSYSTEMS:
        return None
    return {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}[eco](text)


def _cmp_pairs(a, b):
    """compare two tuples of (nd_key, int) pairs; a missing pair is the empty run and 0"""
    pad = ((0,), 0)
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else pad
        y = b[i] if i < len(b) else pad
        if x != y:
            return -1 if x < y else 1
    return 0


def cmp(eco, a, b):
    if eco == "crane":
        for x, y in ((a[0], b[0]),):
            if x != y:
                return -1 if x < y else 1
        c = _cmp_pairs(a[1], b[1])
        return c if c else _cmp_pairs(a[2], b[2])
    return (a > b) - (a < b)
