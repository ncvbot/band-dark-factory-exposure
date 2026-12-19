"""Ecosystems, their version texts and their orders (stage-2 spec, "Versions").

`parse_version(ecosystem, text)` returns a comparable key, or None when the text is not a
version of that ecosystem (or is longer than 64 characters). Two versions are the same version
exactly when their keys are equal; a key sorts in the ecosystem's order. The text itself is kept
by the records, as the request wrote it.
"""
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_VERSION_LENGTH = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})")
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+({_IDENT}(?:\.{_IDENT})*))?")
_HERON = re.compile(rf"(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})"
                    rf"(?:(a|b|rc)({_NUM})|\.(post|dev)({_NUM}))?")
_CRANE_PART = re.compile(r"[0-9A-Za-z.+~]+")
_NUMBER = re.compile(_NUM)


def _plain(text):
    m = _PLAIN.fullmatch(text)
    return None if m is None else (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _wren_identifier(ident):
    if ident.isdigit():
        if _NUMBER.fullmatch(ident) is None:
            raise ValueError(ident)
        return (1, int(ident), "")     # numeric: newer than any alphanumeric identifier
    return (0, 0, ident)


def _wren(text):
    m = _WREN.fullmatch(text)
    if m is None:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    pre = m.group(4)
    if pre is None:
        return core + (1, ())          # a release is newer than any of its pre-releases
    try:
        return core + (0, tuple(_wren_identifier(i) for i in pre.split(".")))
    except ValueError:
        return None


_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron(text):
    m = _HERON.fullmatch(text)
    if m is None:
        return None
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = [int(x) for x in m.group(2).split(".")]
    release += [0] * (5 - len(release))
    kind = m.group(3) or m.group(5)
    number = m.group(4) or m.group(6)
    return (epoch, tuple(release), _HERON_RANK[kind], int(number) if number is not None else 0)


# Order inside a run of non-digits: "~" < end of run < letters < "." < "+".
_END = (1,)
_EMPTY_NONDIGIT = (_END,)
_CRANE_RANK = {"~": (0,), ".": (3,), "+": (4,)}
_CRANE_RUNS = 34          # a 64-character part has at most 33 pairs of runs; pad to this many
_CRANE_PAD = (_EMPTY_NONDIGIT, 0) * _CRANE_RUNS


def _crane_part(part):
    """Key of an upstream part or revision, padded so that a missing run equals an empty one."""
    runs = []
    i, n = 0, len(part)
    while i < n:
        j = i
        while j < n and not part[j].isdigit():
            j += 1
        chars = tuple(_CRANE_RANK.get(c) or (2, ord(c)) for c in part[i:j])
        k = j
        while k < n and part[k].isdigit():
            k += 1
        if k - j > 9:
            raise ValueError(part)
        runs.append(chars + (_END,))
        runs.append(int(part[j:k]) if k > j else 0)
        i = k
    while runs and runs[-1] == 0 and runs[-2] == _EMPTY_NONDIGIT:
        del runs[-2:]
    return tuple(runs) + _CRANE_PAD[len(runs):]


def _crane(text):
    epoch = 0
    rest = text
    if ":" in rest:
        head, _, rest = rest.partition(":")
        if _NUMBER.fullmatch(head) is None:
            return None
        epoch = int(head)
    upstream, dash, revision = rest.partition("-")
    if not dash:
        revision = "0"
    if (not upstream or not upstream[0].isdigit() or _CRANE_PART.fullmatch(upstream) is None
            or _CRANE_PART.fullmatch(revision) is None):
        return None
    try:
        return (epoch, _crane_part(upstream), _crane_part(revision))
    except ValueError:
        return None


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse_version(ecosystem, text):
    if not isinstance(text, str) or len(text) > MAX_VERSION_LENGTH or text == "":
        return None
    return _PARSERS[ecosystem](text)


class Range:
    """introduced (inclusive, or None) up to fixed (exclusive, or None), with the texts as given."""
    __slots__ = ("introduced", "fixed", "introduced_text", "fixed_text")

    def __init__(self, introduced, fixed, introduced_text=None, fixed_text=None):
        self.introduced = introduced
        self.fixed = fixed
        self.introduced_text = introduced_text
        self.fixed_text = fixed_text

    def contains(self, key) -> bool:
        if self.introduced is not None and key < self.introduced:
            return False
        if self.fixed is not None and key >= self.fixed:
            return False
        return True

    def to_json(self) -> dict:
        return {"introduced": self.introduced_text, "fixed": self.fixed_text}
