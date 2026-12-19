"""Versions and ranges (spec section 3). A version is a tuple of three ints."""
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


def parse_version(text):
    """Tuple (major, minor, patch) or None when `text` is not a version."""
    if not isinstance(text, str):
        return None
    m = _VERSION.fullmatch(text)
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def format_version(version: tuple) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


class Range:
    """introduced (inclusive, or None) up to fixed (exclusive, or None)."""
    __slots__ = ("introduced", "fixed")

    def __init__(self, introduced, fixed):
        self.introduced = introduced
        self.fixed = fixed

    def contains(self, version: tuple) -> bool:
        if self.introduced is not None and version < self.introduced:
            return False
        if self.fixed is not None and version >= self.fixed:
            return False
        return True

    def to_json(self) -> dict:
        return {"introduced": None if self.introduced is None else format_version(self.introduced),
                "fixed": None if self.fixed is None else format_version(self.fixed)}
