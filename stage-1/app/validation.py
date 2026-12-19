"""Field validators shared by every request body (spec sections 3 and 4).

Each validator returns the checked value or raises `validation_failed`.
"""
import re

from .errors import validation_failed
from .versions import Range, parse_version

PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
MAX_KEY_LENGTH = 200


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_package_name(value) -> bool:
    return isinstance(value, str) and PACKAGE_NAME.fullmatch(value) is not None


def is_identifier(value) -> bool:
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None


def int_in(value, low, high, name):
    if not is_int(value) or value < low or (high is not None and value > high):
        raise validation_failed(f"{name} must be an integer from {low}" + (f" to {high}" if high is not None else " up"))
    return value


def day_value(value):
    return int_in(value, 0, None, "day")


def package_name(value, name="package"):
    if not is_package_name(value):
        raise validation_failed(f"{name} is not a valid package name")
    return value


def identifier(value, name):
    if not is_identifier(value):
        raise validation_failed(f"{name} is not a valid id")
    return value


def version_value(value, name="version"):
    parsed = parse_version(value)
    if parsed is None:
        raise validation_failed(f"{name} is not a valid version")
    return parsed


def criticality_value(value):
    return int_in(value, 1, 5, "criticality")


def windows_value(value):
    if not isinstance(value, list) or not value:
        raise validation_failed("windows must be a non-empty list")
    for item in value:
        int_in(item, 0, 6, "windows entry")
    if len(set(value)) != len(value):
        raise validation_failed("windows must be distinct")
    return list(value)


def object_value(value, name="body"):
    if not isinstance(value, dict):
        raise validation_failed(f"{name} must be an object")
    return value


def check_fields(obj, required=(), optional=(), name="body"):
    """The object has every `required` key and no key that is not named."""
    object_value(obj, name)
    allowed = set(required) | set(optional)
    for key in obj:
        if key not in allowed:
            raise validation_failed(f"{name} has an unknown field: {key}")
    for key in required:
        if key not in obj:
            raise validation_failed(f"{name} is missing {key}")
    return obj


def range_value(value):
    """One range of an advisory, as a `Range`."""
    check_fields(value, required=("introduced", "fixed"), name="range")
    introduced = value["introduced"]
    fixed = value["fixed"]
    first = None if introduced is None else version_value(introduced, "introduced")
    last = None if fixed is None else version_value(fixed, "fixed")
    if first is not None and last is not None and not first < last:
        raise validation_failed("introduced must be older than fixed")
    return Range(first, last)


def ranges_value(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise validation_failed("ranges must hold 1 to 10 ranges")
    return [range_value(item) for item in value]


def idempotency_key(value):
    if value is None or not 1 <= len(value) <= MAX_KEY_LENGTH or value != value.strip():
        raise validation_failed("Idempotency-Key must be 1 to 200 characters")
    return value
