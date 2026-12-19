"""Export and import of the whole service state (spec section 13).

The document is the service's own: a format tag, every kind of record, and a digest over all of
it. Import checks structure, references and consistency, and builds a scratch state; a document
that fails any check raises ValueError and nothing is changed.
"""
import hashlib
import json

from .models import fix_by_offset
from .validation import is_identifier, is_int, is_package_name
from .versions import format_version, parse_version

FORMAT = "exposure-state"
VERSION = 1
KEYS = {"format", "version", "teams", "feed_token", "scanner_token", "ops_token", "held_tokens",
        "deployments", "releases", "advisories", "exposures", "plans", "day", "idem", "digest"}


def _digest(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "digest"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def build(state) -> dict:
    doc = {
        "format": FORMAT, "version": VERSION,
        "teams": [{"team_id": t, "token": state.team_tokens[t]} for t in sorted(state.team_tokens)],
        "feed_token": state.role_tokens["feed"], "scanner_token": state.role_tokens["scanner"],
        "ops_token": state.role_tokens["ops"],
        "held_tokens": sorted(state.held_tokens),
        "deployments": [
            {"deployment_id": d.deployment_id, "team_id": d.team_id, "criticality": d.criticality,
             "windows": list(d.windows), "last_scan_day": d.last_scan_day,
             "packages": [[p, format_version(v)] for p, v in sorted(d.packages.items())]}
            for d in (state.deployments[i] for i in state.deployment_ids)],
        "releases": [{"package": p, "version": format_version(v), "day": state.releases[p][v]}
                     for p in sorted(state.releases) for v in state.release_order[p]],
        "advisories": [a.to_json() for a in state.advisories.values()],
        "exposures": [{"deployment_id": dep_id, "advisory_id": adv_id, "opened_day": ex.opened_day,
                       "fix_by": ex.fix_by}
                      for dep_id in sorted(state.index.by_deployment)
                      for adv_id, ex in sorted(state.index.by_deployment[dep_id].items())],
        "plans": [{"day": p["day"], "slots": p["slots"],
                   "upgrades": [[u["deployment_id"], u["package"], u["version"]]
                                for u in p["upgrades"]]}
                  for _, p in sorted(state.plans.items())],
        "day": state.day,
        "idem": [[scope, key, e[0], e[1], e[2]] for (scope, key), e in state.idem.items()],
    }
    doc["digest"] = _digest(doc)
    return doc


def _need(condition, message="invalid state document"):
    if not condition:
        raise ValueError(message)


def _obj(value, keys):
    _need(isinstance(value, dict) and set(value) == set(keys))
    return value


def _text(value):
    _need(isinstance(value, str) and value != "")
    return value


def _day(value, nullable=False):
    if nullable and value is None:
        return None
    _need(is_int(value) and value >= 0)
    return value


def _version(value):
    version = parse_version(value)
    _need(version is not None)
    return version


def restore(state, doc) -> None:
    """Make `state` hold the document. Raises ValueError for anything it did not produce."""
    _need(isinstance(doc, dict) and set(doc) == KEYS)
    _need(doc["format"] == FORMAT and doc["version"] == VERSION)
    _need(isinstance(doc["digest"], str) and doc["digest"] == _digest(doc))
    for key in ("teams", "held_tokens", "deployments", "releases", "advisories", "exposures",
                "plans", "idem"):
        _need(isinstance(doc[key], list))
    teams = []
    for item in doc["teams"]:
        _obj(item, ("team_id", "token"))
        _need(is_identifier(item["team_id"]))
        teams.append({"team_id": item["team_id"], "token": _text(item["token"])})
    team_ids = {t["team_id"] for t in teams}
    _need(len(team_ids) == len(teams))
    deployments = []
    for item in doc["deployments"]:
        _obj(item, ("deployment_id", "team_id", "criticality", "windows", "last_scan_day",
                    "packages"))
        _need(is_identifier(item["deployment_id"]) and item["team_id"] in team_ids)
        _need(is_int(item["criticality"]) and 1 <= item["criticality"] <= 5)
        windows = item["windows"]
        _need(isinstance(windows, list) and windows and len(set(windows)) == len(windows)
              and all(is_int(w) and 0 <= w <= 6 for w in windows))
        deployments.append({"deployment_id": item["deployment_id"], "team_id": item["team_id"],
                            "criticality": item["criticality"], "windows": windows})
    fixture = {"teams": teams, "deployments": deployments, "feed_token": _text(doc["feed_token"]),
               "scanner_token": _text(doc["scanner_token"]), "ops_token": _text(doc["ops_token"])}
    state.reset_to(fixture)
    _need(len(state.callers) == len(teams) + 3 and len(state.deployments) == len(deployments))
    held = set(_text(t) for t in doc["held_tokens"])
    _need(held >= set(state.callers))
    state.held_tokens = held
    day = _day(doc["day"])
    for item in doc["releases"]:
        _obj(item, ("package", "version", "day"))
        _need(is_package_name(item["package"]))
        version = _version(item["version"])
        _need(version not in state.releases.get(item["package"], ()))
        state.apply({"op": "release", "package": item["package"],
                     "version": item["version"], "day": _day(item["day"])})
    for item in doc["advisories"]:
        _obj(item, ("advisory_id", "package", "ranges", "severity", "likelihood",
                    "published_day", "exploited_day"))
        _need(is_identifier(item["advisory_id"]) and item["advisory_id"] not in state.advisories)
        _need(is_package_name(item["package"]))
        _need(isinstance(item["ranges"], list) and 1 <= len(item["ranges"]) <= 10)
        for rng in item["ranges"]:
            _obj(rng, ("introduced", "fixed"))
            low = None if rng["introduced"] is None else _version(rng["introduced"])
            high = None if rng["fixed"] is None else _version(rng["fixed"])
            _need(low is None or high is None or low < high)
        _need(is_int(item["severity"]) and 0 <= item["severity"] <= 100)
        _need(is_int(item["likelihood"]) and 0 <= item["likelihood"] <= 1000)
        state.apply({"op": "advisory", "advisory_id": item["advisory_id"],
                     "package": item["package"], "ranges": item["ranges"],
                     "severity": item["severity"], "likelihood": item["likelihood"],
                     "day": _day(item["published_day"])})
        exploited = _day(item["exploited_day"], nullable=True)
        if exploited is not None:
            state.index.set_exploited(state.advisories[item["advisory_id"]], exploited)
    for item, spec in zip(doc["deployments"], deployments):
        dep = state.deployments[spec["deployment_id"]]
        packages = {}
        for entry in item["packages"]:
            _need(isinstance(entry, list) and len(entry) == 2 and is_package_name(entry[0]))
            version = _version(entry[1])
            _need(entry[0] not in packages and state.is_released(entry[0], version))
            packages[entry[0]] = version
        dep.packages = packages
        dep.last_scan_day = _day(item["last_scan_day"], nullable=True)
        for package, version in packages.items():
            state.running.setdefault(package, {}).setdefault(version, set()).add(dep.deployment_id)
    _restore_exposures(state, doc["exposures"])
    for item in doc["plans"]:
        _obj(item, ("day", "slots", "upgrades"))
        _need(is_int(item["slots"]) and 0 <= item["slots"] <= 1000 and isinstance(item["upgrades"], list))
        upgrades = []
        for up in item["upgrades"]:
            _need(isinstance(up, list) and len(up) == 3 and up[0] in state.deployments
                  and is_package_name(up[1]) and _version(up[2]))
            upgrades.append(up)
        _need(_day(item["day"]) not in state.plans)
        state.apply({"op": "plan", "day": item["day"], "slots": item["slots"],
                     "upgrades": upgrades})
    for entry in doc["idem"]:
        _need(isinstance(entry, list) and len(entry) == 5 and isinstance(entry[0], str)
              and isinstance(entry[1], str) and isinstance(entry[2], str)
              and is_int(entry[3]) and isinstance(entry[4], str))
        _need((entry[0], entry[1]) not in state.idem)
        state.idem[(entry[0], entry[1])] = [entry[2], entry[3], entry[4]]
    state.day = day


def _restore_exposures(state, items):
    listed = {}
    for item in items:
        _obj(item, ("deployment_id", "advisory_id", "opened_day", "fix_by"))
        pair = (item["deployment_id"], item["advisory_id"])
        _need(pair not in listed)
        listed[pair] = item
    expected = set()
    for dep in state.deployments.values():
        for package, version in dep.packages.items():
            for adv in state.advisories_by_package.get(package, ()):
                if adv.contains(version):
                    expected.add((dep.deployment_id, adv.advisory_id))
    _need(expected == set(listed))
    for (dep_id, adv_id), item in listed.items():
        dep = state.deployments[dep_id]
        adv = state.advisories[adv_id]
        opened = _day(item["opened_day"])
        _need(item["fix_by"] == opened + fix_by_offset(adv.severity))
        state.index.open(dep, adv, dep.packages[adv.package], opened)
