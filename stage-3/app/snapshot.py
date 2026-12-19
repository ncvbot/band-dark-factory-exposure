"""Export and import of the whole service state (spec section 13 and stage 2, "Upgrades").

The document is the service's own: a format tag, every kind of record, and a digest over all of
it. Import also takes a document of the stage-1 service (format version 1, every package plain):
its digest is checked as stage 1 made it, then it is brought to the stage-2 shape (ecosystem
`plain`, no yanks, no freezes) and restored like any other. Import checks structure, references
and consistency; a document that fails any check raises ValueError and nothing is changed.
"""
import hashlib
import json

from .models import fix_by_offset
from .validation import is_identifier, is_int, is_package_name
from .versions import ECOSYSTEMS, parse_version

FORMAT = "exposure-state"
VERSION = 2
KEYS_V1 = {"format", "version", "teams", "feed_token", "scanner_token", "ops_token", "held_tokens",
           "deployments", "releases", "advisories", "exposures", "plans", "day", "idem", "digest"}
KEYS = (KEYS_V1 - {"digest"}) | {"yanks", "freezes", "digest"}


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
             "packages": [[eco, name, d.packages[(eco, name)][1]] for eco, name in sorted(d.packages)]}
            for d in (state.deployments[i] for i in state.deployment_ids)],
        "releases": [{"ecosystem": pk[0], "package": pk[1], "version": rel.text, "day": rel.day,
                      "yanked_day": rel.yanked_day}
                     for pk in sorted(state.releases)
                     for rel in (state.releases[pk][key] for key in state.release_order[pk])],
        "yanks": [[pk[0], pk[1], rel.text] for pk, rel in state.yanks],
        "freezes": [list(f) for f in state.freeze_log],
        "advisories": [a.to_json() for a in state.advisories.values()],
        "exposures": [{"deployment_id": dep_id, "advisory_id": adv_id, "opened_day": ex.opened_day,
                       "fix_by": ex.fix_by}
                      for dep_id in sorted(state.index.by_deployment)
                      for adv_id, ex in sorted(state.index.by_deployment[dep_id].items())],
        "plans": [{"day": p["day"], "slots": p["slots"],
                   "upgrades": [[u["deployment_id"], u["ecosystem"], u["package"], u["version"]]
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


def _version(ecosystem, value):
    key = parse_version(ecosystem, value)
    _need(key is not None)
    return key


def _from_stage1(doc: dict) -> dict:
    """A verified stage-1 document in the stage-2 shape."""
    out = dict(doc)
    out["version"] = VERSION
    out["releases"] = [dict(r, ecosystem="plain", yanked_day=None) for r in doc["releases"]]
    out["advisories"] = [dict(a, ecosystem="plain") for a in doc["advisories"]]
    out["deployments"] = [dict(d, packages=[["plain", p, v] for p, v in d["packages"]])
                          for d in doc["deployments"]]
    out["plans"] = [dict(p, upgrades=[[d, "plain", name, v] for d, name, v in p["upgrades"]])
                    for p in doc["plans"]]
    out["yanks"] = []
    out["freezes"] = []
    return out


def restore(state, doc) -> None:
    """Make `state` hold the document. Raises ValueError for anything it did not produce."""
    _need(isinstance(doc, dict) and doc.get("format") == FORMAT)
    version = doc.get("version")
    _need(is_int(version) and version in (1, 2))
    _need(set(doc) == (KEYS_V1 if version == 1 else KEYS))
    _need(isinstance(doc["digest"], str) and doc["digest"] == _digest(doc))
    for key in ("teams", "held_tokens", "deployments", "releases", "advisories", "exposures",
                "plans", "idem"):
        _need(isinstance(doc[key], list))
    if version == 1:
        doc = _from_stage1(doc)
    _restore(state, doc)


def _restore(state, doc) -> None:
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
        _obj(item, ("ecosystem", "package", "version", "day", "yanked_day"))
        _need(item["ecosystem"] in ECOSYSTEMS and is_package_name(item["package"]))
        pk = (item["ecosystem"], item["package"])
        _need(_version(pk[0], item["version"]) not in state.releases.get(pk, ()))
        state.apply({"op": "release", "ecosystem": pk[0], "package": pk[1],
                     "version": item["version"], "day": _day(item["day"])})
    yanked = {}
    for item in doc["releases"]:
        if _day(item["yanked_day"], nullable=True) is not None:
            pk = (item["ecosystem"], item["package"])
            yanked[(pk, parse_version(pk[0], item["version"]))] = item["yanked_day"]
    _need(isinstance(doc["yanks"], list) and len(doc["yanks"]) == len(yanked))
    for entry in doc["yanks"]:
        _need(isinstance(entry, list) and len(entry) == 3 and entry[0] in ECOSYSTEMS
              and is_package_name(entry[1]))
        pk = (entry[0], entry[1])
        key = _version(pk[0], entry[2])
        _need((pk, key) in yanked and state.releases[pk][key].yanked_day is None)
        state.apply({"op": "yank", "ecosystem": pk[0], "package": pk[1], "version": entry[2],
                     "day": yanked[(pk, key)]})
    for item in doc["advisories"]:
        _obj(item, ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                    "published_day", "exploited_day"))
        _need(is_identifier(item["advisory_id"]) and item["advisory_id"] not in state.advisories)
        _need(item["ecosystem"] in ECOSYSTEMS and is_package_name(item["package"]))
        eco = item["ecosystem"]
        _need(isinstance(item["ranges"], list) and 1 <= len(item["ranges"]) <= 10)
        for rng in item["ranges"]:
            _obj(rng, ("introduced", "fixed"))
            low = None if rng["introduced"] is None else _version(eco, rng["introduced"])
            high = None if rng["fixed"] is None else _version(eco, rng["fixed"])
            _need(low is None or high is None or low < high)
        _need(is_int(item["severity"]) and 0 <= item["severity"] <= 100)
        _need(is_int(item["likelihood"]) and 0 <= item["likelihood"] <= 1000)
        state.apply({"op": "advisory", "advisory_id": item["advisory_id"], "ecosystem": eco,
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
            _need(isinstance(entry, list) and len(entry) == 3 and entry[0] in ECOSYSTEMS
                  and is_package_name(entry[1]))
            pk = (entry[0], entry[1])
            key = _version(pk[0], entry[2])
            _need(pk not in packages and state.release_of(pk, key) is not None)
            packages[pk] = (key, entry[2])
        dep.packages = packages
        dep.last_scan_day = _day(item["last_scan_day"], nullable=True)
        for pk, (key, _) in packages.items():
            state.running.setdefault(pk, {}).setdefault(key, set()).add(dep.deployment_id)
    _need(isinstance(doc["freezes"], list))
    for entry in doc["freezes"]:
        _need(isinstance(entry, list) and len(entry) == 4 and entry[0] in state.deployments)
        first, last, given = _day(entry[1]), _day(entry[2]), _day(entry[3])
        _need(first >= given and last >= first)
        state.apply({"op": "freeze", "deployment_id": entry[0], "from": first, "until": last,
                     "day": given})
    _restore_exposures(state, doc["exposures"])
    for item in doc["plans"]:
        _obj(item, ("day", "slots", "upgrades"))
        _need(is_int(item["slots"]) and 0 <= item["slots"] <= 1000 and isinstance(item["upgrades"], list))
        for up in item["upgrades"]:
            _need(isinstance(up, list) and len(up) == 4 and up[0] in state.deployments
                  and up[1] in ECOSYSTEMS and is_package_name(up[2]) and _version(up[1], up[3]))
        _need(_day(item["day"]) not in state.plans)
        state.apply({"op": "plan", "day": item["day"], "slots": item["slots"],
                     "upgrades": item["upgrades"]})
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
        for pk, (key, _) in dep.packages.items():
            for adv in state.advisories_by_package.get(pk, ()):
                if adv.contains(key):
                    expected.add((dep.deployment_id, adv.advisory_id))
    _need(expected == set(listed))
    for (dep_id, adv_id), item in listed.items():
        dep = state.deployments[dep_id]
        adv = state.advisories[adv_id]
        opened = _day(item["opened_day"])
        _need(item["fix_by"] == opened + fix_by_offset(adv.severity))
        state.index.open(dep, adv, dep.packages[adv.pk][1], opened)
