"""Export and import of the whole service state (spec section 13 and the "Upgrades" sections).

The document is the service's own: a format tag, every kind of record, and a digest over all of
it. Import also takes the documents of the stage-1 service (format version 1, every package
plain) and of the stage-2 service (format version 2, releases require nothing): the digest is
checked as that stage made it, then the document is brought to the current shape and restored like
any other. An imported document ends a day, `floor`: the past before it cannot be read with
`as_of`. Import checks structure, references and consistency; a document that fails any check
raises ValueError and nothing is changed.
"""
import hashlib
import json

from . import requirements
from .models import fix_by_offset
from .validation import is_identifier, is_int, is_package_name
from .versions import ECOSYSTEMS, parse_version

FORMAT = "exposure-state"
VERSION = 3
KEYS_V1 = {"format", "version", "teams", "feed_token", "scanner_token", "ops_token", "held_tokens",
           "deployments", "releases", "advisories", "exposures", "plans", "day", "idem", "digest"}
KEYS_V2 = (KEYS_V1 - {"digest"}) | {"yanks", "freezes", "digest"}
KEYS = (KEYS_V2 - {"digest"}) | {"floor", "digest"}


def _digest(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "digest"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def _packages(packages) -> list:
    return [[eco, name, packages[(eco, name)][1]] for eco, name in sorted(packages)]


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
             "packages": _packages(d.packages),
             "criticality_log": [list(e) for e in d.crit_log],
             "windows_log": [[day, list(w)] for day, w in d.windows_log],
             "scan_log": [[day, _packages(p)] for day, p in d.scan_log]}
            for d in (state.deployments[i] for i in state.deployment_ids)],
        "releases": [{"ecosystem": pk[0], "package": pk[1], "version": rel.text, "day": rel.day,
                      "yanked_day": rel.yanked_day, "requires": rel.requires_json()}
                     for pk in sorted(state.releases)
                     for rel in (state.releases[pk][key] for key in state.release_order[pk])],
        "yanks": [[pk[0], pk[1], rel.text] for pk, rel in state.yanks],
        "freezes": [list(f) for f in state.freeze_log],
        "advisories": [a.to_json() for a in state.advisories.values()],
        "exposures": [{"deployment_id": dep_id, "advisory_id": ex.advisory.advisory_id,
                       "opened_day": ex.opened_day, "closed_day": ex.closed_day,
                       "fix_by": ex.fix_by,
                       "states": [[day, version, list(via)] for day, version, via in ex.states]}
                      for dep_id in sorted(state.index.records)
                      for ex in sorted(state.index.records[dep_id],
                                       key=lambda e: (e.advisory.advisory_id, e.opened_day))],
        "plans": [{"day": p["day"], "slots": p["slots"],
                   "upgrades": [[u["deployment_id"], u["ecosystem"], u["package"], u["version"]]
                                for u in p["upgrades"]]}
                  for _, p in sorted(state.plans.items())],
        "day": state.day,
        "floor": state.floor,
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
    out["version"] = 2
    out["releases"] = [dict(r, ecosystem="plain", yanked_day=None) for r in doc["releases"]]
    out["advisories"] = [dict(a, ecosystem="plain") for a in doc["advisories"]]
    out["deployments"] = [dict(d, packages=[["plain", p, v] for p, v in d["packages"]])
                          for d in doc["deployments"]]
    out["plans"] = [dict(p, upgrades=[[d, "plain", name, v] for d, name, v in p["upgrades"]])
                    for p in doc["plans"]]
    out["yanks"] = []
    out["freezes"] = []
    return out


def _from_stage2(doc: dict) -> dict:
    """A verified stage-2 document in the current shape: releases require nothing, every
    package is top-level, and the past before the document's day is not kept."""
    out = dict(doc)
    out["version"] = VERSION
    out["floor"] = doc["day"]
    out["releases"] = [dict(r, requires=[]) for r in doc["releases"]]
    out["deployments"] = [
        dict(d, criticality_log=[[0, d["criticality"]]], windows_log=[[0, d["windows"]]],
             scan_log=[] if d["last_scan_day"] is None else [[d["last_scan_day"], d["packages"]]])
        for d in doc["deployments"]]
    running = {d["deployment_id"]: {(e[0], e[1]): e[2] for e in d["packages"]}
               for d in doc["deployments"]}
    package_of = {a["advisory_id"]: (a["ecosystem"], a["package"]) for a in doc["advisories"]}
    exposures = []
    for e in doc["exposures"]:
        pk = package_of[e["advisory_id"]]
        text = running[e["deployment_id"]][pk]
        exposures.append(dict(e, closed_day=None, states=[[e["opened_day"], text, [pk[1]]]]))
    out["exposures"] = exposures
    return out


def restore(state, doc) -> None:
    """Make `state` hold the document. Raises ValueError for anything it did not produce."""
    _need(isinstance(doc, dict) and doc.get("format") == FORMAT)
    version = doc.get("version")
    _need(is_int(version) and version in (1, 2, 3))
    _need(set(doc) == {1: KEYS_V1, 2: KEYS_V2, 3: KEYS}[version])
    _need(isinstance(doc["digest"], str) and doc["digest"] == _digest(doc))
    for key in ("teams", "held_tokens", "deployments", "releases", "advisories", "exposures",
                "plans", "idem"):
        _need(isinstance(doc[key], list))
    if version == 1:
        doc = _from_stage1(doc)
    if doc["version"] == 2:
        _need(isinstance(doc["exposures"], list))
        doc = _from_stage2(doc)
    _restore(state, doc)


def _log(value, shape):
    """A history list checked entry by entry: [day, ...] with `shape` checking the rest."""
    _need(isinstance(value, list))
    last = -1
    out = []
    for entry in value:
        _need(isinstance(entry, list) and len(entry) == 2)
        day = _day(entry[0])
        _need(day >= last)
        last = day
        out.append((day, shape(entry[1])))
    return out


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
                    "packages", "criticality_log", "windows_log", "scan_log"))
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
    floor = _day(doc["floor"])
    _need(floor <= day)
    for item in doc["releases"]:
        _obj(item, ("ecosystem", "package", "version", "day", "yanked_day", "requires"))
        _need(item["ecosystem"] in ECOSYSTEMS and is_package_name(item["package"]))
        pk = (item["ecosystem"], item["package"])
        _need(_version(pk[0], item["version"]) not in state.releases.get(pk, ()))
        _need(isinstance(item["requires"], list) and len(item["requires"]) <= 10)
        names = set()
        for req in item["requires"]:
            _obj(req, ("package", "range"))
            _need(is_package_name(req["package"]) and req["package"] != pk[1]
                  and req["package"] not in names)
            names.add(req["package"])
            _obj(req["range"], ("introduced", "fixed"))
            low = None if req["range"]["introduced"] is None else _version(pk[0], req["range"]["introduced"])
            high = None if req["range"]["fixed"] is None else _version(pk[0], req["range"]["fixed"])
            _need(low is None or high is None or low < high)
        state.apply({"op": "release", "ecosystem": pk[0], "package": pk[1],
                     "version": item["version"], "day": _day(item["day"]),
                     "requires": item["requires"]})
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
        dep.packages = _packages_in(state, item["packages"])
        dep.last_scan_day = _day(item["last_scan_day"], nullable=True)
        for pk, (key, _) in dep.packages.items():
            state.running.setdefault(pk, {}).setdefault(key, set()).add(dep.deployment_id)
        dep.via = requirements.via_map(state, dep.packages)
        dep.crit_log = _log(item["criticality_log"], lambda v: v if is_int(v) and 1 <= v <= 5 else _need(False))
        dep.windows_log = _log(item["windows_log"], _windows_entry)
        dep.scan_log = [(d, _packages_in(state, p)) for d, p in
                        _log(item["scan_log"], lambda v: v if isinstance(v, list) else _need(False))]
        _need(dep.crit_log and dep.windows_log and dep.crit_log[-1][1] == spec["criticality"]
              and dep.windows_log[-1][1] == spec["windows"])
        last = dep.scan_log[-1] if dep.scan_log else None
        _need((last is None and dep.last_scan_day is None)
              or (last is not None and last[0] == dep.last_scan_day
                  and last[1] == dep.packages))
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
    state.floor = floor


def _windows_entry(value):
    _need(isinstance(value, list) and value and len(set(value)) == len(value)
          and all(is_int(w) and 0 <= w <= 6 for w in value))
    return list(value)


def _packages_in(state, entries) -> dict:
    packages = {}
    for entry in entries:
        _need(isinstance(entry, list) and len(entry) == 3 and entry[0] in ECOSYSTEMS
              and is_package_name(entry[1]))
        pk = (entry[0], entry[1])
        key = _version(pk[0], entry[2])
        _need(pk not in packages and state.release_of(pk, key) is not None)
        packages[pk] = (key, entry[2])
    return packages


def _restore_exposures(state, items):
    expected = set()
    for dep in state.deployments.values():
        for pk, (key, _) in dep.packages.items():
            for adv in state.advisories_by_package.get(pk, ()):
                if adv.contains(key):
                    expected.add((dep.deployment_id, adv.advisory_id))
    open_ids = set()
    for item in items:
        _obj(item, ("deployment_id", "advisory_id", "opened_day", "closed_day", "fix_by",
                    "states"))
        _need(item["deployment_id"] in state.deployments and item["advisory_id"] in state.advisories)
        dep = state.deployments[item["deployment_id"]]
        adv = state.advisories[item["advisory_id"]]
        opened = _day(item["opened_day"])
        closed = _day(item["closed_day"], nullable=True)
        _need(item["fix_by"] == opened + fix_by_offset(adv.severity))
        _need(closed is None or closed >= opened)
        states = []
        _need(isinstance(item["states"], list) and item["states"])
        for entry in item["states"]:
            _need(isinstance(entry, list) and len(entry) == 3 and isinstance(entry[1], str)
                  and isinstance(entry[2], list) and all(isinstance(n, str) for n in entry[2]))
            states.append((_day(entry[0]), entry[1], list(entry[2])))
        _need(states[0][0] == opened)
        _need(all(a[0] <= b[0] for a, b in zip(states, states[1:])))
        if closed is None:
            pair = (dep.deployment_id, adv.advisory_id)
            _need(pair in expected and pair not in open_ids)
            open_ids.add(pair)
            _need(states[-1][1] == dep.packages[adv.pk][1]
                  and states[-1][2] == dep.via.get(adv.pk))
            ex = state.index.open(dep, adv, states[-1][1], opened, states[-1][2])
        else:
            ex = state.index.restore_closed(dep, adv, states[-1][1], opened, closed, states[-1][2])
        ex.states = states
    _need(open_ids == expected)
