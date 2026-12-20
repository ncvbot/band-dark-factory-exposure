"""Export and import of the whole service state (spec section 13 and the "Upgrades" sections).

The document is the service's own: a format tag, every kind of record, and a digest over all of
it. Import also takes the documents of the stage-1 service (format version 1, every package
plain), of the stage-2 service (format version 2, releases require nothing) and of this service's
earlier format (version 3, whole scan lists): the digest is checked as that format made it, then
the document is brought to the current shape and restored like any other. An imported document ends a day, `floor`: the past before it cannot be read with
`as_of`. Import checks structure, references and consistency; a document that fails any check
raises ValueError and nothing is changed.
"""
import hashlib
import json

from . import requirements
from .models import CHECKPOINT
from .validation import is_identifier, is_int, is_package_name
from .versions import ECOSYSTEMS, parse_version

FORMAT = "exposure-state"
VERSION = 4
KEYS_V1 = {"format", "version", "teams", "feed_token", "scanner_token", "ops_token", "held_tokens",
           "deployments", "releases", "advisories", "exposures", "plans", "day", "idem", "digest"}
KEYS_V2 = (KEYS_V1 - {"digest"}) | {"yanks", "freezes", "digest"}
KEYS_V3 = (KEYS_V2 - {"digest"}) | {"floor", "digest"}
KEYS = (KEYS_V3 - {"digest"}) | {"summaries", "package_table", "entry_table", "digest"}


def _canonical(doc: dict) -> str:
    """The text the digest covers: the document without its digest, keys sorted, compact."""
    body = {k: v for k, v in doc.items() if k != "digest"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _digest(doc: dict) -> str:
    return hashlib.sha256(_canonical(doc).encode("utf-8")).hexdigest()


def _packages(packages) -> list:
    return [[eco, name, packages[(eco, name)][1]] for eco, name in sorted(packages)]


def _scan_log(dep, number, entries, entry_no) -> list:
    """What each scan changed: [day, [entry, ...], [package, ...]] where an entry is a number in
    the document's entry table (a package at a version text) and a package one in its package
    table."""
    out = []
    for day, sets, dels in dep.scan_log:
        flat = []
        for i in range(0, len(sets), 2):
            key = (sets[i], sets[i + 1][1])
            n = entry_no.get(key)
            if n is None:
                n = entry_no[key] = len(entries)
                entries.append([number[sets[i]], sets[i + 1][1]])
            flat.append(n)
        out.append([day, flat, [number[pk] for pk in dels]])
    return out


def build(state) -> str:
    """The export document as JSON text (digest included)."""
    table = sorted(state.releases)
    number = {pk: i for i, pk in enumerate(table)}
    entries, entry_no = [], {}
    deployments = [
        {"deployment_id": d.deployment_id, "team_id": d.team_id, "criticality": d.criticality,
         "windows": list(d.windows), "last_scan_day": d.last_scan_day,
         "packages": _packages(d.packages),
         "criticality_log": [list(e) for e in d.crit_log],
         "windows_log": [[day, list(w)] for day, w in d.windows_log],
         "scan_log": _scan_log(d, number, entries, entry_no), "imported": d.imported,
         "base_opened": sorted(d.base_opened.items())}
        for d in (state.deployments[i] for i in state.deployment_ids)]
    doc = {
        "format": FORMAT, "version": VERSION,
        "teams": [{"team_id": t, "token": state.team_tokens[t]} for t in sorted(state.team_tokens)],
        "feed_token": state.role_tokens["feed"], "scanner_token": state.role_tokens["scanner"],
        "ops_token": state.role_tokens["ops"],
        "held_tokens": sorted(state.held_tokens),
        "deployments": deployments,
        "releases": [{"ecosystem": pk[0], "package": pk[1], "version": rel.text, "day": rel.day,
                      "yanked_day": rel.yanked_day, "requires": rel.requires_json()}
                     for pk in sorted(state.releases)
                     for rel in (state.releases[pk][key] for key in state.release_order[pk])],
        "yanks": [[pk[0], pk[1], rel.text] for pk, rel in state.yanks],
        "freezes": [list(f) for f in state.freeze_log],
        "advisories": [a.to_json() for a in state.advisories.values()],
        "exposures": [[dep_id, adv_id, ex.opened_day]
                      for dep_id in sorted(state.index.by_deployment)
                      for adv_id, ex in sorted(state.index.by_deployment[dep_id].items())],
        "plans": [{"day": p["day"], "slots": p["slots"],
                   "upgrades": [[u["deployment_id"], u["ecosystem"], u["package"], u["version"]]
                                for u in p["upgrades"]]}
                  for _, p in sorted(state.plans.items())],
        "day": state.day,
        "floor": state.floor,
        "package_table": [list(pk) for pk in table],
        "entry_table": entries,
        "summaries": [[day, [[k, v[0], v[1], v[2]] for k, v in sorted(buckets.items())]]
                      for day, buckets in state.index.snapshots],
        "idem": [[scope, key, e[0], e[1], e[2]] for (scope, key), e in state.idem.items()],
    }
    text = _canonical(doc)
    return text[:-1] + ',"digest":"' + hashlib.sha256(text.encode("utf-8")).hexdigest() + '"}'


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


def _delta(before: dict, after: dict):
    """The scan-log entry parts that turn the package map `before` into `after`."""
    sets = [[eco, name, text] for (eco, name), text in sorted(after.items())
            if before.get((eco, name)) != text]
    dels = [[eco, name] for (eco, name) in sorted(before) if (eco, name) not in after]
    return sets, dels


def _from_stage2(doc: dict) -> dict:
    """A verified stage-2 document in the version-3 shape: releases require nothing and the
    past before the document's day is not kept."""
    out = dict(doc)
    out["version"] = 3
    out["floor"] = doc["day"]
    out["releases"] = [dict(r, requires=[]) for r in doc["releases"]]
    opened = {}
    for e in doc["exposures"]:
        opened.setdefault(e["deployment_id"], []).append([e["advisory_id"], e["opened_day"]])
    out["deployments"] = [
        dict(d, criticality_log=[[0, d["criticality"]]], windows_log=[[0, d["windows"]]],
             scan_log=[] if d["last_scan_day"] is None else [[d["last_scan_day"], d["packages"]]],
             imported=True, base_opened=sorted(opened.get(d["deployment_id"], [])))
        for d in doc["deployments"]]
    out["exposures"] = [[e["deployment_id"], e["advisory_id"], e["opened_day"], None, e["fix_by"],
                         []] for e in doc["exposures"]]
    return out


def _from_v3(doc: dict) -> dict:
    """A verified version-3 document (whole scan lists, every exposure ever) in the current
    shape: scans as changes, only the open exposures, no snapshots of the past fleets (the
    past is then worked out when read)."""
    out = dict(doc)
    out["version"] = VERSION
    out["summaries"] = []
    table = sorted({(r["ecosystem"], r["package"]) for r in doc["releases"]})
    number = {pk: i for i, pk in enumerate(table)}
    out["package_table"] = [list(pk) for pk in table]
    entries, entry_no = [], {}
    deployments = []
    open_ids = {}
    for e in doc["exposures"]:
        _need(isinstance(e, list) and len(e) == 6)
        if e[3] is None:
            open_ids.setdefault(e[0], {})[e[1]] = e[2]
    for d in doc["deployments"]:
        _need(isinstance(d["scan_log"], list))
        before = {}
        log = []
        for entry in d["scan_log"]:
            _need(isinstance(entry, list) and len(entry) == 2 and isinstance(entry[1], list))
            after = {(p[0], p[1]): p[2] for p in entry[1]}
            sets, dels = _delta(before, after)
            _need(all((p[0], p[1]) in number for p in sets + dels))
            flat = []
            for p in sets:
                n = entry_no.get((p[0], p[1], p[2]))
                if n is None:
                    n = entry_no[(p[0], p[1], p[2])] = len(entries)
                    entries.append([number[(p[0], p[1])], p[2]])
                flat.append(n)
            log.append([entry[0], flat, [number[(p[0], p[1])] for p in dels]])
            before = after
        deployments.append(dict(d, scan_log=log, imported=doc["floor"] > 0,
                                base_opened=[list(x) for x in sorted(open_ids.get(d["deployment_id"], {}).items())]))
    out["deployments"] = deployments
    out["entry_table"] = entries
    out["exposures"] = [[e[0], e[1], e[2]] for e in doc["exposures"] if e[3] is None]
    return out


def restore(state, doc) -> None:
    """Make `state` hold the document. Raises ValueError for anything it did not produce."""
    _need(isinstance(doc, dict) and doc.get("format") == FORMAT)
    version = doc.get("version")
    _need(is_int(version) and version in (1, 2, 3, 4))
    _need(set(doc) == {1: KEYS_V1, 2: KEYS_V2, 3: KEYS_V3, 4: KEYS}[version])
    _need(isinstance(doc["digest"], str) and doc["digest"] == _digest(doc))
    for key in ("teams", "held_tokens", "deployments", "releases", "advisories", "exposures",
                "plans", "idem"):
        _need(isinstance(doc[key], list))
    if version == 1:
        doc = _from_stage1(doc)
    if doc["version"] == 2:
        doc = _from_stage2(doc)
    if doc["version"] == 3:
        doc = _from_v3(doc)
    _need(doc["version"] == VERSION)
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
                    "packages", "criticality_log", "windows_log", "scan_log", "imported",
                    "base_opened"))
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
        state.apply_quietly({"op": "release", "ecosystem": pk[0], "package": pk[1],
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
        state.apply_quietly({"op": "yank", "ecosystem": pk[0], "package": pk[1], "version": entry[2],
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
        state.apply_quietly({"op": "advisory", "advisory_id": item["advisory_id"], "ecosystem": eco,
                     "package": item["package"], "ranges": item["ranges"],
                     "severity": item["severity"], "likelihood": item["likelihood"],
                     "day": _day(item["published_day"])})
        exploited = _day(item["exploited_day"], nullable=True)
        if exploited is not None:
            state.index.set_exploited(state.advisories[item["advisory_id"]], exploited)
    table = []
    _need(isinstance(doc["package_table"], list))
    for entry in doc["package_table"]:
        _need(isinstance(entry, list) and len(entry) == 2 and entry[0] in ECOSYSTEMS
              and is_package_name(entry[1]))
        table.append((entry[0], entry[1]))
    _need(len(set(table)) == len(table))
    entries = []
    _need(isinstance(doc["entry_table"], list))
    for entry in doc["entry_table"]:
        _need(isinstance(entry, list) and len(entry) == 2 and is_int(entry[0])
              and 0 <= entry[0] < len(table) and isinstance(entry[1], str))
        pk = table[entry[0]]
        _need(state.release_of(pk, _version(pk[0], entry[1])) is not None)
        entries.append((pk, state.entry(pk, entry[1])))
    for item, spec in zip(doc["deployments"], deployments):
        _restore_deployment(state, state.deployments[spec["deployment_id"]], item, spec, table, entries)
    _need(isinstance(doc["freezes"], list))
    for entry in doc["freezes"]:
        _need(isinstance(entry, list) and len(entry) == 4 and entry[0] in state.deployments)
        first, last, given = _day(entry[1]), _day(entry[2]), _day(entry[3])
        _need(first >= given and last >= first)
        state.apply_quietly({"op": "freeze", "deployment_id": entry[0], "from": first, "until": last,
                     "day": given})
    _restore_exposures(state, doc["exposures"])
    _restore_summaries(state, doc["summaries"], floor, day)
    for item in doc["plans"]:
        _obj(item, ("day", "slots", "upgrades"))
        _need(is_int(item["slots"]) and 0 <= item["slots"] <= 1000 and isinstance(item["upgrades"], list))
        for up in item["upgrades"]:
            _need(isinstance(up, list) and len(up) == 4 and up[0] in state.deployments
                  and up[1] in ECOSYSTEMS and is_package_name(up[2]) and _version(up[1], up[3]))
        _need(_day(item["day"]) not in state.plans)
        state.apply_quietly({"op": "plan", "day": item["day"], "slots": item["slots"],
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
              and is_package_name(entry[1]) and isinstance(entry[2], str))
        pk = (entry[0], entry[1])
        key = _version(pk[0], entry[2])
        _need(pk not in packages and state.release_of(pk, key) is not None)
        packages[pk] = state.entry(pk, entry[2])
    return packages


def _restore_deployment(state, dep, item, spec, table, entries) -> None:
    dep.packages = _packages_in(state, item["packages"])
    dep.last_scan_day = _day(item["last_scan_day"], nullable=True)
    for pk, (key, _) in dep.packages.items():
        state.running.setdefault(pk, {}).setdefault(key, set()).add(dep.deployment_id)
    dep.via = requirements.via_map(state, dep.packages)
    dep.crit_log = _log(item["criticality_log"],
                        lambda v: v if is_int(v) and 1 <= v <= 5 else _need(False))
    dep.windows_log = _log(item["windows_log"], _windows_entry)
    _need(dep.crit_log and dep.windows_log and dep.crit_log[-1][1] == spec["criticality"]
          and dep.windows_log[-1][1] == spec["windows"])
    _need(isinstance(item["imported"], bool) and isinstance(item["base_opened"], list))
    dep.imported = item["imported"]
    for pair in item["base_opened"]:
        _need(isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str)
              and pair[0] in state.advisories)
        dep.base_opened[pair[0]] = _day(pair[1])
    # The scans, as what each changed; replaying them gives what the deployment ran after each.
    _need(isinstance(item["scan_log"], list))
    running = {}
    last_day = -1
    for entry in item["scan_log"]:
        _need(isinstance(entry, list) and len(entry) == 3 and isinstance(entry[1], list)
              and isinstance(entry[2], list))
        day = _day(entry[0])
        _need(day >= last_day)
        last_day = day
        sets = []
        for n in entry[1]:
            _need(is_int(n) and 0 <= n < len(entries))
            sets.append(entries[n][0])
            sets.append(entries[n][1])
        dels = []
        for n in entry[2]:
            _need(is_int(n) and 0 <= n < len(table) and table[n] in running)
            dels.append(table[n])
        for pk in dels:
            del running[pk]
        for i in range(0, len(sets), 2):
            running[sets[i]] = sets[i + 1]
        index = len(dep.scan_log)
        dep.log_scan(day, tuple(sets), tuple(dels),
                     dict(running) if index % CHECKPOINT == 0 else None)
    last = dep.scan_log[-1][0] if dep.scan_log else None
    _need(running == dep.packages and last == dep.last_scan_day)


def _triple(entry):
    _need(isinstance(entry, list) and len(entry) == 3 and entry[0] in ECOSYSTEMS
          and is_package_name(entry[1]) and isinstance(entry[2], str))
    return entry


def _restore_exposures(state, items):
    expected = set()
    for dep in state.deployments.values():
        for pk, (key, _) in dep.packages.items():
            for adv in state.advisories_by_package.get(pk, ()):
                if adv.contains(key):
                    expected.add((dep.deployment_id, adv.advisory_id))
    seen = set()
    for item in items:
        _need(isinstance(item, list) and len(item) == 3)
        dep_id, adv_id, opened = item
        _need(isinstance(dep_id, str) and isinstance(adv_id, str)
              and dep_id in state.deployments and adv_id in state.advisories)
        pair = (dep_id, adv_id)
        _need(pair in expected and pair not in seen)
        seen.add(pair)
        dep = state.deployments[dep_id]
        adv = state.advisories[adv_id]
        state.index.open(dep, adv, dep.packages[adv.pk][1], _day(opened), dep.via.get(adv.pk))
    _need(seen == expected)


def _restore_summaries(state, items, floor, day):
    """The fleet as it ended each stretch of days, for reading the past."""
    _need(isinstance(items, list))
    last = -1
    for item in items:
        _need(isinstance(item, list) and len(item) == 2 and isinstance(item[1], list))
        first = _day(item[0])
        _need(first > last and floor <= first < day)
        last = first
        buckets = {}
        for entry in item[1]:
            _need(isinstance(entry, list) and len(entry) == 4 and all(is_int(x) for x in entry))
            buckets[entry[0]] = (entry[1], entry[2], entry[3])
        state.index.snapshots.append((first, buckets))
        state.index.snapshot_days.append(first)
