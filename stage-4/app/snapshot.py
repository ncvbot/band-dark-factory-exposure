"""Taking in the documents of the earlier services (stage-1 format 1, stage-2 format 2, stage-3
format 4, and this service's format 3 of stage 3) and the log export of this service.

An old document is a snapshot: the digest is checked as that format made it, it is brought to the
stage-3 shape, and the state is built from it as a *baseline*: what each deployment runs, the open
exposures with the days they opened, the advisories as they stand, and the completed responses
(scan answers that the stage-3 service kept as references into its scan log are written out in
full, because the log is not kept). History before the document's day is not available, so
`floor` is that day and scans dated before it are refused. Import checks structure, references and
consistency; a document that fails any check raises ValueError and nothing is changed.

This service's own export is its log (see `logexport.py`), not a snapshot.
"""
import hashlib
import json

from . import requirements
from .models import event_key
from .validation import is_identifier, is_int, is_package_name
from .versions import ECOSYSTEMS, parse_version

FORMAT = "exposure-state"
VERSION = 4                 # the newest snapshot format taken in (the stage-3 service's)
KEYS_V1 = {"format", "version", "teams", "feed_token", "scanner_token", "ops_token", "held_tokens",
           "deployments", "releases", "advisories", "exposures", "plans", "day", "idem", "digest"}
KEYS_V2 = (KEYS_V1 - {"digest"}) | {"yanks", "freezes", "digest"}
KEYS_V3 = (KEYS_V2 - {"digest"}) | {"floor", "digest"}
KEYS = (KEYS_V3 - {"digest"}) | {"summaries", "package_table", "entry_table", "digest"}  # format 4


def _canonical(doc: dict) -> str:
    """The text the digest covers: the document without its digest, keys sorted, compact."""
    body = {k: v for k, v in doc.items() if k != "digest"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _digest(doc: dict) -> str:
    return hashlib.sha256(_canonical(doc).encode("utf-8")).hexdigest()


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


def _stage3_bodies(doc) -> dict:
    """Answers the stage-3 service kept as references into a deployment's scan log, written out
    in full: {(scope, key): body text}."""
    refs = {}
    for entry in doc["idem"]:
        if isinstance(entry, list) and len(entry) == 5 and isinstance(entry[4], str) \
                and entry[4].startswith("r|"):
            fields = entry[4].split("|")
            _need(len(fields) == 5)
            refs.setdefault(fields[1], []).append((int(fields[2]), entry, int(fields[3]), fields[4]))
    out = {}
    if not refs:
        return out
    table = [tuple(p) for p in doc["package_table"]]
    entries = doc["entry_table"]
    for dep in doc["deployments"]:
        wanted = refs.pop(dep["deployment_id"], None)
        if not wanted:
            continue
        wanted.sort(key=lambda w: w[0])
        packages = {}
        w = 0
        for i, (day, sets, dels) in enumerate(dep["scan_log"]):
            for n in dels:
                packages.pop(table[n], None)
            for n in sets:
                packages[table[entries[n][0]]] = entries[n][1]
            while w < len(wanted) and wanted[w][0] == i:
                _, entry, crit, windows = wanted[w]
                record = {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
                          "criticality": crit, "windows": [int(x) for x in windows.split(",")],
                          "packages": [{"ecosystem": e, "package": n, "version": packages[(e, n)]}
                                       for e, n in sorted(packages)],
                          "last_scan_day": day}
                out[(entry[0], entry[1])] = json.dumps({"deployment": record},
                                                       separators=(",", ":"))
                w += 1
    _need(not refs)
    return out


def _restore(state, doc) -> None:
    """Build the baseline state from a document in the stage-3 (format 4) shape."""
    bodies = _stage3_bodies(doc)
    teams = []
    for item in doc["teams"]:
        _obj(item, ("team_id", "token"))
        _need(is_identifier(item["team_id"]))
        teams.append({"team_id": item["team_id"], "token": _text(item["token"])})
    team_ids = {t["team_id"] for t in teams}
    _need(len(team_ids) == len(teams))
    deployments = []
    for item in doc["deployments"]:
        _need(isinstance(item, dict))
        _need(is_identifier(item.get("deployment_id")) and item.get("team_id") in team_ids)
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
        state._ev_release({"ecosystem": pk[0], "package": pk[1], "version": item["version"],
                           "day": _day(item["day"]), "requires": item["requires"]}, 0, False)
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
        state._ev_yank({"ecosystem": pk[0], "package": pk[1], "version": entry[2],
                        "day": yanked[(pk, key)]}, 0, False)
    for item in doc["advisories"]:
        _need(isinstance(item, dict))
        _need(is_identifier(item.get("advisory_id")) and item["advisory_id"] not in state.advisories)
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
        state._ev_advisory({"op": "advisory", "advisory_id": item["advisory_id"], "ecosystem": eco,
                            "package": item["package"], "ranges": item["ranges"],
                            "severity": item["severity"], "likelihood": item["likelihood"],
                            "day": _day(item["published_day"])}, 0, False)
        exploited = _day(item["exploited_day"], nullable=True)
        if exploited is not None:
            adv = state.advisories[item["advisory_id"]]
            adv.exploit_seq = 0
            state.index.set_exploited(adv, exploited)
    opened = {}
    for item in doc["exposures"]:
        _need(isinstance(item, list) and len(item) == 3 and isinstance(item[0], str)
              and isinstance(item[1], str))
        opened[(item[0], item[1])] = _day(item[2])
    table = [tuple(p) for p in doc["package_table"]]
    entries = doc["entry_table"]
    windows_of = {d["deployment_id"]: d["windows"] for d in deployments}
    for item, spec in zip(doc["deployments"], deployments):
        dep = state.deployments[spec["deployment_id"]]
        packages = {}
        for entry in item["packages"]:
            _need(isinstance(entry, list) and len(entry) == 3 and entry[0] in ECOSYSTEMS
                  and is_package_name(entry[1]) and isinstance(entry[2], str))
            pk = (entry[0], entry[1])
            key = _version(pk[0], entry[2])
            _need(pk not in packages and state.release_of(pk, key) is not None)
            packages[pk] = state.entry(pk, entry[2])
        last = _day(item["last_scan_day"], nullable=True)
        dep.imported = True
        history = {}
        log = item["scan_log"]
        _need(isinstance(log, list) and (last is None) == (not log))
        previous = 0
        for scan in log:
            _need(isinstance(scan, list) and len(scan) == 3 and isinstance(scan[1], list)
                  and isinstance(scan[2], list))
            scan_day = _day(scan[0])
            _need(previous <= scan_day <= day)
            previous = scan_day
            sets, dels = [], []
            seen = set()
            for n in scan[2]:
                _need(is_int(n) and 0 <= n < len(table))
                _need(table[n] in history and table[n] not in seen)
                seen.add(table[n])
                dels.append(table[n])
                del history[table[n]]
            for n in scan[1]:
                _need(is_int(n) and 0 <= n < len(entries))
                _need(isinstance(entries[n], list) and len(entries[n]) == 2
                      and is_int(entries[n][0]) and 0 <= entries[n][0] < len(table)
                      and isinstance(entries[n][1], str))
                pk = table[entries[n][0]]
                _need(pk not in seen)
                seen.add(pk)
                entry = state.entry(pk, entries[n][1])
                _need(entry[0] == _version(pk[0], entries[n][1])
                      and state.release_of(pk, entry[0]) is not None)
                history[pk] = entry
                sets.append(pk)
                sets.append(entry)
            dep.add_scan(scan_day, 0, tuple(sets), tuple(dels))
        _need(history == packages and (last is None or last == previous))
        for name, wanted in (("criticality_log", item["criticality"]),
                                        ("windows_log", windows_of[spec["deployment_id"]])):
            entries_log = item[name]
            _need(isinstance(entries_log, list) and entries_log)
            checked, before_day = [], 0
            for logged in entries_log:
                _need(isinstance(logged, list) and len(logged) == 2)
                logged_day = _day(logged[0])
                _need(before_day <= logged_day <= day)
                before_day = logged_day
                checked.append((logged_day, 0, logged[1]))
            _need(checked[-1][2] == wanted)
            if name == "criticality_log":
                _need(all(is_int(c[2]) and 1 <= c[2] <= 5 for c in checked))
                dep.crit_log = checked
            else:
                dep.windows_log = [(c[0], 0, list(c[2])) for c in checked]
        dep.packages = packages
        for pk, (key, _) in packages.items():
            state.running.setdefault(pk, {}).setdefault(key, set()).add(dep.deployment_id)
        dep.via = requirements.via_map(state, packages)
        dep.base_open = {adv_id: d for (dep_id, adv_id), d in opened.items()
                         if dep_id == dep.deployment_id}
    _need(isinstance(doc["freezes"], list))
    for entry in doc["freezes"]:
        _need(isinstance(entry, list) and len(entry) == 4 and entry[0] in state.deployments)
        first, last, given = _day(entry[1]), _day(entry[2]), _day(entry[3])
        _need(first >= given and last >= first)
        state._ev_freeze({"deployment_id": entry[0], "from": first, "until": last,
                          "day": given}, 0, False)
    expected = set()
    for dep in state.deployments.values():
        for pk, (key, _) in dep.packages.items():
            for adv in state.advisories_by_package.get(pk, ()):
                if adv.contains(key):
                    expected.add((dep.deployment_id, adv.advisory_id))
    _need(set(opened) == expected)
    for (dep_id, adv_id), start in opened.items():
        dep = state.deployments[dep_id]
        adv = state.advisories[adv_id]
        state.index.open(dep, adv, dep.packages[adv.pk][1], start, dep.via.get(adv.pk, ()))
    for dep in state.deployments.values():
        if len(dep.scans) > 1:
            state.refresh_deployment(dep)       # the runs that ended before the document's day
    for item in doc["plans"]:
        _obj(item, ("day", "slots", "upgrades"))
        _need(is_int(item["slots"]) and 0 <= item["slots"] <= 1000 and isinstance(item["upgrades"], list))
        for up in item["upgrades"]:
            _need(isinstance(up, list) and len(up) == 4 and up[0] in state.deployments
                  and up[1] in ECOSYSTEMS and is_package_name(up[2]) and _version(up[1], up[3]))
        _need(_day(item["day"]) not in state.plans)
        state._ev_plan({"day": item["day"], "slots": item["slots"],
                        "upgrades": item["upgrades"]}, 0, False)
    for entry in doc["idem"]:
        _need(isinstance(entry, list) and len(entry) == 5 and isinstance(entry[0], str)
              and isinstance(entry[1], str) and isinstance(entry[2], str)
              and is_int(entry[3]) and isinstance(entry[4], str))
        _need((entry[0], entry[1]) not in state.idem)
        state.idem[(entry[0], entry[1])] = [entry[2], entry[3],
                                            bodies.get((entry[0], entry[1]), entry[4])]
    state.day = day
    state.floor = floor
    state.base_day = day
