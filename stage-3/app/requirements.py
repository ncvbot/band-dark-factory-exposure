"""What a deployment's packages require of each other (stage-3 spec, "Requirements" and
"Top-level packages").

A package *requires* another on a deployment when the release of the version the deployment runs
lists it. The requirement *holds* when the deployment runs the required package at a version
inside the requirement's range. `via` follows the listed requirements between packages the
deployment runs, whether or not they hold.
"""


def release_of_running(state, pk, key):
    return state.releases[pk][key]


def graph(state, packages):
    """(edges, required): edges[pk] lists the run packages pk requires; required is the set of
    run packages that some other run package requires."""
    edges = {}
    required = set()
    for pk, (key, _) in packages.items():
        out = []
        for name, _rng in state.releases[pk][key].requires:
            target = (pk[0], name)
            if target in packages:
                out.append(target)
                required.add(target)
        if out:
            edges[pk] = out
    return edges, required


def via_map(state, packages) -> dict:
    """package -> names of the top-level packages from which it can be reached (itself included
    when it is top-level), in package order."""
    edges, required = graph(state, packages)
    names = {pk: [] for pk in packages}
    for top in packages:
        if top in required:
            continue
        seen = {top}
        stack = [top]
        while stack:
            node = stack.pop()
            names[node].append(top[1])
            for target in edges.get(node, ()):
                if target not in seen:
                    seen.add(target)
                    stack.append(target)
    for pk in names:
        names[pk].sort()
    return names


def violations(state, packages) -> list:
    """Requirements that do not hold on `packages` (pk -> (key, text)): (package, required name)."""
    bad = []
    for pk, (key, _) in packages.items():
        for name, rng in state.releases[pk][key].requires:
            target = packages.get((pk[0], name))
            if target is None or not rng.contains(target[0]):
                bad.append((pk, name))
    return bad
