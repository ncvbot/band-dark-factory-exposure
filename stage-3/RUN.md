# Exposure service — stage 3

Plain Python 3.12, standard library only (nothing is installed at build or run time).

## Build and start (Docker)

```sh
docker build -t exposure-s3 stage-3
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s3
```

`GET /health` answers `200` as soon as the process is up (well under a second). State is kept in
`/data` inside the container (`DATA_DIR`); it survives `docker restart` and a `kill -9` of the
process. Mount a volume on `/data` to keep it across container re-creation.

## Start without Docker (host run)

From the repository root:

```sh
cd stage-3 && PORT=8080 DATA_DIR=/tmp/exposure-data python3 -m app.main
```

`PORT` is the listening port (default 8080) and `DATA_DIR` the state directory (default `/data`,
created when missing). Delete the directory to start from nothing.

## Data saved by an earlier stage

`GET /_test/export` of the final stage-1 or stage-2 service gives a JSON document;
`POST /_test/import` of that document on this service restores it (`204`). There is no other
way in: the journal of an older data directory is not read.

- **From stage 1:** every package becomes a `plain` package; no yanks, no freezes.
- **From stage 2:** ecosystems, yanks and freezes are kept.
- In both cases releases require nothing, the quarter continues from the exported day, and every
  response completed before the export (key, request fingerprint, status, body) is kept, so a retry
  with the same key and body returns it exactly as the old service sent it (stage-1 shaped
  answers carry no `ecosystem`, stage-2 shaped answers no `requires`).
- The history before the document's day is not in it: `as_of` must be at least that day (earlier is
  `422`). Exposures open at import keep their `opened_day` and `fix_by`; their `via` is computed
  from what the deployments run.
- The digest of the old format is checked first. A document with a change, a missing or extra key,
  or one this service did not produce is `422 validation_failed` and nothing changes.

This service's own export (format version 3) also carries the history (changes, scans, exposures
with the versions and `via` they had, releases with `requires`) and imports the same way.

## Layout (`stage-3/app/`)

| File | Concern |
|---|---|
| `main.py` | entry point: reads `PORT`, `DATA_DIR`, replays the journal, serves |
| `server.py` | HTTP plumbing: body reading, bearer authentication, role check, routing, error envelope |
| `router.py` | route table, request record, query and fingerprint helpers |
| `mutation.py` | the pipeline of every state-changing call: repeated key, `stale_time`, state, journal |
| `routes_admin.py` | `/health`, `/_test/reset`, `/_test/export`, `/_test/import` |
| `routes_feed.py` | releases, yanks, advisories, exploited flag, `GET /advisories/{id}` |
| `routes_fleet.py` | scans, deployments, changes, freezes, exposures (`ecosystem` filter), summary, tokens |
| `routes_ui.py` | `GET /dashboard` and its assets: static files of `app/ui/` (no token, nothing from another host) |
| `routes_plans.py` | `POST /plans` |
| `requirements.py` | what the packages a deployment runs require of each other: the graph, top-level packages, `via`, unmet requirements |
| `validation.py` | field, name, id, ecosystem, version and range checks |
| `versions.py` | the four ecosystems (plain, wren, heron, crane): grammar of each version text and a comparable key (equal key = the same version) |
| `ui/` | the dashboard page and assets (written by the UI owner) |
| `state.py`, `models.py` | in-memory state, the events that change it, records |
| `exposure_index.py` | open exposures indexed by deployment and advisory, with per-fix-by buckets so the summary needs no rescan, and the snapshots of those buckets that past summaries are read from |
| `history.py` | reading the past: the exposures open at the end of a day, worked out from the scan logs |
| `planner.py` | the daily plan (isolated: `plan_upgrades(state, day, slots)`): selection of bundles under the slots |
| `bundles.py` | consistent sets of upgrades of one deployment (rule 3, third sentence) and their search |
| `package_data.py` | per-package tables: bit masks of which advisories each released version is inside, weight sums, version buckets |
| `closure.py` | the dependency-closure module of the test owner (a pure helper; the planner has its own search in `bundles.py`) |
| `store.py` | the durable journal (append, fdatasync, atomic replace, torn-tail repair) |
| `app.py` | the lock, state and journal together; replay at startup |
| `snapshot.py` | export document (format 4), import of formats 1, 2, 3 and 4 (format tag, digest, references, consistency) |

## Durability

Every change is one JSON line in `DATA_DIR/journal.log`, containing the state event and the
idempotency answer. The line is written under the lock and applied to memory; before any answer is sent
(reads included) the server `fdatasync`s the journal. Requests that wait together share one
flush, so 50 concurrent writes cost a few flushes, not 50. At start the journal is replayed; a final line cut short by a kill is dropped (its
answer was never sent). Reset and import replace the journal atomically (write temp file, fsync,
rename). One lock serialises all requests.

## Ecosystems and versions

A package is `(ecosystem, name)`. Every version text is parsed once into a comparable key per
ecosystem (crane keys are padded so a missing run equals an empty one); releases of a package are
kept sorted by key, and records keep the text as the request wrote it. A release, scan entry,
range bound or yank by an equivalent spelling (same key) is the same version.

## Requirements, `via` and the past

A release's `requires` is kept with the release. For each deployment the service keeps the graph
of the *listed* requirements between the packages it runs; `via` of a package is the set of
top-level packages that reach it (cycles are fine). It is recomputed whenever a scan changes what
the deployment runs.

**History costs what changed, not what was scanned.** A scan is stored (in the journal, in memory
and in the export) as the packages whose version text changed or went away; a scan that changes
nothing costs a few bytes. Each deployment keeps its scan log, a full copy every 16 scans, and a
timeline per package (the scans that changed it). Closed exposures are not kept at all:
- the exposures open at the end of a past day are worked out from the scan log (the packages run
  then, the advisories published by then that contain them, and each one's opened day from the
  package's timeline; an imported deployment's exposures keep the opened days of the document);
- the summary of a past day comes from a snapshot of the per-fix-by counts taken whenever the
  highest accepted day moves (the fleet as it ended the days before the move);
- a scan's answer is kept as a reference to the log (not the list), so a repeat of an old scan
  returns what it returned then, with the criticality and windows of that time.

Memory and the journal are therefore O(changed packages), restart replays the journal without
holding it in memory, and the export (format 4) names each distinct package version once.
Measured with 300 deployments x 30 packages: 54,000 daily scans of 3 changed packages: export
0.36 s (12 MB), import 0.7 s, restart 0.5 s, 270 MB; 54,000 scans that change all 30 packages:
export 0.3 s server side (18 MB), import 1.4 s, restart 1.0 s, 720 MB.

## Planner

Candidates are *bundles*: for a deployment that has a window on the day and is not frozen, a set of
upgrades (released, not yanked, newer) anchored on a package with an open exposure moved to a
version that closes it, plus whatever rule 3's third sentence needs (a required package moved into
range, a package that requires the anchor moved to a release that accepts it). The search is
breadth-first, so the fewest upgrades win; versions of a package are grouped into classes that
behave the same for every requirement on it, and one per class is tried. A bundle's gain is the
weight it removes minus the weight of exposures it would open, on the plan's day.

Bundles needing the same new slots (a plain upgrade has its own; wren/heron/crane share one per
package and version) form a unit; the unit worth most per slot is taken first, the served
deployments' remaining bundles are marked stale and searched again only when about to be taken. When
slots remain, rule 4 forces the best of what is left, losers included, while anything fits. A plan
is also made a second way (sharing a slot only where it costs no deployment its best gain) when the
first was quick, and the better one is kept. Searching is bounded (4000 states and 0.1 s per plan;
after that only upgrades that need nothing else are looked for), so a plan stays well under a
second even for hundreds of deployments with deep dependency chains.
