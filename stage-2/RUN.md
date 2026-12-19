# Exposure service — stage 2

Plain Python 3.12, standard library only (nothing is installed at build or run time).

## Build and start (Docker)

```sh
docker build -t exposure-s2 stage-2
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s2
```

`GET /health` answers `200` as soon as the process is up (well under a second). State is kept in
`/data` inside the container (`DATA_DIR`); it survives `docker restart` and a `kill -9` of the
process. Mount a volume on `/data` to keep it across container re-creation.

## Start without Docker (host run)

From the repository root:

```sh
cd stage-2 && PORT=8080 DATA_DIR=/tmp/exposure-data python3 -m app.main
```

`PORT` is the listening port (default 8080) and `DATA_DIR` the state directory (default `/data`,
created when missing). Delete the directory to start from nothing.

## Data saved by an earlier stage

**Taking in data saved by stage 1.** `GET /_test/export` of the final stage-1 service gives a
JSON document; `POST /_test/import` of that document on this service restores it (`204`):
every package becomes a `plain` package, the quarter continues from the exported day, and every
response completed before the export (key, request fingerprint, status, body) is kept, so a
retry with the same key and body returns it exactly as stage 1 sent it (without `ecosystem`
fields). The stage-1 digest is checked first; a document with any change, a missing or extra
key, or one this service did not produce is `422 validation_failed` and nothing changes. The
service's own export (format version 2, adds ecosystems, yanks and freezes) imports the same way.
There is no other way in: the journal of a stage-1 data directory is not read.

## Layout (`stage-1/app/`)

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
| `validation.py` | field, name, id, ecosystem, version and range checks |
| `versions.py` | the four ecosystems (plain, wren, heron, crane): grammar of each version text and a comparable key (equal key = the same version) |
| `ui/` | the dashboard page and assets (written by the UI owner) |
| `state.py`, `models.py` | in-memory state, the events that change it, records |
| `exposure_index.py` | open exposures indexed by deployment and advisory, with per-fix-by buckets so the summary needs no rescan |
| `planner.py` | the daily plan (isolated: `plan_upgrades(state, day, slots)`), built on per-package bit masks of which advisories each released version is inside |
| `store.py` | the durable journal (append, fdatasync, atomic replace, torn-tail repair) |
| `app.py` | the lock, state and journal together; replay at startup |
| `snapshot.py` | export document (format 2), import of format 2 and of stage-1 documents (format tag, digest, references, consistency) |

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

## Planner

Candidates are (deployment, package) pairs on deployments whose windows include the day and that
are not frozen on it, where some released, not yanked, newer version closes an open exposure.
Each pair has a best version by net gain (closed weight minus the weight it would newly open on
that day). Slots are spent greedily on groups: a plain pair alone (one slot), or one
(package, version) of wren/heron/crane with every pair that profits from it (one slot for all).
The group worth most is taken first. When slots remain at the end every unserved pair is
served, so a plan is short only when nothing can close an exposure. Per package, one sweep over
the range boundaries gives each released version a bit mask of the advisories it is inside and
the sum of their base weights, so a cold plan at the full data volume (one package with 3000
releases and 600 advisories of 10 ranges) takes under 0.1 s.
