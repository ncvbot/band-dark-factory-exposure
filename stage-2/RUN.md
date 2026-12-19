# Exposure service — stage 1

Plain Python 3.12, standard library only (nothing is installed at build or run time).

## Build and start (Docker)

```sh
docker build -t exposure-s1 stage-1
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s1
```

`GET /health` answers `200` as soon as the process is up (well under a second). State is kept in
`/data` inside the container (`DATA_DIR`); it survives `docker restart` and a `kill -9` of the
process. Mount a volume on `/data` to keep it across container re-creation.

## Start without Docker (host run)

From the repository root:

```sh
cd stage-1 && PORT=8080 DATA_DIR=/tmp/exposure-data python3 -m app.main
```

`PORT` is the listening port (default 8080) and `DATA_DIR` the state directory (default `/data`,
created when missing). Delete the directory to start from nothing.

## Data saved by an earlier stage

None: this is stage 1. The only ways state enters the service are `POST /_test/reset` and
`POST /_test/import` (a document made by `GET /_test/export` of this service); both are
journaled before they answer.

## Layout (`stage-1/app/`)

| File | Concern |
|---|---|
| `main.py` | entry point: reads `PORT`, `DATA_DIR`, replays the journal, serves |
| `server.py` | HTTP plumbing: body reading, bearer authentication, role check, routing, error envelope |
| `router.py` | route table, request record, query and fingerprint helpers |
| `mutation.py` | the pipeline of every state-changing call: repeated key, `stale_time`, state, journal |
| `routes_admin.py` | `/health`, `/_test/reset`, `/_test/export`, `/_test/import` |
| `routes_feed.py` | releases, advisories, exploited flag, `GET /advisories/{id}` |
| `routes_fleet.py` | scans, deployments, changes, exposures, summary, tokens |
| `routes_plans.py` | `POST /plans` |
| `validation.py`, `versions.py` | field, name, id, version and range checks |
| `state.py`, `models.py` | in-memory state, the events that change it, records |
| `exposure_index.py` | open exposures indexed by deployment and advisory, with per-fix-by buckets so the summary needs no rescan |
| `planner.py` | the daily plan (isolated: `plan_upgrades(state, day, slots)`), built on per-package bit masks of which advisories each released version is inside |
| `store.py` | the durable journal (append, fdatasync, atomic replace, torn-tail repair) |
| `app.py` | the lock, state and journal together; replay at startup |
| `snapshot.py` | export document, import validation (format tag, digest, references, consistency) |

## Durability

Every change is one JSON line in `DATA_DIR/journal.log`, containing the state event and the
idempotency answer. The line is written under the lock and applied to memory; before any answer is sent
(reads included) the server `fdatasync`s the journal. Requests that wait together share one
flush, so 50 concurrent writes cost a few flushes, not 50. At start the journal is replayed; a final line cut short by a kill is dropped (its
answer was never sent). Reset and import replace the journal atomically (write temp file, fsync,
rename). One lock serialises all requests.

## Planner

Candidates are (deployment, package) pairs on deployments whose windows include the day, where
some released newer version closes an open exposure. Each pair takes the version with the largest
net gain (closed weight minus the weight it would newly open on that day; oldest on a tie), and
pairs are taken by gain until `slots` are used, so a plan is short only when no pair can close
anything. Per package, one sweep over the range boundaries gives each released version a bit mask
of the advisories it is inside and the sum of their base weights; a pair's best version is found
by visiting versions in order of that sum, so a cold plan at the full data volume (one package
with hundreds of releases and 600 advisories of 10 ranges) takes tens of milliseconds.
