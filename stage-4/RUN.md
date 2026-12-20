# Exposure service — stage 4

Plain Python 3.12, standard library only (nothing is installed at build or run time).

## Build and start (Docker)

```sh
docker build -t exposure-s4 stage-4
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s4
```

`GET /health` answers `200` as soon as the process is up. State is kept in `/data` inside the
container (`DATA_DIR`); it survives `docker restart` and a `kill -9` of the process. Mount a volume
on `/data` to keep it across container re-creation. Nothing needs the network at run time.

## Start without Docker (host run)

From the repository root:

```sh
cd stage-4 && PORT=8080 DATA_DIR=/tmp/exposure-data python3 -m app.main
```

`PORT` is the listening port (default 8080) and `DATA_DIR` the state directory (default `/data`,
created when missing). Delete the directory to start from nothing.

## Data saved by an earlier stage

`GET /_test/export` of the final stage-1, stage-2 or stage-3 service gives a JSON document;
`POST /_test/import` of that document on this service restores it (`204`). There is no other way
in: the journal of an older data directory is not read. The digest and the format tag of the old
document are checked first; a document with a change, a missing or extra key, or one no stage
produced is `422 validation_failed` and nothing changes.

| From | What is kept | What the stage did not have |
|---|---|---|
| stage 1 | deployments, releases (every package is a `plain` package), advisories, exposures with their `opened_day`/`fix_by`, plans, tokens, every completed response (key, fingerprint, status, body) | history before the document's day: `as_of` must be at least that day (`422`); releases require nothing |
| stage 2 | the same plus ecosystems, yanks, freezes | history before the document's day, requirements |
| stage 3 | the same plus requirements, and the whole history: every scan of every deployment, the criticality and window changes, so `as_of` works for any day from the document's own floor to its highest day and shows what the stage-3 service showed | amendments, withdrawals, acceptances |

After an import of any older document: advisories read `amended_day` and `withdrawn_day` null,
every exposure `accepted_until` null, there are no acceptances; a retried request with a key
completed before the export returns the old answer exactly as the old service wrote it (a stage-3
answer that was a reference into the scan log is written out in full on import). A scan dated
before the highest day the document records is `409 stale_time` (there is no 14-day window below
it), and `known` must be at least that day (the acceptance order of earlier requests is not
recorded; `known` at or above it reads the document's history plus what came later).

This service's own export is the whole log (format `exposure-log`, version 5): every accepted
request in order with its idempotency answer, and a SHA-256 digest over the records. Importing it
replays the log on an empty state, so every `as_of`/`known` view and every old answer comes back
byte for byte. An import that fails any check (digest, a record this service would not have
written, a replay that cannot be applied) changes nothing.

## Layout (`stage-4/app/`)

| File | Concern |
|---|---|
| `main.py` | entry point: reads `PORT`, `DATA_DIR`, replays the journal, starts the warm-up, serves |
| `server.py` | HTTP plumbing (one write per answer, `TCP_NODELAY`), body reading, bearer authentication, role check, routing, error envelope |
| `router.py` | route table, request record, query and fingerprint helpers |
| `mutation.py` | the pipeline of every state-changing call: repeated key, time rule (`stale_time`, late-scan window of 14 days for scans), state, journal |
| `routes_admin.py` | `/health`, `/_test/reset`, `/_test/export`, `/_test/import` |
| `routes_feed.py` | releases, yanks, advisories, amendments, withdrawals, exploited flag (with `since`), `GET /advisories/{id}` |
| `routes_fleet.py` | scans, deployments, changes, freezes, acceptances, exposures and summary (with `as_of` and `known`), tokens |
| `routes_plans.py` | `POST /plans` (hands the planner the plan day's open exposures minus the accepted ones) |
| `routes_ui.py`, `ui/` | `GET /dashboard` and its assets (no token, nothing from another host) |
| `state.py`, `models.py` | in-memory state, the events that change it, records |
| `moments.py` | exposures over time: the order of moments, reading a day's exposures and summary, working out a deployment's runs from its scans (`derive_intervals`) |
| `exposure_index.py` | open exposures by deployment and advisory, with per-fix-by buckets so the live summary needs no rescan |
| `requirements.py` | what the packages a deployment runs require of each other: graph, top-level packages, `via`, unmet requirements |
| `validation.py`, `versions.py`, `errors.py` | field, name, id and range checks; the four ecosystems' version grammars; error envelope |
| `planner.py`, `bundles.py`, `package_data.py`, `closure.py`, `closure_fill.py` | the daily plan (owned by the planner author; the service only passes it data) |
| `store.py` | the durable journal (append, fdatasync, atomic replace, torn-tail repair, streaming load) |
| `app.py` | the lock, state and journal together; replay at start; export and import of the log |
| `snapshot.py` | import of the documents of stages 1, 2, 3 (formats 1–4: tag, digest, references, consistency) as a baseline |
| `warmup.py` | idle-time preparation of past days' summaries |

No file is over 800 lines.

## Durability

Every accepted change is one JSON line in `DATA_DIR/journal.log` holding the event and the
idempotency answer. The line is written under the lock and applied to memory; before any answer is
sent (reads included) the server `fdatasync`s the journal. Requests that wait together share one
flush, so 50 concurrent writes cost a few flushes, not 50. At start the journal is replayed; a final
line cut short by a kill is dropped (its answer was never sent). Reset and import replace the
journal atomically (temp file, fsync, rename). One lock serialises all requests.

A repeated request (same key) returns the first answer and changes nothing; the stored answer of a
scan is a reference into the deployment's scan log for the latest scan of a day and written out
otherwise.

## Moments, late scans and `known`

Every accepted request has a **moment**: its place in the order by `day`, then by acceptance number
(the number is kept in the journal order, so it survives restart and export/import). A deployment
runs, at a moment, what its last scan up to then reported; an advisory has what its last amendment
up to then gave it; an exposure is a run of moments in which rule 2 holds.

- Each deployment keeps its scans in the order of moments, each as the packages that changed from
  the scan before it, with a full copy every 16 scans. A scan that changes nothing costs a few bytes.
- The runs that have ended are three small arrays per deployment (advisory, first day, day ended);
  the runs still open are the live exposure index. Neither is kept in the journal: **replaying the
  journal only places scans in their orders** and, once at the end, `State.finish_replay` works out
  every deployment's runs from its scans and the advisories as they ended up
  (`moments.derive_intervals`). That is why a restart costs about the same whether the scans changed
  one package or thirty.
- A scan up to 14 days below the highest day is accepted (a late scan); below that, `409
  stale_time`. Every other request must be on the highest day or later. A late scan puts itself in
  the middle of its deployment's order, so that deployment's runs are worked out again; what the
  deployment runs *now* is what its latest scan in the order reports, so a scan older than the
  deployment's newest changes nothing live.
- `as_of=D` reads the exposures open at the end of day `D` from the arrays and the live index, with
  the criticality, severity, exploit state and acceptance that held then. `known=K` (with `as_of`)
  cuts the log at the first request accepted with a day above `K`; only deployments with a late scan
  after the cut, and exploit flags (retroactive by `since`), can differ from the plain view, so only
  those are worked out again, and the result is cached.
- Summaries of past days are cached per day (and per cut) and dropped when a request could change
  them; while no request has come for 0.1 s a background thread prepares the missing ones one day at
  a time (each under the lock for a few milliseconds), so a burst of reads of many days finds them
  ready.
- Acceptances are kept per `(deployment, advisory)` as `(from, until, acceptance number)`; an
  accepted exposure is open, not overdue, weighs 0, and shows `accepted_until`.

## Measured (host run, 300 deployments × 30 packages, 180 days, 600 advisories, 3,000 releases)

54,000 daily scans of 3 changed packages: export 0.25 s (19 MB), import of that export 1.3 s,
restart 1.0 s, 320 MB at the import, scans p50 24 ms with 50 in flight (max 0.11 s), reads at any
`as_of` p50 0.1 s / max 0.33 s with 50 in flight (the client and the service share the machine).
54,000 scans that change all 30 packages (4 million exposure runs): export 0.15 s (52 MB), import
4.2 s, restart 3.7 s, 490 MB after restart.

## Ecosystems, requirements, planner

Unchanged from stage 3: a package is `(ecosystem, name)`; every version text is parsed once into a
comparable key; a release's `requires` is kept with the release and `via` (top-level packages
reaching a package) is recomputed when a scan changes what a deployment runs. The planner
(`plan_upgrades(state, day, slots)`) is given the open exposures of the plan's day minus those
accepted on that day, and accepted ones weigh 0; its search is bounded (4000 states, 0.1 s) so a
plan stays well under a second.
