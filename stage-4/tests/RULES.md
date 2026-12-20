# Exposure stage 4 — rules and edge-case checklist (analyst-f)

Derived from the written stage-4 text only. Stages 1-3 continue to apply (`stage-3/tests/RULES.md` and earlier). Executable form: `reference/model4.py`
(`Model.handle(method, path, token, idem, body, query)`, `plan_violations`, `baseline_plan`, `loss_after`; the state is an ORDERED LOG replayed per read).
Items marked [AMB] are ambiguity choices (listed at the end); tests do not depend on them unless said.

## 0. Vocabulary
- *moment* = position in the order "by `day`, then by acceptance order" of the accepted (200/201) requests. A request refused with any status changes nothing and has no moment.
- *live view* = the whole log replayed in that order. `as_of=d` = the log up to the last moment of day d. `known=k` (>= as_of) = FIRST cut the log to the prefix of requests accepted (acceptance order) BEFORE the first accepted request with `day > k`, THEN read as_of in that prefix. `known` = highest accepted day (or the live highest) gives exactly the `as_of` view of stage 3.
- the highest accepted day rises only with a 200/201 whose day is higher; a late scan does not lower or raise it.

## 1. Amendments and withdrawals (`POST /advisories/{id}/amendments`, `/withdrawal`, feed)
- roles: feed only (ops/scanner/team -> 403, no token/unknown -> 401). Unknown advisory -> 404 (path ids come BEFORE the body check). Check order as §4: token, role, path ids, body, key (Idempotency-Key 1..200 chars required, else 422), stale_time, state (409 withdrawn).
- amendment body = exactly `day` (int >= 0) + at least one of `ranges`, `severity`; any other field (e.g. `likelihood`, `advisory_id`, `exploited_day`) -> 422; neither -> 422; `ranges` as §7 (1..10 entries, each exactly `introduced`/`fixed`, versions in the ADVISORY's ecosystem (invalid text -> 422), introduced older than fixed when both given, null allowed), `severity` int 0..100 (bool/float/str -> 422). `null` for either field -> 422.
- withdrawal body = exactly `day`; anything else -> 422.
- stale_time: day lower than the highest accepted day -> 409 stale_time (late-scan window is for SCANS only). A repeat of an earlier request (same key, same body) is answered before stale_time.
- amend / withdraw / flag (`/exploited`) of a withdrawn advisory -> 409 `withdrawn` (state step, after stale_time). Withdrawing twice -> 409 withdrawn.
- response 200 `{"advisory": {...}}` with the CURRENT `ranges` and `severity`, and ALWAYS `amended_day` (day of the LAST amendment, `null` when never amended) and `withdrawn_day` (`null` or the day). Same record fields in POST /advisories 201, GET /advisories/{id}, and every flag response. An advisory never amended shows `amended_day: null`. `published_day`, `likelihood`, `exploited_day` unchanged by amendments.
- effects (from the moment of the request on): an amendment's `ranges` replace the covered ranges: exposures whose version is no longer inside close at that moment (they are open on earlier as_of days), deployments newly inside open exposures at that moment (`opened_day` = the amendment's day); a deployment inside both old and new ranges keeps ITS exposure (same `opened_day`). `severity` replaces the severity; it changes `fix_by` and weights of existing exposures retroactively for reads (see 2). A withdrawal closes every exposure of the advisory at its moment; afterwards the advisory exposes nothing for any later scan/release.
- amended_day after two amendments = the later day; an amendment that changes nothing (same ranges) is still accepted and sets amended_day.
- `GET /advisories/{id}` shows the same current record (no as_of there).

## 2. fix_by with severity "on the day read"
- `fix_by = opened_day + {7: severity>=90, 30: 70..89, 90: 40..69, 180: <40}` using the advisory's severity AT THE END of the day read (live: now; as_of=d: the last amendment with day <= d, in the known-prefix). So the same exposure can show different `fix_by`/`overdue`/weights on different as_of reads, and an amendment moves `fix_by` of exposures already open (both ways: lower severity -> later fix_by -> may stop being overdue).
- `overdue` = day read > fix_by (live day read = highest accepted day) and not accepted that day. weight = criticality-that-day x severity-that-day x (10 if exploited_day <= day read) x (5 if overdue); 0 while accepted.
- boundary severities 39/40, 69/70, 89/90 and exactly fix_by day (not overdue on day == fix_by).

## 3. Exploits found late (`POST /advisories/{id}/exploited`)
- body `day` (+ optional `since`): `since` int 0..day (negative, > day, bool, float, str, null -> 422). Order: 422 body, key, stale_time, state: 409 withdrawn [AMB order], 409 already_exploited, 409 `before_publication` when `since < published_day`.
- `exploited_day` = `since` when given else `day`. `since == published_day` is allowed; `since == day` allowed.
- effect on reads: exploited true and weight x10 from `since` on in every as_of read with as_of >= since AND in which the flag request is part of the view (as_of >= flag day for the plain view; with `known`: only when known >= flag day, i.e. the flag was accepted before the cut). So as_of=since..day-1 shows exploited (retroactive) without `known`, but `known=day-1` (flag accepted after a request of day `day`... see 6) hides it. A refused flag (409) changes nothing.

## 4. Moments, ordering, exposures over time
- same-day requests are ordered by ACCEPTANCE order (must survive kill -9 / export-import: replay after restart gives the identical view). A scan day 5 accepted after an advisory day 5 acts after it; a scan day 5 accepted after another scan day 5 of the same deployment wins.
- running at a moment = the last scan of the deployment up to that moment in this order (full replacement of the package list). `opened_day` = the DAY of the first moment of the run; a run ends at the moment rule 2 stops holding; holding again later = NEW exposure (new `opened_day`, new fix_by).
- an exposure of deployment d to advisory a runs while d runs a version inside a's current ranges and a is published and not withdrawn (publication = the advisory request's moment: an advisory published day 5 and a scan day 3 accepted later: exposure opens day 5).
- requirement edges, `via`, `version` and top-level are those of the packages run at the day read (stage 3), also in as_of/known views.
- criticality/windows changes (`/changes`, day >= highest) are in the order too (stage 3).
- `GET /exposures` open exposures = those holding at the end of the order of the view; `limit`/`after`/`ecosystem`/`deployment_id` as before.

## 5. Late scans
- scan day d, highest accepted H: `d >= H - 14` accepted (200), `d < H - 14` -> 409 stale_time (H-14 accepted, H-15 refused). Refused scan changes nothing. All other requests: `day < H` -> 409 (stage 1). Check order unchanged: token, role, path (404 unknown deployment), body (422), key repeat, stale_time, state (409 unknown_release).
- a late scan (day < the deployment's latest scan day) changes what runs ONLY between its moment and the next later scan of that deployment: live `packages` and live exposures are unchanged by it; reads at as_of in [d, nextscan day) show it. A late scan with a day EQUAL to the deployment's latest scan day is later in the order => it replaces what runs.
- a late scan does not raise the highest day; `summary.day` live = highest accepted day.
- `last_scan_day` = highest `day` among the deployment's scans (live, and for `GET /deployments/{id}?as_of=d`: among scans with day <= d), `packages` = the last scan in order. A late scan older than the latest does not change last_scan_day.
- a late scan for an unknown deployment -> 404; a late scan listing a release that does not exist -> 409 unknown_release (judged at acceptance) [AMB: a release accepted LATER in order, e.g. release day 10 named by a scan day 8: allowed, effect none until the release exists].
- a late scan re-opens/closes exposures retroactively: an exposure opened by the late scan has `opened_day` = scan day (below the highest day), and may be `overdue` at once on the live read; as_of reads before the late scan was accepted do not exist as separate views — as_of always means "as known now" (no `known`).
- scan replay is idempotent as before (same key+body returns the first response even when now stale).

## 6. `known`
- only on GET /exposures and GET /summary, only with `as_of`: `known` without `as_of` -> 422; non-integer / negative / `known < as_of` / `known > highest accepted day` -> 422 (checked AFTER `as_of`, so `as_of=bad&known=1` is 422 either way). After `limit`/`after` as in stage 3. After an import of a stage-3 export: `known` and `as_of` >= the highest day the document records, else 422.
- semantics: replay only the requests accepted before the FIRST accepted request whose day > known, then read as_of. Consequences to test: (a) a late scan (low day) accepted after a request with day > known is invisible to every `known` below that day and visible when known >= that request's day [for known >= highest it equals the live as_of view]; (b) an amendment/flag/acceptance accepted at day > known is invisible; (c) requests on day <= known accepted BEFORE the cut are all visible, same-day requests accepted after the cut request are not (cut is by acceptance order, not by day: a day-6 request accepted after a day-9 request is excluded for known=7..8).
- `known == as_of == highest` equals the plain live view; `known == highest` with an earlier as_of equals `as_of` only. Summaries under `known` use the same prefix; `summary.day` = as_of.
- refused requests are never part of any view.

## 7. Acceptances (`POST /acceptances`, team own / ops)
- body exactly `deployment_id`, `advisory_id`, `until`, `day` (ids `^[A-Za-z0-9_.:-]{1,64}$` else 422; `until` int >= `day` else 422; day int >= 0); extra field 422; Idempotency-Key required (missing/invalid -> 422). Roles: feed/scanner -> 403; team: own deployments only.
- order: token, role, body (ids/shape 422), key repeat, stale_time (day < highest -> 409), state: unknown deployment, or another team's to a team -> 404 not_found; then no OPEN exposure of that deployment to that advisory NOW (also unknown advisory, withdrawn advisory, already closed exposure) -> 409 `not_exposed`.
- 201 `{"acceptance": {"deployment_id","advisory_id","from": day,"until"}}` (`from` = the request's `day`).
- an exposure is accepted on day D when SOME acceptance of its deployment and advisory (the pair, not one exposure instance: a re-opened exposure of the pair is accepted too) has from <= D <= until. `accepted_until` = highest `until` among those covering D, else `null`; present on EVERY exposure record (live, as_of, known, team views).
- accepted on D: `overdue` false, weight 0 (even if the advisory is exploited: `exploited` stays true, x10 irrelevant); the exposure stays open: counts in `open_exposures` and `exploited_open`, not in `overdue`, adds 0 to `risk`. Dashboard state: `exploited` if exploited, else `open` (never `overdue`).
- the day read D: live = highest accepted day (an acceptance with from=day>highest cannot exist: day >= highest); as_of=d: acceptances in the view with from <= d <= until; with `known`: only acceptances accepted before the cut. Several acceptances: the longest `until` covering D is shown; a second acceptance with a SHORTER until does not shorten.
- plans: exposures accepted on the PLAN's day are off the list; a plan taking fewer than `slots` slots is NOT a rule-4 violation when the only closable exposures are accepted that day (also for closing SETS: an exposure accepted on the plan day is not "an open exposure" for rule 4); non-accepted exposures still obey rule 4; an upgrade may still be on the plan for a non-accepted exposure; the baseline policy walks only non-accepted exposures. An acceptance that covers the plan day only from a later `from` does not count.
- an acceptance does not change what is `open`, `via`, versions or the order of exposures.

## 8. Failed upgrades
- a plan changes nothing (stage 1 rule 1). The scanner reports changes only: a deployment that did not carry out an upgrade simply keeps its exposure, its `opened_day` and `fix_by`; the next plan may offer the same upgrade again. Nothing to implement; tests: plan twice on consecutive days without scanning: same exposures still open; second plan lists them again.

## 9. Import of a stage-3 export (`POST /_test/import`)
- the document of the FINAL stage-3 service (also one taken after kill -9 and one with 180 days of history) is accepted: 204; advisories read `amended_day: null`, `withdrawn_day: null`; no acceptances; every exposure has `accepted_until: null`; the quarter continues (highest day, plans, scans, tokens, freezes, yanks, idempotency table: completed responses repeated EXACTLY as completed, byte for byte, including old advisory records without the new fields as the stage-3 service wrote them).
- after such an import: a scan with day < the highest day the document records -> 409 stale_time (no 14-day window below it); a scan >= that day and >= highest-14 works; `known` below that day -> 422 (also `as_of` > ... as always).
- the stage-3 document carries the history: `as_of` for ANY day 0..highest works after the import and shows exactly what the stage-3 service showed (nothing in the written text lowers the as_of floor for stage-3 documents; the as_of floor of stage 3 was for stage-2 documents, which hold no history). `known` has no recorded acceptance order below the document's highest day: `known` < that day -> 422, `known` >= that day: the view as_of in the imported + later history.
- (stage-2 and stage-1 documents keep their older rules: `as_of` below the recorded highest day -> 422.)
- tampered stage-3 document (junk, truncation, wrong types, `{}`, reset-shaped body, missing key) -> 422 and nothing changes; stage-1/stage-2 exports are still accepted (older rules).
- the stage-4 service's OWN export holds the full log (ordered, with acceptance order, acceptances, amendments, withdrawals); import of it restores every as_of/known view byte-identically, and replays old responses exactly.

## 10. Carried forward (only what interacts)
- stage 1 check order, roles, stale_time, idempotent replays incl. refusals after restart, kill -9 durability (the ORDER of same-day requests too), export/import, limits (50 in flight, 1 s, 180 days, 300 deployments x 30 packages, 3000 releases, 600 advisories).
- stage 2: ecosystems, slots sharing, yanks (a yanked release is no upgrade target), freezes, dashboard `data-testid`s unchanged (`GET /dashboard`, no token).
- stage 3: `requires`/`via`/rule 3-4 (the plan's exact rule 4 over sets, now with accepted exposures excluded), `as_of` on exposures/summary/deployments with the late-scan order, id patterns in bodies.
- reads cost: as_of and known at 180 days of history, 300 deployments, up to 180k exposures, `limit=500` pages, 50 simultaneous reads: each <= 1 s (also the first read after restart).

## Ambiguities (choices made)
- A1 same-day order of a late scan vs other requests = acceptance order (spec: "same day by the order the service accepted them").
- A2 409 order among state errors of `/exploited`: withdrawn, already_exploited, before_publication.
- A3 acceptance for a withdrawn advisory: `not_exposed` (it exposes nothing).
- A4 `known` equal to as_of equal to a day below the first request is fine when >= as_of and <= highest.
- A5 `known` on GET /deployments/{id}: not defined by the spec; not tested.
- A6 a late scan naming a release that exists only from a later moment: accepted; reads at earlier days show the version (releases are immutable records).
- A7 `accepted_until` on summary: n/a. `GET /advisories/{id}` has no as_of.
