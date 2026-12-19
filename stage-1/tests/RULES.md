# Exposure stage 1 — rules and edge-case checklist (analyst-f)

Derived from the written requirements only. `reference/model.py` is an executable
version of everything below (`Model.handle(method, path, token, idem, body, query)`).
Section numbers (§) refer to the stage-1 specification.

## 0. Check order (§4) — the FIRST failing step is the response
1. token: missing / unknown / malformed `Authorization: Bearer` -> 401 `unauthenticated`
2. role: known token not allowed -> 403 `forbidden` (even if the path id is unknown, even if body invalid)
3. ids in the path: unknown -> 404 `not_found` (a team asking for another team's deployment -> 404, not 403)
4. body: bad JSON / missing field / wrong type / out of range / unknown field (also nested) / missing or bad `Idempotency-Key` -> 422 `validation_failed`
5. repeated key (§12): same key+same body -> first response replayed; same key + other body or other path -> 409 `idempotency_key_reuse`
6. `stale_time` (§3): `day` < highest accepted day -> 409 `stale_time`
7. state: 409 `already_released` / `already_exists` / `already_exploited` / `unknown_release` / `already_planned` / `token_taken`; 404 unknown team in `/tokens`
Examples to test: no token + bad body = 401; team token on POST /releases + bad body = 403; scanner on unknown deployment path of `GET` = 403; unknown path id + bad body = 404; bad body + stale day = 422; reused key + stale day = 409 key_reuse; replay of an old accepted request after the day moved on = original 2xx (not stale); stale + already_released = stale_time.

## 1. Roles (§5)
| endpoint | allowed |
|---|---|
| POST /releases, POST /advisories, POST /advisories/{id}/exploited | feed |
| POST /deployments/{id}/scans | scanner |
| POST /deployments/{id}/changes, POST /tokens, POST /plans, GET /advisories/{id}, GET /summary | ops |
| GET /deployments/{id}, GET /exposures | team (own only), ops |
| /health, /_test/* | no token |
Everybody else -> 403 (feed cannot GET advisories; team cannot GET /summary; ops cannot post releases/scans; scanner cannot change deployments…).

## 2. Days (§3)
- every state-changing request has `day` int >= 0 (bool, string, float, negative, missing -> 422).
- highest accepted day starts 0 after reset; rises ONLY on a 200/201 response. Refusals (409 of any kind, 422, 404) never raise it.
- `day == highest` is accepted. `day < highest` -> stale_time, nothing changes.
- A window match is `day % 7 in windows`.
- Plan day, scan day, change day, advisory/release/exploited day, token day all count.
- GET /summary `day` = highest accepted day.

## 3. Versions, ranges, names (§3)
- version = `MAJOR.MINOR.PATCH`, each 0|[1-9][0-9]{0,8}. Reject: `01.0.0`, `1.0`, `1.0.0.0`, `1.0.0-rc1`, `v1.0.0`, ` 1.0.0`, `1.0.0\n`, `1000000000.0.0`, `-1.0.0`, `1.a.0`, empty, number, null (for release/scan version).
- numeric compare: `1.10.0 > 1.9.0`, `2.0.0 > 1.999999999.999999999`.
- range: `introduced` inclusive (null = -inf), `fixed` exclusive (null = +inf). Both keys REQUIRED (null allowed). Both versions -> introduced < fixed strictly (equal or reversed -> 422). 1..10 ranges (0 or 11 -> 422). Version is "inside" if inside ANY range.
- package `^[a-z0-9][a-z0-9-]{0,63}$` (64 ok, 65 no, uppercase no, `_` no, leading `-` no). ids `^[A-Za-z0-9_.:-]{1,64}$`.
- ordering of names/ids is plain string order (ASCII: `A10 < A2 < B < _x < a`; `d10 < d2`; `-` < `.` < digits < `:` < upper < `_` < lower).

## 4. Releases (§6)
- 201 `{"release":{package,version,day}}`; same package+version again -> 409 already_released (state step, after stale); different version of same package fine; same version other package fine.
- scan may only list released package+version (else 409 unknown_release, nothing changes).

## 5. Advisories (§7)
- 201 echo with `published_day = day`, `exploited_day = null`, ranges echoed in order. Package need not have a release.
- severity int 0..100, likelihood int 0..1000 (101 / 1001 / -1 / bool / float -> 422). Duplicate `advisory_id` -> 409 already_exists.
- exploited: unknown advisory -> 404 (before body); body exactly `{day}`; sets `exploited_day = day`; second call -> 409 already_exploited; day < highest -> stale_time (the stale check precedes already_exploited).
- GET /advisories/{id} ops only: 200 `{"advisory":{...}}`, unknown -> 404.
- publication opens an exposure (opened_day = advisory `day`) for every deployment that CURRENTLY runs that package at a version inside a range. Deployments scanned later open at the scan day.

## 6. Scans and deployments (§8)
- the package list REPLACES everything (empty list -> runs nothing; missing `packages` -> 422; entry with extra field -> 422; same package twice -> 422 even if one is unreleased; 422 beats 409 unknown_release).
- response/GET: `packages` sorted by package name (string order), `last_scan_day` null before first scan, equals scan day after.
- unknown_release leaves the previous scan intact (atomic: no partial update, no `last_scan_day` change).
- changes: ops; body `{day, criticality?, windows?}` with at least one of the two (neither -> 422); criticality 1..5 int; windows non-empty list of distinct ints 0..6. Effects start immediately: record, GET, weights (risk), later plans. Open exposures keep `fix_by`/`opened_day`.
- GET /deployments/{id}: team own, ops all; team other -> 404; unknown -> 404 (for ops) ; scanner/feed -> 403.
- Nothing else changes what a deployment runs: plans, changes, advisories, token calls never alter `packages`.

## 7. Exposures (§9) — exact lifecycle
- one open exposure per (deployment, advisory) while the deployment runs advisory.package at a version in any range.
- opens: at advisory publication (opened_day = advisory day) or at the scan that starts it (opened_day = scan day). Version change inside the range (1.0.0 -> 1.1.0 both exposed) keeps the SAME exposure: opened_day and fix_by unchanged, `version` shows the new version.
- closes: scan to a version outside all ranges, scan without the package, empty scan. It then disappears from GET /exposures and the summary.
- scan that closes then a later scan that re-enters -> NEW exposure: opened_day = new scan day, new fix_by.
- fix_by = opened_day + 7 (sev>=90) / 30 (70..89) / 90 (40..69) / 180 (<40). Boundaries: 90->7, 89->30, 70->30, 69->90, 40->90, 39->180, 0->180, 100->7.
- fix_by never changes (criticality/window changes, exploit flag, new scans that keep it exposed).
- exploited = advisory has exploited_day (any exposure of it, immediately after flagging).
- overdue = highest accepted day > fix_by (strict: day == fix_by is NOT overdue). Evaluated at read time against the highest day.
- GET /exposures: order by (deployment_id, advisory_id) string order. `limit` 1..500 default 100 (0, 501, `abc`, empty, `1.5`, `-1` -> 422). `after=<dep>/<adv>`: exposures strictly after that pair in order; the pair need not exist; malformed (`x`, `a/b/c`, `/b`, `a/`, `a b/c`) -> 422. `deployment_id` unknown or other team's (for team) -> 404. `has_more` true iff at least one more exposure exists after the page (exactly `limit` left -> false). A team sees only own deployments' exposures (never another team's, also not via `after`). Query validation errors for a team are 422 (not 403).
- walking pages with limit=1,2,7 reproduces the full list with no duplicates/gaps.

## 8. Plans (§10, §1 rules 3, 4)
- ops; body exactly `{day, slots}`, slots int 0..1000 (-1, 1001, bool, float -> 422). 201 `{"plan":{day,slots,upgrades}}`.
- one plan per day: second request for same day (any other key) -> 409 already_planned; checked after stale (day < highest -> stale first).
- plan day may jump ahead (day 40 when highest is 10) -> 201, highest becomes 40. A plan for a day with no eligible deployment is empty.
- RULE 3: each upgrade: deployment's windows contain `day % 7`; deployment runs `package`; `version` is released and strictly newer than running; at most one per (deployment, package); total <= slots. `slots = 0` -> `[]`.
- RULE 4: fewer than slots upgrades only if there is no further allowed (deployment, package, version) outside the plan that CLOSES an open exposure (package matches an open exposure's advisory whose ranges do not contain the version). Consequence: if closing upgrades exist and slots permit, the plan holds min(slots, #(deployment,package) pairs that have a closing released newer version) upgrades at least — never short-fills.
- an upgrade to a version still inside the advisory range does not close it (e.g. exposed 1.0.0, range [1.0.0,1.5.0), released 1.1.0 and 1.6.0: 1.1.0 is allowed by rule 3 but does not close).
- a plan changes nothing: deployments' packages, exposures, summary risk identical before/after (only `day` in summary may rise).
- replay of the same key returns the same plan, even after later changes; plan for different day with same key -> key_reuse.
- Windows after a change are used for later plans (change at day 20, plan day 21 uses new windows).

## 9. Weight / risk / summary (§11)
- weight(d) = criticality(d) * severity * (10 if exploited_day <= d else 1) * (5 if d > fix_by else 1); criticality is the deployment's current value (changes are never in the future because their day <= highest).
- summary = `{day, open_exposures, overdue, exploited_open, risk}` at highest accepted day; empty fleet -> all 0, day 0 after reset. Severity 0 advisory: weight 0 but still an open exposure (counts in open_exposures).
- exact arithmetic: max weight 5*100*10*5 = 25000 per exposure; 300 deployments x 600 advisories risk exceeds 32-bit? (25000 * 180000 = 4.5e9 > 2^31) — must not overflow, no float rounding.
- quarter loss (§11) = sum over days of weights of exposures holding after that day's plan has been carried out (reference: `Model.plan_loss_after`, `analysis-f/sim.py`).

## 10. Tokens (§5)
- ops only; body `{token, day, team_id}` (team) — and for feed/scanner see ambiguity A1. `token` non-empty string. Unknown team -> 404 (state step). Response `{"token":{"team_id":..,"day":..}}`, never contains the token string.
- after success: old token -> 401, new token acts as that caller (team: sees only that team's data; feed: can publish; scanner: can scan). Other callers unaffected.
- `token_taken` (409) if the new token is held now or EVER held by ANY caller (initial reset tokens of teams/feed/scanner/ops, tokens rotated away, tokens of other teams, the same caller's own current or previous token, ops token). A rotated-away token can never be re-assigned.
- refused rotation (token_taken, stale) changes nothing; old token still works.
- idempotency keys of a caller survive its token rotation: feed publishes with key K, ops rotates feed token, new feed token replays K -> original 201.
- replaying the rotation request (same key+body) after it succeeded returns the original 200, not `token_taken`.
- reset clears token history (a token rotated away before a reset may be reused after it).

## 11. Idempotency (§12)
- header `Idempotency-Key` 1..200 chars required on POST releases/advisories/exploited/scans/changes/tokens/plans: missing, empty, 201 chars -> 422 (200 chars and 1 char ok).
- scope = caller (feed, scanner, ops, team) not token and not path. Same key by two callers is independent.
- same key + same JSON body (key order/whitespace irrelevant) + same path -> identical status+body, no second effect; includes refusals (409 already_released, 409 stale_time, 409 unknown_release, 409 token_taken, 409 already_exploited, 409 already_planned…).
- same key + different body OR different path (even identical body) -> 409 idempotency_key_reuse; also when the first response was a refusal; scans of d1 vs d2 with same key/body -> reuse.
- replay beats stale_time: first accepted at day 10, highest later 30, replay -> original 2xx. A stale refusal replays as stale even if highest has since fallen? (cannot fall) — replay after later days still returns the SAME stale_time body.
- replay returns the FIRST body, not current state: scan replay after a later scan returns old deployment record and does not revert state; change replay likewise; plan replay returns old plan.
- 422/401/403/404 are decided before the key lookup and do not consume the key (not tested for retention; ambiguous).
- survives kill -9, container restart, export/import; reset clears keys.

## 12. Reset / export / import (§4, §13)
- reset: 204; body {teams[{team_id,token}], deployments[{deployment_id,team_id,criticality,windows}], feed_token, scanner_token, ops_token}; ids/tokens unique non-empty strings (tokens unique across ALL roles); criticality 1..5; windows non-empty distinct 0..6; team_id must be listed; unknown/missing field -> 422 and NOTHING changes (previous tokens, data still work). After reset: highest day 0, no releases/advisories/scans/plans/keys; old tokens unknown (401).
- export: 200 JSON; import(export) -> 204 and the service behaves identically: tokens (incl. rotated ones, token history), highest day, releases, advisories (incl. exploited), scans, changes (criticality, windows), exposures with original opened_day/fix_by, plans (already_planned), key replays and key_reuse, stale_time.
- import replaces ALL state (items created after the export disappear; tokens rotated after export revert).
- import of non-JSON, `[]`, `{}`, `null`, the reset-shaped body, an export with a top-level key removed, an export with a top-level value of wrong type, an export with a leaf replaced by an object -> 422 and nothing changes. export after failed import equals the state before.
- timeouts: reset/import 10 s, everything else 1 s.

## 13. Persistence (§2)
- every response sent is durable: after `kill -9` immediately after the response and restart, GET state equals and replays work: releases (409 on duplicate), advisories (exposures open), scans (packages, last_scan_day), changes, exploited, plans, rotated tokens (old 401, new works, history -> token_taken), highest day (stale_time), keys.
- state after reset is persisted too (reset, kill -9, restart: reset state present).
- /health 200 within 60 s of start.

## 14. Concurrency (§1 intro, §2)
- 50 in flight: N identical requests with same key -> all same response, one effect.
- N same-release different keys -> exactly 1x201, rest 409 already_released. Same for advisory id (already_exists), exploited (already_exploited), plan day (already_planned), token string for two teams (token_taken).
- concurrent scans of one deployment with different lists: final state equals exactly one list; exposures consistent with that list.
- concurrent mixed days: acceptance respects the highest-day rule — afterwards `summary.day == max(accepted days)` and a request below it is stale; no 200/201 with day below a day accepted strictly before it (checked as: after completion, no accepted... see test).
- reads during writes never 5xx or time out (<1 s).

## 15. Limits (§2)
20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/deployment, 180 days; every call <= 1 s with 50 concurrent; reset/import <= 10 s; GET /exposures limit=500 <= 1 s.

## 16. Never-happen list
- highest accepted day never decreases; never rises on a non-2xx.
- a refused request never changes state (stale, validation, 409s).
- fix_by of an open exposure never changes.
- plan never alters what a deployment runs; never upgrades outside windows, to unreleased/older/same version, a package not run, twice for one (deployment,package), or more than slots.
- team never sees other team's deployment/exposure (404, not 403, not in lists).
- token never echoed in responses; old token never works after rotation; a used token is never reassignable.
- error body always exactly `{"error":{"code","message"}}`.
- no 5xx anywhere on any input.

## Ambiguities (decisions made; flagged to coordinator)
- A1 `POST /tokens` body for feed/scanner: spec text says "exactly one of `role`, `feed` or `scanner`, and `team_id`" but the example only shows `{team_id, token, day}`. The model uses `{token, day, team_id}` for a team and `{token, day, feed: true}` / `{token, day, scanner: true}` for the others. Tests try several shapes for feed/scanner (`feed:true`, `role:"feed"`, ...) and use whichever the service accepts with 200; the team shape is hard.
- A2 header-validation placement: treated as the body step (after path ids, before key lookup).
- A3 plan maximality (rule 4): "further upgrade" = an upgrade on a (deployment,package) pair not already in the plan.
- A4 key fingerprint: path + canonical JSON body (key order ignored).
- A5 unknown team in /tokens is a state-step 404 (after stale).
