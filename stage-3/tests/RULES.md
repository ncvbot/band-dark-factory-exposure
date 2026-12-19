# Exposure stage 2 — rules and edge-case checklist (analyst-f)

Derived from the written stage-2 text (which continues stage 1). Stage-1 rules stay in force:
see `stage-1/tests/RULES.md` (check order, roles, days, tokens, idempotency, exposures, plans, never-happen list).
Executable form: `reference/eco_versions.py` (version grammars/orders), `reference/version_cases.py` (hand-derived
valid / invalid / strictly-ascending chains / equal groups per ecosystem, self-checking), `reference/model2.py`
(`Model.handle(method,path,token,idem,body,query)`, `plan_violations`, `baseline_plan`, `loss_after`, `slot_cost`).

## 1. Ecosystems
- values: `plain`, `wren`, `heron`, `crane`. `ecosystem` is OPTIONAL on a release, an advisory, each scan `packages` entry, a yank; absent = `plain`. Any other value (`"npm"`, `"PLAIN"`, `""`, `null`, `1`, `["plain"]`) -> 422.
- package = (ecosystem, name). Same name in two ecosystems = two packages: separate releases, advisories, exposure, plan upgrades; one deployment may run both (and a scan may list `libz` in wren and in crane: NOT a duplicate; same (ecosystem,name) twice IS a duplicate -> 422, even if one entry omits `ecosystem` and the other says `plain`).
- every record carries `ecosystem` beside `package`: release, yank, advisory, each deployment `packages[]` entry, each exposure, each plan upgrade. Always present (`"plain"` for stage-1 style requests).
- deployment `packages` order: by ecosystem string, then package string (`crane/zlib` < `heron/aa` < `plain/a` < `wren/a`; `heron/lib-b` < `heron/lib9`? -> '-'(45) < '9'(57): compare as strings).
- `GET /exposures?ecosystem=E`: only exposures of packages in E; combines with `deployment_id`, `limit`, `after`; has_more counts only filtered rows; `ecosystem=npm` -> 422 (also with a team token); order unchanged.
- advisory in ecosystem E only exposes deployments running the package in E (not same name in another ecosystem). A release of `libz` in wren does not make `libz` exist in crane (scan of crane libz -> unknown_release).

## 2. Version grammars (each text <= 64 chars, else 422; "number" = 0|[1-9][0-9]{0,8})
- **plain**: MAJOR.MINOR.PATCH numbers only.
- **wren** `N.N.N[-pre][+build]`: pre/build = dot-separated NON-EMPTY identifiers of `[0-9A-Za-z-]`; an all-digit pre-release identifier must be a number (no leading zero, <= 9 digits: `1.0.0-01`, `-1234567890` invalid; `-0`, `-10` ok); build identifiers have NO number rule (`+001` ok, `+0123456789012` ok); empty pre (`1.4.0-`) / empty build (`1.4.0+`) / empty identifier (`a..b`) invalid; two `+` invalid; `-` allowed inside identifiers (`1.0.0-x-y`, `1.0.0--`).
- **heron** `[E!]R[suffix]`: epoch number; release 1..5 numbers; suffix `a|b|rc` + number, or `.post`/`.dev` + number; nothing else (`1.0rc` no number, `1.0.post1.dev2`, `1.0+local`, `1.0-1`, `1.0.rc1`, `1.0post1`, `1.0A1`, 6 release parts: invalid; numbers in suffix also follow the number rule: `1.0rc01` invalid).
- **crane** `[E:]upstream[-revision]`: epoch number; upstream starts with a digit; upstream/revision chars `[0-9A-Za-z.+~]`; every digit run <= 9 digits, leading zeros ALLOWED in runs (but NOT in the epoch); revision non-empty when `-` present; at most one `-` and one `:`; missing revision = `0`.
- the same text may be valid in one ecosystem and invalid in another (`1.2.3-rc1` wren yes / plain no; `2.0` heron yes / plain no / wren no; `1.2` crane yes).

## 3. Orders (see version_cases.py for the executable cases)
- **plain**: component-wise numbers.
- **wren** (note the differences from common semver practice, take them from the text): major.minor.patch first; a version WITHOUT pre-release is NEWER than one with; pre-releases compare identifier by identifier: numeric vs numeric as numbers, alphanumeric vs alphanumeric as strings (ASCII: `-` < digits < `A-Z` < `a-z`), **numeric is NEWER than alphanumeric** (`1.0.0-alpha.beta` < `1.0.0-alpha.1`, `1.0.0-a` < `1.0.0-0`); shorter prefix is older (`alpha` < `alpha.1`); build ignored (`1.0.0+x` same as `1.0.0`).
- **heron**: epoch, then release as numbers with the shorter padded with zeros (`2.0` = `2.0.0` = `2.0.0.0.0`; `1.0.0.0.1` > `1.0`), then suffix order `.dev` < `a` < `b` < `rc` < none < `.post`, then the number (`1.0.dev9` < `1.0a0`; `1.0.post0` > `1.0`; `1.0.1.dev0` > `1.0.post9`; `1!0.1` > `9.9`).
- **crane**: epoch, then upstream, then revision (missing = `0`). A part is split into alternating runs (non-digit run possibly empty, digit run possibly empty); runs compared in turn: digit runs as numbers (`010` = `10`, empty = 0), non-digit runs char by char with `~` < end-of-run < letters < `.` < `+` (letters by string order, `B` < `a`); a part that ends first is padded with empty runs, so `1.0` < `1.0.0` < `1.0.0.0.0` and `1.0~` < `1.0` < `1.0a` < `1.0.` < `1.0.1` < `1.0+`. `1.0` = `1.0-0` = `1.0-00` = `0:1.0`.
- "same version" (neither older) can be written differently; every rule that talks about a released version means the same version, not the same text.

## 4. Same-version consequences (test with equivalent spellings)
- release `2.0` then `2.0.0` (heron) / `1.0.0` then `1.0.0+b` (wren) / `1.0` then `1.0-0` (crane) -> 409 already_released; same for a text differing only in build metadata.
- scan with an equivalent spelling of a released version -> OK (no unknown_release); the deployment record and the exposure keep the text AS SCANNED (latest scan wins, also when the new scan is only another spelling of the same version).
- release record, ranges and plan upgrades keep the text as written by the request that gave them; a plan upgrade names the release as it was released (`2.0`, not `2.0.0`).
- a range `introduced` equal (same version) to `fixed` written differently -> 422; both bounds checked in the advisory's ecosystem; a bound valid only in another ecosystem -> 422.
- exposure open/close uses ecosystem order: wren `1.0.0-rc.1` is inside `[null, 1.0.0)`; heron `1.0.post1` is NOT inside `[null,1.0)`; crane `1.0~rc1` is inside `[null, 1.0)`.
- an upgrade is "newer than running" in the ecosystem order; a release EQUAL (same version) to the running one is not an upgrade.

## 5. Plans with slots (rules 3 and 4 count slots)
- slots taken = (#plain upgrades) + (#distinct (ecosystem, package, same-version) among wren/heron/crane upgrades). Upgrades of heron `libz` to `2.0` on d1,d2,d3 = 1 slot; to `2.1` on d4 = a second; crane `libz` `2.0` = a third; plain upgrades one slot each, even to the same version.
- total slots taken <= `slots`; one upgrade per (deployment, ecosystem, package); `slots = 0` -> no upgrades (shared or not).
- rule 4: fewer slots taken than `slots` only if no further allowed upgrade would close an open exposure. When `slots` are exhausted an upgrade that JOINS an already-planned (package, version) costs nothing and is still allowed: a plan that is full by slots but omits a joining closing upgrade is VALID (rule 4 only speaks of "fewer than slots"), the starting policy still adds it.
- plan upgrade shape `{deployment_id, ecosystem, package, version}`; version text as released.
- only released versions that are NOT yanked, strictly newer than the running version in the ecosystem order; deployment window `day % 7 in windows` and NOT frozen on the plan's day.
- a yanked release is never an upgrade target from the yank on (a plan before the yank stays as it was); a scan may still report a yanked release (200, exposure may open on it); a yanked version is still "released" for scan/unknown_release and still in `already_released`.
- starting policy (§14 adapted): candidates = open exposures on eligible deployments (window, not frozen) with a closing usable newer version; rank weight desc, deployment_id, advisory_id; walk to the END of the list (not stopping at `slots`); per (deployment,package) add the OLDEST usable version that closes that exposure and keeps the total slots <= `slots`; an exposure with no such version is passed over; the walk continues. `Model.baseline_plan`.
- a plan changes nothing a deployment runs; exposures/summary identical before/after.

## 6. Yanks (POST /yanks, feed)
- body exactly `{ecosystem?, package, version, day}`; 200 `{"yank": {"ecosystem","package","version","day"}}` with `version` = the release AS RELEASED (yank `2.0.0` of released `2.0` answers `2.0`), `day` = request day.
- check order: token -> role (only feed; ops/scanner/team 403) -> body (422: bad ecosystem/package/version for that ecosystem, extra field, missing field, missing/invalid Idempotency-Key) -> key replay/reuse -> stale_time -> state: `409 unknown_release` (never released, or a different ecosystem), `409 already_yanked` (also by an equivalent spelling).
- yank raises the highest accepted day only on 200. Idempotent: replay returns the first response (also the refusal), key reuse with another body/path = 409 idempotency_key_reuse; survives restart/import.
- yanking does not alter deployments, exposures, summary; yanking the only closing version makes the exposure un-closable for plans (plan may stay short, rule 4 does not apply to it).
- a release can be yanked only once; an already yanked release cannot be released again (already_released).

## 7. Freezes (POST /freezes, team (own) / ops)
- body exactly `{deployment_id, from, until, day}`; `from` >= `day`, `until` >= `from`, all integers >= 0 (bool/float/str/negative -> 422; `from` < `day` -> 422; `until` < `from` -> 422; `from == until == day` ok). 201 `{"freeze": {deployment_id, from, until, day}}`.
- roles: team and ops may; feed/scanner 403. A team's own deployment OK; another team's or unknown deployment -> 404 not_found (state step, after the body, key and stale checks — `deployment_id` is in the body, not the path). 422 beats 404.
- needs Idempotency-Key as stage 1 (a team caller has its own key scope; ops its own); replay/reuse/stale rules as stage 1.
- a deployment is frozen on every day from..until (inclusive) of each of its freezes (several, overlapping, adjacent); a plan for such a day has no upgrade of it whatever its windows; plans for days outside are unaffected; a freeze changes nothing else (exposures, scans, weights). A freeze accepted updates the highest day.

## 8. Import of a stage-1 export (POST /_test/import)
- the stage-2 service also accepts a document produced by the FINAL stage-1 service (all packages plain): 204, quarter continues: tokens (rotated ones too), highest day (stale_time), releases (already_released), advisories (exploited too), scans, changes, plans (already_planned), exposures with their opened_day/fix_by/overdue evolving with later days, idempotency keys.
- completed responses before the export are repeated EXACTLY as completed (same status, same body: stage-1 shaped, i.e. WITHOUT `ecosystem` fields) for same key+body; key reuse still 409; records read now carry `ecosystem: "plain"`.
- after the import new stage-2 requests work on top (wren release of the same name as a plain package is a different package; plans take slots; yanks of imported releases; freezes of imported deployments).
- tampered stage-1 documents (missing top-level key, wrong-typed value, scalar replaced by object, junk appended to a list, truncated JSON, reset-shaped body, `{}`) -> 422 validation_failed, nothing changes. A stage-2 export still round-trips; kill -9 after import keeps the imported state.

## 9. Dashboard (GET /dashboard; implemented by analyst component S2-C in stage-2/app/ui, served by the service)
- no token needed; 200 text/html; loads nothing from another host; uses `fetch` of GET /summary and GET /exposures?ecosystem=&limit=50 with `Authorization: Bearer <token>`.
- testids: `dashboard-token`, `dashboard-open`, `dashboard-refresh`, `dashboard-error`, `summary-day|open-exposures|overdue|exploited-open|risk` (plain decimal integers), `exposures-ecosystem` (select: values `""`,`plain`,`wren`,`heron`,`crane`), `exposures` (children = rows), `exposure-{dep}/{adv}` + `-package` (`heron libz`), `-version`, `-due` (fix_by integer), `-state` (`exploited` | `overdue` | `open`).
- before a successful open: no `summary-*`/`exposure-*` visible; wrong token (any non-ops: unknown, team, feed) -> `dashboard-error` visible with message and no fleet part shown (clear any earlier data); ops token shows 5 summary values equal to GET /summary and the first 50 exposures in order (ids with `. : - _`); `has_more` hint; choosing an ecosystem reloads with the filter; refresh keeps token and filter; responsive 375 px and desktop; ids escaped (no HTML injection through ids/packages/versions).

## 10. Carried-forward stage-1 rules to re-verify (all stage-1 tests run unchanged except where shapes changed)
- record shapes now include `ecosystem` (release, advisory, deployment packages, exposures, plan upgrades): stage-1 tests that compared whole records must expect `ecosystem: "plain"`.
- check order, 401/403/404/422/409 order, stale_time semantics, replays incl. refusals and after restart, token rotation, pagination, summary/risk exactness, persistence (kill -9), 50 concurrent requests, 1 s limits at full volume (also one hot package with up to 3000 releases / 600 advisories x 10 ranges: version parsing/ordering of crane/wren/heron must be fast: cold plan < 1 s).

## Ambiguities (choices made)
- B1 freeze body validation is a 422 (`from < day`, `until < from`); unknown/foreign deployment 404 at the state step.
- B2 `ecosystem=` (empty string) on GET /exposures: not tested (spec: every other value 422; the dashboard simply omits the parameter).
- B3 a yank applies to the whole equivalence class of the named release; there is only ever one release per class.
- B4 slot sharing is by (ecosystem, package, same version), across any number of deployments.
- B5 an exposure whose only closing version is yanked/unreleased is simply open; the plan may be short.
