# FACTORY.md — vBotTech dark factory for the BAND "Dark Factory" hackathon

Team: vBotTech (Kevin Liboon). Track: Exposure. Submitted run: the official final run ("-f"),
Saturday, December 19, 2026, in the BAND room **Exposure** (`room.json`).

All times below are Pacific Time (PT). Every number comes from the room log, the git history of
this repository, the coordinator's FINAL REPORT (posted in the room at 23:48:58 PT), or the
post-run `harness` checks.

## 1. What the factory is

Four Claude Code seats in BAND Desktop, on one Linux machine, build a four-stage service with no
human input after the single dispatch message:

| Seat | Role | Harness / model / effort |
|---|---|---|
| `coordinator-f` | Leads: plans, assigns work items, rules on disputes, declares stages final, posts the final report. Never writes product code, commits, or runs checks. | Claude Code, `claude-sonnet-5-5`, high |
| `implementer-f` | Builds the service. Copies the previous stage folder forward as the first work item of each stage and extends it. | Claude Code, `claude-sonnet-5-5`, high |
| `reviewer-f` | Independent reviewer. Runs the official harness in `--mode isolated` itself, times every endpoint under load, writes its own attack scripts and oracles, and gives ACCEPT / CHANGES NEEDED verdicts. | Claude Code, `claude-sonnet-5-5`, high |
| `analyst-f` | Parallel analyst and second builder. Writes the rules checklist, an executable reference model, the test suites and fuzzers, the dashboard, and measures quality with the official `world_N` simulators. Also took planner fix work items in stage 3. | Claude Code, `claude-sonnet-5-5`, high |

The mandates are in `mandates/`, one file per seat, named after the seat as the room shows it
(`coordinator-f.md`, `implementer-f.md`, `reviewer-f.md`, `analyst-f.md`). Each starts with the
`Harness:`, `Model:` and `Effort:` lines. The mandates are generic: they talk about stages,
requirements, checks and quality measures, not about this track's endpoints.

## 2. Design choices and why

1. **Four seats, not three.** A coordinator that does not code keeps decisions (accept, reject,
   redesign, rule a risk non-blocking) separate from the people doing the work. Splitting review
   from analysis gives two independent checks of every revision: the reviewer attacks the service
   from the outside, the analyst checks it against a reference model of the specification.
2. **All four seats on Sonnet 5.5, high effort.** Practice run 3 put the implementer on Opus,
   which doubled its cost per token, and its stage 3 still took 13 h. Run 2, all on Sonnet, had
   the fewest rejections per hour. So the final run put every seat back on Sonnet.
3. **Single-message full-spec handoffs.** Every handoff carries the whole task: the complete
   current specification pasted verbatim, the absolute repository path, the work item id, one
   scoped task, the checks to run, and who to answer. The coordinator sends it as ONE message
   with `band send --body-file`, never split. In run 3, handoffs were split into numbered
   "part n/m" messages, and parts posted while a seat was busy arrived late, up to about 2 h 11 min,
   sometimes after the seat had already finished. In this run the room holds 0 split-part
   messages; 40 handoff messages are longer than 10,000 characters and the longest is 45,857.
4. **Work in parallel.** At the start of a stage the analyst gets the requirements at the same
   moment as the implementer, and writes the rules and edge-case checklist and a reference checker
   before the build leans on them. The moment the implementer reports a committed revision, the
   coordinator sends the review handoff and the analyst's run handoff together. The machine rule
   is one container build or harness run at a time; timing and load measurements run alone.
5. **Shared building, one writer per file.** When a stage has an independent part, it goes to a
   seat other than the implementer. In this run the analyst wrote the stage-2 operations
   dashboard (`7ecc556`), the stage-3 dependency closure module with a brute-force oracle
   (`1e74a5d`, `46fec80`), and most of the tests. Commits by author: analyst-f 41,
   implementer-f 21, plus 1 setup commit that added the mandates.
6. **Independent reviewer that runs the isolated harness.** The reviewer runs
   `harness run --mode isolated` on the revision itself and measures every endpoint under load.
   This came from run 3, where it caught performance defects in stages 1 and 2 that runs 1 and 2
   shipped with. Here it rejected stage 1 at 10:36 PT for a cold-plan latency defect (1.77 s at
   180,000 exposures, and more than 5 minutes at 300 versions x 600 advisories, holding the
   global lock). The fix brought the worst case down to 0.015–0.039 s.
7. **Fix-round cap of 2 per defect.** After two failed fix rounds the coordinator either assigns a
   clean redesign or rules explicitly, with evidence, whether the defect is blocking or a named
   non-blocking risk. A non-blocking ruling lets the stage be accepted with the risk recorded and
   carried into the final report. In run 3, stage 3 spent about 5 h on one defect across reviews
   4 to 7.
8. **At most one capped quality pass in the whole run,** only on stage 3 or 4, only if the
   measurement shows clear headroom and time and stability allow it, at most 45 minutes, one owner.
   Quality is still measured every stage with the official simulator.
9. **The coordinator must post the FINAL REPORT in the room,** addressed to the human. In run 3 the
   final report was written in the coordinator's own session and never posted.
10. **Traceability.** Every work item has an id (`S3-E`), every commit message starts with it, and
    every seat commits with its own seat name as git author. No amend, rebase, squash or force.
    Earlier stage folders are frozen once the next stage starts.

## 3. How the factory catches and recovers from bad work

- **Two independent checks per revision.** The reviewer runs the isolated harness and its own
  attack scripts; the analyst runs its functional suite, differential fuzzing against its
  reference model, and timing tests. A stage is accepted only on one revision that the reviewer
  passed in its own isolated run and that the analyst's required suite passed.
- **Findings go back with evidence.** The coordinator forwards the reviewer's and analyst's text in
  one message to the owner of the file, and the fix is re-reviewed from scratch.
- **Tests are never weakened to pass.** The analyst may correct a test only to match the written
  requirement, and must list each correction with the requirement line.
- **Rejections in this run, and what they changed:**
  - *Stage 1, 10:36 PT, CHANGES NEEDED on `7834f86`:* D1, cold `POST /plans` too slow when
    advisories and versions concentrate on one package; D2, compiled `.pyc` files tracked in git.
    Fix `6a72734` (implementer): per-package bit-mask planner and a shared journal flush. Worst
    case 1.77 s → 0.064 s, the >5 min case → 0.030 s, plan quality unchanged. Accepted 10:55:33 PT.
  - *Stage 3, round 1, 13:19:29 PT, CHANGES NEEDED on `6b98b08`:* D1, the bounded planner search
    broke rule 4 on chains of 5+ packages and on 300 deployments; D2, history kept every scan's full
    package list (at 54,000 scans: export 17–19 s, import 69 s, restart 59.7 s, memory 5.5 GiB).
    The coordinator split the fixes, one writer per file: the analyst did the planner exactness
    pass (S3-E, `fde27b6`), the implementer rewrote history as per-scan changes (S3-D, `5eff8f1`,
    `ff7b83c`).
  - *Stage 3, round 2, 15:28:23 PT, CHANGES NEEDED on `ff7b83c`:* D1 and D2 fixed, but D3, rule 4
    broken when the exact pass hit its deadline, and D4, cold-plan latency on the window world
    (p50 0.516 s, max 0.918 s). Fix round 2 went to the analyst (S3-F, `6b008f4` … `f500299`),
    with GC tuning by the implementer (S3-G, `214e336`). On the re-review the t60 window cold plan
    was p50 0.046 s, max 0.356 s. Accepted 19:50:27 PT.
  - *Stage 3 ruling, 19:55:07 PT:* the analyst's fleet attack still found 1 rule-4 violation in 24
    realistic-fleet runs (a 10-package stack). After two fix rounds the coordinator ruled it a
    **named non-blocking risk** and declared stage 3 final at `214e336`.
  - *Stage 2 and stage 4:* accepted on the first review, no rejection. In stage 4 the analyst's
    first run on the work in progress found three stage-3-import defects before the implementer
    reported; the coordinator sent them back as "fix round 0" and they were fixed before review.
    The analyst also tried a planner patch for a rule-4 edge case and reverted it uncommitted
    because it could not be fully regression-tested in time.

## 4. Setup (so another team can stand it up)

1. Create a fresh result repository with `git init -b main`, set the local git identity to empty
   so any commit without an explicit seat identity fails, and copy the four mandates into
   `mandates/` named after each seat. Commit them as `setup`.
2. Create each seat in BAND Desktop as a Claude Code seat with its mandate as instructions, the
   model and effort from its mandate header, and the result repository as its working directory:
   `band agent create --name <role>-f --handle <role>-f --transport claude-code-cli --runtime-model claude-sonnet-5-5 --runtime-effort high --instructions-file mandates/<role>-f.md`.
3. Start with saved memory empty, so nothing from practice runs leaks in as hidden human input.
4. Create a fresh room with only the coordinator and the human. The coordinator adds the other
   seats itself and checks that all three are participants before its first handoff.
5. The human posts the dispatch once, mentioning the coordinator, and sends nothing else. The
   dispatch names the seats' handles and commit names, the repository path, the specification
   paths, the check commands, the one-heavy-job-at-a-time rule, and asks for the final report in
   the room.
6. After the run: download the room from the Band console (Download full session) unchanged as
   `room.json`, run `harness usage` to write `usage.json`, write `README.md` and `FACTORY.md`,
   and run `harness check`.

## 5. Evolution across the practice runs

| | Run 1 (Dec 14) | Run 2 (Dec 15) | Run 3 (Dec 15–16) | Final run -f (Dec 19) |
|---|---|---|---|---|
| Total wall time | 12 h 17 min | 7 h 18 min | 21 h 13 min | 14 h 4 min |
| Stage 1 | 33 min | 35 min | 67 min | 1 h 20 min |
| Stage 2 | 35 min | 39 min | 73 min | 43 min |
| Stage 3 | 8 h 40 min | 3 h 36 min | 13 h 02 min | 8 h 8 min |
| Stage 4 | 2 h 29 min | 2 h 28 min | 5 h 50 min | 2 h 27 min |
| Rejections | 3 | 1 send-back | 8 formal | 3 |
| Output tokens | 1,537,815 | 1,235,150 | 3,347,295 | 1,801,710 |
| Final report in room | yes | yes | no | yes |

Stage windows run from the dispatch or the previous stage being declared final to the stage being
declared final (or the next stage start). Runs 1 and 2 had a lighter reviewer; run 3 introduced the
independent reviewer that runs the isolated harness and times every endpoint under load, and the
parallel analyst. The final run kept those and fixed run 3's process problems: split handoffs,
unbounded fix rounds, the unposted final report, and the implementer on Opus. Run 3's quality
ratios on the official simulator were 0.457 (stage 1), 0.634 (stage 2), 0.355 mean (stage 3) and
0.606 standard (stage 4); see section 6 for this run.

## 6. The final run: timeline and results

- 09:44:17 PT: the dispatch, the only human message in the room (confirmed in `room.json`).
- 09:45 PT: coordinator sends S1-A (implementer) and S1-B (analyst).
- Stage 1: rejected 10:36 PT, accepted 10:55:33 PT at `6a72734`; declared final 11:04 PT.
- Stage 2: started 11:04:52 PT, accepted 11:46:09 PT at `1b8cd1b`, no defects.
- Stage 3: started 11:48:22 PT, rejected 13:19:29 and 15:28:23 PT, accepted 19:50:27 PT at
  `214e336`, declared final 19:55:07 PT.
- Stage 4: started 19:56:04 PT, final review started 21:28:06 PT, accepted 22:18:55 PT at
  `d891a62` with no blocking defect.
- 23:48:58 PT: coordinator posts the FINAL REPORT in the room. Total 14 h 4 min 41 s.

| Stage | Accepted revision | Rejections | Isolated harness (post-run `--all`) | Cold start | Quality ratio vs starting policy |
|---|---|---|---|---|---|
| 1 | `6a72734` | 1 | 8/8 | 0.47 s | 0.519 default, 0.523 largest |
| 2 | `1b8cd1b` | 0 | 8/8 + 12/12 | 0.47 s | 0.431 default, 0.372 largest |
| 3 | `214e336` | 2 | 8/8 + 12/12 + 6/6 | 0.51 s | 0.300 mean (standard 0.383, shared 0.266, staggered 0.252) |
| 4 | `d891a62` | 0 | 8/8 + 12/12 + 6/6 + 6/6 | 0.52 s | 0.362 mean over 20 runs (standard 0.447, shared 0.319, staggered 0.316, interrupted 0.366) |

Quality is the loss through each stage's official `world_N` simulator, service divided by a
reference build of that stage's starting policy; lower is better. For stage 4 the analyst also
measured the same service with unlimited slots: floor/service about 0.13–0.16, so roughly 85% of
the remaining loss is slot scarcity.

**Quality pass:** none was assigned. The analyst's only candidate, a newest-version tie-break,
measured −0.82% total loss over 12 runs (per run +0.32% to −3.29%), and the coordinator judged that
not worth a full re-review of an accepted stage.

**Named non-blocking risks carried into the result** (from the FINAL REPORT):
1. Rule 4 in stages 3–4: the exact planner pass is capped (0.22 s exact, 0.32 s per plan). A fleet of
   hundreds of distinct deployments that each need a long infeasible search can leave a plan short:
   1 violation in 24 stress runs.
2. Stage 4 `known` summaries for a never-read (day, known) pair: 1.6–4.7 s at 54,000 scans with 25%
   late scans (0.13–0.40 s at 11,100 scans with 10% late; cached answers 1 ms).
3. One global lock: an export holds it about 0.07–0.35 s; several concurrent exports at the largest
   history could exceed 1 s.
4. Import documents with a forged digest and injected fields are accepted; plain tampering is
   rejected with 422.
5. Minor: `as_of=01` and `limit=05` are accepted; the dashboard does not keep the token across a
   browser reload.

**Stage 2 tests after the build revision:** commit `7d3a40d` (analyst-f, 11:34:10 PT, during
stage-2 review, before the 11:46:09 PT acceptance) corrected stage-2 tests only (response shapes gained the ecosystem field, and
assertions that pinned one policy's plan were relaxed to the rule). No stage-2 service file changed
after `1b8cd1b`.

## 7. Cost

From `usage.json` (`harness usage`), 4 sessions, all `claude-sonnet-5-5`:

| Seat | Output tokens | Cache write | Cache read |
|---|---|---|---|
| analyst-f | 791,786 | 1,455,866 | 255,391,437 |
| implementer-f | 614,937 | 2,615,062 | 171,462,423 |
| reviewer-f | 275,261 | 2,078,589 | 72,157,541 |
| coordinator-f | 119,726 | 876,007 | 25,926,969 |
| **Total** | **1,801,710** | **7,025,524** | **524,938,370** |

That is 46% fewer output tokens than run 3 (3,347,295). Wall-clock time: 14 h 4 min.

## 8. Lessons learned

- **Single-message handoffs removed the late-delivery stalls** seen in run 3, at the cost of long
  messages that are re-read from cache on later turns.
- **The fix-round cap worked as intended.** Stage 3 still took 8 h 8 min, but it ended with a
  written ruling instead of more rounds on one edge case.
- **Strict review costs time.** Stages 1–2 took longer than in runs 1 and 2 because the reviewer
  measured performance under load; the stage-1 rejection caught a real multi-minute latency bug.
- **The quality pass was never used.** Measuring quality every stage showed the candidate gain was
  small, so the coordinator skipped it. A future factory could schedule the pass earlier, while a
  stage is still open, so a small gain does not need a separate re-review.
- **Stage 4 quality numbers arrived late** (23:48 PT, about 1.5 h after acceptance), because the
  stage-3 quality report was still owed and the quality runs are long.
