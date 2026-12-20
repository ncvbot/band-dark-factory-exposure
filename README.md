# vBotTech — BAND Dark Factory hackathon, Exposure track

Team: **vBotTech** (Kevin Liboon). Track: **Exposure**.

This repository is the result of our dark factory: four Claude Code seats in BAND Desktop
(`coordinator-f`, `implementer-f`, `reviewer-f`, `analyst-f`, all `claude-sonnet-5-5`, effort
high) that built the Exposure service, all four stages, from one dispatch message with no human
input afterwards.

## How to read this repository

| Path | What it is |
|---|---|
| [`FACTORY.md`](FACTORY.md) | The factory: seats, design choices and why, setup, how it catches bad work, costs, the practice-run history, and lessons learned |
| [`mandates/`](mandates/) | One mandate per seat, each starting with its `Harness:`, `Model:` and `Effort:` lines |
| [`room.json`](room.json) | The full BAND room "Exposure", downloaded from the Band console |
| [`usage.json`](usage.json) | Tokens used by the four seat sessions, from `harness usage` |
| [`stage-1/`](stage-1/) … [`stage-4/`](stage-4/) | Each stage's complete service: `Dockerfile`, `RUN.md`, source and tests |

## Headline results

Official run, Saturday, December 19, 2026 (PT). Dispatch 09:44:17 PT, FINAL REPORT posted in the
room 23:48:58 PT: **14 h 4 min**, with the dispatch as the only human message.

| Stage | Accepted revision | Rejections | Isolated harness | Cold start | Quality ratio vs starting policy |
|---|---|---|---|---|---|
| 1 | `6a72734` | 1 | 8/8 | 0.47 s | 0.519 default / 0.523 largest |
| 2 | `1b8cd1b` | 0 | 12/12 | 0.47 s | 0.431 default / 0.372 largest |
| 3 | `214e336` | 2 | 6/6 | 0.51 s | 0.300 mean |
| 4 | `d891a62` | 0 | 6/6 | 0.52 s | 0.362 mean |

- All four stages built, reviewed and accepted; 3 rejections in total, each of which changed the code.
- Quality ratio = loss of the service divided by the loss of that stage's starting policy on the
  official `world_N` simulator; lower is better.
- Tokens: **1,801,710 output tokens** across the four seats (see `usage.json`).
- The post-run `harness run --all --mode isolated` passed every stage, and each stage's report
  also shows the earlier stages passing.

## Run and verify

Each stage folder explains how to build and run it in its `RUN.md`. For example, stage 4:

```sh
docker build -t exposure-s4 stage-4
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure-s4
curl http://localhost:8080/health
```

Without Docker: `cd stage-4 && PORT=8080 DATA_DIR=/tmp/exposure-data python3 -m app.main`.
The service is plain Python 3.12, standard library only. Stages 2–4 serve the operations
dashboard from the same port.

From the harness repository:

```sh
python -m harness check <this repo> --track exposure
python -m harness run --track exposure --repo <this repo> --all --mode isolated
```
