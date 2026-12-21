# Dark Factory, exposure track

A six-seat Band factory built all four stages of the exposure service from one dispatch.
No human message reached the room after it.

Video of the room at work (1:09): https://youtu.be/x1KYoFE9gZM

## For judges: where each criterion lives

| Criterion | Where to look |
|---|---|
| Factory | `FACTORY.md` (design, measured cost, what it caught, how to stand it up again) and `mandates/` (the six seats) |
| Exposure | the scores below, with the quarters behind each one; `sim/README.md` has every sweep and its raw files |
| Agent teamwork | `room.json`; the section "Where to look in room.json" in `FACTORY.md` lists the dispatch, the handoffs, a rejection that changed the code and the four gate sign-offs |
| App | the stage-4 dashboard captures below; each `stage-N/RUN.md` starts its service |

## Check our claims in 10 minutes

Clone this repository into `band-work/` of the kit workspace, next to `kit/`, so the paths
below resolve. Each command was run on a fresh clone on 21 Dec; the expected output is what
we got.

```sh
cd kit && . .venv/bin/activate

# 1. Gates 1, 2 and 4 (about 5 s)
python -m harness check --track exposure ../band-work/dark-factory-exposure
#    ok: gates 1, 2 and the mandate part of gate 4 pass

# 2. Every stage folder claims its own stage, in isolated mode (Docker builds each folder from a clean container)
python -m harness run --track exposure --repo ../band-work/dark-factory-exposure --all --mode isolated
#    summary.json: folders 1 to 4 all "claimed": true, "share": 1.0, "highest_contiguous" 1, 2, 3, 4

# 3. One stage-4 quarter in the judges' simulator, start policy vs ours (about 1 min idle)
cd ../band-work/dark-factory-exposure
../../kit/.venv/bin/python sim/world_run.py --stage=4 --service stage-4/service \
    --policies start,default --seeds 0 --profile standard
#    seed 0: start 185167488 (0.0), default 75074116 (59.5)
```

Step 3 plays the quarter over HTTP against two local copies of the stage-4 service, one per
plan policy, with the real 1 s limit. On a busy machine add `--limit 30`: the loss stays the
same and only the timing check is relaxed (our fresh-clone run used it, at load average 64,
and gave the same 75074116). Seeds 1 to 5 and the other three profiles are in
`sim/s4/http_7a12204_*.txt`.

## How the factory works

One human message started the room. After it, work moved between six seats like this
(roles in `FACTORY.md`, every arrow is a kind of message you can find in `room.json`):

```mermaid
flowchart TD
  D([Dispatch: the one human message]) --> L[lead: turns the spec into ledger lines]
  L -->|ledger lines| B[builder: the service]
  L -->|ledger lines| S[surface: Dockerfile, RUN.md, dashboard]
  L -->|ledger lines| V[verifier: black-box tests, never reads the code]
  B <-->|measured planner changes| O[optimizer: the judges' simulator vs the starting policy]
  B -->|candidate commit| V
  V -->|failing test| B
  V --> G[gate: plants faults, runs the isolated harness]
  S --> G
  G -->|rejected| B
  G -->|signed off| L
  L -->|freeze the folder, open the next spec| L
```

The four stages on one clock (UTC). The red mark is the review that changed the code: the
optimizer found the stage-3 planner gave different plans across process starts, the lead
blocked the candidate, and the builder fixed it in `b79dde2` four minutes later.

```mermaid
gantt
  dateFormat YYYY-MM-DD HH:mm
  axisFormat %H:%M
  section Stages
  Stage 1, 1 h 47 min :s1, 2026-12-18 23:21, 2026-12-19 01:08
  Stage 2, 2 h 10 min :s2, 2026-12-19 01:08, 2026-12-19 03:18
  Stage 3, 6 h 10 min :s3, 2026-12-19 03:18, 2026-12-19 09:28
  Stage 4, 6 h 41 min :s4, 2026-12-19 09:28, 2026-12-19 16:12
  section Gate sign-offs
  7 of 7 faults caught :milestone, 2026-12-19 01:08, 0m
  8 of 8 faults caught :milestone, 2026-12-19 03:17, 0m
  3 of 3 faults caught :milestone, 2026-12-19 09:27, 0m
  5 of 5 faults caught :milestone, 2026-12-19 15:47, 0m
  section Review
  Planner blocked, fixed in b79dde2 :crit, milestone, 2026-12-19 06:04, 0m
```

## Results

| Stage | Folder | Isolated harness | Loss score vs starting policy | Quarters behind it |
|---|---|---|---|---|
| 1 | `stage-1/` | passes stage 1 | 52.0 on seeds 0-5, 52.9 on seeds 6-19 | 20 (seeds 0-19) |
| 2 | `stage-2/` | passes stages 1 and 2 | 60.4 | 20 (seeds 0-19) |
| 3 | `stage-3/` | passes stages 1 to 3 | 65.0 standard, 75.9 shared, 77.6 staggered | 18 (seeds 0-5, 3 profiles) |
| 4 | `stage-4/` | passes stages 1 to 4 | 57.2 standard, 71.1 shared, 71.2 staggered, 66.9 interrupted | 24 (seeds 0-5, 4 profiles, real 1 s limit) |

The optimizer measured every score over HTTP with the kit's simulator for that stage
(`world_N`), with the audit on and `held.quarter_score` against the starting policy run as
a separate service. The judges play their own quarters, so their numbers will differ from these.

The service planner beat the starting policy on every quarter played. In stage 4 the
slowest request was 0.34 s.

## The dashboard

`GET /dashboard` on the stage-4 service, after one staggered quarter (seed 7, 8,619 calls).
Captured after the run, outside the room; the page itself is the factory's.

| Desktop, 1280 px | Phone, 390 px |
|---|---|
| ![Dashboard at 1280 px](docs/img/dashboard-1280.png) | ![Dashboard at 390 px](docs/img/dashboard-390.png) |

The page also handles the cases around the data: before a token is entered, and when the
token is not the ops token (the service answers 401 and the page says so in place).

| Wrong token, 1280 px | Before sign-in, 390 px |
|---|---|
| ![Dashboard after a wrong token](docs/img/dashboard-wrong-token-1280.png) | ![Dashboard before sign-in](docs/img/dashboard-signin-390.png) |

| Filtered to one ecosystem (`plain`), 1280 px | Service stopped, then Refresh, 1280 px |
|---|---|
| ![Dashboard filtered by ecosystem](docs/img/dashboard-filter-1280.png) | ![Dashboard when the service is down](docs/img/dashboard-offline-1280.png) |

On a wrong token or a lost service the page hides the whole fleet and keeps only the message,
as the stage-2 spec asks for the error state.

## What is here

| Path | What it is |
|---|---|
| `stage-1/` to `stage-4/` | one complete service per stage: `Dockerfile`, `RUN.md`, source (Python 3.12 standard library, durable journal) |
| `LEDGER.md` | the 190 obligations the lead pulled from the specs, the `[choice]` lines where a spec was silent, and the open risks R1 to R4 |
| `verify/` | the verifier's black-box tests, named by ledger line, and its reports |
| `sim/` | the optimizer's measurements against the judges' simulator |
| `mandates/` | the six seat mandates used for this run |
| `room.json` | the whole Band room, downloaded unchanged |
| `usage.json` | tokens per model, from `python -m harness usage` |
| `FACTORY.md` | how the factory works, what it cost, what it caught, what failed |

## Run a stage

Each `stage-N/RUN.md` builds and starts that stage's service, and opens the dashboard from
stage 2 on. For example:

```sh
cd stage-4
docker build -t exposure .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure
curl http://localhost:8080/health
```

One hand edit after the run: `stage-2/RUN.md` said `cd stage-1` (R1 in `LEDGER.md`); the owner
changed that line to `cd stage-2` on 21 Dec. No code was changed. The factory's original is
at tag `stage-2-final`.
