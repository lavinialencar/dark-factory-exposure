# Dark Factory, exposure track

A six-seat Band factory built all four stages of the exposure service from one dispatch.
No human message reached the room after it.

Video of the room at work (1:09): https://youtu.be/x1KYoFE9gZM

| Stage | Folder | Isolated harness | Loss score vs starting policy (lead's audited run) |
|---|---|---|---|
| 1 | `stage-1/` | passes stage 1 | about 52.9 |
| 2 | `stage-2/` | passes stages 1 and 2 | 60.4 |
| 3 | `stage-3/` | passes stages 1 to 3 | 65.0 standard, 75.9 shared, 77.6 staggered |
| 4 | `stage-4/` | passes stages 1 to 4 | 57.2 standard, 71.1 shared, 71.2 staggered, 66.9 interrupted |

The service planner beat the starting policy on every quarter played. In stage 4 the
slowest request was 0.34 s.

## The dashboard

`GET /dashboard` on the stage-4 service, after one staggered quarter (seed 7, 8,619 calls).
Captured after the run, outside the room; the page itself is the factory's.

| Desktop, 1280 px | Phone, 390 px |
|---|---|
| ![Dashboard at 1280 px](docs/img/dashboard-1280.png) | ![Dashboard at 390 px](docs/img/dashboard-390.png) |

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

Known issue: `stage-2/RUN.md` says `cd stage-1` (R1 in `LEDGER.md`). Use `cd stage-2`.
