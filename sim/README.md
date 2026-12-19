# sim/ — quarter loss measurement (ledger L74, L85, L86)

## Source of truth

The judges' simulator `kit/challenges/exposure/test/world_1.py` and scorer `held.py` are the
source of truth. `world_run.py` starts local copies of the service (one per `PLAN_POLICY`),
plays `world_1.make_quarter(seed)` quarters over HTTP with `world_1.World(...).play()`, runs
`world_1.audit`, and prints the loss, `held.quarter_score(loss, start_loss)` (with the `start`
policy as `start_loss`) and the slowest request.

```
kit/.venv/bin/python sim/world_run.py --service stage-1/service \
    --policies start,default --seeds 0-9 [--sizes largest] [--port 18100]
```

## Loss, as the spec defines it (§11, with §3, §8, §9, §10)

```
weight(e, d) = criticality(dep, d) * severity(adv)
             * (10 if exploited_day(adv) <= d else 1)      # §11
             * (5  if d > fix_by(e)          else 1)       # §11, §9
fix_by(e)    = opened_day + 7 | 30 | 90 | 180 for severity >= 90 | 70-89 | 40-69 | < 40   # §9
loss         = sum over the quarter's days d of sum of weight(e, d) over the exposures e
               that hold once day d's plan has been carried out               # §11
```

An exposure holds while the deployment runs the advisory's package at a version inside one of
its ranges (§1.2). It opens on the day that starts and gets a new fix_by if it reopens (§9).
`criticality(dep, d)` is the value after changes on or before d (§8). World_1 counts loss on
what truly runs: a plan's upgrades are applied the same day, and the scanner reports them on
the next day.

## Own spec-only simulator (secondary)

`core.py`, `gen.py`, `policies.py`, `run.py` is a pure-Python model written from the spec
text before the judges' simulator was found. It has 11 scenario profiles, including
adversarial ones (scarce/zero slots, weekly windows, chained ranges that make §14 thrash,
backports with multi-range advisories, unreleased fixes, drift and changes). It also has a
rule 3/4 validator on every plan (`core.validate_plan`). `python3 run.py --seeds 30`.

## Policies measured

- `start`: §14 exactly (service `PLAN_POLICY=start`, sim `policies.baseline`).
- `default`: the service's policy at commit 614b827.
- `rec_newest` (proposed): see the note to builder in the room and `scratch/service/planner.py`
  `make_param(tie="newest")`.

## Results (world_1, mean held.quarter_score vs `start`)

| seeds | start | default @614b827 | proposed (= default @353738b) | proposed, penalty 1 |
|---|---|---|---|---|
| 0-5   | 0 | 43.68 | 51.97 (6/6 better) | 52.00 |
| 6-19  | 0 | 43.56 | 52.87 (14/14 better) | 52.74 |
| largest() 0-1 | 0 | 44.05 | 54.65 | |

Slowest request on any run: 0.39 s (start, local Mac). Audit was clean on every quarter.
Committed service 353738b reproduces the reference losses exactly (seeds 1-6 checked).
Raw output: `scratch/r1.json` .. `scratch/r4.txt`, `scratch/r_large.json`.

## Stage 2 (world_2), `sim/s2/`

`s2/fake.py` is an in-process stand-in service played by `world_2.World`; world_2 still checks
rules 3/4 in slots and counts truth loss. `s2/policies2.py` holds start (L125) and the group
planner. Over HTTP + audit (`world_run.py --stage=2`), mean quarter_score vs start:

| seeds | c7a361f (builder's first grouping) | 8eab7d0 (group rule + riders) |
|---|---|---|
| 0-7  | 60.17 | 61.09 |
| 0-19 | | 60.40 (audit clean, slowest 0.29 s) |

Stage-2 start losses over HTTP equal the in-process reference exactly (seeds 0-7).
A naive stage-1 port scores 53.5 in-process. Raw: `s2/http_c7a361f.json`, `s2/http_8eab7d0.json`.

## Stage 3 (world_3), `sim/s3/`

`s3/fake3.py` + `s3/policies3.py` (start per L151, bundle planner), `s3/run3.py`. Over HTTP with
world_3 audit against d6664cc, seeds 0-5, limit relaxed to 30 s because this Mac's load average
was 30-100 from unrelated work (loss only; timing must come from the container / isolated
harness). Mean quarter_score vs start:

| profile | default @ d6664cc | my bundle planner (in-process) |
|---|---|---|
| standard  | 63.38 | 58.4 |
| shared    | 75.27 | 72.0 |
| staggered | 76.40 | 72.3 |

Audit clean on all 18 quarters. PLAN_POLICY=start equals my independent reference exactly on
seeds 0-2 of every profile. Raw: `s3/http_d6664cc_<profile>.{txt,json}`.

Candidate f8fec2a, same sweep (limit 30 s, load 9-12): standard 64.90, shared 75.92, staggered
77.62; audit clean on all 18 quarters; start losses identical to d6664cc and the reference.
Slowest request seen 1.46 s (shared seed 4, plan) under load ~12; not a container measurement.
Raw: `s3/http_f8fec2a_<profile>.{txt,json}`.

### Stage 3 candidate b79dde2 (deterministic planner), seeds 0-5, HTTP + audit, limit 30 s

| profile | default vs start | slowest |
|---|---|---|
| standard | 65.00 | 0.19 s |
| shared | 75.90 | 0.18 s |
| staggered | 77.62 | 0.21 s |

Losses for default are identical with PYTHONHASHSEED unset and with PYTHONHASHSEED=7, on all 18 quarters.
Start matches the reference losses in sim/s3/ref_seeds0-2.txt exactly. No audit breaks.

## Stage 4 (sim/s4)

Loss (spec stage-4 §11 changes, world_4.risk with truth=True): weight(d) = criticality(d) x
severity on day d x (10 if exploitation truly began <= d, a late flag counting from `since`)
x (5 if d > fix_by, fix_by from the severity on d) and 0 on a day the exposure is accepted.

- `fake4.py`: in-process stand-in played by world_4 (rules, failed upgrades, late reports,
  acceptances, truth loss all from the kit). Exposures follow moments: a late scan opens an
  exposure when the advisory came to cover that version; a version change at a moment the
  new version is not covered closes the old exposure. `fakecheck.py` compares its open
  exposures (opened_day, fix_by) with world_4's account every day: no mismatch on 15 quarters.
- `policies4.start`: L186 (the L151 policy without exposures accepted on the plan's day).
  Equals builder's PLAN_POLICY=start (3d57277) over HTTP on all 24 quarters, seeds 0-5 x 4 profiles.
- r1-r4 in-process sweeps were run before the moment fixes, so their start losses are slightly
  off (relative comparisons between variants still hold); see http_*.txt for real numbers.

### HTTP + audit, seeds 0-5, limit 30 s (machine load 10-35): builder 3d57277 default vs start

| profile | score |
|---|---|
| standard | 57.23 |
| shared | 71.10 |
| staggered | 71.15 |
| interrupted | 66.90 |

### Stage 4 candidate 7a12204: HTTP + audit, real 1 s limit, seeds 0-5, 1-minute load 2.5-3.5

| profile | default vs start | slowest request | full volume (seed 0): slowest plan / other |
|---|---|---|---|
| standard | 57.23 | 0.34 s | 0.156 s / 0.149 s |
| shared | 71.10 | 0.22 s | 0.138 s / 0.209 s |
| staggered | 71.15 | 0.21 s | 0.166 s / 0.064 s |
| interrupted | 66.90 | 0.32 s | 0.175 s / 0.027 s |

Losses for start and default are identical to 3d57277 on all 48 runs (planner.py unchanged).
Exploitation-term patch (lik_planner.patch, LIK_WEIGHT 0.5) on 3d57277: total loss -1.6% / -0.7%
/ -2.3% / -1.8%, worse on 6 of 24 quarters; below lead's 3% bar, not proposed.
