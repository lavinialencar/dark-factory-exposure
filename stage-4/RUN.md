# Exposure (stage 4) — build and run

Needs only Docker. No manual setup; the image has no dependencies beyond
Python 3.12 (standard library only), and nothing is fetched at run time.

## Build and start (from a fresh clone)

```sh
cd stage-4
docker build -t exposure .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure
```

Check it: `curl http://localhost:8080/health` returns `200`.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | TCP port the service listens on (0.0.0.0) |
| `DATA_DIR` | `/data` | Directory for the durable journal; created if missing |
| `PLAN_POLICY` | unset | unset = default planner; `start` = the baseline policy |

## State and restarts

State is an append-only, fsynced journal under `/data`. It survives
`docker restart` and `docker kill` of the same container with no volume at all
(the container's writable layer is kept). Use a named volume (`-v exposure-data:/data`,
as above) to keep state across `docker rm` and re-creation too. Without `-v`
the service still works; state is then tied to that container.

To start clean, remove the volume: `docker volume rm exposure-data`.

## Dashboard

Open `http://localhost:8080/dashboard` (use the port you mapped). The page is
served by the service itself, needs no login to load, and fetches nothing from
any other host.

1. Paste the ops token (the `ops_token` given at reset) into **Ops token**.
2. Press **Open**. The summary and the first 50 open exposures appear.
3. Use **Ecosystem** to filter and **Refresh** to read the fleet again; both
   keep the token you opened with.

Each exposure row also lists the top-level packages it comes in through (`via ...`)
and, when a team has accepted the risk, `risk accepted until day N`. An accepted
exposure still shows state `open` unless its advisory is exploited.

Any other token (unknown, team, feed or scanner) shows an error and no fleet data.

## Determinism

The image sets `PYTHONHASHSEED=0`, so the planner makes the same choices in every
process. If you run the service outside Docker, set it yourself:
`PYTHONHASHSEED=0 python3 -u service/main.py`.
