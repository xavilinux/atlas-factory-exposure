# Exposure — Stage 4

## Build and Run (Docker)

From the `stage-4` directory, build the image and start the service:

```sh
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

To verify the service is healthy:

```sh
curl -fsS http://127.0.0.1:8080/health
```

The operations dashboard is served at `http://127.0.0.1:8080/dashboard` with no external dependencies.

Persistent state (snapshots and write-ahead log) is stored inside the container at `/app/data` (configurable via `DATA_DIR`) and survives ungraceful container restarts.

## Run Locally (Node.js 22+)

```sh
PORT=8080 DATA_DIR=./data node src/server.js
```

## Local Tests & Planner Benchmark

```sh
node test/test_versions.js
node test/test_contract.js
node test/test_adverse.js
node test/test_dashboard.js
node test/test_stage3.js
node test/test_stage4.js
node test/bench_planner.js
```
