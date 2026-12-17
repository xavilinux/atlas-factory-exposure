# Stage 3 Independent Verification Suite (`stage-3/verification`)

Independent black-box acceptance, adverse, durability, upgrade, dashboard, and planner-quality tests derived from `Q:\brief\stage-1.md`, `Q:\brief\stage-2.md`, and `Q:\brief\stage-3.md`.

## Usage

All Node.js tests use built-in Node.js modules (Node 22+) and work either by auto-spawning `../src/server.js` with an isolated temporary `DATA_DIR`, or against an externally running instance (such as a Docker container) via `EXPOSURE_URL`:

```sh
node test_stage3_core.js
EXPOSURE_URL=http://127.0.0.1:8080 node test_stage3_core.js
```

## Suites

- `test_stage3_core.js`: Cumulative check-order contract, ecosystems & version equivalence, `POST /releases` `requires` validation & emission, `via` top-level reachability (chains, diamonds, cycles, cross-ecosystem, unmet requirements, yanks), `as_of` temporal queries across `/exposures`, `/summary`, `/deployments/{id}`, and Stage 3 Plans Rule 3 & Rule 4 (co-upgrades, broken pre-existing requirements, slot sharing).
- `test_stage3_adverse_durability_upgrade.js`: Token rotation & idempotency replay (including 4xx and `requires`), 50-concurrent load storm, ungraceful `SIGKILL` crash/restart durability preserving `requires`/`via`/`as_of` history, and Stage 1 -> Stage 3, Stage 2 -> Stage 3, Stage 3 -> Stage 3 state import/export (`min_as_of_day` floor and verbatim idempotency replay).
- `test_dashboard.py`: `GET /dashboard` self-containment and headless browser DOM/interaction verification for all required `data-testid` elements (`python test_dashboard.py`).
- `test_planner_quality.js`: Independent Stage 3 starting-policy reference + exact Rule 3/4 hard-invariant checker and multi-scenario quarter-loss comparison & max-scale latency checks.
