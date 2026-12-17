# Stage 2 Independent Verification Suite (`stage-2/verification`)

Independent black-box acceptance, adverse, durability, upgrade, dashboard, and planner-quality tests derived from `Q:\brief\stage-1.md` and `Q:\brief\stage-2.md`.

## Usage

All Node.js tests use built-in Node.js modules (Node 22+) and work either by auto-spawning `../src/server.js` with an isolated temporary `DATA_DIR`, or against an externally running instance (such as a Docker container) via `EXPOSURE_URL`:

```sh
node test_stage2_core.js
EXPOSURE_URL=http://127.0.0.1:8080 node test_stage2_core.js
```

## Suites

- `test_stage2_core.js`: Check-order contract, ecosystems (`plain`, `wren`, `heron`, `crane`), version syntax/ordering/equivalence/text-preservation, yanks, freezes, and multi-ecosystem slot sharing (Rules 3 & 4).
- `test_stage2_adverse_durability_upgrade.js` *(next milestone)*: Cumulative Stage 1 contract, token rotation + idempotency replay across rotation and 4xx errors, 50-concurrent load, ungraceful crash/restart durability, and Stage 1 export -> Stage 2 import upgrade.
- `test_dashboard.py` *(next milestone)*: `GET /dashboard` self-containment and headless browser DOM/interaction verification for all required `data-testid` elements.
- `test_planner_quality.js` *(next milestone)*: Independent Stage 2 starting-policy reference + hard-invariant checker and multi-scenario quarter-loss comparison & scale latency checks.
