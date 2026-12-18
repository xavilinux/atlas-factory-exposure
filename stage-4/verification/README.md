# Stage 4 Independent Verification Suite (`stage-4/verification`)

Independent black-box acceptance, adverse, durability, upgrade, dashboard, and planner-quality checks derived from `Q:\brief\stage-1.md`, `Q:\brief\stage-2.md`, `Q:\brief\stage-3.md`, and `Q:\brief\stage-4.md`.

## Usage

All Node.js suites use built-in Node.js modules (Node 22+) and run either by auto-spawning `../src/server.js` with an isolated temporary `DATA_DIR`, or against an external service via `EXPOSURE_URL`:

```sh
node test_stage4_core.js
EXPOSURE_URL=http://127.0.0.1:8080 node test_stage4_core.js
```

## Suites

- `test_stage4_core.js`: Advisory amendments & withdrawals (`amended_day`, `withdrawn_day`, `409 withdrawn`, Rule 5 `fix_by` recalculation), late exploits (`since`, `409 before_publication`), acceptances (`accepted_until`, `overdue`, `weight=0`, Rule 4 exclusion, expiry), late scans (`-14` day window, `last_scan_day`, interval split/shift), `as_of` + `known` cutoff semantics, and failed upgrade replanning.
- `test_stage4_adverse_durability_upgrade.js`: Same-day moment ordering, token rotation + idempotency key retention, `GET /exposures` check order, 50-concurrent Stage 4 request storm, ungraceful `SIGKILL` crash/restart durability (including `409` idempotency replays and `as_of`+`known`), and Stage 1 / Stage 2 / Stage 3 / Stage 4 `_test/import` upgrades (including Stage 3 `min_scan_day` & `min_known_day` floors).
- `test_stage4_dashboard.py`: `GET /dashboard` self-containment and headless browser checks for Stage 4 summary/row states (accepted overdue exposures, amended `fix_by`, late `since` exploit, withdrawal refresh, ecosystem filter).
- `test_stage4_planner_quality.js`: Independent ecosystem version comparators, Stage 4 Rule 3 & Rule 4 hard-invariant verifier, quarter-loss comparison vs Stage 4 starting policy (with failed upgrades, acceptances, amendments), and max-scale latency checks.
