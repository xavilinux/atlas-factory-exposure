'use strict';

const assert = require('assert');
const { State } = require('../src/state');
const { planOptimized, planBaseline } = require('../src/planner');
const { compareVersionTuples, versionInRanges } = require('../src/validate');

// Deterministic PRNG (Mulberry32)
function makeRng(seed) {
  let a = seed >>> 0;
  return function rng() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

// Verify hard invariants (Rules 3 & 4 of §1) on any plan
function verifyPlanInvariants(state, day, slots, upgrades) {
  assert(upgrades.length <= slots, `Upgrades ${upgrades.length} > slots ${slots}`);
  const dayDow = Number(day % 7n);
  const seen = new Set();

  for (const u of upgrades) {
    const dep = state.deployments.get(u.deployment_id);
    assert(dep, `Unknown deployment ${u.deployment_id}`);
    assert((dep.windowMask & (1 << dayDow)) !== 0, `Deployment ${u.deployment_id} not in window on day ${day}`);
    const cur = dep.packages.get(u.package);
    assert(cur, `Deployment ${u.deployment_id} does not run ${u.package}`);
    const rels = state.releasesByPkg.get(u.package);
    assert(rels && rels.has(u.version), `Unreleased version ${u.package}@${u.version}`);
    const rel = rels.get(u.version);
    assert(compareVersionTuples(rel.tuple, cur.tuple) > 0, `Target ${u.version} not newer than ${cur.version}`);
    const key = u.deployment_id + '\0' + u.package;
    assert(!seen.has(key), `Duplicate upgrade for ${key}`);
    seen.add(key);
  }

  // Rule 4: if upgrades.length < slots, NO remaining allowed upgrade may close an open exposure
  if (upgrades.length < slots) {
    for (const [depId, expMap] of state.exposuresByDep.entries()) {
      const dep = state.deployments.get(depId);
      if ((dep.windowMask & (1 << dayDow)) === 0) continue;
      for (const exp of expMap.values()) {
        const key = depId + '\0' + exp.package;
        if (seen.has(key)) continue;
        const cur = dep.packages.get(exp.package);
        const adv = state.advisories.get(exp.advisory_id);
        const rels = state.getSortedReleases(exp.package) || [];
        for (const r of rels) {
          if (compareVersionTuples(r.tuple, cur.tuple) > 0 && !versionInRanges(r.tuple, adv.ranges)) {
            assert.fail(`Rule 4 violated on day ${day}: ${key} had closeable exposure ${exp.advisory_id} via ${r.version} while upgrades=${upgrades.length} < slots=${slots}`);
          }
        }
      }
    }
  }
}

// Compute daily fleet risk after carrying out upgrades on day d
function computeDayLoss(state, day) {
  let loss = 0n;
  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    const dep = state.deployments.get(depId);
    const crit = BigInt(dep.criticality);
    for (const exp of expMap.values()) {
      const adv = state.advisories.get(exp.advisory_id);
      let w = crit * BigInt(adv.severity);
      if (adv.exploited_day !== null && adv.exploited_day <= day) w *= 10n;
      if (day > exp.fix_by) w *= 5n;
      loss += w;
    }
  }
  return loss;
}

// Generate a deterministic scenario script (events per day) so both policies face the EXACT same events!
function generateScenario(cfg) {
  const rng = makeRng(cfg.seed);
  const teams = [];
  for (let i = 0; i < cfg.numTeams; i++) {
    teams.push({ team_id: `t${i}`, token: `tok-t${i}` });
  }

  const windowPresets = cfg.windowPresets || [
    [0], [1], [2], [3], [4], [5], [6],
    [0, 3], [1, 4], [2, 5], [0, 2, 4],
    [0, 1, 2, 3, 4], [0, 1, 2, 3, 4, 5, 6],
  ];

  const deployments = [];
  for (let i = 0; i < cfg.numDeps; i++) {
    const crit = cfg.critFn ? cfg.critFn(i, rng) : (1 + Math.floor(rng() * 5));
    const wins = cfg.winFn ? cfg.winFn(i, rng) : pick(rng, windowPresets);
    deployments.push({
      deployment_id: `d${String(i).padStart(3, '0')}`,
      team_id: `t${i % cfg.numTeams}`,
      criticality: crit,
      windows: wins,
    });
  }

  const packages = [];
  for (let p = 0; p < cfg.numPkgs; p++) {
    packages.push(`pkg-${String(p).padStart(3, '0')}`);
  }

  // Releases: initial versions on day 0, plus newer versions released over time
  const pkgVersions = new Map();
  const eventsByDay = Array.from({ length: cfg.days }, () => ({
    releases: [],
    advisories: [],
    exploits: [],
    changes: [],
    slots: 0,
  }));

  for (const pkg of packages) {
    const vers = [];
    const totalRels = cfg.relsPerPkg || 10;
    for (let r = 0; r < totalRels; r++) {
      const ver = `1.${r}.0`;
      const day = r < 3 ? 0 : Math.floor(rng() * Math.min(cfg.days, Math.floor(cfg.days * 0.85)));
      vers.push({ version: ver, day });
      eventsByDay[day].releases.push({ package: pkg, version: ver });
    }
    pkgVersions.set(pkg, vers);
  }

  // Initial deployment scans on day 0
  const initialScans = [];
  for (const dep of deployments) {
    const chosen = new Set();
    const count = Math.min(cfg.pkgsPerDep, packages.length);
    while (chosen.size < count) {
      chosen.add(pick(rng, packages));
    }
    const pkgs = [];
    for (const pkg of chosen) {
      const day0Vers = pkgVersions.get(pkg).filter((v) => v.day === 0);
      const v = pick(rng, day0Vers);
      pkgs.push({ package: pkg, version: v.version });
    }
    initialScans.push({ deployment_id: dep.deployment_id, packages: pkgs });
  }

  // Advisories and scheduled exploits
  let advCounter = 0;
  for (let a = 0; a < cfg.numAdvs; a++) {
    const pkg = pick(rng, packages);
    const vers = pkgVersions.get(pkg);
    const pubDay = Math.floor(rng() * Math.floor(cfg.days * 0.85));
    const maxRelIdx = vers.length - 1;

    let ranges;
    if (cfg.regressionTraps && rng() < 0.4 && maxRelIdx >= 5) {
      // Regression trap: A1 affects [1.0.0, 1.3.0), while another advisory affects [1.3.0, 1.6.0)
      const split = 2 + Math.floor(rng() * (maxRelIdx - 4));
      const fixed2 = Math.min(maxRelIdx, split + 2);
      ranges = [{ introduced: `1.${split}.0`, fixed: `1.${fixed2}.0` }];
    } else {
      const introIdx = rng() < 0.3 ? null : Math.floor(rng() * Math.max(1, maxRelIdx - 2));
      const fixedIdx = introIdx === null
        ? 1 + Math.floor(rng() * maxRelIdx)
        : Math.min(maxRelIdx, introIdx + 1 + Math.floor(rng() * (maxRelIdx - introIdx)));
      ranges = [{
        introduced: introIdx === null ? null : `1.${introIdx}.0`,
        fixed: rng() < 0.05 ? null : `1.${fixedIdx}.0`,
      }];
    }

    const sev = cfg.sevFn ? cfg.sevFn(rng) : (20 + Math.floor(rng() * 81));
    const lik = cfg.likFn ? cfg.likFn(rng) : (rng() < 0.2 ? (400 + Math.floor(rng() * 600)) : Math.floor(rng() * 150));
    const advId = `A${String(advCounter++).padStart(4, '0')}`;

    eventsByDay[pubDay].advisories.push({
      advisory_id: advId,
      package: pkg,
      ranges,
      severity: sev,
      likelihood: lik,
    });

    // Trigger exploitation probabilistically based on likelihood
    if (!cfg.noExploits) {
      const p = lik / 1000;
      const horizon = cfg.exploitHorizon || 60;
      const dailyP = 1 - Math.pow(1 - Math.min(p, 0.999), 1 / horizon);
      for (let d = pubDay; d < cfg.days; d++) {
        if (rng() < dailyP) {
          eventsByDay[d].exploits.push(advId);
          break;
        }
      }
    }
  }

  // Optional mid-quarter deployment changes
  if (cfg.includeChanges) {
    for (let c = 0; c < Math.floor(deployments.length / 3); c++) {
      const dep = pick(rng, deployments);
      const day = 10 + Math.floor(rng() * (cfg.days - 20));
      eventsByDay[day].changes.push({
        deployment_id: dep.deployment_id,
        criticality: 1 + Math.floor(rng() * 5),
        windows: pick(rng, windowPresets),
      });
    }
  }

  for (let d = 0; d < cfg.days; d++) {
    eventsByDay[d].slots = cfg.slotsFn(d);
  }

  return {
    resetBody: {
      teams,
      deployments,
      feed_token: 'tok-feed',
      scanner_token: 'tok-scan',
      ops_token: 'tok-ops',
    },
    initialScans,
    eventsByDay,
    days: cfg.days,
  };
}

function runSimulation(scenario, policyFn, checkInvariants = true) {
  const state = new State();
  state.applyReset(scenario.resetBody);

  // Day 0 releases before initial scans
  for (const r of scenario.eventsByDay[0].releases) {
    state._mutateRelease({ package: r.package, version: r.version, day: 0n });
  }
  for (const s of scenario.initialScans) {
    state._mutateScan(s.deployment_id, 0n, s.packages);
  }

  let totalLoss = 0n;
  let maxPlanMs = 0;
  let totalPlanMs = 0;

  for (let d = 0; d < scenario.days; d++) {
    const dayBig = BigInt(d);
    const ev = scenario.eventsByDay[d];

    if (d > 0) {
      for (const r of ev.releases) {
        state._mutateRelease({ package: r.package, version: r.version, day: dayBig });
      }
    }
    for (const a of ev.advisories) {
      state._mutateAdvisory({ ...a, day: dayBig });
    }
    for (const advId of ev.exploits) {
      state._mutateAdvisoryExploited(advId, dayBig);
    }
    for (const ch of ev.changes) {
      state._mutateChange(ch.deployment_id, {
        day: dayBig,
        criticality: ch.criticality,
        windows: ch.windows,
      });
    }

    const t0 = performance.now();
    const upgrades = policyFn(state, dayBig, ev.slots);
    const elapsed = performance.now() - t0;
    if (elapsed > maxPlanMs) maxPlanMs = elapsed;
    totalPlanMs += elapsed;

    if (checkInvariants) {
      verifyPlanInvariants(state, dayBig, ev.slots, upgrades);
    }

    state._mutatePlan(dayBig, ev.slots, upgrades);

    // Apply upgrades via scanner on the same day (§10)
    const byDep = new Map();
    for (const u of upgrades) {
      if (!byDep.has(u.deployment_id)) byDep.set(u.deployment_id, []);
      byDep.get(u.deployment_id).push(u);
    }
    for (const [depId, upgs] of byDep.entries()) {
      const dep = state.deployments.get(depId);
      const nextPkgs = new Map();
      for (const [pkg, info] of dep.packages.entries()) {
        nextPkgs.set(pkg, info.version);
      }
      for (const u of upgs) {
        nextPkgs.set(u.package, u.version);
      }
      const pkgList = Array.from(nextPkgs.entries()).map(([pkg, version]) => ({ package: pkg, version }));
      state._mutateScan(depId, dayBig, pkgList);
    }

    totalLoss += computeDayLoss(state, dayBig);
  }

  return {
    totalLoss,
    maxPlanMs,
    avgPlanMs: totalPlanMs / scenario.days,
  };
}

const scenarios = [
  {
    name: '1. Realistic mixed fleet (90d)',
    seed: 101, numTeams: 10, numDeps: 100, numPkgs: 50, pkgsPerDep: 15, relsPerPkg: 12,
    numAdvs: 200, days: 90, slotsFn: () => 15,
  },
  {
    name: '2. Sparse windows + overdue cliffs (90d)',
    seed: 202, numTeams: 8, numDeps: 80, numPkgs: 40, pkgsPerDep: 12, relsPerPkg: 10,
    numAdvs: 180, days: 90, slotsFn: () => 12,
    windowPresets: [[0], [1], [2], [3], [4], [5], [6], [0, 1, 2, 3, 4, 5, 6]],
    sevFn: (rng) => (rng() < 0.4 ? (90 + Math.floor(rng() * 11)) : (60 + Math.floor(rng() * 30))),
  },
  {
    name: '3. Heavy congestion (90d)',
    seed: 303, numTeams: 10, numDeps: 120, numPkgs: 40, pkgsPerDep: 15, relsPerPkg: 10,
    numAdvs: 220, days: 90, slotsFn: () => 6,
  },
  {
    name: '4. Multi-advisory stacking & regression traps (90d)',
    seed: 404, numTeams: 6, numDeps: 80, numPkgs: 20, pkgsPerDep: 12, relsPerPkg: 15,
    numAdvs: 250, days: 90, slotsFn: () => 10, regressionTraps: true,
  },
  {
    name: '5. High-likelihood exploit waves (90d)',
    seed: 505, numTeams: 10, numDeps: 100, numPkgs: 40, pkgsPerDep: 12, relsPerPkg: 10,
    numAdvs: 200, days: 90, slotsFn: () => 10, exploitHorizon: 30,
    likFn: (rng) => (rng() < 0.25 ? (700 + Math.floor(rng() * 301)) : Math.floor(rng() * 30)),
  },
  {
    name: '6. Zero-exploit deterministic quarter (90d)',
    seed: 606, numTeams: 10, numDeps: 100, numPkgs: 50, pkgsPerDep: 15, relsPerPkg: 12,
    numAdvs: 200, days: 90, slotsFn: () => 12, noExploits: true,
  },
  {
    name: '7. Weekend freeze + deployment changes (90d)',
    seed: 707, numTeams: 10, numDeps: 100, numPkgs: 40, pkgsPerDep: 15, relsPerPkg: 12,
    numAdvs: 200, days: 90, slotsFn: (d) => ((d % 7 === 5 || d % 7 === 6) ? 0 : 14),
    includeChanges: true,
  },
  {
    name: '8. MAX-SCALE stress (300 deps, 100 pkgs, 3000 rels, 600 advs, 180d)',
    seed: 808, numTeams: 20, numDeps: 300, numPkgs: 100, pkgsPerDep: 30, relsPerPkg: 30,
    numAdvs: 600, days: 180, slotsFn: () => 30, includeChanges: true,
  },
];

// Single-day multi-exposure + newest-safe-version greedy (intermediate alternative for comparison)
function planSingleDayBundle(state, planDay, slots) {
  if (slots <= 0) return [];
  const planDow = Number(planDay % 7n);
  const items = [];
  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    const dep = state.deployments.get(depId);
    if (!dep || (dep.windowMask & (1 << planDow)) === 0) continue;
    const byPkg = new Map();
    for (const exp of expMap.values()) {
      if (!byPkg.has(exp.package)) byPkg.set(exp.package, []);
      byPkg.get(exp.package).push(exp);
    }
    for (const [pkg, exps] of byPkg.entries()) {
      const cur = dep.packages.get(pkg);
      const rels = state.getSortedReleases(pkg) || [];
      const advs = state.advisoriesByPkg.get(pkg) || [];
      let bestV = null;
      let bestNet = -Infinity;
      for (let i = rels.length - 1; i >= 0; i--) {
        const r = rels[i];
        if (compareVersionTuples(r.tuple, cur.tuple) <= 0) break;
        let closed = 0;
        let closedW = 0;
        const openIds = new Set();
        for (const e of exps) {
          openIds.add(e.advisory_id);
          const a = state.advisories.get(e.advisory_id);
          if (!versionInRanges(r.tuple, a.ranges)) {
            closed++;
            closedW += dep.criticality * a.severity *
              (a.exploited_day !== null && a.exploited_day <= planDay ? 10 : 1) *
              (planDay > e.fix_by ? 5 : 1);
          }
        }
        if (closed === 0) continue;
        let openW = 0;
        for (const a of advs) {
          if (!openIds.has(a.advisory_id) && versionInRanges(r.tuple, a.ranges)) {
            openW += dep.criticality * a.severity *
              (a.exploited_day !== null && a.exploited_day <= planDay ? 10 : 1);
          }
        }
        const net = closedW - openW;
        if (net > bestNet) {
          bestNet = net;
          bestV = r.version;
        }
      }
      if (bestV) items.push({ deployment_id: depId, package: pkg, version: bestV, score: bestNet });
    }
  }
  items.sort((a, b) => (b.score - a.score) || (a.deployment_id < b.deployment_id ? -1 : a.deployment_id > b.deployment_id ? 1 : (a.package < b.package ? -1 : 1)));
  return items.slice(0, slots).map(({ deployment_id, package: p, version }) => ({ deployment_id, package: p, version }));
}

console.log('=== Stage 1 Planner Benchmark: Optimized Flow vs 1-Day Bundle vs §14 Baseline ===\n');
let allBetterThanBase = true;
let allBetterThanGreedy = true;

for (const cfg of scenarios) {
  const scenario = generateScenario(cfg);
  const base = runSimulation(scenario, planBaseline, true);
  const greedy = runSimulation(scenario, planSingleDayBundle, true);
  const opt = runSimulation(scenario, planOptimized, true);
  const redVsBase = Number(base.totalLoss - opt.totalLoss) / Number(base.totalLoss) * 100;
  const redVsGreedy = Number(greedy.totalLoss - opt.totalLoss) / Number(greedy.totalLoss) * 100;
  console.log(cfg.name);
  console.log(`  §14 Baseline  : ${base.totalLoss.toString().padStart(14)}  (avg ${base.avgPlanMs.toFixed(2)} ms, max ${base.maxPlanMs.toFixed(2)} ms)`);
  console.log(`  1-Day Bundle  : ${greedy.totalLoss.toString().padStart(14)}  (avg ${greedy.avgPlanMs.toFixed(2)} ms, max ${greedy.maxPlanMs.toFixed(2)} ms)`);
  console.log(`  Multi-Day Flow: ${opt.totalLoss.toString().padStart(14)}  (avg ${opt.avgPlanMs.toFixed(2)} ms, max ${opt.maxPlanMs.toFixed(2)} ms)`);
  console.log(`  Gain vs Base  : ${redVsBase >= 0 ? '-' : '+'}${Math.abs(redVsBase).toFixed(2)}% | Gain vs 1-Day Bundle: ${redVsGreedy >= 0 ? '-' : '+'}${Math.abs(redVsGreedy).toFixed(2)}%\n`);
  if (opt.totalLoss >= base.totalLoss) allBetterThanBase = false;
  if (opt.totalLoss >= greedy.totalLoss) allBetterThanGreedy = false;
  assert(opt.maxPlanMs < 500, `Planner exceeded 500ms budget (${opt.maxPlanMs.toFixed(1)}ms) in ${cfg.name}`);
}

assert(allBetterThanBase, 'Optimized planner must beat baseline on every benchmark scenario');
assert(allBetterThanGreedy, 'Optimized planner must beat 1-day bundle greedy on every benchmark scenario');
console.log('ALL 8 SCENARIOS PASSED INVARIANTS AND BEAT BOTH §14 BASELINE AND 1-DAY BUNDLE!');
