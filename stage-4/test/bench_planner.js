'use strict';

const assert = require('assert');
const { State, makePkgKey } = require('../src/state');
const { planOptimized, planBaseline, isDeploymentEcoValid } = require('../src/planner');
const { parseVersion, compareVersions, versionInRange, versionInRanges } = require('../src/versions');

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

function makeVersion(eco, major, minor, patch) {
  if (eco === 'plain') return `${major}.${minor}.${patch}`;
  if (eco === 'wren') return patch === 0 ? `${major}.${minor}.0-rc.1` : `${major}.${minor}.${patch}`;
  if (eco === 'heron') return patch === 0 ? `${major}.${minor}` : `${major}.${minor}.${patch}`;
  return patch === 0 ? `${major}.${minor}~rc1-1` : `${major}.${minor}-${patch}`;
}

function countPlanSlots(upgrades) {
  const shared = new Set();
  let count = 0;
  for (const u of upgrades) {
    if (u.ecosystem === 'plain') {
      count++;
    } else {
      const parsed = parseVersion(u.ecosystem, u.version);
      const sk = u.ecosystem + '\0' + u.package + '\0' + parsed.canonKey;
      if (!shared.has(sk)) {
        shared.add(sk);
        count++;
      }
    }
  }
  return count;
}

// Independent Stage 3 Rule 3 & Rule 4 verifier
function verifyPlanInvariants(state, day, slots, upgrades) {
  const dayDow = Number(day % 7n);
  const seen = new Set();
  const byDepEco = new Map(); // `${depId}\0${eco}` -> Map<pkgName, Release>

  for (const u of upgrades) {
    const dep = state.deployments.get(u.deployment_id);
    assert(dep, `Unknown deployment ${u.deployment_id}`);
    assert((dep.windowMask & (1 << dayDow)) !== 0, `Deployment ${u.deployment_id} not in window on day ${day}`);
    assert(!state.isDeploymentFrozenOn(dep, day), `Deployment ${u.deployment_id} is FROZEN on day ${day}`);

    const pkgKey = makePkgKey(u.ecosystem, u.package);
    const cur = dep.packages.get(pkgKey);
    assert(cur, `Deployment ${u.deployment_id} does not run ${u.ecosystem} ${u.package}`);

    const parsed = parseVersion(u.ecosystem, u.version);
    assert(parsed, `Invalid version ${u.version} for ${u.ecosystem}`);
    const rels = state.releasesByPkg.get(pkgKey);
    assert(rels && rels.has(parsed.canonKey), `Unreleased version ${u.ecosystem} ${u.package}@${u.version}`);
    const rel = rels.get(parsed.canonKey);
    assert.strictEqual(rel.version, u.version, `Upgrade must use exact released spelling ${rel.version}, got ${u.version}`);
    assert.strictEqual(rel.yanked_day, null, `Upgrade to YANKED release ${u.ecosystem} ${u.package}@${u.version}`);
    assert(compareVersions(rel.parsed, cur.parsed) > 0, `Target ${u.version} not newer than ${cur.version}`);

    const dpKey = u.deployment_id + '\0' + pkgKey;
    assert(!seen.has(dpKey), `Duplicate upgrade for ${dpKey}`);
    seen.add(dpKey);

    const deKey = u.deployment_id + '\0' + u.ecosystem;
    let m = byDepEco.get(deKey);
    if (!m) { m = new Map(); byDepEco.set(deKey, m); }
    m.set(u.package, rel);
  }

  // Stage 3 Rule 3 sentence 3: check every requirement of and on every upgraded package
  for (const [deKey, upgMap] of byDepEco.entries()) {
    const [depId, eco] = deKey.split('\0');
    const dep = state.deployments.get(depId);
    assert(
      isDeploymentEcoValid(state, dep, eco, upgMap),
      `Stage 3 Rule 3 violated on day ${day} for deployment ${depId} eco ${eco}`
    );
  }

  const usedSlots = countPlanSlots(upgrades);
  assert(usedSlots <= slots, `Used slots ${usedSlots} > allowed slots ${slots}`);

  // Stage 3 Rule 4 check (single-upgrade check fast; full multi-upgrade verified via solver in unit tests)
  if (usedSlots < slots) {
    for (const [depId, expMap] of state.exposuresByDep.entries()) {
      const dep = state.deployments.get(depId);
      if ((dep.windowMask & (1 << dayDow)) === 0) continue;
      if (state.isDeploymentFrozenOn(dep, day)) continue;
      for (const exp of expMap.values()) {
        const dpKey = depId + '\0' + exp.pkgKey;
        if (seen.has(dpKey)) continue;
        const cur = dep.packages.get(exp.pkgKey);
        const adv = state.advisories.get(exp.advisory_id);
        const rels = state.getSortedReleases(exp.pkgKey) || [];
        const deKey = depId + '\0' + exp.ecosystem;
        const baseMap = byDepEco.get(deKey) || new Map();
        for (const r of rels) {
          if (r.yanked_day !== null) continue;
          if (compareVersions(r.parsed, cur.parsed) <= 0) continue;
          if (versionInRanges(r.parsed, adv.ranges)) continue;
          const trial = new Map(baseMap);
          trial.set(exp.package, r);
          if (isDeploymentEcoValid(state, dep, exp.ecosystem, trial)) {
            assert.fail(`Rule 4 violated on day ${day}: single upgrade ${dpKey}@${r.version} allowed while usedSlots=${usedSlots} < slots=${slots}`);
          }
        }
      }
    }
  }
}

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

function generateScenario(cfg) {
  const rng = makeRng(cfg.seed);
  const ecos = cfg.ecosystems || ['plain', 'wren', 'heron', 'crane'];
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
    const crit = 1 + Math.floor(rng() * 5);
    const wins = pick(rng, windowPresets);
    deployments.push({
      deployment_id: `d${String(i).padStart(3, '0')}`,
      team_id: `t${i % cfg.numTeams}`,
      criticality: crit,
      windows: wins,
    });
  }

  const packages = [];
  for (let p = 0; p < cfg.numPkgs; p++) {
    const eco = cfg.ecoFn ? cfg.ecoFn(p, rng) : ecos[p % ecos.length];
    packages.push({ ecosystem: eco, package: `pkg-${String(p).padStart(3, '0')}` });
  }

  // Group packages by ecosystem to build intra-ecosystem dependency DAGs (libs -> mids -> apps)
  const pkgsByEco = new Map();
  for (const p of packages) {
    let arr = pkgsByEco.get(p.ecosystem);
    if (!arr) { arr = []; pkgsByEco.set(p.ecosystem, arr); }
    arr.push(p);
  }

  const eventsByDay = Array.from({ length: cfg.days }, () => ({
    releases: [],
    yanks: [],
    freezes: [],
    advisories: [],
    exploits: [],
    slots: 0,
  }));

  // Build version ladder per package (versions 1.0, 1.1, 1.2, 2.0, 2.1, 3.0, ...)
  const pkgVersions = new Map();
  const relSpecsByPkg = new Map();
  for (const p of packages) {
    const pk = makePkgKey(p.ecosystem, p.package);
    const vers = [];
    const specs = [];
    // Day 0 baseline: 3 minor versions of major 1 + 1 minor of major 2
    const initTriples = [[1, 0, 1], [1, 1, 1], [1, 2, 1], [2, 0, 1]];
    for (const [maj, min, pat] of initTriples) {
      const v = makeVersion(p.ecosystem, maj, min, pat);
      vers.push(v);
      specs.push({ day: 0, version: v, major: maj, minor: min });
    }
    const extraRels = cfg.releasesPerPkg || 8;
    for (let k = 0; k < extraRels; k++) {
      const day = Math.min(cfg.days - 1, 1 + Math.floor(rng() * (cfg.days - 1)));
      const maj = 2 + Math.floor(k / 3);
      const min = (k % 3) + 1;
      const v = makeVersion(p.ecosystem, maj, min, 1);
      if (!vers.includes(v)) {
        vers.push(v);
        specs.push({ day, version: v, major: maj, minor: min });
      }
    }
    vers.sort((a, b) => compareVersions(parseVersion(p.ecosystem, a), parseVersion(p.ecosystem, b)));
    pkgVersions.set(pk, vers);
    relSpecsByPkg.set(pk, specs);
  }

  // Optional Stage 3 dependency edges within each ecosystem:
  // Higher-index packages in an ecosystem depend on lower-index libraries in the SAME ecosystem!
  // Major 1 of client pins lib < 2.0.1 (or < 1.2.1); Major 2 of client requires lib >= 1.2.1 (and < 3.0.1); Major 3+ requires lib >= 2.0.1!
  const depEdgesByEco = new Map(); // pkgKey -> Array<libPkg>
  if (cfg.withDeps) {
    const depProb = cfg.depDensity || 0.45;
    for (const [eco, ecoPkgs] of pkgsByEco.entries()) {
      for (let i = 1; i < ecoPkgs.length; i++) {
        const client = ecoPkgs[i];
        const libs = [];
        const maxLibs = Math.min(i, cfg.maxReqsPerPkg || 2);
        for (let k = 0; k < maxLibs; k++) {
          if (rng() < depProb) {
            const lib = ecoPkgs[Math.floor(rng() * i)];
            if (!libs.includes(lib)) libs.push(lib);
          }
        }
        if (libs.length > 0) {
          depEdgesByEco.set(makePkgKey(eco, client.package), libs);
        }
      }
    }
  }

  // Emit releases with appropriate `requires`
  for (const p of packages) {
    const pk = makePkgKey(p.ecosystem, p.package);
    const specs = relSpecsByPkg.get(pk);
    const libs = depEdgesByEco.get(pk) || [];
    for (const sp of specs) {
      const requires = [];
      for (const lib of libs) {
        const libVers = pkgVersions.get(makePkgKey(lib.ecosystem, lib.package));
        let range;
        if (sp.major === 1) {
          // Pins lib to older range (forces co-upgrade when lib jumps to v2.0.1!)
          const capIdx = cfg.tightPins ? 1 : 2;
          range = { introduced: null, fixed: libVers[Math.min(capIdx, libVers.length - 1)] };
        } else if (sp.major === 2) {
          // Accepts mid range [v1, v4) — notice older clean fix fits without jumping to major 3!
          const lo = libVers[Math.min(1, libVers.length - 1)];
          const hi = libVers.length > 4 ? libVers[4] : null;
          range = { introduced: lo, fixed: hi };
        } else {
          // Major 3+ accepts >= v2
          const lo = libVers[Math.min(2, libVers.length - 1)];
          range = { introduced: lo, fixed: null };
        }
        requires.push({ package: lib.package, range });
      }
      eventsByDay[sp.day].releases.push({
        ecosystem: p.ecosystem,
        package: p.package,
        version: sp.version,
        requires,
      });
    }
  }

  // Initial deployment installs: when choosing a client package, also include its transitive required libs so co-upgrades are feasible!
  const initialScans = new Map();
  for (const d of deployments) {
    const chosen = new Map();
    const targetCount = Math.min(cfg.pkgsPerDep, packages.length);

    function addPkgWithDeps(p) {
      const pk = makePkgKey(p.ecosystem, p.package);
      if (chosen.has(pk) || chosen.size >= targetCount) return;
      const libs = depEdgesByEco.get(pk) || [];
      for (const lib of libs) {
        if (chosen.size < targetCount - 1) addPkgWithDeps(lib);
      }
      if (chosen.has(pk) || chosen.size >= targetCount) return;
      // Only add if all its libs are present (so releases are feasible on d)
      for (const lib of libs) {
        if (!chosen.has(makePkgKey(lib.ecosystem, lib.package))) return;
      }
      const vers = pkgVersions.get(pk);
      chosen.set(pk, { ecosystem: p.ecosystem, package: p.package, version: vers[0] });
    }

    let attempts = 0;
    while (chosen.size < targetCount && attempts < targetCount * 10) {
      attempts++;
      addPkgWithDeps(pick(rng, packages));
    }
    initialScans.set(d.deployment_id, Array.from(chosen.values()));
  }

  // Advisories + exploits
  const advSchedule = [];
  for (let a = 0; a < cfg.numAdvs; a++) {
    const p = pick(rng, packages);
    const pk = makePkgKey(p.ecosystem, p.package);
    const vers = pkgVersions.get(pk);
    const pubDay = Math.floor(rng() * Math.max(1, cfg.days - 5));
    const sev = cfg.sevFn ? cfg.sevFn(rng) : pick(rng, [35, 60, 75, 85, 92, 98]);
    const lik = pick(rng, [0, 50, 150, 400, 750, 950]);

    const fixIdx = 1 + Math.floor(rng() * Math.min(4, Math.max(1, vers.length - 1)));
    const fixed = rng() < 0.06 ? null : vers[fixIdx];
    const introduced = rng() < 0.3 ? null : vers[0];
    if (introduced && fixed && compareVersions(parseVersion(p.ecosystem, introduced), parseVersion(p.ecosystem, fixed)) >= 0) {
      continue;
    }

    const advId = `A${String(a).padStart(4, '0')}`;
    eventsByDay[pubDay].advisories.push({
      advisory_id: advId,
      ecosystem: p.ecosystem,
      package: p.package,
      ranges: [{ introduced, fixed }],
      severity: sev,
      likelihood: lik,
    });
    advSchedule.push({ advId, pubDay, lik });
  }

  for (const a of advSchedule) {
    if (a.lik === 0) continue;
    const pDay = 1 - Math.pow(1 - a.lik / 1000, 1 / 90);
    for (let d = a.pubDay + 1; d < cfg.days; d++) {
      if (rng() < pDay) {
        eventsByDay[d].exploits.push(a.advId);
        break;
      }
    }
  }

  if (cfg.numYanks) {
    const yankedSet = new Set();
    for (let y = 0; y < cfg.numYanks; y++) {
      const p = pick(rng, packages);
      const pk = makePkgKey(p.ecosystem, p.package);
      const vers = pkgVersions.get(pk);
      if (vers.length < 3) continue;
      const v = vers[1 + Math.floor(rng() * (vers.length - 2))];
      const yk = pk + '\0' + v;
      if (yankedSet.has(yk)) continue;
      yankedSet.add(yk);
      const yankDay = 2 + Math.floor(rng() * Math.max(1, cfg.days - 5));
      eventsByDay[yankDay].yanks.push({ ecosystem: p.ecosystem, package: p.package, version: v });
    }
  }

  if (cfg.numFreezes) {
    for (let f = 0; f < cfg.numFreezes; f++) {
      const d = pick(rng, deployments);
      const annDay = Math.floor(rng() * Math.max(1, cfg.days - 12));
      const from = annDay + 1 + Math.floor(rng() * 3);
      const until = Math.min(cfg.days - 1, from + 3 + Math.floor(rng() * 8));
      eventsByDay[annDay].freezes.push({ deployment_id: d.deployment_id, from, until });
    }
  }

  for (let d = 0; d < cfg.days; d++) {
    eventsByDay[d].slots = cfg.slotsFn ? cfg.slotsFn(d, rng) : cfg.slots;
  }

  return { teams, deployments, initialScans, eventsByDay, days: cfg.days };
}

function simulate(scenario, plannerFn) {
  const state = new State();
  state.applyReset({
    teams: scenario.teams,
    deployments: scenario.deployments,
    feed_token: 'f',
    scanner_token: 's',
    ops_token: 'o',
  });

  let totalLoss = 0n;
  const latencies = [];

  for (let d = 0; d < scenario.days; d++) {
    const dayBig = BigInt(d);
    const ev = scenario.eventsByDay[d];

    for (const r of ev.releases) {
      const pk = makePkgKey(r.ecosystem, r.package);
      const parsed = parseVersion(r.ecosystem, r.version);
      const map = state.releasesByPkg.get(pk);
      if (!map || !map.has(parsed.canonKey)) {
        state._mutateRelease({
          ecosystem: r.ecosystem,
          package: r.package,
          version: r.version,
          parsed,
          day: dayBig,
          requires: r.requires || [],
        });
      }
    }

    if (d === 0) {
      for (const [depId, pkgs] of scenario.initialScans.entries()) {
        state._mutateScan(depId, 0n, pkgs);
      }
    }

    for (const y of ev.yanks) {
      const pk = makePkgKey(y.ecosystem, y.package);
      const parsed = parseVersion(y.ecosystem, y.version);
      const map = state.releasesByPkg.get(pk);
      const rel = map ? map.get(parsed.canonKey) : null;
      if (rel && rel.yanked_day === null) {
        state._mutateYank(y.ecosystem, y.package, parsed.canonKey, dayBig);
      }
    }

    for (const f of ev.freezes) {
      state._mutateFreeze({ deployment_id: f.deployment_id, from: BigInt(f.from), until: BigInt(f.until), day: dayBig });
    }

    for (const a of ev.advisories) {
      state._mutateAdvisory({ ...a, day: dayBig });
    }

    for (const advId of ev.exploits) {
      const adv = state.advisories.get(advId);
      if (adv && adv.exploited_day === null) {
        state._mutateAdvisoryExploited(advId, dayBig);
      }
    }

    const t0 = performance.now();
    const upgrades = plannerFn(state, dayBig, ev.slots);
    const dt = performance.now() - t0;
    latencies.push(dt);

    verifyPlanInvariants(state, dayBig, ev.slots, upgrades);
    state._mutatePlan(dayBig, ev.slots, upgrades);

    if (upgrades.length > 0) {
      const byDep = new Map();
      for (const u of upgrades) {
        let arr = byDep.get(u.deployment_id);
        if (!arr) { arr = []; byDep.set(u.deployment_id, arr); }
        arr.push(u);
      }
      for (const [depId, upgs] of byDep.entries()) {
        const dep = state.deployments.get(depId);
        const nextPkgs = new Map();
        for (const [pk, info] of dep.packages.entries()) {
          nextPkgs.set(pk, { ecosystem: info.ecosystem, package: info.package, version: info.version });
        }
        for (const u of upgs) {
          const pk = makePkgKey(u.ecosystem, u.package);
          nextPkgs.set(pk, { ecosystem: u.ecosystem, package: u.package, version: u.version });
        }
        state._mutateScan(depId, dayBig, Array.from(nextPkgs.values()));
      }
    }

    totalLoss += computeDayLoss(state, dayBig);
  }

  latencies.sort((a, b) => a - b);
  const avg = latencies.reduce((a, b) => a + b, 0) / latencies.length;
  const p95 = latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))];
  const max = latencies[latencies.length - 1];
  return { totalLoss, avgMs: avg, p95Ms: p95, maxMs: max };
}

function run() {
  const scenarios = [
    {
      name: '1. Stage 3 Plain dependencies + co-upgrades (tight slots)',
      cfg: { seed: 301, numTeams: 8, numDeps: 60, numPkgs: 25, pkgsPerDep: 10, numAdvs: 120, days: 90, slots: 6, ecosystems: ['plain'], withDeps: true, depDensity: 0.65, tightPins: true, numYanks: 10, numFreezes: 25 },
    },
    {
      name: '2. Stage 3 Shared-eco dependencies (wren/heron/crane co-upgrade slot sharing)',
      cfg: { seed: 302, numTeams: 10, numDeps: 90, numPkgs: 24, pkgsPerDep: 12, numAdvs: 150, days: 90, slots: 3, ecosystems: ['wren', 'heron', 'crane'], withDeps: true, depDensity: 0.6, tightPins: true, numYanks: 15, numFreezes: 35 },
    },
    {
      name: '3. Stage 3 Mixed ecosystems + deep deps + freezes + sparse windows',
      cfg: { seed: 303, numTeams: 10, numDeps: 80, numPkgs: 32, pkgsPerDep: 12, numAdvs: 160, days: 90, slots: 5, withDeps: true, depDensity: 0.55, maxReqsPerPkg: 3, windowPresets: [[0], [1], [2], [0, 3], [1, 4], [0, 1, 2, 3, 4, 5, 6]], numYanks: 20, numFreezes: 100 },
    },
    {
      name: '4. Stage 3 Variable weekday bursts + mixed deps',
      cfg: { seed: 304, numTeams: 10, numDeps: 80, numPkgs: 36, pkgsPerDep: 12, numAdvs: 160, days: 90, slotsFn: (d) => (d % 7 < 5 ? 6 : 2), withDeps: true, depDensity: 0.5, numYanks: 15, numFreezes: 30 },
    },
    {
      name: '5. Stage 2 Regression (heavy shared-bundle, no requires)',
      cfg: { seed: 202, numTeams: 10, numDeps: 100, numPkgs: 20, pkgsPerDep: 12, numAdvs: 150, days: 90, slots: 2, ecosystems: ['wren', 'heron', 'crane'], withDeps: false, numYanks: 20, numFreezes: 40 },
    },
    {
      name: '6. Stage 1 Regression (pure plain, no requires)',
      cfg: { seed: 606, numTeams: 10, numDeps: 80, numPkgs: 40, pkgsPerDep: 10, numAdvs: 160, days: 90, slots: 8, ecosystems: ['plain'], withDeps: false },
    },
    {
      name: '7. MAX-SCALE Stage 3 stress (300 deps, 100 pkgs, 600 advs, 30 pkgs/dep, 180 days, WITH deps)',
      cfg: { seed: 707, numTeams: 20, numDeps: 300, numPkgs: 100, pkgsPerDep: 30, releasesPerPkg: 18, numAdvs: 600, days: 180, slots: 12, withDeps: true, depDensity: 0.45, numYanks: 60, numFreezes: 120 },
      skipBaselineOnMaxScale: false,
      baselineDays: 60,
    },
  ];

  console.log('Stage 3 Planner Benchmark (planOptimized vs Stage 3 Starting Policy)');
  console.log('='.repeat(100));

  for (const sc of scenarios) {
    const scenario = generateScenario(sc.cfg);
    if (sc.baselineDays && sc.baselineDays < sc.cfg.days) {
      const subSc = Object.assign({}, scenario, { days: sc.baselineDays });
      const baseSub = simulate(subSc, planBaseline);
      const optSub = simulate(subSc, planOptimized);
      const optFull = simulate(scenario, planOptimized);
      const reductionPct = baseSub.totalLoss > 0n
        ? (Number(baseSub.totalLoss - optSub.totalLoss) * 100 / Number(baseSub.totalLoss))
        : 0;
      console.log(sc.name);
      console.log(`  Baseline (${sc.baselineDays}d):  ${baseSub.totalLoss}  (avg=${baseSub.avgMs.toFixed(1)}ms max=${baseSub.maxMs.toFixed(1)}ms)`);
      console.log(`  Optimized (${sc.baselineDays}d): ${optSub.totalLoss}  (${reductionPct >= 0 ? '-' : '+'}${Math.abs(reductionPct).toFixed(2)}% loss)`);
      console.log(`  Optimized (180d): ${optFull.totalLoss}  avg=${optFull.avgMs.toFixed(2)}ms  p95=${optFull.p95Ms.toFixed(2)}ms  max=${optFull.maxMs.toFixed(2)}ms`);
      assert(optSub.totalLoss <= baseSub.totalLoss, `Expected optimized loss <= baseline on ${sc.name}`);
      assert(optFull.maxMs < 500, `Latency too high (${optFull.maxMs.toFixed(1)}ms) on ${sc.name}`);
      continue;
    }
    const base = simulate(scenario, planBaseline);
    const opt = simulate(scenario, planOptimized);
    const reductionPct = base.totalLoss > 0n
      ? (Number(base.totalLoss - opt.totalLoss) * 100 / Number(base.totalLoss))
      : 0;

    console.log(sc.name);
    console.log(`  Baseline loss:  ${base.totalLoss}  (avg=${base.avgMs.toFixed(1)}ms max=${base.maxMs.toFixed(1)}ms)`);
    console.log(`  Optimized loss: ${opt.totalLoss}  (${reductionPct >= 0 ? '-' : '+'}${Math.abs(reductionPct).toFixed(2)}% loss)`);
    console.log(`  Opt latency:    avg=${opt.avgMs.toFixed(2)}ms  p95=${opt.p95Ms.toFixed(2)}ms  max=${opt.maxMs.toFixed(2)}ms`);
    assert(opt.totalLoss <= base.totalLoss, `Expected optimized loss <= baseline on ${sc.name}`);
    assert(opt.maxMs < 500, `Latency too high (${opt.maxMs.toFixed(1)}ms) on ${sc.name}`);
  }

  console.log('='.repeat(100));
  console.log('ALL STAGE 3 PLANNER BENCHMARKS & RULE 3/4 INVARIANT CHECKS PASSED!');
}

if (require.main === module) {
  run();
}
module.exports = { generateScenario, simulate, verifyPlanInvariants };
