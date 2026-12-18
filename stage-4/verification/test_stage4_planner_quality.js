'use strict';

const assert = require('assert');
const {
  acquireStage4Target,
  httpRequest,
  nextKey,
  resetFleet,
} = require('./lib/client');

// ---- Independent Ecosystem Version Comparator (Stages 1 & 2) ----

function parseNum(s) {
  if (!/^(0|[1-9][0-9]{0,8})$/.test(s)) throw new Error(`Invalid number: ${s}`);
  return Number(s);
}

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpPlain(a, b) {
  const pa = a.split('.').map(parseNum);
  const pb = b.split('.').map(parseNum);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

function parseWren(v) {
  const plusIdx = v.indexOf('+');
  const mainAndPre = plusIdx >= 0 ? v.slice(0, plusIdx) : v;
  const dashIdx = mainAndPre.indexOf('-');
  const coreStr = dashIdx >= 0 ? mainAndPre.slice(0, dashIdx) : mainAndPre;
  const preStr = dashIdx >= 0 ? mainAndPre.slice(dashIdx + 1) : null;
  const core = coreStr.split('.').map(parseNum);
  const pre = preStr === null ? null : preStr.split('.').map((id) => (/^[0-9]+$/.test(id) ? { num: true, val: parseNum(id) } : { num: false, val: id }));
  return { core, pre };
}

function cmpWren(a, b) {
  const pa = parseWren(a);
  const pb = parseWren(b);
  for (let i = 0; i < 3; i++) {
    if (pa.core[i] !== pb.core[i]) return pa.core[i] < pb.core[i] ? -1 : 1;
  }
  if (pa.pre === null && pb.pre === null) return 0;
  if (pa.pre === null) return 1;
  if (pb.pre === null) return -1;
  const n = Math.min(pa.pre.length, pb.pre.length);
  for (let i = 0; i < n; i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x.num && y.num) {
      if (x.val !== y.val) return x.val < y.val ? -1 : 1;
    } else if (!x.num && !y.num) {
      const c = cmpStr(x.val, y.val);
      if (c !== 0) return c;
    } else {
      return x.num ? 1 : -1;
    }
  }
  return pa.pre.length === pb.pre.length ? 0 : pa.pre.length < pb.pre.length ? -1 : 1;
}

const HERON_ORDER = { '.dev': 0, a: 1, b: 2, rc: 3, '': 4, '.post': 5 };

function parseHeron(v) {
  let rest = v;
  let epoch = 0;
  const bang = rest.indexOf('!');
  if (bang >= 0) {
    epoch = parseNum(rest.slice(0, bang));
    rest = rest.slice(bang + 1);
  }
  const m = rest.match(/^([0-9]+(?:\.[0-9]+){0,4})(?:(\.dev|a|b|rc|\.post)([0-9]+))?$/);
  if (!m) throw new Error(`Invalid heron version: ${v}`);
  const rel = m[1].split('.').map(parseNum);
  const sufKind = m[2] || '';
  const sufNum = m[3] ? parseNum(m[3]) : 0;
  return { epoch, rel, sufRank: HERON_ORDER[sufKind], sufNum };
}

function cmpHeron(a, b) {
  const pa = parseHeron(a);
  const pb = parseHeron(b);
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;
  const len = Math.max(pa.rel.length, pb.rel.length);
  for (let i = 0; i < len; i++) {
    const x = i < pa.rel.length ? pa.rel[i] : 0;
    const y = i < pb.rel.length ? pb.rel[i] : 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (pa.sufRank !== pb.sufRank) return pa.sufRank < pb.sufRank ? -1 : 1;
  if (pa.sufNum !== pb.sufNum) return pa.sufNum < pb.sufNum ? -1 : 1;
  return 0;
}

function craneCharRank(ch) {
  if (ch === '~') return 0;
  if (ch === '') return 1;
  if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) return 2 + ch.charCodeAt(0);
  if (ch === '.') return 1000;
  if (ch === '+') return 1001;
  throw new Error(`Invalid crane char: ${ch}`);
}

function cmpCraneNonDigit(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = i < a.length ? a[i] : '';
    const cb = i < b.length ? b[i] : '';
    const ra = craneCharRank(ca);
    const rb = craneCharRank(cb);
    if (ra !== rb) return ra < rb ? -1 : 1;
  }
  return 0;
}

function splitCranePart(s) {
  const runs = [];
  let i = 0;
  while (i < s.length) {
    let nd = '';
    while (i < s.length && !(s[i] >= '0' && s[i] <= '9')) {
      nd += s[i++];
    }
    let dg = '';
    while (i < s.length && s[i] >= '0' && s[i] <= '9') {
      dg += s[i++];
    }
    runs.push({ nd, dg: dg.length ? Number(dg) : 0 });
  }
  return runs;
}

function cmpCranePart(a, b) {
  const ra = splitCranePart(a);
  const rb = splitCranePart(b);
  const len = Math.max(ra.length, rb.length);
  for (let i = 0; i < len; i++) {
    const xa = i < ra.length ? ra[i] : { nd: '', dg: 0 };
    const xb = i < rb.length ? rb[i] : { nd: '', dg: 0 };
    const c = cmpCraneNonDigit(xa.nd, xb.nd);
    if (c !== 0) return c;
    if (xa.dg !== xb.dg) return xa.dg < xb.dg ? -1 : 1;
  }
  return 0;
}

function parseCrane(v) {
  let rest = v;
  let epoch = 0;
  const colon = rest.indexOf(':');
  if (colon >= 0) {
    epoch = parseNum(rest.slice(0, colon));
    rest = rest.slice(colon + 1);
  }
  const dash = rest.indexOf('-');
  const upstream = dash >= 0 ? rest.slice(0, dash) : rest;
  const rev = dash >= 0 ? rest.slice(dash + 1) : '0';
  return { epoch, upstream, rev };
}

function cmpCrane(a, b) {
  const pa = parseCrane(a);
  const pb = parseCrane(b);
  if (pa.epoch !== pb.epoch) return pa.epoch < pb.epoch ? -1 : 1;
  const cu = cmpCranePart(pa.upstream, pb.upstream);
  if (cu !== 0) return cu;
  return cmpCranePart(pa.rev, pb.rev);
}

function cmpVersion(eco, a, b) {
  if (eco === 'plain') return cmpPlain(a, b);
  if (eco === 'wren') return cmpWren(a, b);
  if (eco === 'heron') return cmpHeron(a, b);
  if (eco === 'crane') return cmpCrane(a, b);
  throw new Error(`Unknown ecosystem ${eco}`);
}

function inRange(eco, v, r) {
  if (r.introduced !== null && cmpVersion(eco, v, r.introduced) < 0) return false;
  if (r.fixed !== null && cmpVersion(eco, v, r.fixed) >= 0) return false;
  return true;
}

function inAnyRange(eco, v, ranges) {
  return ranges.some((r) => inRange(eco, v, r));
}

function pkgKey(eco, pkg) {
  return `${eco}\0${pkg}`;
}

function slotKey(eco, pkg, ver, releasesMap) {
  if (eco === 'plain') return null; // unique slot per plain upgrade
  const rels = releasesMap.get(pkgKey(eco, pkg)) || [];
  // Canonicalize to released index
  const idx = rels.findIndex((r) => cmpVersion(eco, r.version, ver) === 0);
  return `${eco}\0${pkg}\0${idx}`;
}

function countSlots(upgrades, releasesMap) {
  let slots = 0;
  const seen = new Set();
  for (const u of upgrades) {
    if (u.ecosystem === 'plain') {
      slots += 1;
    } else {
      const k = slotKey(u.ecosystem, u.package, u.version, releasesMap);
      if (!seen.has(k)) {
        seen.add(k);
        slots += 1;
      }
    }
  }
  return slots;
}

function fixByDays(sev) {
  if (sev >= 90) return 7;
  if (sev >= 70) return 30;
  if (sev >= 40) return 90;
  return 180;
}

// ---- Independent Rule 3 & Rule 4 Checker ----

function verifyPlanInvariants(plan, day, slots, state) {
  const { deployments, releases, advisories, yanks, freezes, acceptances } = state;
  const upgrades = plan.upgrades;
  assert.strictEqual(plan.day, day);
  assert.strictEqual(plan.slots, slots);

  const usedSlots = countSlots(upgrades, releases);
  assert(usedSlots <= slots, `Day ${day}: used ${usedSlots} slots > limit ${slots}`);

  const perDepUpgrades = new Map();
  const seenDepPkg = new Set();

  for (const u of upgrades) {
    const dep = deployments.get(u.deployment_id);
    assert(dep, `Unknown deployment in upgrade: ${u.deployment_id}`);
    assert(dep.windows.includes(day % 7), `Upgrade for ${u.deployment_id} outside window on day ${day}`);
    const frozen = (freezes.get(u.deployment_id) || []).some((f) => f.from <= day && day <= f.until);
    assert(!frozen, `Upgrade for frozen deployment ${u.deployment_id} on day ${day}`);

    const dpKey = `${u.deployment_id}\0${u.ecosystem}\0${u.package}`;
    assert(!seenDepPkg.has(dpKey), `Duplicate upgrade for ${dpKey}`);
    seenDepPkg.add(dpKey);

    const curVer = dep.packages.get(pkgKey(u.ecosystem, u.package));
    assert(curVer !== undefined, `${u.deployment_id} does not run ${u.ecosystem} ${u.package}`);

    const pk = pkgKey(u.ecosystem, u.package);
    const rels = releases.get(pk) || [];
    const rel = rels.find((r) => cmpVersion(u.ecosystem, r.version, u.version) === 0);
    assert(rel, `Upgrade to unreleased version ${u.ecosystem} ${u.package} ${u.version}`);
    assert(!yanks.has(`${pk}\0${rel.version}`), `Upgrade to yanked release ${u.ecosystem} ${u.package} ${u.version}`);
    assert(cmpVersion(u.ecosystem, u.version, curVer) > 0, `Upgrade version ${u.version} not newer than ${curVer}`);

    if (!perDepUpgrades.has(u.deployment_id)) perDepUpgrades.set(u.deployment_id, []);
    perDepUpgrades.get(u.deployment_id).push(u);
  }

  // Rule 3 requirement check per deployment
  for (const [depId, ups] of perDepUpgrades.entries()) {
    const dep = deployments.get(depId);
    const postPkgs = new Map(dep.packages);
    const upgradedSet = new Set();
    for (const u of ups) {
      postPkgs.set(pkgKey(u.ecosystem, u.package), u.version);
      upgradedSet.add(pkgKey(u.ecosystem, u.package));
    }
    for (const [pk, ver] of postPkgs.entries()) {
      const [eco, pkg] = pk.split('\0');
      const rel = (releases.get(pk) || []).find((r) => cmpVersion(eco, r.version, ver) === 0);
      if (!rel) continue;
      for (const req of rel.requires) {
        const reqPk = pkgKey(eco, req.package);
        if (upgradedSet.has(pk) || upgradedSet.has(reqPk)) {
          const runVer = postPkgs.get(reqPk);
          assert(
            runVer !== undefined && inRange(eco, runVer, req.range),
            `Rule 3 broken on ${depId} day ${day}: ${eco} ${pkg}@${ver} requires ${req.package} in ${JSON.stringify(req.range)}, got ${runVer}`
          );
        }
      }
    }
  }

  // Rule 4 check (Stage 4: ignores exposures accepted on `day`)
  if (usedSlots < slots) {
    const remSlots = slots - usedSlots;
    for (const [depId, dep] of deployments.entries()) {
      if (!dep.windows.includes(day % 7)) continue;
      const frozen = (freezes.get(depId) || []).some((f) => f.from <= day && day <= f.until);
      if (frozen) continue;

      const existingUps = perDepUpgrades.get(depId) || [];
      const existingMap = new Map(existingUps.map((u) => [pkgKey(u.ecosystem, u.package), u.version]));
      const postPkgs = new Map(dep.packages);
      for (const [pk, ver] of existingMap.entries()) postPkgs.set(pk, ver);

      // Find open unaccepted exposures on this deployment after existing upgrades
      const openUnaccepted = [];
      for (const adv of advisories.values()) {
        if (adv.withdrawn_day !== null && adv.withdrawn_day <= day) continue;
        const pk = pkgKey(adv.ecosystem, adv.package);
        const curV = postPkgs.get(pk);
        if (curV === undefined) continue;
        if (!inAnyRange(adv.ecosystem, curV, adv.ranges)) continue;
        const acc = (acceptances.get(`${depId}\0${adv.advisory_id}`) || []).some((a) => a.from <= day && day <= a.until);
        if (!acc) openUnaccepted.push(adv);
      }

      for (const adv of openUnaccepted) {
        const canClose = canCloseWithExtraBudget(dep, existingMap, adv, day, remSlots, upgrades, state);
        assert(
          !canClose,
          `Rule 4 violation on day ${day}: ${depId}/${adv.advisory_id} could still be closed within remaining ${remSlots} slots`
        );
      }
    }
  }
}

function canCloseWithExtraBudget(dep, existingMap, targetAdv, day, remSlots, planUpgrades, state) {
  const { releases, yanks } = state;
  const basePkgs = new Map(dep.packages);
  for (const [pk, ver] of existingMap.entries()) basePkgs.set(pk, ver);

  const existingSlotSet = new Set();
  for (const u of planUpgrades) {
    if (u.ecosystem !== 'plain') existingSlotSet.add(slotKey(u.ecosystem, u.package, u.version, releases));
  }

  function validAndFreeSlot(u) {
    if (u.ecosystem === 'plain') return false;
    return existingSlotSet.has(slotKey(u.ecosystem, u.package, u.version, releases));
  }

  // BFS/DFS over small deployment dependency set to check if any valid co-upgrade closes targetAdv within remSlots
  const candidatesForPkg = (pk) => {
    if (existingMap.has(pk)) return [];
    const [eco, pkg] = pk.split('\0');
    const curV = dep.packages.get(pk);
    if (curV === undefined) return [];
    return (releases.get(pk) || []).filter(
      (r) => !yanks.has(`${pk}\0${r.version}`) && cmpVersion(eco, r.version, curV) > 0
    );
  };

  const targetPk = pkgKey(targetAdv.ecosystem, targetAdv.package);
  const targetCands = candidatesForPkg(targetPk).filter((r) => !inAnyRange(targetAdv.ecosystem, r.version, targetAdv.ranges));
  if (targetCands.length === 0) return false;

  // Recursive search adding minimal fixes for broken requirements
  function search(addedMap, usedNewSlots) {
    if (usedNewSlots > remSlots) return false;
    const curMap = new Map(basePkgs);
    for (const [pk, ver] of addedMap.entries()) curMap.set(pk, ver);
    const upgradedSet = new Set([...existingMap.keys(), ...addedMap.keys()]);

    let firstBroken = null;
    for (const [pk, ver] of curMap.entries()) {
      const [eco] = pk.split('\0');
      const rel = (releases.get(pk) || []).find((r) => cmpVersion(eco, r.version, ver) === 0);
      if (!rel) continue;
      for (const req of rel.requires) {
        const reqPk = pkgKey(eco, req.package);
        if (upgradedSet.has(pk) || upgradedSet.has(reqPk)) {
          const rv = curMap.get(reqPk);
          if (rv === undefined || !inRange(eco, rv, req.range)) {
            firstBroken = { srcPk: pk, reqPk, eco, range: req.range };
            break;
          }
        }
      }
      if (firstBroken) break;
    }

    if (!firstBroken) return true;

    // Can only fix by upgrading reqPk if reqPk is not yet upgraded
    if (!existingMap.has(firstBroken.reqPk) && !addedMap.has(firstBroken.reqPk)) {
      for (const r of candidatesForPkg(firstBroken.reqPk)) {
        if (!inRange(firstBroken.eco, r.version, firstBroken.range)) continue;
        const nextAdded = new Map(addedMap);
        nextAdded.set(firstBroken.reqPk, r.version);
        const cost = validAndFreeSlot({ ecosystem: firstBroken.eco, package: firstBroken.reqPk.split('\0')[1], version: r.version }) ? 0 : 1;
        if (search(nextAdded, usedNewSlots + cost)) return true;
      }
    }
    return false;
  }

  for (const r of targetCands) {
    const added = new Map([[targetPk, r.version]]);
    const cost = validAndFreeSlot({ ecosystem: targetAdv.ecosystem, package: targetAdv.package, version: r.version }) ? 0 : 1;
    if (search(added, cost)) return true;
  }
  return false;
}

// ---- Simulation Runner & Comparison ----

async function simulateScenario(baseUrl, scenario, mode) {
  // mode: 'service' uses POST /plans; mode: 'baseline' uses Stage 4 starting policy locally
  await resetFleet(baseUrl, scenario.reset);

  const state = {
    deployments: new Map(
      scenario.reset.deployments.map((d) => [
        d.deployment_id,
        { ...d, packages: new Map(), exposures: new Map() },
      ])
    ),
    releases: new Map(),
    advisories: new Map(),
    yanks: new Set(),
    freezes: new Map(),
    acceptances: new Map(),
  };

  let totalLoss = 0;
  let maxLatencyMs = 0;

  for (const dayEv of scenario.days) {
    const d = dayEv.day;
    for (const op of dayEv.ops) {
      const t0 = Date.now();
      let res;
      if (op.type === 'release') {
        res = await httpRequest(baseUrl, 'POST', '/releases', { token: scenario.tokens.feed, idemKey: nextKey('r'), body: op.body });
        assert.strictEqual(res.status, 201, res.text);
        const pk = pkgKey(op.body.ecosystem || 'plain', op.body.package);
        if (!state.releases.has(pk)) state.releases.set(pk, []);
        state.releases.get(pk).push({ version: op.body.version, requires: op.body.requires || [] });
      } else if (op.type === 'advisory') {
        res = await httpRequest(baseUrl, 'POST', '/advisories', { token: scenario.tokens.feed, idemKey: nextKey('a'), body: op.body });
        assert.strictEqual(res.status, 201, res.text);
        state.advisories.set(op.body.advisory_id, {
          ...op.body,
          ecosystem: op.body.ecosystem || 'plain',
          published_day: d,
          exploited_day: null,
          withdrawn_day: null,
        });
      } else if (op.type === 'amend') {
        res = await httpRequest(baseUrl, 'POST', `/advisories/${op.id}/amendments`, { token: scenario.tokens.feed, idemKey: nextKey('am'), body: op.body });
        assert.strictEqual(res.status, 200, res.text);
        const adv = state.advisories.get(op.id);
        if (op.body.ranges) adv.ranges = op.body.ranges;
        if (op.body.severity !== undefined) adv.severity = op.body.severity;
      } else if (op.type === 'exploited') {
        res = await httpRequest(baseUrl, 'POST', `/advisories/${op.id}/exploited`, { token: scenario.tokens.feed, idemKey: nextKey('ex'), body: op.body });
        assert.strictEqual(res.status, 200, res.text);
        state.advisories.get(op.id).exploited_day = op.body.since !== undefined ? op.body.since : d;
      } else if (op.type === 'yank') {
        res = await httpRequest(baseUrl, 'POST', '/yanks', { token: scenario.tokens.feed, idemKey: nextKey('yk'), body: op.body });
        assert.strictEqual(res.status, 200, res.text);
        state.yanks.add(`${pkgKey(op.body.ecosystem || 'plain', op.body.package)}\0${res.json.yank.version}`);
      } else if (op.type === 'freeze') {
        res = await httpRequest(baseUrl, 'POST', '/freezes', { token: scenario.tokens.ops, idemKey: nextKey('fr'), body: op.body });
        assert.strictEqual(res.status, 201, res.text);
        if (!state.freezes.has(op.body.deployment_id)) state.freezes.set(op.body.deployment_id, []);
        state.freezes.get(op.body.deployment_id).push({ from: op.body.from, until: op.body.until });
      } else if (op.type === 'accept') {
        res = await httpRequest(baseUrl, 'POST', '/acceptances', { token: scenario.tokens.ops, idemKey: nextKey('ac'), body: op.body });
        assert.strictEqual(res.status, 201, res.text);
        const k = `${op.body.deployment_id}\0${op.body.advisory_id}`;
        if (!state.acceptances.has(k)) state.acceptances.set(k, []);
        state.acceptances.get(k).push({ from: d, until: op.body.until });
      } else if (op.type === 'scan') {
        res = await httpRequest(baseUrl, 'POST', `/deployments/${op.id}/scans`, { token: scenario.tokens.scanner, idemKey: nextKey('sc'), body: op.body });
        assert.strictEqual(res.status, 200, res.text);
        const dep = state.deployments.get(op.id);
        dep.packages = new Map(op.body.packages.map((p) => [pkgKey(p.ecosystem || 'plain', p.package), p.version]));
      }
      maxLatencyMs = Math.max(maxLatencyMs, Date.now() - t0);
    }

    // Recompute current exposures (assuming sequential days in benchmark)
    for (const [depId, dep] of state.deployments.entries()) {
      for (const [advId, adv] of state.advisories.entries()) {
        const activeAdv = adv.withdrawn_day === null || adv.withdrawn_day > d;
        const curV = dep.packages.get(pkgKey(adv.ecosystem, adv.package));
        const exposed = activeAdv && curV !== undefined && inAnyRange(adv.ecosystem, curV, adv.ranges);
        if (exposed) {
          if (!dep.exposures.has(advId)) dep.exposures.set(advId, { opened_day: d });
        } else {
          dep.exposures.delete(advId);
        }
      }
    }

    if (dayEv.slots !== undefined) {
      let plan;
      if (mode === 'service') {
        const t0 = Date.now();
        const pres = await httpRequest(baseUrl, 'POST', '/plans', {
          token: scenario.tokens.ops,
          idemKey: nextKey('pl'),
          body: { day: d, slots: dayEv.slots },
        });
        maxLatencyMs = Math.max(maxLatencyMs, Date.now() - t0);
        assert.strictEqual(pres.status, 201, pres.text);
        plan = pres.json.plan;
      } else {
        plan = computeStartingPolicyPlan(d, dayEv.slots, state);
      }

      verifyPlanInvariants(plan, d, dayEv.slots, state);

      // Simulate applying upgrades (with optional failedUpgrade set in scenario!)
      const failedSet = new Set(dayEv.failedUpgrades || []);
      const changedDeps = new Map();
      for (const u of plan.upgrades) {
        if (failedSet.has(`${u.deployment_id}/${u.package}`)) continue;
        const dep = state.deployments.get(u.deployment_id);
        dep.packages.set(pkgKey(u.ecosystem, u.package), u.version);
        changedDeps.set(u.deployment_id, dep);
      }
      if (mode === 'service') {
        for (const [depId, dep] of changedDeps.entries()) {
          const pkgs = [...dep.packages.entries()].map(([pk, version]) => {
            const [ecosystem, pkg] = pk.split('\0');
            return { ecosystem, package: pkg, version };
          });
          const sres = await httpRequest(baseUrl, 'POST', `/deployments/${depId}/scans`, {
            token: scenario.tokens.scanner,
            idemKey: nextKey('apply'),
            body: { day: d, packages: pkgs },
          });
          assert.strictEqual(sres.status, 200, sres.text);
        }
      }
      // Update exposures post-plan
      for (const [depId, dep] of state.deployments.entries()) {
        for (const [advId, adv] of state.advisories.entries()) {
          const activeAdv = adv.withdrawn_day === null || adv.withdrawn_day > d;
          const curV = dep.packages.get(pkgKey(adv.ecosystem, adv.package));
          const exposed = activeAdv && curV !== undefined && inAnyRange(adv.ecosystem, curV, adv.ranges);
          if (!exposed) dep.exposures.delete(advId);
        }
      }
    }

    // Add day d loss
    for (const [depId, dep] of state.deployments.entries()) {
      for (const [advId, expInfo] of dep.exposures.entries()) {
        const adv = state.advisories.get(advId);
        const acc = (state.acceptances.get(`${depId}\0${advId}`) || []).some((a) => a.from <= d && d <= a.until);
        if (acc) continue;
        const fixBy = expInfo.opened_day + fixByDays(adv.severity);
        const w =
          dep.criticality *
          adv.severity *
          (adv.exploited_day !== null && adv.exploited_day <= d ? 10 : 1) *
          (d > fixBy ? 5 : 1);
        totalLoss += w;
      }
    }
  }

  return { totalLoss, maxLatencyMs };
}

function computeStartingPolicyPlan(day, slots, state) {
  const { deployments, releases, advisories, yanks, freezes, acceptances } = state;
  const openList = [];
  for (const [depId, dep] of deployments.entries()) {
    if (!dep.windows.includes(day % 7)) continue;
    const frozen = (freezes.get(depId) || []).some((f) => f.from <= day && day <= f.until);
    if (frozen) continue;
    for (const [advId, expInfo] of dep.exposures.entries()) {
      const adv = advisories.get(advId);
      const acc = (acceptances.get(`${depId}\0${advId}`) || []).some((a) => a.from <= day && day <= a.until);
      if (acc) continue; // Stage 4 starting policy leaves accepted exposures off the list
      const fixBy = expInfo.opened_day + fixByDays(adv.severity);
      const weight =
        dep.criticality *
        adv.severity *
        (adv.exploited_day !== null && adv.exploited_day <= day ? 10 : 1) *
        (day > fixBy ? 5 : 1);
      openList.push({ depId, advId, adv, weight });
    }
  }
  openList.sort((a, b) => b.weight - a.weight || cmpStr(a.depId, b.depId) || cmpStr(a.advId, b.advId));

  const upgrades = [];
  const upgradedDepPkg = new Set();
  const depUpgrades = new Map();

  function allows(depId, eco, pkg, ver) {
    const dep = deployments.get(depId);
    const curUps = depUpgrades.get(depId) || [];
    const postPkgs = new Map(dep.packages);
    const upSet = new Set();
    for (const u of curUps) {
      postPkgs.set(pkgKey(u.ecosystem, u.package), u.version);
      upSet.add(pkgKey(u.ecosystem, u.package));
    }
    const targetPk = pkgKey(eco, pkg);
    postPkgs.set(targetPk, ver);
    upSet.add(targetPk);

    for (const [pk, v] of postPkgs.entries()) {
      const [e] = pk.split('\0');
      const rel = (releases.get(pk) || []).find((r) => cmpVersion(e, r.version, v) === 0);
      if (!rel) continue;
      for (const req of rel.requires) {
        const reqPk = pkgKey(e, req.package);
        if (upSet.has(pk) || upSet.has(reqPk)) {
          const rv = postPkgs.get(reqPk);
          if (rv === undefined || !inRange(e, rv, req.range)) return false;
        }
      }
    }
    return true;
  }

  let progress = true;
  while (progress) {
    progress = false;
    for (const item of openList) {
      const { depId, adv } = item;
      const pk = pkgKey(adv.ecosystem, adv.package);
      if (upgradedDepPkg.has(`${depId}\0${pk}`)) continue;
      const dep = deployments.get(depId);
      const curV = dep.packages.get(pk);
      if (!inAnyRange(adv.ecosystem, curV, adv.ranges)) continue;
      const rels = [...(releases.get(pk) || [])].sort((a, b) => cmpVersion(adv.ecosystem, a.version, b.version));
      for (const r of rels) {
        if (yanks.has(`${pk}\0${r.version}`)) continue;
        if (cmpVersion(adv.ecosystem, r.version, curV) <= 0) continue;
        if (inAnyRange(adv.ecosystem, r.version, adv.ranges)) continue;
        if (!allows(depId, adv.ecosystem, adv.package, r.version)) continue;
        const cand = { deployment_id: depId, ecosystem: adv.ecosystem, package: adv.package, version: r.version };
        if (countSlots([...upgrades, cand], releases) > slots) continue;
        upgrades.push(cand);
        upgradedDepPkg.add(`${depId}\0${pk}`);
        if (!depUpgrades.has(depId)) depUpgrades.set(depId, []);
        depUpgrades.get(depId).push(cand);
        progress = true;
        break;
      }
      if (progress) break;
    }
  }
  return { day, slots, upgrades };
}

function buildAdverseStage4Scenario() {
  const tokens = { feed: 'q-feed', scanner: 'q-scan', ops: 'q-ops', t1: 'q-t1' };
  const deployments = [];
  for (let i = 1; i <= 12; i++) {
    deployments.push({
      deployment_id: `d${String(i).padStart(2, '0')}`,
      team_id: 't1',
      criticality: (i % 5) + 1,
      windows: i % 2 === 0 ? [0, 2, 4, 6] : [1, 3, 5],
    });
  }
  const days = [];
  const initOps = [];
  for (const ver of ['1.0.0', '2.0.0']) {
    initOps.push({ type: 'release', body: { ecosystem: 'wren', package: 'shared', version: ver, day: 0 } });
    initOps.push({ type: 'release', body: { ecosystem: 'plain', package: 'solo', version: ver, day: 0 } });
  }
  initOps.push({
    type: 'advisory',
    body: {
      advisory_id: 'A-shared',
      ecosystem: 'wren',
      package: 'shared',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 75,
      likelihood: 500,
      day: 0,
    },
  });
  initOps.push({
    type: 'advisory',
    body: {
      advisory_id: 'A-solo',
      ecosystem: 'plain',
      package: 'solo',
      ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
      severity: 90,
      likelihood: 800,
      day: 0,
    },
  });
  for (const d of deployments) {
    initOps.push({
      type: 'scan',
      id: d.deployment_id,
      body: {
        day: 0,
        packages: [
          { ecosystem: 'wren', package: 'shared', version: '1.0.0' },
          { ecosystem: 'plain', package: 'solo', version: '1.0.0' },
        ],
      },
    });
  }
  days.push({ day: 0, ops: initOps, slots: 2 });

  // Day 1..25 with expiring acceptances, failed upgrades, severity amendment, exploit
  for (let d = 1; d <= 25; d++) {
    const ops = [];
    if (d === 2) {
      ops.push({ type: 'accept', body: { deployment_id: 'd02', advisory_id: 'A-solo', until: 4, day: 2 } });
    }
    if (d === 5) {
      ops.push({ type: 'amend', id: 'A-shared', body: { day: 5, severity: 95 } });
      ops.push({ type: 'exploited', id: 'A-solo', body: { day: 5, since: 3 } });
    }
    days.push({
      day: d,
      ops,
      slots: 2,
      failedUpgrades: d === 1 ? ['d01/solo'] : [],
    });
  }

  return {
    tokens,
    reset: {
      teams: [{ team_id: 't1', token: tokens.t1 }],
      deployments,
      feed_token: tokens.feed,
      scanner_token: tokens.scanner,
      ops_token: tokens.ops,
    },
    days,
  };
}

async function runMaxScaleLatencyCheck(baseUrl) {
  const teams = [];
  const deployments = [];
  for (let i = 1; i <= 20; i++) teams.push({ team_id: `t${i}`, token: `ms-t${i}` });
  for (let i = 1; i <= 300; i++) {
    deployments.push({
      deployment_id: `d${String(i).padStart(3, '0')}`,
      team_id: `t${((i - 1) % 20) + 1}`,
      criticality: ((i - 1) % 5) + 1,
      windows: [0, 1, 2, 3, 4, 5, 6],
    });
  }
  const tReset = Date.now();
  await resetFleet(baseUrl, {
    teams,
    deployments,
    feed_token: 'ms-feed',
    scanner_token: 'ms-scan',
    ops_token: 'ms-ops',
  });
  assert(Date.now() - tReset < 10000, 'max-scale reset exceeded 10s');

  // Seed 20 packages x 5 releases = 100 releases and 20 advisories across 100 deployments
  for (let p = 1; p <= 20; p++) {
    for (let v = 1; v <= 3; v++) {
      await httpRequest(baseUrl, 'POST', '/releases', {
        token: 'ms-feed',
        idemKey: nextKey('msr'),
        body: { ecosystem: 'wren', package: `pkg-${p}`, version: `${v}.0.0`, day: 0 },
      });
    }
    await httpRequest(baseUrl, 'POST', '/advisories', {
      token: 'ms-feed',
      idemKey: nextKey('msa'),
      body: {
        advisory_id: `ADV-${p}`,
        ecosystem: 'wren',
        package: `pkg-${p}`,
        ranges: [{ introduced: '1.0.0', fixed: '3.0.0' }],
        severity: 60 + (p % 40),
        likelihood: 300,
        day: 0,
      },
    });
  }
  const pkgs30 = [];
  for (let p = 1; p <= 20; p++) pkgs30.push({ ecosystem: 'wren', package: `pkg-${p}`, version: '1.0.0' });
  for (let i = 1; i <= 150; i += 10) {
    await Promise.all(
      deployments.slice(i - 1, i + 9).map((d) =>
        httpRequest(baseUrl, 'POST', `/deployments/${d.deployment_id}/scans`, {
          token: 'ms-scan',
          idemKey: nextKey('mssc'),
          body: { day: 10, packages: pkgs30 },
        })
      )
    );
  }

  // Time late scan, amendment, acceptance, as_of+known read, and plan on 150x20 exposed fleet
  let t0 = Date.now();
  const lateRes = await httpRequest(baseUrl, 'POST', '/deployments/d001/scans', {
    token: 'ms-scan',
    idemKey: nextKey('mslate'),
    body: { day: 2, packages: pkgs30 },
  });
  assert.strictEqual(lateRes.status, 200);
  const lateMs = Date.now() - t0;

  t0 = Date.now();
  const expKnownRes = await httpRequest(baseUrl, 'GET', '/exposures', {
    token: 'ms-ops',
    query: { as_of: 5, known: 10, limit: 100 },
  });
  assert.strictEqual(expKnownRes.status, 200);
  const knownMs = Date.now() - t0;

  t0 = Date.now();
  const planRes = await httpRequest(baseUrl, 'POST', '/plans', {
    token: 'ms-ops',
    idemKey: nextKey('mspl'),
    body: { day: 10, slots: 15 },
  });
  assert.strictEqual(planRes.status, 201);
  const planMs = Date.now() - t0;

  assert(lateMs < 1000, `max-scale late scan took ${lateMs}ms >= 1000ms`);
  assert(knownMs < 1000, `max-scale as_of+known took ${knownMs}ms >= 1000ms`);
  assert(planMs < 1000, `max-scale plan took ${planMs}ms >= 1000ms`);
  console.log(`max-scale latencies: lateScan=${lateMs}ms asOfKnown=${knownMs}ms plan=${planMs}ms`);
}

async function run() {
  const target = await acquireStage4Target();
  try {
    const scenario = buildAdverseStage4Scenario();
    const baseRes = await simulateScenario(target.baseUrl, scenario, 'baseline');
    const svcRes = await simulateScenario(target.baseUrl, scenario, 'service');
    console.log(
      `Stage 4 planner comparison: serviceLoss=${svcRes.totalLoss} baselineLoss=${baseRes.totalLoss} maxLatency=${svcRes.maxLatencyMs}ms`
    );
    assert(
      svcRes.totalLoss <= baseRes.totalLoss,
      `Service loss ${svcRes.totalLoss} worse than starting policy ${baseRes.totalLoss}`
    );
    await runMaxScaleLatencyCheck(target.baseUrl);
    console.log('test_stage4_planner_quality: PASS');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
