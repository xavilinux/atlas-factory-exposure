'use strict';

const assert = require('assert');
const {
  acquireStage2Target,
  httpRequest,
  nextKey,
  resetFleet,
} = require('./lib/client');

// Independent Stage 2 version parser & comparator (from Q:\brief\stage-2.md)
function isNumToken(s) {
  return /^(0|[1-9][0-9]{0,8})$/.test(s);
}

function parseVersion(eco, text) {
  assert(typeof text === 'string' && text.length > 0 && text.length <= 64, `Bad version length: ${text}`);
  if (eco === 'plain') {
    const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(text);
    assert(m && isNumToken(m[1]) && isNumToken(m[2]) && isNumToken(m[3]), `Bad plain: ${text}`);
    return { eco, parts: [Number(m[1]), Number(m[2]), Number(m[3])] };
  }
  if (eco === 'wren') {
    const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(text);
    assert(m && isNumToken(m[1]) && isNumToken(m[2]) && isNumToken(m[3]), `Bad wren: ${text}`);
    const pre = m[4]
      ? m[4].split('.').map((id) => {
          if (/^[0-9]+$/.test(id)) {
            assert(isNumToken(id), `Bad numeric pre in wren: ${text}`);
            return { num: true, val: Number(id) };
          }
          return { num: false, val: id };
        })
      : null;
    return { eco, major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre };
  }
  if (eco === 'heron') {
    let rest = text;
    let epoch = 0;
    const bang = rest.indexOf('!');
    if (bang !== -1) {
      const ep = rest.slice(0, bang);
      assert(isNumToken(ep), `Bad heron epoch: ${text}`);
      epoch = Number(ep);
      rest = rest.slice(bang + 1);
    }
    const sm = /^(.*?)(?:\.(dev|post)(\d+)|(a|b|rc)(\d+))?$/.exec(rest);
    assert(sm, `Bad heron: ${text}`);
    const relSegs = sm[1].split('.');
    assert(relSegs.length >= 1 && relSegs.length <= 5, `Bad heron release segs: ${text}`);
    const rel = relSegs.map((s) => {
      assert(isNumToken(s), `Bad heron release num: ${text}`);
      return Number(s);
    });
    let suffixRank = 4; // none
    let suffixNum = 0;
    if (sm[2]) {
      assert(isNumToken(sm[3]), `Bad heron suffix num: ${text}`);
      suffixRank = sm[2] === 'dev' ? 0 : 5;
      suffixNum = Number(sm[3]);
    } else if (sm[4]) {
      assert(isNumToken(sm[5]), `Bad heron suffix num: ${text}`);
      suffixRank = sm[4] === 'a' ? 1 : sm[4] === 'b' ? 2 : 3;
      suffixNum = Number(sm[5]);
    }
    return { eco, epoch, rel, suffixRank, suffixNum };
  }
  if (eco === 'crane') {
    let rest = text;
    let epoch = 0;
    const colon = rest.indexOf(':');
    if (colon !== -1) {
      const ep = rest.slice(0, colon);
      assert(isNumToken(ep), `Bad crane epoch: ${text}`);
      epoch = Number(ep);
      rest = rest.slice(colon + 1);
    }
    const dash = rest.indexOf('-');
    let upstream = rest;
    let revision = '0';
    if (dash !== -1) {
      upstream = rest.slice(0, dash);
      revision = rest.slice(dash + 1);
    }
    assert(/^[0-9][0-9A-Za-z.+~]*$/.test(upstream), `Bad crane upstream: ${text}`);
    assert(/^[0-9A-Za-z.+~]+$/.test(revision), `Bad crane revision: ${text}`);
    return { eco, epoch, upstream: splitCranePart(upstream), revision: splitCranePart(revision) };
  }
  throw new Error(`Unknown ecosystem ${eco}`);
}

function splitCranePart(part) {
  const runs = [];
  let i = 0;
  while (i < part.length) {
    const startNon = i;
    while (i < part.length && !(part[i] >= '0' && part[i] <= '9')) i++;
    const non = part.slice(startNon, i);
    const startDig = i;
    while (i < part.length && part[i] >= '0' && part[i] <= '9') i++;
    const digStr = part.slice(startDig, i);
    assert(digStr.length <= 9, `Crane digit run > 9: ${part}`);
    runs.push({ non, dig: digStr.length ? Number(digStr) : 0 });
  }
  return runs;
}

function craneCharRank(ch) {
  if (ch === '~') return -1;
  // end of run is 0
  if (ch === '.') return 1000;
  if (ch === '+') return 1001;
  return ch.charCodeAt(0); // 'A'(65)..'Z'(90), 'a'(97)..'z'(122) all in (0, 1000)
}

function compareCraneNonDigit(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ra = i < a.length ? craneCharRank(a[i]) : 0;
    const rb = i < b.length ? craneCharRank(b[i]) : 0;
    if (ra !== rb) return ra - rb;
  }
  return 0;
}

function compareCraneParts(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ra = i < a.length ? a[i] : { non: '', dig: 0 };
    const rb = i < b.length ? b[i] : { non: '', dig: 0 };
    const c = compareCraneNonDigit(ra.non, rb.non);
    if (c !== 0) return c;
    if (ra.dig !== rb.dig) return ra.dig - rb.dig;
  }
  return 0;
}

function compareParsed(a, b) {
  assert.strictEqual(a.eco, b.eco);
  if (a.eco === 'plain') {
    for (let i = 0; i < 3; i++) if (a.parts[i] !== b.parts[i]) return a.parts[i] - b.parts[i];
    return 0;
  }
  if (a.eco === 'wren') {
    if (a.major !== b.major) return a.major - b.major;
    if (a.minor !== b.minor) return a.minor - b.minor;
    if (a.patch !== b.patch) return a.patch - b.patch;
    if (a.pre === null && b.pre === null) return 0;
    if (a.pre === null) return 1;
    if (b.pre === null) return -1;
    const len = Math.min(a.pre.length, b.pre.length);
    for (let i = 0; i < len; i++) {
      const pa = a.pre[i];
      const pb = b.pre[i];
      if (pa.num && pb.num) {
        if (pa.val !== pb.val) return pa.val - pb.val;
      } else if (!pa.num && !pb.num) {
        if (pa.val !== pb.val) return pa.val < pb.val ? -1 : 1;
      } else {
        // numeric identifier is newer than alphanumeric one!
        return pa.num ? 1 : -1;
      }
    }
    return a.pre.length - b.pre.length;
  }
  if (a.eco === 'heron') {
    if (a.epoch !== b.epoch) return a.epoch - b.epoch;
    const len = Math.max(a.rel.length, b.rel.length);
    for (let i = 0; i < len; i++) {
      const va = i < a.rel.length ? a.rel[i] : 0;
      const vb = i < b.rel.length ? b.rel[i] : 0;
      if (va !== vb) return va - vb;
    }
    if (a.suffixRank !== b.suffixRank) return a.suffixRank - b.suffixRank;
    return a.suffixNum - b.suffixNum;
  }
  if (a.eco === 'crane') {
    if (a.epoch !== b.epoch) return a.epoch - b.epoch;
    const u = compareCraneParts(a.upstream, b.upstream);
    if (u !== 0) return u;
    return compareCraneParts(a.revision, b.revision);
  }
  throw new Error('unreachable');
}

function inRanges(eco, parsedVer, ranges) {
  for (const r of ranges) {
    const geIntro = r.introduced === null || compareParsed(parsedVer, parseVersion(eco, r.introduced)) >= 0;
    const ltFixed = r.fixed === null || compareParsed(parsedVer, parseVersion(eco, r.fixed)) < 0;
    if (geIntro && ltFixed) return true;
  }
  return false;
}

function fixByOffset(sev) {
  if (sev >= 90) return 7;
  if (sev >= 70) return 30;
  if (sev >= 40) return 90;
  return 180;
}

// Independent Stage 2 Simulator (tracks exact state, checks invariants, runs starting policy)
class Sim {
  constructor(resetSpec) {
    this.deps = new Map();
    for (const d of resetSpec.deployments) {
      this.deps.set(d.deployment_id, {
        deployment_id: d.deployment_id,
        team_id: d.team_id,
        criticality: d.criticality,
        windows: new Set(d.windows),
        packages: new Map(), // `${eco}\0${pkg}` -> { ecosystem, package, version, parsed }
        freezes: [],
      });
    }
    this.releases = new Map(); // `${eco}\0${pkg}` -> [{ version, parsed, yanked }]
    this.advisories = new Map(); // id -> { ... }
    this.exposures = new Map(); // `${dep}\0${adv}` -> { deployment_id, advisory_id, ecosystem, package, opened_day, fix_by }
  }

  pkgKey(eco, pkg) {
    return `${eco}\0${pkg}`;
  }

  addRelease(eco, pkg, ver) {
    const k = this.pkgKey(eco, pkg);
    if (!this.releases.has(k)) this.releases.set(k, []);
    const arr = this.releases.get(k);
    arr.push({ version: ver, parsed: parseVersion(eco, ver), yanked: false });
    arr.sort((a, b) => compareParsed(a.parsed, b.parsed));
  }

  yankRelease(eco, pkg, ver) {
    const p = parseVersion(eco, ver);
    const arr = this.releases.get(this.pkgKey(eco, pkg)) || [];
    for (const r of arr) {
      if (compareParsed(r.parsed, p) === 0) r.yanked = true;
    }
  }

  addAdvisory(adv, day) {
    const rec = {
      ...adv,
      ecosystem: adv.ecosystem || 'plain',
      exploited_day: null,
    };
    this.advisories.set(rec.advisory_id, rec);
    const pk = this.pkgKey(rec.ecosystem, rec.package);
    for (const dep of this.deps.values()) {
      const cur = dep.packages.get(pk);
      if (cur && inRanges(rec.ecosystem, cur.parsed, rec.ranges)) {
        const ek = `${dep.deployment_id}\0${rec.advisory_id}`;
        if (!this.exposures.has(ek)) {
          this.exposures.set(ek, {
            deployment_id: dep.deployment_id,
            advisory_id: rec.advisory_id,
            ecosystem: rec.ecosystem,
            package: rec.package,
            opened_day: day,
            fix_by: day + fixByOffset(rec.severity),
          });
        }
      }
    }
  }

  markExploited(id, day) {
    this.advisories.get(id).exploited_day = day;
  }

  addFreeze(depId, from, until) {
    this.deps.get(depId).freezes.push({ from, until });
  }

  changeDep(depId, chg) {
    const d = this.deps.get(depId);
    if (chg.criticality !== undefined) d.criticality = chg.criticality;
    if (chg.windows !== undefined) d.windows = new Set(chg.windows);
  }

  applyScan(depId, packages, day) {
    const d = this.deps.get(depId);
    d.packages.clear();
    for (const p of packages) {
      const eco = p.ecosystem || 'plain';
      d.packages.set(this.pkgKey(eco, p.package), {
        ecosystem: eco,
        package: p.package,
        version: p.version,
        parsed: parseVersion(eco, p.version),
      });
    }
    // Reconcile exposures for this deployment
    for (const [ek, exp] of [...this.exposures.entries()]) {
      if (exp.deployment_id !== depId) continue;
      const cur = d.packages.get(this.pkgKey(exp.ecosystem, exp.package));
      const adv = this.advisories.get(exp.advisory_id);
      if (!cur || !inRanges(exp.ecosystem, cur.parsed, adv.ranges)) {
        this.exposures.delete(ek);
      }
    }
    for (const adv of this.advisories.values()) {
      const cur = d.packages.get(this.pkgKey(adv.ecosystem, adv.package));
      if (cur && inRanges(adv.ecosystem, cur.parsed, adv.ranges)) {
        const ek = `${depId}\0${adv.advisory_id}`;
        if (!this.exposures.has(ek)) {
          this.exposures.set(ek, {
            deployment_id: depId,
            advisory_id: adv.advisory_id,
            ecosystem: adv.ecosystem,
            package: adv.package,
            opened_day: day,
            fix_by: day + fixByOffset(adv.severity),
          });
        }
      }
    }
  }

  isFrozen(dep, day) {
    return dep.freezes.some((f) => day >= f.from && day <= f.until);
  }

  isEligible(dep, day) {
    return dep.windows.has(day % 7) && !this.isFrozen(dep, day);
  }

  countSlots(upgrades) {
    const shared = new Set();
    let total = 0;
    for (const u of upgrades) {
      if (u.ecosystem === 'plain') {
        total += 1;
      } else {
        const key = `${u.ecosystem}\0${u.package}\0${u.version}`;
        if (!shared.has(key)) {
          shared.add(key);
          total += 1;
        }
      }
    }
    return total;
  }

  verifyPlanInvariants(day, slots, upgrades) {
    const usedSlots = this.countSlots(upgrades);
    assert(usedSlots <= slots, `Day ${day}: usedSlots ${usedSlots} > slots ${slots}`);
    const seenDepPkg = new Set();
    for (const u of upgrades) {
      const dep = this.deps.get(u.deployment_id);
      assert(dep, `Unknown deployment ${u.deployment_id}`);
      assert(dep.windows.has(day % 7), `Day ${day}: ${u.deployment_id} outside window`);
      assert(!this.isFrozen(dep, day), `Day ${day}: ${u.deployment_id} is frozen`);
      const cur = dep.packages.get(this.pkgKey(u.ecosystem, u.package));
      assert(cur, `Day ${day}: ${u.deployment_id} does not run ${u.ecosystem} ${u.package}`);
      const rels = this.releases.get(this.pkgKey(u.ecosystem, u.package)) || [];
      const rel = rels.find((r) => r.version === u.version);
      assert(rel, `Day ${day}: non-exact or unknown release ${u.ecosystem} ${u.package} ${u.version}`);
      assert(!rel.yanked, `Day ${day}: upgraded to yanked release ${u.ecosystem} ${u.package} ${u.version}`);
      assert(compareParsed(rel.parsed, cur.parsed) > 0, `Day ${day}: upgrade ${u.version} not newer than ${cur.version}`);
      const dp = `${u.deployment_id}\0${u.ecosystem}\0${u.package}`;
      assert(!seenDepPkg.has(dp), `Day ${day}: duplicate upgrade for ${dp}`);
      seenDepPkg.add(dp);
    }

    // Rule 4: if usedSlots < slots, NO remaining upgrade allowed by Rule 3 may close an open exposure!
    // Also even when usedSlots == slots, for shared ecosystems, adding an upgrade to an already-chosen (eco, pkg, ver)
    // takes 0 extra slots! Wait: Rule 4 says "A plan's upgrades take fewer than slots slots only when no further upgrade allowed by 3 would close an open exposure."
    if (usedSlots < slots) {
      for (const exp of this.exposures.values()) {
        const dep = this.deps.get(exp.deployment_id);
        if (!this.isEligible(dep, day)) continue;
        const dp = `${exp.deployment_id}\0${exp.ecosystem}\0${exp.package}`;
        if (seenDepPkg.has(dp)) continue;
        const cur = dep.packages.get(this.pkgKey(exp.ecosystem, exp.package));
        const adv = this.advisories.get(exp.advisory_id);
        const rels = this.releases.get(this.pkgKey(exp.ecosystem, exp.package)) || [];
        for (const r of rels) {
          if (!r.yanked && compareParsed(r.parsed, cur.parsed) > 0 && !inRanges(exp.ecosystem, r.parsed, adv.ranges)) {
            assert.fail(`Day ${day}: Rule 4 violated (usedSlots=${usedSlots} < slots=${slots}), ${dp} had closing release ${r.version}`);
          }
        }
      }
    }
  }

  exposureWeight(exp, day) {
    const dep = this.deps.get(exp.deployment_id);
    const adv = this.advisories.get(exp.advisory_id);
    let w = dep.criticality * adv.severity;
    if (adv.exploited_day !== null && adv.exploited_day <= day) w *= 10;
    if (day > exp.fix_by) w *= 5;
    return w;
  }

  computeDayLoss(day) {
    let sum = 0;
    for (const exp of this.exposures.values()) {
      sum += this.exposureWeight(exp, day);
    }
    return sum;
  }

  applyPlanUpgrades(upgrades, day) {
    // Group by deployment and update packages, mimicking team execution + scanner report
    const byDep = new Map();
    for (const u of upgrades) {
      if (!byDep.has(u.deployment_id)) byDep.set(u.deployment_id, []);
      byDep.get(u.deployment_id).push(u);
    }
    const scanEvents = [];
    for (const [depId, list] of byDep.entries()) {
      const dep = this.deps.get(depId);
      for (const u of list) {
        const pk = this.pkgKey(u.ecosystem, u.package);
        dep.packages.set(pk, {
          ecosystem: u.ecosystem,
          package: u.package,
          version: u.version,
          parsed: parseVersion(u.ecosystem, u.version),
        });
      }
      const pkgs = [...dep.packages.values()].map((p) => ({
        ecosystem: p.ecosystem,
        package: p.package,
        version: p.version,
      }));
      this.applyScan(depId, pkgs, day);
      scanEvents.push({ depId, packages: pkgs });
    }
    return scanEvents;
  }

  // Exact implementation of stage-2.md "A starting policy"
  startingPolicyPlan(day, slots) {
    const candidates = [];
    for (const exp of this.exposures.values()) {
      const dep = this.deps.get(exp.deployment_id);
      if (!this.isEligible(dep, day)) continue;
      const cur = dep.packages.get(this.pkgKey(exp.ecosystem, exp.package));
      const adv = this.advisories.get(exp.advisory_id);
      const rels = this.releases.get(this.pkgKey(exp.ecosystem, exp.package)) || [];
      const closing = rels.filter(
        (r) => !r.yanked && compareParsed(r.parsed, cur.parsed) > 0 && !inRanges(exp.ecosystem, r.parsed, adv.ranges)
      );
      if (closing.length > 0) {
        candidates.push({
          exp,
          weight: this.exposureWeight(exp, day),
          closing,
        });
      }
    }
    candidates.sort((a, b) => {
      if (b.weight !== a.weight) return b.weight - a.weight;
      if (a.exp.deployment_id !== b.exp.deployment_id) return a.exp.deployment_id < b.exp.deployment_id ? -1 : 1;
      return a.exp.advisory_id < b.exp.advisory_id ? -1 : a.exp.advisory_id > b.exp.advisory_id ? 1 : 0;
    });

    const chosen = [];
    const seenDepPkg = new Set();
    for (const c of candidates) {
      const dp = `${c.exp.deployment_id}\0${c.exp.ecosystem}\0${c.exp.package}`;
      if (seenDepPkg.has(dp)) continue;
      // Oldest closing release that keeps total slots <= slots
      for (const r of c.closing) {
        const trial = [...chosen, {
          deployment_id: c.exp.deployment_id,
          ecosystem: c.exp.ecosystem,
          package: c.exp.package,
          version: r.version,
        }];
        if (this.countSlots(trial) <= slots) {
          chosen.push(trial[trial.length - 1]);
          seenDepPkg.add(dp);
          break;
        }
      }
    }
    return chosen;
  }
}

const TOK = { feed: 'pq-feed', scanner: 'pq-scan', ops: 'pq-ops', t1: 'pq-t1' };

async function runHttpQuarter(baseUrl, resetSpec, dayScripts) {
  await resetFleet(baseUrl, resetSpec);
  const simCand = new Sim(resetSpec);
  const simStart = new Sim(resetSpec);
  let candLoss = 0;
  let startLoss = 0;

  for (const ev of dayScripts) {
    const { day, releases = [], advisories = [], exploited = [], yanks = [], freezes = [], scans = [], slots } = ev;

    for (const r of releases) {
      const res = await httpRequest(baseUrl, 'POST', '/releases', {
        token: TOK.feed,
        idemKey: nextKey('pq-rel'),
        body: { ecosystem: r.ecosystem, package: r.package, version: r.version, day },
      });
      assert.strictEqual(res.status, 201, res.text);
      simCand.addRelease(r.ecosystem, r.package, r.version);
      simStart.addRelease(r.ecosystem, r.package, r.version);
    }
    for (const a of advisories) {
      const res = await httpRequest(baseUrl, 'POST', '/advisories', {
        token: TOK.feed,
        idemKey: nextKey('pq-adv'),
        body: { ...a, day },
      });
      assert.strictEqual(res.status, 201, res.text);
      simCand.addAdvisory(a, day);
      simStart.addAdvisory(a, day);
    }
    for (const id of exploited) {
      const res = await httpRequest(baseUrl, 'POST', `/advisories/${id}/exploited`, {
        token: TOK.feed,
        idemKey: nextKey('pq-exp'),
        body: { day },
      });
      assert.strictEqual(res.status, 200, res.text);
      simCand.markExploited(id, day);
      simStart.markExploited(id, day);
    }
    for (const y of yanks) {
      const res = await httpRequest(baseUrl, 'POST', '/yanks', {
        token: TOK.feed,
        idemKey: nextKey('pq-yank'),
        body: { ...y, day },
      });
      assert.strictEqual(res.status, 200, res.text);
      simCand.yankRelease(y.ecosystem, y.package, y.version);
      simStart.yankRelease(y.ecosystem, y.package, y.version);
    }
    for (const f of freezes) {
      const res = await httpRequest(baseUrl, 'POST', '/freezes', {
        token: TOK.ops,
        idemKey: nextKey('pq-frz'),
        body: { ...f, day },
      });
      assert.strictEqual(res.status, 201, res.text);
      simCand.addFreeze(f.deployment_id, f.from, f.until);
      simStart.addFreeze(f.deployment_id, f.from, f.until);
    }
    for (const s of scans) {
      const res = await httpRequest(baseUrl, 'POST', `/deployments/${s.deployment_id}/scans`, {
        token: TOK.scanner,
        idemKey: nextKey('pq-sc'),
        body: { day, packages: s.packages },
      });
      assert.strictEqual(res.status, 200, res.text);
      simCand.applyScan(s.deployment_id, s.packages, day);
      simStart.applyScan(s.deployment_id, s.packages, day);
    }

    if (slots !== undefined) {
      const planRes = await httpRequest(baseUrl, 'POST', '/plans', {
        token: TOK.ops,
        idemKey: nextKey('pq-plan'),
        body: { day, slots },
      });
      assert.strictEqual(planRes.status, 201, planRes.text);
      const upgrades = planRes.json.plan.upgrades;
      simCand.verifyPlanInvariants(day, slots, upgrades);

      const candScans = simCand.applyPlanUpgrades(upgrades, day);
      for (const sc of candScans) {
        const res = await httpRequest(baseUrl, 'POST', `/deployments/${sc.depId}/scans`, {
          token: TOK.scanner,
          idemKey: nextKey('pq-ap'),
          body: { day, packages: sc.packages },
        });
        assert.strictEqual(res.status, 200, res.text);
      }

      const startUpgrades = simStart.startingPolicyPlan(day, slots);
      simStart.verifyPlanInvariants(day, slots, startUpgrades);
      simStart.applyPlanUpgrades(startUpgrades, day);

      candLoss += simCand.computeDayLoss(day);
      startLoss += simStart.computeDayLoss(day);
    }
  }
  return { candLoss, startLoss };
}

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function runTests(baseUrl) {
  // Scenario 1: Slot-sharing fanout vs plain
  {
    const resetSpec = {
      teams: [{ team_id: 't1', token: TOK.t1 }],
      deployments: [
        { deployment_id: 'd0', team_id: 't1', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
        ...Array.from({ length: 6 }, (_, i) => ({
          deployment_id: `d${i + 1}`,
          team_id: 't1',
          criticality: 2,
          windows: [0, 1, 2, 3, 4, 5, 6],
        })),
      ],
      feed_token: TOK.feed,
      scanner_token: TOK.scanner,
      ops_token: TOK.ops,
    };
    const days = [
      {
        day: 0,
        releases: [
          { ecosystem: 'plain', package: 'p-hot', version: '1.0.0' },
          { ecosystem: 'plain', package: 'p-hot', version: '2.0.0' },
          { ecosystem: 'heron', package: 'h-shared', version: '1.0' },
          { ecosystem: 'heron', package: 'h-shared', version: '2.0' },
        ],
        advisories: [
          { advisory_id: 'A-plain', ecosystem: 'plain', package: 'p-hot', ranges: [{ introduced: null, fixed: '2.0.0' }], severity: 90, likelihood: 500 },
          { advisory_id: 'A-heron', ecosystem: 'heron', package: 'h-shared', ranges: [{ introduced: null, fixed: '2.0' }], severity: 90, likelihood: 500 },
        ],
        scans: [
          { deployment_id: 'd0', packages: [{ ecosystem: 'plain', package: 'p-hot', version: '1.0.0' }] },
          ...Array.from({ length: 6 }, (_, i) => ({
            deployment_id: `d${i + 1}`,
            packages: [{ ecosystem: 'heron', package: 'h-shared', version: '1.0' }],
          })),
        ],
        slots: 1,
      },
      { day: 1, slots: 1 },
    ];
    const r = await runHttpQuarter(baseUrl, resetSpec, days);
    console.log(`Scenario 1 (slot-sharing fanout): candidate=${r.candLoss}, starting=${r.startLoss}`);
    assert(r.candLoss <= r.startLoss, `Candidate loss ${r.candLoss} > starting ${r.startLoss}`);
  }

  // Scenario 2: Shared higher-version slot consolidation
  {
    const resetSpec = {
      teams: [{ team_id: 't1', token: TOK.t1 }],
      deployments: [
        { deployment_id: 'd1', team_id: 't1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
        { deployment_id: 'd2', team_id: 't1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
      ],
      feed_token: TOK.feed,
      scanner_token: TOK.scanner,
      ops_token: TOK.ops,
    };
    const days = [
      {
        day: 0,
        releases: [
          { ecosystem: 'crane', package: 'c-pkg', version: '1.0' },
          { ecosystem: 'crane', package: 'c-pkg', version: '1.5' },
          { ecosystem: 'crane', package: 'c-pkg', version: '2.0' },
          { ecosystem: 'crane', package: 'c-pkg', version: '3.0' },
        ],
        advisories: [
          { advisory_id: 'A1', ecosystem: 'crane', package: 'c-pkg', ranges: [{ introduced: '1.0', fixed: '2.0' }], severity: 80, likelihood: 500 },
          { advisory_id: 'A2', ecosystem: 'crane', package: 'c-pkg', ranges: [{ introduced: '1.5', fixed: '3.0' }], severity: 80, likelihood: 500 },
        ],
        scans: [
          { deployment_id: 'd1', packages: [{ ecosystem: 'crane', package: 'c-pkg', version: '1.0' }] },
          { deployment_id: 'd2', packages: [{ ecosystem: 'crane', package: 'c-pkg', version: '1.5' }] },
        ],
        slots: 1,
      },
    ];
    const r = await runHttpQuarter(baseUrl, resetSpec, days);
    console.log(`Scenario 2 (shared higher version): candidate=${r.candLoss}, starting=${r.startLoss}`);
    assert(r.candLoss <= r.startLoss, `Candidate loss ${r.candLoss} > starting ${r.startLoss}`);
  }

  // Scenario 3: 35-day multi-ecosystem congested quarter with yanks, freezes, exploited, cliffs
  {
    const rng = makeRng(20261217);
    const ecos = ['plain', 'wren', 'heron', 'crane'];
    const deployments = Array.from({ length: 12 }, (_, i) => ({
      deployment_id: `dep-${String(i).padStart(2, '0')}`,
      team_id: 't1',
      criticality: 1 + (i % 5),
      windows: [i % 7, (i + 3) % 7],
    }));
    const resetSpec = {
      teams: [{ team_id: 't1', token: TOK.t1 }],
      deployments,
      feed_token: TOK.feed,
      scanner_token: TOK.scanner,
      ops_token: TOK.ops,
    };

    const pkgVersions = {
      plain: ['1.0.0', '1.1.0', '1.2.0', '2.0.0'],
      wren: ['1.0.0-alpha', '1.0.0-1', '1.0.0', '2.0.0'],
      heron: ['1.0', '1.1', '2.0rc1', '2.0'],
      crane: ['1.0~rc1', '1.0', '1.0+dfsg', '2.0'],
    };
    const pkgs = [];
    for (let i = 0; i < 8; i++) {
      pkgs.push({ ecosystem: ecos[i % 4], package: `pkg-${i}` });
    }

    const day0Releases = [];
    for (const p of pkgs) {
      for (const v of pkgVersions[p.ecosystem]) {
        day0Releases.push({ ecosystem: p.ecosystem, package: p.package, version: v });
      }
    }
    const day0Scans = deployments.map((d) => ({
      deployment_id: d.deployment_id,
      packages: pkgs
        .filter(() => rng() < 0.65)
        .map((p) => ({
          ecosystem: p.ecosystem,
          package: p.package,
          version: pkgVersions[p.ecosystem][Math.floor(rng() * 2)],
        })),
    }));

    const days = [];
    let advSeq = 0;
    for (let day = 0; day < 35; day++) {
      const ev = { day, slots: 2 };
      if (day === 0) {
        ev.releases = day0Releases;
        ev.scans = day0Scans;
      }
      if (day % 4 === 0 && advSeq < 16) {
        ev.advisories = [];
        for (let k = 0; k < 2; k++) {
          const p = pkgs[(advSeq) % pkgs.length];
          const vs = pkgVersions[p.ecosystem];
          const sev = [95, 80, 55, 30][advSeq % 4];
          ev.advisories.push({
            advisory_id: `Q-ADV-${advSeq}`,
            ecosystem: p.ecosystem,
            package: p.package,
            ranges: [{ introduced: vs[0], fixed: vs[2 + (advSeq % 2)] }],
            severity: sev,
            likelihood: 300,
          });
          advSeq += 1;
        }
      }
      if (day === 5) ev.exploited = ['Q-ADV-0', 'Q-ADV-2'];
      if (day === 6) {
        // Yank intermediate version of heron/pkg-2 so planner must jump to 2.0
        ev.yanks = [{ ecosystem: 'heron', package: 'pkg-2', version: '2.0rc1' }];
      }
      if (day === 10) {
        ev.freezes = [
          { deployment_id: 'dep-00', from: 10, until: 14 },
          { deployment_id: 'dep-05', from: 12, until: 16 },
        ];
      }
      days.push(ev);
    }

    const r = await runHttpQuarter(baseUrl, resetSpec, days);
    console.log(`Scenario 3 (35-day multi-eco congested quarter): candidate=${r.candLoss}, starting=${r.startLoss}`);
    assert(r.candLoss <= r.startLoss, `Candidate loss ${r.candLoss} > starting ${r.startLoss}`);
  }

  // Scenario 4: Large-volume performance check (within 1,000 ms per request)
  {
    const teams = Array.from({ length: 20 }, (_, i) => ({ team_id: `lt-${i}`, token: `lt-tok-${i}` }));
    const deployments = Array.from({ length: 300 }, (_, i) => ({
      deployment_id: `ld-${String(i).padStart(3, '0')}`,
      team_id: `lt-${i % 20}`,
      criticality: 1 + (i % 5),
      windows: [0, 1, 2, 3, 4, 5, 6],
    }));
    await resetFleet(baseUrl, {
      teams,
      deployments,
      feed_token: TOK.feed,
      scanner_token: TOK.scanner,
      ops_token: TOK.ops,
    });

    const ecos = ['plain', 'wren', 'heron', 'crane'];
    const baseVers = {
      plain: ['1.0.0', '1.1.0', '2.0.0'],
      wren: ['1.0.0-rc.1', '1.0.0', '2.0.0'],
      heron: ['1.0', '1.5', '2.0'],
      crane: ['1.0~rc1', '1.0', '2.0'],
    };
    // 100 packages * 3 versions = 300 releases, 100 advisories
    for (let i = 0; i < 100; i++) {
      const eco = ecos[i % 4];
      const pkg = `lpkg-${i}`;
      for (const v of baseVers[eco]) {
        const r = await httpRequest(baseUrl, 'POST', '/releases', {
          token: TOK.feed,
          idemKey: nextKey('lr'),
          body: { ecosystem: eco, package: pkg, version: v, day: 0 },
        });
        assert.strictEqual(r.status, 201);
      }
      const a = await httpRequest(baseUrl, 'POST', '/advisories', {
        token: TOK.feed,
        idemKey: nextKey('la'),
        body: {
          advisory_id: `LA-${i}`,
          ecosystem: eco,
          package: pkg,
          ranges: [{ introduced: baseVers[eco][0], fixed: baseVers[eco][2] }],
          severity: 40 + (i % 60),
          likelihood: 200,
          day: 0,
        },
      });
      assert.strictEqual(a.status, 201);
    }

    let maxScanMs = 0;
    for (let i = 0; i < 300; i++) {
      const pkgs = [];
      for (let j = 0; j < 15; j++) {
        const pid = (i * 7 + j) % 100;
        const eco = ecos[pid % 4];
        pkgs.push({ ecosystem: eco, package: `lpkg-${pid}`, version: baseVers[eco][0] });
      }
      const t0 = Date.now();
      const s = await httpRequest(baseUrl, 'POST', `/deployments/${deployments[i].deployment_id}/scans`, {
        token: TOK.scanner,
        idemKey: nextKey('lsc'),
        body: { day: 1, packages: pkgs },
      });
      const dt = Date.now() - t0;
      if (dt > maxScanMs) maxScanMs = dt;
      assert.strictEqual(s.status, 200);
    }

    const tPlan0 = Date.now();
    const pRes = await httpRequest(baseUrl, 'POST', '/plans', {
      token: TOK.ops,
      idemKey: nextKey('lp'),
      body: { day: 1, slots: 40 },
    });
    const planMs = Date.now() - tPlan0;
    assert.strictEqual(pRes.status, 201);

    const tSum0 = Date.now();
    const sumRes = await httpRequest(baseUrl, 'GET', '/summary', { token: TOK.ops });
    const sumMs = Date.now() - tSum0;
    assert.strictEqual(sumRes.status, 200);

    const tExp0 = Date.now();
    const expRes = await httpRequest(baseUrl, 'GET', '/exposures', { token: TOK.ops, query: { limit: 100 } });
    const expMs = Date.now() - tExp0;
    assert.strictEqual(expRes.status, 200);

    console.log(`Scenario 4 (300 deps, 4500 open exposures): maxScan=${maxScanMs}ms, plan=${planMs}ms, summary=${sumMs}ms, exposures=${expMs}ms`);
    assert(maxScanMs < 1000, `Scan latency ${maxScanMs}ms >= 1000ms`);
    assert(planMs < 1000, `Plan latency ${planMs}ms >= 1000ms`);
    assert(sumMs < 1000, `Summary latency ${sumMs}ms >= 1000ms`);
    assert(expMs < 1000, `Exposures latency ${expMs}ms >= 1000ms`);
  }

  console.log('ALL test_planner_quality CHECKS PASSED!');
}

async function main() {
  const target = await acquireStage2Target();
  try {
    await runTests(target.baseUrl);
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
