'use strict';

const assert = require('assert');
const {
  acquireStage3Target,
  httpRequest,
  nextKey,
  resetFleet,
} = require('./lib/client');

// ============================================================
// Independent Stage 1-3 Version Parser & Comparator
// ============================================================
function isNumToken(s) {
  return /^(0|[1-9][0-9]{0,8})$/.test(s);
}

function splitCranePart(part) {
  const runs = [];
  let i = 0;
  while (i < part.length) {
    const sNon = i;
    while (i < part.length && !(part[i] >= '0' && part[i] <= '9')) i++;
    const non = part.slice(sNon, i);
    const sDig = i;
    while (i < part.length && part[i] >= '0' && part[i] <= '9') i++;
    const digStr = part.slice(sDig, i);
    assert(digStr.length <= 9, `Bad crane digit run: ${part}`);
    runs.push({ non, dig: digStr.length ? Number(digStr) : 0 });
  }
  return runs;
}

function craneCharRank(ch) {
  if (ch === '~') return -1;
  if (ch === '.') return 1000;
  if (ch === '+') return 1001;
  return ch.charCodeAt(0);
}

function compareCraneParts(a, b) {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ra = i < a.length ? a[i] : { non: '', dig: 0 };
    const rb = i < b.length ? b[i] : { non: '', dig: 0 };
    const nlen = Math.max(ra.non.length, rb.non.length);
    for (let j = 0; j < nlen; j++) {
      const ca = j < ra.non.length ? craneCharRank(ra.non[j]) : 0;
      const cb = j < rb.non.length ? craneCharRank(rb.non[j]) : 0;
      if (ca !== cb) return ca - cb;
    }
    if (ra.dig !== rb.dig) return ra.dig - rb.dig;
  }
  return 0;
}

function parseVersion(eco, text) {
  assert(typeof text === 'string' && text.length > 0 && text.length <= 64, `Bad version: ${text}`);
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
            assert(isNumToken(id), `Bad wren pre: ${text}`);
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
    const segs = sm[1].split('.');
    assert(segs.length >= 1 && segs.length <= 5, `Bad heron segs: ${text}`);
    const rel = segs.map((s) => {
      assert(isNumToken(s), `Bad heron seg: ${text}`);
      return Number(s);
    });
    let suffixRank = 4;
    let suffixNum = 0;
    if (sm[2]) {
      assert(isNumToken(sm[3]), `Bad heron suffix: ${text}`);
      suffixRank = sm[2] === 'dev' ? 0 : 5;
      suffixNum = Number(sm[3]);
    } else if (sm[4]) {
      assert(isNumToken(sm[5]), `Bad heron suffix: ${text}`);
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
    const upstream = dash === -1 ? rest : rest.slice(0, dash);
    const revision = dash === -1 ? '0' : rest.slice(dash + 1);
    assert(/^[0-9][0-9A-Za-z.+~]*$/.test(upstream), `Bad crane upstream: ${text}`);
    assert(/^[0-9A-Za-z.+~]+$/.test(revision), `Bad crane rev: ${text}`);
    return { eco, epoch, upstream: splitCranePart(upstream), revision: splitCranePart(revision) };
  }
  throw new Error(`Unknown ecosystem ${eco}`);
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
      } else if (pa.num !== pb.num) {
        return pa.num ? 1 : -1;
      } else if (pa.val !== pb.val) {
        return pa.val < pb.val ? -1 : 1;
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
    const uc = compareCraneParts(a.upstream, b.upstream);
    if (uc !== 0) return uc;
    return compareCraneParts(a.revision, b.revision);
  }
  return 0;
}

function compareVer(eco, a, b) {
  return compareParsed(parseVersion(eco, a), parseVersion(eco, b));
}

function inRange(eco, ver, range) {
  const pv = parseVersion(eco, ver);
  if (range.introduced !== null && compareParsed(pv, parseVersion(eco, range.introduced)) < 0) return false;
  if (range.fixed !== null && compareParsed(pv, parseVersion(eco, range.fixed)) >= 0) return false;
  return true;
}

function inAnyRange(eco, ver, ranges) {
  return ranges.some((r) => inRange(eco, ver, r));
}

function pkgKey(eco, pkg) {
  return `${eco}\0${pkg}`;
}

function canonicalVerKey(eco, ver) {
  const p = parseVersion(eco, ver);
  if (eco === 'plain') return `p:${p.parts.join('.')}`;
  if (eco === 'wren') return `w:${p.major}.${p.minor}.${p.patch}:${p.pre ? p.pre.map((x) => (x.num ? `#${x.val}` : x.val)).join('.') : '!'}`;
  if (eco === 'heron') {
    const rel = [...p.rel];
    while (rel.length > 1 && rel[rel.length - 1] === 0) rel.pop();
    return `h:${p.epoch}!${rel.join('.')}:${p.suffixRank}:${p.suffixNum}`;
  }
  const normPart = (runs) => {
    const copy = runs.map((r) => ({ ...r }));
    while (copy.length > 0 && copy[copy.length - 1].non === '' && copy[copy.length - 1].dig === 0) copy.pop();
    return copy.map((r) => `${r.non}#${r.dig}`).join('|');
  };
  return `c:${p.epoch}:${normPart(p.upstream)}:${normPart(p.revision)}`;
}

// ============================================================
// Independent Fleet Model + Rule 3 / Rule 4 Checker + Starting Policy
// ============================================================
function createModel(resetBody) {
  const releases = new Map(); // pkgKey -> [{version, canon, requires, yanked}]
  const releaseByCanon = new Map(); // pkgKey\0canon -> release obj
  const advisories = new Map(); // advId -> adv obj
  const deployments = new Map(); // depId -> {deployment_id, criticality, windows, packages: Map<pkgKey, ver>, freezes: [], openExposures: Map<advId, exp>}

  for (const d of resetBody.deployments) {
    deployments.set(d.deployment_id, {
      deployment_id: d.deployment_id,
      criticality: d.criticality,
      windows: [...d.windows],
      packages: new Map(),
      freezes: [],
      openExposures: new Map(),
    });
  }

  function fixByOffset(sev) {
    if (sev >= 90) return 7;
    if (sev >= 70) return 30;
    if (sev >= 40) return 90;
    return 180;
  }

  function addRelease(rel) {
    const eco = rel.ecosystem || 'plain';
    const pk = pkgKey(eco, rel.package);
    const canon = canonicalVerKey(eco, rel.version);
    const obj = {
      ecosystem: eco,
      package: rel.package,
      version: rel.version,
      canon,
      requires: (rel.requires || []).map((r) => ({ package: r.package, range: r.range })),
      yanked: false,
    };
    if (!releases.has(pk)) releases.set(pk, []);
    const arr = releases.get(pk);
    arr.push(obj);
    arr.sort((a, b) => compareVer(eco, a.version, b.version));
    releaseByCanon.set(`${pk}\0${canon}`, obj);
  }

  function yankRelease(eco, pkg, ver) {
    const pk = pkgKey(eco, pkg);
    const obj = releaseByCanon.get(`${pk}\0${canonicalVerKey(eco, ver)}`);
    assert(obj, `Model missing release to yank: ${eco} ${pkg} ${ver}`);
    obj.yanked = true;
  }

  function addAdvisory(adv) {
    const eco = adv.ecosystem || 'plain';
    const obj = {
      advisory_id: adv.advisory_id,
      ecosystem: eco,
      package: adv.package,
      ranges: adv.ranges,
      severity: adv.severity,
      exploited_day: null,
      published_day: adv.day,
    };
    advisories.set(adv.advisory_id, obj);
    const pk = pkgKey(eco, adv.package);
    for (const d of deployments.values()) {
      const ver = d.packages.get(pk);
      if (ver !== undefined && inAnyRange(eco, ver, obj.ranges)) {
        d.openExposures.set(adv.advisory_id, {
          advisory_id: adv.advisory_id,
          opened_day: adv.day,
          fix_by: adv.day + fixByOffset(adv.severity),
        });
      }
    }
  }

  function markExploited(advId, day) {
    advisories.get(advId).exploited_day = day;
  }

  function applyScan(depId, day, pkgs) {
    const d = deployments.get(depId);
    d.packages = new Map();
    for (const p of pkgs) {
      d.packages.set(pkgKey(p.ecosystem || 'plain', p.package), p.version);
    }
    for (const adv of advisories.values()) {
      const pk = pkgKey(adv.ecosystem, adv.package);
      const ver = d.packages.get(pk);
      const holds = ver !== undefined && inAnyRange(adv.ecosystem, ver, adv.ranges);
      const has = d.openExposures.has(adv.advisory_id);
      if (holds && !has) {
        d.openExposures.set(adv.advisory_id, {
          advisory_id: adv.advisory_id,
          opened_day: day,
          fix_by: day + fixByOffset(adv.severity),
        });
      } else if (!holds && has) {
        d.openExposures.delete(adv.advisory_id);
      }
    }
  }

  function applyChange(depId, body) {
    const d = deployments.get(depId);
    if (body.criticality !== undefined) d.criticality = body.criticality;
    if (body.windows !== undefined) d.windows = [...body.windows];
  }

  function addFreeze(depId, from, until) {
    deployments.get(depId).freezes.push({ from, until });
  }

  function isFrozen(d, day) {
    return d.freezes.some((f) => day >= f.from && day <= f.until);
  }

  function expWeight(d, exp, day) {
    const adv = advisories.get(exp.advisory_id);
    return (
      d.criticality *
      adv.severity *
      (adv.exploited_day !== null && adv.exploited_day <= day ? 10 : 1) *
      (day > exp.fix_by ? 5 : 1)
    );
  }

  function getRelease(eco, pkg, ver) {
    return releaseByCanon.get(`${pkgKey(eco, pkg)}\0${canonicalVerKey(eco, ver)}`);
  }

  function slotKeyForUpgrade(eco, pkg, ver) {
    if (eco === 'plain') return null; // unique per upgrade
    return `${pkgKey(eco, pkg)}\0${canonicalVerKey(eco, ver)}`;
  }

  function countPlanSlots(upgrades) {
    let slots = 0;
    const shared = new Set();
    for (const u of upgrades) {
      const sk = slotKeyForUpgrade(u.ecosystem || 'plain', u.package, u.version);
      if (sk === null) {
        slots += 1;
      } else if (!shared.has(sk)) {
        shared.add(sk);
        slots += 1;
      }
    }
    return slots;
  }

  // Check whether deployment d's map of upgrades (pkgKey -> relObj) satisfies Stage 3 Rule 3
  function checkDeploymentRule3(d, upgMap) {
    if (upgMap.size === 0) return true;
    // Post-upgrade versions for all packages d runs
    const afterVer = new Map(d.packages);
    for (const [pk, rel] of upgMap.entries()) {
      afterVer.set(pk, rel.version);
    }

    // Check every requirement OF an upgraded package, and every requirement ON an upgraded package
    for (const [pk, ver] of afterVer.entries()) {
      const sep = pk.indexOf('\0');
      const eco = pk.slice(0, sep);
      const rel = getRelease(eco, pk.slice(sep + 1), ver);
      if (!rel) continue;
      const isSrcUpgraded = upgMap.has(pk);
      for (const req of rel.requires) {
        const targetPk = pkgKey(eco, req.package);
        const isDstUpgraded = upgMap.has(targetPk);
        if (!isSrcUpgraded && !isDstUpgraded) continue;
        const targetVer = afterVer.get(targetPk);
        if (targetVer === undefined || !inRange(eco, targetVer, req.range)) {
          return false;
        }
      }
    }
    return true;
  }

  // Constraint-guided exact search on one deployment d for a valid upgrade set S (disjoint from existingUpgs)
  // that uses at most maxNewSlots additional slots beyond existingSharedSlots, satisfies Rule 3 together
  // with existingUpgs, and closes at least one currently-still-open exposure on d.
  function findValidClosingSetForDeployment(d, existingUpgMap, existingSharedSlots, maxNewSlots, openExpsOnD) {
    if (maxNewSlots < 0 || openExpsOnD.length === 0) return null;

    // Build reverse dependency index on d's packages in same eco: pkgKey -> list of running pkgKeys that might require it
    const afterBase = new Map(d.packages);
    for (const [pk, rel] of existingUpgMap.entries()) afterBase.set(pk, rel.version);

    const candidatesCache = new Map();
    function getNewerCandidates(pk) {
      if (candidatesCache.has(pk)) return candidatesCache.get(pk);
      const sep = pk.indexOf('\0');
      const eco = pk.slice(0, sep);
      const curVer = d.packages.get(pk);
      const list = (releases.get(pk) || []).filter(
        (r) => !r.yanked && compareVer(eco, r.version, curVer) > 0
      );
      candidatesCache.set(pk, list);
      return list;
    }

    // Check if an upgrade set (existingUpgMap + addedMap) can still possibly hold, or find minimal failing pkg
    function findFirstBrokenUpgradePackage(curMap) {
      const afterVer = new Map(d.packages);
      for (const [pk, rel] of curMap.entries()) afterVer.set(pk, rel.version);

      for (const [pk, ver] of afterVer.entries()) {
        const sep = pk.indexOf('\0');
        const eco = pk.slice(0, sep);
        const rel = getRelease(eco, pk.slice(sep + 1), ver);
        if (!rel) continue;
        const isSrcUpgraded = curMap.has(pk);
        for (const req of rel.requires) {
          const targetPk = pkgKey(eco, req.package);
          const isDstUpgraded = curMap.has(targetPk);
          if (!isSrcUpgraded && !isDstUpgraded) continue;
          const targetVer = afterVer.get(targetPk);
          if (targetVer === undefined) return { kind: 'missing', srcPk: pk, targetPk };
          if (!inRange(eco, targetVer, req.range)) {
            return { kind: 'range', srcPk: pk, targetPk, eco, range: req.range };
          }
        }
      }
      return null;
    }

    function addedSlotsCost(addedMap) {
      let cost = 0;
      const seenNew = new Set();
      for (const rel of addedMap.values()) {
        if (rel.ecosystem === 'plain') {
          cost += 1;
        } else {
          const sk = `${pkgKey(rel.ecosystem, rel.package)}\0${rel.canon}`;
          if (!existingSharedSlots.has(sk) && !seenNew.has(sk)) {
            seenNew.add(sk);
            cost += 1;
          }
        }
      }
      return cost;
    }

    function dfs(addedMap) {
      if (addedSlotsCost(addedMap) > maxNewSlots) return null;
      const combined = new Map(existingUpgMap);
      for (const [pk, rel] of addedMap.entries()) combined.set(pk, rel);

      const broken = findFirstBrokenUpgradePackage(combined);
      if (!broken) {
        return addedMap;
      }
      if (broken.kind === 'missing') {
        // Only fixable if srcPk is NOT yet in curMap? Actually if srcPk is not in combined, it wouldn't be checked unless targetPk was upgraded,
        // wait: if srcPk is in combined and targetPk is not run on d, changing srcPk might drop that req? No, srcPk is already fixed in combined.
        // Wait: if srcPk was NOT in combined and targetPk IS in combined, upgrading srcPk could change its requires!
        const tryFixSrc = !combined.has(broken.srcPk);
        if (!tryFixSrc) return null;
        for (const rel of getNewerCandidates(broken.srcPk)) {
          addedMap.set(broken.srcPk, rel);
          const res = dfs(addedMap);
          if (res) return res;
          addedMap.delete(broken.srcPk);
        }
        return null;
      }

      // broken.kind === 'range': either upgrade targetPk (if not yet upgraded) to match, OR upgrade srcPk (if not yet upgraded)
      const options = [];
      if (!combined.has(broken.targetPk)) {
        for (const rel of getNewerCandidates(broken.targetPk)) {
          if (inRange(broken.eco, rel.version, broken.range)) options.push([broken.targetPk, rel]);
        }
      }
      if (!combined.has(broken.srcPk)) {
        for (const rel of getNewerCandidates(broken.srcPk)) {
          options.push([broken.srcPk, rel]);
        }
      }
      for (const [pk, rel] of options) {
        addedMap.set(pk, rel);
        const res = dfs(addedMap);
        if (res) return res;
        addedMap.delete(pk);
      }
      return null;
    }

    // Try closing each still-open exposure on d
    for (const exp of openExpsOnD) {
      const adv = advisories.get(exp.advisory_id);
      const pk = pkgKey(adv.ecosystem, adv.package);
      if (existingUpgMap.has(pk)) continue;
      for (const rel of getNewerCandidates(pk)) {
        if (inAnyRange(adv.ecosystem, rel.version, adv.ranges)) continue;
        const addedMap = new Map([[pk, rel]]);
        const res = dfs(addedMap);
        if (res) return res;
      }
    }
    return null;
  }

  function verifyPlan(day, slots, upgrades) {
    const seenDepPkg = new Set();
    const byDep = new Map(); // depId -> Map<pkgKey, rel>

    for (const u of upgrades) {
      const eco = u.ecosystem || 'plain';
      const d = deployments.get(u.deployment_id);
      assert(d, `Plan references unknown deployment ${u.deployment_id}`);
      assert(d.windows.includes(day % 7), `Day ${day} (mod 7 = ${day % 7}) not in ${u.deployment_id} windows ${d.windows}`);
      assert(!isFrozen(d, day), `Deployment ${u.deployment_id} is frozen on day ${day}`);

      const pk = pkgKey(eco, u.package);
      const dpKey = `${u.deployment_id}\0${pk}`;
      assert(!seenDepPkg.has(dpKey), `Duplicate upgrade for ${u.deployment_id} ${eco} ${u.package}`);
      seenDepPkg.add(dpKey);

      const curVer = d.packages.get(pk);
      assert(curVer !== undefined, `${u.deployment_id} does not run ${eco} ${u.package}`);

      const rel = getRelease(eco, u.package, u.version);
      assert(rel, `Target ${eco} ${u.package} ${u.version} not released`);
      assert.strictEqual(rel.version, u.version, `Upgrade version text ${u.version} != released ${rel.version}`);
      assert(!rel.yanked, `Target ${eco} ${u.package} ${u.version} is yanked`);
      assert(compareVer(eco, u.version, curVer) > 0, `Target ${u.version} not newer than ${curVer}`);

      if (!byDep.has(u.deployment_id)) byDep.set(u.deployment_id, new Map());
      byDep.get(u.deployment_id).set(pk, rel);
    }

    const usedSlots = countPlanSlots(upgrades);
    assert(usedSlots <= slots, `Used slots ${usedSlots} > allowed ${slots}`);

    // Stage 3 Rule 3: every requirement of and on an upgraded package holds
    for (const [depId, upgMap] of byDep.entries()) {
      const d = deployments.get(depId);
      assert(checkDeploymentRule3(d, upgMap), `Rule 3 requirement violated on ${depId} on day ${day}`);
    }

    // Stage 3 Rule 4: if usedSlots < slots, no valid set of upgrades on one deployment closes an open exposure
    if (usedSlots < slots) {
      const existingSharedSlots = new Set();
      for (const u of upgrades) {
        const sk = slotKeyForUpgrade(u.ecosystem || 'plain', u.package, u.version);
        if (sk !== null) existingSharedSlots.add(sk);
      }
      const remSlots = slots - usedSlots;

      for (const d of deployments.values()) {
        if (!d.windows.includes(day % 7) || isFrozen(d, day)) continue;
        const existingUpgMap = byDep.get(d.deployment_id) || new Map();
        const stillOpen = [];
        for (const exp of d.openExposures.values()) {
          const adv = advisories.get(exp.advisory_id);
          const pk = pkgKey(adv.ecosystem, adv.package);
          const upgRel = existingUpgMap.get(pk);
          if (upgRel && !inAnyRange(adv.ecosystem, upgRel.version, adv.ranges)) continue;
          stillOpen.push(exp);
        }
        if (stillOpen.length === 0) continue;
        const violation = findValidClosingSetForDeployment(d, existingUpgMap, existingSharedSlots, remSlots, stillOpen);
        assert(!violation, `Rule 4 violated on day ${day} dep ${d.deployment_id}: ${usedSlots}/${slots} slots used, yet a valid closing set exists!`);
      }
    }
  }

  function dayLossAfterPlan(day, upgrades) {
    const upgLookup = new Map();
    for (const u of upgrades) {
      upgLookup.set(`${u.deployment_id}\0${pkgKey(u.ecosystem || 'plain', u.package)}`, u.version);
    }
    let loss = 0;
    for (const d of deployments.values()) {
      for (const exp of d.openExposures.values()) {
        const adv = advisories.get(exp.advisory_id);
        const upgVer = upgLookup.get(`${d.deployment_id}\0${pkgKey(adv.ecosystem, adv.package)}`);
        if (upgVer !== undefined && !inAnyRange(adv.ecosystem, upgVer, adv.ranges)) continue;
        loss += expWeight(d, exp, day);
      }
    }
    return loss;
  }

  // Independent Stage 3 Starting Policy (stage-3.md "A starting policy")
  function planWithStartingPolicy(day, slots) {
    const ranked = [];
    for (const d of deployments.values()) {
      if (!d.windows.includes(day % 7) || isFrozen(d, day)) continue;
      for (const exp of d.openExposures.values()) {
        const adv = advisories.get(exp.advisory_id);
        const pk = pkgKey(adv.ecosystem, adv.package);
        const curVer = d.packages.get(pk);
        const rels = releases.get(pk) || [];
        const hasClosing = rels.some(
          (r) => !r.yanked && compareVer(adv.ecosystem, r.version, curVer) > 0 && !inAnyRange(adv.ecosystem, r.version, adv.ranges)
        );
        if (!hasClosing) continue;
        ranked.push({
          d,
          exp,
          adv,
          pk,
          weight: expWeight(d, exp, day),
        });
      }
    }
    ranked.sort((a, b) => {
      if (b.weight !== a.weight) return b.weight - a.weight;
      if (a.d.deployment_id !== b.d.deployment_id) return a.d.deployment_id < b.d.deployment_id ? -1 : 1;
      return a.adv.advisory_id < b.adv.advisory_id ? -1 : a.adv.advisory_id > b.adv.advisory_id ? 1 : 0;
    });

    const chosen = [];
    const byDep = new Map();
    const sharedSlots = new Set();
    let usedSlots = 0;

    function addUpgrade(depId, pk, rel) {
      chosen.push({
        deployment_id: depId,
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
      });
      if (!byDep.has(depId)) byDep.set(depId, new Map());
      byDep.get(depId).set(pk, rel);
      const sk = slotKeyForUpgrade(rel.ecosystem, rel.package, rel.version);
      if (sk === null) usedSlots += 1;
      else if (!sharedSlots.has(sk)) {
        sharedSlots.add(sk);
        usedSlots += 1;
      }
    }

    function extraSlotFor(rel) {
      const sk = slotKeyForUpgrade(rel.ecosystem, rel.package, rel.version);
      if (sk === null) return 1;
      return sharedSlots.has(sk) ? 0 : 1;
    }

    // Min-cardinality valid co-upgrade set for one exposure (BFS by upgrade count)
    function findMinUpgradeSetForExposure(item) {
      const d = item.d;
      const existing = byDep.get(d.deployment_id) || new Map();
      const remSlots = slots - usedSlots;
      // Search by iterative deepening on upgrade count (1..N)
      const relsPk = (releases.get(item.pk) || []).filter(
        (r) =>
          !r.yanked &&
          compareVer(item.adv.ecosystem, r.version, d.packages.get(item.pk)) > 0 &&
          !inAnyRange(item.adv.ecosystem, r.version, item.adv.ranges)
      );
      if (relsPk.length === 0) return null;

      function getNewer(pk) {
        const sep = pk.indexOf('\0');
        const eco = pk.slice(0, sep);
        const cur = d.packages.get(pk);
        return (releases.get(pk) || []).filter((r) => !r.yanked && compareVer(eco, r.version, cur) > 0);
      }

      function slotCost(added) {
        let c = 0;
        const localShared = new Set();
        for (const r of added.values()) {
          if (r.ecosystem === 'plain') c += 1;
          else {
            const sk = `${pkgKey(r.ecosystem, r.package)}\0${r.canon}`;
            if (!sharedSlots.has(sk) && !localShared.has(sk)) {
              localShared.add(sk);
              c += 1;
            }
          }
        }
        return c;
      }

      function firstBroken(comb) {
        const afterVer = new Map(d.packages);
        for (const [pk, rel] of comb.entries()) afterVer.set(pk, rel.version);
        for (const [pk, ver] of afterVer.entries()) {
          const sep = pk.indexOf('\0');
          const eco = pk.slice(0, sep);
          const rel = getRelease(eco, pk.slice(sep + 1), ver);
          if (!rel) continue;
          const isSrc = comb.has(pk);
          for (const req of rel.requires) {
            const dstPk = pkgKey(eco, req.package);
            const isDst = comb.has(dstPk);
            if (!isSrc && !isDst) continue;
            const dstVer = afterVer.get(dstPk);
            if (dstVer === undefined) return { kind: 'missing', srcPk: pk, dstPk };
            if (!inRange(eco, dstVer, req.range)) return { kind: 'range', srcPk: pk, dstPk, eco, range: req.range };
          }
        }
        return null;
      }

      for (let maxCount = 1; maxCount <= Math.min(8, d.packages.size); maxCount++) {
        let found = null;
        function search(added) {
          if (found) return;
          if (added.size > maxCount) return;
          if (slotCost(added) > remSlots) return;
          const comb = new Map(existing);
          for (const [k, v] of added.entries()) comb.set(k, v);
          const broken = firstBroken(comb);
          if (!broken) {
            found = new Map(added);
            return;
          }
          if (added.size === maxCount) return;
          const opts = [];
          if (broken.kind === 'missing') {
            if (!comb.has(broken.srcPk)) {
              for (const r of getNewer(broken.srcPk)) opts.push([broken.srcPk, r]);
            }
          } else {
            if (!comb.has(broken.dstPk)) {
              for (const r of getNewer(broken.dstPk)) {
                if (inRange(broken.eco, r.version, broken.range)) opts.push([broken.dstPk, r]);
              }
            }
            if (!comb.has(broken.srcPk)) {
              for (const r of getNewer(broken.srcPk)) opts.push([broken.srcPk, r]);
            }
          }
          for (const [pk, r] of opts) {
            added.set(pk, r);
            search(added);
            added.delete(pk);
            if (found) return;
          }
        }
        for (const r of relsPk) {
          search(new Map([[item.pk, r]]));
          if (found) return found;
        }
      }
      return null;
    }

    while (true) {
      let addedSingle = false;
      for (const item of ranked) {
        const existing = byDep.get(item.d.deployment_id) || new Map();
        if (existing.has(item.pk)) continue;
        const curVer = item.d.packages.get(item.pk);
        const rels = releases.get(item.pk) || [];
        let picked = null;
        for (const r of rels) {
          if (r.yanked) continue;
          if (compareVer(item.adv.ecosystem, r.version, curVer) <= 0) continue;
          if (inAnyRange(item.adv.ecosystem, r.version, item.adv.ranges)) continue;
          if (usedSlots + extraSlotFor(r) > slots) continue;
          const testMap = new Map(existing);
          testMap.set(item.pk, r);
          if (checkDeploymentRule3(item.d, testMap)) {
            picked = r;
            break;
          }
        }
        if (picked) {
          addUpgrade(item.d.deployment_id, item.pk, picked);
          addedSingle = true;
          break;
        }
      }
      if (addedSingle) continue;

      let addedGroup = false;
      for (const item of ranked) {
        const existing = byDep.get(item.d.deployment_id) || new Map();
        if (existing.has(item.pk)) continue;
        const group = findMinUpgradeSetForExposure(item);
        if (group) {
          for (const [pk, rel] of group.entries()) {
            addUpgrade(item.d.deployment_id, pk, rel);
          }
          addedGroup = true;
          break;
        }
      }
      if (!addedGroup) break;
    }

    return chosen;
  }

  return {
    addRelease,
    yankRelease,
    addAdvisory,
    markExploited,
    applyScan,
    applyChange,
    addFreeze,
    verifyPlan,
    dayLossAfterPlan,
    planWithStartingPolicy,
  };
}

// Closed-loop runner where the service's own plan upgrades are scanned back in, vs an identical fresh reset run with starting policy
async function runClosedLoopQuarter(baseUrl, name, buildSpec) {
  const tok = { feed: `cl-feed-${name}`, scanner: `cl-scan-${name}`, ops: `cl-ops-${name}`, t1: `cl-t1-${name}` };
  const spec = buildSpec();

  async function runOne(mode) {
    const resetBody = {
      teams: [{ team_id: 't1', token: tok.t1 }],
      deployments: spec.deployments.map((d) => ({ ...d, team_id: 't1' })),
      feed_token: tok.feed,
      scanner_token: tok.scanner,
      ops_token: tok.ops,
    };
    const model = createModel(resetBody);
    const curRun = new Map(); // depId -> Map<pkgKey, {ecosystem, package, version}>
    for (const d of spec.deployments) curRun.set(d.deployment_id, new Map());

    if (mode === 'service') await resetFleet(baseUrl, resetBody);

    let totalLoss = 0;
    let reqId = 0;
    const latencies = [];

    for (const daySpec of spec.days) {
      const day = daySpec.day;
      for (const rel of daySpec.releases || []) {
        const body = { ...rel, day };
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', '/releases', { token: tok.feed, idemKey: `${name}-r-${reqId}`, body });
          assert.strictEqual(r.status, 201, r.text);
        }
        model.addRelease(body);
      }
      for (const y of daySpec.yanks || []) {
        const body = { ...y, day };
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', '/yanks', { token: tok.feed, idemKey: `${name}-y-${reqId}`, body });
          assert.strictEqual(r.status, 200, r.text);
        }
        model.yankRelease(y.ecosystem || 'plain', y.package, y.version);
      }
      for (const adv of daySpec.advisories || []) {
        const body = { ...adv, day };
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', '/advisories', { token: tok.feed, idemKey: `${name}-a-${reqId}`, body });
          assert.strictEqual(r.status, 201, r.text);
        }
        model.addAdvisory(body);
      }
      for (const advId of daySpec.exploited || []) {
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', `/advisories/${advId}/exploited`, { token: tok.feed, idemKey: `${name}-e-${reqId}`, body: { day } });
          assert.strictEqual(r.status, 200, r.text);
        }
        model.markExploited(advId, day);
      }
      for (const frz of daySpec.freezes || []) {
        const body = { ...frz, day };
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', '/freezes', { token: tok.ops, idemKey: `${name}-f-${reqId}`, body });
          assert.strictEqual(r.status, 201, r.text);
        }
        model.addFreeze(frz.deployment_id, frz.from, frz.until);
      }
      for (const sc of daySpec.scans || []) {
        const depMap = curRun.get(sc.deployment_id);
        for (const p of sc.packages) {
          depMap.set(pkgKey(p.ecosystem || 'plain', p.package), {
            ecosystem: p.ecosystem || 'plain',
            package: p.package,
            version: p.version,
          });
        }
        const fullList = [...depMap.values()];
        if (mode === 'service') {
          reqId += 1;
          const r = await httpRequest(baseUrl, 'POST', `/deployments/${sc.deployment_id}/scans`, {
            token: tok.scanner,
            idemKey: `${name}-s-${reqId}`,
            body: { day, packages: fullList },
          });
          assert.strictEqual(r.status, 200, r.text);
        }
        model.applyScan(sc.deployment_id, day, fullList);
      }

      if (daySpec.slots !== undefined) {
        let upgrades;
        if (mode === 'service') {
          reqId += 1;
          const t0 = performance.now();
          const pr = await httpRequest(baseUrl, 'POST', '/plans', {
            token: tok.ops,
            idemKey: `${name}-p-${reqId}`,
            body: { day, slots: daySpec.slots },
          });
          latencies.push(performance.now() - t0);
          assert.strictEqual(pr.status, 201, pr.text);
          upgrades = pr.json.plan.upgrades;
        } else {
          upgrades = model.planWithStartingPolicy(day, daySpec.slots);
        }

        model.verifyPlan(day, daySpec.slots, upgrades);
        totalLoss += model.dayLossAfterPlan(day, upgrades);

        // Carry out upgrades via scans on same day
        const touched = new Set();
        for (const u of upgrades) {
          const eco = u.ecosystem || 'plain';
          curRun.get(u.deployment_id).set(pkgKey(eco, u.package), {
            ecosystem: eco,
            package: u.package,
            version: u.version,
          });
          touched.add(u.deployment_id);
        }
        for (const depId of touched) {
          const fullList = [...curRun.get(depId).values()];
          if (mode === 'service') {
            reqId += 1;
            const r = await httpRequest(baseUrl, 'POST', `/deployments/${depId}/scans`, {
              token: tok.scanner,
              idemKey: `${name}-u-${reqId}`,
              body: { day, packages: fullList },
            });
            assert.strictEqual(r.status, 200, r.text);
          }
          model.applyScan(depId, day, fullList);
        }
      }
    }

    latencies.sort((a, b) => a - b);
    return {
      totalLoss,
      avgLat: latencies.length ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0,
      maxLat: latencies[latencies.length - 1] || 0,
      p95Lat: latencies[Math.floor(latencies.length * 0.95)] || 0,
    };
  }

  const svc = await runOne('service');
  const base = spec.skipBaseline ? null : await runOne('baseline');
  return { svc, base };
}

// ============================================================
// Scenario Builders
// ============================================================
function buildPlainDepsScenario() {
  const rng = makeRng(101);
  const deployments = [];
  for (let i = 0; i < 18; i++) {
    deployments.push({
      deployment_id: `dep-${String(i).padStart(2, '0')}`,
      criticality: (i % 5) + 1,
      windows: [0, 1, 2, 3, 4, 5, 6],
    });
  }
  const releases = [];
  const advisories = [];
  // 4 chains: app-i -> mid-i -> lib-i (requires co-upgrade for lib-i 2.0.0)
  for (let c = 0; c < 6; c++) {
    releases.push({ package: `lib-${c}`, version: '1.0.0' });
    releases.push({ package: `lib-${c}`, version: '2.0.0' });
    releases.push({ package: `lib-${c}`, version: '3.0.0' });
    releases.push({
      package: `mid-${c}`,
      version: '1.0.0',
      requires: [{ package: `lib-${c}`, range: { introduced: null, fixed: '2.0.0' } }],
    });
    releases.push({
      package: `mid-${c}`,
      version: '2.0.0',
      requires: [{ package: `lib-${c}`, range: { introduced: '2.0.0', fixed: '3.0.0' } }],
    });
    releases.push({
      package: `app-${c}`,
      version: '1.0.0',
      requires: [{ package: `mid-${c}`, range: { introduced: null, fixed: '2.0.0' } }],
    });
    releases.push({
      package: `app-${c}`,
      version: '2.0.0',
      requires: [{ package: `mid-${c}`, range: { introduced: '2.0.0', fixed: null } }],
    });
    advisories.push({
      advisory_id: `ADV-lib-${c}`,
      package: `lib-${c}`,
      ranges: [{ introduced: null, fixed: '2.0.0' }],
      severity: 55 + (c % 4) * 10,
      likelihood: 250,
    });
    advisories.push({
      advisory_id: `ADV-mid-${c}`,
      package: `mid-${c}`,
      ranges: [{ introduced: null, fixed: '2.0.0' }],
      severity: 90,
      likelihood: 400,
    });
  }
  const scans = [];
  for (const d of deployments) {
    const pkgs = [];
    for (let c = 0; c < 6; c++) {
      if (rng() < 0.7) {
        pkgs.push({ package: `lib-${c}`, version: '1.0.0' });
        pkgs.push({ package: `mid-${c}`, version: '1.0.0' });
        pkgs.push({ package: `app-${c}`, version: '1.0.0' });
      }
    }
    scans.push({ deployment_id: d.deployment_id, packages: pkgs });
  }
  const days = [];
  for (let day = 0; day < 30; day++) {
    days.push({
      day,
      releases: day === 0 ? releases : [],
      advisories: day === 0 ? advisories : [],
      scans: day === 0 ? scans : [],
      exploited: day === 3 ? ['ADV-lib-0', 'ADV-lib-1'] : [],
      slots: 5,
    });
  }
  return { deployments, days };
}

function buildSharedEcoSlotCoUpgradeScenario() {
  const deployments = [];
  for (let i = 0; i < 20; i++) {
    deployments.push({
      deployment_id: `eco-${String(i).padStart(2, '0')}`,
      criticality: (i % 5) + 1,
      windows: [0, 1, 2, 3, 4, 5, 6],
    });
  }
  const ecos = ['wren', 'heron', 'crane'];
  const releases = [];
  const advisories = [];
  for (const eco of ecos) {
    const v1 = eco === 'wren' ? '1.0.0' : '1.0';
    const v2 = eco === 'wren' ? '2.0.0' : '2.0';
    const v3 = eco === 'wren' ? '3.0.0' : '3.0';
    for (let g = 0; g < 3; g++) {
      releases.push({ ecosystem: eco, package: `core-${g}`, version: v1 });
      releases.push({ ecosystem: eco, package: `core-${g}`, version: v2 });
      releases.push({ ecosystem: eco, package: `core-${g}`, version: v3 });
      releases.push({
        ecosystem: eco,
        package: `svc-${g}`,
        version: v1,
        requires: [{ package: `core-${g}`, range: { introduced: null, fixed: v2 } }],
      });
      releases.push({
        ecosystem: eco,
        package: `svc-${g}`,
        version: v2,
        requires: [{ package: `core-${g}`, range: { introduced: v2, fixed: null } }],
      });
      advisories.push({
        advisory_id: `ADV-${eco}-c${g}`,
        ecosystem: eco,
        package: `core-${g}`,
        ranges: [{ introduced: null, fixed: v2 }],
        severity: 70 + g * 10,
        likelihood: 300,
      });
      // Standalone plain pkg competing for single slots with high weight
      releases.push({ ecosystem: 'plain', package: `solo-${eco}-${g}`, version: '1.0.0' });
      releases.push({ ecosystem: 'plain', package: `solo-${eco}-${g}`, version: '2.0.0' });
      advisories.push({
        advisory_id: `ADV-solo-${eco}-${g}`,
        ecosystem: 'plain',
        package: `solo-${eco}-${g}`,
        ranges: [{ introduced: null, fixed: '2.0.0' }],
        severity: 95,
        likelihood: 400,
      });
    }
  }
  const scans = deployments.map((d, idx) => {
    const pkgs = [];
    for (const eco of ecos) {
      const v1 = eco === 'wren' ? '1.0.0' : '1.0';
      const g = idx % 3;
      pkgs.push({ ecosystem: eco, package: `core-${g}`, version: v1 });
      pkgs.push({ ecosystem: eco, package: `svc-${g}`, version: v1 });
      pkgs.push({ ecosystem: 'plain', package: `solo-${eco}-${g}`, version: '1.0.0' });
    }
    return { deployment_id: d.deployment_id, packages: pkgs };
  });
  const days = [];
  for (let day = 0; day < 25; day++) {
    days.push({
      day,
      releases: day === 0 ? releases : [],
      advisories: day === 0 ? advisories : [],
      scans: day === 0 ? scans : [],
      exploited: day === 2 ? ['ADV-wren-c0', 'ADV-heron-c1'] : [],
      slots: 3,
    });
  }
  return { deployments, days };
}

function buildMixedSparseFreezeYankScenario() {
  const rng = makeRng(303);
  const deployments = [];
  for (let i = 0; i < 24; i++) {
    const w0 = i % 7;
    deployments.push({
      deployment_id: `mix-${String(i).padStart(2, '0')}`,
      criticality: (i % 5) + 1,
      windows: [w0, (w0 + 2) % 7, (w0 + 4) % 7],
    });
  }
  const releases = [];
  const advisories = [];
  for (let i = 0; i < 5; i++) {
    releases.push({ ecosystem: 'heron', package: `db-${i}`, version: '1.0' });
    releases.push({ ecosystem: 'heron', package: `db-${i}`, version: '2.0' });
    releases.push({ ecosystem: 'heron', package: `db-${i}`, version: '2.1' });
    releases.push({
      ecosystem: 'heron',
      package: `orm-${i}`,
      version: '1.0',
      requires: [{ package: `db-${i}`, range: { introduced: null, fixed: '2.0' } }],
    });
    releases.push({
      ecosystem: 'heron',
      package: `orm-${i}`,
      version: '2.0',
      requires: [{ package: `db-${i}`, range: { introduced: '2.0', fixed: null } }],
    });
    advisories.push({
      advisory_id: `A-db-${i}`,
      ecosystem: 'heron',
      package: `db-${i}`,
      ranges: [{ introduced: null, fixed: '2.0' }],
      severity: 65 + i * 7,
      likelihood: 200,
    });
  }
  const scans = deployments.map((d) => {
    const pkgs = [];
    for (let i = 0; i < 5; i++) {
      if (rng() < 0.8) {
        pkgs.push({ ecosystem: 'heron', package: `db-${i}`, version: '1.0' });
        pkgs.push({ ecosystem: 'heron', package: `orm-${i}`, version: '1.0' });
      }
    }
    return { deployment_id: d.deployment_id, packages: pkgs };
  });
  const days = [];
  for (let day = 0; day < 35; day++) {
    const freezes = [];
    if (day === 1) {
      freezes.push({ deployment_id: 'mix-00', from: 2, until: 6 });
      freezes.push({ deployment_id: 'mix-01', from: 3, until: 8 });
    }
    days.push({
      day,
      releases: day === 0 ? releases : [],
      yanks: day === 4 ? [{ ecosystem: 'heron', package: 'db-0', version: '2.0' }] : [],
      advisories: day === 0 ? advisories : [],
      scans: day === 0 ? scans : [],
      freezes,
      exploited: day === 5 ? ['A-db-2'] : [],
      slots: 3,
    });
  }
  return { deployments, days };
}

function makeRng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function buildMixedFourEcoScenario() {
  const rng = makeRng(404);
  const deployments = [];
  for (let i = 0; i < 24; i++) {
    const w0 = i % 7;
    deployments.push({
      deployment_id: `four-${String(i).padStart(2, '0')}`,
      criticality: (i % 5) + 1,
      windows: [w0, (w0 + 2) % 7, (w0 + 4) % 7],
    });
  }
  const releases = [];
  const advisories = [];
  const ecos = ['plain', 'wren', 'heron', 'crane'];
  for (const eco of ecos) {
    const v1 = eco === 'heron' || eco === 'crane' ? '1.0' : '1.0.0';
    const v2 = eco === 'heron' || eco === 'crane' ? '2.0' : '2.0.0';
    releases.push({ ecosystem: eco, package: 'leaf', version: v1 });
    releases.push({ ecosystem: eco, package: 'leaf', version: v2 });
    releases.push({
      ecosystem: eco,
      package: 'app',
      version: v1,
      requires: [{ package: 'leaf', range: { introduced: null, fixed: v2 } }],
    });
    releases.push({
      ecosystem: eco,
      package: 'app',
      version: v2,
      requires: [{ package: 'leaf', range: { introduced: v2, fixed: null } }],
    });
    releases.push({ ecosystem: eco, package: 'solo', version: v1 });
    releases.push({ ecosystem: eco, package: 'solo', version: v2 });
    advisories.push({
      advisory_id: `A-${eco}-leaf`,
      ecosystem: eco,
      package: 'leaf',
      ranges: [{ introduced: null, fixed: v2 }],
      severity: eco === 'heron' ? 92 : 70,
      likelihood: 300,
    });
    advisories.push({
      advisory_id: `A-${eco}-solo`,
      ecosystem: eco,
      package: 'solo',
      ranges: [{ introduced: null, fixed: v2 }],
      severity: eco === 'plain' ? 95 : 60,
      likelihood: 200,
    });
  }
  const scans = deployments.map((d) => {
    const pkgs = [];
    for (const eco of ecos) {
      const v1 = eco === 'heron' || eco === 'crane' ? '1.0' : '1.0.0';
      if (rng() < 0.75) {
        pkgs.push({ ecosystem: eco, package: 'leaf', version: v1 });
        pkgs.push({ ecosystem: eco, package: 'app', version: v1 });
      }
      if (rng() < 0.75) {
        pkgs.push({ ecosystem: eco, package: 'solo', version: v1 });
      }
    }
    return { deployment_id: d.deployment_id, packages: pkgs };
  });
  const days = [];
  for (let day = 0; day < 30; day++) {
    days.push({
      day,
      releases: day === 0 ? releases : [],
      advisories: day === 0 ? advisories : [],
      scans: day === 0 ? scans : [],
      freezes: day === 1 ? [{ deployment_id: 'four-00', from: 2, until: 6 }] : [],
      exploited: day === 3 ? ['A-wren-leaf', 'A-plain-solo'] : [],
      slots: 4,
    });
  }
  return { deployments, days };
}

function buildMaxScaleStage3Scenario() {
  const rng = makeRng(909);
  const deployments = [];
  for (let i = 0; i < 300; i++) {
    deployments.push({
      deployment_id: `d-${String(i).padStart(3, '0')}`,
      criticality: (i % 5) + 1,
      windows: [i % 7, (i + 2) % 7, (i + 4) % 7],
    });
  }
  // 100 packages (25 per eco), ~12 releases each = 1200 releases (<= 3000), 600 advisories, 30 pkgs per deployment, 180 days
  const ecos = ['plain', 'wren', 'heron', 'crane'];
  const releases = [];
  const advisories = [];
  const pkgsMeta = [];

  for (let p = 0; p < 100; p++) {
    const eco = ecos[p % 4];
    const pkg = `p-${String(p).padStart(3, '0')}`;
    const fmt = (maj, min) => (eco === 'heron' || eco === 'crane' ? `${maj}.${min}` : `${maj}.${min}.0`);
    const groupBase = Math.floor(p / 2); // pair p0 (lib) & p1 (client) in same eco? Wait: p%4 must match!
    const partnerIdx = p - 4; // same ecosystem partner 4 indices back
    const hasDep = p >= 8 && p % 8 >= 4;
    for (let v = 1; v <= 10; v++) {
      const ver = fmt(v, 0);
      const reqs = hasDep
        ? [
            {
              package: `p-${String(partnerIdx).padStart(3, '0')}`,
              range: { introduced: v <= 5 ? null : fmt(6, 0), fixed: v <= 5 ? fmt(6, 0) : null },
            },
          ]
        : [];
      releases.push({ ecosystem: eco, package: pkg, version: ver, requires: reqs });
    }
    pkgsMeta.push({ eco, pkg, fmt, partnerIdx, hasDep });
  }

  for (let a = 0; a < 600; a++) {
    const pm = pkgsMeta[a % 100];
    const fixedMajor = 4 + (a % 6);
    advisories.push({
      advisory_id: `ADV-${String(a).padStart(4, '0')}`,
      ecosystem: pm.eco,
      package: pm.pkg,
      ranges: [{ introduced: null, fixed: pm.fmt(fixedMajor, 0) }],
      severity: 20 + ((a * 17) % 81),
      likelihood: 100 + ((a * 31) % 800),
    });
  }

  const scans = deployments.map((d, dIdx) => {
    const chosen = new Set();
    const list = [];
    // Add 15 pairs (30 pkgs total) so every required partner is present on the deployment
    for (let k = 0; k < 15; k++) {
      const pIdx = ((dIdx * 3 + k * 7) % 92) + 8;
      const pm = pkgsMeta[pIdx];
      const baseVer = pm.fmt(1 + (dIdx % 3), 0);
      if (!chosen.has(pm.pkg)) {
        chosen.add(pm.pkg);
        list.push({ ecosystem: pm.eco, package: pm.pkg, version: baseVer });
      }
      if (pm.hasDep && list.length < 30) {
        const partner = pkgsMeta[pm.partnerIdx];
        if (!chosen.has(partner.pkg)) {
          chosen.add(partner.pkg);
          list.push({ ecosystem: partner.eco, package: partner.pkg, version: partner.fmt(1 + (dIdx % 3), 0) });
        }
      }
      if (list.length >= 30) break;
    }
    return { deployment_id: d.deployment_id, packages: list };
  });

  const days = [];
  for (let day = 0; day < 180; day++) {
    days.push({
      day,
      releases: day === 0 ? releases : [],
      advisories: day === 0 ? advisories : [],
      scans: day === 0 ? scans : [],
      exploited: day === 10 ? ['ADV-0000', 'ADV-0010', 'ADV-0020'] : [],
      slots: 12,
    });
  }
  return { deployments, days, skipBaseline: true };
}

async function main() {
  const target = await acquireStage3Target();
  try {
    console.log('1. Plain dependencies & co-upgrades vs starting policy...');
    const r1 = await runClosedLoopQuarter(target.baseUrl, 'plain-deps', buildPlainDepsScenario);
    console.log(`   svcLoss=${r1.svc.totalLoss}, baseLoss=${r1.base.totalLoss}, avg=${r1.svc.avgLat.toFixed(1)}ms, max=${r1.svc.maxLat.toFixed(1)}ms`);
    assert(r1.svc.totalLoss < r1.base.totalLoss, `Expected svcLoss < baseLoss (${r1.svc.totalLoss} vs ${r1.base.totalLoss})`);

    console.log('2. Shared-ecosystem slot-sharing co-upgrades vs starting policy...');
    const r2 = await runClosedLoopQuarter(target.baseUrl, 'shared-eco', buildSharedEcoSlotCoUpgradeScenario);
    console.log(`   svcLoss=${r2.svc.totalLoss}, baseLoss=${r2.base.totalLoss}, avg=${r2.svc.avgLat.toFixed(1)}ms, max=${r2.svc.maxLat.toFixed(1)}ms`);
    assert(r2.svc.totalLoss < r2.base.totalLoss, `Expected svcLoss < baseLoss (${r2.svc.totalLoss} vs ${r2.base.totalLoss})`);

    console.log('3. Mixed 4 ecosystems (1-slot + co-upgrade deps + freezes) vs starting policy...');
    const r3 = await runClosedLoopQuarter(target.baseUrl, 'mixed-4eco', buildMixedFourEcoScenario);
    console.log(`   svcLoss=${r3.svc.totalLoss}, baseLoss=${r3.base.totalLoss}, avg=${r3.svc.avgLat.toFixed(1)}ms, max=${r3.svc.maxLat.toFixed(1)}ms`);
    assert(r3.svc.totalLoss < r3.base.totalLoss, `Expected svcLoss < baseLoss (${r3.svc.totalLoss} vs ${r3.base.totalLoss})`);

    console.log('4. Sparse-window 2-slot-only co-upgrades + exploited urgency vs starting policy...');
    const r4 = await runClosedLoopQuarter(target.baseUrl, 'mixed-freeze', buildMixedSparseFreezeYankScenario);
    console.log(`   svcLoss=${r4.svc.totalLoss}, baseLoss=${r4.base.totalLoss}, avg=${r4.svc.avgLat.toFixed(1)}ms, max=${r4.svc.maxLat.toFixed(1)}ms`);
    assert(r4.svc.totalLoss < r4.base.totalLoss, `Expected svcLoss < baseLoss (${r4.svc.totalLoss} vs ${r4.base.totalLoss})`);

    console.log('5. Max-scale Stage 3 (300 deps, 100 pkgs, 600 advs, 30 pkgs/dep, 180 days) Rule 3/4 & 1s latency...');
    const r5 = await runClosedLoopQuarter(target.baseUrl, 'max-scale', buildMaxScaleStage3Scenario);
    console.log(`   svcLoss=${r5.svc.totalLoss}, avg=${r5.svc.avgLat.toFixed(1)}ms, p95=${r5.svc.p95Lat.toFixed(1)}ms, max=${r5.svc.maxLat.toFixed(1)}ms`);
    assert(r5.svc.maxLat < 1000, `Max plan latency ${r5.svc.maxLat.toFixed(1)}ms exceeded 1000ms budget!`);

    console.log('ALL STAGE 3 PLANNER QUALITY & RULE 3/4 CHECKS PASSED');
  } finally {
    await target.stop();
    target.cleanupDataDir();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
