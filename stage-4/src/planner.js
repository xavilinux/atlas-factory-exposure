'use strict';

const { parseVersion, compareVersions, versionInRange, versionInRanges } = require('./versions');

const SCHED_HORIZON = 21; // 3 full weeks (exact multiple of 7)
const EVAL_HORIZON = 42;  // 42-day discounted evaluation window avoids boundary bias
const EXPLOIT_REF_DAYS = 90;
const DISCOUNT_GAMMA = 0.94;
const MAX_PLAIN_OTHER = 1500;
const MAX_CYCLES = 400;
const TIME_BUDGET_MS = 160;
const EPS = 1e-6;

const DISCOUNT = new Float64Array(EVAL_HORIZON);
for (let u = 0; u < EVAL_HORIZON; u++) {
  DISCOUNT[u] = Math.pow(DISCOUNT_GAMMA, u);
}

function slaOffsetNum(severity) {
  if (severity >= 90) return 7;
  if (severity >= 70) return 30;
  if (severity >= 40) return 90;
  return 180;
}

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

const exploitMultCache = new Map();
function getExploitMultArray(likelihood) {
  let arr = exploitMultCache.get(likelihood);
  if (arr) return arr;
  arr = new Float64Array(EVAL_HORIZON);
  arr[0] = 1.0;
  if (likelihood === 0) {
    for (let u = 1; u < EVAL_HORIZON; u++) arr[u] = 1.0;
  } else {
    const p = likelihood / 1000.0;
    const base = p >= 1.0 ? 0.001 : (1.0 - p);
    for (let u = 1; u < EVAL_HORIZON; u++) {
      const q = 1.0 - Math.pow(base, u / EXPLOIT_REF_DAYS);
      arr[u] = 1.0 + 9.0 * q;
    }
  }
  exploitMultCache.set(likelihood, arr);
  return arr;
}

// Compute per-deployment & per-(dep, pkg) empirical upgrade reliability from past plans & scans.
function computeUpgradeReliability(state, planDay) {
  const depStats = new Map();       // depId -> { succ, fail }
  const depPkgFails = new Map();    // `${depId}\0${pkgKey}` -> count of failed past plans
  const pendingLate = new Set();    // `${depId}\0${pkgKey}` recently planned while late scans observed

  let fleetSucc = 0;
  let fleetFail = 0;
  const hasLateScans = state.observedLateScans > 0;
  const maxDelay = state.maxObservedScanDelay || 0;

  const parsedVerCache = new Map();
  for (const plan of state.plansByDay.values()) {
    if (plan.day >= planDay) continue;
    const pDay = plan.day;
    const age = Number(planDay - pDay);
    const upgs = plan.upgrades;
    for (let i = 0; i < upgs.length; i++) {
      const u = upgs[i];
      const dep = state.deployments.get(u.deployment_id);
      if (!dep) continue;
      const pkgKey = u.ecosystem + '\0' + u.package;
      const vKey = u.ecosystem + '\0' + u.version;
      let targetParsed = parsedVerCache.get(vKey);
      if (targetParsed === undefined) {
        targetParsed = parseVersion(u.ecosystem, u.version);
        parsedVerCache.set(vKey, targetParsed);
      }
      if (!targetParsed) continue;

      let st = depStats.get(u.deployment_id);
      if (!st) {
        st = { succ: 0, fail: 0 };
        depStats.set(u.deployment_id, st);
      }

      // Check scans of dep on/after pDay
      const scans = dep.scanEvents;
      let sawScanOnOrAfter = false;
      let succeeded = false;
      for (let s = scans.length - 1; s >= 0; s--) {
        if (scans[s].day < pDay) break;
        sawScanOnOrAfter = true;
        const entry = scans[s].packages.get(pkgKey);
        if (!entry || compareVersions(entry.parsed, targetParsed) >= 0) {
          succeeded = true;
          break;
        }
      }

      if (succeeded) {
        st.succ += 1;
        fleetSucc += 1;
      } else if (sawScanOnOrAfter || age >= 15) {
        st.fail += 1.0;
        fleetFail += 1.0;
        const dpKey = u.deployment_id + '\0' + pkgKey;
        depPkgFails.set(dpKey, (depPkgFails.get(dpKey) || 0) + 1);
      } else if (!hasLateScans || age > maxDelay) {
        const w = hasLateScans ? 0.85 : 0.9;
        st.fail += w;
        fleetFail += w;
        const dpKey = u.deployment_id + '\0' + pkgKey;
        depPkgFails.set(dpKey, (depPkgFails.get(dpKey) || 0) + 1);
      } else {
        // Within observed late-scan delay and no scan received since pDay
        st.fail += 0.2;
        fleetFail += 0.2;
        pendingLate.add(u.deployment_id + '\0' + pkgKey);
      }
    }
  }

  const totalFleet = fleetSucc + fleetFail;
  const fleetMean = totalFleet >= 3 ? (fleetSucc + 2.0) / (totalFleet + 2.2) : 0.95;
  const fleetFailRate = totalFleet >= 3 ? (fleetFail / totalFleet) : 0.0;
  const PRIOR_M = 2.5;

  function getMultiplier(depId, pkgKey) {
    const st = depStats.get(depId);
    let p = st ? (st.succ + PRIOR_M * fleetMean) / (st.succ + st.fail + PRIOR_M) : fleetMean;
    if (p < 0.08) p = 0.08;
    if (p > 1.0) p = 1.0;

    const dpKey = depId + '\0' + pkgKey;
    const fails = depPkgFails.get(dpKey) || 0;
    if (fails >= 2) {
      p *= 1.0 / (1.0 + 0.55 * (fails - 1));
      if (p < 0.05) p = 0.05;
    }

    if (pendingLate.has(dpKey) && fleetFailRate < 0.15) {
      p *= 0.45;
    }
    return p;
  }

  return { getMultiplier, fleetFailRate };
}

// Compute exact discounted savings[0..SCHED_HORIZON-1] for upgrading (dep, pkg) to a release with `hitSet`/`hitIndices`.
// Accounts for Stage 4 acceptances (weight = 0 on accepted days), dynamic fix_by, and empirical upgrade reliability.
function evaluateReleaseSavings(state, dep, openExps, advs, hitSet, hitIndices, planDay, relMult = 1.0) {
  const closedExps = [];
  let closedUnacceptedCount = 0;
  const openAdvIdSet = new Set();
  for (let i = 0; i < openExps.length; i++) {
    const exp = openExps[i];
    openAdvIdSet.add(exp.advIdx);
    if (!hitSet || !hitSet.has(exp.advIdx)) {
      closedExps.push(exp);
      if (!exp.acceptedOnPlanDay) closedUnacceptedCount++;
    }
  }

  const newlyOpened = [];
  if (hitIndices.length > 0) {
    for (let i = 0; i < hitIndices.length; i++) {
      const idx = hitIndices[i];
      if (!openAdvIdSet.has(idx)) {
        newlyOpened.push(advs[idx]);
      }
    }
  }

  const savings = new Float64Array(SCHED_HORIZON);
  if (closedExps.length === 0 && newlyOpened.length === 0) {
    return { savings, closedCount: 0, closedUnacceptedCount: 0, openedCount: 0 };
  }

  const crit = dep.criticality;
  const suffix = new Float64Array(EVAL_HORIZON + 1);
  if (closedExps.length > 0) {
    const closedRate = new Float64Array(EVAL_HORIZON);
    for (let i = 0; i < closedExps.length; i++) {
      const exp = closedExps[i];
      const adv = exp.adv;
      const base = crit * adv.severity;
      if (base === 0) continue;
      const isExploited = adv.exploited_day !== null && adv.exploited_day <= planDay;
      const exArr = isExploited ? null : getExploitMultArray(adv.likelihood);
      const fixDiffBig = exp.fix_by - planDay;
      const fixDiff = fixDiffBig > BigInt(EVAL_HORIZON) ? EVAL_HORIZON + 1
        : fixDiffBig < -1n ? -1
        : Number(fixDiffBig);
      const accMask = exp.accMask !== undefined
        ? exp.accMask
        : state.getAcceptanceMask(dep.deployment_id, adv.advisory_id, planDay, EVAL_HORIZON);

      for (let u = 0; u < EVAL_HORIZON; u++) {
        if (accMask !== null && accMask[u] === 1) continue;
        const ov = u > fixDiff ? 5.0 : 1.0;
        const ex = isExploited ? 10.0 : exArr[u];
        closedRate[u] += base * ov * ex * DISCOUNT[u];
      }
    }
    for (let u = EVAL_HORIZON - 1; u >= 0; u--) {
      suffix[u] = suffix[u + 1] + closedRate[u];
    }
  }

  if (newlyOpened.length === 0) {
    for (let t = 0; t < SCHED_HORIZON; t++) {
      savings[t] = suffix[t] * relMult;
    }
  } else {
    const openedTotal = new Float64Array(SCHED_HORIZON);
    const baseSuffix = new Float64Array(EVAL_HORIZON + 1);
    for (let j = 0; j < newlyOpened.length; j++) {
      const adv = newlyOpened[j];
      const base = crit * adv.severity;
      if (base === 0) continue;
      const isExploited = adv.exploited_day !== null && adv.exploited_day <= planDay;
      const exArr = isExploited ? null : getExploitMultArray(adv.likelihood);
      const sla = slaOffsetNum(adv.severity);
      const accMask = state.getAcceptanceMask(dep.deployment_id, adv.advisory_id, planDay, EVAL_HORIZON);
      baseSuffix[EVAL_HORIZON] = 0.0;
      for (let u = EVAL_HORIZON - 1; u >= 0; u--) {
        if (accMask !== null && accMask[u] === 1) {
          baseSuffix[u] = baseSuffix[u + 1];
          continue;
        }
        const ex = isExploited ? 10.0 : exArr[u];
        baseSuffix[u] = baseSuffix[u + 1] + base * ex * DISCOUNT[u];
      }
      for (let t = 0; t < SCHED_HORIZON; t++) {
        const ovStart = t + sla + 1;
        const extraOv = ovStart < EVAL_HORIZON ? 4.0 * baseSuffix[ovStart] : 0.0;
        openedTotal[t] += baseSuffix[t] + extraOv;
      }
    }
    for (let t = 0; t < SCHED_HORIZON; t++) {
      savings[t] = (suffix[t] - openedTotal[t]) * relMult;
    }
  }

  return { savings, closedCount: closedExps.length, closedUnacceptedCount, openedCount: newlyOpened.length };
}

function isBetterEval(ev, bestEval, firstValidDay) {
  const diff = ev.savings[firstValidDay] - bestEval.savings[firstValidDay];
  if (diff > EPS) return true;
  if (Math.abs(diff) <= EPS) {
    if (ev.openedCount !== bestEval.openedCount) return ev.openedCount < bestEval.openedCount;
    if (ev.closedCount !== bestEval.closedCount) return ev.closedCount > bestEval.closedCount;
    if (compareVersions(ev.parsed, bestEval.parsed) > 0) return true;
  }
  return false;
}

// ============================================================================
// Exact Rule 3 & Slot-Counting Utilities
// ============================================================================

function countSlotsOfPlan(planByDep) {
  const shared = new Set();
  let slots = 0;
  for (const depMap of planByDep.values()) {
    for (const rel of depMap.values()) {
      if (rel.ecosystem === 'plain') {
        slots++;
      } else {
        const sk = rel.ecosystem + '\0' + rel.package + '\0' + rel.canonKey;
        if (!shared.has(sk)) {
          shared.add(sk);
          slots++;
        }
      }
    }
  }
  return { slots, shared };
}

// Exact Stage 3 Rule 3 verification for a single deployment and single ecosystem.
// `upgradesByPkgName`: Map<pkgName, Release> for upgraded packages in `eco` on `dep`.
function isDeploymentEcoValid(state, dep, eco, upgradesByPkgName) {
  if (!upgradesByPkgName || upgradesByPkgName.size === 0) return true;

  // Build map of packages dep runs in `eco`
  const running = new Map(); // pkgName -> { entry, postVer, postRel, upgraded }
  for (const entry of dep.packages.values()) {
    if (entry.ecosystem !== eco) continue;
    const upgRel = upgradesByPkgName.get(entry.package);
    if (upgRel) {
      if (upgRel.yanked_day !== null) return false;
      if (compareVersions(upgRel.parsed, entry.parsed) <= 0) return false;
      running.set(entry.package, {
        entry,
        postVer: upgRel.parsed,
        postRel: upgRel,
        upgraded: true,
      });
    } else {
      const pkgKey = eco + '\0' + entry.package;
      const curRel = state.getReleaseForEntry(pkgKey, entry.parsed);
      running.set(entry.package, {
        entry,
        postVer: entry.parsed,
        postRel: curRel,
        upgraded: false,
      });
    }
  }

  // Ensure every upgraded package is actually run by dep
  for (const pkgName of upgradesByPkgName.keys()) {
    if (!running.has(pkgName)) return false;
  }

  // Check every requirement OF an upgraded package and every requirement ON an upgraded package
  for (const [pkgName, info] of running.entries()) {
    const reqs = info.postRel ? info.postRel.requires : null;
    if (!reqs || reqs.length === 0) continue;
    for (let i = 0; i < reqs.length; i++) {
      const req = reqs[i];
      const dst = running.get(req.package);
      const mustHold = info.upgraded || (dst !== undefined && dst.upgraded);
      if (!mustHold) continue;
      if (!dst) return false;
      if (!versionInRange(dst.postVer, req.range)) return false;
    }
  }

  return true;
}

// ============================================================================
// Fleet-Wide Lossless Release Catalog & Per-(Deployment, Ecosystem) Solver
// ============================================================================

// Builds fleet-wide lossless candidate releases per pkgKey:
// Keeps the newest non-yanked release per distinct (advisoryHitKey, fleetIncomingReqMask, outgoingReqsKey).
// Mathematically lossless across all deployments and shared slots because any newer release in the same
// equivalence class satisfies `rel > curVer` whenever an older one does, and has identical advisories & reqs.
function buildFleetCatalog(state) {
  // Collect all incoming requirement ranges targeting each pkgKey across the entire fleet
  const incomingRangesByPkg = new Map(); // pkgKey -> Array<Range>
  for (const relMap of state.releasesByPkg.values()) {
    for (const rel of relMap.values()) {
      const reqs = rel.requires;
      for (let i = 0; i < reqs.length; i++) {
        const r = reqs[i];
        let arr = incomingRangesByPkg.get(r.pkgKey);
        if (!arr) {
          arr = [];
          incomingRangesByPkg.set(r.pkgKey, arr);
        }
        arr.push(r.range);
      }
    }
  }

  // Deduplicate incoming ranges per pkgKey by (introduced, fixed)
  const uniqueIncomingByPkg = new Map();
  for (const [pkgKey, arr] of incomingRangesByPkg.entries()) {
    const seen = new Set();
    const uniq = [];
    for (let i = 0; i < arr.length; i++) {
      const r = arr[i];
      const k = (r.introduced === null ? '' : r.introParsed.canonKey) + '\0' +
                (r.fixed === null ? '' : r.fixedParsed.canonKey);
      if (!seen.has(k)) {
        seen.add(k);
        uniq.push(r);
      }
    }
    uniqueIncomingByPkg.set(pkgKey, uniq);
  }

  const catalog = new Map(); // pkgKey -> { advs, advIdxMap, candsAsc, allNonYankedAsc }

  function getPkgCatalog(pkgKey) {
    let entry = catalog.get(pkgKey);
    if (entry) return entry;

    const relsAsc = state.getSortedReleases(pkgKey) || [];
    const rawAdvs = state.advisoriesByPkg.get(pkgKey) || [];
    const advs = [];
    for (let i = 0; i < rawAdvs.length; i++) {
      if (rawAdvs[i].withdrawn_day === null) advs.push(rawAdvs[i]);
    }
    const advIdxMap = new Map();
    for (let i = 0; i < advs.length; i++) {
      advIdxMap.set(advs[i].advisory_id, i);
    }
    const incRanges = uniqueIncomingByPkg.get(pkgKey) || [];

    const seenEquiv = new Set();
    const candsDesc = [];
    const allNonYankedAsc = [];

    for (let i = 0; i < relsAsc.length; i++) {
      if (relsAsc[i].yanked_day === null) allNonYankedAsc.push(relsAsc[i]);
    }

    for (let i = relsAsc.length - 1; i >= 0; i--) {
      const rel = relsAsc[i];
      if (rel.yanked_day !== null) continue;

      let hitIndices = null;
      let hitKey = '';
      for (let j = 0; j < advs.length; j++) {
        if (versionInRanges(rel.parsed, advs[j].ranges)) {
          if (hitIndices === null) {
            hitIndices = [j];
            hitKey = String(j);
          } else {
            hitIndices.push(j);
            hitKey += ',' + j;
          }
        }
      }

      let incKey = '';
      for (let j = 0; j < incRanges.length; j++) {
        if (versionInRange(rel.parsed, incRanges[j])) {
          incKey += (incKey.length > 0 ? ',' : '') + j;
        }
      }

      let outKey = '';
      if (rel.requires.length > 0) {
        const parts = [];
        for (let j = 0; j < rel.requires.length; j++) {
          const rq = rel.requires[j];
          parts.push(
            rq.package + ':' +
            (rq.range.introduced === null ? '' : rq.range.introParsed.canonKey) + '..' +
            (rq.range.fixed === null ? '' : rq.range.fixedParsed.canonKey)
          );
        }
        parts.sort(cmpStr);
        outKey = parts.join(';');
      }

      const equivKey = hitKey + '|' + incKey + '|' + outKey;
      if (seenEquiv.has(equivKey)) continue;
      seenEquiv.add(equivKey);

      candsDesc.push({
        rel,
        version: rel.version,
        parsed: rel.parsed,
        canonKey: rel.canonKey,
        hitSet: hitIndices ? new Set(hitIndices) : null,
        hitIndices: hitIndices || [],
        slotKey: rel.ecosystem === 'plain' ? null : (pkgKey + '\0' + rel.canonKey),
      });
    }

    candsDesc.reverse(); // ascending version order
    entry = { advs, advIdxMap, candsAsc: candsDesc, allNonYankedAsc };
    catalog.set(pkgKey, entry);
    return entry;
  }

  return { getPkgCatalog };
}

// Build a compact per-(deployment, ecosystem) constraint model for exact conflict-driven co-upgrade solving.
function buildDepEcoModel(state, dep, eco, planDay, fleetCatalog, useAllReleases = false, reliability = null) {
  const pkgs = [];
  const nameToIdx = new Map();

  const entries = [];
  for (const entry of dep.packages.values()) {
    if (entry.ecosystem === eco) entries.push(entry);
  }
  entries.sort((a, b) => cmpStr(a.package, b.package));

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    nameToIdx.set(e.package, i);
    pkgs.push({
      idx: i,
      ecosystem: eco,
      package: e.package,
      pkgKey: eco + '\0' + e.package,
      curEntry: e,
      curRel: state.getReleaseForEntry(eco + '\0' + e.package, e.parsed),
      openExps: [],
      curReqMap: new Map(),     // dstIdx -> Range
      validRels: [],            // compiled candidate releases strictly newer than curEntry & all reqs in dep
      incomingStay: [],         // [{ srcIdx, range }] from STAY packages requiring this pkg
      hasDepConstraint: false,
    });
  }

  const m = pkgs.length;
  const expMap = state.exposuresByDep.get(dep.deployment_id);
  if (expMap) {
    for (const exp of expMap.values()) {
      if (exp.ecosystem !== eco) continue;
      const idx = nameToIdx.get(exp.package);
      if (idx === undefined) continue;
      const cat = fleetCatalog.getPkgCatalog(exp.pkgKey);
      const adv = state.advisories.get(exp.advisory_id);
      if (!adv || adv.withdrawn_day !== null) continue;
      const accMask = state.getAcceptanceMask(dep.deployment_id, exp.advisory_id, planDay, EVAL_HORIZON);
      const acceptedOnPlanDay = accMask !== null && accMask[0] === 1;
      const fixBy = exp.opened_day + BigInt(slaOffsetNum(adv.severity));
      pkgs[idx].openExps.push({
        exp,
        advisory_id: exp.advisory_id,
        adv,
        advIdx: cat.advIdxMap.get(exp.advisory_id),
        fix_by: fixBy,
        accMask,
        acceptedOnPlanDay,
      });
    }
  }

  // Populate curReqMap and incomingStay
  for (let i = 0; i < m; i++) {
    const p = pkgs[i];
    const reqs = p.curRel ? p.curRel.requires : [];
    for (let j = 0; j < reqs.length; j++) {
      const dstIdx = nameToIdx.get(reqs[j].package);
      if (dstIdx !== undefined) {
        p.curReqMap.set(dstIdx, reqs[j].range);
        pkgs[dstIdx].incomingStay.push({ srcIdx: i, range: reqs[j].range });
        p.hasDepConstraint = true;
        pkgs[dstIdx].hasDepConstraint = true;
      }
    }
  }

  const ZERO_SAVINGS = new Float64Array(SCHED_HORIZON);

  // Populate validRels per package (pruning any release requiring a package dep doesn't run)
  // Compute savings lazily for non-exposed helper packages to avoid wasting time on unused helpers!
  for (let i = 0; i < m; i++) {
    const p = pkgs[i];
    const cat = fleetCatalog.getPkgCatalog(p.pkgKey);
    const hasOpenExps = p.openExps.length > 0;
    const sourceList = useAllReleases
      ? cat.allNonYankedAsc.map((rel) => {
          let hitIndices = null;
          for (let j = 0; j < cat.advs.length; j++) {
            if (versionInRanges(rel.parsed, cat.advs[j].ranges)) {
              if (hitIndices === null) hitIndices = [j];
              else hitIndices.push(j);
            }
          }
          return {
            rel,
            version: rel.version,
            parsed: rel.parsed,
            canonKey: rel.canonKey,
            hitSet: hitIndices ? new Set(hitIndices) : null,
            hitIndices: hitIndices || [],
            slotKey: eco === 'plain' ? null : (p.pkgKey + '\0' + rel.canonKey),
          };
        })
      : cat.candsAsc;

    for (let c = 0; c < sourceList.length; c++) {
      const cand = sourceList[c];
      if (compareVersions(cand.parsed, p.curEntry.parsed) <= 0) continue;

      let missingReq = false;
      const reqs = [];
      const reqMap = new Map();
      const rawReqs = cand.rel.requires;
      for (let r = 0; r < rawReqs.length; r++) {
        const dstIdx = nameToIdx.get(rawReqs[r].package);
        if (dstIdx === undefined) {
          missingReq = true;
          break;
        }
        reqs.push({ dstIdx, range: rawReqs[r].range });
        reqMap.set(dstIdx, rawReqs[r].range);
      }
      if (missingReq) continue;
      if (reqs.length > 0) {
        p.hasDepConstraint = true;
        for (let r = 0; r < reqs.length; r++) {
          pkgs[reqs[r].dstIdx].hasDepConstraint = true;
        }
      }

      const relMult = reliability ? reliability.getMultiplier(dep.deployment_id, p.pkgKey) : 1.0;
      if (hasOpenExps) {
        const ev = evaluateReleaseSavings(state, dep, p.openExps, cat.advs, cand.hitSet, cand.hitIndices, planDay, relMult);
        p.validRels.push({
          rel: cand.rel,
          version: cand.version,
          parsed: cand.parsed,
          canonKey: cand.canonKey,
          slotKey: cand.slotKey,
          hitSet: cand.hitSet,
          hitIndices: cand.hitIndices,
          reqs,
          reqMap,
          savings: ev.savings,
          closedCount: ev.closedCount,
          closedUnacceptedCount: ev.closedUnacceptedCount,
          openedCount: ev.openedCount,
        });
      } else {
        // Non-exposed helper: zero savings unless hitIndices.length > 0 (lazily computed on demand)
        const relObj = {
          rel: cand.rel,
          version: cand.version,
          parsed: cand.parsed,
          canonKey: cand.canonKey,
          slotKey: cand.slotKey,
          hitSet: cand.hitSet,
          hitIndices: cand.hitIndices,
          reqs,
          reqMap,
          _savings: cand.hitIndices.length === 0 ? ZERO_SAVINGS : null,
          _state: state,
          _advs: cat.advs,
          _dep: dep,
          _planDay: planDay,
          _relMult: relMult,
          get savings() {
            if (this._savings === null) {
              this._savings = evaluateReleaseSavings(this._state, this._dep, [], this._advs, this.hitSet, this.hitIndices, this._planDay, this._relMult).savings;
            }
            return this._savings;
          },
          closedCount: 0,
          closedUnacceptedCount: 0,
          openedCount: cand.hitIndices.length,
        };
        p.validRels.push(relObj);
      }
    }
  }

  return {
    dep,
    depId: dep.deployment_id,
    eco,
    isPlain: eco === 'plain',
    pkgs,
    nameToIdx,
  };
}

// Check if upgrading `pkgIdx` to `candRel` is consistent with all ALREADY-assigned packages in `assign`.
function isConsistentWithAssigned(model, pkgIdx, candRel, assign) {
  // 1. Outgoing requirements of candRel on already-assigned packages
  const reqs = candRel.reqs;
  for (let i = 0; i < reqs.length; i++) {
    const dst = reqs[i].dstIdx;
    const dstAssigned = assign[dst];
    if (dstAssigned !== null) {
      if (!versionInRange(dstAssigned.parsed, reqs[i].range)) return false;
    }
  }
  // 2. Incoming requirements of already-assigned packages on pkgIdx
  for (let src = 0; src < assign.length; src++) {
    const srcAssigned = assign[src];
    if (srcAssigned === null || src === pkgIdx) continue;
    const range = srcAssigned.reqMap.get(pkgIdx);
    if (range !== undefined && !versionInRange(candRel.parsed, range)) {
      return false;
    }
  }
  return true;
}

// Find all currently-STAY packages (`assign[w] === null`) that have a violated constraint with `assign`.
function findConflictedStayPackages(model, assign) {
  const m = model.pkgs.length;
  const conflicted = [];
  const marked = new Uint8Array(m);

  for (let u = 0; u < m; u++) {
    const aRel = assign[u];
    if (aRel === null) continue;
    // Outgoing from assigned u to STAY w
    const reqs = aRel.reqs;
    for (let i = 0; i < reqs.length; i++) {
      const w = reqs[i].dstIdx;
      if (assign[w] === null && !marked[w]) {
        if (!versionInRange(model.pkgs[w].curEntry.parsed, reqs[i].range)) {
          marked[w] = 1;
          conflicted.push(w);
        }
      }
    }
    // Incoming from STAY w to assigned u
    const incStay = model.pkgs[u].incomingStay;
    for (let i = 0; i < incStay.length; i++) {
      const w = incStay[i].srcIdx;
      if (assign[w] === null && !marked[w]) {
        if (!versionInRange(aRel.parsed, incStay[i].range)) {
          marked[w] = 1;
          conflicted.push(w);
        }
      }
    }
  }
  return conflicted;
}

// Exact conflict-driven co-upgrade solver for one (dep, eco, targetIdx, targetCandRel).
// Finds the optimal Rule-3-valid extension `S` (packages not in `fixedAssign`) fitting in `maxAddSlots`.
// Returns null if infeasible within `maxAddSlots`, or `{ added: Array<{ pkgIdx, cand }>, addSlots, netSavings }`.
function solveCoUpgradeForRelease(model, targetIdx, targetCand, fixedAssign, paidShared, maxAddSlots, opts) {
  const m = model.pkgs.length;
  const isPlain = model.isPlain;
  const evalDay = opts.evalDay || 0;
  const minimizeUpgrades = Boolean(opts.minimizeUpgrades);
  const minimizeSlotsFirst = Boolean(opts.minimizeSlotsFirst);
  const nodeLimit = opts.nodeLimit || 15000;

  // Build starting assignment
  const assign = fixedAssign ? fixedAssign.slice() : new Array(m).fill(null);
  if (assign[targetIdx] !== null) return null;

  const targetCost = isPlain ? 1 : (paidShared && paidShared.has(targetCand.slotKey) ? 0 : 1);
  if (targetCost > maxAddSlots) return null;

  if (!isConsistentWithAssigned(model, targetIdx, targetCand, assign)) return null;
  assign[targetIdx] = targetCand;

  // Fast path: check if zero conflicts!
  const initConflicts = findConflictedStayPackages(model, assign);
  if (initConflicts.length === 0) {
    return {
      added: [{ pkgIdx: targetIdx, cand: targetCand }],
      addSlots: targetCost,
      netSavings: targetCand.savings[evalDay],
    };
  }

  // Compute an initial lower bound on minimum possible slots & upgrades from initConflicts:
  // If we find a clean solution hitting this exact lower bound with no helper penalty and no exposed helpers, we can stop immediately!
  let nodesVisited = 0;
  let best = null; // { added, addSlots, netSavings, count }
  let hitOptimalLowerBound = false;
  const addedList = [{ pkgIdx: targetIdx, cand: targetCand }];

  // Upper bound on positive extra savings any unassigned package could possibly contribute
  const pkgMaxPosSav = new Float64Array(m);
  let totalUnassignedPosSav = 0.0;
  for (let i = 0; i < m; i++) {
    if (assign[i] !== null || model.pkgs[i].openExps.length === 0) continue;
    let mx = 0.0;
    const rels = model.pkgs[i].validRels;
    for (let r = 0; r < rels.length; r++) {
      if (rels[r].savings[evalDay] > mx) mx = rels[r].savings[evalDay];
    }
    pkgMaxPosSav[i] = mx;
    totalUnassignedPosSav += mx;
  }

  function isBetterSol(addSlots, netSavings, count) {
    if (!best) return true;
    if (minimizeUpgrades) {
      if (count !== best.count) return count < best.count;
      if (addSlots !== best.addSlots) return addSlots < best.addSlots;
      return netSavings > best.netSavings + EPS;
    }
    if (minimizeSlotsFirst) {
      if (addSlots !== best.addSlots) return addSlots < best.addSlots;
      if (Math.abs(netSavings - best.netSavings) > EPS) return netSavings > best.netSavings;
      return count < best.count;
    }
    const curRatio = netSavings > 0
      ? netSavings / (addSlots === 0 ? 0.25 : addSlots)
      : (netSavings - 1e-3 * addSlots);
    const bestRatio = best.netSavings > 0
      ? best.netSavings / (best.addSlots === 0 ? 0.25 : best.addSlots)
      : (best.netSavings - 1e-3 * best.addSlots);
    if (Math.abs(curRatio - bestRatio) > EPS) return curRatio > bestRatio;
    if (addSlots !== best.addSlots) return addSlots < best.addSlots;
    return count < best.count;
  }

  const rootMinSlots = targetCost + (isPlain ? initConflicts.length : 0);
  const rootMinCount = 1 + initConflicts.length;
  let initConflictsHaveExposure = false;
  for (let i = 0; i < initConflicts.length; i++) {
    if (model.pkgs[initConflicts[i]].openExps.length > 0) {
      initConflictsHaveExposure = true;
      break;
    }
  }
  const fastAcceptLimit = opts.fastAcceptLimit || 0;

  function dfs(curAddSlots, curSavings, conflicts, remPosSav) {
    if (hitOptimalLowerBound) return;
    nodesVisited++;
    if (nodesVisited > nodeLimit) return;
    if (fastAcceptLimit > 0 && best !== null && nodesVisited > fastAcceptLimit) return;

    if (conflicts.length === 0) {
      if (isBetterSol(curAddSlots, curSavings, addedList.length)) {
        best = {
          added: addedList.slice(),
          addSlots: curAddSlots,
          netSavings: curSavings,
          count: addedList.length,
        };
        // Check if we achieved a provably optimal solution at the root lower bound!
        if (minimizeUpgrades && best.count === rootMinCount && best.addSlots <= rootMinSlots) {
          hitOptimalLowerBound = true;
        } else if (!minimizeUpgrades && best.addSlots <= rootMinSlots &&
                   best.netSavings >= targetCand.savings[evalDay] - EPS && !initConflictsHaveExposure) {
          hitOptimalLowerBound = true;
        }
      }
      return;
    }

    // Forward check all conflicted STAY packages & compute MRV + lower bound on extra slots
    let minCostLb = 0;
    let bestVar = -1;
    let bestVarCands = null;

    for (let i = 0; i < conflicts.length; i++) {
      const w = conflicts[i];
      const rels = model.pkgs[w].validRels;
      const validCands = [];
      let wMinCost = 2;
      for (let r = 0; r < rels.length; r++) {
        const cr = rels[r];
        const c = isPlain ? 1 : (paidShared && paidShared.has(cr.slotKey) ? 0 : 1);
        if (curAddSlots + c > maxAddSlots) continue;
        if (!isConsistentWithAssigned(model, w, cr, assign)) continue;
        validCands.push({ cr, cost: c });
        if (c < wMinCost) wMinCost = c;
      }
      if (validCands.length === 0) return; // Dead end!
      minCostLb += wMinCost;
      const lbSlots = curAddSlots + minCostLb;
      if (lbSlots > maxAddSlots) return; // Slot budget prune!

      if (best) {
        if (minimizeUpgrades && addedList.length + conflicts.length >= best.count) return;
        if (minimizeSlotsFirst && lbSlots > best.addSlots) return;
        // Optimistic ratio upper-bound prune!
        if (!minimizeUpgrades && !minimizeSlotsFirst) {
          const maxPossibleSav = curSavings + remPosSav;
          const optRatio = maxPossibleSav > 0
            ? maxPossibleSav / (lbSlots === 0 ? 0.25 : lbSlots)
            : (maxPossibleSav - 1e-3 * lbSlots);
          const bestRatio = best.netSavings > 0
            ? best.netSavings / (best.addSlots === 0 ? 0.25 : best.addSlots)
            : (best.netSavings - 1e-3 * best.addSlots);
          if (optRatio <= bestRatio + EPS && lbSlots >= best.addSlots) return;
        }
      }

      if (bestVar === -1 || validCands.length < bestVarCands.length) {
        bestVar = w;
        bestVarCands = validCands;
      }
    }

    // Order candidate releases for bestVar: paid shared slots (cost 0) first, then highest savings, then newest
    bestVarCands.sort((a, b) => {
      if (a.cost !== b.cost) return a.cost - b.cost;
      const ds = b.cr.savings[evalDay] - a.cr.savings[evalDay];
      if (Math.abs(ds) > EPS) return ds > 0 ? 1 : -1;
      return compareVersions(b.cr.parsed, a.cr.parsed);
    });

    const nextRemPos = remPosSav - pkgMaxPosSav[bestVar];
    for (let i = 0; i < bestVarCands.length; i++) {
      if (hitOptimalLowerBound || nodesVisited > nodeLimit) return;
      const { cr, cost } = bestVarCands[i];
      if (curAddSlots + cost > maxAddSlots) continue;

      assign[bestVar] = cr;
      addedList.push({ pkgIdx: bestVar, cand: cr });

      const nextConflicts = findConflictedStayPackages(model, assign);
      dfs(curAddSlots + cost, curSavings + cr.savings[evalDay], nextConflicts, nextRemPos);

      addedList.pop();
      assign[bestVar] = null;
    }
  }

  dfs(targetCost, targetCand.savings[evalDay], initConflicts, totalUnassignedPosSav);
  return best;
}

// ============================================================================
// Binary Max-Heap for CELF Lazy Submodular Greedy
// ============================================================================

class MaxHeap {
  constructor() {
    this.data = [];
  }
  get size() {
    return this.data.length;
  }
  peek() {
    return this.data.length > 0 ? this.data[0] : null;
  }
  push(item) {
    const a = this.data;
    a.push(item);
    let i = a.length - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (this._better(a[i], a[p])) {
        const tmp = a[i]; a[i] = a[p]; a[p] = tmp;
        i = p;
      } else break;
    }
  }
  pop() {
    const a = this.data;
    if (a.length === 0) return null;
    const top = a[0];
    const last = a.pop();
    if (a.length > 0) {
      a[0] = last;
      let i = 0;
      const n = a.length;
      while (true) {
        let best = i;
        const l = (i << 1) + 1;
        const r = l + 1;
        if (l < n && this._better(a[l], a[best])) best = l;
        if (r < n && this._better(a[r], a[best])) best = r;
        if (best !== i) {
          const tmp = a[i]; a[i] = a[best]; a[best] = tmp;
          i = best;
        } else break;
      }
    }
    return top;
  }
  _better(x, y) {
    if (x.gain !== y.gain) return x.gain > y.gain;
    if (x.day !== y.day) return x.day < y.day;
    return x.actId < y.actId;
  }
}

function estimateFutureCaps(state, planDay, slots) {
  const cap = new Int32Array(SCHED_HORIZON);
  cap[0] = slots;

  const history = state.planHistory;
  const recentWindow = [];
  const histStart = Math.max(0, history.length - 6);
  for (let i = histStart; i < history.length; i++) {
    recentWindow.push(history[i].slots);
  }
  recentWindow.push(slots);
  const recentAvg = recentWindow.reduce((a, b) => a + b, 0) / recentWindow.length;

  const dowHist = [[], [], [], [], [], [], []];
  for (let i = Math.max(0, history.length - 28); i < history.length; i++) {
    const d = Number(history[i].day % 7n);
    dowHist[d].push(history[i].slots);
  }
  dowHist[Number(planDay % 7n)].push(slots);

  for (let t = 1; t < SCHED_HORIZON; t++) {
    const d = Number((planDay + BigInt(t)) % 7n);
    const list = dowHist[d];
    let est;
    if (list.length >= 2) {
      const slice = list.slice(-3);
      est = slice.reduce((a, b) => a + b, 0) / slice.length;
    } else if (list.length === 1) {
      est = 0.5 * list[0] + 0.5 * recentAvg;
    } else {
      est = recentAvg;
    }
    cap[t] = Math.max(0, Math.min(1000, Math.round(est)));
  }
  return cap;
}

// ============================================================================
// Stage 2 Fast-Path Multi-Day Planner (used when !state.hasAnyRequirements)
// ============================================================================

function buildPackageCandidatesSimple(state, pkgKey) {
  const relsAsc = state.getSortedReleases(pkgKey);
  if (!relsAsc || relsAsc.length === 0) return { candidates: [], newestClean: null, advs: [] };
  const rawAdvs = state.advisoriesByPkg.get(pkgKey) || [];
  const advs = [];
  for (let i = 0; i < rawAdvs.length; i++) {
    if (rawAdvs[i].withdrawn_day === null) advs.push(rawAdvs[i]);
  }

  const seenKeys = new Set();
  const candidates = [];
  let newestClean = null;

  for (let i = relsAsc.length - 1; i >= 0; i--) {
    const rel = relsAsc[i];
    if (rel.yanked_day !== null) continue;
    let hitIndices = null;
    let key = '';
    for (let j = 0; j < advs.length; j++) {
      if (versionInRanges(rel.parsed, advs[j].ranges)) {
        if (hitIndices === null) {
          hitIndices = [j];
          key = String(j);
        } else {
          hitIndices.push(j);
          key += ',' + j;
        }
      }
    }
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    const cand = {
      version: rel.version,
      parsed: rel.parsed,
      canonKey: rel.canonKey,
      hitSet: hitIndices ? new Set(hitIndices) : null,
      hitIndices: hitIndices || [],
    };
    candidates.push(cand);
    if (hitIndices === null && newestClean === null) {
      newestClean = cand;
    }
  }

  return { candidates, newestClean, advs };
}

function planNoRequirements(state, planDay, slots) {
  const startTime = Date.now();
  const planDow = Number(planDay % 7n);
  const reliability = computeUpgradeReliability(state, planDay);
  const pkgCache = new Map();
  const advIndexByPkg = new Map();

  function getPkgInfo(pkgKey) {
    let info = pkgCache.get(pkgKey);
    if (!info) {
      info = buildPackageCandidatesSimple(state, pkgKey);
      pkgCache.set(pkgKey, info);
      const idxMap = new Map();
      for (let i = 0; i < info.advs.length; i++) {
        idxMap.set(info.advs[i].advisory_id, i);
      }
      advIndexByPkg.set(pkgKey, idxMap);
    }
    return info;
  }

  const depPkgs = [];
  const plainActions = [];
  const sharedBundleMap = new Map();
  const day0EligibleDpIndices = [];

  const depEntries = [];
  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    if (expMap.size === 0) continue;
    const dep = state.deployments.get(depId);
    if (!dep) continue;
    depEntries.push([depId, dep, expMap]);
  }
  depEntries.sort((a, b) => cmpStr(a[0], b[0]));

  for (let di = 0; di < depEntries.length; di++) {
    const [depId, dep, expMap] = depEntries[di];

    const validDays = [];
    const validDayMask = new Uint8Array(SCHED_HORIZON);
    for (let t = 0; t < SCHED_HORIZON; t++) {
      const dow = (planDow + t) % 7;
      if ((dep.windowMask & (1 << dow)) !== 0) {
        const targetDay = planDay + BigInt(t);
        if (!state.isDeploymentFrozenOn(dep, targetDay)) {
          validDays.push(t);
          validDayMask[t] = 1;
        }
      }
    }
    if (validDays.length === 0) continue;
    const firstValidDay = validDays[0];
    const inWindowToday = validDayMask[0] === 1;

    const byPkg = new Map();
    for (const exp of expMap.values()) {
      let arr = byPkg.get(exp.pkgKey);
      if (!arr) {
        arr = [];
        byPkg.set(exp.pkgKey, arr);
      }
      arr.push(exp);
    }
    const pkgKeysSorted = Array.from(byPkg.keys()).sort(cmpStr);

    for (let pi = 0; pi < pkgKeysSorted.length; pi++) {
      const pkgKey = pkgKeysSorted[pi];
      const exps = byPkg.get(pkgKey);
      const pkgEntry = dep.packages.get(pkgKey);
      if (!pkgEntry) continue;
      const pkgInfo = getPkgInfo(pkgKey);
      if (pkgInfo.candidates.length === 0) continue;
      const idxMap = advIndexByPkg.get(pkgKey);

      const enrichedExps = [];
      for (let i = 0; i < exps.length; i++) {
        const exp = exps[i];
        const adv = state.advisories.get(exp.advisory_id);
        if (!adv || adv.withdrawn_day !== null) continue;
        const accMask = state.getAcceptanceMask(depId, exp.advisory_id, planDay, EVAL_HORIZON);
        const acceptedOnPlanDay = accMask !== null && accMask[0] === 1;
        enrichedExps.push({
          adv,
          advIdx: idxMap.get(exp.advisory_id),
          fix_by: exp.opened_day + BigInt(slaOffsetNum(adv.severity)),
          accMask,
          acceptedOnPlanDay,
        });
      }
      if (enrichedExps.length === 0) continue;

      const eco = pkgEntry.ecosystem;
      const pkgName = pkgEntry.package;
      const relMult = reliability.getMultiplier(depId, pkgKey);

      if (eco === 'plain') {
        let bestEval = null;
        let bestUnaccEval = null;
        if (pkgInfo.newestClean && compareVersions(pkgEntry.parsed, pkgInfo.newestClean.parsed) < 0) {
          const ev = evaluateReleaseSavings(state, dep, enrichedExps, pkgInfo.advs, pkgInfo.newestClean.hitSet, pkgInfo.newestClean.hitIndices, planDay, relMult);
          if (ev.closedCount > 0) {
            bestEval = { ...ev, version: pkgInfo.newestClean.version, parsed: pkgInfo.newestClean.parsed, canonKey: pkgInfo.newestClean.canonKey };
            if (ev.closedUnacceptedCount > 0) bestUnaccEval = bestEval;
          }
        } else {
          for (let c = 0; c < pkgInfo.candidates.length; c++) {
            const cand = pkgInfo.candidates[c];
            if (compareVersions(pkgEntry.parsed, cand.parsed) >= 0) continue;
            const raw = evaluateReleaseSavings(state, dep, enrichedExps, pkgInfo.advs, cand.hitSet, cand.hitIndices, planDay, relMult);
            if (raw.closedCount === 0) continue;
            const ev = { ...raw, version: cand.version, parsed: cand.parsed, canonKey: cand.canonKey };
            if (!bestEval || isBetterEval(ev, bestEval, firstValidDay)) {
              bestEval = ev;
            }
            if (ev.closedUnacceptedCount > 0 && (!bestUnaccEval || isBetterEval(ev, bestUnaccEval, firstValidDay))) {
              bestUnaccEval = ev;
            }
          }
        }
        if (!bestEval) continue;

        const dpIdx = depPkgs.length;
        depPkgs.push({
          dpIdx,
          deployment_id: depId,
          ecosystem: eco,
          package: pkgName,
          pkgKey,
          inWindowToday,
          validDays,
          validDayMask,
          bestEval,
          bestUnaccEval,
          allEvals: [bestEval],
        });
        if (inWindowToday) day0EligibleDpIndices.push(dpIdx);

        const membersByDay = Array.from({ length: SCHED_HORIZON }, () => []);
        for (let k = 0; k < validDays.length; k++) {
          const t = validDays[k];
          if (bestEval.savings[t] > EPS) {
            membersByDay[t].push({ dpIdx, val: bestEval.savings[t] });
          }
        }
        plainActions.push({
          id: -1,
          kind: 'plain',
          deployment_id: depId,
          ecosystem: eco,
          package: pkgName,
          pkgKey,
          version: bestEval.version,
          canonKey: bestEval.canonKey,
          dpIdx,
          firstVal: bestEval.savings[firstValidDay],
          inWindowToday,
          validDays,
          membersByDay,
        });
      } else {
        const validEvals = [];
        let bestEval = null;
        let bestUnaccEval = null;
        for (let c = 0; c < pkgInfo.candidates.length; c++) {
          const cand = pkgInfo.candidates[c];
          if (compareVersions(pkgEntry.parsed, cand.parsed) >= 0) continue;
          const raw = evaluateReleaseSavings(state, dep, enrichedExps, pkgInfo.advs, cand.hitSet, cand.hitIndices, planDay, relMult);
          if (raw.closedCount === 0) continue;
          const ev = { ...raw, version: cand.version, parsed: cand.parsed, canonKey: cand.canonKey };
          validEvals.push(ev);
          if (!bestEval || isBetterEval(ev, bestEval, firstValidDay)) {
            bestEval = ev;
          }
          if (ev.closedUnacceptedCount > 0 && (!bestUnaccEval || isBetterEval(ev, bestUnaccEval, firstValidDay))) {
            bestUnaccEval = ev;
          }
        }
        if (validEvals.length === 0) continue;

        const dpIdx = depPkgs.length;
        depPkgs.push({
          dpIdx,
          deployment_id: depId,
          ecosystem: eco,
          package: pkgName,
          pkgKey,
          inWindowToday,
          validDays,
          validDayMask,
          bestEval,
          bestUnaccEval,
          allEvals: validEvals,
        });
        if (inWindowToday) day0EligibleDpIndices.push(dpIdx);

        for (let ei = 0; ei < validEvals.length; ei++) {
          const ev = validEvals[ei];
          const bKey = pkgKey + '\0' + ev.canonKey;
          let bundle = sharedBundleMap.get(bKey);
          if (!bundle) {
            bundle = {
              id: -1,
              kind: 'shared',
              deployment_id: null,
              ecosystem: eco,
              package: pkgName,
              pkgKey,
              version: ev.version,
              canonKey: ev.canonKey,
              membersByDay: Array.from({ length: SCHED_HORIZON }, () => []),
              activeDays: [],
            };
            sharedBundleMap.set(bKey, bundle);
          }
          for (let k = 0; k < validDays.length; k++) {
            const t = validDays[k];
            if (ev.savings[t] > EPS) {
              bundle.membersByDay[t].push({ dpIdx, val: ev.savings[t] });
            }
          }
        }
      }
    }
  }

  if (day0EligibleDpIndices.length === 0) return [];

  // Fast path if all day-0 worthwhile/Rule-4-required choices fit within slots
  {
    const fastPicks = [];
    let neededSlots = 0;
    const sharedNeeded = new Set();
    for (let i = 0; i < day0EligibleDpIndices.length; i++) {
      const dp = depPkgs[day0EligibleDpIndices[i]];
      let chosenEv = null;
      if (dp.bestEval.savings[0] > EPS) {
        chosenEv = dp.bestEval;
      } else if (dp.bestUnaccEval) {
        chosenEv = dp.bestUnaccEval;
      }
      if (!chosenEv) continue;
      fastPicks.push({ dp, ev: chosenEv });
      if (dp.ecosystem === 'plain') {
        neededSlots++;
      } else {
        const sk = dp.pkgKey + '\0' + chosenEv.canonKey;
        if (!sharedNeeded.has(sk)) {
          sharedNeeded.add(sk);
          neededSlots++;
        }
      }
    }
    if (neededSlots <= slots) {
      const out = fastPicks.map(({ dp, ev }) => ({
        deployment_id: dp.deployment_id,
        ecosystem: dp.ecosystem,
        package: dp.package,
        version: ev.version,
      }));
      out.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.ecosystem, b.ecosystem) || cmpStr(a.package, b.package));
      return out;
    }
  }

  const actions = [];
  const sharedByPkgKey = new Map();

  const sharedKeysSorted = Array.from(sharedBundleMap.keys()).sort(cmpStr);
  for (let i = 0; i < sharedKeysSorted.length; i++) {
    const b = sharedBundleMap.get(sharedKeysSorted[i]);
    const activeDays = [];
    for (let t = 0; t < SCHED_HORIZON; t++) {
      if (b.membersByDay[t].length > 0) activeDays.push(t);
    }
    b.activeDays = activeDays;
    if (activeDays.length === 0) continue;
    b.id = actions.length;
    actions.push(b);
    let list = sharedByPkgKey.get(b.pkgKey);
    if (!list) {
      list = [];
      sharedByPkgKey.set(b.pkgKey, list);
    }
    list.push(b);
  }

  const plainDay0Pos = [];
  const plainOtherPos = [];
  for (let i = 0; i < plainActions.length; i++) {
    const a = plainActions[i];
    if (a.firstVal <= EPS) continue;
    if (a.inWindowToday) plainDay0Pos.push(a);
    else plainOtherPos.push(a);
  }
  if (plainOtherPos.length > MAX_PLAIN_OTHER) {
    plainOtherPos.sort((a, b) => b.firstVal - a.firstVal);
    plainOtherPos.length = MAX_PLAIN_OTHER;
  }
  const keptPlain = plainDay0Pos.concat(plainOtherPos);
  for (let i = 0; i < keptPlain.length; i++) {
    const a = keptPlain[i];
    a.activeDays = a.validDays.filter((t) => a.membersByDay[t].length > 0);
    if (a.activeDays.length === 0) continue;
    a.id = actions.length;
    actions.push(a);
  }

  const numActions = actions.length;
  const numDps = depPkgs.length;
  const H = SCHED_HORIZON;
  const U = H;
  const NUM_NODES = H + 1;
  const cap = estimateFutureCaps(state, planDay, slots);

  const used = new Int32Array(H);
  const schedList = Array.from({ length: H }, () => []);
  const schedSet = Array.from({ length: H }, () => new Set());
  const plainDayOf = new Int32Array(numActions);
  plainDayOf.fill(U);

  const dpBestVal = new Float64Array(numDps);
  const dpCovers = Array.from({ length: numDps }, () => []);

  function computeAddGain(actId, day) {
    const members = actions[actId].membersByDay[day];
    let gain = 0.0;
    for (let i = 0; i < members.length; i++) {
      const m = members[i];
      const cur = dpBestVal[m.dpIdx];
      if (m.val > cur) gain += (m.val - cur);
    }
    return gain;
  }

  function computeRemoveLoss(actId, day) {
    const members = actions[actId].membersByDay[day];
    let loss = 0.0;
    for (let i = 0; i < members.length; i++) {
      const m = members[i];
      const cur = dpBestVal[m.dpIdx];
      if (m.val < cur - EPS) continue;
      const cov = dpCovers[m.dpIdx];
      let secondBest = 0.0;
      for (let j = 0; j < cov.length; j++) {
        const c = cov[j];
        if (c.actId === actId && c.day === day) continue;
        if (c.val > secondBest) secondBest = c.val;
      }
      if (cur > secondBest) loss += (cur - secondBest);
    }
    return loss;
  }

  function computeShiftDelta(actId, fromDay, toDay) {
    const act = actions[actId];
    if (act.kind === 'plain') {
      return act.membersByDay[toDay][0].val - dpBestVal[act.dpIdx];
    }
    const fromMembers = act.membersByDay[fromDay];
    const toMembers = act.membersByDay[toDay];
    const touched = new Map();
    for (let i = 0; i < fromMembers.length; i++) {
      touched.set(fromMembers[i].dpIdx, { fromVal: fromMembers[i].val, toVal: 0.0 });
    }
    for (let i = 0; i < toMembers.length; i++) {
      const m = toMembers[i];
      const existing = touched.get(m.dpIdx);
      if (existing) existing.toVal = m.val;
      else touched.set(m.dpIdx, { fromVal: 0.0, toVal: m.val });
    }
    let delta = 0.0;
    for (const [dpIdx, info] of touched.entries()) {
      const curBest = dpBestVal[dpIdx];
      let baseWithoutFrom;
      if (info.fromVal < curBest - EPS) {
        baseWithoutFrom = curBest;
      } else {
        const cov = dpCovers[dpIdx];
        baseWithoutFrom = 0.0;
        for (let j = 0; j < cov.length; j++) {
          const c = cov[j];
          if (c.actId === actId && c.day === fromDay) continue;
          if (c.val > baseWithoutFrom) baseWithoutFrom = c.val;
        }
      }
      const afterVal = info.toVal > baseWithoutFrom ? info.toVal : baseWithoutFrom;
      delta += (afterVal - curBest);
    }
    return delta;
  }

  function applyAdd(actId, day) {
    const act = actions[actId];
    schedSet[day].add(actId);
    schedList[day].push(actId);
    used[day]++;
    if (act.kind === 'plain') plainDayOf[actId] = day;
    const members = act.membersByDay[day];
    for (let i = 0; i < members.length; i++) {
      const m = members[i];
      dpCovers[m.dpIdx].push({ actId, day, val: m.val });
      if (m.val > dpBestVal[m.dpIdx]) dpBestVal[m.dpIdx] = m.val;
    }
  }

  function applyRemove(actId, day) {
    const act = actions[actId];
    schedSet[day].delete(actId);
    const arr = schedList[day];
    const pos = arr.indexOf(actId);
    if (pos !== -1) {
      arr[pos] = arr[arr.length - 1];
      arr.pop();
    }
    used[day]--;
    if (act.kind === 'plain') plainDayOf[actId] = U;
    const members = act.membersByDay[day];
    for (let i = 0; i < members.length; i++) {
      const m = members[i];
      const cov = dpCovers[m.dpIdx];
      let best = 0.0;
      for (let j = cov.length - 1; j >= 0; j--) {
        if (cov[j].actId === actId && cov[j].day === day) {
          cov[j] = cov[cov.length - 1];
          cov.pop();
        }
      }
      for (let j = 0; j < cov.length; j++) {
        if (cov[j].val > best) best = cov[j].val;
      }
      dpBestVal[m.dpIdx] = best;
    }
  }

  function totalObjective() {
    let sum = 0.0;
    for (let i = 0; i < numDps; i++) sum += dpBestVal[i];
    return sum;
  }

  // Step 1: CELF Lazy Submodular Greedy
  const heap = new MaxHeap();
  for (let a = 0; a < numActions; a++) {
    const act = actions[a];
    for (let k = 0; k < act.activeDays.length; k++) {
      const t = act.activeDays[k];
      if (cap[t] <= 0) continue;
      const g = computeAddGain(a, t);
      if (g > EPS) heap.push({ actId: a, day: t, gain: g });
    }
  }

  while (heap.size > 0) {
    const top = heap.pop();
    const { actId, day } = top;
    if (used[day] >= cap[day]) continue;
    if (schedSet[day].has(actId)) continue;
    if (actions[actId].kind === 'plain' && plainDayOf[actId] !== U) continue;

    const curGain = computeAddGain(actId, day);
    if (curGain <= EPS) continue;

    const nextTop = heap.peek();
    if (!nextTop || curGain >= nextTop.gain - EPS) {
      applyAdd(actId, day);
    } else {
      heap.push({ actId, day, gain: curGain });
    }
  }

  // Step 2: Positive-Cycle-Canceling Local Search on (H+1)-node residual graph
  const weight = Array.from({ length: NUM_NODES }, () => new Float64Array(NUM_NODES));
  const bestAct = Array.from({ length: NUM_NODES }, () => new Int32Array(NUM_NODES));

  function recomputeRow(u) {
    const wRow = weight[u];
    const bRow = bestAct[u];
    wRow.fill(-Infinity);
    bRow.fill(-2);

    if (u < H) {
      const bucket = schedList[u];
      for (let idx = 0; idx < bucket.length; idx++) {
        const actId = bucket[idx];
        const act = actions[actId];
        const evictGain = -computeRemoveLoss(actId, u);
        if (evictGain > wRow[U]) {
          wRow[U] = evictGain;
          bRow[U] = actId;
        }
        const adays = act.activeDays;
        for (let k = 0; k < adays.length; k++) {
          const v = adays[k];
          if (v === u || cap[v] <= 0 || schedSet[v].has(actId)) continue;
          const gain = computeShiftDelta(actId, u, v);
          if (gain > wRow[v]) {
            wRow[v] = gain;
            bRow[v] = actId;
          }
        }
      }
      if (used[u] < cap[u] && 0.0 > wRow[U]) {
        wRow[U] = 0.0;
        bRow[U] = -1;
      }
    } else {
      for (let actId = 0; actId < numActions; actId++) {
        const act = actions[actId];
        if (act.kind === 'plain' && plainDayOf[actId] !== U) continue;
        const adays = act.activeDays;
        for (let k = 0; k < adays.length; k++) {
          const v = adays[k];
          if (cap[v] <= 0 || schedSet[v].has(actId)) continue;
          const gain = computeAddGain(actId, v);
          if (gain > EPS && gain > wRow[v]) {
            wRow[v] = gain;
            bRow[v] = actId;
          }
        }
      }
      for (let v = 0; v < H; v++) {
        if (used[v] > 0 && 0.0 > wRow[v]) {
          wRow[v] = 0.0;
          bRow[v] = -1;
        }
      }
    }
  }

  for (let u = 0; u < NUM_NODES; u++) recomputeRow(u);

  const dist = new Float64Array(NUM_NODES);
  const pred = new Int32Array(NUM_NODES);

  for (let iter = 0; iter < MAX_CYCLES; iter++) {
    if ((iter & 7) === 7 && (Date.now() - startTime) >= TIME_BUDGET_MS) break;

    dist.fill(0.0);
    pred.fill(-1);
    let updatedNode = -1;

    for (let step = 0; step < NUM_NODES; step++) {
      updatedNode = -1;
      for (let a = 0; a < NUM_NODES; a++) {
        const da = dist[a];
        const wRow = weight[a];
        for (let b = 0; b < NUM_NODES; b++) {
          if (a === b) continue;
          const w = wRow[b];
          if (w === -Infinity) continue;
          const candDist = da + w;
          if (candDist > dist[b] + EPS) {
            dist[b] = candDist;
            pred[b] = a;
            updatedNode = b;
          }
        }
      }
      if (updatedNode === -1) break;
    }

    if (updatedNode === -1) break;

    let cur = updatedNode;
    for (let s = 0; s < NUM_NODES; s++) cur = pred[cur];

    const cycleNodes = [];
    const seenInCycle = new Uint8Array(NUM_NODES);
    let walk = cur;
    while (!seenInCycle[walk]) {
      seenInCycle[walk] = 1;
      cycleNodes.push(walk);
      walk = pred[walk];
    }
    const startIdx = cycleNodes.indexOf(walk);
    const simpleRev = cycleNodes.slice(startIdx);

    const edges = [];
    let approxCycleWeight = 0.0;
    let validCycle = true;
    for (let k = simpleRev.length - 1; k >= 0; k--) {
      const v = simpleRev[k];
      const u = pred[v];
      const w = weight[u][v];
      const actId = bestAct[u][v];
      if (actId === -2 || w === -Infinity) {
        validCycle = false;
        break;
      }
      approxCycleWeight += w;
      edges.push({ u, v, actId });
    }
    if (!validCycle || approxCycleWeight <= EPS) break;

    const beforeObj = totalObjective();
    const removed = [];
    const added = [];
    let conflict = false;

    for (let e = 0; e < edges.length; e++) {
      const { u, actId } = edges[e];
      if (actId === -1 || u === U) continue;
      if (!schedSet[u].has(actId)) {
        conflict = true;
        break;
      }
      applyRemove(actId, u);
      removed.push({ actId, day: u });
    }
    if (!conflict) {
      for (let e = 0; e < edges.length; e++) {
        const { v, actId } = edges[e];
        if (actId === -1 || v === U) continue;
        if (schedSet[v].has(actId) || (actions[actId].kind === 'plain' && plainDayOf[actId] !== U)) {
          conflict = true;
          break;
        }
        applyAdd(actId, v);
        added.push({ actId, day: v });
      }
    }

    const afterObj = conflict ? -Infinity : totalObjective();
    if (conflict || afterObj <= beforeObj + EPS) {
      for (let i = added.length - 1; i >= 0; i--) applyRemove(added[i].actId, added[i].day);
      for (let i = removed.length - 1; i >= 0; i--) applyAdd(removed[i].actId, removed[i].day);
      break;
    }

    let hasShared = false;
    for (let e = 0; e < edges.length; e++) {
      if (edges[e].actId >= 0 && actions[edges[e].actId].kind === 'shared') {
        hasShared = true;
        break;
      }
    }
    if (hasShared) {
      for (let u = 0; u < NUM_NODES; u++) recomputeRow(u);
    } else {
      const touched = new Set();
      for (let e = 0; e < edges.length; e++) {
        touched.add(edges[e].u);
        touched.add(edges[e].v);
      }
      for (const node of touched) recomputeRow(node);
    }
  }

  // Step 3: Day-0 Same-Package Swap Polish
  if ((Date.now() - startTime) < TIME_BUDGET_MS) {
    let improved = true;
    let swapRounds = 0;
    while (improved && swapRounds < 10 && (Date.now() - startTime) < TIME_BUDGET_MS) {
      improved = false;
      swapRounds++;
      const day0Copy = schedList[0].slice();
      for (let i = 0; i < day0Copy.length; i++) {
        const actId = day0Copy[i];
        const act = actions[actId];
        if (act.kind !== 'shared') continue;
        const siblings = sharedByPkgKey.get(act.pkgKey);
        if (!siblings || siblings.length <= 1) continue;

        const baseObj = totalObjective();
        applyRemove(actId, 0);
        let bestAlt = -1;
        let bestGain = 0.0;
        for (let j = 0; j < siblings.length; j++) {
          const alt = siblings[j];
          if (alt.id === actId || schedSet[0].has(alt.id)) continue;
          if (alt.membersByDay[0].length === 0) continue;
          const g = computeAddGain(alt.id, 0);
          const newObj = totalObjective() + g;
          if (newObj > baseObj + EPS && (newObj - baseObj) > bestGain) {
            bestGain = newObj - baseObj;
            bestAlt = alt.id;
          }
        }
        if (bestAlt !== -1) {
          applyAdd(bestAlt, 0);
          improved = true;
        } else {
          applyAdd(actId, 0);
        }
      }
    }
  }

  // Step 4: Collect Day-0 + Free-Ride + Unconditional Rule 4 Enforcement
  const assignedDp = new Map();
  const day0Acts = schedList[0];
  for (let i = 0; i < day0Acts.length; i++) {
    const act = actions[day0Acts[i]];
    if (act.kind === 'plain') {
      const m = act.membersByDay[0][0];
      assignedDp.set(m.dpIdx, { version: act.version, canonKey: act.canonKey, val: m.val });
    } else {
      const members = act.membersByDay[0];
      for (let j = 0; j < members.length; j++) {
        const m = members[j];
        const cur = assignedDp.get(m.dpIdx);
        if (!cur || m.val > cur.val + EPS) {
          assignedDp.set(m.dpIdx, { version: act.version, canonKey: act.canonKey, val: m.val });
        }
      }
    }
  }

  function recountSlots() {
    const sharedUsed = new Set();
    let count = 0;
    for (const [dpIdx, info] of assignedDp.entries()) {
      const dp = depPkgs[dpIdx];
      if (dp.ecosystem === 'plain') {
        count++;
      } else {
        const sk = dp.pkgKey + '\0' + info.canonKey;
        if (!sharedUsed.has(sk)) {
          sharedUsed.add(sk);
          count++;
        }
      }
    }
    return { count, sharedUsed };
  }

  let slotInfo = recountSlots();
  let usedSlots = slotInfo.count;
  let sharedUsedSet = slotInfo.sharedUsed;

  // Positive free-ride sweep
  for (let i = 0; i < day0EligibleDpIndices.length; i++) {
    const dpIdx = day0EligibleDpIndices[i];
    if (assignedDp.has(dpIdx)) continue;
    const dp = depPkgs[dpIdx];
    if (dp.ecosystem === 'plain') continue;
    let bestFree = null;
    for (let j = 0; j < dp.allEvals.length; j++) {
      const ev = dp.allEvals[j];
      if (sharedUsedSet.has(dp.pkgKey + '\0' + ev.canonKey) && ev.savings[0] > EPS) {
        if (!bestFree || ev.savings[0] > bestFree.savings[0]) bestFree = ev;
      }
    }
    if (bestFree) {
      assignedDp.set(dpIdx, { version: bestFree.version, canonKey: bestFree.canonKey, val: bestFree.savings[0] });
    }
  }

  // Unconditional Rule 4 enforcement (only exposures NOT accepted on planDay count for Rule 4)
  if (usedSlots < slots) {
    for (let i = 0; i < day0EligibleDpIndices.length; i++) {
      const dpIdx = day0EligibleDpIndices[i];
      if (assignedDp.has(dpIdx)) continue;
      const dp = depPkgs[dpIdx];
      if (dp.ecosystem === 'plain') continue;
      let bestFree = null;
      for (let j = 0; j < dp.allEvals.length; j++) {
        const ev = dp.allEvals[j];
        if (ev.closedUnacceptedCount === 0) continue;
        if (sharedUsedSet.has(dp.pkgKey + '\0' + ev.canonKey)) {
          if (!bestFree || ev.savings[0] > bestFree.savings[0]) bestFree = ev;
        }
      }
      if (bestFree) {
        assignedDp.set(dpIdx, { version: bestFree.version, canonKey: bestFree.canonKey, val: bestFree.savings[0] });
      }
    }

    while (usedSlots < slots) {
      let bestChoice = null;
      for (let i = 0; i < day0EligibleDpIndices.length; i++) {
        const dpIdx = day0EligibleDpIndices[i];
        if (assignedDp.has(dpIdx)) continue;
        const dp = depPkgs[dpIdx];
        if (dp.ecosystem !== 'plain') continue;
        if (!dp.bestUnaccEval) continue;
        const score = dp.bestUnaccEval.savings[0];
        if (!bestChoice || score > bestChoice.score) {
          bestChoice = { isPlain: true, score, dpIdx, version: dp.bestUnaccEval.version, canonKey: dp.bestUnaccEval.canonKey };
        }
      }

      const candBundles = new Map();
      for (let i = 0; i < day0EligibleDpIndices.length; i++) {
        const dpIdx = day0EligibleDpIndices[i];
        if (assignedDp.has(dpIdx)) continue;
        const dp = depPkgs[dpIdx];
        if (dp.ecosystem === 'plain') continue;
        for (let j = 0; j < dp.allEvals.length; j++) {
          const ev = dp.allEvals[j];
          if (ev.closedUnacceptedCount === 0) continue;
          const sk = dp.pkgKey + '\0' + ev.canonKey;
          if (sharedUsedSet.has(sk)) continue;
          let entry = candBundles.get(sk);
          if (!entry) {
            entry = { sk, version: ev.version, canonKey: ev.canonKey, posSum: 0.0, maxSingle: -Infinity, bestDpIdx: -1, posMembers: [] };
            candBundles.set(sk, entry);
          }
          const v = ev.savings[0];
          if (v > EPS) {
            entry.posSum += v;
            entry.posMembers.push({ dpIdx, val: v });
          }
          if (v > entry.maxSingle) {
            entry.maxSingle = v;
            entry.bestDpIdx = dpIdx;
          }
        }
      }

      for (const entry of candBundles.values()) {
        const score = entry.posMembers.length > 0 ? entry.posSum : entry.maxSingle;
        if (!bestChoice || score > bestChoice.score) {
          bestChoice = {
            isPlain: false,
            score,
            sk: entry.sk,
            version: entry.version,
            canonKey: entry.canonKey,
            members: entry.posMembers.length > 0 ? entry.posMembers : [{ dpIdx: entry.bestDpIdx, val: entry.maxSingle }],
          };
        }
      }

      if (!bestChoice) break;
      if (bestChoice.isPlain) {
        assignedDp.set(bestChoice.dpIdx, { version: bestChoice.version, canonKey: bestChoice.canonKey, val: bestChoice.score });
        usedSlots++;
      } else {
        sharedUsedSet.add(bestChoice.sk);
        for (let j = 0; j < bestChoice.members.length; j++) {
          const m = bestChoice.members[j];
          assignedDp.set(m.dpIdx, { version: bestChoice.version, canonKey: bestChoice.canonKey, val: m.val });
        }
        usedSlots++;
      }
    }
  }

  const upgrades = [];
  for (const [dpIdx, info] of assignedDp.entries()) {
    const dp = depPkgs[dpIdx];
    upgrades.push({
      deployment_id: dp.deployment_id,
      ecosystem: dp.ecosystem,
      package: dp.package,
      version: info.version,
    });
  }
  upgrades.sort((a, b) =>
    cmpStr(a.deployment_id, b.deployment_id) ||
    cmpStr(a.ecosystem, b.ecosystem) ||
    cmpStr(a.package, b.package)
  );
  return upgrades;
}

// ============================================================================
// Stage 3 Dependency-Aware Multi-Day Slot-Sharing Planner
// ============================================================================

function planWithDependencies(state, planDay, slots) {
  const startTime = Date.now();
  const planDow = Number(planDay % 7n);
  const reliability = computeUpgradeReliability(state, planDay);
  const fleetCatalog = buildFleetCatalog(state);
  const cap = estimateFutureCaps(state, planDay, slots);
  const H = SCHED_HORIZON;

  // Step 1: Collect deployments with open exposures and build per-(dep, eco) models
  const depEntries = [];
  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    if (expMap.size === 0) continue;
    const dep = state.deployments.get(depId);
    if (!dep) continue;
    const validDays = [];
    for (let t = 0; t < H; t++) {
      const dow = (planDow + t) % 7;
      if ((dep.windowMask & (1 << dow)) !== 0) {
        const targetDay = planDay + BigInt(t);
        if (!state.isDeploymentFrozenOn(dep, targetDay)) {
          validDays.push(t);
        }
      }
    }
    if (validDays.length === 0) continue;
    depEntries.push({ depId, dep, expMap, validDays, inWindowToday: validDays[0] === 0 });
  }
  // Process ALL Day-0 eligible deployments FIRST so they always get full bundle generation!
  depEntries.sort((a, b) => {
    if (a.inWindowToday !== b.inWindowToday) return a.inWindowToday ? -1 : 1;
    return cmpStr(a.depId, b.depId);
  });

  const depModelsByKey = new Map();  // `${depId}\0${eco}` -> DepEcoModel
  const day0EligibleModels = [];     // DepEcoModels eligible on Day 0
  const dpIndexMap = new Map();      // `${depId}\0${pkgKey}` -> dpIdx (for open exposed dep-pkgs)
  const dpMeta = [];                 // dpIdx -> { depId, eco, pkgKey, validDays, inWindowToday }

  const plainBundles = [];
  const sharedGroupMap = new Map();
  const allDay0SharedBundles = [];

  for (let di = 0; di < depEntries.length; di++) {
    const { depId, dep, expMap, validDays, inWindowToday } = depEntries[di];
    const firstValidDay = validDays[0];

    // If we are past Day-0 deployments and time budget for Step 1 is used up, stop building future-only models
    if (!inWindowToday && (Date.now() - startTime) >= TIME_BUDGET_MS * 0.4) break;

    const ecosSet = new Set();
    for (const exp of expMap.values()) ecosSet.add(exp.ecosystem);
    const ecosSorted = Array.from(ecosSet).sort(cmpStr);

    for (let ei = 0; ei < ecosSorted.length; ei++) {
      const eco = ecosSorted[ei];
      const model = buildDepEcoModel(state, dep, eco, planDay, fleetCatalog, false, reliability);
      depModelsByKey.set(depId + '\0' + eco, model);
      if (inWindowToday) day0EligibleModels.push(model);

      for (let pi = 0; pi < model.pkgs.length; pi++) {
        const p = model.pkgs[pi];
        if (p.openExps.length === 0) continue;
        const dpKey = depId + '\0' + p.pkgKey;
        if (!dpIndexMap.has(dpKey)) {
          dpIndexMap.set(dpKey, dpMeta.length);
          dpMeta.push({ depId, eco, pkgKey: p.pkgKey, validDays, inWindowToday });
        }
      }

      const maxSearchSlots = inWindowToday ? Math.min(slots, 8) : Math.min(slots, 4);
      const step1NodeLimit = inWindowToday ? 220 : 60;
      const seenBundleSigsOnDep = new Set();

      for (let pi = 0; pi < model.pkgs.length; pi++) {
        const p = model.pkgs[pi];
        if (p.openExps.length === 0 || p.validRels.length === 0) continue;

        const closingCands = [];
        for (let c = 0; c < p.validRels.length; c++) {
          if (p.validRels[c].closedCount > 0) closingCands.push(p.validRels[c]);
        }
        if (closingCands.length === 0) continue;

        if (!p.hasDepConstraint) {
          if (model.isPlain) {
            let bestCand = closingCands[0];
            for (let c = 1; c < closingCands.length; c++) {
              if (isBetterEval(closingCands[c], bestCand, firstValidDay)) bestCand = closingCands[c];
            }
            const dpIdx = dpIndexMap.get(depId + '\0' + p.pkgKey);
            plainBundles.push({
              depId,
              eco,
              cost: 1,
              firstVal: bestCand.savings[firstValidDay],
              inWindowToday,
              validDays,
              upgrades: [{ pkgIdx: pi, pkgName: p.package, pkgKey: p.pkgKey, rel: bestCand.rel, cand: bestCand }],
              coveredDps: [{ dpIdx, savings: bestCand.savings }],
              savings: bestCand.savings,
            });
          } else {
            const dpIdx = dpIndexMap.get(depId + '\0' + p.pkgKey);
            for (let c = 0; c < closingCands.length; c++) {
              const cand = closingCands[c];
              const slotKeys = [cand.slotKey];
              const sig = cand.slotKey;
              let grp = sharedGroupMap.get(sig);
              if (!grp) {
                grp = { sig, eco, slotKeys, cost: 1, bundlesByDay: Array.from({ length: H }, () => []) };
                sharedGroupMap.set(sig, grp);
              }
              const bObj = {
                depId,
                eco,
                slotKeys,
                upgrades: [{ pkgIdx: pi, pkgName: p.package, pkgKey: p.pkgKey, rel: cand.rel, cand }],
                coveredDps: [{ dpIdx, savings: cand.savings }],
                savings: cand.savings,
                inWindowToday,
              };
              for (let k = 0; k < validDays.length; k++) {
                const t = validDays[k];
                if (cand.savings[t] > EPS) grp.bundlesByDay[t].push(bObj);
              }
              if (inWindowToday) allDay0SharedBundles.push(bObj);
            }
          }
          continue;
        }

        // Dependency-coupled exposed package: order closingCands by highest savings first (and oldest clean)
        // Limit to top 3 candidates for future-only models or when time is tight
        const candsToTry = closingCands.length <= 4
          ? closingCands
          : closingCands.slice().sort((a, b) => b.savings[firstValidDay] - a.savings[firstValidDay]).slice(0, inWindowToday ? 4 : 2);

        const depBundlesForP = [];
        let foundCleanSingleSlot = false;
        for (let c = 0; c < candsToTry.length; c++) {
          const cand = candsToTry[c];
          if (model.isPlain && foundCleanSingleSlot && cand.savings[firstValidDay] <= depBundlesForP[0].firstVal + EPS) {
            continue;
          }
          const sol = solveCoUpgradeForRelease(
            model,
            pi,
            cand,
            null,
            null,
            maxSearchSlots,
            { evalDay: firstValidDay, minimizeSlotsFirst: false, nodeLimit: step1NodeLimit, fastAcceptLimit: 25 }
          );
          if (!sol) continue;
          if (sol.added.length === 1 && cand.openedCount === 0) foundCleanSingleSlot = true;

          // Build bundle signature to avoid duplicate identical upgrade sets on the same dep
          const upgs = sol.added.map((a) => ({
            pkgIdx: a.pkgIdx,
            pkgName: model.pkgs[a.pkgIdx].package,
            pkgKey: model.pkgs[a.pkgIdx].pkgKey,
            rel: a.cand.rel,
            cand: a.cand,
          }));
          upgs.sort((a, b) => a.pkgIdx - b.pkgIdx);
          const depSig = upgs.map((u) => u.pkgIdx + ':' + u.rel.canonKey).join('|');
          if (seenBundleSigsOnDep.has(depSig)) continue;
          seenBundleSigsOnDep.add(depSig);

          // Total bundle savings across all days (sum of all upgraded packages in bundle)
          const totalSav = new Float64Array(H);
          const coveredDps = [];
          for (let u = 0; u < upgs.length; u++) {
            const up = upgs[u];
            const sArr = up.cand.savings;
            for (let t = 0; t < H; t++) totalSav[t] += sArr[t];
            const dpKey = depId + '\0' + up.pkgKey;
            const dIdx = dpIndexMap.get(dpKey);
            if (dIdx !== undefined && up.cand.closedCount > 0) {
              coveredDps.push({ dpIdx: dIdx, savings: sArr });
            }
          }

          depBundlesForP.push({
            depId,
            eco,
            cost: upgs.length,
            firstVal: totalSav[firstValidDay],
            inWindowToday,
            validDays,
            upgrades: upgs,
            coveredDps,
            savings: totalSav,
          });
        }

        if (model.isPlain) {
          // Keep Pareto-undominated plain bundles (best savings per distinct cost)
          const bestByCost = new Map();
          for (let bi = 0; bi < depBundlesForP.length; bi++) {
            const b = depBundlesForP[bi];
            const prev = bestByCost.get(b.cost);
            if (!prev || b.firstVal > prev.firstVal + EPS) {
              bestByCost.set(b.cost, b);
            }
          }
          for (const b of bestByCost.values()) {
            plainBundles.push(b);
          }
        } else {
          // Shared ecosystem: register every valid co-upgrade bundle into sharedGroupMap by sorted slotKeys!
          for (let bi = 0; bi < depBundlesForP.length; bi++) {
            const b = depBundlesForP[bi];
            const slotKeys = b.upgrades.map((u) => u.cand.slotKey).sort(cmpStr);
            const sig = slotKeys.join('\x03');
            let grp = sharedGroupMap.get(sig);
            if (!grp) {
              grp = {
                sig,
                eco,
                slotKeys,
                cost: slotKeys.length,
                bundlesByDay: Array.from({ length: H }, () => []),
              };
              sharedGroupMap.set(sig, grp);
            }
            const bObj = {
              depId,
              eco,
              slotKeys,
              upgrades: b.upgrades,
              coveredDps: b.coveredDps,
              savings: b.savings,
              inWindowToday,
            };
            for (let k = 0; k < validDays.length; k++) {
              const t = validDays[k];
              if (b.savings[t] > EPS) grp.bundlesByDay[t].push(bObj);
            }
            if (inWindowToday) allDay0SharedBundles.push(bObj);
          }
        }
      }
    }
  }

  if (day0EligibleModels.length === 0) return [];

  // Step 2: Unified Multi-Day Cost-Effective Scheduler (t = 0..H-1)
  // Build unified action list: shared groups (1..k slots) + plain bundles (1..k slots)
  const actions = [];

  const sharedSigs = Array.from(sharedGroupMap.keys()).sort(cmpStr);
  for (let i = 0; i < sharedSigs.length; i++) {
    const grp = sharedGroupMap.get(sharedSigs[i]);
    const activeDays = [];
    for (let t = 0; t < H; t++) {
      if (grp.bundlesByDay[t].length > 0) activeDays.push(t);
    }
    if (activeDays.length === 0) continue;
    actions.push({
      id: actions.length,
      kind: 'shared',
      eco: grp.eco,
      slotKeys: grp.slotKeys,
      baseCost: grp.slotKeys.length,
      bundlesByDay: grp.bundlesByDay,
      activeDays,
    });
  }

  const plainDay0Pos = [];
  const plainOtherPos = [];
  for (let i = 0; i < plainBundles.length; i++) {
    const b = plainBundles[i];
    if (b.firstVal <= EPS) continue;
    if (b.inWindowToday) plainDay0Pos.push(b);
    else plainOtherPos.push(b);
  }
  if (plainOtherPos.length > MAX_PLAIN_OTHER) {
    plainOtherPos.sort((a, b) => (b.firstVal / b.cost) - (a.firstVal / a.cost));
    plainOtherPos.length = MAX_PLAIN_OTHER;
  }
  const keptPlain = plainDay0Pos.concat(plainOtherPos);
  for (let i = 0; i < keptPlain.length; i++) {
    const b = keptPlain[i];
    const activeDays = [];
    const bundlesByDay = Array.from({ length: H }, () => []);
    for (let k = 0; k < b.validDays.length; k++) {
      const t = b.validDays[k];
      if (b.savings[t] > EPS) {
        activeDays.push(t);
        bundlesByDay[t].push(b);
      }
    }
    if (activeDays.length === 0) continue;
    actions.push({
      id: actions.length,
      kind: 'plain',
      depId: b.depId,
      eco: b.eco,
      slotKeys: null,
      baseCost: b.cost,
      bundlesByDay,
      activeDays,
    });
  }

  // Multi-day schedule state (supports exact O(1)-objective add/remove/swap across t = 0..H-1)
  const numDps = dpMeta.length;
  const dpBestVal = new Float64Array(numDps);
  let curTotalObj = 0.0;
  const dpCovers = Array.from({ length: numDps }, () => []); // dpIdx -> [{ actId, day, val }]

  const usedSlotsByDay = new Int32Array(H);
  const paidRefCountByDay = Array.from({ length: H }, () => new Map()); // day -> Map<slotKey, count>
  const chosenActionsByDay = Array.from({ length: H }, () => []);       // day -> Array<actId>
  const chosenActionSetByDay = Array.from({ length: H }, () => new Set());
  const plainDayOf = new Int32Array(actions.length);
  plainDayOf.fill(-1);

  // Index Day-0 shared bundles by individual slotKey for cross-bundle synergy credit
  const day0BundlesBySlotKey = new Map();
  for (let i = 0; i < allDay0SharedBundles.length; i++) {
    const b = allDay0SharedBundles[i];
    for (let j = 0; j < b.slotKeys.length; j++) {
      const sk = b.slotKeys[j];
      let arr = day0BundlesBySlotKey.get(sk);
      if (!arr) {
        arr = [];
        day0BundlesBySlotKey.set(sk, arr);
      }
      arr.push(b);
    }
  }

  function isSlotPaid(day, sk) {
    return (paidRefCountByDay[day].get(sk) || 0) > 0;
  }

  function evalBundleMarginal(b, day) {
    let rawPos = 0.0;
    let marginal = 0.0;
    for (let i = 0; i < b.coveredDps.length; i++) {
      const cd = b.coveredDps[i];
      const v = cd.savings[day];
      if (v > 0) rawPos += v;
      if (v > dpBestVal[cd.dpIdx]) {
        marginal += (v - dpBestVal[cd.dpIdx]);
      }
    }
    const helperPenalty = rawPos - b.savings[day];
    if (helperPenalty > EPS) marginal -= helperPenalty;
    return marginal;
  }

  function evalActionOnDay(act, day, checkSynergy = false) {
    if (chosenActionSetByDay[day].has(act.id)) return null;
    let addCost;
    if (act.kind === 'plain') {
      if (plainDayOf[act.id] !== -1) return null;
      addCost = act.baseCost;
    } else {
      addCost = 0;
      for (let i = 0; i < act.slotKeys.length; i++) {
        if (!isSlotPaid(day, act.slotKeys[i])) addCost++;
      }
    }
    if (usedSlotsByDay[day] + addCost > cap[day]) return null;

    const bundles = act.bundlesByDay[day];
    if (bundles.length === 0) return null;
    let gain = 0.0;
    if (bundles.length === 1) {
      gain = evalBundleMarginal(bundles[0], day);
    } else {
      const bestForDp = new Map();
      let penaltySum = 0.0;
      for (let i = 0; i < bundles.length; i++) {
        const b = bundles[i];
        const bGain = evalBundleMarginal(b, day);
        if (bGain <= EPS) continue;
        let rawPos = 0.0;
        for (let j = 0; j < b.coveredDps.length; j++) {
          const cd = b.coveredDps[j];
          const v = cd.savings[day];
          if (v > 0) rawPos += v;
          const prev = bestForDp.get(cd.dpIdx);
          if (prev === undefined || v > prev) bestForDp.set(cd.dpIdx, v);
        }
        const pen = rawPos - b.savings[day];
        if (pen > EPS) penaltySum += pen;
      }
      for (const [dpIdx, v] of bestForDp.entries()) {
        if (v > dpBestVal[dpIdx]) gain += (v - dpBestVal[dpIdx]);
      }
      gain -= penaltySum;
    }

    // For Day 0 shared actions, credit any other Day-0 shared bundles unlocked by paid U act.slotKeys (only when checkSynergy is enabled)
    if (checkSynergy && day === 0 && act.kind === 'shared' && addCost > 0) {
      const newSet = new Set(act.slotKeys);
      const checked = new Set();
      for (let i = 0; i < act.slotKeys.length; i++) {
        const sk = act.slotKeys[i];
        if (isSlotPaid(0, sk)) continue;
        const related = day0BundlesBySlotKey.get(sk);
        if (!related) continue;
        for (let r = 0; r < related.length; r++) {
          const rb = related[r];
          if (checked.has(rb)) continue;
          checked.add(rb);
          if (rb.slotKeys.length === act.slotKeys.length) {
            let same = true;
            for (let k = 0; k < rb.slotKeys.length; k++) {
              if (!newSet.has(rb.slotKeys[k])) { same = false; break; }
            }
            if (same) continue;
          }
          let allPaid = true;
          for (let k = 0; k < rb.slotKeys.length; k++) {
            const rsk = rb.slotKeys[k];
            if (!isSlotPaid(0, rsk) && !newSet.has(rsk)) { allPaid = false; break; }
          }
          if (allPaid) {
            const extra = evalBundleMarginal(rb, 0);
            if (extra > EPS) gain += extra;
          }
        }
      }
    }

    if (gain <= EPS) return null;
    const density = addCost === 0 ? (1e15 + gain) : (gain / addCost);
    return { gain, addCost, density };
  }

  function applySchedAdd(actId, day) {
    const act = actions[actId];
    chosenActionsByDay[day].push(actId);
    chosenActionSetByDay[day].add(actId);
    if (act.kind === 'plain') {
      plainDayOf[actId] = day;
      usedSlotsByDay[day] += act.baseCost;
    } else {
      const rc = paidRefCountByDay[day];
      for (let i = 0; i < act.slotKeys.length; i++) {
        const sk = act.slotKeys[i];
        const prev = rc.get(sk) || 0;
        if (prev === 0) usedSlotsByDay[day]++;
        rc.set(sk, prev + 1);
      }
    }
    const bundles = act.bundlesByDay[day];
    for (let i = 0; i < bundles.length; i++) {
      const b = bundles[i];
      if (b.savings[day] <= EPS) continue;
      const scale = b.coveredDps.length > 0 ? Math.min(1.0, b.savings[day] / Math.max(EPS, b.coveredDps.reduce((s, c) => s + Math.max(0, c.savings[day]), 0))) : 1.0;
      for (let j = 0; j < b.coveredDps.length; j++) {
        const cd = b.coveredDps[j];
        const v = cd.savings[day] * scale;
        if (v <= EPS) continue;
        dpCovers[cd.dpIdx].push({ actId, day, val: v });
        if (v > dpBestVal[cd.dpIdx]) {
          curTotalObj += (v - dpBestVal[cd.dpIdx]);
          dpBestVal[cd.dpIdx] = v;
        }
      }
    }
  }

  function applySchedRemove(actId, day) {
    const act = actions[actId];
    chosenActionSetByDay[day].delete(actId);
    const arr = chosenActionsByDay[day];
    const pos = arr.indexOf(actId);
    if (pos !== -1) {
      arr[pos] = arr[arr.length - 1];
      arr.pop();
    }
    if (act.kind === 'plain') {
      plainDayOf[actId] = -1;
      usedSlotsByDay[day] -= act.baseCost;
    } else {
      const rc = paidRefCountByDay[day];
      for (let i = 0; i < act.slotKeys.length; i++) {
        const sk = act.slotKeys[i];
        const prev = rc.get(sk) || 0;
        if (prev <= 1) {
          rc.delete(sk);
          usedSlotsByDay[day]--;
        } else {
          rc.set(sk, prev - 1);
        }
      }
    }
    const bundles = act.bundlesByDay[day];
    for (let i = 0; i < bundles.length; i++) {
      const b = bundles[i];
      for (let j = 0; j < b.coveredDps.length; j++) {
        const dpIdx = b.coveredDps[j].dpIdx;
        const cov = dpCovers[dpIdx];
        let best = 0.0;
        for (let k = cov.length - 1; k >= 0; k--) {
          if (cov[k].actId === actId && cov[k].day === day) {
            cov[k] = cov[cov.length - 1];
            cov.pop();
          }
        }
        for (let k = 0; k < cov.length; k++) {
          if (cov[k].val > best) best = cov[k].val;
        }
        const oldBest = dpBestVal[dpIdx];
        dpBestVal[dpIdx] = best;
        curTotalObj += (best - oldBest);
      }
    }
  }

  function totalMultiDayObjective() {
    return curTotalObj;
  }

  // Step 2A: Joint Multi-Day Cost-Effective Lazy Greedy across ALL days t = 0..H-1
  const heap = new MaxHeap();
  for (let a = 0; a < actions.length; a++) {
    const act = actions[a];
    for (let k = 0; k < act.activeDays.length; k++) {
      const t = act.activeDays[k];
      if (cap[t] <= 0) continue;
      const ev = evalActionOnDay(act, t, false);
      if (ev) heap.push({ actId: a, day: t, gain: ev.density });
    }
  }

  let greedyIters = 0;
  while (heap.size > 0 && greedyIters < 40000) {
    greedyIters++;
    if ((greedyIters & 255) === 255 && (Date.now() - startTime) >= TIME_BUDGET_MS * 0.65) break;
    const top = heap.pop();
    const act = actions[top.actId];
    const day = top.day;
    const ev = evalActionOnDay(act, day, day === 0 && act.kind === 'shared');
    if (!ev) continue;
    const nextTop = heap.peek();
    if (!nextTop || ev.density >= nextTop.gain - EPS) {
      applySchedAdd(top.actId, day);
    } else {
      heap.push({ actId: top.actId, day, gain: ev.density });
    }
  }

  // Step 2B: Multi-Day Urgency Swap Polish (Day 0 <-> Future Days / Unscheduled)
  // Captures rare-window / upcoming-freeze / near-SLA urgency: if shifting a Day-0 action to a future day t'
  // (or evicting it) lets a more urgent future/unscheduled action move to Day 0 with higher TRUE multi-day objective,
  // apply the swap! Handles both 1-slot AND multi-slot co-upgrade bundles!
  const day0CandidateActs = actions.filter((a) => a.bundlesByDay[0].length > 0 && a.baseCost <= slots);
  let swapRounds = 0;
  let improved = true;
  while (improved && swapRounds < 8 && (Date.now() - startTime) < TIME_BUDGET_MS * 0.78) {
    improved = false;
    swapRounds++;

    // Gather top candidate actions NOT currently on Day 0, ranked by potential Day-0 urgency
    const incomingCands = [];
    for (let i = 0; i < day0CandidateActs.length; i++) {
      const act = day0CandidateActs[i];
      if (chosenActionSetByDay[0].has(act.id)) continue;
      // Estimate marginal gain if moved to Day 0 (temporarily ignoring Day-0 slot cap)
      const prevDay = act.kind === 'plain' ? plainDayOf[act.id] : -1;
      const bundles = act.bundlesByDay[0];
      let approxGain = 0.0;
      for (let b = 0; b < bundles.length; b++) {
        approxGain += Math.max(0, evalBundleMarginal(bundles[b], 0));
      }
      if (approxGain > EPS) {
        incomingCands.push({ act, prevDay, approxGain, density: approxGain / Math.max(1, act.baseCost) });
      }
    }
    if (incomingCands.length === 0) break;
    incomingCands.sort((a, b) => b.density - a.density);
    if (incomingCands.length > 50) incomingCands.length = 50;

    // For each Day-0 action, try swapping it (shifting it to its best future day t'>=1 or evicting it)
    // with the best incoming candidate!
    for (let ci = 0; ci < incomingCands.length; ci++) {
      if ((Date.now() - startTime) >= TIME_BUDGET_MS * 0.8) break;
      const cand = incomingCands[ci];
      const incAct = cand.act;
      if (chosenActionSetByDay[0].has(incAct.id)) continue;

      const baseObj = totalMultiDayObjective();

      // Temporarily remove incAct from its current future day if plain
      const incPrevDay = incAct.kind === 'plain' ? plainDayOf[incAct.id] : -1;
      if (incPrevDay > 0) applySchedRemove(incAct.id, incPrevDay);

      // Compute exact additional slots needed by incAct on Day 0 right now
      let neededOnDay0;
      if (incAct.kind === 'plain') {
        neededOnDay0 = incAct.baseCost;
      } else {
        neededOnDay0 = 0;
        for (let k = 0; k < incAct.slotKeys.length; k++) {
          if (!isSlotPaid(0, incAct.slotKeys[k])) neededOnDay0++;
        }
      }
      const deficit = (usedSlotsByDay[0] + neededOnDay0) - slots;

      if (deficit <= 0) {
        // Fits directly on Day 0!
        applySchedAdd(incAct.id, 0);
        if (totalMultiDayObjective() > baseObj + EPS) {
          improved = true;
          continue;
        }
        applySchedRemove(incAct.id, 0);
        if (incPrevDay > 0) applySchedAdd(incAct.id, incPrevDay);
        continue;
      }

      // Need to free `deficit` slots from Day 0 by shifting 1 or more low-deferral-loss Day-0 actions to future days!
      // Score each current Day-0 action by its minimum deferral loss (shifting to earliest feasible future day, or evicting)
      const day0Ids = chosenActionsByDay[0].slice();
      const victimScores = [];
      for (let vi = 0; vi < day0Ids.length; vi++) {
        const vId = day0Ids[vi];
        const vAct = actions[vId];
        const objBeforeV = totalMultiDayObjective();
        const usedBeforeV = usedSlotsByDay[0];
        applySchedRemove(vId, 0);
        const freed = usedBeforeV - usedSlotsByDay[0];
        if (freed <= 0) {
          applySchedAdd(vId, 0);
          continue;
        }
        // Find best future day t' >= 1 for vAct (if any fits)
        let bestFutureDay = -1;
        let bestObjAfter = totalMultiDayObjective(); // eviction baseline
        for (let k = 0; k < vAct.activeDays.length; k++) {
          const td = vAct.activeDays[k];
          if (td === 0 || chosenActionSetByDay[td].has(vId)) continue;
          let fCost;
          if (vAct.kind === 'plain') fCost = vAct.baseCost;
          else {
            fCost = 0;
            for (let s = 0; s < vAct.slotKeys.length; s++) {
              if (!isSlotPaid(td, vAct.slotKeys[s])) fCost++;
            }
          }
          if (usedSlotsByDay[td] + fCost > cap[td]) continue;
          applySchedAdd(vId, td);
          const objWithFuture = totalMultiDayObjective();
          applySchedRemove(vId, td);
          if (objWithFuture > bestObjAfter + EPS) {
            bestObjAfter = objWithFuture;
            bestFutureDay = td;
          }
        }
        applySchedAdd(vId, 0);
        const deferLoss = objBeforeV - bestObjAfter;
        victimScores.push({ vId, freed, bestFutureDay, lossPerSlot: deferLoss / freed });
      }

      victimScores.sort((a, b) => a.lossPerSlot - b.lossPerSlot);

      // Greedily pick lowest-loss victims until deficit is covered
      const movedVictims = []; // { vId, toDay }
      let okToInsert = false;
      for (let vi = 0; vi < victimScores.length; vi++) {
        const vs = victimScores[vi];
        if (!chosenActionSetByDay[0].has(vs.vId)) continue;
        applySchedRemove(vs.vId, 0);
        let placedDay = -1;
        if (vs.bestFutureDay > 0 && !chosenActionSetByDay[vs.bestFutureDay].has(vs.vId)) {
          const vAct = actions[vs.vId];
          let fCost = vAct.kind === 'plain' ? vAct.baseCost : 0;
          if (vAct.kind === 'shared') {
            for (let s = 0; s < vAct.slotKeys.length; s++) {
              if (!isSlotPaid(vs.bestFutureDay, vAct.slotKeys[s])) fCost++;
            }
          }
          if (usedSlotsByDay[vs.bestFutureDay] + fCost <= cap[vs.bestFutureDay]) {
            applySchedAdd(vs.vId, vs.bestFutureDay);
            placedDay = vs.bestFutureDay;
          }
        }
        movedVictims.push({ vId: vs.vId, toDay: placedDay });

        // Re-check if incAct now fits on Day 0
        let nowNeed = incAct.kind === 'plain' ? incAct.baseCost : 0;
        if (incAct.kind === 'shared') {
          for (let k = 0; k < incAct.slotKeys.length; k++) {
            if (!isSlotPaid(0, incAct.slotKeys[k])) nowNeed++;
          }
        }
        if (usedSlotsByDay[0] + nowNeed <= slots) {
          okToInsert = true;
          break;
        }
      }

      let accepted = false;
      if (okToInsert) {
        applySchedAdd(incAct.id, 0);
        if (totalMultiDayObjective() > baseObj + EPS) {
          accepted = true;
          improved = true;
        } else {
          applySchedRemove(incAct.id, 0);
        }
      }

      if (!accepted) {
        // Roll back victims and incAct exactly
        for (let k = movedVictims.length - 1; k >= 0; k--) {
          if (movedVictims[k].toDay > 0) applySchedRemove(movedVictims[k].vId, movedVictims[k].toDay);
          applySchedAdd(movedVictims[k].vId, 0);
        }
        if (incPrevDay > 0) applySchedAdd(incAct.id, incPrevDay);
      }
    }
  }

  // Step 3: Exact Day-0 Rule-3 Commitment
  const planByDep = new Map(); // depId -> Map<pkgKey, Release>
  const paidShared = new Set();
  let usedSlots = 0;

  function getDepPlanEco(depId, eco) {
    const map = new Map(); // pkgName -> Release
    const depMap = planByDep.get(depId);
    if (!depMap) return map;
    for (const rel of depMap.values()) {
      if (rel.ecosystem === eco) map.set(rel.package, rel);
    }
    return map;
  }

  function tryCommitBundle(dep, eco, upgrades) {
    let depMap = planByDep.get(dep.deployment_id);
    const mergedEco = getDepPlanEco(dep.deployment_id, eco);
    let addSlots = 0;
    const newSharedKeys = [];
    const newEntries = [];

    for (let i = 0; i < upgrades.length; i++) {
      const u = upgrades[i];
      const existing = mergedEco.get(u.pkgName);
      if (existing) {
        if (existing.canonKey !== u.rel.canonKey) return false;
        continue;
      }
      mergedEco.set(u.pkgName, u.rel);
      newEntries.push(u);
      if (eco === 'plain') {
        addSlots++;
      } else {
        const sk = u.pkgKey + '\0' + u.rel.canonKey;
        if (!paidShared.has(sk) && !newSharedKeys.includes(sk)) {
          newSharedKeys.push(sk);
          addSlots++;
        }
      }
    }

    if (newEntries.length === 0) return true;
    if (usedSlots + addSlots > slots) return false;
    if (!isDeploymentEcoValid(state, dep, eco, mergedEco)) return false;

    if (!depMap) {
      depMap = new Map();
      planByDep.set(dep.deployment_id, depMap);
    }
    for (let i = 0; i < newEntries.length; i++) {
      depMap.set(newEntries[i].pkgKey, newEntries[i].rel);
    }
    for (let i = 0; i < newSharedKeys.length; i++) {
      paidShared.add(newSharedKeys[i]);
    }
    usedSlots += addSlots;
    return true;
  }

  // Commit chosen Day-0 actions in descending Day-0 savings density order
  const chosenDay0Ids = chosenActionsByDay[0].slice();
  chosenDay0Ids.sort((aId, bId) => {
    const a = actions[aId];
    const b = actions[bId];
    const aSum = a.bundlesByDay[0].reduce((s, x) => s + Math.max(0, x.savings[0]), 0) / Math.max(1, a.baseCost);
    const bSum = b.bundlesByDay[0].reduce((s, x) => s + Math.max(0, x.savings[0]), 0) / Math.max(1, b.baseCost);
    return bSum - aSum;
  });
  for (let i = 0; i < chosenDay0Ids.length; i++) {
    const act = actions[chosenDay0Ids[i]];
    const sorted = act.bundlesByDay[0].slice().sort((a, b) => b.savings[0] - a.savings[0]);
    for (let j = 0; j < sorted.length; j++) {
      const b = sorted[j];
      const dep = state.deployments.get(b.depId);
      tryCommitBundle(dep, b.eco, b.upgrades);
    }
  }

  // Step 4: Positive Free-Ride Sweep (0 extra slots, exact Rule-3 checked!)
  function buildFixedAssignForModel(model) {
    const fixed = new Array(model.pkgs.length).fill(null);
    const depMap = planByDep.get(model.depId);
    if (!depMap) return fixed;
    for (let i = 0; i < model.pkgs.length; i++) {
      const p = model.pkgs[i];
      const rel = depMap.get(p.pkgKey);
      if (!rel) continue;
      // Find matching cand in p.validRels (or construct lightweight wrapper)
      let found = null;
      for (let c = 0; c < p.validRels.length; c++) {
        if (p.validRels[c].canonKey === rel.canonKey) {
          found = p.validRels[c];
          break;
        }
      }
      if (!found) {
        const reqs = [];
        const reqMap = new Map();
        for (let r = 0; r < rel.requires.length; r++) {
          const dstIdx = model.nameToIdx.get(rel.requires[r].package);
          if (dstIdx !== undefined) {
            reqs.push({ dstIdx, range: rel.requires[r].range });
            reqMap.set(dstIdx, rel.requires[r].range);
          }
        }
        found = { rel, version: rel.version, parsed: rel.parsed, canonKey: rel.canonKey, reqs, reqMap, savings: new Float64Array(H) };
      }
      fixed[i] = found;
    }
    return fixed;
  }

  function runFreeRideSweep(allowNonPositive) {
    if (paidShared.size === 0) return;
    let changed = true;
    while (changed) {
      changed = false;
      for (let mi = 0; mi < day0EligibleModels.length; mi++) {
        const model = day0EligibleModels[mi];
        if (model.isPlain) continue; // plain never costs 0 slots
        // Quick skip if no exposed package in this model has ANY closing cand in paidShared
        let hasAnyPaidCand = false;
        const depMap = planByDep.get(model.depId);
        for (let pi = 0; pi < model.pkgs.length && !hasAnyPaidCand; pi++) {
          const p = model.pkgs[pi];
          if (p.openExps.length === 0 || (depMap && depMap.has(p.pkgKey))) continue;
          for (let c = 0; c < p.validRels.length; c++) {
            if (p.validRels[c].closedCount > 0 && paidShared.has(p.validRels[c].slotKey)) {
              hasAnyPaidCand = true;
              break;
            }
          }
        }
        if (!hasAnyPaidCand) continue;

        const fixed = buildFixedAssignForModel(model);
        for (let pi = 0; pi < model.pkgs.length; pi++) {
          const p = model.pkgs[pi];
          if (p.openExps.length === 0 || fixed[pi] !== null) continue;
          let bestFree = null;
          for (let c = 0; c < p.validRels.length; c++) {
            const cand = p.validRels[c];
            if (cand.closedCount === 0) continue;
            if (!paidShared.has(cand.slotKey)) continue;
            const sol = solveCoUpgradeForRelease(model, pi, cand, fixed, paidShared, 0, {
              evalDay: 0,
              minimizeSlotsFirst: false,
              nodeLimit: 1000,
            });
            if (!sol) continue;
            if (sol.netSavings <= EPS && (!allowNonPositive || cand.closedUnacceptedCount === 0)) continue;
            if (!bestFree || sol.netSavings > bestFree.netSavings + EPS) bestFree = sol;
          }
          if (bestFree) {
            const upgs = bestFree.added.map((a) => ({
              pkgIdx: a.pkgIdx,
              pkgName: model.pkgs[a.pkgIdx].package,
              pkgKey: model.pkgs[a.pkgIdx].pkgKey,
              rel: a.cand.rel,
            }));
            if (tryCommitBundle(model.dep, model.eco, upgs)) {
              for (let k = 0; k < bestFree.added.length; k++) {
                fixed[bestFree.added[k].pkgIdx] = bestFree.added[k].cand;
              }
              changed = true;
            }
          }
        }
      }
    }
  }

  runFreeRideSweep(false);

  // Step 5: Unconditional Rule 4 Enforcement + Remaining-Slot Greedy Fill!
  // If usedSlots < slots, NO set of upgrades on ANY single eligible deployment allowed by Rule 3
  // may close an open exposure!
  if (usedSlots < slots) {
    // First pick up any remaining 0-slot closing free-rides (even non-positive, since usedSlots < slots!)
    runFreeRideSweep(true);

    while (usedSlots < slots) {
      const remSlots = slots - usedSlots;
      let bestMove = null; // { model, sol, score, addSlots, netSavings }

      // Fast pass (nodeLimit: 250) finds 99.9% of moves in milliseconds; exhaustive pass (25000) guarantees Rule 4!
      for (const passLimit of [250, 25000]) {
        for (let mi = 0; mi < day0EligibleModels.length; mi++) {
          const model = day0EligibleModels[mi];
          const fixed = buildFixedAssignForModel(model);

          for (let pi = 0; pi < model.pkgs.length; pi++) {
            const p = model.pkgs[pi];
            if (p.openExps.length === 0 || fixed[pi] !== null) continue;

            for (let c = 0; c < p.validRels.length; c++) {
              const cand = p.validRels[c];
              if (cand.closedUnacceptedCount === 0) continue;

              const sol = solveCoUpgradeForRelease(model, pi, cand, fixed, paidShared, remSlots, {
                evalDay: 0,
                minimizeSlotsFirst: false,
                nodeLimit: passLimit,
              });
              if (!sol) continue;

              let totalGain = sol.netSavings;
              if (!model.isPlain && sol.addSlots > 0) {
                const trialKeys = new Set();
                for (let k = 0; k < sol.added.length; k++) {
                  const sk = sol.added[k].cand.slotKey;
                  if (!paidShared.has(sk)) trialKeys.add(sk);
                }
                const counted = new Set([model.depId]);
                for (const sk of trialKeys) {
                  const relBundles = day0BundlesBySlotKey.get(sk);
                  if (!relBundles) continue;
                  for (let r = 0; r < relBundles.length; r++) {
                    const rb = relBundles[r];
                    if (counted.has(rb.depId)) continue;
                    let allCovered = true;
                    for (let u = 0; u < rb.slotKeys.length; u++) {
                      if (!paidShared.has(rb.slotKeys[u]) && !trialKeys.has(rb.slotKeys[u])) {
                        allCovered = false;
                        break;
                      }
                    }
                    if (allCovered && rb.savings[0] > EPS) {
                      const existingDepMap = planByDep.get(rb.depId);
                      let alreadyDone = false;
                      if (existingDepMap) {
                        for (let u = 0; u < rb.upgrades.length; u++) {
                          if (existingDepMap.has(rb.upgrades[u].pkgKey)) { alreadyDone = true; break; }
                        }
                      }
                      if (!alreadyDone) {
                        totalGain += rb.savings[0];
                        counted.add(rb.depId);
                      }
                    }
                  }
                }
              }

              const score = sol.addSlots === 0
                ? (totalGain > 0 ? 1e15 + totalGain : 1e12 + totalGain)
                : (totalGain > 0 ? totalGain / sol.addSlots : totalGain - 1e-3 * sol.addSlots);

              if (!bestMove || score > bestMove.score + EPS ||
                  (Math.abs(score - bestMove.score) <= EPS && sol.addSlots < bestMove.addSlots)) {
                bestMove = { model, sol, score, addSlots: sol.addSlots, netSavings: totalGain };
              }
            }
          }
        }
        if (bestMove) break;
      }

      if (!bestMove) break; // Mathematically proven: NO Rule-3-allowed set on any deployment closes an exposure!

      const upgs = bestMove.sol.added.map((a) => ({
        pkgIdx: a.pkgIdx,
        pkgName: bestMove.model.pkgs[a.pkgIdx].package,
        pkgKey: bestMove.model.pkgs[a.pkgIdx].pkgKey,
        rel: a.cand.rel,
      }));
      const committed = tryCommitBundle(bestMove.model.dep, bestMove.model.eco, upgs);
      if (!committed) break; // safety guard (should never trigger since solveCoUpgrade enforces Rule 3)

      // Immediately pick up free-riders on any newly paid shared slots!
      if (!bestMove.model.isPlain) {
        runFreeRideSweep(usedSlots < slots);
      }
    }
  }

  // Build sorted output list
  const upgrades = [];
  for (const [depId, depMap] of planByDep.entries()) {
    for (const rel of depMap.values()) {
      upgrades.push({
        deployment_id: depId,
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
      });
    }
  }
  upgrades.sort((a, b) =>
    cmpStr(a.deployment_id, b.deployment_id) ||
    cmpStr(a.ecosystem, b.ecosystem) ||
    cmpStr(a.package, b.package)
  );
  return upgrades;
}

// ============================================================================
// Top-level Optimized Entrypoint
// ============================================================================

function planOptimized(state, planDay, slots) {
  if (slots <= 0) return [];
  if (!state.hasAnyRequirements) {
    return planNoRequirements(state, planDay, slots);
  }
  return planWithDependencies(state, planDay, slots);
}

// ============================================================================
// Reference Implementation of Stage 3 Starting Policy (for local benchmarking)
// ============================================================================

function planBaseline(state, planDay, slots) {
  if (slots <= 0) return [];
  const planDow = Number(planDay % 7n);
  const fleetCatalog = buildFleetCatalog(state);

  // Build exposure candidate list ranked by weight desc, deployment_id asc, advisory_id asc
  const list = [];
  const modelsByKey = new Map();

  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    if (expMap.size === 0) continue;
    const dep = state.deployments.get(depId);
    if (!dep || (dep.windowMask & (1 << planDow)) === 0) continue;
    if (state.isDeploymentFrozenOn(dep, planDay)) continue;

    for (const exp of expMap.values()) {
      // Stage 4 starting policy: leave off every open exposure accepted on the plan's day
      if (state.getAcceptedUntil(depId, exp.advisory_id, planDay, Infinity) !== null) continue;
      const pkgEntry = dep.packages.get(exp.pkgKey);
      if (!pkgEntry) continue;
      const adv = state.advisories.get(exp.advisory_id);
      if (!adv || adv.withdrawn_day !== null) continue;
      const relsAsc = state.getSortedReleases(exp.pkgKey);
      if (!relsAsc) continue;

      const closingRels = [];
      for (let i = 0; i < relsAsc.length; i++) {
        const rel = relsAsc[i];
        if (rel.yanked_day !== null) continue;
        if (compareVersions(rel.parsed, pkgEntry.parsed) <= 0) continue;
        if (!versionInRanges(rel.parsed, adv.ranges)) {
          closingRels.push(rel);
        }
      }
      if (closingRels.length === 0) continue;

      const fixBy = exp.opened_day + BigInt(slaOffsetNum(adv.severity));
      let w = BigInt(dep.criticality) * BigInt(adv.severity);
      if (adv.exploited_day !== null && adv.exploited_day <= planDay) w *= 10n;
      if (planDay > fixBy) w *= 5n;

      list.push({
        deployment_id: depId,
        dep,
        advisory_id: exp.advisory_id,
        ecosystem: exp.ecosystem,
        package: exp.package,
        pkgKey: exp.pkgKey,
        adv,
        closingRels,
        weight: w,
      });
    }
  }

  list.sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    const dc = cmpStr(a.deployment_id, b.deployment_id);
    if (dc !== 0) return dc;
    return cmpStr(a.advisory_id, b.advisory_id);
  });

  const planByDep = new Map();
  const paidShared = new Set();
  let usedSlots = 0;

  function getDepPlanEco(depId, eco) {
    const m = new Map();
    const dm = planByDep.get(depId);
    if (!dm) return m;
    for (const rel of dm.values()) {
      if (rel.ecosystem === eco) m.set(rel.package, rel);
    }
    return m;
  }

  function getModel(dep, eco) {
    const k = dep.deployment_id + '\0' + eco;
    let m = modelsByKey.get(k);
    if (!m) {
      m = buildDepEcoModel(state, dep, eco, planDay, fleetCatalog, true);
      modelsByKey.set(k, m);
    }
    return m;
  }

  function commitUpgrades(dep, eco, relList) {
    let dm = planByDep.get(dep.deployment_id);
    if (!dm) {
      dm = new Map();
      planByDep.set(dep.deployment_id, dm);
    }
    for (let i = 0; i < relList.length; i++) {
      const rel = relList[i];
      const pk = eco + '\0' + rel.package;
      if (dm.has(pk)) continue;
      dm.set(pk, rel);
      if (eco === 'plain') {
        usedSlots++;
      } else {
        const sk = pk + '\0' + rel.canonKey;
        if (!paidShared.has(sk)) {
          paidShared.add(sk);
          usedSlots++;
        }
      }
    }
  }

  while (true) {
    // Walk 1: single-upgrade walk; if an upgrade is added, walk again
    let addedInWalk = false;
    for (let i = 0; i < list.length; i++) {
      const c = list[i];
      const dm = planByDep.get(c.deployment_id);
      if (dm && dm.has(c.pkgKey)) continue;

      const ecoMap = getDepPlanEco(c.deployment_id, c.ecosystem);
      let chosen = null;
      for (let r = 0; r < c.closingRels.length; r++) {
        const rel = c.closingRels[r];
        const sk = c.pkgKey + '\0' + rel.canonKey;
        const cost = c.ecosystem === 'plain' ? 1 : (paidShared.has(sk) ? 0 : 1);
        if (usedSlots + cost > slots) continue;
        ecoMap.set(c.package, rel);
        const ok = isDeploymentEcoValid(state, c.dep, c.ecosystem, ecoMap);
        ecoMap.delete(c.package);
        if (ok) {
          chosen = rel;
          break;
        }
      }
      if (chosen) {
        commitUpgrades(c.dep, c.ecosystem, [chosen]);
        addedInWalk = true;
        break;
      }
    }
    if (addedInWalk) continue;

    // Walk added nothing: take the FIRST exposure on the list that a set of upgrades of its deployment
    // allowed by Rule 3 can close; add such a set with the fewest upgrades and walk again.
    let addedSet = false;
    const remSlots = slots - usedSlots;
    for (let i = 0; i < list.length; i++) {
      const c = list[i];
      const dm = planByDep.get(c.deployment_id);
      if (dm && dm.has(c.pkgKey)) continue;

      const model = getModel(c.dep, c.ecosystem);
      const targetIdx = model.nameToIdx.get(c.package);
      if (targetIdx === undefined) continue;

      const fixed = new Array(model.pkgs.length).fill(null);
      if (dm) {
        for (let pi = 0; pi < model.pkgs.length; pi++) {
          const rel = dm.get(model.pkgs[pi].pkgKey);
          if (!rel) continue;
          const reqs = [];
          const reqMap = new Map();
          for (let r = 0; r < rel.requires.length; r++) {
            const dstIdx = model.nameToIdx.get(rel.requires[r].package);
            if (dstIdx !== undefined) {
              reqs.push({ dstIdx, range: rel.requires[r].range });
              reqMap.set(dstIdx, rel.requires[r].range);
            }
          }
          fixed[pi] = { rel, version: rel.version, parsed: rel.parsed, canonKey: rel.canonKey, reqs, reqMap, savings: new Float64Array(SCHED_HORIZON) };
        }
      }

      let bestSol = null;
      const p = model.pkgs[targetIdx];
      for (let r = 0; r < p.validRels.length; r++) {
        const cand = p.validRels[r];
        if (versionInRanges(cand.parsed, c.adv.ranges)) continue;
        const sol = solveCoUpgradeForRelease(model, targetIdx, cand, fixed, paidShared, remSlots, {
          evalDay: 0,
          minimizeUpgrades: true,
          nodeLimit: 1500,
        });
        if (!sol) continue;
        if (!bestSol || sol.added.length < bestSol.added.length) {
          bestSol = sol;
        }
      }
      if (bestSol) {
        commitUpgrades(c.dep, c.ecosystem, bestSol.added.map((a) => a.cand.rel));
        addedSet = true;
        break;
      }
    }
    if (!addedSet) break;
  }

  const upgrades = [];
  for (const [depId, dm] of planByDep.entries()) {
    for (const rel of dm.values()) {
      upgrades.push({
        deployment_id: depId,
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
      });
    }
  }
  upgrades.sort((a, b) =>
    cmpStr(a.deployment_id, b.deployment_id) ||
    cmpStr(a.ecosystem, b.ecosystem) ||
    cmpStr(a.package, b.package)
  );
  return upgrades;
}

module.exports = {
  planOptimized,
  planBaseline,
  isDeploymentEcoValid,
  countSlotsOfPlan,
};
