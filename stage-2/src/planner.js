'use strict';

const { compareVersions, versionInRanges } = require('./versions');

const SCHED_HORIZON = 21; // 3 full weeks (exact multiple of 7)
const EVAL_HORIZON = 42;  // 42-day discounted evaluation window avoids boundary bias
const EXPLOIT_REF_DAYS = 90;
const DISCOUNT_GAMMA = 0.94;
const MAX_PLAIN_OTHER = 1500;
const MAX_CYCLES = 400;
const TIME_BUDGET_MS = 120;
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

// Precompute deduplicated non-yanked candidate releases for a package (newest per distinct advisory hit-set)
function buildPackageCandidates(state, pkgKey) {
  const relsAsc = state.getSortedReleases(pkgKey);
  if (!relsAsc || relsAsc.length === 0) return { candidates: [], newestClean: null, advs: [] };
  const advs = state.advisoriesByPkg.get(pkgKey) || [];

  const seenKeys = new Set();
  const candidates = [];
  let newestClean = null;

  for (let i = relsAsc.length - 1; i >= 0; i--) {
    const rel = relsAsc[i];
    if (rel.yanked_day !== null) continue; // Yanked releases cannot be upgraded to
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

// Compute exact saving array savings[0..SCHED_HORIZON-1] for upgrading (dep, eco, pkg) to candidate `cand`
function evaluateCandidate(dep, openExps, advs, cand, planDay) {
  const closedExps = [];
  const openAdvIdSet = new Set();
  for (let i = 0; i < openExps.length; i++) {
    const exp = openExps[i];
    openAdvIdSet.add(exp.advIdx);
    if (!cand.hitSet || !cand.hitSet.has(exp.advIdx)) {
      closedExps.push(exp);
    }
  }
  if (closedExps.length === 0) return null;

  const newlyOpened = [];
  if (cand.hitIndices.length > 0) {
    for (let i = 0; i < cand.hitIndices.length; i++) {
      const idx = cand.hitIndices[i];
      if (!openAdvIdSet.has(idx)) {
        newlyOpened.push(advs[idx]);
      }
    }
  }

  const closedRate = new Float64Array(EVAL_HORIZON);
  const crit = dep.criticality;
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

    for (let u = 0; u < EVAL_HORIZON; u++) {
      const ov = u > fixDiff ? 5.0 : 1.0;
      const ex = isExploited ? 10.0 : exArr[u];
      closedRate[u] += base * ov * ex * DISCOUNT[u];
    }
  }

  const suffix = new Float64Array(EVAL_HORIZON + 1);
  for (let u = EVAL_HORIZON - 1; u >= 0; u--) {
    suffix[u] = suffix[u + 1] + closedRate[u];
  }

  const savings = new Float64Array(SCHED_HORIZON);
  if (newlyOpened.length === 0) {
    for (let t = 0; t < SCHED_HORIZON; t++) {
      savings[t] = suffix[t];
    }
  } else {
    for (let t = 0; t < SCHED_HORIZON; t++) {
      let openedCost = 0.0;
      for (let j = 0; j < newlyOpened.length; j++) {
        const adv = newlyOpened[j];
        const base = crit * adv.severity;
        if (base === 0) continue;
        const isExploited = adv.exploited_day !== null && adv.exploited_day <= planDay;
        const exArr = isExploited ? null : getExploitMultArray(adv.likelihood);
        const sla = slaOffsetNum(adv.severity);
        for (let u = t; u < EVAL_HORIZON; u++) {
          const ov = (u - t) > sla ? 5.0 : 1.0;
          const ex = isExploited ? 10.0 : exArr[u];
          openedCost += base * ov * ex * DISCOUNT[u];
        }
      }
      savings[t] = suffix[t] - openedCost;
    }
  }

  return {
    version: cand.version,
    parsed: cand.parsed,
    canonKey: cand.canonKey,
    savings,
    closedCount: closedExps.length,
    openedCount: newlyOpened.length,
  };
}

// Binary max-heap for CELF lazy submodular greedy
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

function planOptimized(state, planDay, slots) {
  if (slots <= 0) return [];

  const startTime = Date.now();
  const planDow = Number(planDay % 7n);
  const pkgCache = new Map();
  const advIndexByPkg = new Map();

  function getPkgInfo(pkgKey) {
    let info = pkgCache.get(pkgKey);
    if (!info) {
      info = buildPackageCandidates(state, pkgKey);
      pkgCache.set(pkgKey, info);
      const idxMap = new Map();
      for (let i = 0; i < info.advs.length; i++) {
        idxMap.set(info.advs[i].advisory_id, i);
      }
      advIndexByPkg.set(pkgKey, idxMap);
    }
    return info;
  }

  // Build depPkgs and candidate actions
  const depPkgs = [];              // dpIdx -> { deployment_id, ecosystem, package, pkgKey, inWindowToday, validDays, validDayMask, day0BestEval }
  const plainActions = [];         // plain actions (1 depPkg each)
  const sharedBundleMap = new Map(); // `${pkgKey}\0${canonKey}` -> action
  const day0EligibleDpIndices = [];

  // Sort deployments deterministically so indices/tie-breaks are deterministic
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

    // Determine valid relative days in [0..SCHED_HORIZON-1] respecting BOTH windows AND freezes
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

    // Group dep's open exposures by pkgKey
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

      const enrichedExps = new Array(exps.length);
      for (let i = 0; i < exps.length; i++) {
        const exp = exps[i];
        enrichedExps[i] = {
          adv: state.advisories.get(exp.advisory_id),
          advIdx: idxMap.get(exp.advisory_id),
          fix_by: exp.fix_by,
        };
      }

      const eco = pkgEntry.ecosystem;
      const pkgName = pkgEntry.package;

      if (eco === 'plain') {
        // Plain: 1 slot per (dep, pkg); pick the single best candidate release
        let bestEval = null;
        if (pkgInfo.newestClean && compareVersions(pkgEntry.parsed, pkgInfo.newestClean.parsed) < 0) {
          bestEval = evaluateCandidate(dep, enrichedExps, pkgInfo.advs, pkgInfo.newestClean, planDay);
        } else {
          for (let c = 0; c < pkgInfo.candidates.length; c++) {
            const cand = pkgInfo.candidates[c];
            if (compareVersions(pkgEntry.parsed, cand.parsed) >= 0) continue;
            const ev = evaluateCandidate(dep, enrichedExps, pkgInfo.advs, cand, planDay);
            if (!ev) continue;
            if (!bestEval || isBetterEval(ev, bestEval, firstValidDay)) {
              bestEval = ev;
            }
          }
        }
        if (!bestEval) continue;

        const dpIdx = depPkgs.length;
        const dpObj = {
          dpIdx,
          deployment_id: depId,
          ecosystem: eco,
          package: pkgName,
          pkgKey,
          inWindowToday,
          validDays,
          validDayMask,
          bestEval,
          allEvals: [bestEval],
        };
        depPkgs.push(dpObj);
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
          day0AllMembers: inWindowToday ? [{ dpIdx, val: bestEval.savings[0] }] : [],
        });
      } else {
        // Shared ecosystem (wren, heron, crane): evaluate all closing candidates for slot sharing!
        const validEvals = [];
        let bestEval = null;
        for (let c = 0; c < pkgInfo.candidates.length; c++) {
          const cand = pkgInfo.candidates[c];
          if (compareVersions(pkgEntry.parsed, cand.parsed) >= 0) continue;
          const ev = evaluateCandidate(dep, enrichedExps, pkgInfo.advs, cand, planDay);
          if (!ev) continue;
          validEvals.push(ev);
          if (!bestEval || isBetterEval(ev, bestEval, firstValidDay)) {
            bestEval = ev;
          }
        }
        if (validEvals.length === 0) continue;

        const dpIdx = depPkgs.length;
        const dpObj = {
          dpIdx,
          deployment_id: depId,
          ecosystem: eco,
          package: pkgName,
          pkgKey,
          inWindowToday,
          validDays,
          validDayMask,
          bestEval,
          allEvals: validEvals,
        };
        depPkgs.push(dpObj);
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
              day0AllMembers: [],
              activeDays: [],
              activeDayMask: new Uint8Array(SCHED_HORIZON),
            };
            sharedBundleMap.set(bKey, bundle);
          }
          for (let k = 0; k < validDays.length; k++) {
            const t = validDays[k];
            if (ev.savings[t] > EPS) {
              bundle.membersByDay[t].push({ dpIdx, val: ev.savings[t] });
              if (!bundle.activeDayMask[t]) {
                bundle.activeDayMask[t] = 1;
              }
            }
          }
          if (inWindowToday) {
            bundle.day0AllMembers.push({ dpIdx, val: ev.savings[0] });
          }
        }
      }
    }
  }

  if (day0EligibleDpIndices.length === 0) return [];

  // Fast path: check if individually optimal day-0 versions fit within `slots` slots!
  {
    let neededSlots = 0;
    const sharedNeeded = new Set();
    for (let i = 0; i < day0EligibleDpIndices.length; i++) {
      const dp = depPkgs[day0EligibleDpIndices[i]];
      if (dp.ecosystem === 'plain') {
        neededSlots++;
      } else {
        const sk = dp.pkgKey + '\0' + dp.bestEval.canonKey;
        if (!sharedNeeded.has(sk)) {
          sharedNeeded.add(sk);
          neededSlots++;
        }
      }
    }
    if (neededSlots <= slots) {
      const out = day0EligibleDpIndices.map((idx) => {
        const dp = depPkgs[idx];
        return {
          deployment_id: dp.deployment_id,
          ecosystem: dp.ecosystem,
          package: dp.package,
          version: dp.bestEval.version,
        };
      });
      out.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.ecosystem, b.ecosystem) || cmpStr(a.package, b.package));
      return out;
    }
  }

  // Build final action list for multi-day optimizer (all positive shared bundles + all day-0 plain + top non-day-0 plain)
  const actions = [];
  const sharedByPkgKey = new Map(); // pkgKey -> Action[] (for Day-0 same-package swap polish)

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

  // Filter plain actions (keep all positive day-0, cap non-day-0 positive to MAX_PLAIN_OTHER)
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

  // Schedule state
  const used = new Int32Array(H);
  const schedList = Array.from({ length: H }, () => []);       // day -> array of actId
  const schedSet = Array.from({ length: H }, () => new Set()); // day -> Set of actId
  const plainDayOf = new Int32Array(numActions);               // for plain actions: day in 0..H-1, or U
  plainDayOf.fill(U);

  // Per depPkg coverage state
  const dpBestVal = new Float64Array(numDps);
  const dpCovers = Array.from({ length: numDps }, () => []); // dpIdx -> [{ actId, day, val }]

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
      // Find best remaining cover excluding (actId, day)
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
      const dpIdx = act.dpIdx;
      const newVal = act.membersByDay[toDay][0].val;
      const curVal = dpBestVal[dpIdx];
      // Plain action is the only action covering dpIdx
      return newVal - curVal;
    }
    // Shared bundle: exact delta of removing (actId, fromDay) and adding (actId, toDay)
    const fromMembers = act.membersByDay[fromDay];
    const toMembers = act.membersByDay[toDay];
    // Map toDay values for quick lookup
    const touched = new Map(); // dpIdx -> { oldVal, newVal }
    for (let i = 0; i < fromMembers.length; i++) {
      const m = fromMembers[i];
      touched.set(m.dpIdx, { fromVal: m.val, toVal: 0.0 });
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
      if (m.val > dpBestVal[m.dpIdx]) {
        dpBestVal[m.dpIdx] = m.val;
      }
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

  // Step 1: CELF Lazy Submodular Greedy across t = 0..H-1
  const heap = new MaxHeap();
  for (let a = 0; a < numActions; a++) {
    const act = actions[a];
    const adays = act.activeDays;
    for (let k = 0; k < adays.length; k++) {
      const t = adays[k];
      if (cap[t] <= 0) continue;
      const g = computeAddGain(a, t);
      if (g > EPS) {
        heap.push({ actId: a, day: t, gain: g });
      }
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

  // Step 2: Multi-Day Positive-Cycle-Canceling Local Search on (H+1)-node residual day graph
  const weight = Array.from({ length: NUM_NODES }, () => new Float64Array(NUM_NODES));
  const bestAct = Array.from({ length: NUM_NODES }, () => new Int32Array(NUM_NODES));

  function recomputeRow(u) {
    const wRow = weight[u];
    const bRow = bestAct[u];
    wRow.fill(-Infinity);
    bRow.fill(-2); // -2 = no edge, -1 = virtual free-slot edge

    if (u < H) {
      const bucket = schedList[u];
      for (let idx = 0; idx < bucket.length; idx++) {
        const actId = bucket[idx];
        const act = actions[actId];
        // Edge u -> U (evict)
        const evictGain = -computeRemoveLoss(actId, u);
        if (evictGain > wRow[U]) {
          wRow[U] = evictGain;
          bRow[U] = actId;
        }
        // Edge u -> v (shift to another day v)
        const adays = act.activeDays;
        for (let k = 0; k < adays.length; k++) {
          const v = adays[k];
          if (v === u || cap[v] <= 0) continue;
          if (schedSet[v].has(actId)) continue;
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
      // u === U: inserting an unscheduled action into day v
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

  for (let u = 0; u < NUM_NODES; u++) {
    recomputeRow(u);
  }

  const dist = new Float64Array(NUM_NODES);
  const pred = new Int32Array(NUM_NODES);

  for (let iter = 0; iter < MAX_CYCLES; iter++) {
    if ((iter & 7) === 7 && (Date.now() - startTime) >= TIME_BUDGET_MS) {
      break;
    }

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

    // Verify no duplicate (actId, v) conflicts inside the cycle and check TRUE objective improvement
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
      // Roll back
      for (let i = added.length - 1; i >= 0; i--) {
        applyRemove(added[i].actId, added[i].day);
      }
      for (let i = removed.length - 1; i >= 0; i--) {
        applyAdd(removed[i].actId, removed[i].day);
      }
      break;
    }

    // Recompute graph rows (shared bundles can affect marginal gains on other days too)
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

  // Step 3: Day-0 Same-Package Swap Polish (catches overlapping version upgrades like 2.0 -> 2.1 on Day 0)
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

  // Step 4: Collect Day-0 upgrades + Free-Ride Completion + Unconditional Rule 4 Enforcement
  const assignedDp = new Map();       // dpIdx -> { version, canonKey, val }
  const activeSharedSlots = new Map();// `${pkgKey}\0${canonKey}` -> { pkgKey, ecosystem, package, version, canonKey }
  let usedSlots = 0;

  const day0Acts = schedList[0];
  for (let i = 0; i < day0Acts.length; i++) {
    const act = actions[day0Acts[i]];
    if (act.kind === 'plain') {
      const m = act.membersByDay[0][0];
      assignedDp.set(m.dpIdx, { version: act.version, canonKey: act.canonKey, val: m.val });
      usedSlots++;
    } else {
      const sk = act.pkgKey + '\0' + act.canonKey;
      const members = act.membersByDay[0];
      let attachedAny = false;
      for (let j = 0; j < members.length; j++) {
        const m = members[j];
        const cur = assignedDp.get(m.dpIdx);
        if (!cur || m.val > cur.val + EPS) {
          assignedDp.set(m.dpIdx, { version: act.version, canonKey: act.canonKey, val: m.val });
          attachedAny = true;
        }
      }
      if (attachedAny && !activeSharedSlots.has(sk)) {
        activeSharedSlots.set(sk, {
          pkgKey: act.pkgKey,
          ecosystem: act.ecosystem,
          package: act.package,
          version: act.version,
          canonKey: act.canonKey,
        });
      }
    }
  }

  // Recompute exact slot count from actually-assigned upgrades (in case a shared slot was completely dominated by another)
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
  usedSlots = slotInfo.count;
  let sharedUsedSet = slotInfo.sharedUsed;

  // Free-ride sweep: any unassigned day-0 eligible depPkg that gains > 0 from an ALREADY-paid shared slot gets it for FREE!
  for (let i = 0; i < day0EligibleDpIndices.length; i++) {
    const dpIdx = day0EligibleDpIndices[i];
    if (assignedDp.has(dpIdx)) continue;
    const dp = depPkgs[dpIdx];
    if (dp.ecosystem === 'plain') continue;
    let bestFree = null;
    for (let j = 0; j < dp.allEvals.length; j++) {
      const ev = dp.allEvals[j];
      const sk = dp.pkgKey + '\0' + ev.canonKey;
      if (sharedUsedSet.has(sk) && ev.savings[0] > EPS) {
        if (!bestFree || ev.savings[0] > bestFree.savings[0]) {
          bestFree = ev;
        }
      }
    }
    if (bestFree) {
      assignedDp.set(dpIdx, { version: bestFree.version, canonKey: bestFree.canonKey, val: bestFree.savings[0] });
    }
  }

  // Unconditional Rule 4 Enforcement:
  // If usedSlots < slots, NO remaining allowed upgrade may close an open exposure!
  if (usedSlots < slots) {
    // First attach any remaining unassigned shared depPkg that can close an exposure on an already-paid shared slot
    for (let i = 0; i < day0EligibleDpIndices.length; i++) {
      const dpIdx = day0EligibleDpIndices[i];
      if (assignedDp.has(dpIdx)) continue;
      const dp = depPkgs[dpIdx];
      if (dp.ecosystem === 'plain') continue;
      let bestFree = null;
      for (let j = 0; j < dp.allEvals.length; j++) {
        const ev = dp.allEvals[j];
        const sk = dp.pkgKey + '\0' + ev.canonKey;
        if (sharedUsedSet.has(sk)) {
          if (!bestFree || ev.savings[0] > bestFree.savings[0]) {
            bestFree = ev;
          }
        }
      }
      if (bestFree) {
        assignedDp.set(dpIdx, { version: bestFree.version, canonKey: bestFree.canonKey, val: bestFree.savings[0] });
      }
    }

    // Now fill remaining slots greedily until usedSlots === slots or zero unassigned day-0 eligible depPkgs remain
    while (usedSlots < slots) {
      let bestChoice = null; // { isPlain, score, dpIdx?, members?, version, canonKey, pkgKey }

      // Evaluate unassigned plain depPkgs
      for (let i = 0; i < day0EligibleDpIndices.length; i++) {
        const dpIdx = day0EligibleDpIndices[i];
        if (assignedDp.has(dpIdx)) continue;
        const dp = depPkgs[dpIdx];
        if (dp.ecosystem !== 'plain') continue;
        const score = dp.bestEval.savings[0];
        if (!bestChoice || score > bestChoice.score) {
          bestChoice = {
            isPlain: true,
            score,
            dpIdx,
            version: dp.bestEval.version,
            canonKey: dp.bestEval.canonKey,
            pkgKey: dp.pkgKey,
          };
        }
      }

      // Evaluate unassigned shared (pkgKey, canonKey) bundles
      const candBundles = new Map(); // sk -> { pkgKey, version, canonKey, posSum, maxSingle, members }
      for (let i = 0; i < day0EligibleDpIndices.length; i++) {
        const dpIdx = day0EligibleDpIndices[i];
        if (assignedDp.has(dpIdx)) continue;
        const dp = depPkgs[dpIdx];
        if (dp.ecosystem === 'plain') continue;
        for (let j = 0; j < dp.allEvals.length; j++) {
          const ev = dp.allEvals[j];
          const sk = dp.pkgKey + '\0' + ev.canonKey;
          if (sharedUsedSet.has(sk)) continue;
          let entry = candBundles.get(sk);
          if (!entry) {
            entry = {
              sk,
              pkgKey: dp.pkgKey,
              version: ev.version,
              canonKey: ev.canonKey,
              posSum: 0.0,
              maxSingle: -Infinity,
              bestDpIdx: -1,
              posMembers: [],
            };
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
            pkgKey: entry.pkgKey,
            version: entry.version,
            canonKey: entry.canonKey,
            members: entry.posMembers.length > 0
              ? entry.posMembers
              : [{ dpIdx: entry.bestDpIdx, val: entry.maxSingle }],
          };
        }
      }

      if (!bestChoice) break; // Zero unassigned closing upgrades remain!

      if (bestChoice.isPlain) {
        assignedDp.set(bestChoice.dpIdx, {
          version: bestChoice.version,
          canonKey: bestChoice.canonKey,
          val: bestChoice.score,
        });
        usedSlots++;
      } else {
        sharedUsedSet.add(bestChoice.sk);
        for (let j = 0; j < bestChoice.members.length; j++) {
          const m = bestChoice.members[j];
          assignedDp.set(m.dpIdx, {
            version: bestChoice.version,
            canonKey: bestChoice.canonKey,
            val: m.val,
          });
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

// Reference implementation of the Stage 2 starting policy (used for local comparative benchmarking)
function planBaseline(state, planDay, slots) {
  if (slots <= 0) return [];
  const planDow = Number(planDay % 7n);
  const candidates = [];

  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    const dep = state.deployments.get(depId);
    if (!dep || (dep.windowMask & (1 << planDow)) === 0) continue;
    if (state.isDeploymentFrozenOn(dep, planDay)) continue;

    for (const exp of expMap.values()) {
      const pkgEntry = dep.packages.get(exp.pkgKey);
      if (!pkgEntry) continue;
      const adv = state.advisories.get(exp.advisory_id);
      const relsAsc = state.getSortedReleases(exp.pkgKey);
      if (!relsAsc) continue;

      // Check if ANY non-yanked newer release closes this exposure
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

      let w = BigInt(dep.criticality) * BigInt(adv.severity);
      if (adv.exploited_day !== null && adv.exploited_day <= planDay) w *= 10n;
      if (planDay > exp.fix_by) w *= 5n;

      candidates.push({
        deployment_id: depId,
        advisory_id: exp.advisory_id,
        ecosystem: exp.ecosystem,
        package: exp.package,
        pkgKey: exp.pkgKey,
        closingRels,
        weight: w,
      });
    }
  }

  candidates.sort((a, b) => {
    if (a.weight !== b.weight) return a.weight > b.weight ? -1 : 1;
    const dc = cmpStr(a.deployment_id, b.deployment_id);
    if (dc !== 0) return dc;
    return cmpStr(a.advisory_id, b.advisory_id);
  });

  const usedDepPkg = new Set();
  const usedSharedSlots = new Set();
  let usedSlots = 0;
  const upgrades = [];

  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i];
    const dpKey = c.deployment_id + '\0' + c.pkgKey;
    if (usedDepPkg.has(dpKey)) continue;

    let chosenRel = null;
    if (c.ecosystem === 'plain') {
      if (usedSlots < slots) {
        chosenRel = c.closingRels[0]; // oldest closing non-yanked
        usedSlots++;
      }
    } else {
      // Oldest closing non-yanked version that leaves total slots <= slots
      for (let r = 0; r < c.closingRels.length; r++) {
        const rel = c.closingRels[r];
        const sk = c.pkgKey + '\0' + rel.canonKey;
        if (usedSharedSlots.has(sk)) {
          chosenRel = rel;
          break;
        }
        if (usedSlots < slots) {
          chosenRel = rel;
          usedSharedSlots.add(sk);
          usedSlots++;
          break;
        }
      }
    }

    if (chosenRel) {
      usedDepPkg.add(dpKey);
      upgrades.push({
        deployment_id: c.deployment_id,
        ecosystem: c.ecosystem,
        package: c.package,
        version: chosenRel.version,
      });
    }
  }

  return upgrades;
}

module.exports = {
  planOptimized,
  planBaseline,
};
