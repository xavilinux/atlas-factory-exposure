'use strict';

const { compareVersionTuples, versionInRanges } = require('./validate');

const SCHED_HORIZON = 21; // 3 full weeks (exact multiple of 7)
const EVAL_HORIZON = 42;  // 42-day discounted evaluation window avoids boundary bias
const EXPLOIT_REF_DAYS = 90;
const DISCOUNT_GAMMA = 0.94;
const MAX_OPTIMIZER_ITEMS = 1500;
const MAX_CYCLES = 600;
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

// Precompute expected exploit multiplier table for a given likelihood (0..1000)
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

// Precompute deduplicated candidate releases for a package (newest release per distinct advisory hit-set)
function buildPackageCandidates(state, pkgName) {
  const relsAsc = state.getSortedReleases(pkgName);
  if (!relsAsc || relsAsc.length === 0) return { candidates: [], newestClean: null, advs: [] };
  const advs = state.advisoriesByPkg.get(pkgName) || [];

  // Iterate newest to oldest so we always keep the newest release for each distinct hit-set
  const seenKeys = new Set();
  const candidates = [];
  let newestClean = null;

  for (let i = relsAsc.length - 1; i >= 0; i--) {
    const rel = relsAsc[i];
    let hitIndices = null;
    let key = '';
    for (let j = 0; j < advs.length; j++) {
      if (versionInRanges(rel.tuple, advs[j].ranges)) {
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
      tuple: rel.tuple,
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

// Compute exact saving array saving[0..SCHED_HORIZON-1] for upgrading (dep, pkg) to candidate `cand`
function evaluateCandidate(dep, openExps, advs, cand, planDay) {
  // Check that candidate closes at least one currently open exposure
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

  // Check if candidate opens any NEW advisories not currently open on dep
  const newlyOpened = [];
  if (cand.hitIndices.length > 0) {
    for (let i = 0; i < cand.hitIndices.length; i++) {
      const idx = cand.hitIndices[i];
      if (!openAdvIdSet.has(idx)) {
        newlyOpened.push(advs[idx]);
      }
    }
  }

  // Compute daily closed rate for u = 0..EVAL_HORIZON-1
  const closedRate = new Float64Array(EVAL_HORIZON);
  const crit = dep.criticality;
  for (let i = 0; i < closedExps.length; i++) {
    const exp = closedExps[i];
    const adv = exp.adv;
    const base = crit * adv.severity;
    if (base === 0) continue;
    const isExploited = adv.exploited_day !== null && adv.exploited_day <= planDay;
    const exArr = isExploited ? null : getExploitMultArray(adv.likelihood);
    // Days until overdue: d > fix_by <=> planDay + u > fix_by <=> u > fix_by - planDay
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

  // Suffix sums of closedRate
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
    // Subtract induced loss of newly opened advisories if upgraded on day t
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
    tuple: cand.tuple,
    savings,
    closedCount: closedExps.length,
    openedCount: newlyOpened.length,
  };
}

function planOptimized(state, planDay, slots) {
  if (slots <= 0) return [];

  const planDow = Number(planDay % 7n);
  const pkgCache = new Map();
  const advIndexByPkg = new Map();

  function getPkgInfo(pkgName) {
    let info = pkgCache.get(pkgName);
    if (!info) {
      info = buildPackageCandidates(state, pkgName);
      pkgCache.set(pkgName, info);
      const idxMap = new Map();
      for (let i = 0; i < info.advs.length; i++) {
        idxMap.set(info.advs[i].advisory_id, i);
      }
      advIndexByPkg.set(pkgName, idxMap);
    }
    return info;
  }

  // Group open exposures by (deployment_id, package)
  const positiveItems = [];
  const day0EligibleAll = [];

  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    if (expMap.size === 0) continue;
    const dep = state.deployments.get(depId);
    if (!dep) continue;

    // Group dep's open exposures by package
    const byPkg = new Map();
    for (const exp of expMap.values()) {
      let arr = byPkg.get(exp.package);
      if (!arr) {
        arr = [];
        byPkg.set(exp.package, arr);
      }
      arr.push(exp);
    }

    // Determine valid relative days in [0..SCHED_HORIZON-1] for this deployment
    const validDays = [];
    const validDayMask = new Uint8Array(SCHED_HORIZON);
    for (let t = 0; t < SCHED_HORIZON; t++) {
      const dow = (planDow + t) % 7;
      if ((dep.windowMask & (1 << dow)) !== 0) {
        validDays.push(t);
        validDayMask[t] = 1;
      }
    }
    if (validDays.length === 0) continue;
    const firstValidDay = validDays[0];
    const inWindowToday = validDayMask[0] === 1;

    for (const [pkgName, exps] of byPkg.entries()) {
      const pkgEntry = dep.packages.get(pkgName);
      if (!pkgEntry) continue;
      const pkgInfo = getPkgInfo(pkgName);
      if (pkgInfo.candidates.length === 0) continue;
      const idxMap = advIndexByPkg.get(pkgName);

      const enrichedExps = [];
      for (let i = 0; i < exps.length; i++) {
        const exp = exps[i];
        const adv = state.advisories.get(exp.advisory_id);
        enrichedExps.push({
          adv,
          advIdx: idxMap.get(exp.advisory_id),
          fix_by: exp.fix_by,
        });
      }

      // Fast path: if newestClean > curVersion, it closes 100% of open exposures and opens 0 new ones!
      let bestEval = null;
      if (pkgInfo.newestClean && compareVersionTuples(pkgEntry.tuple, pkgInfo.newestClean.tuple) < 0) {
        bestEval = evaluateCandidate(dep, enrichedExps, pkgInfo.advs, pkgInfo.newestClean, planDay);
      } else {
        for (let c = 0; c < pkgInfo.candidates.length; c++) {
          const cand = pkgInfo.candidates[c];
          if (compareVersionTuples(pkgEntry.tuple, cand.tuple) >= 0) continue;
          const ev = evaluateCandidate(dep, enrichedExps, pkgInfo.advs, cand, planDay);
          if (!ev) continue;
          if (!bestEval) {
            bestEval = ev;
          } else {
            const diff = ev.savings[firstValidDay] - bestEval.savings[firstValidDay];
            if (diff > EPS) {
              bestEval = ev;
            } else if (Math.abs(diff) <= EPS) {
              if (ev.openedCount !== bestEval.openedCount) {
                if (ev.openedCount < bestEval.openedCount) bestEval = ev;
              } else if (ev.closedCount !== bestEval.closedCount) {
                if (ev.closedCount > bestEval.closedCount) bestEval = ev;
              } else if (compareVersionTuples(ev.tuple, bestEval.tuple) > 0) {
                bestEval = ev;
              }
            }
          }
        }
      }

      if (!bestEval) continue;

      const item = {
        deployment_id: depId,
        package: pkgName,
        version: bestEval.version,
        savings: bestEval.savings,
        validDays,
        validDayMask,
        firstValidDay,
        inWindowToday,
        firstVal: bestEval.savings[firstValidDay],
      };

      if (inWindowToday) {
        day0EligibleAll.push(item);
      }
      if (bestEval.savings[firstValidDay] > EPS) {
        positiveItems.push(item);
      }
    }
  }

  if (day0EligibleAll.length === 0) return [];

  // Fast path: if total day-0 eligible items <= slots, Rule 4 requires taking ALL of them!
  if (day0EligibleAll.length <= slots) {
    day0EligibleAll.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.package, b.package));
    return day0EligibleAll.map((it) => ({
      deployment_id: it.deployment_id,
      package: it.package,
      version: it.version,
    }));
  }

  // Cap total items passed into multi-day flow optimizer while preserving ALL positive day-0 items
  let optItems = positiveItems;
  if (optItems.length > MAX_OPTIMIZER_ITEMS) {
    const day0Pos = [];
    const otherPos = [];
    for (let i = 0; i < optItems.length; i++) {
      if (optItems[i].inWindowToday) day0Pos.push(optItems[i]);
      else otherPos.push(optItems[i]);
    }
    otherPos.sort((a, b) => b.firstVal - a.firstVal);
    const keepOther = Math.max(0, MAX_OPTIMIZER_ITEMS - day0Pos.length);
    optItems = day0Pos.concat(otherPos.slice(0, keepOther));
  }

  const cap = estimateFutureCaps(state, planDay, slots);
  const H = SCHED_HORIZON;
  const U = H; // Unassigned node index
  const N = optItems.length;
  const NUM_NODES = H + 1;

  // Deterministic ordering before greedy init
  optItems.sort((a, b) =>
    (b.firstVal - a.firstVal) ||
    cmpStr(a.deployment_id, b.deployment_id) ||
    cmpStr(a.package, b.package)
  );

  // Build assignment state: assign[i] in 0..H (H == U)
  const assign = new Int32Array(N);
  assign.fill(U);
  const used = new Int32Array(H);
  const itemsAt = Array.from({ length: NUM_NODES }, () => []);

  // Step 1: Greedy initialization (earliest available positive-saving day)
  for (let i = 0; i < N; i++) {
    const it = optItems[i];
    let placed = false;
    for (let k = 0; k < it.validDays.length; k++) {
      const t = it.validDays[k];
      if (used[t] < cap[t] && it.savings[t] > EPS) {
        assign[i] = t;
        used[t]++;
        itemsAt[t].push(i);
        placed = true;
        break;
      }
    }
    if (!placed) {
      itemsAt[U].push(i);
    }
  }

  // Step 2: Exact positive-weight cycle canceling on the (H+1)-node residual day graph
  const weight = Array.from({ length: NUM_NODES }, () => new Float64Array(NUM_NODES));
  const bestItem = Array.from({ length: NUM_NODES }, () => new Int32Array(NUM_NODES));

  function recomputeRow(a) {
    const wRow = weight[a];
    const bRow = bestItem[a];
    wRow.fill(-Infinity);
    bRow.fill(-2); // -2 = no edge, -1 = virtual free-slot edge (a -> U)

    const bucket = itemsAt[a];
    if (a < H) {
      // Moving an item from day `a` to day `b` (or to U)
      for (let idx = 0; idx < bucket.length; idx++) {
        const i = bucket[idx];
        const it = optItems[i];
        const curVal = it.savings[a];
        // Move to U (evict)
        const evictGain = -curVal;
        if (evictGain > wRow[U]) {
          wRow[U] = evictGain;
          bRow[U] = i;
        }
        // Move to another valid day b
        const vdays = it.validDays;
        for (let k = 0; k < vdays.length; k++) {
          const b = vdays[k];
          if (b === a) continue;
          const nbVal = it.savings[b];
          if (nbVal <= EPS) continue;
          const gain = nbVal - curVal;
          if (gain > wRow[b]) {
            wRow[b] = gain;
            bRow[b] = i;
          }
        }
      }
      // Virtual free-slot edge a -> U with weight 0 if day `a` has spare capacity
      if (used[a] < cap[a] && 0.0 > wRow[U]) {
        wRow[U] = 0.0;
        bRow[U] = -1;
      }
    } else {
      // a === U: inserting an unassigned item into day b
      for (let idx = 0; idx < bucket.length; idx++) {
        const i = bucket[idx];
        const it = optItems[i];
        const vdays = it.validDays;
        for (let k = 0; k < vdays.length; k++) {
          const b = vdays[k];
          const gain = it.savings[b];
          if (gain > EPS && gain > wRow[b]) {
            wRow[b] = gain;
            bRow[b] = i;
          }
        }
      }
      // Virtual 0-weight edge U -> b allows shifting an item out of day b into a day with free capacity
      // even when no unassigned item in U is eligible for day b.
      for (let b = 0; b < H; b++) {
        if (used[b] > 0 && 0.0 > wRow[b]) {
          wRow[b] = 0.0;
          bRow[b] = -1;
        }
      }
    }
  }

  for (let a = 0; a < NUM_NODES; a++) {
    recomputeRow(a);
  }

  function removeFromBucket(node, itemIdx) {
    const arr = itemsAt[node];
    const pos = arr.indexOf(itemIdx);
    if (pos !== -1) {
      arr[pos] = arr[arr.length - 1];
      arr.pop();
    }
  }

  const dist = new Float64Array(NUM_NODES);
  const pred = new Int32Array(NUM_NODES);
  const startTime = Date.now();

  for (let iter = 0; iter < MAX_CYCLES; iter++) {
    if ((iter & 15) === 15 && (Date.now() - startTime) >= TIME_BUDGET_MS) {
      break;
    }

    // Bellman-Ford for maximum-weight path (positive cycle detection)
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

    if (updatedNode === -1) {
      break; // Provably globally optimal!
    }

    // Walk back NUM_NODES steps to land strictly on a cycle
    let cur = updatedNode;
    for (let s = 0; s < NUM_NODES; s++) {
      cur = pred[cur];
    }

    // Extract simple cycle edges (u -> v)
    const cycleNodes = [];
    const seenInCycle = new Uint8Array(NUM_NODES);
    let walk = cur;
    while (!seenInCycle[walk]) {
      seenInCycle[walk] = 1;
      cycleNodes.push(walk);
      walk = pred[walk];
    }
    // Trim prefix before `walk` so cycleNodes is an exact simple cycle in reverse order
    const startIdx = cycleNodes.indexOf(walk);
    const simpleRev = cycleNodes.slice(startIdx);

    // Verify positive total cycle weight and collect edges
    const edges = [];
    let cycleWeight = 0.0;
    for (let k = simpleRev.length - 1; k >= 0; k--) {
      const v = simpleRev[k];
      const u = pred[v];
      const w = weight[u][v];
      const itemIdx = bestItem[u][v];
      if (itemIdx === -2 || w === -Infinity) {
        cycleWeight = -1;
        break;
      }
      cycleWeight += w;
      edges.push({ u, v, itemIdx });
    }
    if (cycleWeight <= EPS) break;

    // Apply all moves in the simple cycle atomically
    const touched = new Set();
    for (let e = 0; e < edges.length; e++) {
      const { u, v, itemIdx } = edges[e];
      touched.add(u);
      touched.add(v);
      if (itemIdx === -1) {
        // Virtual free-slot edge u -> U: no item leaves u
        continue;
      }
      removeFromBucket(u, itemIdx);
      if (u < H) used[u]--;
    }
    for (let e = 0; e < edges.length; e++) {
      const { v, itemIdx } = edges[e];
      if (itemIdx === -1) continue;
      assign[itemIdx] = v;
      itemsAt[v].push(itemIdx);
      if (v < H) used[v]++;
    }

    for (const node of touched) {
      recomputeRow(node);
    }
  }

  // Step 3: Collect day-0 upgrades
  const chosenSet = new Set();
  const upgrades = [];
  const day0Bucket = itemsAt[0];
  for (let i = 0; i < day0Bucket.length; i++) {
    const it = optItems[day0Bucket[i]];
    chosenSet.add(it.deployment_id + '\0' + it.package);
    upgrades.push(it);
  }

  // Step 4: Enforce Rule 4 unconditionally — fill remaining slots if ANY eligible day-0 upgrade remains
  if (upgrades.length < slots) {
    const remaining = [];
    for (let i = 0; i < day0EligibleAll.length; i++) {
      const it = day0EligibleAll[i];
      if (!chosenSet.has(it.deployment_id + '\0' + it.package)) {
        remaining.push(it);
      }
    }
    remaining.sort((a, b) =>
      (b.savings[0] - a.savings[0]) ||
      cmpStr(a.deployment_id, b.deployment_id) ||
      cmpStr(a.package, b.package)
    );
    for (let i = 0; i < remaining.length && upgrades.length < slots; i++) {
      upgrades.push(remaining[i]);
    }
  }

  upgrades.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id) || cmpStr(a.package, b.package));
  return upgrades.map((it) => ({
    deployment_id: it.deployment_id,
    package: it.package,
    version: it.version,
  }));
}

// Reference implementation of the §14 starting policy (used for local comparative benchmarking)
function planBaseline(state, planDay, slots) {
  if (slots <= 0) return [];
  const planDow = Number(planDay % 7n);
  const candidates = [];

  for (const [depId, expMap] of state.exposuresByDep.entries()) {
    const dep = state.deployments.get(depId);
    if (!dep || (dep.windowMask & (1 << planDow)) === 0) continue;

    for (const exp of expMap.values()) {
      const pkgEntry = dep.packages.get(exp.package);
      if (!pkgEntry) continue;
      const adv = state.advisories.get(exp.advisory_id);
      const relsAsc = state.getSortedReleases(exp.package);
      if (!relsAsc) continue;

      // Oldest released version newer than current that lies outside every range of THAT advisory
      let targetVer = null;
      for (let i = 0; i < relsAsc.length; i++) {
        const rel = relsAsc[i];
        if (compareVersionTuples(rel.tuple, pkgEntry.tuple) <= 0) continue;
        if (!versionInRanges(rel.tuple, adv.ranges)) {
          targetVer = rel.version;
          break;
        }
      }
      if (!targetVer) continue;

      let w = BigInt(dep.criticality) * BigInt(adv.severity);
      if (adv.exploited_day !== null && adv.exploited_day <= planDay) w *= 10n;
      if (planDay > exp.fix_by) w *= 5n;

      candidates.push({
        deployment_id: depId,
        advisory_id: exp.advisory_id,
        package: exp.package,
        version: targetVer,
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
  const upgrades = [];
  for (let i = 0; i < candidates.length && upgrades.length < slots; i++) {
    const c = candidates[i];
    const key = c.deployment_id + '\0' + c.package;
    if (usedDepPkg.has(key)) continue;
    usedDepPkg.add(key);
    upgrades.push({
      deployment_id: c.deployment_id,
      package: c.package,
      version: c.version,
    });
  }
  return upgrades;
}

module.exports = {
  planOptimized,
  planBaseline,
};
