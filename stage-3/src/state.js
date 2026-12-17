'use strict';

const crypto = require('crypto');
const { canonicalJson, stringifyJson } = require('./json');
const {
  parseVersion,
  compareVersions,
  versionInRanges,
} = require('./versions');
const {
  HttpError,
  failValidation,
  isPlainObject,
  assertAllowedKeys,
  hasKey,
  validateEcosystem,
  validateVersion,
  validateId,
  validatePackageName,
  validateToken,
  validateDay,
  validateIntRange,
  validateWindows,
  validateRange,
  validateRequires,
} = require('./validate');
const { planOptimized } = require('./planner');

const EXPORT_FORMAT_V1 = 'exposure-stage1-state-v1';
const EXPORT_FORMAT_V2 = 'exposure-stage2-state-v1';
const EXPORT_FORMAT_V3 = 'exposure-stage3-state-v1';

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function makePkgKey(ecosystem, pkg) {
  return ecosystem + '\0' + pkg;
}

function slaOffset(severity) {
  if (severity >= 90) return 7n;
  if (severity >= 70) return 30n;
  if (severity >= 40) return 90n;
  return 180n;
}

function windowsToMask(windows) {
  let mask = 0;
  for (let i = 0; i < windows.length; i++) {
    mask |= (1 << windows[i]);
  }
  return mask;
}

function errorJson(code, message) {
  return stringifyJson({ error: { code, message } });
}

function computeExportChecksum(format, dataObj) {
  const hash = crypto.createHash('sha256');
  hash.update(format + ':');
  hash.update(canonicalJson(dataObj));
  return hash.digest('hex');
}

function compileRequires(ecosystem, rawRequires) {
  if (!rawRequires || rawRequires.length === 0) return [];
  const out = new Array(rawRequires.length);
  for (let i = 0; i < rawRequires.length; i++) {
    const r = rawRequires[i];
    const intro = r.range.introduced;
    const fixed = r.range.fixed;
    const introParsed = r.range.introParsed !== undefined
      ? r.range.introParsed
      : (intro !== null ? parseVersion(ecosystem, intro) : null);
    const fixedParsed = r.range.fixedParsed !== undefined
      ? r.range.fixedParsed
      : (fixed !== null ? parseVersion(ecosystem, fixed) : null);
    out[i] = {
      package: r.package,
      pkgKey: makePkgKey(ecosystem, r.package),
      range: {
        introduced: intro,
        fixed: fixed,
        introParsed,
        fixedParsed,
      },
    };
  }
  return out;
}

function formatRequires(requires) {
  if (!requires || requires.length === 0) return [];
  const out = new Array(requires.length);
  for (let i = 0; i < requires.length; i++) {
    const r = requires[i];
    out[i] = {
      package: r.package,
      range: {
        introduced: r.range.introduced,
        fixed: r.range.fixed,
      },
    };
  }
  return out;
}

// Binary search for the last entry in arr with arr[idx].day <= targetDay
function findLastByDay(arr, targetDay) {
  let lo = 0;
  let hi = arr.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (arr[mid].day <= targetDay) {
      ans = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return ans >= 0 ? arr[ans] : null;
}

// Binary search for the exposure interval open at end of targetDay:
// opened_day <= targetDay && (closed_day === null || targetDay < closed_day)
function findActiveIntervalAt(intervals, targetDay) {
  let lo = 0;
  let hi = intervals.length - 1;
  let ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (intervals[mid].opened_day <= targetDay) {
      ans = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (ans < 0) return null;
  const iv = intervals[ans];
  if (iv.closed_day !== null && targetDay >= iv.closed_day) return null;
  return iv;
}

class State {
  constructor() {
    this.clear();
  }

  clear() {
    this.highestDay = 0n;
    this.minAsOfDay = 0n;
    this.hasAnyRequirements = false;
    this.feedToken = null;
    this.scannerToken = null;
    this.opsToken = null;
    this.teams = new Map();                 // team_id -> { team_id, token }
    this.activeTokens = new Map();          // token -> { role, teamId?, callerKey }
    this.usedTokens = new Set();            // all tokens ever held
    this.deployments = new Map();           // deployment_id -> Deployment
    this.releasesByPkg = new Map();         // pkgKey -> Map<canonKey, Release>
    this.releasesSorted = new Map();        // pkgKey -> Array<Release> (asc)
    this.releasesDirty = new Set();         // pkgKeys needing re-sort
    this.advisories = new Map();            // advisory_id -> Advisory
    this.advisoriesByPkg = new Map();       // pkgKey -> Advisory[]
    this.exposuresByDep = new Map();        // deployment_id -> Map<advisory_id, Exposure> (live)
    this.exposureHistoryByDep = new Map();  // deployment_id -> Map<advisory_id, Interval[]>
    this.plansByDay = new Map();            // dayStr -> { day, slots, upgrades }
    this.planHistory = [];                  // Array<{ day, slots }>
    this.idempotency = new Map();           // callerKey -> Map<key, { path, canonicalBody, status, responseJson }>
  }

  // --- Auth ---

  authenticate(authHeader) {
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      throw new HttpError(401, 'unauthenticated', 'Missing or malformed Authorization header');
    }
    const token = authHeader.slice(7);
    if (token.length === 0) {
      throw new HttpError(401, 'unauthenticated', 'Empty bearer token');
    }
    const caller = this.activeTokens.get(token);
    if (!caller) {
      throw new HttpError(401, 'unauthenticated', 'Unknown bearer token');
    }
    return caller;
  }

  // --- Idempotency helpers ---

  checkIdempotency(callerKey, key, reqPath, canonicalBody) {
    const byCaller = this.idempotency.get(callerKey);
    if (!byCaller) return null;
    const rec = byCaller.get(key);
    if (!rec) return null;
    if (rec.path !== reqPath || rec.canonicalBody !== canonicalBody) {
      throw new HttpError(409, 'idempotency_key_reuse', 'Idempotency-Key reused with different path or body');
    }
    return { status: rec.status, bodyJson: rec.responseJson };
  }

  recordIdempotency(callerKey, key, reqPath, canonicalBody, status, responseJson) {
    let byCaller = this.idempotency.get(callerKey);
    if (!byCaller) {
      byCaller = new Map();
      this.idempotency.set(callerKey, byCaller);
    }
    byCaller.set(key, { path: reqPath, canonicalBody, status, responseJson });
  }

  // --- Helpers ---

  getSortedReleases(pkgKey) {
    const map = this.releasesByPkg.get(pkgKey);
    if (!map || map.size === 0) return null;
    if (this.releasesDirty.has(pkgKey) || !this.releasesSorted.has(pkgKey)) {
      const arr = Array.from(map.values());
      arr.sort((a, b) => compareVersions(a.parsed, b.parsed));
      this.releasesSorted.set(pkgKey, arr);
      this.releasesDirty.delete(pkgKey);
    }
    return this.releasesSorted.get(pkgKey);
  }

  getReleaseForEntry(pkgKey, parsedVer) {
    const map = this.releasesByPkg.get(pkgKey);
    return map ? map.get(parsedVer.canonKey) : undefined;
  }

  isDeploymentFrozenOn(dep, day) {
    const freezes = dep.freezes;
    for (let i = 0; i < freezes.length; i++) {
      const f = freezes[i];
      if (day >= f.from && day <= f.until) return true;
    }
    return false;
  }

  computeViaMap(packagesMap) {
    const viaByPkgKey = new Map();
    if (!packagesMap || packagesMap.size === 0) return viaByPkgKey;

    // Partition running packages by ecosystem (requirements are strictly intra-ecosystem)
    const byEco = new Map();
    for (const [pkgKey, entry] of packagesMap.entries()) {
      let ecoMap = byEco.get(entry.ecosystem);
      if (!ecoMap) {
        ecoMap = new Map();
        byEco.set(entry.ecosystem, ecoMap);
      }
      ecoMap.set(entry.package, { pkgKey, entry });
    }

    for (const ecoMap of byEco.values()) {
      const pkgNames = Array.from(ecoMap.keys());
      const inDegree = new Map();
      const revAdj = new Map();
      for (let i = 0; i < pkgNames.length; i++) {
        inDegree.set(pkgNames[i], 0);
        revAdj.set(pkgNames[i], []);
      }

      for (let i = 0; i < pkgNames.length; i++) {
        const srcName = pkgNames[i];
        const { pkgKey, entry } = ecoMap.get(srcName);
        const rel = this.getReleaseForEntry(pkgKey, entry.parsed);
        if (!rel || rel.requires.length === 0) continue;
        for (let j = 0; j < rel.requires.length; j++) {
          const dstName = rel.requires[j].package;
          if (ecoMap.has(dstName)) {
            inDegree.set(dstName, inDegree.get(dstName) + 1);
            revAdj.get(dstName).push(srcName);
          }
        }
      }

      for (let i = 0; i < pkgNames.length; i++) {
        const startName = pkgNames[i];
        const visited = new Set([startName]);
        const queue = [startName];
        const via = [];
        for (let q = 0; q < queue.length; q++) {
          const cur = queue[q];
          if (inDegree.get(cur) === 0) {
            via.push(cur);
          }
          const parents = revAdj.get(cur);
          for (let p = 0; p < parents.length; p++) {
            const par = parents[p];
            if (!visited.has(par)) {
              visited.add(par);
              queue.push(par);
            }
          }
        }
        via.sort(cmpStr);
        viaByPkgKey.set(ecoMap.get(startName).pkgKey, via);
      }
    }

    return viaByPkgKey;
  }

  getCurrentViaMap(dep) {
    if (dep.viaCache === null) {
      dep.viaCache = this.computeViaMap(dep.packages);
    }
    return dep.viaCache;
  }

  _formatPackagesMap(packagesMap) {
    return Array.from(packagesMap.values())
      .sort((a, b) => cmpStr(a.ecosystem, b.ecosystem) || cmpStr(a.package, b.package))
      .map((info) => ({
        ecosystem: info.ecosystem,
        package: info.package,
        version: info.version,
      }));
  }

  formatDeployment(dep) {
    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality: dep.criticality,
      windows: dep.windows.slice(),
      packages: this._formatPackagesMap(dep.packages),
      last_scan_day: dep.last_scan_day,
    };
  }

  formatDeploymentAt(dep, asOf) {
    if (asOf === null || asOf === this.highestDay) {
      return this.formatDeployment(dep);
    }
    const cfg = findLastByDay(dep.configHistory, asOf);
    const scan = findLastByDay(dep.scanHistory, asOf);
    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality: cfg ? cfg.criticality : dep.criticality,
      windows: cfg ? cfg.windows.slice() : dep.windows.slice(),
      packages: scan ? this._formatPackagesMap(scan.packages) : [],
      last_scan_day: scan ? scan.day : null,
    };
  }

  formatAdvisory(adv) {
    return {
      advisory_id: adv.advisory_id,
      ecosystem: adv.ecosystem,
      package: adv.package,
      ranges: adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })),
      severity: adv.severity,
      likelihood: adv.likelihood,
      published_day: adv.published_day,
      exploited_day: adv.exploited_day,
    };
  }

  _openExposure(depId, adv, day) {
    const fixBy = day + slaOffset(adv.severity);
    this.exposuresByDep.get(depId).set(adv.advisory_id, {
      deployment_id: depId,
      advisory_id: adv.advisory_id,
      ecosystem: adv.ecosystem,
      package: adv.package,
      pkgKey: adv.pkgKey,
      opened_day: day,
      fix_by: fixBy,
    });

    const histMap = this.exposureHistoryByDep.get(depId);
    let list = histMap.get(adv.advisory_id);
    if (!list) {
      list = [];
      histMap.set(adv.advisory_id, list);
    }
    list.push({
      deployment_id: depId,
      advisory_id: adv.advisory_id,
      ecosystem: adv.ecosystem,
      package: adv.package,
      pkgKey: adv.pkgKey,
      opened_day: day,
      fix_by: fixBy,
      closed_day: null,
    });
  }

  _closeExposure(depId, advId, day) {
    this.exposuresByDep.get(depId).delete(advId);
    const histMap = this.exposureHistoryByDep.get(depId);
    const list = histMap.get(advId);
    if (list && list.length > 0) {
      const cur = list[list.length - 1];
      if (cur.closed_day === null) {
        if (cur.opened_day === day) {
          // Opened and closed on the same day -> never open at end of any day
          list.pop();
          if (list.length === 0) histMap.delete(advId);
        } else {
          cur.closed_day = day;
        }
      }
    }
  }

  // --- Reset ---

  applyReset(validated) {
    this.clear();
    this.minAsOfDay = 0n;
    this.feedToken = validated.feed_token;
    this.scannerToken = validated.scanner_token;
    this.opsToken = validated.ops_token;

    this.activeTokens.set(this.feedToken, { role: 'feed', callerKey: 'role:feed' });
    this.activeTokens.set(this.scannerToken, { role: 'scanner', callerKey: 'role:scanner' });
    this.activeTokens.set(this.opsToken, { role: 'ops', callerKey: 'role:ops' });
    this.usedTokens.add(this.feedToken);
    this.usedTokens.add(this.scannerToken);
    this.usedTokens.add(this.opsToken);

    for (const t of validated.teams) {
      this.teams.set(t.team_id, { team_id: t.team_id, token: t.token });
      this.activeTokens.set(t.token, {
        role: 'team',
        teamId: t.team_id,
        callerKey: 'team:' + t.team_id,
      });
      this.usedTokens.add(t.token);
    }

    for (const d of validated.deployments) {
      this.deployments.set(d.deployment_id, {
        deployment_id: d.deployment_id,
        team_id: d.team_id,
        criticality: d.criticality,
        windows: d.windows.slice(),
        windowMask: windowsToMask(d.windows),
        packages: new Map(),
        freezes: [],
        last_scan_day: null,
        configHistory: [{
          day: 0n,
          criticality: d.criticality,
          windows: d.windows.slice(),
        }],
        scanHistory: [],
        viaCache: null,
      });
      this.exposuresByDep.set(d.deployment_id, new Map());
      this.exposureHistoryByDep.set(d.deployment_id, new Map());
    }
  }

  // --- Mutating operations (return { status, bodyJson, walRecord }) ---

  _refuseAndRecord(callerKey, idemKey, reqPath, canonicalBody, status, code, message) {
    const bodyJson = errorJson(code, message);
    this.recordIdempotency(callerKey, idemKey, reqPath, canonicalBody, status, bodyJson);
    return {
      status,
      bodyJson,
      walRecord: {
        op: 'idem_only',
        caller_key: callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: BigInt(status),
        response_json: bodyJson,
      },
    };
  }

  handlePostTokens(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    if (body.team_id !== undefined && !this.teams.has(body.team_id)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 404, 'not_found', `Unknown team '${body.team_id}'`);
    }

    if (this.usedTokens.has(body.token)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'token_taken', 'Token is already in use or was previously used');
    }

    this._mutateToken(body);

    const tokenResp = body.role !== undefined
      ? { role: body.role, day: body.day }
      : { team_id: body.team_id, day: body.day };
    const bodyJson = stringifyJson({ token: tokenResp });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 200, bodyJson);

    return {
      status: 200,
      bodyJson,
      walRecord: {
        op: 'token',
        role: body.role !== undefined ? body.role : null,
        team_id: body.team_id !== undefined ? body.team_id : null,
        token: body.token,
        day: body.day,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 200n,
        response_json: bodyJson,
      },
    };
  }

  _mutateToken(body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    if (body.role === 'feed') {
      if (this.feedToken !== null) this.activeTokens.delete(this.feedToken);
      this.feedToken = body.token;
      this.activeTokens.set(body.token, { role: 'feed', callerKey: 'role:feed' });
    } else if (body.role === 'scanner') {
      if (this.scannerToken !== null) this.activeTokens.delete(this.scannerToken);
      this.scannerToken = body.token;
      this.activeTokens.set(body.token, { role: 'scanner', callerKey: 'role:scanner' });
    } else {
      const team = this.teams.get(body.team_id);
      this.activeTokens.delete(team.token);
      team.token = body.token;
      this.activeTokens.set(body.token, {
        role: 'team',
        teamId: team.team_id,
        callerKey: 'team:' + team.team_id,
      });
    }
    this.usedTokens.add(body.token);
  }

  handlePostReleases(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const pkgKey = makePkgKey(body.ecosystem, body.package);
    const pkgMap = this.releasesByPkg.get(pkgKey);
    if (pkgMap && pkgMap.has(body.parsed.canonKey)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_released', 'Package version already released');
    }

    const rel = this._mutateRelease(body);
    const formattedReqs = formatRequires(rel.requires);
    const bodyJson = stringifyJson({
      release: {
        ecosystem: body.ecosystem,
        package: body.package,
        version: body.version,
        day: body.day,
        requires: formattedReqs,
      },
    });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 201, bodyJson);

    return {
      status: 201,
      bodyJson,
      walRecord: {
        op: 'release',
        ecosystem: body.ecosystem,
        package: body.package,
        version: body.version,
        day: body.day,
        requires: formattedReqs,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 201n,
        response_json: bodyJson,
      },
    };
  }

  _mutateRelease(body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    const pkgKey = makePkgKey(body.ecosystem, body.package);
    let pkgMap = this.releasesByPkg.get(pkgKey);
    if (!pkgMap) {
      pkgMap = new Map();
      this.releasesByPkg.set(pkgKey, pkgMap);
    }
    const parsed = body.parsed || parseVersion(body.ecosystem, body.version);
    const compiledReqs = compileRequires(body.ecosystem, body.requires);
    if (compiledReqs.length > 0) {
      this.hasAnyRequirements = true;
    }
    const rel = {
      ecosystem: body.ecosystem,
      package: body.package,
      version: body.version,
      parsed,
      canonKey: parsed.canonKey,
      day: body.day,
      yanked_day: null,
      requires: compiledReqs,
    };
    pkgMap.set(parsed.canonKey, rel);
    this.releasesDirty.add(pkgKey);
    return rel;
  }

  handlePostYanks(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const pkgKey = makePkgKey(body.ecosystem, body.package);
    const pkgMap = this.releasesByPkg.get(pkgKey);
    const rel = pkgMap ? pkgMap.get(body.parsed.canonKey) : undefined;
    if (!rel) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'unknown_release', `Unknown release ${body.ecosystem} ${body.package}@${body.version}`);
    }
    if (rel.yanked_day !== null) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_yanked', 'Release is already yanked');
    }

    this._mutateYank(body.ecosystem, body.package, body.parsed.canonKey, body.day);
    const bodyJson = stringifyJson({
      yank: {
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
        day: body.day,
      },
    });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 200, bodyJson);

    return {
      status: 200,
      bodyJson,
      walRecord: {
        op: 'yank',
        ecosystem: rel.ecosystem,
        package: rel.package,
        version: rel.version,
        day: body.day,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 200n,
        response_json: bodyJson,
      },
    };
  }

  _mutateYank(ecosystem, pkg, canonKey, day) {
    if (day > this.highestDay) this.highestDay = day;
    const pkgKey = makePkgKey(ecosystem, pkg);
    const pkgMap = this.releasesByPkg.get(pkgKey);
    const rel = pkgMap.get(canonKey);
    rel.yanked_day = day;
  }

  handlePostFreezes(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const dep = this.deployments.get(body.deployment_id);
    if (!dep || (caller.role === 'team' && dep.team_id !== caller.teamId)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 404, 'not_found', `Unknown deployment '${body.deployment_id}'`);
    }

    this._mutateFreeze(body);
    const bodyJson = stringifyJson({
      freeze: {
        deployment_id: body.deployment_id,
        from: body.from,
        until: body.until,
        day: body.day,
      },
    });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 201, bodyJson);

    return {
      status: 201,
      bodyJson,
      walRecord: {
        op: 'freeze',
        deployment_id: body.deployment_id,
        from: body.from,
        until: body.until,
        day: body.day,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 201n,
        response_json: bodyJson,
      },
    };
  }

  _mutateFreeze(body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    const dep = this.deployments.get(body.deployment_id);
    dep.freezes.push({
      deployment_id: body.deployment_id,
      from: body.from,
      until: body.until,
      day: body.day,
    });
  }

  handlePostAdvisories(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    if (this.advisories.has(body.advisory_id)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_exists', 'Advisory already exists');
    }

    const adv = this._mutateAdvisory(body);
    const bodyJson = stringifyJson({ advisory: this.formatAdvisory(adv) });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 201, bodyJson);

    return {
      status: 201,
      bodyJson,
      walRecord: {
        op: 'advisory',
        advisory_id: body.advisory_id,
        ecosystem: body.ecosystem,
        package: body.package,
        ranges: body.ranges,
        severity: BigInt(body.severity),
        likelihood: BigInt(body.likelihood),
        day: body.day,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 201n,
        response_json: bodyJson,
      },
    };
  }

  _mutateAdvisory(body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    const eco = body.ecosystem;
    const pkgKey = makePkgKey(eco, body.package);
    const compiledRanges = body.ranges.map((r) => ({
      introduced: r.introduced,
      fixed: r.fixed,
      introParsed: r.introduced !== null ? parseVersion(eco, r.introduced) : null,
      fixedParsed: r.fixed !== null ? parseVersion(eco, r.fixed) : null,
    }));
    const adv = {
      advisory_id: body.advisory_id,
      ecosystem: eco,
      package: body.package,
      pkgKey,
      ranges: compiledRanges,
      severity: body.severity,
      likelihood: body.likelihood,
      published_day: body.day,
      exploited_day: null,
    };
    this.advisories.set(adv.advisory_id, adv);
    let list = this.advisoriesByPkg.get(pkgKey);
    if (!list) {
      list = [];
      this.advisoriesByPkg.set(pkgKey, list);
    }
    list.push(adv);

    // Open exposures for every deployment currently running (eco, package) in range
    for (const dep of this.deployments.values()) {
      const pkgEntry = dep.packages.get(pkgKey);
      if (!pkgEntry) continue;
      if (versionInRanges(pkgEntry.parsed, adv.ranges)) {
        this._openExposure(dep.deployment_id, adv, body.day);
      }
    }
    return adv;
  }

  handlePostAdvisoryExploited(caller, advisoryId, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const adv = this.advisories.get(advisoryId);
    if (adv.exploited_day !== null) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_exploited', 'Advisory already flagged as exploited');
    }

    this._mutateAdvisoryExploited(advisoryId, body.day);
    const bodyJson = stringifyJson({ advisory: this.formatAdvisory(adv) });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 200, bodyJson);

    return {
      status: 200,
      bodyJson,
      walRecord: {
        op: 'exploited',
        advisory_id: advisoryId,
        day: body.day,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 200n,
        response_json: bodyJson,
      },
    };
  }

  _mutateAdvisoryExploited(advisoryId, day) {
    if (day > this.highestDay) this.highestDay = day;
    const adv = this.advisories.get(advisoryId);
    adv.exploited_day = day;
  }

  handlePostScan(caller, depId, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    // Verify all reported (ecosystem, package, version) have been released (by version equivalence; yanked allowed)
    for (let i = 0; i < body.packages.length; i++) {
      const p = body.packages[i];
      const pkgKey = makePkgKey(p.ecosystem, p.package);
      const pkgMap = this.releasesByPkg.get(pkgKey);
      if (!pkgMap || !pkgMap.has(p.parsed.canonKey)) {
        return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'unknown_release', `Unknown release ${p.ecosystem} ${p.package}@${p.version}`);
      }
    }

    const dep = this._mutateScan(depId, body.day, body.packages);
    const bodyJson = stringifyJson({ deployment: this.formatDeployment(dep) });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 200, bodyJson);

    return {
      status: 200,
      bodyJson,
      walRecord: {
        op: 'scan',
        deployment_id: depId,
        day: body.day,
        packages: body.packages.map((p) => ({
          ecosystem: p.ecosystem,
          package: p.package,
          version: p.version,
        })),
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 200n,
        response_json: bodyJson,
      },
    };
  }

  _mutateScan(depId, day, packagesList) {
    if (day > this.highestDay) this.highestDay = day;
    const dep = this.deployments.get(depId);
    const expMap = this.exposuresByDep.get(depId);

    const affectedPkgKeys = new Set();
    for (const pkgKey of dep.packages.keys()) affectedPkgKeys.add(pkgKey);

    const newPkgMap = new Map();
    for (let i = 0; i < packagesList.length; i++) {
      const p = packagesList[i];
      const pkgKey = makePkgKey(p.ecosystem, p.package);
      const parsed = p.parsed || parseVersion(p.ecosystem, p.version);
      newPkgMap.set(pkgKey, {
        ecosystem: p.ecosystem,
        package: p.package,
        version: p.version,
        parsed,
      });
      affectedPkgKeys.add(pkgKey);
    }

    dep.packages = newPkgMap;
    dep.last_scan_day = day;
    dep.viaCache = null;

    // Record end-of-day scan snapshot in scanHistory (overwrite if same day)
    const hist = dep.scanHistory;
    if (hist.length > 0 && hist[hist.length - 1].day === day) {
      hist[hist.length - 1].packages = newPkgMap;
    } else {
      hist.push({ day, packages: newPkgMap });
    }

    // Reconcile exposures for every affected (ecosystem, package)
    for (const pkgKey of affectedPkgKeys) {
      const advs = this.advisoriesByPkg.get(pkgKey);
      if (!advs || advs.length === 0) continue;
      const newEntry = newPkgMap.get(pkgKey);
      for (let i = 0; i < advs.length; i++) {
        const adv = advs[i];
        const holdsNow = newEntry !== undefined && versionInRanges(newEntry.parsed, adv.ranges);
        const heldBefore = expMap.has(adv.advisory_id);
        if (holdsNow && !heldBefore) {
          this._openExposure(depId, adv, day);
        } else if (!holdsNow && heldBefore) {
          this._closeExposure(depId, adv.advisory_id, day);
        }
      }
    }
    return dep;
  }

  handlePostChange(caller, depId, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const dep = this._mutateChange(depId, body);
    const bodyJson = stringifyJson({ deployment: this.formatDeployment(dep) });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 200, bodyJson);

    return {
      status: 200,
      bodyJson,
      walRecord: {
        op: 'change',
        deployment_id: depId,
        day: body.day,
        criticality: body.criticality !== undefined ? BigInt(body.criticality) : null,
        windows: body.windows !== undefined ? body.windows.map((w) => BigInt(w)) : null,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 200n,
        response_json: bodyJson,
      },
    };
  }

  _mutateChange(depId, body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    const dep = this.deployments.get(depId);
    if (body.criticality !== undefined && body.criticality !== null) {
      dep.criticality = Number(body.criticality);
    }
    if (body.windows !== undefined && body.windows !== null) {
      dep.windows = body.windows.map((w) => Number(w));
      dep.windowMask = windowsToMask(dep.windows);
    }
    const ch = dep.configHistory;
    if (ch.length > 0 && ch[ch.length - 1].day === body.day) {
      ch[ch.length - 1].criticality = dep.criticality;
      ch[ch.length - 1].windows = dep.windows.slice();
    } else {
      ch.push({
        day: body.day,
        criticality: dep.criticality,
        windows: dep.windows.slice(),
      });
    }
    return dep;
  }

  handlePostPlan(caller, idemKey, reqPath, canonicalBody, body) {
    const cached = this.checkIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody);
    if (cached) return { status: cached.status, bodyJson: cached.bodyJson, walRecord: null };

    if (body.day < this.highestDay) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'stale_time', 'Request day is older than highest accepted day');
    }

    const dayKey = body.day.toString();
    if (this.plansByDay.has(dayKey)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_planned', 'A plan already exists for this day');
    }

    const upgrades = planOptimized(this, body.day, body.slots);
    this._mutatePlan(body.day, body.slots, upgrades);

    const bodyJson = stringifyJson({
      plan: {
        day: body.day,
        slots: body.slots,
        upgrades,
      },
    });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 201, bodyJson);

    return {
      status: 201,
      bodyJson,
      walRecord: {
        op: 'plan',
        day: body.day,
        slots: BigInt(body.slots),
        upgrades,
        caller_key: caller.callerKey,
        idem_key: idemKey,
        path: reqPath,
        canonical_body: canonicalBody,
        status: 201n,
        response_json: bodyJson,
      },
    };
  }

  _mutatePlan(day, slots, upgrades) {
    if (day > this.highestDay) this.highestDay = day;
    const planObj = { day, slots: Number(slots), upgrades };
    this.plansByDay.set(day.toString(), planObj);
    this.planHistory.push({ day, slots: Number(slots) });
  }

  // --- Read operations ---

  handleGetExposures(caller, query) {
    let targetDeps;
    if (query.deployment_id !== null) {
      const dep = this.deployments.get(query.deployment_id);
      if (!dep || (caller.role === 'team' && dep.team_id !== caller.teamId)) {
        throw new HttpError(404, 'not_found', `Unknown deployment '${query.deployment_id}'`);
      }
      targetDeps = [dep];
    } else {
      targetDeps = [];
      for (const dep of this.deployments.values()) {
        if (caller.role === 'team' && dep.team_id !== caller.teamId) continue;
        targetDeps.push(dep);
      }
      targetDeps.sort((a, b) => cmpStr(a.deployment_id, b.deployment_id));
    }

    const after = query.after;
    const limit = query.limit;
    const ecoFilter = query.ecosystem;
    const asOf = query.as_of;
    const isHistorical = asOf !== null && asOf < this.highestDay;
    const effectiveDay = isHistorical ? asOf : this.highestDay;

    const result = [];
    let hasMore = false;

    if (!isHistorical) {
      outerLive:
      for (let i = 0; i < targetDeps.length; i++) {
        const dep = targetDeps[i];
        if (after && cmpStr(dep.deployment_id, after.deployment_id) < 0) continue;

        const expMap = this.exposuresByDep.get(dep.deployment_id);
        if (!expMap || expMap.size === 0) continue;

        const advIds = Array.from(expMap.keys()).sort(cmpStr);
        const sameDepAsAfter = after !== null && dep.deployment_id === after.deployment_id;
        let viaMap = null;

        for (let j = 0; j < advIds.length; j++) {
          const advId = advIds[j];
          if (sameDepAsAfter && cmpStr(advId, after.advisory_id) <= 0) continue;

          const exp = expMap.get(advId);
          if (ecoFilter !== null && exp.ecosystem !== ecoFilter) continue;

          if (result.length >= limit) {
            hasMore = true;
            break outerLive;
          }
          if (viaMap === null) {
            viaMap = this.getCurrentViaMap(dep);
          }
          const adv = this.advisories.get(advId);
          const pkgEntry = dep.packages.get(exp.pkgKey);
          result.push({
            deployment_id: dep.deployment_id,
            advisory_id: advId,
            ecosystem: exp.ecosystem,
            package: exp.package,
            version: pkgEntry.version,
            via: viaMap.get(exp.pkgKey) || [],
            opened_day: exp.opened_day,
            fix_by: exp.fix_by,
            exploited: adv.exploited_day !== null && adv.exploited_day <= effectiveDay,
            overdue: effectiveDay > exp.fix_by,
          });
        }
      }
    } else {
      outerHist:
      for (let i = 0; i < targetDeps.length; i++) {
        const dep = targetDeps[i];
        if (after && cmpStr(dep.deployment_id, after.deployment_id) < 0) continue;

        const histMap = this.exposureHistoryByDep.get(dep.deployment_id);
        if (!histMap || histMap.size === 0) continue;

        const advIds = Array.from(histMap.keys()).sort(cmpStr);
        const sameDepAsAfter = after !== null && dep.deployment_id === after.deployment_id;
        let scanAt = null;
        let viaMap = null;

        for (let j = 0; j < advIds.length; j++) {
          const advId = advIds[j];
          if (sameDepAsAfter && cmpStr(advId, after.advisory_id) <= 0) continue;

          const intervals = histMap.get(advId);
          const iv = findActiveIntervalAt(intervals, asOf);
          if (!iv) continue;
          if (ecoFilter !== null && iv.ecosystem !== ecoFilter) continue;

          if (result.length >= limit) {
            hasMore = true;
            break outerHist;
          }
          if (scanAt === null) {
            scanAt = findLastByDay(dep.scanHistory, asOf);
            viaMap = this.computeViaMap(scanAt ? scanAt.packages : null);
          }
          const adv = this.advisories.get(advId);
          const pkgEntry = scanAt.packages.get(iv.pkgKey);
          result.push({
            deployment_id: dep.deployment_id,
            advisory_id: advId,
            ecosystem: iv.ecosystem,
            package: iv.package,
            version: pkgEntry.version,
            via: viaMap.get(iv.pkgKey) || [],
            opened_day: iv.opened_day,
            fix_by: iv.fix_by,
            exploited: adv.exploited_day !== null && adv.exploited_day <= asOf,
            overdue: asOf > iv.fix_by,
          });
        }
      }
    }

    return stringifyJson({ exposures: result, has_more: hasMore });
  }

  handleGetSummary(asOf = null) {
    const isHistorical = asOf !== null && asOf < this.highestDay;
    const d = isHistorical ? asOf : this.highestDay;
    let openExposures = 0;
    let overdue = 0;
    let exploitedOpen = 0;
    let risk = 0n;

    if (!isHistorical) {
      for (const [depId, expMap] of this.exposuresByDep.entries()) {
        if (expMap.size === 0) continue;
        const dep = this.deployments.get(depId);
        const crit = BigInt(dep.criticality);
        for (const exp of expMap.values()) {
          const adv = this.advisories.get(exp.advisory_id);
          openExposures++;
          const isOverdue = d > exp.fix_by;
          const isExploited = adv.exploited_day !== null && adv.exploited_day <= d;
          if (isOverdue) overdue++;
          if (isExploited) exploitedOpen++;
          let w = crit * BigInt(adv.severity);
          if (isExploited) w *= 10n;
          if (isOverdue) w *= 5n;
          risk += w;
        }
      }
    } else {
      for (const [depId, histMap] of this.exposureHistoryByDep.entries()) {
        if (histMap.size === 0) continue;
        const dep = this.deployments.get(depId);
        let crit = null;
        for (const intervals of histMap.values()) {
          const iv = findActiveIntervalAt(intervals, d);
          if (!iv) continue;
          if (crit === null) {
            const cfg = findLastByDay(dep.configHistory, d);
            crit = BigInt(cfg ? cfg.criticality : dep.criticality);
          }
          const adv = this.advisories.get(iv.advisory_id);
          openExposures++;
          const isOverdue = d > iv.fix_by;
          const isExploited = adv.exploited_day !== null && adv.exploited_day <= d;
          if (isOverdue) overdue++;
          if (isExploited) exploitedOpen++;
          let w = crit * BigInt(adv.severity);
          if (isExploited) w *= 10n;
          if (isOverdue) w *= 5n;
          risk += w;
        }
      }
    }

    return stringifyJson({
      day: d,
      open_exposures: openExposures,
      overdue,
      exploited_open: exploitedOpen,
      risk,
    });
  }

  // --- WAL replay ---

  applyWalRecord(rec) {
    switch (rec.op) {
      case 'idem_only':
        this.recordIdempotency(
          rec.caller_key,
          rec.idem_key,
          rec.path,
          rec.canonical_body,
          Number(rec.status),
          rec.response_json
        );
        break;
      case 'token':
        this._mutateToken({
          role: rec.role !== null ? rec.role : undefined,
          team_id: rec.team_id !== null ? rec.team_id : undefined,
          token: rec.token,
          day: rec.day,
        });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'release':
        this._mutateRelease({
          ecosystem: rec.ecosystem,
          package: rec.package,
          version: rec.version,
          day: rec.day,
          requires: rec.requires || [],
        });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'yank': {
        const parsed = parseVersion(rec.ecosystem, rec.version);
        this._mutateYank(rec.ecosystem, rec.package, parsed.canonKey, rec.day);
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      }
      case 'freeze':
        this._mutateFreeze({
          deployment_id: rec.deployment_id,
          from: rec.from,
          until: rec.until,
          day: rec.day,
        });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'advisory':
        this._mutateAdvisory({
          advisory_id: rec.advisory_id,
          ecosystem: rec.ecosystem,
          package: rec.package,
          ranges: rec.ranges,
          severity: Number(rec.severity),
          likelihood: Number(rec.likelihood),
          day: rec.day,
        });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'exploited':
        this._mutateAdvisoryExploited(rec.advisory_id, rec.day);
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'scan':
        this._mutateScan(rec.deployment_id, rec.day, rec.packages);
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'change':
        this._mutateChange(rec.deployment_id, {
          day: rec.day,
          criticality: rec.criticality !== null ? Number(rec.criticality) : undefined,
          windows: rec.windows !== null ? rec.windows.map((w) => Number(w)) : undefined,
        });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'plan':
        this._mutatePlan(rec.day, Number(rec.slots), rec.upgrades);
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      default:
        throw new Error(`Unknown WAL op: ${rec.op}`);
    }
  }

  // --- Snapshot & Export/Import ---

  toDataObj() {
    const teams = Array.from(this.teams.values())
      .sort((a, b) => cmpStr(a.team_id, b.team_id))
      .map((t) => ({ team_id: t.team_id, token: t.token }));

    const sortedDeps = Array.from(this.deployments.values()).sort((a, b) => cmpStr(a.deployment_id, b.deployment_id));
    const deployments = sortedDeps.map((d) => ({
      deployment_id: d.deployment_id,
      team_id: d.team_id,
      criticality: d.criticality,
      windows: d.windows.slice(),
      packages: this._formatPackagesMap(d.packages),
      last_scan_day: d.last_scan_day,
      config_history: d.configHistory.map((c) => ({
        day: c.day,
        criticality: BigInt(c.criticality),
        windows: c.windows.map((w) => BigInt(w)),
      })),
      scan_history: d.scanHistory.map((s) => ({
        day: s.day,
        packages: this._formatPackagesMap(s.packages),
      })),
    }));

    const freezes = [];
    for (const d of sortedDeps) {
      for (const f of d.freezes) {
        freezes.push({
          deployment_id: f.deployment_id,
          from: f.from,
          until: f.until,
          day: f.day,
        });
      }
    }

    const releases = [];
    const pkgKeys = Array.from(this.releasesByPkg.keys()).sort(cmpStr);
    for (const pkgKey of pkgKeys) {
      const sorted = this.getSortedReleases(pkgKey);
      for (const r of sorted) {
        releases.push({
          ecosystem: r.ecosystem,
          package: r.package,
          version: r.version,
          day: r.day,
          yanked_day: r.yanked_day,
          requires: formatRequires(r.requires),
        });
      }
    }

    const advisories = Array.from(this.advisories.values())
      .sort((a, b) => cmpStr(a.advisory_id, b.advisory_id))
      .map((a) => this.formatAdvisory(a));

    const exposureHistory = [];
    const depIds = Array.from(this.exposureHistoryByDep.keys()).sort(cmpStr);
    for (const depId of depIds) {
      const histMap = this.exposureHistoryByDep.get(depId);
      const advIds = Array.from(histMap.keys()).sort(cmpStr);
      for (const advId of advIds) {
        const intervals = histMap.get(advId);
        for (let i = 0; i < intervals.length; i++) {
          const iv = intervals[i];
          exposureHistory.push({
            deployment_id: iv.deployment_id,
            advisory_id: iv.advisory_id,
            ecosystem: iv.ecosystem,
            package: iv.package,
            opened_day: iv.opened_day,
            fix_by: iv.fix_by,
            closed_day: iv.closed_day,
          });
        }
      }
    }

    const plans = Array.from(this.plansByDay.values())
      .sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0))
      .map((p) => ({
        day: p.day,
        slots: BigInt(p.slots),
        upgrades: p.upgrades.map((u) => ({
          deployment_id: u.deployment_id,
          ecosystem: u.ecosystem,
          package: u.package,
          version: u.version,
        })),
      }));

    const idempotency = [];
    const callerKeys = Array.from(this.idempotency.keys()).sort(cmpStr);
    for (const ck of callerKeys) {
      const m = this.idempotency.get(ck);
      const keys = Array.from(m.keys()).sort(cmpStr);
      for (const k of keys) {
        const r = m.get(k);
        idempotency.push({
          caller_key: ck,
          key: k,
          path: r.path,
          canonical_body: r.canonicalBody,
          status: BigInt(r.status),
          response_json: r.responseJson,
        });
      }
    }

    return {
      highest_day: this.highestDay,
      min_as_of_day: this.minAsOfDay,
      feed_token: this.feedToken,
      scanner_token: this.scannerToken,
      ops_token: this.opsToken,
      teams,
      used_tokens: Array.from(this.usedTokens).sort(cmpStr),
      deployments,
      freezes,
      releases,
      advisories,
      exposure_history: exposureHistory,
      plans,
      idempotency,
    };
  }

  toExportJson() {
    const data = this.toDataObj();
    const checksum = computeExportChecksum(EXPORT_FORMAT_V3, data);
    return stringifyJson({
      format: EXPORT_FORMAT_V3,
      checksum,
      data,
    });
  }

  _loadCommonHeader(data) {
    this.clear();
    this.highestDay = validateDay(data.highest_day, 'highest_day');

    const uninitialized = (data.feed_token === null && data.scanner_token === null && data.ops_token === null);
    if (!uninitialized) {
      this.feedToken = validateToken(data.feed_token, 'feed_token');
      this.scannerToken = validateToken(data.scanner_token, 'scanner_token');
      this.opsToken = validateToken(data.ops_token, 'ops_token');
      if (this.feedToken === this.scannerToken || this.feedToken === this.opsToken || this.scannerToken === this.opsToken) {
        failValidation('Duplicate role tokens in state data');
      }
      this.activeTokens.set(this.feedToken, { role: 'feed', callerKey: 'role:feed' });
      this.activeTokens.set(this.scannerToken, { role: 'scanner', callerKey: 'role:scanner' });
      this.activeTokens.set(this.opsToken, { role: 'ops', callerKey: 'role:ops' });
    }

    if (!Array.isArray(data.used_tokens)) failValidation('used_tokens must be array');
    for (let i = 0; i < data.used_tokens.length; i++) {
      const tok = validateToken(data.used_tokens[i], `used_tokens[${i}]`);
      this.usedTokens.add(tok);
    }

    if (!Array.isArray(data.teams)) failValidation('teams must be array');
    if (uninitialized && data.teams.length > 0) failValidation('Cannot have teams in uninitialized state');
    const teamKeySet = new Set(['team_id', 'token']);
    for (let i = 0; i < data.teams.length; i++) {
      const t = data.teams[i];
      assertAllowedKeys(t, teamKeySet, `teams[${i}]`);
      const teamId = validateId(t.team_id, `teams[${i}].team_id`);
      const token = validateToken(t.token, `teams[${i}].token`);
      if (this.teams.has(teamId)) failValidation(`Duplicate team '${teamId}'`);
      if (this.activeTokens.has(token)) failValidation(`Duplicate active token for team '${teamId}'`);
      this.teams.set(teamId, { team_id: teamId, token });
      this.activeTokens.set(token, { role: 'team', teamId, callerKey: 'team:' + teamId });
      this.usedTokens.add(token);
    }
    if (!uninitialized) {
      this.usedTokens.add(this.feedToken);
      this.usedTokens.add(this.scannerToken);
      this.usedTokens.add(this.opsToken);
    }
  }

  _loadIdempotency(data) {
    if (!Array.isArray(data.idempotency)) failValidation('idempotency must be array');
    const idemKeySet = new Set(['caller_key', 'key', 'path', 'canonical_body', 'status', 'response_json']);
    for (let i = 0; i < data.idempotency.length; i++) {
      const r = data.idempotency[i];
      assertAllowedKeys(r, idemKeySet, `idempotency[${i}]`);
      if (typeof r.caller_key !== 'string' || typeof r.key !== 'string' ||
          typeof r.path !== 'string' || typeof r.canonical_body !== 'string' ||
          typeof r.response_json !== 'string') {
        failValidation(`Invalid string fields in idempotency[${i}]`);
      }
      const status = validateIntRange(r.status, 100, 599, `idempotency[${i}].status`);
      this.recordIdempotency(r.caller_key, r.key, r.path, r.canonical_body, status, r.response_json);
    }
  }

  _parsePackageListStrict(arr, ctx) {
    if (!Array.isArray(arr)) failValidation(`${ctx} must be array`);
    const pkgItemKeySet = new Set(['ecosystem', 'package', 'version']);
    const pkgMap = new Map();
    for (let j = 0; j < arr.length; j++) {
      const pi = arr[j];
      assertAllowedKeys(pi, pkgItemKeySet, `${ctx}[${j}]`);
      const eco = validateEcosystem(pi.ecosystem, 'ecosystem');
      const pkg = validatePackageName(pi.package, 'package');
      const { version, parsed } = validateVersion(eco, pi.version, 'version');
      const pkgKey = makePkgKey(eco, pkg);
      if (pkgMap.has(pkgKey)) failValidation(`Duplicate package '${eco} ${pkg}' in ${ctx}`);
      pkgMap.set(pkgKey, { ecosystem: eco, package: pkg, version, parsed });
    }
    return pkgMap;
  }

  // Stage 3 native data loader
  loadDataObj(data) {
    const DATA_KEYS = new Set([
      'highest_day', 'min_as_of_day', 'feed_token', 'scanner_token', 'ops_token',
      'teams', 'used_tokens', 'deployments', 'freezes', 'releases',
      'advisories', 'exposure_history', 'plans', 'idempotency',
    ]);
    assertAllowedKeys(data, DATA_KEYS, 'state data');
    for (const k of DATA_KEYS) {
      if (!hasKey(data, k)) failValidation(`Missing field '${k}' in state data`);
    }

    this._loadCommonHeader(data);
    this.minAsOfDay = validateDay(data.min_as_of_day, 'min_as_of_day');
    if (this.minAsOfDay > this.highestDay) {
      failValidation('min_as_of_day cannot exceed highest_day');
    }

    // Releases (with requires)
    if (!Array.isArray(data.releases)) failValidation('releases must be array');
    const relKeySet = new Set(['ecosystem', 'package', 'version', 'day', 'yanked_day', 'requires']);
    for (let i = 0; i < data.releases.length; i++) {
      const r = data.releases[i];
      assertAllowedKeys(r, relKeySet, `releases[${i}]`);
      const eco = validateEcosystem(r.ecosystem, `releases[${i}].ecosystem`);
      const pkg = validatePackageName(r.package, `releases[${i}].package`);
      const { version, parsed } = validateVersion(eco, r.version, `releases[${i}].version`);
      const day = validateDay(r.day, `releases[${i}].day`);
      const yankedDay = r.yanked_day === null ? null : validateDay(r.yanked_day, `releases[${i}].yanked_day`);
      const reqsValidated = validateRequires(eco, pkg, r.requires, `releases[${i}].requires`);
      const compiledReqs = compileRequires(eco, reqsValidated);
      if (compiledReqs.length > 0) this.hasAnyRequirements = true;
      const pkgKey = makePkgKey(eco, pkg);
      let pkgMap = this.releasesByPkg.get(pkgKey);
      if (!pkgMap) {
        pkgMap = new Map();
        this.releasesByPkg.set(pkgKey, pkgMap);
      }
      if (pkgMap.has(parsed.canonKey)) failValidation(`Duplicate release ${eco} ${pkg}@${version}`);
      pkgMap.set(parsed.canonKey, {
        ecosystem: eco,
        package: pkg,
        version,
        parsed,
        canonKey: parsed.canonKey,
        day,
        yanked_day: yankedDay,
        requires: compiledReqs,
      });
      this.releasesDirty.add(pkgKey);
    }

    // Deployments (with config_history and scan_history)
    if (!Array.isArray(data.deployments)) failValidation('deployments must be array');
    const depKeySet = new Set([
      'deployment_id', 'team_id', 'criticality', 'windows',
      'packages', 'last_scan_day', 'config_history', 'scan_history',
    ]);
    const cfgKeySet = new Set(['day', 'criticality', 'windows']);
    const scanHistKeySet = new Set(['day', 'packages']);

    for (let i = 0; i < data.deployments.length; i++) {
      const d = data.deployments[i];
      assertAllowedKeys(d, depKeySet, `deployments[${i}]`);
      const depId = validateId(d.deployment_id, `deployments[${i}].deployment_id`);
      const teamId = validateId(d.team_id, `deployments[${i}].team_id`);
      if (this.deployments.has(depId)) failValidation(`Duplicate deployment '${depId}'`);
      if (!this.teams.has(teamId)) failValidation(`Unknown team '${teamId}' for deployment '${depId}'`);
      const criticality = validateIntRange(d.criticality, 1, 5, `deployments[${i}].criticality`);
      const windows = validateWindows(d.windows, `deployments[${i}].windows`);
      const pkgMap = this._parsePackageListStrict(d.packages, `deployments[${i}].packages`);
      const lastScanDay = d.last_scan_day === null ? null : validateDay(d.last_scan_day, 'last_scan_day');

      if (!Array.isArray(d.config_history) || d.config_history.length === 0) {
        failValidation(`deployments[${i}].config_history must be non-empty array`);
      }
      const configHistory = [];
      let prevCfgDay = -1n;
      for (let j = 0; j < d.config_history.length; j++) {
        const ch = d.config_history[j];
        assertAllowedKeys(ch, cfgKeySet, `deployments[${i}].config_history[${j}]`);
        const day = validateDay(ch.day, 'day');
        if (day <= prevCfgDay) failValidation(`Non-increasing day in deployments[${i}].config_history`);
        prevCfgDay = day;
        const cCrit = validateIntRange(ch.criticality, 1, 5, 'criticality');
        const cWin = validateWindows(ch.windows, 'windows');
        configHistory.push({ day, criticality: cCrit, windows: cWin });
      }

      if (!Array.isArray(d.scan_history)) {
        failValidation(`deployments[${i}].scan_history must be array`);
      }
      const scanHistory = [];
      let prevScanDay = -1n;
      for (let j = 0; j < d.scan_history.length; j++) {
        const sh = d.scan_history[j];
        assertAllowedKeys(sh, scanHistKeySet, `deployments[${i}].scan_history[${j}]`);
        const day = validateDay(sh.day, 'day');
        if (day <= prevScanDay) failValidation(`Non-increasing day in deployments[${i}].scan_history`);
        prevScanDay = day;
        const sPkgMap = this._parsePackageListStrict(sh.packages, `deployments[${i}].scan_history[${j}].packages`);
        scanHistory.push({ day, packages: sPkgMap });
      }

      this.deployments.set(depId, {
        deployment_id: depId,
        team_id: teamId,
        criticality,
        windows,
        windowMask: windowsToMask(windows),
        packages: pkgMap,
        freezes: [],
        last_scan_day: lastScanDay,
        configHistory,
        scanHistory,
        viaCache: null,
      });
      this.exposuresByDep.set(depId, new Map());
      this.exposureHistoryByDep.set(depId, new Map());
    }

    // Freezes
    if (!Array.isArray(data.freezes)) failValidation('freezes must be array');
    const freezeKeySet = new Set(['deployment_id', 'from', 'until', 'day']);
    for (let i = 0; i < data.freezes.length; i++) {
      const f = data.freezes[i];
      assertAllowedKeys(f, freezeKeySet, `freezes[${i}]`);
      const depId = validateId(f.deployment_id, `freezes[${i}].deployment_id`);
      const dep = this.deployments.get(depId);
      if (!dep) failValidation(`Freeze references unknown deployment '${depId}'`);
      const day = validateDay(f.day, `freezes[${i}].day`);
      const from = validateDay(f.from, `freezes[${i}].from`);
      const until = validateDay(f.until, `freezes[${i}].until`);
      if (from < day || until < from) failValidation(`Invalid freeze range in freezes[${i}]`);
      dep.freezes.push({ deployment_id: depId, from, until, day });
    }

    // Advisories
    if (!Array.isArray(data.advisories)) failValidation('advisories must be array');
    const advKeySet = new Set(['advisory_id', 'ecosystem', 'package', 'ranges', 'severity', 'likelihood', 'published_day', 'exploited_day']);
    for (let i = 0; i < data.advisories.length; i++) {
      const a = data.advisories[i];
      assertAllowedKeys(a, advKeySet, `advisories[${i}]`);
      const advId = validateId(a.advisory_id, `advisories[${i}].advisory_id`);
      if (this.advisories.has(advId)) failValidation(`Duplicate advisory '${advId}'`);
      const eco = validateEcosystem(a.ecosystem, `advisories[${i}].ecosystem`);
      const pkg = validatePackageName(a.package, `advisories[${i}].package`);
      if (!Array.isArray(a.ranges) || a.ranges.length < 1 || a.ranges.length > 10) {
        failValidation(`Invalid ranges for advisory '${advId}'`);
      }
      const ranges = a.ranges.map((r, idx) => validateRange(eco, r, idx));
      const severity = validateIntRange(a.severity, 0, 100, 'severity');
      const likelihood = validateIntRange(a.likelihood, 0, 1000, 'likelihood');
      const publishedDay = validateDay(a.published_day, 'published_day');
      const exploitedDay = a.exploited_day === null ? null : validateDay(a.exploited_day, 'exploited_day');
      const pkgKey = makePkgKey(eco, pkg);
      const adv = {
        advisory_id: advId,
        ecosystem: eco,
        package: pkg,
        pkgKey,
        ranges,
        severity,
        likelihood,
        published_day: publishedDay,
        exploited_day: exploitedDay,
      };
      this.advisories.set(advId, adv);
      let list = this.advisoriesByPkg.get(pkgKey);
      if (!list) {
        list = [];
        this.advisoriesByPkg.set(pkgKey, list);
      }
      list.push(adv);
    }

    // Exposure history (also reconstructs live exposuresByDep)
    if (!Array.isArray(data.exposure_history)) failValidation('exposure_history must be array');
    const expHistKeySet = new Set(['deployment_id', 'advisory_id', 'ecosystem', 'package', 'opened_day', 'fix_by', 'closed_day']);
    for (let i = 0; i < data.exposure_history.length; i++) {
      const e = data.exposure_history[i];
      assertAllowedKeys(e, expHistKeySet, `exposure_history[${i}]`);
      const depId = validateId(e.deployment_id, 'deployment_id');
      const advId = validateId(e.advisory_id, 'advisory_id');
      const eco = validateEcosystem(e.ecosystem, 'ecosystem');
      const pkg = validatePackageName(e.package, 'package');
      const openedDay = validateDay(e.opened_day, 'opened_day');
      const fixBy = validateDay(e.fix_by, 'fix_by');
      const closedDay = e.closed_day === null ? null : validateDay(e.closed_day, 'closed_day');
      if (closedDay !== null && closedDay <= openedDay) {
        failValidation(`Invalid closed_day in exposure_history[${i}]`);
      }
      if (!this.deployments.has(depId)) failValidation(`Exposure references unknown deployment '${depId}'`);
      if (!this.advisories.has(advId)) failValidation(`Exposure references unknown advisory '${advId}'`);
      const pkgKey = makePkgKey(eco, pkg);
      const histMap = this.exposureHistoryByDep.get(depId);
      let list = histMap.get(advId);
      if (!list) {
        list = [];
        histMap.set(advId, list);
      }
      if (list.length > 0) {
        const prev = list[list.length - 1];
        if (prev.closed_day === null || openedDay < prev.closed_day) {
          failValidation(`Overlapping or unsorted intervals in exposure_history[${i}]`);
        }
      }
      const iv = {
        deployment_id: depId,
        advisory_id: advId,
        ecosystem: eco,
        package: pkg,
        pkgKey,
        opened_day: openedDay,
        fix_by: fixBy,
        closed_day: closedDay,
      };
      list.push(iv);
      if (closedDay === null) {
        this.exposuresByDep.get(depId).set(advId, {
          deployment_id: depId,
          advisory_id: advId,
          ecosystem: eco,
          package: pkg,
          pkgKey,
          opened_day: openedDay,
          fix_by: fixBy,
        });
      }
    }

    // Plans
    if (!Array.isArray(data.plans)) failValidation('plans must be array');
    const planKeySet = new Set(['day', 'slots', 'upgrades']);
    const upgKeySet = new Set(['deployment_id', 'ecosystem', 'package', 'version']);
    for (let i = 0; i < data.plans.length; i++) {
      const p = data.plans[i];
      assertAllowedKeys(p, planKeySet, `plans[${i}]`);
      const day = validateDay(p.day, 'day');
      const slots = validateIntRange(p.slots, 0, 1000, 'slots');
      if (!Array.isArray(p.upgrades)) failValidation('plan upgrades must be array');
      const upgrades = [];
      for (let j = 0; j < p.upgrades.length; j++) {
        const u = p.upgrades[j];
        assertAllowedKeys(u, upgKeySet, `plans[${i}].upgrades[${j}]`);
        const eco = validateEcosystem(u.ecosystem, 'ecosystem');
        const pkg = validatePackageName(u.package, 'package');
        const { version } = validateVersion(eco, u.version, 'version');
        upgrades.push({
          deployment_id: validateId(u.deployment_id, 'deployment_id'),
          ecosystem: eco,
          package: pkg,
          version,
        });
      }
      this.plansByDay.set(day.toString(), { day, slots, upgrades });
      this.planHistory.push({ day, slots });
    }
    this.planHistory.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));

    this._loadIdempotency(data);
  }

  // Import upgrade path for Stage 2 exported state
  // Releases require nothing; minAsOfDay = data.highest_day; pre-export idempotency responses kept verbatim
  loadStage2DataObj(data) {
    const DATA_KEYS = new Set([
      'highest_day', 'feed_token', 'scanner_token', 'ops_token',
      'teams', 'used_tokens', 'deployments', 'freezes', 'releases',
      'advisories', 'exposures', 'plans', 'idempotency',
    ]);
    assertAllowedKeys(data, DATA_KEYS, 'stage-2 state data');
    for (const k of DATA_KEYS) {
      if (!hasKey(data, k)) failValidation(`Missing field '${k}' in stage-2 state data`);
    }

    this._loadCommonHeader(data);
    this.minAsOfDay = this.highestDay;

    // Releases (no requires)
    if (!Array.isArray(data.releases)) failValidation('releases must be array');
    const relKeySet = new Set(['ecosystem', 'package', 'version', 'day', 'yanked_day']);
    for (let i = 0; i < data.releases.length; i++) {
      const r = data.releases[i];
      assertAllowedKeys(r, relKeySet, `releases[${i}]`);
      const eco = validateEcosystem(r.ecosystem, `releases[${i}].ecosystem`);
      const pkg = validatePackageName(r.package, `releases[${i}].package`);
      const { version, parsed } = validateVersion(eco, r.version, `releases[${i}].version`);
      const day = validateDay(r.day, `releases[${i}].day`);
      const yankedDay = r.yanked_day === null ? null : validateDay(r.yanked_day, `releases[${i}].yanked_day`);
      const pkgKey = makePkgKey(eco, pkg);
      let pkgMap = this.releasesByPkg.get(pkgKey);
      if (!pkgMap) {
        pkgMap = new Map();
        this.releasesByPkg.set(pkgKey, pkgMap);
      }
      if (pkgMap.has(parsed.canonKey)) failValidation(`Duplicate release ${eco} ${pkg}@${version}`);
      pkgMap.set(parsed.canonKey, {
        ecosystem: eco,
        package: pkg,
        version,
        parsed,
        canonKey: parsed.canonKey,
        day,
        yanked_day: yankedDay,
        requires: [],
      });
      this.releasesDirty.add(pkgKey);
    }

    // Deployments
    if (!Array.isArray(data.deployments)) failValidation('deployments must be array');
    const depKeySet = new Set(['deployment_id', 'team_id', 'criticality', 'windows', 'packages', 'last_scan_day']);
    for (let i = 0; i < data.deployments.length; i++) {
      const d = data.deployments[i];
      assertAllowedKeys(d, depKeySet, `deployments[${i}]`);
      const depId = validateId(d.deployment_id, `deployments[${i}].deployment_id`);
      const teamId = validateId(d.team_id, `deployments[${i}].team_id`);
      if (this.deployments.has(depId)) failValidation(`Duplicate deployment '${depId}'`);
      if (!this.teams.has(teamId)) failValidation(`Unknown team '${teamId}' for deployment '${depId}'`);
      const criticality = validateIntRange(d.criticality, 1, 5, `deployments[${i}].criticality`);
      const windows = validateWindows(d.windows, `deployments[${i}].windows`);
      const pkgMap = this._parsePackageListStrict(d.packages, `deployments[${i}].packages`);
      const lastScanDay = d.last_scan_day === null ? null : validateDay(d.last_scan_day, 'last_scan_day');
      this.deployments.set(depId, {
        deployment_id: depId,
        team_id: teamId,
        criticality,
        windows,
        windowMask: windowsToMask(windows),
        packages: pkgMap,
        freezes: [],
        last_scan_day: lastScanDay,
        configHistory: [{
          day: this.highestDay,
          criticality,
          windows: windows.slice(),
        }],
        scanHistory: lastScanDay !== null ? [{ day: lastScanDay, packages: pkgMap }] : [],
        viaCache: null,
      });
      this.exposuresByDep.set(depId, new Map());
      this.exposureHistoryByDep.set(depId, new Map());
    }

    // Freezes
    if (!Array.isArray(data.freezes)) failValidation('freezes must be array');
    const freezeKeySet = new Set(['deployment_id', 'from', 'until', 'day']);
    for (let i = 0; i < data.freezes.length; i++) {
      const f = data.freezes[i];
      assertAllowedKeys(f, freezeKeySet, `freezes[${i}]`);
      const depId = validateId(f.deployment_id, `freezes[${i}].deployment_id`);
      const dep = this.deployments.get(depId);
      if (!dep) failValidation(`Freeze references unknown deployment '${depId}'`);
      const day = validateDay(f.day, `freezes[${i}].day`);
      const from = validateDay(f.from, `freezes[${i}].from`);
      const until = validateDay(f.until, `freezes[${i}].until`);
      if (from < day || until < from) failValidation(`Invalid freeze range in freezes[${i}]`);
      dep.freezes.push({ deployment_id: depId, from, until, day });
    }

    // Advisories
    if (!Array.isArray(data.advisories)) failValidation('advisories must be array');
    const advKeySet = new Set(['advisory_id', 'ecosystem', 'package', 'ranges', 'severity', 'likelihood', 'published_day', 'exploited_day']);
    for (let i = 0; i < data.advisories.length; i++) {
      const a = data.advisories[i];
      assertAllowedKeys(a, advKeySet, `advisories[${i}]`);
      const advId = validateId(a.advisory_id, `advisories[${i}].advisory_id`);
      if (this.advisories.has(advId)) failValidation(`Duplicate advisory '${advId}'`);
      const eco = validateEcosystem(a.ecosystem, `advisories[${i}].ecosystem`);
      const pkg = validatePackageName(a.package, `advisories[${i}].package`);
      if (!Array.isArray(a.ranges) || a.ranges.length < 1 || a.ranges.length > 10) {
        failValidation(`Invalid ranges for advisory '${advId}'`);
      }
      const ranges = a.ranges.map((r, idx) => validateRange(eco, r, idx));
      const severity = validateIntRange(a.severity, 0, 100, 'severity');
      const likelihood = validateIntRange(a.likelihood, 0, 1000, 'likelihood');
      const publishedDay = validateDay(a.published_day, 'published_day');
      const exploitedDay = a.exploited_day === null ? null : validateDay(a.exploited_day, 'exploited_day');
      const pkgKey = makePkgKey(eco, pkg);
      const adv = {
        advisory_id: advId,
        ecosystem: eco,
        package: pkg,
        pkgKey,
        ranges,
        severity,
        likelihood,
        published_day: publishedDay,
        exploited_day: exploitedDay,
      };
      this.advisories.set(advId, adv);
      let list = this.advisoriesByPkg.get(pkgKey);
      if (!list) {
        list = [];
        this.advisoriesByPkg.set(pkgKey, list);
      }
      list.push(adv);
    }

    // Exposures
    if (!Array.isArray(data.exposures)) failValidation('exposures must be array');
    const expKeySet = new Set(['deployment_id', 'advisory_id', 'ecosystem', 'package', 'opened_day', 'fix_by']);
    for (let i = 0; i < data.exposures.length; i++) {
      const e = data.exposures[i];
      assertAllowedKeys(e, expKeySet, `exposures[${i}]`);
      const depId = validateId(e.deployment_id, 'deployment_id');
      const advId = validateId(e.advisory_id, 'advisory_id');
      const eco = validateEcosystem(e.ecosystem, 'ecosystem');
      const pkg = validatePackageName(e.package, 'package');
      const openedDay = validateDay(e.opened_day, 'opened_day');
      const fixBy = validateDay(e.fix_by, 'fix_by');
      if (!this.deployments.has(depId)) failValidation(`Exposure references unknown deployment '${depId}'`);
      if (!this.advisories.has(advId)) failValidation(`Exposure references unknown advisory '${advId}'`);
      const pkgKey = makePkgKey(eco, pkg);
      this.exposuresByDep.get(depId).set(advId, {
        deployment_id: depId,
        advisory_id: advId,
        ecosystem: eco,
        package: pkg,
        pkgKey,
        opened_day: openedDay,
        fix_by: fixBy,
      });
      this.exposureHistoryByDep.get(depId).set(advId, [{
        deployment_id: depId,
        advisory_id: advId,
        ecosystem: eco,
        package: pkg,
        pkgKey,
        opened_day: openedDay,
        fix_by: fixBy,
        closed_day: null,
      }]);
    }

    // Plans
    if (!Array.isArray(data.plans)) failValidation('plans must be array');
    const planKeySet = new Set(['day', 'slots', 'upgrades']);
    const upgKeySet = new Set(['deployment_id', 'ecosystem', 'package', 'version']);
    for (let i = 0; i < data.plans.length; i++) {
      const p = data.plans[i];
      assertAllowedKeys(p, planKeySet, `plans[${i}]`);
      const day = validateDay(p.day, 'day');
      const slots = validateIntRange(p.slots, 0, 1000, 'slots');
      if (!Array.isArray(p.upgrades)) failValidation('plan upgrades must be array');
      const upgrades = [];
      for (let j = 0; j < p.upgrades.length; j++) {
        const u = p.upgrades[j];
        assertAllowedKeys(u, upgKeySet, `plans[${i}].upgrades[${j}]`);
        const eco = validateEcosystem(u.ecosystem, 'ecosystem');
        const pkg = validatePackageName(u.package, 'package');
        const { version } = validateVersion(eco, u.version, 'version');
        upgrades.push({
          deployment_id: validateId(u.deployment_id, 'deployment_id'),
          ecosystem: eco,
          package: pkg,
          version,
        });
      }
      this.plansByDay.set(day.toString(), { day, slots, upgrades });
      this.planHistory.push({ day, slots });
    }
    this.planHistory.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));

    this._loadIdempotency(data);
  }

  // Import upgrade path for Stage 1 exported state (every package becomes ecosystem 'plain', no requires)
  loadStage1DataObj(data) {
    const DATA_KEYS = new Set([
      'highest_day', 'feed_token', 'scanner_token', 'ops_token',
      'teams', 'used_tokens', 'deployments', 'releases',
      'advisories', 'exposures', 'plans', 'idempotency',
    ]);
    assertAllowedKeys(data, DATA_KEYS, 'stage-1 state data');
    for (const k of DATA_KEYS) {
      if (!hasKey(data, k)) failValidation(`Missing field '${k}' in stage-1 state data`);
    }

    this._loadCommonHeader(data);
    this.minAsOfDay = this.highestDay;

    // Releases (all plain, not yanked, no requires)
    if (!Array.isArray(data.releases)) failValidation('releases must be array');
    const relKeySet = new Set(['package', 'version', 'day']);
    for (let i = 0; i < data.releases.length; i++) {
      const r = data.releases[i];
      assertAllowedKeys(r, relKeySet, `releases[${i}]`);
      const pkg = validatePackageName(r.package, `releases[${i}].package`);
      const { version, parsed } = validateVersion('plain', r.version, `releases[${i}].version`);
      const day = validateDay(r.day, `releases[${i}].day`);
      const pkgKey = makePkgKey('plain', pkg);
      let pkgMap = this.releasesByPkg.get(pkgKey);
      if (!pkgMap) {
        pkgMap = new Map();
        this.releasesByPkg.set(pkgKey, pkgMap);
      }
      if (pkgMap.has(parsed.canonKey)) failValidation(`Duplicate release plain ${pkg}@${version}`);
      pkgMap.set(parsed.canonKey, {
        ecosystem: 'plain',
        package: pkg,
        version,
        parsed,
        canonKey: parsed.canonKey,
        day,
        yanked_day: null,
        requires: [],
      });
      this.releasesDirty.add(pkgKey);
    }

    // Deployments
    if (!Array.isArray(data.deployments)) failValidation('deployments must be array');
    const depKeySet = new Set(['deployment_id', 'team_id', 'criticality', 'windows', 'packages', 'last_scan_day']);
    const pkgItemKeySet = new Set(['package', 'version']);
    for (let i = 0; i < data.deployments.length; i++) {
      const d = data.deployments[i];
      assertAllowedKeys(d, depKeySet, `deployments[${i}]`);
      const depId = validateId(d.deployment_id, `deployments[${i}].deployment_id`);
      const teamId = validateId(d.team_id, `deployments[${i}].team_id`);
      if (this.deployments.has(depId)) failValidation(`Duplicate deployment '${depId}'`);
      if (!this.teams.has(teamId)) failValidation(`Unknown team '${teamId}' for deployment '${depId}'`);
      const criticality = validateIntRange(d.criticality, 1, 5, `deployments[${i}].criticality`);
      const windows = validateWindows(d.windows, `deployments[${i}].windows`);
      if (!Array.isArray(d.packages)) failValidation(`deployments[${i}].packages must be array`);
      const pkgMap = new Map();
      for (let j = 0; j < d.packages.length; j++) {
        const pi = d.packages[j];
        assertAllowedKeys(pi, pkgItemKeySet, `deployments[${i}].packages[${j}]`);
        const pkg = validatePackageName(pi.package, 'package');
        const { version, parsed } = validateVersion('plain', pi.version, 'version');
        const pkgKey = makePkgKey('plain', pkg);
        if (pkgMap.has(pkgKey)) failValidation(`Duplicate package '${pkg}' on deployment '${depId}'`);
        pkgMap.set(pkgKey, { ecosystem: 'plain', package: pkg, version, parsed });
      }
      const lastScanDay = d.last_scan_day === null ? null : validateDay(d.last_scan_day, 'last_scan_day');
      this.deployments.set(depId, {
        deployment_id: depId,
        team_id: teamId,
        criticality,
        windows,
        windowMask: windowsToMask(windows),
        packages: pkgMap,
        freezes: [],
        last_scan_day: lastScanDay,
        configHistory: [{
          day: this.highestDay,
          criticality,
          windows: windows.slice(),
        }],
        scanHistory: lastScanDay !== null ? [{ day: lastScanDay, packages: pkgMap }] : [],
        viaCache: null,
      });
      this.exposuresByDep.set(depId, new Map());
      this.exposureHistoryByDep.set(depId, new Map());
    }

    // Advisories (all plain)
    if (!Array.isArray(data.advisories)) failValidation('advisories must be array');
    const advKeySet = new Set(['advisory_id', 'package', 'ranges', 'severity', 'likelihood', 'published_day', 'exploited_day']);
    for (let i = 0; i < data.advisories.length; i++) {
      const a = data.advisories[i];
      assertAllowedKeys(a, advKeySet, `advisories[${i}]`);
      const advId = validateId(a.advisory_id, `advisories[${i}].advisory_id`);
      if (this.advisories.has(advId)) failValidation(`Duplicate advisory '${advId}'`);
      const pkg = validatePackageName(a.package, `advisories[${i}].package`);
      if (!Array.isArray(a.ranges) || a.ranges.length < 1 || a.ranges.length > 10) {
        failValidation(`Invalid ranges for advisory '${advId}'`);
      }
      const ranges = a.ranges.map((r, idx) => validateRange('plain', r, idx));
      const severity = validateIntRange(a.severity, 0, 100, 'severity');
      const likelihood = validateIntRange(a.likelihood, 0, 1000, 'likelihood');
      const publishedDay = validateDay(a.published_day, 'published_day');
      const exploitedDay = a.exploited_day === null ? null : validateDay(a.exploited_day, 'exploited_day');
      const pkgKey = makePkgKey('plain', pkg);
      const adv = {
        advisory_id: advId,
        ecosystem: 'plain',
        package: pkg,
        pkgKey,
        ranges,
        severity,
        likelihood,
        published_day: publishedDay,
        exploited_day: exploitedDay,
      };
      this.advisories.set(advId, adv);
      let list = this.advisoriesByPkg.get(pkgKey);
      if (!list) {
        list = [];
        this.advisoriesByPkg.set(pkgKey, list);
      }
      list.push(adv);
    }

    // Exposures (all plain)
    if (!Array.isArray(data.exposures)) failValidation('exposures must be array');
    const expKeySet = new Set(['deployment_id', 'advisory_id', 'package', 'opened_day', 'fix_by']);
    for (let i = 0; i < data.exposures.length; i++) {
      const e = data.exposures[i];
      assertAllowedKeys(e, expKeySet, `exposures[${i}]`);
      const depId = validateId(e.deployment_id, 'deployment_id');
      const advId = validateId(e.advisory_id, 'advisory_id');
      const pkg = validatePackageName(e.package, 'package');
      const openedDay = validateDay(e.opened_day, 'opened_day');
      const fixBy = validateDay(e.fix_by, 'fix_by');
      if (!this.deployments.has(depId)) failValidation(`Exposure references unknown deployment '${depId}'`);
      if (!this.advisories.has(advId)) failValidation(`Exposure references unknown advisory '${advId}'`);
      const pkgKey = makePkgKey('plain', pkg);
      this.exposuresByDep.get(depId).set(advId, {
        deployment_id: depId,
        advisory_id: advId,
        ecosystem: 'plain',
        package: pkg,
        pkgKey,
        opened_day: openedDay,
        fix_by: fixBy,
      });
      this.exposureHistoryByDep.get(depId).set(advId, [{
        deployment_id: depId,
        advisory_id: advId,
        ecosystem: 'plain',
        package: pkg,
        pkgKey,
        opened_day: openedDay,
        fix_by: fixBy,
        closed_day: null,
      }]);
    }

    // Plans (all plain)
    if (!Array.isArray(data.plans)) failValidation('plans must be array');
    const planKeySet = new Set(['day', 'slots', 'upgrades']);
    const upgKeySet = new Set(['deployment_id', 'package', 'version']);
    for (let i = 0; i < data.plans.length; i++) {
      const p = data.plans[i];
      assertAllowedKeys(p, planKeySet, `plans[${i}]`);
      const day = validateDay(p.day, 'day');
      const slots = validateIntRange(p.slots, 0, 1000, 'slots');
      if (!Array.isArray(p.upgrades)) failValidation('plan upgrades must be array');
      const upgrades = [];
      for (let j = 0; j < p.upgrades.length; j++) {
        const u = p.upgrades[j];
        assertAllowedKeys(u, upgKeySet, `plans[${i}].upgrades[${j}]`);
        const pkg = validatePackageName(u.package, 'package');
        const { version } = validateVersion('plain', u.version, 'version');
        upgrades.push({
          deployment_id: validateId(u.deployment_id, 'deployment_id'),
          ecosystem: 'plain',
          package: pkg,
          version,
        });
      }
      this.plansByDay.set(day.toString(), { day, slots, upgrades });
      this.planHistory.push({ day, slots });
    }
    this.planHistory.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));

    this._loadIdempotency(data);
  }

  static fromExportDocument(doc) {
    const TOP_KEYS = new Set(['format', 'checksum', 'data']);
    assertAllowedKeys(doc, TOP_KEYS, 'export document');
    if (doc.format !== EXPORT_FORMAT_V3 && doc.format !== EXPORT_FORMAT_V2 && doc.format !== EXPORT_FORMAT_V1) {
      failValidation('Unrecognized export document format');
    }
    if (typeof doc.checksum !== 'string' || !/^[0-9a-f]{64}$/.test(doc.checksum)) {
      failValidation('Invalid export document checksum');
    }
    if (!isPlainObject(doc.data)) {
      failValidation('Invalid export document data');
    }
    const expected = computeExportChecksum(doc.format, doc.data);
    if (doc.checksum !== expected) {
      failValidation('Export document integrity check failed');
    }
    const nextState = new State();
    if (doc.format === EXPORT_FORMAT_V3) {
      nextState.loadDataObj(doc.data);
    } else if (doc.format === EXPORT_FORMAT_V2) {
      nextState.loadStage2DataObj(doc.data);
    } else {
      nextState.loadStage1DataObj(doc.data);
    }
    return nextState;
  }
}

module.exports = {
  State,
  errorJson,
  slaOffset,
  makePkgKey,
  EXPORT_FORMAT_V1,
  EXPORT_FORMAT_V2,
  EXPORT_FORMAT_V3,
};
