'use strict';

const crypto = require('crypto');
const { canonicalJson, stringifyJson } = require('./json');
const {
  HttpError,
  failValidation,
  isPlainObject,
  assertAllowedKeys,
  hasKey,
  parseVersionTuple,
  compareVersionTuples,
  validateId,
  validatePackageName,
  validateVersion,
  validateToken,
  validateDay,
  validateIntRange,
  validateWindows,
  validateRange,
  versionInRanges,
} = require('./validate');
const { planOptimized } = require('./planner');

const EXPORT_FORMAT = 'exposure-stage1-state-v1';

function cmpStr(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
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

function computeExportChecksum(dataObj) {
  const hash = crypto.createHash('sha256');
  hash.update(EXPORT_FORMAT + ':');
  hash.update(canonicalJson(dataObj));
  return hash.digest('hex');
}

class State {
  constructor() {
    this.clear();
  }

  clear() {
    this.highestDay = 0n;
    this.feedToken = null;
    this.scannerToken = null;
    this.opsToken = null;
    this.teams = new Map();          // team_id -> { team_id, token }
    this.activeTokens = new Map();   // token -> { role, teamId?, callerKey }
    this.usedTokens = new Set();     // all tokens ever held
    this.deployments = new Map();    // deployment_id -> Deployment
    this.releasesByPkg = new Map();  // pkg -> Map<verStr, { version, tuple, day }>
    this.releasesSorted = new Map(); // pkg -> Array<{ version, tuple, day }> (asc)
    this.releasesDirty = new Set();  // pkg names needing re-sort
    this.advisories = new Map();     // advisory_id -> Advisory
    this.advisoriesByPkg = new Map();// pkg -> Advisory[]
    this.exposuresByDep = new Map(); // deployment_id -> Map<advisory_id, Exposure>
    this.plansByDay = new Map();     // dayStr -> { day, slots, upgrades }
    this.planHistory = [];           // Array<{ day, slots }>
    this.idempotency = new Map();    // callerKey -> Map<key, { path, canonicalBody, status, responseJson }>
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

  getSortedReleases(pkgName) {
    const map = this.releasesByPkg.get(pkgName);
    if (!map || map.size === 0) return null;
    if (this.releasesDirty.has(pkgName) || !this.releasesSorted.has(pkgName)) {
      const arr = Array.from(map.values());
      arr.sort((a, b) => compareVersionTuples(a.tuple, b.tuple));
      this.releasesSorted.set(pkgName, arr);
      this.releasesDirty.delete(pkgName);
    }
    return this.releasesSorted.get(pkgName);
  }

  formatDeployment(dep) {
    const pkgs = Array.from(dep.packages.entries())
      .sort((a, b) => cmpStr(a[0], b[0]))
      .map(([pkg, info]) => ({ package: pkg, version: info.version }));
    return {
      deployment_id: dep.deployment_id,
      team_id: dep.team_id,
      criticality: dep.criticality,
      windows: dep.windows.slice(),
      packages: pkgs,
      last_scan_day: dep.last_scan_day,
    };
  }

  formatAdvisory(adv) {
    return {
      advisory_id: adv.advisory_id,
      package: adv.package,
      ranges: adv.ranges.map((r) => ({ introduced: r.introduced, fixed: r.fixed })),
      severity: adv.severity,
      likelihood: adv.likelihood,
      published_day: adv.published_day,
      exploited_day: adv.exploited_day,
    };
  }

  // --- Reset ---

  applyReset(validated) {
    this.clear();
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
        last_scan_day: null,
      });
      this.exposuresByDep.set(d.deployment_id, new Map());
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

    const pkgMap = this.releasesByPkg.get(body.package);
    if (pkgMap && pkgMap.has(body.version)) {
      return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'already_released', 'Package version already released');
    }

    this._mutateRelease(body);
    const bodyJson = stringifyJson({
      release: { package: body.package, version: body.version, day: body.day },
    });
    this.recordIdempotency(caller.callerKey, idemKey, reqPath, canonicalBody, 201, bodyJson);

    return {
      status: 201,
      bodyJson,
      walRecord: {
        op: 'release',
        package: body.package,
        version: body.version,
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

  _mutateRelease(body) {
    if (body.day > this.highestDay) this.highestDay = body.day;
    let pkgMap = this.releasesByPkg.get(body.package);
    if (!pkgMap) {
      pkgMap = new Map();
      this.releasesByPkg.set(body.package, pkgMap);
    }
    pkgMap.set(body.version, {
      version: body.version,
      tuple: parseVersionTuple(body.version),
      day: body.day,
    });
    this.releasesDirty.add(body.package);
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
    const compiledRanges = body.ranges.map((r) => ({
      introduced: r.introduced,
      fixed: r.fixed,
      introTuple: r.introduced !== null ? parseVersionTuple(r.introduced) : null,
      fixedTuple: r.fixed !== null ? parseVersionTuple(r.fixed) : null,
    }));
    const adv = {
      advisory_id: body.advisory_id,
      package: body.package,
      ranges: compiledRanges,
      severity: body.severity,
      likelihood: body.likelihood,
      published_day: body.day,
      exploited_day: null,
    };
    this.advisories.set(adv.advisory_id, adv);
    let list = this.advisoriesByPkg.get(adv.package);
    if (!list) {
      list = [];
      this.advisoriesByPkg.set(adv.package, list);
    }
    list.push(adv);

    // Open exposures for every deployment currently running adv.package in range
    const fixBy = body.day + slaOffset(adv.severity);
    for (const dep of this.deployments.values()) {
      const pkgEntry = dep.packages.get(adv.package);
      if (!pkgEntry) continue;
      if (versionInRanges(pkgEntry.tuple, adv.ranges)) {
        this.exposuresByDep.get(dep.deployment_id).set(adv.advisory_id, {
          deployment_id: dep.deployment_id,
          advisory_id: adv.advisory_id,
          package: adv.package,
          opened_day: body.day,
          fix_by: fixBy,
        });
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

    // Verify all reported (package, version) pairs have been released
    for (let i = 0; i < body.packages.length; i++) {
      const p = body.packages[i];
      const pkgMap = this.releasesByPkg.get(p.package);
      if (!pkgMap || !pkgMap.has(p.version)) {
        return this._refuseAndRecord(caller.callerKey, idemKey, reqPath, canonicalBody, 409, 'unknown_release', `Unknown release ${p.package}@${p.version}`);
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
        packages: body.packages,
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

    const affectedPkgs = new Set();
    for (const pkg of dep.packages.keys()) affectedPkgs.add(pkg);

    const newPkgMap = new Map();
    for (let i = 0; i < packagesList.length; i++) {
      const p = packagesList[i];
      newPkgMap.set(p.package, {
        version: p.version,
        tuple: parseVersionTuple(p.version),
      });
      affectedPkgs.add(p.package);
    }

    dep.packages = newPkgMap;
    dep.last_scan_day = day;

    // Reconcile exposures for every affected package:
    // - If rule 2 held before AND still holds now -> keep existing exposure (opened_day, fix_by unchanged!)
    // - If rule 2 held before AND no longer holds -> close exposure
    // - If rule 2 did NOT hold before AND holds now -> open new exposure (opened_day = day)
    for (const pkg of affectedPkgs) {
      const advs = this.advisoriesByPkg.get(pkg);
      if (!advs || advs.length === 0) continue;
      const newEntry = newPkgMap.get(pkg);
      for (let i = 0; i < advs.length; i++) {
        const adv = advs[i];
        const holdsNow = newEntry !== undefined && versionInRanges(newEntry.tuple, adv.ranges);
        const heldBefore = expMap.has(adv.advisory_id);
        if (holdsNow && !heldBefore) {
          expMap.set(adv.advisory_id, {
            deployment_id: depId,
            advisory_id: adv.advisory_id,
            package: pkg,
            opened_day: day,
            fix_by: day + slaOffset(adv.severity),
          });
        } else if (!holdsNow && heldBefore) {
          expMap.delete(adv.advisory_id);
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
    const result = [];
    let hasMore = false;

    outer:
    for (let i = 0; i < targetDeps.length; i++) {
      const dep = targetDeps[i];
      if (after && cmpStr(dep.deployment_id, after.deployment_id) < 0) continue;

      const expMap = this.exposuresByDep.get(dep.deployment_id);
      if (!expMap || expMap.size === 0) continue;

      const advIds = Array.from(expMap.keys()).sort(cmpStr);
      const sameDepAsAfter = after !== null && dep.deployment_id === after.deployment_id;

      for (let j = 0; j < advIds.length; j++) {
        const advId = advIds[j];
        if (sameDepAsAfter && cmpStr(advId, after.advisory_id) <= 0) continue;

        if (result.length >= limit) {
          hasMore = true;
          break outer;
        }
        const exp = expMap.get(advId);
        const adv = this.advisories.get(advId);
        const pkgEntry = dep.packages.get(exp.package);
        result.push({
          deployment_id: dep.deployment_id,
          advisory_id: advId,
          package: exp.package,
          version: pkgEntry.version,
          opened_day: exp.opened_day,
          fix_by: exp.fix_by,
          exploited: adv.exploited_day !== null,
          overdue: this.highestDay > exp.fix_by,
        });
      }
    }

    return stringifyJson({ exposures: result, has_more: hasMore });
  }

  handleGetSummary() {
    const d = this.highestDay;
    let openExposures = 0;
    let overdue = 0;
    let exploitedOpen = 0;
    let risk = 0n;

    for (const [depId, expMap] of this.exposuresByDep.entries()) {
      if (expMap.size === 0) continue;
      const dep = this.deployments.get(depId);
      const crit = BigInt(dep.criticality);
      for (const exp of expMap.values()) {
        const adv = this.advisories.get(exp.advisory_id);
        openExposures++;
        const isOverdue = d > exp.fix_by;
        const isExploited = adv.exploited_day !== null;
        if (isOverdue) overdue++;
        if (isExploited) exploitedOpen++;
        let w = crit * BigInt(adv.severity);
        if (adv.exploited_day !== null && adv.exploited_day <= d) w *= 10n;
        if (isOverdue) w *= 5n;
        risk += w;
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
        this._mutateRelease({ package: rec.package, version: rec.version, day: rec.day });
        this.recordIdempotency(rec.caller_key, rec.idem_key, rec.path, rec.canonical_body, Number(rec.status), rec.response_json);
        break;
      case 'advisory':
        this._mutateAdvisory({
          advisory_id: rec.advisory_id,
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

    const deployments = Array.from(this.deployments.values())
      .sort((a, b) => cmpStr(a.deployment_id, b.deployment_id))
      .map((d) => this.formatDeployment(d));

    const releases = [];
    const pkgNames = Array.from(this.releasesByPkg.keys()).sort(cmpStr);
    for (const pkg of pkgNames) {
      const sorted = this.getSortedReleases(pkg);
      for (const r of sorted) {
        releases.push({ package: pkg, version: r.version, day: r.day });
      }
    }

    const advisories = Array.from(this.advisories.values())
      .sort((a, b) => cmpStr(a.advisory_id, b.advisory_id))
      .map((a) => this.formatAdvisory(a));

    const exposures = [];
    const depIds = Array.from(this.exposuresByDep.keys()).sort(cmpStr);
    for (const depId of depIds) {
      const expMap = this.exposuresByDep.get(depId);
      const advIds = Array.from(expMap.keys()).sort(cmpStr);
      for (const advId of advIds) {
        const e = expMap.get(advId);
        exposures.push({
          deployment_id: e.deployment_id,
          advisory_id: e.advisory_id,
          package: e.package,
          opened_day: e.opened_day,
          fix_by: e.fix_by,
        });
      }
    }

    const plans = Array.from(this.plansByDay.values())
      .sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0))
      .map((p) => ({
        day: p.day,
        slots: BigInt(p.slots),
        upgrades: p.upgrades.map((u) => ({
          deployment_id: u.deployment_id,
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
      feed_token: this.feedToken,
      scanner_token: this.scannerToken,
      ops_token: this.opsToken,
      teams,
      used_tokens: Array.from(this.usedTokens).sort(cmpStr),
      deployments,
      releases,
      advisories,
      exposures,
      plans,
      idempotency,
    };
  }

  toExportJson() {
    const data = this.toDataObj();
    const checksum = computeExportChecksum(data);
    return stringifyJson({
      format: EXPORT_FORMAT,
      checksum,
      data,
    });
  }

  loadDataObj(data) {
    const DATA_KEYS = new Set([
      'highest_day', 'feed_token', 'scanner_token', 'ops_token',
      'teams', 'used_tokens', 'deployments', 'releases',
      'advisories', 'exposures', 'plans', 'idempotency',
    ]);
    assertAllowedKeys(data, DATA_KEYS, 'state data');
    for (const k of DATA_KEYS) {
      if (!hasKey(data, k)) failValidation(`Missing field '${k}' in state data`);
    }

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

    // Releases first (deployments reference released package versions)
    if (!Array.isArray(data.releases)) failValidation('releases must be array');
    const relKeySet = new Set(['package', 'version', 'day']);
    for (let i = 0; i < data.releases.length; i++) {
      const r = data.releases[i];
      assertAllowedKeys(r, relKeySet, `releases[${i}]`);
      const pkg = validatePackageName(r.package, `releases[${i}].package`);
      const ver = validateVersion(r.version, `releases[${i}].version`);
      const day = validateDay(r.day, `releases[${i}].day`);
      let pkgMap = this.releasesByPkg.get(pkg);
      if (!pkgMap) {
        pkgMap = new Map();
        this.releasesByPkg.set(pkg, pkgMap);
      }
      if (pkgMap.has(ver)) failValidation(`Duplicate release ${pkg}@${ver}`);
      pkgMap.set(ver, { version: ver, tuple: parseVersionTuple(ver), day });
      this.releasesDirty.add(pkg);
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
        const ver = validateVersion(pi.version, 'version');
        if (pkgMap.has(pkg)) failValidation(`Duplicate package '${pkg}' on deployment '${depId}'`);
        pkgMap.set(pkg, { version: ver, tuple: parseVersionTuple(ver) });
      }
      const lastScanDay = d.last_scan_day === null ? null : validateDay(d.last_scan_day, 'last_scan_day');
      this.deployments.set(depId, {
        deployment_id: depId,
        team_id: teamId,
        criticality,
        windows,
        windowMask: windowsToMask(windows),
        packages: pkgMap,
        last_scan_day: lastScanDay,
      });
      this.exposuresByDep.set(depId, new Map());
    }

    // Advisories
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
      const ranges = a.ranges.map((r, idx) => {
        const vr = validateRange(r, idx);
        return {
          introduced: vr.introduced,
          fixed: vr.fixed,
          introTuple: vr.introduced !== null ? parseVersionTuple(vr.introduced) : null,
          fixedTuple: vr.fixed !== null ? parseVersionTuple(vr.fixed) : null,
        };
      });
      const severity = validateIntRange(a.severity, 0, 100, 'severity');
      const likelihood = validateIntRange(a.likelihood, 0, 1000, 'likelihood');
      const publishedDay = validateDay(a.published_day, 'published_day');
      const exploitedDay = a.exploited_day === null ? null : validateDay(a.exploited_day, 'exploited_day');
      const adv = {
        advisory_id: advId,
        package: pkg,
        ranges,
        severity,
        likelihood,
        published_day: publishedDay,
        exploited_day: exploitedDay,
      };
      this.advisories.set(advId, adv);
      let list = this.advisoriesByPkg.get(pkg);
      if (!list) {
        list = [];
        this.advisoriesByPkg.set(pkg, list);
      }
      list.push(adv);
    }

    // Exposures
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
      this.exposuresByDep.get(depId).set(advId, {
        deployment_id: depId,
        advisory_id: advId,
        package: pkg,
        opened_day: openedDay,
        fix_by: fixBy,
      });
    }

    // Plans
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
        upgrades.push({
          deployment_id: validateId(u.deployment_id, 'deployment_id'),
          package: validatePackageName(u.package, 'package'),
          version: validateVersion(u.version, 'version'),
        });
      }
      this.plansByDay.set(day.toString(), { day, slots, upgrades });
      this.planHistory.push({ day, slots });
    }
    this.planHistory.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));

    // Idempotency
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

  static fromExportDocument(doc) {
    const TOP_KEYS = new Set(['format', 'checksum', 'data']);
    assertAllowedKeys(doc, TOP_KEYS, 'export document');
    if (doc.format !== EXPORT_FORMAT) {
      failValidation('Unrecognized export document format');
    }
    if (typeof doc.checksum !== 'string' || !/^[0-9a-f]{64}$/.test(doc.checksum)) {
      failValidation('Invalid export document checksum');
    }
    if (!isPlainObject(doc.data)) {
      failValidation('Invalid export document data');
    }
    const expected = computeExportChecksum(doc.data);
    if (doc.checksum !== expected) {
      failValidation('Export document integrity check failed');
    }
    const nextState = new State();
    nextState.loadDataObj(doc.data);
    return nextState;
  }
}

module.exports = {
  State,
  errorJson,
  slaOffset,
};
