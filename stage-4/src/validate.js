'use strict';

const {
  ECOSYSTEM_SET,
  parseVersion,
  compareVersions,
  versionInRange,
  versionInRanges,
} = require('./versions');

const PKG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function failValidation(message) {
  throw new HttpError(422, 'validation_failed', message);
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function assertAllowedKeys(obj, allowedSet, context) {
  if (!isPlainObject(obj)) {
    failValidation(`${context} must be a JSON object`);
  }
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    if (!allowedSet.has(keys[i])) {
      failValidation(`Unexpected field '${keys[i]}' in ${context}`);
    }
  }
}

function hasKey(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function validateEcosystem(v, fieldName = 'ecosystem') {
  if (typeof v !== 'string' || !ECOSYSTEM_SET.has(v)) {
    failValidation(`Invalid ecosystem for '${fieldName}'`);
  }
  return v;
}

function validateOptionalEcosystem(obj, fieldName = 'ecosystem') {
  if (!hasKey(obj, 'ecosystem')) return 'plain';
  return validateEcosystem(obj.ecosystem, fieldName);
}

function validateVersion(ecosystem, v, fieldName = 'version') {
  const parsed = parseVersion(ecosystem, v);
  if (!parsed) {
    failValidation(`Invalid ${ecosystem} version for '${fieldName}'`);
  }
  return { version: v, parsed };
}

function validatePackageName(v, fieldName = 'package') {
  if (typeof v !== 'string' || !PKG_RE.test(v)) {
    failValidation(`Invalid package name for '${fieldName}'`);
  }
  return v;
}

function validateId(v, fieldName) {
  if (typeof v !== 'string' || !ID_RE.test(v)) {
    failValidation(`Invalid id for '${fieldName}'`);
  }
  return v;
}

function validateToken(v, fieldName = 'token') {
  if (typeof v !== 'string' || v.length === 0) {
    failValidation(`Invalid token for '${fieldName}'`);
  }
  return v;
}

function validateDay(v, fieldName = 'day') {
  if (typeof v !== 'bigint' || v < 0n) {
    failValidation(`'${fieldName}' must be an integer >= 0`);
  }
  return v;
}

function validateIntRange(v, min, max, fieldName) {
  if (typeof v !== 'bigint' || v < BigInt(min) || v > BigInt(max)) {
    failValidation(`'${fieldName}' must be an integer between ${min} and ${max}`);
  }
  return Number(v);
}

function validateWindows(v, fieldName = 'windows') {
  if (!Array.isArray(v) || v.length === 0 || v.length > 7) {
    failValidation(`'${fieldName}' must be a non-empty list of 1 to 7 distinct integers from 0 to 6`);
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < v.length; i++) {
    const d = validateIntRange(v[i], 0, 6, `${fieldName}[${i}]`);
    if (seen.has(d)) {
      failValidation(`Duplicate day ${d} in '${fieldName}'`);
    }
    seen.add(d);
    out.push(d);
  }
  return out;
}

const RANGE_KEYS = new Set(['introduced', 'fixed']);

function validateRange(ecosystem, r, label) {
  const ctx = typeof label === 'number' ? `ranges[${label}]` : String(label);
  assertAllowedKeys(r, RANGE_KEYS, ctx);
  if (!hasKey(r, 'introduced') || !hasKey(r, 'fixed')) {
    failValidation(`${ctx} must contain both 'introduced' and 'fixed'`);
  }
  const intro = r.introduced;
  const fixed = r.fixed;
  let introParsed = null;
  let fixedParsed = null;
  if (intro !== null) {
    introParsed = parseVersion(ecosystem, intro);
    if (!introParsed) failValidation(`Invalid 'introduced' version in ${ctx}`);
  }
  if (fixed !== null) {
    fixedParsed = parseVersion(ecosystem, fixed);
    if (!fixedParsed) failValidation(`Invalid 'fixed' version in ${ctx}`);
  }
  if (introParsed !== null && fixedParsed !== null) {
    if (compareVersions(introParsed, fixedParsed) >= 0) {
      failValidation(`'introduced' must be older than 'fixed' in ${ctx}`);
    }
  }
  return { introduced: intro, fixed: fixed, introParsed, fixedParsed };
}

const REQUIREMENT_KEYS = new Set(['package', 'range']);

function validateRequires(ecosystem, ownPkg, rawRequires, context = 'requires') {
  if (!Array.isArray(rawRequires) || rawRequires.length > 10) {
    failValidation(`'${context}' must be a list of at most 10 requirements`);
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < rawRequires.length; i++) {
    const item = rawRequires[i];
    const itemCtx = `${context}[${i}]`;
    assertAllowedKeys(item, REQUIREMENT_KEYS, itemCtx);
    if (!hasKey(item, 'package') || !hasKey(item, 'range')) {
      failValidation(`${itemCtx} must contain both 'package' and 'range'`);
    }
    const reqPkg = validatePackageName(item.package, `${itemCtx}.package`);
    if (reqPkg === ownPkg) {
      failValidation(`${itemCtx}.package cannot name the release's own package '${ownPkg}'`);
    }
    if (seen.has(reqPkg)) {
      failValidation(`Duplicate required package '${reqPkg}' in ${context}`);
    }
    seen.add(reqPkg);
    const range = validateRange(ecosystem, item.range, `${itemCtx}.range`);
    out.push({
      package: reqPkg,
      range,
    });
  }
  return out;
}

// Endpoint body validators

const RESET_KEYS = new Set(['teams', 'deployments', 'feed_token', 'scanner_token', 'ops_token']);
const TEAM_KEYS = new Set(['team_id', 'token']);
const DEPLOYMENT_KEYS = new Set(['deployment_id', 'team_id', 'criticality', 'windows']);

function validateResetBody(body) {
  assertAllowedKeys(body, RESET_KEYS, 'reset body');
  for (const k of RESET_KEYS) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  if (!Array.isArray(body.teams)) failValidation(`'teams' must be an array`);
  if (!Array.isArray(body.deployments)) failValidation(`'deployments' must be an array`);

  const feedToken = validateToken(body.feed_token, 'feed_token');
  const scannerToken = validateToken(body.scanner_token, 'scanner_token');
  const opsToken = validateToken(body.ops_token, 'ops_token');

  const usedTokens = new Set();
  for (const [name, tok] of [['feed_token', feedToken], ['scanner_token', scannerToken], ['ops_token', opsToken]]) {
    if (usedTokens.has(tok)) failValidation(`Duplicate token for '${name}'`);
    usedTokens.add(tok);
  }

  const teamIds = new Set();
  const teams = [];
  for (let i = 0; i < body.teams.length; i++) {
    const t = body.teams[i];
    assertAllowedKeys(t, TEAM_KEYS, `teams[${i}]`);
    if (!hasKey(t, 'team_id') || !hasKey(t, 'token')) {
      failValidation(`teams[${i}] missing required field`);
    }
    const teamId = validateId(t.team_id, `teams[${i}].team_id`);
    const token = validateToken(t.token, `teams[${i}].token`);
    if (teamIds.has(teamId)) failValidation(`Duplicate team_id '${teamId}'`);
    if (usedTokens.has(token)) failValidation(`Duplicate token in teams[${i}]`);
    teamIds.add(teamId);
    usedTokens.add(token);
    teams.push({ team_id: teamId, token });
  }

  const depIds = new Set();
  const deployments = [];
  for (let i = 0; i < body.deployments.length; i++) {
    const d = body.deployments[i];
    assertAllowedKeys(d, DEPLOYMENT_KEYS, `deployments[${i}]`);
    for (const k of DEPLOYMENT_KEYS) {
      if (!hasKey(d, k)) failValidation(`deployments[${i}] missing '${k}'`);
    }
    const depId = validateId(d.deployment_id, `deployments[${i}].deployment_id`);
    const teamId = validateId(d.team_id, `deployments[${i}].team_id`);
    if (depIds.has(depId)) failValidation(`Duplicate deployment_id '${depId}'`);
    if (!teamIds.has(teamId)) failValidation(`Deployment '${depId}' references unknown team_id '${teamId}'`);
    const criticality = validateIntRange(d.criticality, 1, 5, `deployments[${i}].criticality`);
    const windows = validateWindows(d.windows, `deployments[${i}].windows`);
    depIds.add(depId);
    deployments.push({ deployment_id: depId, team_id: teamId, criticality, windows });
  }

  return {
    teams,
    deployments,
    feed_token: feedToken,
    scanner_token: scannerToken,
    ops_token: opsToken,
  };
}

const TOKEN_BODY_KEYS = new Set(['role', 'team_id', 'token', 'day']);

function validateTokenBody(body) {
  assertAllowedKeys(body, TOKEN_BODY_KEYS, 'token body');
  if (!hasKey(body, 'token') || !hasKey(body, 'day')) {
    failValidation(`Missing 'token' or 'day'`);
  }
  const hasRole = hasKey(body, 'role');
  const hasTeam = hasKey(body, 'team_id');
  if (hasRole === hasTeam) {
    failValidation(`Body must specify exactly one of 'role' or 'team_id'`);
  }
  const token = validateToken(body.token, 'token');
  const day = validateDay(body.day, 'day');
  if (hasRole) {
    if (body.role !== 'feed' && body.role !== 'scanner') {
      failValidation(`'role' must be 'feed' or 'scanner'`);
    }
    return { role: body.role, token, day };
  }
  const teamId = validateId(body.team_id, 'team_id');
  return { team_id: teamId, token, day };
}

const RELEASE_KEYS = new Set(['ecosystem', 'package', 'version', 'day', 'requires']);

function validateReleaseBody(body) {
  assertAllowedKeys(body, RELEASE_KEYS, 'release body');
  if (!hasKey(body, 'package') || !hasKey(body, 'version') || !hasKey(body, 'day')) {
    failValidation(`Missing required field in release body`);
  }
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  const pkg = validatePackageName(body.package, 'package');
  const { version, parsed } = validateVersion(ecosystem, body.version, 'version');
  const day = validateDay(body.day, 'day');
  const requires = hasKey(body, 'requires')
    ? validateRequires(ecosystem, pkg, body.requires, 'requires')
    : [];
  return { ecosystem, package: pkg, version, parsed, day, requires };
}

const YANK_KEYS = new Set(['ecosystem', 'package', 'version', 'day']);

function validateYankBody(body) {
  assertAllowedKeys(body, YANK_KEYS, 'yank body');
  if (!hasKey(body, 'package') || !hasKey(body, 'version') || !hasKey(body, 'day')) {
    failValidation(`Missing required field in yank body`);
  }
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  const pkg = validatePackageName(body.package, 'package');
  const { version, parsed } = validateVersion(ecosystem, body.version, 'version');
  const day = validateDay(body.day, 'day');
  return { ecosystem, package: pkg, version, parsed, day };
}

const FREEZE_KEYS = new Set(['deployment_id', 'from', 'until', 'day']);

function validateFreezeBody(body) {
  assertAllowedKeys(body, FREEZE_KEYS, 'freeze body');
  for (const k of FREEZE_KEYS) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  const deploymentId = validateId(body.deployment_id, 'deployment_id');
  const day = validateDay(body.day, 'day');
  const from = validateDay(body.from, 'from');
  const until = validateDay(body.until, 'until');
  if (from < day) {
    failValidation(`'from' must be at least 'day'`);
  }
  if (until < from) {
    failValidation(`'until' must be at least 'from'`);
  }
  return { deployment_id: deploymentId, from, until, day };
}

const ADVISORY_KEYS = new Set(['advisory_id', 'ecosystem', 'package', 'ranges', 'severity', 'likelihood', 'day']);

function validateAdvisoryBody(body) {
  assertAllowedKeys(body, ADVISORY_KEYS, 'advisory body');
  for (const k of ['advisory_id', 'package', 'ranges', 'severity', 'likelihood', 'day']) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  const advisoryId = validateId(body.advisory_id, 'advisory_id');
  const ecosystem = validateOptionalEcosystem(body, 'ecosystem');
  const pkg = validatePackageName(body.package, 'package');
  if (!Array.isArray(body.ranges) || body.ranges.length < 1 || body.ranges.length > 10) {
    failValidation(`'ranges' must be a list of 1 to 10 ranges`);
  }
  const ranges = [];
  for (let i = 0; i < body.ranges.length; i++) {
    const r = validateRange(ecosystem, body.ranges[i], i);
    ranges.push({ introduced: r.introduced, fixed: r.fixed });
  }
  const severity = validateIntRange(body.severity, 0, 100, 'severity');
  const likelihood = validateIntRange(body.likelihood, 0, 1000, 'likelihood');
  const day = validateDay(body.day, 'day');
  return {
    advisory_id: advisoryId,
    ecosystem,
    package: pkg,
    ranges,
    severity,
    likelihood,
    day,
  };
}

const EXPLOITED_KEYS = new Set(['day', 'since']);

function validateExploitedBody(body) {
  assertAllowedKeys(body, EXPLOITED_KEYS, 'exploited body');
  if (!hasKey(body, 'day')) failValidation(`Missing required field 'day'`);
  const day = validateDay(body.day, 'day');
  const res = { day };
  if (hasKey(body, 'since')) {
    const since = validateDay(body.since, 'since');
    if (since > day) {
      failValidation(`'since' cannot be greater than 'day'`);
    }
    res.since = since;
  }
  return res;
}

const AMENDMENT_KEYS = new Set(['day', 'ranges', 'severity']);

function validateAmendmentBody(ecosystem, body) {
  assertAllowedKeys(body, AMENDMENT_KEYS, 'amendment body');
  if (!hasKey(body, 'day')) failValidation(`Missing required field 'day'`);
  const hasRanges = hasKey(body, 'ranges');
  const hasSeverity = hasKey(body, 'severity');
  if (!hasRanges && !hasSeverity) {
    failValidation(`Amendment must specify at least one of 'ranges' or 'severity'`);
  }
  const res = { day: validateDay(body.day, 'day') };
  if (hasRanges) {
    if (!Array.isArray(body.ranges) || body.ranges.length < 1 || body.ranges.length > 10) {
      failValidation(`'ranges' must be a list of 1 to 10 ranges`);
    }
    const ranges = [];
    for (let i = 0; i < body.ranges.length; i++) {
      const r = validateRange(ecosystem, body.ranges[i], i);
      ranges.push({ introduced: r.introduced, fixed: r.fixed });
    }
    res.ranges = ranges;
  }
  if (hasSeverity) {
    res.severity = validateIntRange(body.severity, 0, 100, 'severity');
  }
  return res;
}

const WITHDRAWAL_KEYS = new Set(['day']);

function validateWithdrawalBody(body) {
  assertAllowedKeys(body, WITHDRAWAL_KEYS, 'withdrawal body');
  if (!hasKey(body, 'day')) failValidation(`Missing required field 'day'`);
  return { day: validateDay(body.day, 'day') };
}

const ACCEPTANCE_KEYS = new Set(['deployment_id', 'advisory_id', 'until', 'day']);

function validateAcceptanceBody(body) {
  assertAllowedKeys(body, ACCEPTANCE_KEYS, 'acceptance body');
  for (const k of ACCEPTANCE_KEYS) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  const deploymentId = validateId(body.deployment_id, 'deployment_id');
  const advisoryId = validateId(body.advisory_id, 'advisory_id');
  const day = validateDay(body.day, 'day');
  const until = validateDay(body.until, 'until');
  if (until < day) {
    failValidation(`'until' must be at least 'day'`);
  }
  return { deployment_id: deploymentId, advisory_id: advisoryId, until, day };
}

const SCAN_KEYS = new Set(['day', 'packages']);
const SCAN_PKG_KEYS = new Set(['ecosystem', 'package', 'version']);

function validateScanBody(body) {
  assertAllowedKeys(body, SCAN_KEYS, 'scan body');
  if (!hasKey(body, 'day') || !hasKey(body, 'packages')) {
    failValidation(`Missing 'day' or 'packages'`);
  }
  const day = validateDay(body.day, 'day');
  if (!Array.isArray(body.packages)) failValidation(`'packages' must be an array`);
  const seen = new Set();
  const packages = [];
  for (let i = 0; i < body.packages.length; i++) {
    const item = body.packages[i];
    assertAllowedKeys(item, SCAN_PKG_KEYS, `packages[${i}]`);
    if (!hasKey(item, 'package') || !hasKey(item, 'version')) {
      failValidation(`packages[${i}] missing 'package' or 'version'`);
    }
    const ecosystem = validateOptionalEcosystem(item, `packages[${i}].ecosystem`);
    const pkg = validatePackageName(item.package, `packages[${i}].package`);
    const { version, parsed } = validateVersion(ecosystem, item.version, `packages[${i}].version`);
    const pkgKey = ecosystem + '\0' + pkg;
    if (seen.has(pkgKey)) {
      failValidation(`Duplicate package '${ecosystem} ${pkg}' in scan`);
    }
    seen.add(pkgKey);
    packages.push({ ecosystem, package: pkg, version, parsed });
  }
  return { day, packages };
}

const CHANGE_KEYS = new Set(['day', 'criticality', 'windows']);

function validateChangeBody(body) {
  assertAllowedKeys(body, CHANGE_KEYS, 'change body');
  if (!hasKey(body, 'day')) failValidation(`Missing required field 'day'`);
  const hasCrit = hasKey(body, 'criticality');
  const hasWin = hasKey(body, 'windows');
  if (!hasCrit && !hasWin) {
    failValidation(`Change must specify at least one of 'criticality' or 'windows'`);
  }
  const res = { day: validateDay(body.day, 'day') };
  if (hasCrit) {
    res.criticality = validateIntRange(body.criticality, 1, 5, 'criticality');
  }
  if (hasWin) {
    res.windows = validateWindows(body.windows, 'windows');
  }
  return res;
}

const PLAN_KEYS = new Set(['day', 'slots']);

function validatePlanBody(body) {
  assertAllowedKeys(body, PLAN_KEYS, 'plan body');
  if (!hasKey(body, 'day') || !hasKey(body, 'slots')) {
    failValidation(`Missing 'day' or 'slots'`);
  }
  return {
    day: validateDay(body.day, 'day'),
    slots: validateIntRange(body.slots, 0, 1000, 'slots'),
  };
}

function validateIdempotencyKeyHeader(req) {
  let count = 0;
  let value = null;
  const raw = req.rawHeaders || [];
  for (let i = 0; i < raw.length; i += 2) {
    if (raw[i].toLowerCase() === 'idempotency-key') {
      count++;
      value = raw[i + 1];
    }
  }
  if (count !== 1) {
    failValidation('Missing or duplicate Idempotency-Key header');
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > 200) {
    failValidation('Idempotency-Key must be 1 to 200 characters');
  }
  return trimmed;
}

function validateAsOfParam(searchParams, minAsOfDay, highestDay) {
  const asOfVals = searchParams.getAll('as_of');
  if (asOfVals.length === 0) return null;
  if (asOfVals.length > 1) failValidation(`Duplicate 'as_of' query parameter`);
  const rawAsOf = asOfVals[0];
  if (!/^(?:0|[1-9][0-9]*)$/.test(rawAsOf)) {
    failValidation(`'as_of' must be a non-negative integer`);
  }
  const asOf = BigInt(rawAsOf);
  if (asOf < minAsOfDay || asOf > highestDay) {
    failValidation(`'as_of' must be between ${minAsOfDay} and ${highestDay}`);
  }
  return asOf;
}

function validateKnownParam(searchParams, asOf, minKnownDay, highestDay) {
  const knownVals = searchParams.getAll('known');
  if (knownVals.length === 0) return null;
  if (knownVals.length > 1) failValidation(`Duplicate 'known' query parameter`);
  if (asOf === null) {
    failValidation(`'known' requires 'as_of'`);
  }
  const rawKnown = knownVals[0];
  if (!/^(?:0|[1-9][0-9]*)$/.test(rawKnown)) {
    failValidation(`'known' must be a non-negative integer`);
  }
  const known = BigInt(rawKnown);
  const minAllowed = asOf > minKnownDay ? asOf : minKnownDay;
  if (known < minAllowed || known > highestDay) {
    failValidation(`'known' must be between ${minAllowed} and ${highestDay}`);
  }
  return known;
}

function validateAsOfKnownParams(searchParams, minAsOfDay, minKnownDay, highestDay) {
  const asOf = validateAsOfParam(searchParams, minAsOfDay, highestDay);
  const known = validateKnownParam(searchParams, asOf, minKnownDay, highestDay);
  return { as_of: asOf, known };
}

function validateExposuresQuery(searchParams, minAsOfDay, minKnownDay, highestDay) {
  const limitVals = searchParams.getAll('limit');
  const afterVals = searchParams.getAll('after');
  const depVals = searchParams.getAll('deployment_id');
  const ecoVals = searchParams.getAll('ecosystem');

  // Check limit first
  if (limitVals.length > 1) failValidation(`Duplicate 'limit' query parameter`);
  let limit = 100;
  if (limitVals.length === 1) {
    const rawLimit = limitVals[0];
    if (!/^[1-9][0-9]{0,2}$/.test(rawLimit)) {
      failValidation(`'limit' must be an integer from 1 to 500`);
    }
    limit = Number(rawLimit);
    if (limit < 1 || limit > 500) {
      failValidation(`'limit' must be an integer from 1 to 500`);
    }
  }

  // Check after second
  if (afterVals.length > 1) failValidation(`Duplicate 'after' query parameter`);
  let after = null;
  if (afterVals.length === 1) {
    const rawAfter = afterVals[0];
    const parts = rawAfter.split('/');
    if (parts.length !== 2 || !ID_RE.test(parts[0]) || !ID_RE.test(parts[1])) {
      failValidation(`'after' must be '<deployment_id>/<advisory_id>'`);
    }
    after = { deployment_id: parts[0], advisory_id: parts[1] };
  }

  // Check ecosystem
  if (ecoVals.length > 1) failValidation(`Duplicate 'ecosystem' query parameter`);
  let ecosystem = null;
  if (ecoVals.length === 1) {
    ecosystem = validateEcosystem(ecoVals[0], 'ecosystem');
  }

  // Check as_of after limit and after
  const asOf = validateAsOfParam(searchParams, minAsOfDay, highestDay);

  // Check known after as_of
  const known = validateKnownParam(searchParams, asOf, minKnownDay, highestDay);

  if (depVals.length > 1) failValidation(`Duplicate 'deployment_id' query parameter`);
  let deploymentId = null;
  if (depVals.length === 1) {
    deploymentId = depVals[0];
  }

  return { limit, after, deployment_id: deploymentId, ecosystem, as_of: asOf, known };
}

module.exports = {
  PKG_RE,
  ID_RE,
  HttpError,
  failValidation,
  isPlainObject,
  assertAllowedKeys,
  hasKey,
  validateEcosystem,
  validateOptionalEcosystem,
  validateVersion,
  validatePackageName,
  validateId,
  validateToken,
  validateDay,
  validateIntRange,
  validateWindows,
  validateRange,
  validateRequires,
  versionInRange,
  versionInRanges,
  validateResetBody,
  validateTokenBody,
  validateReleaseBody,
  validateYankBody,
  validateFreezeBody,
  validateAdvisoryBody,
  validateAmendmentBody,
  validateWithdrawalBody,
  validateExploitedBody,
  validateAcceptanceBody,
  validateScanBody,
  validateChangeBody,
  validatePlanBody,
  validateIdempotencyKeyHeader,
  validateAsOfParam,
  validateKnownParam,
  validateAsOfKnownParams,
  validateExposuresQuery,
};
