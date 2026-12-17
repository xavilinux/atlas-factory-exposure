'use strict';

const PKG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ID_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const VER_RE = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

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

function parseVersionTuple(v) {
  if (typeof v !== 'string' || !VER_RE.test(v)) return null;
  const parts = v.split('.');
  return [Number(parts[0]), Number(parts[1]), Number(parts[2])];
}

function compareVersionTuples(a, b) {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  if (a[2] !== b[2]) return a[2] < b[2] ? -1 : 1;
  return 0;
}

function compareVersionStrings(a, b) {
  return compareVersionTuples(parseVersionTuple(a), parseVersionTuple(b));
}

function validateVersion(v, fieldName) {
  const tuple = parseVersionTuple(v);
  if (!tuple) {
    failValidation(`Invalid version for '${fieldName}'`);
  }
  return v;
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

function validateRange(r, idx) {
  assertAllowedKeys(r, RANGE_KEYS, `ranges[${idx}]`);
  if (!hasKey(r, 'introduced') || !hasKey(r, 'fixed')) {
    failValidation(`ranges[${idx}] must contain both 'introduced' and 'fixed'`);
  }
  const intro = r.introduced;
  const fixed = r.fixed;
  let introT = null;
  let fixedT = null;
  if (intro !== null) {
    introT = parseVersionTuple(intro);
    if (!introT) failValidation(`Invalid 'introduced' version in ranges[${idx}]`);
  }
  if (fixed !== null) {
    fixedT = parseVersionTuple(fixed);
    if (!fixedT) failValidation(`Invalid 'fixed' version in ranges[${idx}]`);
  }
  if (introT !== null && fixedT !== null) {
    if (compareVersionTuples(introT, fixedT) >= 0) {
      failValidation(`'introduced' must be older than 'fixed' in ranges[${idx}]`);
    }
  }
  return { introduced: intro, fixed: fixed };
}

function versionInRange(verTuple, range) {
  if (range.introTuple !== null && compareVersionTuples(verTuple, range.introTuple) < 0) {
    return false;
  }
  if (range.fixedTuple !== null && compareVersionTuples(verTuple, range.fixedTuple) >= 0) {
    return false;
  }
  return true;
}

function versionInRanges(verTuple, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    if (versionInRange(verTuple, ranges[i])) return true;
  }
  return false;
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

const RELEASE_KEYS = new Set(['package', 'version', 'day']);

function validateReleaseBody(body) {
  assertAllowedKeys(body, RELEASE_KEYS, 'release body');
  for (const k of RELEASE_KEYS) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  return {
    package: validatePackageName(body.package, 'package'),
    version: validateVersion(body.version, 'version'),
    day: validateDay(body.day, 'day'),
  };
}

const ADVISORY_KEYS = new Set(['advisory_id', 'package', 'ranges', 'severity', 'likelihood', 'day']);

function validateAdvisoryBody(body) {
  assertAllowedKeys(body, ADVISORY_KEYS, 'advisory body');
  for (const k of ADVISORY_KEYS) {
    if (!hasKey(body, k)) failValidation(`Missing required field '${k}'`);
  }
  const advisoryId = validateId(body.advisory_id, 'advisory_id');
  const pkg = validatePackageName(body.package, 'package');
  if (!Array.isArray(body.ranges) || body.ranges.length < 1 || body.ranges.length > 10) {
    failValidation(`'ranges' must be a list of 1 to 10 ranges`);
  }
  const ranges = [];
  for (let i = 0; i < body.ranges.length; i++) {
    ranges.push(validateRange(body.ranges[i], i));
  }
  const severity = validateIntRange(body.severity, 0, 100, 'severity');
  const likelihood = validateIntRange(body.likelihood, 0, 1000, 'likelihood');
  const day = validateDay(body.day, 'day');
  return {
    advisory_id: advisoryId,
    package: pkg,
    ranges,
    severity,
    likelihood,
    day,
  };
}

const EXPLOITED_KEYS = new Set(['day']);

function validateExploitedBody(body) {
  assertAllowedKeys(body, EXPLOITED_KEYS, 'exploited body');
  if (!hasKey(body, 'day')) failValidation(`Missing required field 'day'`);
  return { day: validateDay(body.day, 'day') };
}

const SCAN_KEYS = new Set(['day', 'packages']);
const SCAN_PKG_KEYS = new Set(['package', 'version']);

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
    const pkg = validatePackageName(item.package, `packages[${i}].package`);
    const ver = validateVersion(item.version, `packages[${i}].version`);
    if (seen.has(pkg)) {
      failValidation(`Duplicate package '${pkg}' in scan`);
    }
    seen.add(pkg);
    packages.push({ package: pkg, version: ver });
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
  // RFC 7230 OWS trim is already consistent with Node's req.headers, check trimmed length
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > 200) {
    failValidation('Idempotency-Key must be 1 to 200 characters');
  }
  return trimmed;
}

function validateExposuresQuery(searchParams) {
  // Check for duplicate known query params
  const limitVals = searchParams.getAll('limit');
  const afterVals = searchParams.getAll('after');
  const depVals = searchParams.getAll('deployment_id');

  if (limitVals.length > 1) failValidation(`Duplicate 'limit' query parameter`);
  if (afterVals.length > 1) failValidation(`Duplicate 'after' query parameter`);
  if (depVals.length > 1) failValidation(`Duplicate 'deployment_id' query parameter`);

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

  let after = null;
  if (afterVals.length === 1) {
    const rawAfter = afterVals[0];
    const parts = rawAfter.split('/');
    if (parts.length !== 2 || !ID_RE.test(parts[0]) || !ID_RE.test(parts[1])) {
      failValidation(`'after' must be '<deployment_id>/<advisory_id>'`);
    }
    after = { deployment_id: parts[0], advisory_id: parts[1] };
  }

  let deploymentId = null;
  if (depVals.length === 1) {
    deploymentId = depVals[0];
  }

  return { limit, after, deployment_id: deploymentId };
}

module.exports = {
  PKG_RE,
  ID_RE,
  VER_RE,
  HttpError,
  failValidation,
  isPlainObject,
  assertAllowedKeys,
  hasKey,
  parseVersionTuple,
  compareVersionTuples,
  compareVersionStrings,
  validateVersion,
  validatePackageName,
  validateId,
  validateToken,
  validateDay,
  validateIntRange,
  validateWindows,
  validateRange,
  versionInRange,
  versionInRanges,
  validateResetBody,
  validateTokenBody,
  validateReleaseBody,
  validateAdvisoryBody,
  validateExploitedBody,
  validateScanBody,
  validateChangeBody,
  validatePlanBody,
  validateIdempotencyKeyHeader,
  validateExposuresQuery,
};
