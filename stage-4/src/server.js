'use strict';

const http = require('http');
const path = require('path');
const { parseStrictJson, canonicalJson, stringifyJson, JsonParseError } = require('./json');
const {
  HttpError,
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
  validateAsOfKnownParams,
  validateExposuresQuery,
} = require('./validate');
const { State, errorJson } = require('./state');
const { Storage } = require('./storage');
const { DASHBOARD_HTML } = require('./dashboard');

const MAX_BODY_BYTES = 128 * 1024 * 1024; // 128 MiB
const DASHBOARD_BUF = Buffer.from(DASHBOARD_HTML, 'utf8');

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new HttpError(422, 'validation_failed', 'Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      resolve(chunks.length === 0 ? '' : Buffer.concat(chunks, total).toString('utf8'));
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, status, bodyJson) {
  const buf = Buffer.from(bodyJson, 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': buf.length,
  });
  res.end(buf);
}

function sendNoContent(res) {
  res.writeHead(204, { 'Content-Length': 0 });
  res.end();
}

function sendDashboard(res) {
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': DASHBOARD_BUF.length,
    'Cache-Control': 'no-store',
  });
  res.end(DASHBOARD_BUF);
}

function parseJsonBody(rawBody) {
  if (!rawBody || rawBody.length === 0) {
    throw new HttpError(422, 'validation_failed', 'Empty request body');
  }
  try {
    return parseStrictJson(rawBody);
  } catch (err) {
    if (err instanceof JsonParseError) {
      throw new HttpError(422, 'validation_failed', `Malformed JSON: ${err.message}`);
    }
    throw new HttpError(422, 'validation_failed', 'Malformed JSON body');
  }
}

function decodeSegment(seg) {
  try {
    return decodeURIComponent(seg);
  } catch (_) {
    return null;
  }
}

function createApp(dataDir) {
  let state = new State();
  const storage = new Storage(dataDir);

  storage.open(
    (snap) => state.loadDataObj(snap),
    (rec) => state.applyWalRecord(rec),
    () => state.toDataObj()
  );

  // Exclusive barrier for POST /_test/reset and POST /_test/import
  let barrierPromise = null;
  let barrierQueue = Promise.resolve();

  async function waitIfBarrier() {
    while (barrierPromise !== null) {
      await barrierPromise;
    }
  }

  function runExclusive(fn) {
    const next = barrierQueue.then(async () => {
      let release;
      barrierPromise = new Promise((resolve) => { release = resolve; });
      try {
        return await fn();
      } finally {
        barrierPromise = null;
        release();
      }
    });
    barrierQueue = next.catch(() => {});
    return next;
  }

  async function handleRequest(req, res) {
    const method = req.method;
    let urlObj;
    try {
      urlObj = new URL(req.url, 'http://localhost');
    } catch (_) {
      sendJson(res, 404, errorJson('not_found', 'Invalid request URL'));
      return;
    }

    const pathname = urlObj.pathname;

    // Fast path for GET /health
    if (method === 'GET' && pathname === '/health') {
      sendJson(res, 200, '{"status":"ok"}');
      return;
    }

    // Operations dashboard (no auth required)
    if (pathname === '/dashboard') {
      if (method === 'GET') {
        sendDashboard(res);
      } else {
        sendJson(res, 405, errorJson('method_not_allowed', 'Method not allowed'));
      }
      return;
    }

    // Read body upfront for POST/PUT/PATCH so keep-alive stays clean and steps 1-7 execute atomically
    let rawBody = '';
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      try {
        rawBody = await readBody(req);
      } catch (err) {
        if (err instanceof HttpError) {
          sendJson(res, err.status, errorJson(err.code, err.message));
          return;
        }
        sendJson(res, 422, errorJson('validation_failed', 'Failed to read request body'));
        return;
      }
    }

    // Handle /_test/reset and /_test/import exclusively
    if (method === 'POST' && pathname === '/_test/reset') {
      try {
        const parsed = parseJsonBody(rawBody);
        const validated = validateResetBody(parsed);
        await runExclusive(async () => {
          const nextState = new State();
          nextState.applyReset(validated);
          await storage.replaceSnapshot(nextState.toDataObj());
          state = nextState;
        });
        sendNoContent(res);
      } catch (err) {
        if (err instanceof HttpError) {
          sendJson(res, err.status, errorJson(err.code, err.message));
        } else {
          sendJson(res, 500, errorJson('internal_error', 'Internal server error'));
        }
      }
      return;
    }

    if (method === 'POST' && pathname === '/_test/import') {
      try {
        const parsed = parseJsonBody(rawBody);
        const nextState = State.fromExportDocument(parsed);
        await runExclusive(async () => {
          await storage.replaceSnapshot(nextState.toDataObj());
          state = nextState;
        });
        sendNoContent(res);
      } catch (err) {
        if (err instanceof HttpError) {
          sendJson(res, err.status, errorJson(err.code, err.message));
        } else {
          sendJson(res, 500, errorJson('internal_error', 'Internal server error'));
        }
      }
      return;
    }

    if (method === 'GET' && pathname === '/_test/export') {
      try {
        await waitIfBarrier();
        const lsn = storage.currentLsn();
        const exportJson = state.toExportJson();
        await storage.waitForDurable(lsn);
        sendJson(res, 200, exportJson);
      } catch (err) {
        sendJson(res, 500, errorJson('internal_error', 'Failed to export state'));
      }
      return;
    }

    // Route matching
    const route = matchRoute(method, pathname);
    if (!route) {
      sendJson(res, 404, errorJson('not_found', 'Endpoint not found'));
      return;
    }
    if (route.methodNotAllowed) {
      sendJson(res, 405, errorJson('method_not_allowed', 'Method not allowed'));
      return;
    }

    await waitIfBarrier();

    try {
      // Step 1: Authenticate token
      const caller = state.authenticate(req.headers['authorization']);

      // Step 2: Authorize role for route
      if (!route.roles.includes(caller.role)) {
        throw new HttpError(403, 'forbidden', `Caller role '${caller.role}' is not allowed on this endpoint`);
      }

      // Execute route (Steps 3-7 synchronously!)
      let status = 200;
      let bodyJson = null;
      let walRecord = null;
      let readLsn = null;

      switch (route.name) {
        case 'POST_TOKENS': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateTokenBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostTokens(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_RELEASES': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateReleaseBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostReleases(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_YANKS': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateYankBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostYanks(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_FREEZES': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateFreezeBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostFreezes(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_ADVISORIES': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateAdvisoryBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostAdvisories(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_ADVISORY_EXPLOITED': {
          const advId = route.params.advisory_id;
          if (advId === null || !state.advisories.has(advId)) {
            throw new HttpError(404, 'not_found', 'Advisory not found');
          }
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateExploitedBody(parsed);
          const canon = canonicalJson(parsed);
          const idemPath = `/advisories/${advId}/exploited`;
          const out = state.handlePostAdvisoryExploited(caller, advId, idemKey, idemPath, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_ADVISORY_AMENDMENTS': {
          const advId = route.params.advisory_id;
          const adv = advId !== null ? state.advisories.get(advId) : undefined;
          if (!adv) {
            throw new HttpError(404, 'not_found', 'Advisory not found');
          }
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateAmendmentBody(adv.ecosystem, parsed);
          const canon = canonicalJson(parsed);
          const idemPath = `/advisories/${advId}/amendments`;
          const out = state.handlePostAdvisoryAmendment(caller, advId, idemKey, idemPath, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_ADVISORY_WITHDRAWAL': {
          const advId = route.params.advisory_id;
          if (advId === null || !state.advisories.has(advId)) {
            throw new HttpError(404, 'not_found', 'Advisory not found');
          }
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateWithdrawalBody(parsed);
          const canon = canonicalJson(parsed);
          const idemPath = `/advisories/${advId}/withdrawal`;
          const out = state.handlePostAdvisoryWithdrawal(caller, advId, idemKey, idemPath, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'POST_ACCEPTANCES': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateAcceptanceBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostAcceptance(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'GET_ADVISORY': {
          const advId = route.params.advisory_id;
          const adv = advId !== null ? state.advisories.get(advId) : undefined;
          if (!adv) {
            throw new HttpError(404, 'not_found', 'Advisory not found');
          }
          readLsn = storage.currentLsn();
          bodyJson = stringifyJson({ advisory: state.formatAdvisory(adv) });
          break;
        }

        case 'POST_SCAN': {
          const depId = route.params.deployment_id;
          if (depId === null || !state.deployments.has(depId)) {
            throw new HttpError(404, 'not_found', 'Deployment not found');
          }
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateScanBody(parsed);
          const canon = canonicalJson(parsed);
          const idemPath = `/deployments/${depId}/scans`;
          const out = state.handlePostScan(caller, depId, idemKey, idemPath, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'GET_DEPLOYMENT': {
          const depId = route.params.deployment_id;
          const dep = depId !== null ? state.deployments.get(depId) : undefined;
          if (!dep || (caller.role === 'team' && dep.team_id !== caller.teamId)) {
            throw new HttpError(404, 'not_found', 'Deployment not found');
          }
          const asOf = validateAsOfParam(urlObj.searchParams, state.minAsOfDay, state.highestDay);
          readLsn = storage.currentLsn();
          bodyJson = stringifyJson({ deployment: state.formatDeploymentAt(dep, asOf) });
          break;
        }

        case 'POST_CHANGE': {
          const depId = route.params.deployment_id;
          if (depId === null || !state.deployments.has(depId)) {
            throw new HttpError(404, 'not_found', 'Deployment not found');
          }
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validateChangeBody(parsed);
          const canon = canonicalJson(parsed);
          const idemPath = `/deployments/${depId}/changes`;
          const out = state.handlePostChange(caller, depId, idemKey, idemPath, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'GET_EXPOSURES': {
          const query = validateExposuresQuery(urlObj.searchParams, state.minAsOfDay, state.minKnownDay, state.highestDay);
          readLsn = storage.currentLsn();
          bodyJson = state.handleGetExposures(caller, query);
          break;
        }

        case 'POST_PLANS': {
          const idemKey = validateIdempotencyKeyHeader(req);
          const parsed = parseJsonBody(rawBody);
          const validated = validatePlanBody(parsed);
          const canon = canonicalJson(parsed);
          const out = state.handlePostPlan(caller, idemKey, pathname, canon, validated);
          status = out.status;
          bodyJson = out.bodyJson;
          walRecord = out.walRecord;
          break;
        }

        case 'GET_SUMMARY': {
          const { as_of, known } = validateAsOfKnownParams(urlObj.searchParams, state.minAsOfDay, state.minKnownDay, state.highestDay);
          readLsn = storage.currentLsn();
          bodyJson = state.handleGetSummary(as_of, known);
          break;
        }

        default:
          throw new HttpError(404, 'not_found', 'Endpoint not found');
      }

      // Ensure durability BEFORE sending ANY response that depends on uncommitted state
      if (walRecord !== null) {
        await storage.appendRecord(walRecord);
      } else {
        const needed = readLsn !== null ? readLsn : storage.currentLsn();
        await storage.waitForDurable(needed);
      }

      sendJson(res, status, bodyJson);
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, errorJson(err.code, err.message));
      } else {
        sendJson(res, 500, errorJson('internal_error', 'Internal server error'));
      }
    }
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, errorJson('internal_error', 'Unhandled error'));
      }
    });
  });

  server.keepAliveTimeout = 60000;
  server.headersTimeout = 65000;
  server.setTimeout(0);

  return {
    server,
    storage,
    getState: () => state,
    close: () => new Promise((resolve) => {
      server.close(() => {
        storage.close();
        resolve();
      });
    }),
  };
}

function matchRoute(method, pathname) {
  if (pathname === '/tokens') {
    if (method === 'POST') return { name: 'POST_TOKENS', roles: ['ops'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/releases') {
    if (method === 'POST') return { name: 'POST_RELEASES', roles: ['feed'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/yanks') {
    if (method === 'POST') return { name: 'POST_YANKS', roles: ['feed'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/freezes') {
    if (method === 'POST') return { name: 'POST_FREEZES', roles: ['team', 'ops'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/acceptances') {
    if (method === 'POST') return { name: 'POST_ACCEPTANCES', roles: ['team', 'ops'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/advisories') {
    if (method === 'POST') return { name: 'POST_ADVISORIES', roles: ['feed'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/exposures') {
    if (method === 'GET') return { name: 'GET_EXPOSURES', roles: ['ops', 'team'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/plans') {
    if (method === 'POST') return { name: 'POST_PLANS', roles: ['ops'], params: {} };
    return { methodNotAllowed: true };
  }
  if (pathname === '/summary') {
    if (method === 'GET') return { name: 'GET_SUMMARY', roles: ['ops'], params: {} };
    return { methodNotAllowed: true };
  }

  // Dynamic paths
  const parts = pathname.split('/');
  if (parts.length === 3 && parts[0] === '' && parts[1] === 'advisories' && parts[2].length > 0) {
    if (method === 'GET') {
      return { name: 'GET_ADVISORY', roles: ['ops'], params: { advisory_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'advisories' && parts[2].length > 0 && parts[3] === 'exploited') {
    if (method === 'POST') {
      return { name: 'POST_ADVISORY_EXPLOITED', roles: ['feed'], params: { advisory_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'advisories' && parts[2].length > 0 && parts[3] === 'amendments') {
    if (method === 'POST') {
      return { name: 'POST_ADVISORY_AMENDMENTS', roles: ['feed'], params: { advisory_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'advisories' && parts[2].length > 0 && parts[3] === 'withdrawal') {
    if (method === 'POST') {
      return { name: 'POST_ADVISORY_WITHDRAWAL', roles: ['feed'], params: { advisory_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 3 && parts[0] === '' && parts[1] === 'deployments' && parts[2].length > 0) {
    if (method === 'GET') {
      return { name: 'GET_DEPLOYMENT', roles: ['ops', 'team'], params: { deployment_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'deployments' && parts[2].length > 0 && parts[3] === 'scans') {
    if (method === 'POST') {
      return { name: 'POST_SCAN', roles: ['scanner'], params: { deployment_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }
  if (parts.length === 4 && parts[0] === '' && parts[1] === 'deployments' && parts[2].length > 0 && parts[3] === 'changes') {
    if (method === 'POST') {
      return { name: 'POST_CHANGE', roles: ['ops'], params: { deployment_id: decodeSegment(parts[2]) } };
    }
    return { methodNotAllowed: true };
  }

  return null;
}

if (require.main === module) {
  const port = parseInt(process.env.PORT || '8080', 10);
  const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
  const app = createApp(dataDir);
  app.server.listen(port, '0.0.0.0', () => {
    process.stdout.write(`Exposure Stage 4 listening on 0.0.0.0:${port} (data: ${dataDir})\n`);
  });

  function shutdown() {
    app.close().then(() => process.exit(0));
  }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { createApp };
