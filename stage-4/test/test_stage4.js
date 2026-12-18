'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { parseStrictJson, stringifyJson } = require('../src/json');
const { createApp } = require('../src/server');
const { createApp: createStage3App } = require('../../stage-3/src/server');
const { isDeploymentEcoValid, countSlotsOfPlan } = require('../src/planner');

function toPlain(v) {
  if (v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(toPlain);
  const o = {};
  for (const [k, val] of Object.entries(v)) o[k] = toPlain(val);
  return o;
}

function req(port, method, reqPath, { token = null, idem = null, body = undefined, rawBody = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const headers = {};
    if (token !== null) headers['Authorization'] = `Bearer ${token}`;
    if (idem !== null) headers['Idempotency-Key'] = idem;
    let payload = null;
    if (rawBody !== undefined) {
      payload = Buffer.from(rawBody, 'utf8');
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    } else if (body !== undefined) {
      payload = Buffer.from(stringifyJson(body), 'utf8');
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const r = http.request({ hostname: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text.length > 0) {
          try { json = toPlain(parseStrictJson(text)); } catch (_) { json = null; }
        }
        resolve({ status: res.statusCode, text, json });
      });
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}

function assertErr(res, status, code) {
  assert.strictEqual(res.status, status, `Expected HTTP ${status}, got ${res.status}: ${res.text}`);
  assert(res.json && res.json.error, `Expected error JSON, got: ${res.text}`);
  assert.strictEqual(res.json.error.code, code, `Expected error code '${code}', got '${res.json.error.code}': ${res.text}`);
}

let idemCounter = 0;
function k(prefix = 's4') {
  return `${prefix}-${++idemCounter}`;
}

async function waitForHealth(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await req(port, 'GET', '/health');
      if (res.status === 200) return;
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Server on port ${port} did not become healthy`);
}

function verifyPlanRules(state, planDay, slots, upgrades) {
  const planDow = Number(planDay % 7n);
  const byDep = new Map();
  for (const u of upgrades) {
    const dep = state.deployments.get(u.deployment_id);
    assert(dep, `Unknown deployment ${u.deployment_id}`);
    assert((dep.windowMask & (1 << planDow)) !== 0, `Out-of-window upgrade for ${u.deployment_id}`);
    assert(!state.isDeploymentFrozenOn(dep, planDay), `Frozen deployment upgraded: ${u.deployment_id}`);
    const pkgKey = u.ecosystem + '\0' + u.package;
    const rels = state.releasesByPkg.get(pkgKey);
    assert(rels, `No releases for ${pkgKey}`);
    let matchedRel = null;
    for (const r of rels.values()) {
      if (r.version === u.version) { matchedRel = r; break; }
    }
    assert(matchedRel, `Unknown release ${u.version}`);
    let dm = byDep.get(u.deployment_id);
    if (!dm) { dm = new Map(); byDep.set(u.deployment_id, dm); }
    assert(!dm.has(pkgKey), `Duplicate upgrade for ${u.deployment_id} ${pkgKey}`);
    dm.set(pkgKey, matchedRel);
  }
  const { slots: usedSlots } = countSlotsOfPlan(byDep);
  assert(usedSlots <= slots, `Used ${usedSlots} slots > ${slots}`);
  for (const [depId, dm] of byDep.entries()) {
    const dep = state.deployments.get(depId);
    const ecos = new Set();
    for (const rel of dm.values()) ecos.add(rel.ecosystem);
    for (const eco of ecos) {
      const ecoMap = new Map();
      for (const rel of dm.values()) {
        if (rel.ecosystem === eco) ecoMap.set(rel.package, rel);
      }
      assert(isDeploymentEcoValid(state, dep, eco, ecoMap), `Rule 3 violated on ${depId} ${eco}`);
    }
  }
  return usedSlots;
}

async function run() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s4-test-'));
  const app = createApp(dataDir);
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;

  const baseReset = {
    teams: [
      { team_id: 't1', token: 'tok-t1' },
      { team_id: 't2', token: 'tok-t2' },
    ],
    deployments: [
      { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 2, 4] },
      { deployment_id: 'd2', team_id: 't2', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
    ],
    feed_token: 'tok-feed',
    scanner_token: 'tok-scan',
    ops_token: 'tok-ops',
  };

  try {
    // =========================================================================
    // 1. Amendments & Withdrawals (validation, auth, check order, semantics)
    // =========================================================================
    let res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);

    // Publish releases
    for (const [eco, pkg, ver] of [
      ['wren', 'libz', '1.0.0'],
      ['wren', 'libz', '1.2.0'],
      ['wren', 'libz', '1.3.0'],
      ['wren', 'libz', '2.0.0'],
      ['heron', 'core', '1.0'],
      ['heron', 'core', '2.0'],
    ]) {
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idem: k('rel'),
        body: { ecosystem: eco, package: pkg, version: ver, day: 0 },
      });
      assert.strictEqual(res.status, 201);
    }

    // Scan d1 -> libz 1.0.0, d2 -> libz 1.2.0 on day 2
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('sc'),
      body: { day: 2, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idem: k('sc'),
      body: { day: 2, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.2.0' }] },
    });
    assert.strictEqual(res.status, 200);

    // Publish advisory A1 on day 3 covering [1.0.0, 1.2.0) severity 50 (+90d -> fix_by 93)
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idem: k('adv'),
      body: {
        advisory_id: 'A1', ecosystem: 'wren', package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
        severity: 50, likelihood: 100, day: 3,
      },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.advisory.amended_day, null);
    assert.strictEqual(res.json.advisory.withdrawn_day, null);

    // Auth / check order on amendments & withdrawal
    res = await req(port, 'POST', '/advisories/A1/amendments', { idem: k(), body: { day: 3, severity: 80 } });
    assertErr(res, 401, 'unauthenticated');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-ops', idem: k(), body: { day: 3, severity: 80 } });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'POST', '/advisories/A1/withdrawal', { token: 'tok-t1', idem: k(), body: { day: 3 } });
    assertErr(res, 403, 'forbidden');
    // Unknown path id checked BEFORE body validation!
    res = await req(port, 'POST', '/advisories/NO_SUCH/amendments', { token: 'tok-feed', rawBody: '{invalid' });
    assertErr(res, 404, 'not_found');
    res = await req(port, 'POST', '/advisories/NO_SUCH/withdrawal', { token: 'tok-feed', rawBody: '{invalid' });
    assertErr(res, 404, 'not_found');
    // Missing Idempotency-Key -> 422
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', body: { day: 4, severity: 80 } });
    assertErr(res, 422, 'validation_failed');
    // Body validation errors
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: k(), body: { day: 4 } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: k(), body: { day: 4, severity: 101 } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: k(), body: { day: 4, ranges: [] } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: k(),
      body: { day: 4, ranges: [{ introduced: '1.2.0', fixed: '1.0.0' }] },
    });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: k(),
      body: { day: 4, ranges: [{ introduced: 'not_wren!', fixed: null }] },
    });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: k(), body: { day: 4, severity: 60, extra: 1 } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A1/withdrawal', { token: 'tok-feed', idem: k(), body: { day: 4, extra: 1 } });
    assertErr(res, 422, 'validation_failed');
    // Stale time (day 2 < 3) recorded for idempotency
    const staleAmendKey = k('stale-am');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: staleAmendKey, body: { day: 2, severity: 80 } });
    assertErr(res, 409, 'stale_time');
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: staleAmendKey, body: { day: 2, severity: 80 } });
    assertErr(res, 409, 'stale_time');

    // Day 5: Amend A1 ranges to [1.0.0, 1.3.0) AND severity to 95 (+7d)!
    // d1 was opened day 3 -> stays open with opened_day=3, fix_by becomes 3+7 = 10!
    // d2 runs 1.2.0 -> NEWLY opened on day 5 with fix_by = 5+7 = 12!
    const amendKey1 = k('am1');
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: amendKey1,
      body: { day: 5, ranges: [{ introduced: '1.0.0', fixed: '1.3.0' }], severity: 95 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.severity, 95n);
    assert.strictEqual(res.json.advisory.amended_day, 5n);
    assert.strictEqual(res.json.advisory.withdrawn_day, null);

    // Idempotent replay + reuse conflict
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: amendKey1,
      body: { day: 5, ranges: [{ introduced: '1.0.0', fixed: '1.3.0' }], severity: 95 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.amended_day, 5n);
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: amendKey1,
      body: { day: 5, severity: 90 },
    });
    assertErr(res, 409, 'idempotency_key_reuse');

    // Check current exposures (day 5): d1 (opened 3, fix_by 10), d2 (opened 5, fix_by 12)
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 2);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
    assert.strictEqual(res.json.exposures[0].opened_day, 3n);
    assert.strictEqual(res.json.exposures[0].fix_by, 10n);
    assert.strictEqual(res.json.exposures[0].accepted_until, null);
    assert.strictEqual(res.json.exposures[1].deployment_id, 'd2');
    assert.strictEqual(res.json.exposures[1].opened_day, 5n);
    assert.strictEqual(res.json.exposures[1].fix_by, 12n);

    // Check historical as_of=4 (BEFORE day-5 amendment!): ONLY d1 exposed, severity=50 -> fix_by=93, risk=3*50=150!
    res = await req(port, 'GET', '/exposures?as_of=4', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
    assert.strictEqual(res.json.exposures[0].opened_day, 3n);
    assert.strictEqual(res.json.exposures[0].fix_by, 93n);
    res = await req(port, 'GET', '/summary?as_of=4', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 4n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 150n });

    // Day 11: d1 is now OVERDUE (11 > 10), d2 is NOT (11 <= 12).
    // Amend A1 ranges to [1.2.0, 1.3.0) -> closes d1, keeps d2 open!
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: k('am2'),
      body: { day: 11, ranges: [{ introduced: '1.2.0', fixed: '1.3.0' }] },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.amended_day, 11n);
    assert.strictEqual(res.json.advisory.severity, 95n);
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd2');
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);
    assert.strictEqual(res.json.exposures[0].fix_by, 12n);

    // Same-day widen back to [1.0.0, 1.3.0) on day 11 -> d1 REOPENS with opened_day=11 (NOT 3!)!
    res = await req(port, 'POST', '/advisories/A1/amendments', {
      token: 'tok-feed', idem: k('am3'),
      body: { day: 11, ranges: [{ introduced: '1.0.0', fixed: '1.3.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 2);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
    assert.strictEqual(res.json.exposures[0].opened_day, 11n);
    assert.strictEqual(res.json.exposures[0].fix_by, 18n);
    // And as_of=11 also computes opened_day=11!
    res = await req(port, 'GET', '/exposures?as_of=11', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].opened_day, 11n);

    // Day 14: Withdraw A1!
    res = await req(port, 'POST', '/advisories/A1/withdrawal', {
      token: 'tok-feed', idem: k('wd1'),
      body: { day: 14 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.withdrawn_day, 14n);
    assert.strictEqual(res.json.advisory.amended_day, 11n);
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);
    // Historical as_of=13 STILL shows both exposures!
    res = await req(port, 'GET', '/exposures?as_of=13', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 2);
    // Amending, withdrawing, or flagging withdrawn A1 -> 409 withdrawn!
    res = await req(port, 'POST', '/advisories/A1/amendments', { token: 'tok-feed', idem: k(), body: { day: 14, severity: 10 } });
    assertErr(res, 409, 'withdrawn');
    res = await req(port, 'POST', '/advisories/A1/withdrawal', { token: 'tok-feed', idem: k(), body: { day: 14 } });
    assertErr(res, 409, 'withdrawn');
    res = await req(port, 'POST', '/advisories/A1/exploited', { token: 'tok-feed', idem: k(), body: { day: 14 } });
    assertErr(res, 409, 'withdrawn');
    // Stale time checked BEFORE withdrawn!
    res = await req(port, 'POST', '/advisories/A1/withdrawal', { token: 'tok-feed', idem: k(), body: { day: 13 } });
    assertErr(res, 409, 'stale_time');

    // =========================================================================
    // 2. Exploits Found Late (since, before_publication, known vs now)
    // =========================================================================
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idem: k('adv2'),
      body: {
        advisory_id: 'A2', ecosystem: 'wren', package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }],
        severity: 80, likelihood: 200, day: 20,
      },
    });
    assert.strictEqual(res.status, 201);

    // Validation on `since`
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 25, since: 26 } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 25, since: -1 } });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 25, since: null } });
    assertErr(res, 422, 'validation_failed');
    // Body validation (since > day) BEFORE stale_time!
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 10, since: 11 } });
    assertErr(res, 422, 'validation_failed');
    // stale_time BEFORE before_publication!
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 15, since: 10 } });
    assertErr(res, 409, 'stale_time');
    // before_publication (since 19 < published_day 20)
    const bpKey = k('bp');
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: bpKey, body: { day: 25, since: 19 } });
    assertErr(res, 409, 'before_publication');
    // Refusal cached for idempotency
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: bpKey, body: { day: 25, since: 19 } });
    assertErr(res, 409, 'before_publication');

    // Advance highestDay to 30 and flag A2 exploited on day 30 with since=24!
    res = await req(port, 'POST', '/advisories/A2/exploited', {
      token: 'tok-feed', idem: k('exp2'),
      body: { day: 30, since: 24 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.exploited_day, 24n);
    // Already exploited
    res = await req(port, 'POST', '/advisories/A2/exploited', { token: 'tok-feed', idem: k(), body: { day: 30, since: 24 } });
    assertErr(res, 409, 'already_exploited');

    // Check as_of=23 (before since=24): NOT exploited (d1 crit 3 + d2 crit 4 = 7 * 80 = 560)
    res = await req(port, 'GET', '/summary?as_of=23', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 23n, open_exposures: 2n, overdue: 0n, exploited_open: 0n, risk: 560n });
    // Check as_of=25 (known now = 30): EXPLOITED! risk = 560 * 10 = 5600
    res = await req(port, 'GET', '/summary?as_of=25', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 25n, open_exposures: 2n, overdue: 0n, exploited_open: 2n, risk: 5600n });
    // Check as_of=25&known=25 (before day 30 request!): NOT exploited! risk = 560!
    res = await req(port, 'GET', '/summary?as_of=25&known=25', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 25n, open_exposures: 2n, overdue: 0n, exploited_open: 0n, risk: 560n });
    res = await req(port, 'GET', '/exposures?as_of=25&known=25', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].exploited, false);
    // Check as_of=25&known=29: STILL not known!
    res = await req(port, 'GET', '/summary?as_of=25&known=29', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 25n, open_exposures: 2n, overdue: 0n, exploited_open: 0n, risk: 560n });
    // Check as_of=25&known=30: KNOWN! risk = 5600!
    res = await req(port, 'GET', '/summary?as_of=25&known=30', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 25n, open_exposures: 2n, overdue: 0n, exploited_open: 2n, risk: 5600n });
    res = await req(port, 'GET', '/exposures?as_of=25&known=30', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].exploited, true);

    // =========================================================================
    // 3. Late Scans, Exact Moment Ordering, and `known` Edge Cases
    // =========================================================================
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);
    for (const ver of ['1.0.0', '2.0.0']) {
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idem: k('r'),
        body: { ecosystem: 'wren', package: 'libz', version: ver, day: 0 },
      });
      assert.strictEqual(res.status, 201);
    }
    // Day 5: publish A1 on libz [1.0.0, 2.0.0) sev 90 (+7d)
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idem: k('a'),
      body: { advisory_id: 'A1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 90, likelihood: 0, day: 5 },
    });
    assert.strictEqual(res.status, 201);
    // Day 10: scan d1 -> 1.0.0 (opened_day = 10, fix_by = 17), scan d2 -> 2.0.0 (clean)
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 10, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 10, packages: [{ ecosystem: 'wren', package: 'libz', version: '2.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    // Day 15: plan raises highestDay to 15 (slots=0 so no upgrades)
    res = await req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('p'), body: { day: 15, slots: 0 } });
    assert.strictEqual(res.status, 201);

    // Boundary check: highestDay = 15 -> day 1 (15-14=1) allowed, day 0 (15-0=15) -> 409 stale_time!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 0, packages: [] },
    });
    assertErr(res, 409, 'stale_time');

    // Late scan for d1 at day 1 (exact 14-day boundary!) reporting 1.0.0:
    // Retroactively shifts d1's opened_day from 10 to 5 (when A1 was published)!
    // So fix_by shifts from 17 to 12 -> on day 15, d1 is NOW OVERDUE (15 > 12)!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 1, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.last_scan_day, 10n); // highest scan day stays 10!

    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);
    assert.strictEqual(res.json.exposures[0].fix_by, 12n);
    assert.strictEqual(res.json.exposures[0].overdue, true);

    // At as_of=10&known=10 (before the day-15 plan and late scan!): d1 opened_day was 10, fix_by=17!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=10&known=10', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].opened_day, 10n);
    assert.strictEqual(res.json.exposures[0].fix_by, 17n);
    // At as_of=10 (known now = 15): d1 opened_day is 5, fix_by=12!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=10', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);
    assert.strictEqual(res.json.exposures[0].fix_by, 12n);

    // Late scan for d1 at day 8 reporting 2.0.0 (clean):
    // Closes d1 on day 8 and reopens it on day 10 -> live opened_day shifts BACK to 10!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 8, packages: [{ ecosystem: 'wren', package: 'libz', version: '2.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].opened_day, 10n);
    assert.strictEqual(res.json.exposures[0].fix_by, 17n);
    assert.strictEqual(res.json.exposures[0].overdue, false);
    // At as_of=8 (known now): d1 is NOT exposed!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=8', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);
    // At as_of=8, GET /deployments/d1?as_of=8 shows 2.0.0 and last_scan_day=8!
    res = await req(port, 'GET', '/deployments/d1?as_of=8', { token: 'tok-ops' });
    assert.strictEqual(res.json.deployment.last_scan_day, 8n);
    assert.strictEqual(res.json.deployment.packages[0].version, '2.0.0');
    // At as_of=7 (known now): d1 IS exposed (from day 1 scan -> opened_day 5)!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=7', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);

    // Same-day late scan arriving AFTER first request with day > 10 (the day-15 plan)!
    // d2 was scanned on day 10 as 2.0.0 (clean). Now on day 15, late scan with day=10 reports d2 as 1.0.0!
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idem: k('s'),
      body: { day: 10, packages: [{ ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.packages[0].version, '1.0.0');
    // At as_of=10&known=10: d2 MUST still be clean (0 exposures on d2)!
    res = await req(port, 'GET', '/exposures?deployment_id=d2&as_of=10&known=10', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);
    // At as_of=10&known=14: STILL clean!
    res = await req(port, 'GET', '/exposures?deployment_id=d2&as_of=10&known=14', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);
    // At as_of=10&known=15 (and without known): d2 IS exposed with opened_day=10!
    res = await req(port, 'GET', '/exposures?deployment_id=d2&as_of=10&known=15', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 10n);

    // `known` validation checks (422)
    res = await req(port, 'GET', '/summary?known=10', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?known=10', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/summary?as_of=10&known=9', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/summary?as_of=10&known=16', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=10&known=abc', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=10&known=10&known=12', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    // =========================================================================
    // 4. Accepted Risk (POST /acceptances, overlaps, summary, planner Rule 4)
    // =========================================================================
    // Auth & validation on POST /acceptances
    res = await req(port, 'POST', '/acceptances', { idem: k(), body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 15 } });
    assertErr(res, 401, 'unauthenticated');
    res = await req(port, 'POST', '/acceptances', { token: 'tok-feed', idem: k(), body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 15 } });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'POST', '/acceptances', { token: 'tok-scan', idem: k(), body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 15 } });
    assertErr(res, 403, 'forbidden');
    // until < day -> 422
    res = await req(port, 'POST', '/acceptances', { token: 'tok-t1', idem: k(), body: { deployment_id: 'd1', advisory_id: 'A1', until: 14, day: 15 } });
    assertErr(res, 422, 'validation_failed');
    // stale_time before not_found / not_exposed
    res = await req(port, 'POST', '/acceptances', { token: 'tok-t1', idem: k(), body: { deployment_id: 'NOPE', advisory_id: 'NOPE', until: 15, day: 14 } });
    assertErr(res, 409, 'stale_time');
    // Team cannot accept another team's deployment -> 404 not_found
    res = await req(port, 'POST', '/acceptances', { token: 'tok-t1', idem: k(), body: { deployment_id: 'd2', advisory_id: 'A1', until: 20, day: 15 } });
    assertErr(res, 404, 'not_found');
    // Unknown advisory -> 409 not_exposed
    const neKey = k('ne');
    res = await req(port, 'POST', '/acceptances', { token: 'tok-t1', idem: neKey, body: { deployment_id: 'd1', advisory_id: 'NO_ADV', until: 20, day: 15 } });
    assertErr(res, 409, 'not_exposed');
    // Cached refusal
    res = await req(port, 'POST', '/acceptances', { token: 'tok-t1', idem: neKey, body: { deployment_id: 'd1', advisory_id: 'NO_ADV', until: 20, day: 15 } });
    assertErr(res, 409, 'not_exposed');

    // Flag A1 exploited on day 15
    res = await req(port, 'POST', '/advisories/A1/exploited', { token: 'tok-feed', idem: k('e'), body: { day: 15 } });
    assert.strictEqual(res.status, 200);

    // Team t1 accepts (d1, A1) from 15 until 20
    const accKey1 = k('acc1');
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-t1', idem: accKey1,
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 15 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.acceptance, { deployment_id: 'd1', advisory_id: 'A1', from: 15n, until: 20n });
    // Replay
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-t1', idem: accKey1,
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 20, day: 15 },
    });
    assert.strictEqual(res.status, 201);

    // Advance to day 18 (d1 fix_by is 17, so d1 would be overdue, EXCEPT accepted until 20! d2 fix_by is 17 -> overdue!)
    // Ops adds overlapping acceptance for (d1, A1) from 18 until 30 (and another shorter one from 18 until 25)
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-ops', idem: k('acc2'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 30, day: 18 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-ops', idem: k('acc3'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 25, day: 18 },
    });
    assert.strictEqual(res.status, 201);

    // On day 18:
    // d1: accepted_until = 30 (highest covering 18!), overdue = false, exploited = true, weight = 0!
    // d2: accepted_until = null, overdue = true (18 > 17), exploited = true, weight = 4 * 90 * 10 * 5 = 18000!
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 2);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd1');
    assert.strictEqual(res.json.exposures[0].accepted_until, 30n);
    assert.strictEqual(res.json.exposures[0].overdue, false);
    assert.strictEqual(res.json.exposures[0].exploited, true);
    assert.strictEqual(res.json.exposures[1].deployment_id, 'd2');
    assert.strictEqual(res.json.exposures[1].accepted_until, null);
    assert.strictEqual(res.json.exposures[1].overdue, true);
    assert.strictEqual(res.json.exposures[1].exploited, true);

    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 18n, open_exposures: 2n, overdue: 1n, exploited_open: 2n, risk: 18000n });

    // Historical as_of=16: only first acceptance (15..20) covers day 16 -> accepted_until = 20!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=16', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].accepted_until, 20n);
    // Historical as_of=14: no acceptance covers day 14 -> accepted_until = null!
    res = await req(port, 'GET', '/exposures?deployment_id=d1&as_of=14', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].accepted_until, null);

    // Accept d2 as well until day 200 (beyond horizon) -> on day 18 (18 mod 7 = 4, both in window),
    // ALL open exposures are long-accepted -> Rule 4 does NOT count them -> plan should make 0 upgrades!
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-ops', idem: k('acc-d2'),
      body: { deployment_id: 'd2', advisory_id: 'A1', until: 200, day: 18 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/acceptances', {
      token: 'tok-ops', idem: k('acc-d1-long'),
      body: { deployment_id: 'd1', advisory_id: 'A1', until: 200, day: 18 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('pl18'), body: { day: 18, slots: 5 } });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, []);
    verifyPlanRules(app.getState(), 18n, 5, res.json.plan.upgrades);

    // Day 201: acceptances expired! Both d1 & d2 become overdue again!
    res = await req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('pl201'), body: { day: 201, slots: 5 } });
    assert.strictEqual(res.status, 201);
    // 201 mod 7 = 5 -> d2 has window 5 (d1 has [0,2,4]) -> d2 upgraded!
    assert.strictEqual(res.json.plan.upgrades.length, 1);
    assert.strictEqual(res.json.plan.upgrades[0].deployment_id, 'd2');
    verifyPlanRules(app.getState(), 201n, 5, res.json.plan.upgrades);

    // =========================================================================
    // 4b. Withdrawn advisory ignored by planner + Stage 4 dependency Rule 4 + pagination with as_of/known
    // =========================================================================
    res = await req(port, 'POST', '/_test/reset', { body: baseReset });
    assert.strictEqual(res.status, 204);
    for (const [pkg, ver, reqs] of [
      ['libz', '1.0.0', []],
      ['libz', '2.0.0', []],
      ['app', '1.0.0', [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }]],
      ['app', '2.0.0', [{ package: 'libz', range: { introduced: '2.0.0', fixed: null } }]],
    ]) {
      assert.strictEqual((await req(port, 'POST', '/releases', {
        token: 'tok-feed', idem: k('dr'), body: { ecosystem: 'wren', package: pkg, version: ver, day: 0, requires: reqs },
      })).status, 201);
    }
    assert.strictEqual((await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k('ds'),
      body: { day: 0, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    })).status, 200);
    // Advisory W1 on libz [2.0.0, null) (would make 2.0.0 look vulnerable) -> WITHDRAWN on day 1!
    assert.strictEqual((await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idem: k('da'),
      body: { advisory_id: 'W1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: '2.0.0', fixed: null }], severity: 99, likelihood: 1000, day: 0 },
    })).status, 201);
    assert.strictEqual((await req(port, 'POST', '/advisories/W1/withdrawal', {
      token: 'tok-feed', idem: k('dw'), body: { day: 1 },
    })).status, 200);
    // Advisory D1 on libz [1.0.0, 2.0.0) published day 2
    assert.strictEqual((await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idem: k('da'),
      body: { advisory_id: 'D1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 80, likelihood: 100, day: 2 },
    })).status, 201);
    // Accept (d1, D1) long-term until day 100 -> planner on day 2 (d1 window [0,2,4]) should return [] (Rule 4 ignores accepted!)
    assert.strictEqual((await req(port, 'POST', '/acceptances', {
      token: 'tok-ops', idem: k('dacc'), body: { deployment_id: 'd1', advisory_id: 'D1', until: 100, day: 2 },
    })).status, 201);
    res = await req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('dpl'), body: { day: 2, slots: 5 } });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, []);
    // On day 102 (102 mod 7 = 4 -> d1 in window, acceptance expired!): co-upgrade app 2.0.0 + libz 2.0.0 succeeds despite withdrawn W1!
    res = await req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('dpl2'), body: { day: 102, slots: 5 } });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.plan.upgrades.length, 2);
    verifyPlanRules(app.getState(), 102n, 5, res.json.plan.upgrades);

    // Pagination + as_of + known + check order (limit/after/as_of/known before 404 deployment_id)
    res = await req(port, 'GET', '/exposures?deployment_id=UNKNOWN&known=5', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=2&known=102&limit=1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.has_more, false);
    assert.strictEqual(res.json.exposures[0].accepted_until, 100n);
    res = await req(port, 'GET', '/exposures?as_of=2&known=102&after=d1/D1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 0);

    // =========================================================================
    // 5. Stage 3 -> Stage 4 Upgrade & Stage 4 -> Stage 4 Export/Import
    // =========================================================================
    const s3Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s3-upg-'));
    const s3App = createStage3App(s3Dir);
    await new Promise((resolve) => s3App.server.listen(0, '127.0.0.1', resolve));
    const s3Port = s3App.server.address().port;
    let s3ExportText;
    const s3ReplayKey = k('s3-replay');
    try {
      assert.strictEqual((await req(s3Port, 'POST', '/_test/reset', { body: baseReset })).status, 204);
      assert.strictEqual((await req(s3Port, 'POST', '/releases', {
        token: 'tok-feed', idem: k(), body: { ecosystem: 'wren', package: 'libz', version: '1.0.0', day: 0 },
      })).status, 201);
      assert.strictEqual((await req(s3Port, 'POST', '/releases', {
        token: 'tok-feed', idem: k(), body: { ecosystem: 'wren', package: 'libz', version: '2.0.0', day: 0 },
      })).status, 201);
      assert.strictEqual((await req(s3Port, 'POST', '/releases', {
        token: 'tok-feed', idem: s3ReplayKey,
        body: {
          ecosystem: 'wren', package: 'app', version: '1.0.0', day: 1,
          requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
        },
      })).status, 201);
      assert.strictEqual((await req(s3Port, 'POST', '/deployments/d1/scans', {
        token: 'tok-scan', idem: k(),
        body: { day: 2, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
      })).status, 200);
      assert.strictEqual((await req(s3Port, 'POST', '/advisories', {
        token: 'tok-feed', idem: k(),
        body: { advisory_id: 'S3A1', ecosystem: 'wren', package: 'libz', ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 75, likelihood: 100, day: 5 },
      })).status, 201);
      assert.strictEqual((await req(s3Port, 'POST', '/plans', {
        token: 'tok-ops', idem: k(), body: { day: 10, slots: 0 },
      })).status, 201);
      const expRes = await req(s3Port, 'GET', '/_test/export');
      assert.strictEqual(expRes.status, 200);
      assert.strictEqual(expRes.json.format, 'exposure-stage3-state-v1');
      s3ExportText = expRes.text;
    } finally {
      await s3App.close();
      fs.rmSync(s3Dir, { recursive: true, force: true });
    }

    // Import Stage 3 export into Stage 4! (highest_day = 10)
    res = await req(port, 'POST', '/_test/import', { rawBody: s3ExportText });
    assert.strictEqual(res.status, 204);

    // Pre-export idempotency response repeated verbatim!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idem: s3ReplayKey,
      body: {
        ecosystem: 'wren', package: 'app', version: '1.0.0', day: 1,
        requires: [{ package: 'libz', range: { introduced: '1.0.0', fixed: '2.0.0' } }],
      },
    });
    assert.strictEqual(res.status, 201);

    // Advisory has amended_day: null, withdrawn_day: null
    res = await req(port, 'GET', '/advisories/S3A1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.amended_day, null);
    assert.strictEqual(res.json.advisory.withdrawn_day, null);

    // Exposure has accepted_until: null, via: ['app'], opened_day: 5, fix_by: 35
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);
    assert.strictEqual(res.json.exposures[0].fix_by, 35n);
    assert.strictEqual(res.json.exposures[0].accepted_until, null);
    assert.deepStrictEqual(res.json.exposures[0].via, ['app']);

    // Post-Stage-3-import constraints:
    // 1. Scan dated before importDay (10) -> 409 stale_time (even though 9 >= 10 - 14!)
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k(),
      body: { day: 9, packages: [] },
    });
    assertErr(res, 409, 'stale_time');

    // 2. `known` < importDay (10) -> 422 validation_failed!
    res = await req(port, 'GET', '/summary?as_of=6&known=9', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?as_of=6&known=9', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    // 3. `as_of=6&known=10` succeeds!
    res = await req(port, 'GET', '/summary?as_of=6&known=10', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 225n });

    // 4. Scan on day === importDay (10) still running 1.0.0 preserves opened_day = 5!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idem: k(),
      body: { day: 10, packages: [{ ecosystem: 'wren', package: 'app', version: '1.0.0' }, { ecosystem: 'wren', package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures[0].opened_day, 5n);

    // 5. Post-import late exploit (day 12, since 6) retroactively affects as_of=6 (now & known=12), NOT known=10!
    res = await req(port, 'POST', '/advisories/S3A1/exploited', {
      token: 'tok-feed', idem: k(), body: { day: 12, since: 6 },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/summary?as_of=6&known=10', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 225n });
    res = await req(port, 'GET', '/summary?as_of=6&known=12', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 2250n });
    res = await req(port, 'GET', '/summary?as_of=6', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 2250n });

    // 6. Stage 4 export -> reset -> re-import preserves upgraded state & minScanDay/minKnownDay!
    const s4Export = await req(port, 'GET', '/_test/export');
    assert.strictEqual(s4Export.status, 200);
    assert.strictEqual(s4Export.json.format, 'exposure-stage4-state-v1');
    assert.strictEqual((await req(port, 'POST', '/_test/reset', { body: baseReset })).status, 204);
    assert.strictEqual((await req(port, 'POST', '/_test/import', { rawBody: s4Export.text })).status, 204);
    res = await req(port, 'GET', '/summary?as_of=6&known=10', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 0n, risk: 225n });
    res = await req(port, 'GET', '/summary?as_of=6&known=12', { token: 'tok-ops' });
    assert.deepStrictEqual(res.json, { day: 6n, open_exposures: 1n, overdue: 0n, exploited_open: 1n, risk: 2250n });
    res = await req(port, 'POST', '/deployments/d1/scans', { token: 'tok-scan', idem: k(), body: { day: 9, packages: [] } });
    assertErr(res, 409, 'stale_time');

    // =========================================================================
    // 6. Crash Recovery (SIGKILL child process) with full Stage 4 WAL ops
    // =========================================================================
    const crashDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s4-crash-'));
    const crashPort = 18000 + Math.floor(Math.random() * 10000);
    const serverScript = path.join(__dirname, '..', 'src', 'server.js');
    let child = spawn(process.execPath, [serverScript], {
      env: { ...process.env, PORT: String(crashPort), DATA_DIR: crashDir },
      stdio: 'ignore',
    });
    const idemCrashAcc = k('cr-acc');
    const idemCrashRef = k('cr-ref');
    try {
      await waitForHealth(crashPort);
      assert.strictEqual((await req(crashPort, 'POST', '/_test/reset', { body: baseReset })).status, 204);
      assert.strictEqual((await req(crashPort, 'POST', '/releases', {
        token: 'tok-feed', idem: k(), body: { ecosystem: 'heron', package: 'pkg', version: '1.0', day: 0 },
      })).status, 201);
      assert.strictEqual((await req(crashPort, 'POST', '/releases', {
        token: 'tok-feed', idem: k(), body: { ecosystem: 'heron', package: 'pkg', version: '2.0', day: 0 },
      })).status, 201);
      assert.strictEqual((await req(crashPort, 'POST', '/advisories', {
        token: 'tok-feed', idem: k(),
        body: { advisory_id: 'C1', ecosystem: 'heron', package: 'pkg', ranges: [{ introduced: '1.0', fixed: '2.0' }], severity: 50, likelihood: 100, day: 5 },
      })).status, 201);
      assert.strictEqual((await req(crashPort, 'POST', '/deployments/d1/scans', {
        token: 'tok-scan', idem: k(), body: { day: 10, packages: [{ ecosystem: 'heron', package: 'pkg', version: '1.0' }] },
      })).status, 200);
      assert.strictEqual((await req(crashPort, 'POST', '/advisories/C1/amendments', {
        token: 'tok-feed', idem: k(), body: { day: 12, severity: 95 },
      })).status, 200);
      assert.strictEqual((await req(crashPort, 'POST', '/advisories/C1/exploited', {
        token: 'tok-feed', idem: k(), body: { day: 14, since: 11 },
      })).status, 200);
      assert.strictEqual((await req(crashPort, 'POST', '/deployments/d1/scans', {
        token: 'tok-scan', idem: k(), body: { day: 4, packages: [{ ecosystem: 'heron', package: 'pkg', version: '1.0' }] },
      })).status, 200);
      assert.strictEqual((await req(crashPort, 'POST', '/acceptances', {
        token: 'tok-t1', idem: idemCrashAcc, body: { deployment_id: 'd1', advisory_id: 'C1', until: 20, day: 14 },
      })).status, 201);
      assertErr(await req(crashPort, 'POST', '/acceptances', {
        token: 'tok-t1', idem: idemCrashRef, body: { deployment_id: 'd1', advisory_id: 'NONE', until: 20, day: 14 },
      }), 409, 'not_exposed');

      const snapBefore = {
        sumNow: (await req(crashPort, 'GET', '/summary', { token: 'tok-ops' })).json,
        sum11k12: (await req(crashPort, 'GET', '/summary?as_of=11&known=12', { token: 'tok-ops' })).json,
        sum11k14: (await req(crashPort, 'GET', '/summary?as_of=11&known=14', { token: 'tok-ops' })).json,
        expNow: (await req(crashPort, 'GET', '/exposures', { token: 'tok-ops' })).json,
      };

      // Kill ungracefully!
      child.kill('SIGKILL');
      await new Promise((r) => child.on('exit', r));

      // Restart on same crashDir
      child = spawn(process.execPath, [serverScript], {
        env: { ...process.env, PORT: String(crashPort), DATA_DIR: crashDir },
        stdio: 'ignore',
      });
      await waitForHealth(crashPort);

      assert.deepStrictEqual((await req(crashPort, 'GET', '/summary', { token: 'tok-ops' })).json, snapBefore.sumNow);
      assert.deepStrictEqual((await req(crashPort, 'GET', '/summary?as_of=11&known=12', { token: 'tok-ops' })).json, snapBefore.sum11k12);
      assert.deepStrictEqual((await req(crashPort, 'GET', '/summary?as_of=11&known=14', { token: 'tok-ops' })).json, snapBefore.sum11k14);
      assert.deepStrictEqual((await req(crashPort, 'GET', '/exposures', { token: 'tok-ops' })).json, snapBefore.expNow);
      // Verify idempotency survived crash!
      res = await req(crashPort, 'POST', '/acceptances', {
        token: 'tok-t1', idem: idemCrashAcc, body: { deployment_id: 'd1', advisory_id: 'C1', until: 20, day: 14 },
      });
      assert.strictEqual(res.status, 201);
      res = await req(crashPort, 'POST', '/acceptances', {
        token: 'tok-t1', idem: idemCrashRef, body: { deployment_id: 'd1', advisory_id: 'NONE', until: 20, day: 14 },
      });
      assertErr(res, 409, 'not_exposed');
    } finally {
      try { child.kill('SIGKILL'); } catch (_) {}
      await new Promise((r) => setTimeout(r, 100));
      fs.rmSync(crashDir, { recursive: true, force: true });
    }

    // =========================================================================
    // 7. Max-Scale Latency & 50-Concurrent In-Flight Stress Test
    // =========================================================================
    const teams = [];
    for (let i = 0; i < 20; i++) teams.push({ team_id: `t${i}`, token: `tok-t${i}` });
    const deps = [];
    for (let i = 0; i < 300; i++) {
      deps.push({
        deployment_id: `d${String(i).padStart(3, '0')}`,
        team_id: `t${i % 20}`,
        criticality: (i % 5) + 1,
        windows: [i % 7, (i + 3) % 7],
      });
    }
    res = await req(port, 'POST', '/_test/reset', {
      body: { teams, deployments: deps, feed_token: 'tok-feed', scanner_token: 'tok-scan', ops_token: 'tok-ops' },
    });
    assert.strictEqual(res.status, 204);

    // Seed 50 packages x 4 versions, 200 advisories, 300 deployments x 20 pkgs via State direct helper + HTTP endpoints
    const st = app.getState();
    const ecos = ['plain', 'wren', 'heron', 'crane'];
    for (let p = 0; p < 50; p++) {
      const eco = ecos[p % 4];
      const pkg = `pkg-${p}`;
      for (let v = 1; v <= 4; v++) {
        st._mutateRelease({ ecosystem: eco, package: pkg, version: `${v}.0.0`, day: 0n, requires: [] });
      }
      for (let a = 0; a < 4; a++) {
        st._mutateAdvisory({
          advisory_id: `ADV-${p}-${a}`, ecosystem: eco, package: pkg,
          ranges: [{ introduced: '1.0.0', fixed: `${(a % 3) + 2}.0.0` }],
          severity: 40 + (a * 18), likelihood: 150, day: BigInt(a + 1),
        });
      }
    }
    for (let d = 0; d < 300; d++) {
      const pkgs = [];
      for (let j = 0; j < 20; j++) {
        const p = (d + j * 2) % 50;
        pkgs.push({ ecosystem: ecos[p % 4], package: `pkg-${p}`, version: '1.0.0' });
      }
      st._mutateScan(`d${String(d).padStart(3, '0')}`, 5n, pkgs);
    }
    // Add amendments, late exploits, late scans, acceptances
    for (let p = 0; p < 20; p++) {
      st._mutateAdvisoryAmendment(`ADV-${p}-0`, { day: 15n, severity: 95 });
    }
    st._mutateAdvisoryExploited('ADV-0-0', 25n, 10n);
    for (let d = 0; d < 40; d++) {
      const depId = `d${String(d).padStart(3, '0')}`;
      st._mutateAcceptance({ deployment_id: depId, advisory_id: `ADV-${d % 50}-0`, from: 25n, until: 40n, day: 25n });
    }
    // 50 concurrent in-flight requests!
    const t0 = Date.now();
    const batch = [];
    for (let i = 0; i < 50; i++) {
      if (i === 0) {
        batch.push(req(port, 'POST', '/plans', { token: 'tok-ops', idem: k('stress-p'), body: { day: 30, slots: 30 } }));
      } else if (i % 3 === 0) {
        batch.push(req(port, 'GET', `/summary?as_of=${10 + (i % 10)}&known=${20 + (i % 6)}`, { token: 'tok-ops' }));
      } else if (i % 3 === 1) {
        batch.push(req(port, 'GET', `/exposures?limit=100&as_of=${10 + (i % 10)}&known=${20 + (i % 6)}`, { token: 'tok-ops' }));
      } else {
        batch.push(req(port, 'GET', '/summary', { token: 'tok-ops' }));
      }
    }
    const results = await Promise.all(batch);
    const elapsed = Date.now() - t0;
    for (const r of results) {
      assert(r.status === 200 || r.status === 201, `Stress req failed: ${r.status} ${r.text}`);
    }
    assert(elapsed < 2000, `50 concurrent max-scale requests took too long: ${elapsed}ms`);
    process.stdout.write(`Max-scale 50-concurrent Stage 4 stress test passed in ${elapsed}ms\n`);

    process.stdout.write('ALL STAGE 4 CONTRACT, ADVERSE, UPGRADE, CRASH & STRESS TESTS PASSED!\n');
  } finally {
    await app.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
