'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/server');
const { parseStrictJson } = require('../src/json');

function req(port, method, urlPath, { token, idemKey, body, rawBody, extraHeaders } = {}) {
  return new Promise((resolve, reject) => {
    const payload = rawBody !== undefined ? rawBody : (body !== undefined ? JSON.stringify(body) : '');
    const headers = { ...(extraHeaders || {}) };
    if (token !== undefined) headers['Authorization'] = `Bearer ${token}`;
    if (idemKey !== undefined) headers['Idempotency-Key'] = idemKey;
    if (payload.length > 0) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const r = http.request({ hostname: '127.0.0.1', port, method, path: urlPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        if (text.length > 0) {
          try { json = parseStrictJson(text); } catch (_) { json = null; }
        }
        resolve({ status: res.statusCode, text, json, headers: res.headers });
      });
    });
    r.on('error', reject);
    if (payload.length > 0) r.write(payload);
    r.end();
  });
}

function assertErr(res, status, code) {
  assert.strictEqual(res.status, status, `Expected status ${status}, got ${res.status}: ${res.text}`);
  assert(res.json && res.json.error, `Expected error object, got: ${res.text}`);
  assert.strictEqual(res.json.error.code, code, `Expected code ${code}, got ${res.json.error.code}: ${res.text}`);
  assert.strictEqual(typeof res.json.error.message, 'string');
}

const BASE_RESET = {
  teams: [
    { team_id: 't1', token: 'tok-t1' },
    { team_id: 't2', token: 'tok-t2' },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 3] },
    { deployment_id: 'd2', team_id: 't2', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd3', team_id: 't1', criticality: 2, windows: [1] },
  ],
  feed_token: 'tok-feed',
  scanner_token: 'tok-scan',
  ops_token: 'tok-ops',
};

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s1-contract-'));
  const app = createApp(tmpDir);
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;

  try {
    // 1. Health
    let res = await req(port, 'GET', '/health');
    assert.strictEqual(res.status, 200);

    // 2. Reset validation & atomicity
    res = await req(port, 'POST', '/_test/reset', { body: BASE_RESET });
    assert.strictEqual(res.status, 204);

    // Invalid resets must return 422 and change nothing
    const badResets = [
      { ...BASE_RESET, extra: 1 },
      { ...BASE_RESET, feed_token: 'tok-ops' }, // duplicate token
      { ...BASE_RESET, teams: [{ team_id: 't1', token: 'a' }, { team_id: 't1', token: 'b' }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 'unknown', criticality: 3, windows: [0] }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 6, windows: [0] }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 0, windows: [0] }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [] }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [0, 0] }] },
      { ...BASE_RESET, deployments: [{ deployment_id: 'd1', team_id: 't1', criticality: 3, windows: [7] }] },
    ];
    for (const bad of badResets) {
      res = await req(port, 'POST', '/_test/reset', { body: bad });
      assertErr(res, 422, 'validation_failed');
    }
    // State still intact after invalid resets
    res = await req(port, 'GET', '/deployments/d1', { token: 'tok-t1' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.last_scan_day, null);
    assert.deepStrictEqual(res.json.deployment.packages, []);

    // 3. Auth & Role matrix + Check Order (§4, §5)
    // Missing / bad token -> 401 even if path/body/header invalid
    res = await req(port, 'POST', '/deployments/nope/scans', { rawBody: '{bad' });
    assertErr(res, 401, 'unauthenticated');
    res = await req(port, 'POST', '/deployments/nope/scans', { token: 'wrong', rawBody: '{bad' });
    assertErr(res, 401, 'unauthenticated');

    // Wrong role -> 403 even if path/body/header invalid
    res = await req(port, 'POST', '/deployments/nope/scans', { token: 'tok-feed', rawBody: '{bad' });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'POST', '/releases', { token: 'tok-ops', rawBody: '{bad' });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'GET', '/summary', { token: 'tok-t1' });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'GET', '/exposures', { token: 'tok-feed' });
    assertErr(res, 403, 'forbidden');
    res = await req(port, 'GET', '/advisories/nope', { token: 'tok-feed' });
    assertErr(res, 403, 'forbidden');

    // Right role + unknown path id -> 404 BEFORE body/header validation
    res = await req(port, 'POST', '/deployments/nope/scans', { token: 'tok-scan', rawBody: '{bad' });
    assertErr(res, 404, 'not_found');
    res = await req(port, 'POST', '/deployments/nope/changes', { token: 'tok-ops', rawBody: '{bad' });
    assertErr(res, 404, 'not_found');
    res = await req(port, 'POST', '/advisories/nope/exploited', { token: 'tok-feed', rawBody: '{bad' });
    assertErr(res, 404, 'not_found');

    // Team cannot see other team's deployment -> 404 (not 403!)
    res = await req(port, 'GET', '/deployments/d2', { token: 'tok-t1' });
    assertErr(res, 404, 'not_found');
    res = await req(port, 'GET', '/exposures?deployment_id=d2', { token: 'tok-t1' });
    assertErr(res, 404, 'not_found');

    // 4. Releases & Version validation (§3, §6)
    for (const badVer of ['01.0.0', '1.0', '1.0.0.0', 'v1.0.0', '1000000000.0.0', '1.0.0-rc1', '-1.0.0']) {
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 'bad-ver', body: { package: 'libz', version: badVer, day: 0 },
      });
      assertErr(res, 422, 'validation_failed');
    }
    // Missing Idempotency-Key -> 422
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assertErr(res, 422, 'validation_failed');

    // Valid releases including 1.9.0 and 1.10.0 and 9-digit boundary
    for (const [ver, k] of [['1.0.0', 'r1'], ['1.1.0', 'r2'], ['1.2.0', 'r3'], ['1.9.0', 'r4'], ['1.10.0', 'r5'], ['999999999.0.0', 'r6']]) {
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: k, body: { package: 'libz', version: ver, day: 1 },
      });
      assert.strictEqual(res.status, 201, res.text);
      assert.strictEqual(res.json.release.version, ver);
      assert.strictEqual(res.json.release.day, 1n);
    }
    // Already released -> 409 (and recorded under idemKey 'r-dup')
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-dup', body: { package: 'libz', version: '1.0.0', day: 1 },
    });
    assertErr(res, 409, 'already_released');

    // Release for second package
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-app1', body: { package: 'app-core', version: '0.0.0', day: 2 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-app2', body: { package: 'app-core', version: '0.1.0', day: 2 },
    });
    assert.strictEqual(res.status, 201);

    // 5. Advisories & Ranges (§7)
    // Invalid ranges
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-bad1',
      body: { advisory_id: 'BAD1', package: 'libz', ranges: [{ introduced: '1.2.0', fixed: '1.2.0' }], severity: 50, likelihood: 100, day: 2 },
    });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-bad2',
      body: { advisory_id: 'BAD2', package: 'libz', ranges: [], severity: 50, likelihood: 100, day: 2 },
    });
    assertErr(res, 422, 'validation_failed');
    // Unreleased package advisory is ALLOWED
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-unrel',
      body: { advisory_id: 'A-UNREL', package: 'future-pkg', ranges: [{ introduced: null, fixed: null }], severity: 0, likelihood: 0, day: 2 },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.advisory.published_day, 2n);
    assert.strictEqual(res.json.advisory.exploited_day, null);

    // Publish A1 on libz: [1.0.0, 1.2.0), sev 75 (SLA +30)
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-a1',
      body: {
        advisory_id: 'A1', package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
        severity: 75, likelihood: 120, day: 3,
      },
    });
    assert.strictEqual(res.status, 201);
    // Duplicate advisory -> 409
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-a1-dup',
      body: {
        advisory_id: 'A1', package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
        severity: 75, likelihood: 120, day: 3,
      },
    });
    assertErr(res, 409, 'already_exists');

    // GET /advisories/A1 by ops
    res = await req(port, 'GET', '/advisories/A1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.advisory_id, 'A1');

    // 6. Scans & Exposure lifecycle (§8, §9)
    // Duplicate package in scan -> 422
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-dup-pkg',
      body: { day: 4, packages: [{ package: 'libz', version: '1.0.0' }, { package: 'libz', version: '1.1.0' }] },
    });
    assertErr(res, 422, 'validation_failed');

    // Unreleased version in scan -> 409 unknown_release (recorded under 's-unrel')
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-unrel',
      body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
    });
    assertErr(res, 409, 'unknown_release');

    // Valid scan on d1 (packages out of order -> returned sorted!)
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-d1-1',
      body: { day: 4, packages: [{ package: 'libz', version: '1.0.0' }, { package: 'app-core', version: '0.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.packages[0].package, 'app-core');
    assert.strictEqual(res.json.deployment.packages[1].package, 'libz');
    assert.strictEqual(res.json.deployment.last_scan_day, 4n);

    // Exposure (d1, A1) opened on day 4, fix_by = 34
    res = await req(port, 'GET', '/exposures', { token: 'tok-t1' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 4n);
    assert.strictEqual(res.json.exposures[0].fix_by, 34n);
    assert.strictEqual(res.json.exposures[0].version, '1.0.0');
    assert.strictEqual(res.json.exposures[0].exploited, false);
    assert.strictEqual(res.json.exposures[0].overdue, false);

    // Moving d1 from libz@1.0.0 to libz@1.1.0 (STILL inside [1.0.0, 1.2.0)) keeps opened_day=4, fix_by=34!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-d1-2',
      body: { day: 6, packages: [{ package: 'libz', version: '1.1.0' }, { package: 'app-core', version: '0.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-t1' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 4n);
    assert.strictEqual(res.json.exposures[0].fix_by, 34n);
    assert.strictEqual(res.json.exposures[0].version, '1.1.0');

    // Now publish libz@9.9.9, then retry the earlier REFUSED scan ('s-unrel') -> MUST still return 409 unknown_release!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-999', body: { package: 'libz', version: '9.9.9', day: 6 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-unrel',
      body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
    });
    assertErr(res, 409, 'unknown_release');

    // Reusing key with different body/path -> 409 idempotency_key_reuse (even with stale day!)
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-d1-1',
      body: { day: 1, packages: [] },
    });
    assertErr(res, 409, 'idempotency_key_reuse');
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idemKey: 's-d1-1',
      body: { day: 4, packages: [{ package: 'libz', version: '1.0.0' }, { package: 'app-core', version: '0.0.0' }] },
    });
    assertErr(res, 409, 'idempotency_key_reuse');

    // Retrying earlier accepted request with reordered JSON keys -> returns exact first response despite stale day!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r1',
      rawBody: '{ "day": 1, "version": "1.0.0", "package": "libz" }',
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.release.version, '1.0.0');

    // Stale time check BEFORE state check
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-stale',
      body: { day: 5, packages: [{ package: 'libz', version: '8.8.8' }] }, // unreleased AND stale!
    });
    assertErr(res, 409, 'stale_time');

    // 7. Advisory publication opens exposures on already-scanned deployments; test SLA boundaries
    // Scan d2 with libz@1.9.0 and app-core@0.0.0 on day 7
    res = await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idemKey: 's-d2-1',
      body: { day: 7, packages: [{ package: 'libz', version: '1.9.0' }, { package: 'app-core', version: '0.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    // Publish A2 (sev 90 -> +7) affecting [1.9.0, 1.10.0), and A3 (sev 0 -> +180) on app-core [0.0.0, 0.1.0)
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-a2',
      body: { advisory_id: 'A2', package: 'libz', ranges: [{ introduced: '1.9.0', fixed: '1.10.0' }], severity: 90, likelihood: 500, day: 7 },
    });
    assert.strictEqual(res.status, 201);
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-a3',
      body: { advisory_id: 'A3', package: 'app-core', ranges: [{ introduced: '0.0.0', fixed: '0.1.0' }], severity: 0, likelihood: 0, day: 7 },
    });
    assert.strictEqual(res.status, 201);

    // Check pagination on GET /exposures (ops sees: d1/A1, d1/A3, d2/A2, d2/A3)
    res = await req(port, 'GET', '/exposures?limit=2', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.has_more, true);
    assert.deepStrictEqual(res.json.exposures.map((e) => `${e.deployment_id}/${e.advisory_id}`), ['d1/A1', 'd1/A3']);

    res = await req(port, 'GET', '/exposures?limit=2&after=d1/A3', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.has_more, false);
    assert.deepStrictEqual(res.json.exposures.map((e) => `${e.deployment_id}/${e.advisory_id}`), ['d2/A2', 'd2/A3']);

    // Invalid pagination params -> 422
    assertErr(await req(port, 'GET', '/exposures?limit=0', { token: 'tok-ops' }), 422, 'validation_failed');
    assertErr(await req(port, 'GET', '/exposures?limit=501', { token: 'tok-ops' }), 422, 'validation_failed');
    assertErr(await req(port, 'GET', '/exposures?after=bad', { token: 'tok-ops' }), 422, 'validation_failed');
    assertErr(await req(port, 'GET', '/exposures?after=a/b/c', { token: 'tok-ops' }), 422, 'validation_failed');

    // 8. Plans (§10) — Day 7 (7 % 7 == 0): d1 (win [0,3]) and d2 (win [0..6]) are in window; d3 (win [1]) is not!
    // Plan with slots=10 must close ALL 4 (d1/libz, d1/app-core [sev 0!], d2/libz, d2/app-core [sev 0!]) per Rule 4!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-d7', body: { day: 7, slots: 10 },
    });
    assert.strictEqual(res.status, 201, res.text);
    assert.strictEqual(res.json.plan.upgrades.length, 4, `Expected 4 upgrades (including sev=0 per Rule 4), got ${res.text}`);
    // Duplicate plan on day 7 -> 409 already_planned
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-d7-dup', body: { day: 7, slots: 5 },
    });
    assertErr(res, 409, 'already_planned');
    // Plan did NOT change what d1 runs (§1 rule 1)
    res = await req(port, 'GET', '/deployments/d1', { token: 'tok-ops' });
    assert.strictEqual(res.json.deployment.packages.find((p) => p.package === 'libz').version, '1.1.0');

    // 9. Exploited + Changes + Overdue boundary + Summary math (§7, §8, §11)
    // Flag A1 exploited on day 9
    res = await req(port, 'POST', '/advisories/A1/exploited', {
      token: 'tok-feed', idemKey: 'exp-a1', body: { day: 9 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.advisory.exploited_day, 9n);
    // Second flag -> 409 already_exploited
    res = await req(port, 'POST', '/advisories/A1/exploited', {
      token: 'tok-feed', idemKey: 'exp-a1-2', body: { day: 9 },
    });
    assertErr(res, 409, 'already_exploited');

    // Change d1 criticality to 4 on day 14 (d2/A2 fix_by is 7+7=14 -> NOT overdue yet on day 14!)
    res = await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'chg-d1', body: { day: 14, criticality: 4 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.criticality, 4n);
    // Empty change (neither criticality nor windows) -> 422
    assertErr(await req(port, 'POST', '/deployments/d1/changes', {
      token: 'tok-ops', idemKey: 'chg-bad', body: { day: 14 },
    }), 422, 'validation_failed');

    // Summary on day 14:
    // d1/A1: crit 4 * sev 75 * 10 (exploited) * 1 (fix_by 34) = 3000
    // d1/A3: crit 4 * sev 0 = 0
    // d2/A2: crit 5 * sev 90 * 1 * 1 (day 14 == fix_by 14 -> NOT overdue!) = 450
    // d2/A3: crit 5 * sev 0 = 0
    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.day, 14n);
    assert.strictEqual(res.json.open_exposures, 4n);
    assert.strictEqual(res.json.overdue, 0n);
    assert.strictEqual(res.json.exploited_open, 1n);
    assert.strictEqual(res.json.risk, 3450n);

    // Advance to day 15 via slots=0 plan: d2/A2 is now OVERDUE (15 > 14 -> 5x = 2250!)
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-d15', body: { day: 15, slots: 0 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.plan.upgrades, []);
    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.strictEqual(res.json.day, 15n);
    assert.strictEqual(res.json.overdue, 1n);
    assert.strictEqual(res.json.risk, 5250n); // 3000 + 2250

    // Close d1/A1 on day 16 (scan libz@1.2.0) and reopen on day 17 (scan libz@1.0.0) -> new opened_day=17, fix_by=47!
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-d1-close', body: { day: 16, packages: [{ package: 'libz', version: '1.2.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 0);

    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-d1-reopen', body: { day: 17, packages: [{ package: 'libz', version: '1.0.0' }] },
    });
    assert.strictEqual(res.status, 200);
    res = await req(port, 'GET', '/exposures?deployment_id=d1', { token: 'tok-ops' });
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].opened_day, 17n);
    assert.strictEqual(res.json.exposures[0].fix_by, 47n);
    assert.strictEqual(res.json.exposures[0].exploited, true);

    // 10. Token rotation (§5) & idempotency preservation across rotation (§12)
    assertErr(await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-bad1', body: { role: 'ops', token: 'new-ops', day: 18 },
    }), 422, 'validation_failed');
    assertErr(await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-bad2', body: { role: 'feed', team_id: 't1', token: 'x', day: 18 },
    }), 422, 'validation_failed');
    assertErr(await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-notfound', body: { team_id: 'no-team', token: 'x', day: 18 },
    }), 404, 'not_found');

    res = await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-rot-feed', body: { role: 'feed', token: 'tok-feed-v2', day: 18 },
    });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(Object.keys(res.json.token).sort(), ['day', 'role']);
    assert.strictEqual(res.json.token.role, 'feed');
    assert.strictEqual(res.json.token.day, 18n);

    // Old feed token is now 401
    assertErr(await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r-oldtok', body: { package: 'libz', version: '2.0.0', day: 18 },
    }), 401, 'unauthenticated');

    // Old feed token cannot be reused by anyone (409 token_taken)
    assertErr(await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-reuse-old', body: { team_id: 't1', token: 'tok-feed', day: 18 },
    }), 409, 'token_taken');

    // New feed token KEEPS old idempotency key 'r1'!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed-v2', idemKey: 'r1', body: { package: 'libz', version: '1.0.0', day: 1 },
    });
    assert.strictEqual(res.status, 201);
    assertErr(await req(port, 'POST', '/releases', {
      token: 'tok-feed-v2', idemKey: 'r1', body: { package: 'libz', version: '2.0.0', day: 18 },
    }), 409, 'idempotency_key_reuse');

    // 11. Export / Import (§13)
    const expRes = await req(port, 'GET', '/_test/export');
    assert.strictEqual(expRes.status, 200);
    const exportText = expRes.text;

    // Reset to empty fleet
    res = await req(port, 'POST', '/_test/reset', {
      body: { teams: [], deployments: [], feed_token: 'f', scanner_token: 's', ops_token: 'o' },
    });
    assert.strictEqual(res.status, 204);
    res = await req(port, 'GET', '/summary', { token: 'o' });
    assert.strictEqual(res.json.open_exposures, 0n);

    // Reject invalid imports without changing state
    assertErr(await req(port, 'POST', '/_test/import', { body: {} }), 422, 'validation_failed');
    assertErr(await req(port, 'POST', '/_test/import', { body: BASE_RESET }), 422, 'validation_failed');
    // Tampered export (flip a digit in checksum or data)
    const tampered = exportText.replace('"tok-feed-v2"', '"tok-feed-v9"');
    assertErr(await req(port, 'POST', '/_test/import', { rawBody: tampered }), 422, 'validation_failed');
    // State still unchanged (token 'o' still works)
    res = await req(port, 'GET', '/summary', { token: 'o' });
    assert.strictEqual(res.status, 200);

    // Valid import restores EVERYTHING
    res = await req(port, 'POST', '/_test/import', { rawBody: exportText });
    assert.strictEqual(res.status, 204);

    // Verify restored state
    res = await req(port, 'GET', '/summary', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.day, 18n);
    assert.strictEqual(res.json.open_exposures, 3n); // d1/A1, d2/A2, d2/A3
    // Revoked token still rejected as token_taken
    assertErr(await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'tok-reuse-after-imp', body: { team_id: 't2', token: 'tok-feed', day: 18 },
    }), 409, 'token_taken');
    // Plan on day 7 still rejected as already_planned
    assertErr(await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-after-imp', body: { day: 7, slots: 1 },
    }), 409, 'stale_time');
    // Idempotency refusal from before export still replays!
    assertErr(await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 's-unrel', body: { day: 4, packages: [{ package: 'libz', version: '9.9.9' }] },
    }), 409, 'unknown_release');

    console.log('ALL CONTRACT TESTS PASSED!');
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
