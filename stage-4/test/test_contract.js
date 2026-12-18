'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/server');
const { createApp: createStage1App } = require('../../stage-1/src/server');
const { parseStrictJson } = require('../src/json');

function toPlain(v) {
  if (Array.isArray(v)) return v.map(toPlain);
  if (v !== null && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v)) o[k] = toPlain(v[k]);
    return o;
  }
  return v;
}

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
          try { json = toPlain(parseStrictJson(text)); } catch (_) { json = null; }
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
    { deployment_id: 'd3', team_id: 't1', criticality: 2, windows: [0, 1] },
  ],
  feed_token: 'tok-feed',
  scanner_token: 'tok-scan',
  ops_token: 'tok-ops',
};

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s2-contract-'));
  const app = createApp(tmpDir);
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;

  try {
    // 1. Health & Reset
    let res = await req(port, 'GET', '/health');
    assert.strictEqual(res.status, 200);
    res = await req(port, 'POST', '/_test/reset', { body: BASE_RESET });
    assert.strictEqual(res.status, 204);

    // 2. Ecosystems: default plain, explicit plain/wren/heron/crane, invalid ecosystem -> 422
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-bad-eco',
      body: { ecosystem: 'npm', package: 'libz', version: '1.0.0', day: 0 },
    });
    assertErr(res, 422, 'validation_failed');

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-null-eco',
      body: { ecosystem: null, package: 'libz', version: '1.0.0', day: 0 },
    });
    assertErr(res, 422, 'validation_failed');

    // Release libz across ALL 4 ecosystems!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-plain-1',
      body: { package: 'libz', version: '1.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.release, { ecosystem: 'plain', package: 'libz', version: '1.0.0', day: 0n, requires: [] });

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-plain-2',
      body: { ecosystem: 'plain', package: 'libz', version: '1.2.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-wren-1',
      body: { ecosystem: 'wren', package: 'libz', version: '1.4.0-rc.2+exp.7', day: 0 },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.release.version, '1.4.0-rc.2+exp.7');

    // Equivalent wren version (different build metadata) -> 409 already_released!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-wren-1-dup',
      body: { ecosystem: 'wren', package: 'libz', version: '1.4.0-rc.2+other.9', day: 0 },
    });
    assertErr(res, 409, 'already_released');

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-wren-2',
      body: { ecosystem: 'wren', package: 'libz', version: '1.4.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-heron-1',
      body: { ecosystem: 'heron', package: 'libz', version: '1.9', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-heron-2',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    // Equivalent heron version 2.0.0 -> 409 already_released!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-heron-2-dup',
      body: { ecosystem: 'heron', package: 'libz', version: '0!2.0.0', day: 0 },
    });
    assertErr(res, 409, 'already_released');

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-heron-3',
      body: { ecosystem: 'heron', package: 'libz', version: '2.1', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-crane-1',
      body: { ecosystem: 'crane', package: 'libz', version: '1.2-0', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    // Equivalent crane version 0:01.2 -> 409 already_released!
    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-crane-1-dup',
      body: { ecosystem: 'crane', package: 'libz', version: '0:01.2', day: 0 },
    });
    assertErr(res, 409, 'already_released');

    res = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'rel-crane-2',
      body: { ecosystem: 'crane', package: 'libz', version: '1.2-3', day: 0 },
    });
    assert.strictEqual(res.status, 201);

    // 3. Scan with same package name across ALL 4 ecosystems + equivalent version spellings!
    // Deployment packages must be sorted by ecosystem name, then package name (crane < heron < plain < wren)
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'scan-d1-0',
      body: {
        day: 0,
        packages: [
          { ecosystem: 'wren', package: 'libz', version: '1.4.0-rc.2' }, // equiv to 1.4.0-rc.2+exp.7!
          { package: 'libz', version: '1.0.0' },                          // plain default
          { ecosystem: 'heron', package: 'libz', version: '1.9.0' },      // equiv to 1.9!
          { ecosystem: 'crane', package: 'libz', version: '1.2' },        // equiv to 1.2-0!
        ],
      },
    });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json.deployment.packages, [
      { ecosystem: 'crane', package: 'libz', version: '1.2' },
      { ecosystem: 'heron', package: 'libz', version: '1.9.0' },
      { ecosystem: 'plain', package: 'libz', version: '1.0.0' },
      { ecosystem: 'wren', package: 'libz', version: '1.4.0-rc.2' },
    ]);

    // Duplicate (ecosystem, package) in scan -> 422
    res = await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'scan-d1-dup',
      body: {
        day: 0,
        packages: [
          { package: 'libz', version: '1.0.0' },
          { ecosystem: 'plain', package: 'libz', version: '1.2.0' },
        ],
      },
    });
    assertErr(res, 422, 'validation_failed');

    // Scan d2 and d3 with heron libz 1.9 and crane libz 1.2
    for (const depId of ['d2', 'd3']) {
      res = await req(port, 'POST', `/deployments/${depId}/scans`, {
        token: 'tok-scan', idemKey: `scan-${depId}-0`,
        body: {
          day: 0,
          packages: [
            { ecosystem: 'heron', package: 'libz', version: '1.9' },
            { ecosystem: 'crane', package: 'libz', version: '1.2-00' },
          ],
        },
      });
      assert.strictEqual(res.status, 200);
    }

    // 4. Advisories per ecosystem + range equivalence validation
    // Equal introduced/fixed in heron -> 422
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-bad-range',
      body: {
        advisory_id: 'BAD-1', ecosystem: 'heron', package: 'libz',
        ranges: [{ introduced: '2.0', fixed: '2.0.0' }],
        severity: 80, likelihood: 100, day: 0,
      },
    });
    assertErr(res, 422, 'validation_failed');

    // Wren numeric > alphanumeric check in range: 1.0.0-1 to 1.0.0-alpha must FAIL, reverse must SUCCEED
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-bad-wren',
      body: {
        advisory_id: 'BAD-2', ecosystem: 'wren', package: 'libz',
        ranges: [{ introduced: '1.0.0-1', fixed: '1.0.0-alpha' }],
        severity: 50, likelihood: 50, day: 0,
      },
    });
    assertErr(res, 422, 'validation_failed');

    // Valid advisories for all 4 ecosystems
    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-heron',
      body: {
        advisory_id: 'ADV-H1', ecosystem: 'heron', package: 'libz',
        ranges: [{ introduced: '1.0', fixed: '2.0' }],
        severity: 95, likelihood: 500, day: 0,
      },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.advisory.ecosystem, 'heron');

    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-crane',
      body: {
        advisory_id: 'ADV-C1', ecosystem: 'crane', package: 'libz',
        ranges: [{ introduced: null, fixed: '1.2-3' }],
        severity: 80, likelihood: 200, day: 0,
      },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-wren',
      body: {
        advisory_id: 'ADV-W1', ecosystem: 'wren', package: 'libz',
        ranges: [{ introduced: '1.0.0-alpha', fixed: '1.4.0' }],
        severity: 70, likelihood: 100, day: 0,
      },
    });
    assert.strictEqual(res.status, 201);

    res = await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'adv-plain',
      body: {
        advisory_id: 'ADV-P1', package: 'libz',
        ranges: [{ introduced: '1.0.0', fixed: '1.2.0' }],
        severity: 60, likelihood: 100, day: 0,
      },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.advisory.ecosystem, 'plain');

    // GET /exposures?ecosystem=... filtering & validation
    res = await req(port, 'GET', '/exposures?ecosystem=', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');
    res = await req(port, 'GET', '/exposures?ecosystem=bogus', { token: 'tok-ops' });
    assertErr(res, 422, 'validation_failed');

    res = await req(port, 'GET', '/exposures?ecosystem=heron', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 3);
    assert.strictEqual(res.json.exposures[0].version, '1.9.0'); // kept scan's spelling for d1!
    assert.strictEqual(res.json.exposures[1].version, '1.9');
    assert.strictEqual(res.json.exposures[0].ecosystem, 'heron');

    // Pagination + ecosystem filter
    res = await req(port, 'GET', '/exposures?ecosystem=heron&limit=2', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 2);
    assert.strictEqual(res.json.has_more, true);

    res = await req(port, 'GET', '/exposures?ecosystem=heron&limit=2&after=d2/ADV-H1', { token: 'tok-ops' });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.exposures.length, 1);
    assert.strictEqual(res.json.exposures[0].deployment_id, 'd3');
    assert.strictEqual(res.json.has_more, false);

    // 5. Yanks: role checks, equivalent spelling returns released spelling, already_yanked, scan still ok, plan skips yanked!
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-ops', idemKey: 'yank-forbid',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0.0', day: 0 },
    });
    assertErr(res, 403, 'forbidden');

    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-unknown',
      body: { ecosystem: 'heron', package: 'libz', version: '9.9', day: 0 },
    });
    assertErr(res, 409, 'unknown_release');

    // Yank heron libz 2.0 using equivalent spelling "2.0.0" -> response names "2.0"!
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-h-20',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 200);
    assert.deepStrictEqual(res.json.yank, { ecosystem: 'heron', package: 'libz', version: '2.0', day: 0n });

    // Idempotent replay of yank
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-h-20',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0.0', day: 0 },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.yank.version, '2.0');

    // Already yanked (different key, different spelling) -> 409 already_yanked
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-h-20-again',
      body: { ecosystem: 'heron', package: 'libz', version: '0!2.0', day: 0 },
    });
    assertErr(res, 409, 'already_yanked');

    // 6. Freezes: role checks, own-deployment check, validation, exclusion from plans!
    res = await req(port, 'POST', '/freezes', {
      token: 'tok-feed', idemKey: 'frz-forbid',
      body: { deployment_id: 'd1', from: 0, until: 0, day: 0 },
    });
    assertErr(res, 403, 'forbidden');

    // Team t1 cannot freeze t2's deployment d2 -> 404 not_found
    res = await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 'frz-other-team',
      body: { deployment_id: 'd2', from: 0, until: 2, day: 0 },
    });
    assertErr(res, 404, 'not_found');

    // Validation: from < day or until < from -> 422
    res = await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'frz-bad-1',
      body: { deployment_id: 'd2', from: 1, until: 0, day: 0 },
    });
    assertErr(res, 422, 'validation_failed');

    res = await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'frz-bad-2',
      body: { deployment_id: 'd2', from: 0, until: 2, day: 1 },
    });
    assertErr(res, 422, 'validation_failed');

    // Team t1 freezes its own d3 for day 0..0!
    res = await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 'frz-d3',
      body: { deployment_id: 'd3', from: 0, until: 0, day: 0 },
    });
    assert.strictEqual(res.status, 201);
    assert.deepStrictEqual(res.json.freeze, { deployment_id: 'd3', from: 0n, until: 0n, day: 0n });

    // 7. Plan on day 0 with slots = 2:
    // - d3 is FROZEN on day 0 -> must NOT appear in plan!
    // - heron libz 2.0 is YANKED -> must NOT be chosen; heron libz 2.1 IS chosen and SHARED across d1 and d2 in 1 SINGLE SLOT!
    // - crane libz 1.2-3 is ALSO SHARED across d1 and d2 in the 2nd slot -> 4 upgrades total in just 2 slots!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-0',
      body: { day: 0, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    const upgs0 = res.json.plan.upgrades;
    assert.strictEqual(upgs0.length, 4, `Expected 4 shared upgrades in 2 slots, got: ${JSON.stringify(upgs0)}`);
    for (const u of upgs0) {
      assert.notStrictEqual(u.deployment_id, 'd3', 'Frozen deployment d3 must not be upgraded');
      if (u.ecosystem === 'heron') {
        assert.strictEqual(u.version, '2.1', 'Must skip yanked 2.0 and pick 2.1');
      } else {
        assert.strictEqual(u.ecosystem, 'crane');
        assert.strictEqual(u.version, '1.2-3');
      }
    }

    // Verify scan MAY still report the yanked release heron libz 2.0!
    res = await req(port, 'POST', '/deployments/d3/scans', {
      token: 'tok-scan', idemKey: 'scan-d3-yanked',
      body: {
        day: 1,
        packages: [
          { ecosystem: 'heron', package: 'libz', version: '2.0.0' }, // yanked release, equiv spelling -> allowed!
          { ecosystem: 'crane', package: 'libz', version: '1.2' },
        ],
      },
    });
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.json.deployment.packages[1].version, '2.0.0');

    // On day 1, d3 is no longer frozen (freeze was 0..0) and windows=[0,1] includes day 1!
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-1',
      body: { day: 1, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    const upgs1 = res.json.plan.upgrades;
    // d3 has crane libz 1.2 exposed (heron 2.0.0 is outside ADV-H1 [1.0, 2.0)), d2 has heron & crane still exposed ->
    // 2 slots cover crane (d2+d3 -> 1.2-3) AND heron (d2 -> 2.1)!
    assert.strictEqual(upgs1.length, 3);
    assert(upgs1.some((u) => u.deployment_id === 'd3' && u.ecosystem === 'crane' && u.version === '1.2-3'));
    assert(upgs1.some((u) => u.deployment_id === 'd2' && u.ecosystem === 'heron' && u.version === '2.1'));

    // 8. Stage 2 Export -> Import round-trip preserves yanks, freezes, ecosystems, idempotency
    const expRes = await req(port, 'GET', '/_test/export');
    assert.strictEqual(expRes.status, 200);
    const expText = expRes.text;

    res = await req(port, 'POST', '/_test/reset', { body: BASE_RESET });
    assert.strictEqual(res.status, 204);

    // Invalid/tampered import -> 422, changes nothing
    res = await req(port, 'POST', '/_test/import', { body: { not: 'valid' } });
    assertErr(res, 422, 'validation_failed');

    res = await req(port, 'POST', '/_test/import', { rawBody: expText });
    assert.strictEqual(res.status, 204);

    // Verify yanked release is still yanked after import
    res = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'yank-after-import',
      body: { ecosystem: 'heron', package: 'libz', version: '2.0', day: 2 },
    });
    assertErr(res, 409, 'already_yanked');

    // Verify idempotent replay still works after import
    res = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'plan-0',
      body: { day: 0, slots: 2 },
    });
    assert.strictEqual(res.status, 201);
    assert.strictEqual(res.json.plan.upgrades.length, 4);

    // 9. Stage 1 -> Stage 2 Upgrade Import Test (REAL Stage 1 server export!)
    const s1Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s1-upgrade-src-'));
    const s1App = createStage1App(s1Dir);
    await new Promise((resolve) => s1App.server.listen(0, '127.0.0.1', resolve));
    const s1Port = s1App.server.address().port;
    try {
      assert.strictEqual((await req(s1Port, 'POST', '/_test/reset', { body: BASE_RESET })).status, 204);
      const s1Rel = await req(s1Port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 's1-rel-1',
        body: { package: 'openssl', version: '1.0.0', day: 0 },
      });
      assert.strictEqual(s1Rel.status, 201);
      assert.strictEqual((await req(s1Port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 's1-rel-2',
        body: { package: 'openssl', version: '1.1.0', day: 1 },
      })).status, 201);
      assert.strictEqual((await req(s1Port, 'POST', '/deployments/d1/scans', {
        token: 'tok-scan', idemKey: 's1-scan-1',
        body: { day: 2, packages: [{ package: 'openssl', version: '1.0.0' }] },
      })).status, 200);
      assert.strictEqual((await req(s1Port, 'POST', '/advisories', {
        token: 'tok-feed', idemKey: 's1-adv-1',
        body: { advisory_id: 'S1-A1', package: 'openssl', ranges: [{ introduced: '1.0.0', fixed: '1.1.0' }], severity: 90, likelihood: 300, day: 3 },
      })).status, 201);
      const s1Plan = await req(s1Port, 'POST', '/plans', {
        token: 'tok-ops', idemKey: 's1-plan-3',
        body: { day: 3, slots: 1 },
      });
      assert.strictEqual(s1Plan.status, 201);

      const s1Export = await req(s1Port, 'GET', '/_test/export');
      assert.strictEqual(s1Export.status, 200);

      // Import Stage 1 export into Stage 2!
      res = await req(port, 'POST', '/_test/import', { rawBody: s1Export.text });
      assert.strictEqual(res.status, 204);

      // Tampered Stage 1 export -> 422 and changes nothing!
      const tampered = s1Export.text.replace('"openssl"', '"openssm"');
      res = await req(port, 'POST', '/_test/import', { rawBody: tampered });
      assertErr(res, 422, 'validation_failed');

      // Verify pre-export Stage 1 requests repeat EXACTLY as they were (byte-for-byte)!
      const replayRel = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 's1-rel-1',
        body: { package: 'openssl', version: '1.0.0', day: 0 },
      });
      assert.strictEqual(replayRel.status, s1Rel.status);
      assert.strictEqual(replayRel.text, s1Rel.text);

      const replayPlan = await req(port, 'POST', '/plans', {
        token: 'tok-ops', idemKey: 's1-plan-3',
        body: { day: 3, slots: 1 },
      });
      assert.strictEqual(replayPlan.status, s1Plan.status);
      assert.strictEqual(replayPlan.text, s1Plan.text);

      // Verify Stage 2 reads show ecosystem: 'plain'
      const depAfter = await req(port, 'GET', '/deployments/d1', { token: 'tok-ops' });
      assert.strictEqual(depAfter.status, 200);
      assert.deepStrictEqual(depAfter.json.deployment.packages, [
        { ecosystem: 'plain', package: 'openssl', version: '1.0.0' },
      ]);

      const expAfter = await req(port, 'GET', '/exposures?ecosystem=plain', { token: 'tok-ops' });
      assert.strictEqual(expAfter.status, 200);
      assert.strictEqual(expAfter.json.exposures.length, 1);
      assert.strictEqual(expAfter.json.exposures[0].ecosystem, 'plain');
      assert.strictEqual(expAfter.json.exposures[0].advisory_id, 'S1-A1');

      const expHeron = await req(port, 'GET', '/exposures?ecosystem=heron', { token: 'tok-ops' });
      assert.strictEqual(expHeron.status, 200);
      assert.strictEqual(expHeron.json.exposures.length, 0);

      // Continue quarter on Stage 2: stale day 2 refused, day 4 heron release + yank + freeze works!
      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 's2-stale',
        body: { ecosystem: 'heron', package: 'flask', version: '2.0', day: 2 },
      });
      assertErr(res, 409, 'stale_time');

      res = await req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 's2-new-heron',
        body: { ecosystem: 'heron', package: 'flask', version: '2.0', day: 4 },
      });
      assert.strictEqual(res.status, 201);
      assert.strictEqual(res.json.release.ecosystem, 'heron');
    } finally {
      await s1App.close();
      fs.rmSync(s1Dir, { recursive: true, force: true });
    }

    console.log('ALL STAGE 2 CONTRACT TESTS PASSED!');
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
