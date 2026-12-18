'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/server');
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
  assert.strictEqual(res.status, status, `Expected ${status}, got ${res.status}: ${res.text}`);
  assert(res.json && res.json.error, `Missing error object: ${res.text}`);
  assert.strictEqual(res.json.error.code, code, `Expected ${code}, got ${res.json.error.code}: ${res.text}`);
}

const RESET_BODY = {
  teams: [
    { team_id: 't1', token: 'tok-t1' },
    { team_id: 't2', token: 'tok-t2' },
  ],
  deployments: [
    { deployment_id: 'd1', team_id: 't1', criticality: 4, windows: [0, 1, 2, 3, 4, 5, 6] },
    { deployment_id: 'd2', team_id: 't2', criticality: 5, windows: [0, 1, 2, 3, 4, 5, 6] },
  ],
  feed_token: 'tok-feed',
  scanner_token: 'tok-scan',
  ops_token: 'tok-ops',
};

async function testCheckOrderAndAdverseValidation() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s2-adv1-'));
  const app = createApp(tmpDir);
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const port = app.server.address().port;

  try {
    assert.strictEqual((await req(port, 'POST', '/_test/reset', { body: RESET_BODY })).status, 204);

    // Advance highestDay to 10
    assert.strictEqual((await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'r0',
      body: { ecosystem: 'heron', package: 'pkg', version: '1.0', day: 10 },
    })).status, 201);

    // Check order on POST /yanks:
    // 1. bad token -> 401 even with invalid body & missing idemKey
    assertErr(await req(port, 'POST', '/yanks', { token: 'nope', rawBody: '{bad' }), 401, 'unauthenticated');
    // 2. wrong role -> 403 even with invalid body & missing idemKey
    assertErr(await req(port, 'POST', '/yanks', { token: 'tok-ops', rawBody: '{bad' }), 403, 'forbidden');
    // 4. invalid body / extra field / missing idemKey -> 422 even when day < highestDay
    assertErr(await req(port, 'POST', '/yanks', { token: 'tok-feed', body: { package: 'pkg', version: '1.0', day: 0 } }), 422, 'validation_failed');
    assertErr(await req(port, 'POST', '/yanks', { token: 'tok-feed', idemKey: 'y1', body: { ecosystem: 'heron', package: 'pkg', version: '1.0', day: 0, extra: 1 } }), 422, 'validation_failed');
    // 6. stale_time BEFORE unknown_release (step 6 before step 7!)
    assertErr(await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'y-stale',
      body: { ecosystem: 'heron', package: 'nope', version: '9.9', day: 5 },
    }), 409, 'stale_time');
    // Step 5: repeated key returns cached stale_time even if now we're at day 10
    assertErr(await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'y-stale',
      body: { ecosystem: 'heron', package: 'nope', version: '9.9', day: 5 },
    }), 409, 'stale_time');
    // Step 5: reuse key with different body -> 409 idempotency_key_reuse
    assertErr(await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'y-stale',
      body: { ecosystem: 'heron', package: 'pkg', version: '1.0', day: 10 },
    }), 409, 'idempotency_key_reuse');

    // Check order on POST /freezes:
    assertErr(await req(port, 'POST', '/freezes', { token: 'nope', rawBody: '{bad' }), 401, 'unauthenticated');
    assertErr(await req(port, 'POST', '/freezes', { token: 'tok-scan', rawBody: '{bad' }), 403, 'forbidden');
    assertErr(await req(port, 'POST', '/freezes', { token: 'tok-ops', idemKey: 'f-bad', body: { deployment_id: 'unknown', from: 1, until: 0, day: 1 } }), 422, 'validation_failed');
    // Step 6 (stale_time) BEFORE step 7 (unknown/other team deployment 404)!
    assertErr(await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 'f-stale',
      body: { deployment_id: 'd2', from: 5, until: 6, day: 5 },
    }), 409, 'stale_time');
    // Step 7: non-stale unknown/other team -> 404 not_found (and cached in idempotency!)
    assertErr(await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 'f-404',
      body: { deployment_id: 'd2', from: 12, until: 14, day: 10 },
    }), 404, 'not_found');

    // Duplicate JSON keys -> 422
    assertErr(await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'f-dupjson',
      rawBody: '{"deployment_id":"d1","from":10,"until":11,"day":10,"day":10}',
    }), 422, 'validation_failed');

    // Float where integer expected -> 422
    assertErr(await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'f-float',
      rawBody: '{"deployment_id":"d1","from":10.0,"until":11,"day":10}',
    }), 422, 'validation_failed');

    // Token rotation preserves caller's idempotency keys on /freezes and /yanks!
    assert.strictEqual((await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 't1-frz-keep',
      body: { deployment_id: 'd1', from: 20, until: 25, day: 10 },
    })).status, 201);

    assert.strictEqual((await req(port, 'POST', '/tokens', {
      token: 'tok-ops', idemKey: 'rot-t1',
      body: { team_id: 't1', token: 'tok-t1-new', day: 11 },
    })).status, 200);

    // Old token fails
    assertErr(await req(port, 'POST', '/freezes', {
      token: 'tok-t1', idemKey: 't1-frz-keep',
      body: { deployment_id: 'd1', from: 20, until: 25, day: 10 },
    }), 401, 'unauthenticated');

    // New token replays earlier day-10 freeze even though highestDay is 11!
    const replayFrz = await req(port, 'POST', '/freezes', {
      token: 'tok-t1-new', idemKey: 't1-frz-keep',
      body: { deployment_id: 'd1', from: 20, until: 25, day: 10 },
    });
    assert.strictEqual(replayFrz.status, 201);
    assert.strictEqual(replayFrz.json.freeze.day, 10n);

    // BigInt day test (exceeds Number.MAX_SAFE_INTEGER!)
    const bigDay = '9007199254740995';
    const bigRes = await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'big-rel',
      rawBody: `{"ecosystem":"wren","package":"bigpkg","version":"1.0.0","day":${bigDay}}`,
    });
    assert.strictEqual(bigRes.status, 201);
    assert.strictEqual(bigRes.json.release.day, BigInt(bigDay));

    const bigFrz = await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'big-frz',
      rawBody: `{"deployment_id":"d1","from":9007199254740996,"until":9007199254741000,"day":${bigDay}}`,
    });
    assert.strictEqual(bigFrz.status, 201);
    assert.strictEqual(bigFrz.json.freeze.until, 9007199254741000n);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testCrashRecoveryAndTornWal() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s2-crash-'));
  let app = createApp(tmpDir);
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  let port = app.server.address().port;

  try {
    assert.strictEqual((await req(port, 'POST', '/_test/reset', { body: RESET_BODY })).status, 204);
    assert.strictEqual((await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'c-r1',
      body: { ecosystem: 'heron', package: 'liba', version: '1.0', day: 0 },
    })).status, 201);
    assert.strictEqual((await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'c-r2',
      body: { ecosystem: 'heron', package: 'liba', version: '2.0', day: 0 },
    })).status, 201);
    assert.strictEqual((await req(port, 'POST', '/releases', {
      token: 'tok-feed', idemKey: 'c-r3',
      body: { ecosystem: 'heron', package: 'liba', version: '2.1', day: 0 },
    })).status, 201);
    assert.strictEqual((await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'c-y1',
      body: { ecosystem: 'heron', package: 'liba', version: '2.0.0', day: 1 },
    })).status, 200);
    assert.strictEqual((await req(port, 'POST', '/freezes', {
      token: 'tok-ops', idemKey: 'c-f1',
      body: { deployment_id: 'd1', from: 2, until: 5, day: 1 },
    })).status, 201);
    assert.strictEqual((await req(port, 'POST', '/deployments/d1/scans', {
      token: 'tok-scan', idemKey: 'c-s1',
      body: { day: 1, packages: [{ ecosystem: 'heron', package: 'liba', version: '1.0.0' }] },
    })).status, 200);
    assert.strictEqual((await req(port, 'POST', '/deployments/d2/scans', {
      token: 'tok-scan', idemKey: 'c-s2',
      body: { day: 1, packages: [{ ecosystem: 'heron', package: 'liba', version: '1.0' }] },
    })).status, 200);
    assert.strictEqual((await req(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'c-a1',
      body: { advisory_id: 'CA1', ecosystem: 'heron', package: 'liba', ranges: [{ introduced: '1.0', fixed: '2.0' }], severity: 90, likelihood: 500, day: 1 },
    })).status, 201);

    // Simulate ungraceful crash: close fd abruptly + append torn garbage bytes to WAL!
    await app.close();
    const walFiles = fs.readdirSync(tmpDir).filter((f) => f.startsWith('wal-'));
    assert(walFiles.length >= 1);
    const walPath = path.join(tmpDir, walFiles[0]);
    fs.appendFileSync(walPath, Buffer.from([0x00, 0x00, 0x00, 0x20, 0xde, 0xad, 0xbe, 0xef, 0x7b, 0x22]));

    // Restart from disk
    app = createApp(tmpDir);
    await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
    port = app.server.address().port;

    // Verify yanks, freezes, exposures, and idempotency all survived crash + torn tail!
    assertErr(await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'c-y-dup',
      body: { ecosystem: 'heron', package: 'liba', version: '2.0', day: 2 },
    }), 409, 'already_yanked');

    const replayYank = await req(port, 'POST', '/yanks', {
      token: 'tok-feed', idemKey: 'c-y1',
      body: { ecosystem: 'heron', package: 'liba', version: '2.0.0', day: 1 },
    });
    assert.strictEqual(replayYank.status, 200);
    assert.strictEqual(replayYank.json.yank.version, '2.0');

    // Plan on day 2: d1 is frozen (2..5), d2 is not; 2.0 is yanked -> upgrades ONLY d2 to 2.1!
    const planRes = await req(port, 'POST', '/plans', {
      token: 'tok-ops', idemKey: 'c-p2',
      body: { day: 2, slots: 5 },
    });
    assert.strictEqual(planRes.status, 201);
    assert.deepStrictEqual(planRes.json.plan.upgrades, [
      { deployment_id: 'd2', ecosystem: 'heron', package: 'liba', version: '2.1' },
    ]);
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testConcurrencyStorm() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s2-conc-'));
  const app = createApp(tmpDir);
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const port = app.server.address().port;

  try {
    assert.strictEqual((await req(port, 'POST', '/_test/reset', { body: RESET_BODY })).status, 204);

    // Fire 50 concurrent releases across all 4 ecosystems (including intentional duplicate key races)
    const ecos = ['plain', 'wren', 'heron', 'crane'];
    const tasks = [];
    for (let i = 0; i < 40; i++) {
      const eco = ecos[i % 4];
      const ver = eco === 'heron' ? `${i}.0` : `${i}.0.0`;
      tasks.push(req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: `conc-rel-${i}`,
        body: { ecosystem: eco, package: 'p1', version: ver, day: 0 },
      }));
    }
    // 10 duplicate retries racing concurrently for the same key!
    for (let i = 0; i < 10; i++) {
      tasks.push(req(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: 'conc-rel-0',
        body: { ecosystem: 'plain', package: 'p1', version: '0.0.0', day: 0 },
      }));
    }
    const results = await Promise.all(tasks);
    for (const r of results) {
      assert.strictEqual(r.status, 201, `Expected 201 in concurrency storm, got ${r.status}: ${r.text}`);
    }

    // Concurrent yanks + freezes + reads
    const mixed = [];
    for (let i = 0; i < 10; i++) {
      mixed.push(req(port, 'POST', '/yanks', {
        token: 'tok-feed', idemKey: 'conc-yank-0',
        body: { ecosystem: 'heron', package: 'p1', version: '2.0.0', day: 1 },
      }));
      mixed.push(req(port, 'POST', '/freezes', {
        token: 'tok-ops', idemKey: `conc-frz-${i}`,
        body: { deployment_id: 'd1', from: 10 + i, until: 11 + i, day: 1 },
      }));
      mixed.push(req(port, 'GET', '/summary', { token: 'tok-ops' }));
      mixed.push(req(port, 'GET', '/dashboard'));
    }
    const mixedRes = await Promise.all(mixed);
    for (let i = 0; i < mixedRes.length; i += 4) {
      assert.strictEqual(mixedRes[i].status, 200);
      assert.strictEqual(mixedRes[i].json.yank.version, '2.0');
      assert.strictEqual(mixedRes[i + 1].status, 201);
      assert.strictEqual(mixedRes[i + 2].status, 200);
      assert.strictEqual(mixedRes[i + 3].status, 200);
    }
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function run() {
  await testCheckOrderAndAdverseValidation();
  await testCrashRecoveryAndTornWal();
  await testConcurrencyStorm();
  console.log('ALL STAGE 2 ADVERSE & CRASH TESTS PASSED!');
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
